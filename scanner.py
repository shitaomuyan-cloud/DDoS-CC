# -*- coding: utf-8 -*-
"""端口扫描 + 真实开放端口判定。

判定流程（针对「网关回 502 导致所有端口都显示 open」的问题）：
1. masscan 原始 SYN 扫描（不受本机网关影响，可发现非白名单端口如 888 / 33945）
2. nmap -sT 兜底（masscan 不可用时）
3. 对每个候选端口做应用层复检：
   - 能读出 banner / TLS 证书 / HTTP 状态行 → 真实开放
   - 只 TCP 建连成功但没有任何应用响应（静默/被网关空转）→ 复查一次，仍无响应则判为「疑似关闭」
"""
import re
import socket
import ssl
import subprocess
import threading
import time
import concurrent.futures

PROBE_PORTS = {21, 22, 23, 25, 53, 80, 110, 123, 143, 443, 445, 993, 995,
               3306, 5432, 6379, 11211, 27017, 8000, 8080, 8443, 8888, 9000, 9090}
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 465, 587, 993, 995}


def _resolve(host):
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def _run(cmd, timeout):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""
    except Exception:
        return ""


def masscan_scan(ip, rate=6000, timeout=150):
    out = _run(["masscan", "-p1-65535", "--rate", str(rate), "--open-only",
                "--wait", "2", "--interface", "eth0", ip], timeout)
    ports = set()
    for line in out.splitlines():
        m = re.search(r"Discovered open port (\d+)/tcp", line)
        if m:
            ports.add(int(m.group(1)))
    return sorted(ports)


def nmap_scan(ip, timeout=180):
    out = _run(["nmap", "-Pn", "-sT", "-p1-65535", "--min-rate", "3000", "-T4", "-n", "--open", ip], timeout)
    ports = set()
    for line in out.splitlines():
        m = re.match(r"^(\d+)/tcp\s+open", line.strip())
        if m:
            ports.add(int(m.group(1)))
    return sorted(ports)


def _recv(s, timeout):
    s.settimeout(timeout)
    try:
        return s.recv(2048)
    except Exception:
        return b""


def _one_probe(ip, port, timeout):
    """返回 (alive, fp)：alive True 表示应用层有真实响应。"""
    s = None
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except Exception:
        return False, ""

    # HTTP/HTTPS 端口：直接发请求看状态行
    try:
        if port in (443, 8443):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                s = ctx.wrap_socket(s, server_hostname=ip)
                s.sendall(b"GET / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nConnection: close\r\n\r\n")
                data = _recv(s, timeout)
                if data.startswith(b"HTTP/"):
                    return True, data.split(b"\r\n")[0].decode("latin-1", "ignore").strip() + " | TLS"
                return True, "TLS"
            except ssl.SSLError:
                return True, "TLS(非HTTP)"

        # 先等 banner（SSH/SMTP/FTP 等主动问候）
        data = b""
        if port in BANNER_PORTS:
            data = _recv(s, timeout)
        if not data:
            probes = {
                21: b"USER anonymous\r\n", 25: b"EHLO x\r\n", 110: b"USER x\r\n",
                143: b"a SELECT INBOX\r\n", 993: None, 445: None, 3389: None,
                3306: None, 5432: None, 27017: None,
            }
            pb = probes.get(port, b"")
            if pb:
                try:
                    s.sendall(pb)
                except Exception:
                    pass
                data = _recv(s, timeout)
        if not data:
            try:
                s.sendall((f"GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n").encode())
            except Exception:
                pass
            data = _recv(s, timeout)
        if not data and port == 6379:
            try:
                s.sendall(b"PING\r\n")
            except Exception:
                pass
            data = _recv(s, timeout)
        if not data and port == 11211:
            try:
                s.sendall(b"version\r\n")
            except Exception:
                pass
            data = _recv(s, timeout)
        if data:
            first = data.split(b"\r\n")[0].decode("latin-1", "ignore").strip()
            return True, first[:80]
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass
    return False, ""


def scan(host, progress=None, max_workers=200, use_masscan=True):
    """返回 {"ip":..., "open":[{"port":p,"fp":...}], "closed":[p,..]}"""
    ip = _resolve(host)
    if not ip:
        return {"ok": False, "msg": "域名无法解析"}

    candidates = []
    if use_masscan:
        candidates = masscan_scan(ip)
        if progress:
            progress(60)
    if not candidates:
        candidates = nmap_scan(ip)
        if progress:
            progress(60)
    if not candidates:
        # 最后兜底：常见端口 TCP connect（不做应用层复检会误报，所以同样要复检）
        common = list(PROBE_PORTS) + [8080, 8000, 888, 3000, 5000, 9000, 10000, 27017]
        candidates = _tcp_connect_scan(ip, common)
        if progress:
            progress(60)

    alive, closed = [], []
    lock = threading.Lock()
    total = len(candidates) or 1
    done = 0

    def work(p):
        nonlocal done
        ok, fp = _one_probe(ip, p, 2.5)
        if not ok:
            ok2, fp2 = _one_probe(ip, p, 3.0)   # 静默端口复查一次
            ok, fp = ok2, fp2
        with lock:
            done += 1
            if progress:
                progress(60 + int(39 * done / total))
            if ok:
                alive.append({"port": p, "fp": fp or "OPEN"})
            else:
                closed.append(p)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, total)) as ex:
        list(ex.map(work, candidates))

    alive.sort(key=lambda x: x["port"])
    return {"ok": True, "ip": ip, "open": alive, "closed": sorted(closed)}


def _tcp_connect_scan(ip, ports, workers=300, timeout=0.8):
    out = []

    def chk(p):
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect((ip, p))
            out.append(p)
        except Exception:
            pass
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(chk, ports))
    return sorted(out)


def probe(ip, port, timeout=2.5):
    ok, fp = _one_probe(ip, port, timeout)
    return fp if ok else ""
