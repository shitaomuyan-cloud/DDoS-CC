# -*- coding: utf-8 -*-
"""代理池抓取与校验：多源抓取 → 并发验证 → 只保留可用代理。"""
import asyncio
import json
import re
import sys
import time

import aiohttp

SOURCES = [
    ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "http"),
    ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", "http"),
    ("https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt", "http"),
    ("https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt", "socks4"),
    ("https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt", "socks5"),
    ("https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt", "http"),
    ("https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt", "http"),
    ("https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4_RAW.txt", "socks4"),
    ("https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt", "socks5"),
    ("https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt", "http"),
    ("https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/r00tee/Proxy-List/main/HTTP.txt", "http"),
    ("https://raw.githubusercontent.com/r00tee/Proxy-List/main/Socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/r00tee/Proxy-List/main/Socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt", "http"),
    ("https://raw.githubusercontent.com/zloi-user/hideip.me/main/https.txt", "http"),
    ("https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt", "http"),
    ("https://raw.githubusercontent.com/mmpx12/proxy-list/master/https.txt", "http"),
    ("https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt", "http"),
    ("https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt", "socks5"),
    ("https://raw.githubusercontent.com/Jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt", "http"),
    ("https://raw.githubusercontent.com/Jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt", "http"),
    ("https://raw.githubusercontent.com/Jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/Jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt", "socks5"),
    ("https://openproxylist.xyz/http.txt", "http"),
    ("https://openproxylist.xyz/socks4.txt", "socks4"),
    ("https://openproxylist.xyz/socks5.txt", "socks5"),
    ("https://proxyspace.pro/http.txt", "http"),
    ("https://proxyspace.pro/https.txt", "http"),
    ("https://proxyspace.pro/socks4.txt", "socks4"),
    ("https://proxyspace.pro/socks5.txt", "socks5"),
    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all", "http"),
    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=10000&country=all", "socks4"),
    ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000&country=all", "socks5"),
    ("https://www.proxy-list.download/api/v1/get?type=http", "http"),
    ("https://www.proxy-list.download/api/v1/get?type=https", "http"),
    ("https://www.proxy-list.download/api/v1/get?type=socks4", "socks4"),
    ("https://www.proxy-list.download/api/v1/get?type=socks5", "socks5"),
    ("https://spys.me/proxy.txt", "http"),
    ("https://spys.me/socks.txt", "socks5"),
    ("https://raw.githubusercontent.com/firewolf/proxy-list/master/proxies.txt", "http"),
    ("https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=http", "http"),
    ("https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks4", "socks4"),
    ("https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5", "socks5"),
    ("https://api.proxyscrape.com/v3/free-proxy-list/get?request=displayproxies&protocol=http&proxy_format=ipport&format=text&timeout=8000", "http"),
    ("https://api.proxyscrape.com/v3/free-proxy-list/get?request=displayproxies&protocol=socks5&proxy_format=ipport&format=text&timeout=8000", "socks5"),
    ("https://www.proxy-list.download/api/v1/get?type=http&anon=elite", "http"),
    ("https://www.proxy-list.download/api/v1/get?type=socks5&anon=elite", "socks5"),
    ("https://raw.githubusercontent.com/proxylist-to/proxy-list/main/http.txt", "http"),
    ("https://raw.githubusercontent.com/proxylist-to/proxy-list/main/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/proxylist-to/proxy-list/main/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt", "http"),
    ("https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks4.txt", "socks4"),
    ("https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/DanielRamos-0/proxy-list/main/proxies.txt", "http"),
    ("https://raw.githubusercontent.com/mkhlkt/proxies/main/proxies.txt", "http"),
    ("https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/http.txt", "http"),
    ("https://raw.githubusercontent.com/TuanMinPay/live-proxy/master/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/HTTP.txt", "http"),
    ("https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/SOCKS5.txt", "socks5"),
    ("https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/http.txt", "http"),
    ("https://raw.githubusercontent.com/Vann-Dev/proxy-list/main/proxies/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt", "http"),
    ("https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt", "socks5"),
    ("https://raw.githubusercontent.com/pesang/directproxy/main/http.txt", "http"),
    ("https://raw.githubusercontent.com/gheyret/proxy-list/main/http.txt", "http"),
]
TEST_URL = "http://httpbin.org/ip"
FALLBACK_URLS = ["http://ifconfig.me/ip", "http://icanhazip.com", "http://api.ipify.org"]
POOL_TXT = "proxy_pool.txt"
POOL_JSON = "proxy_pool.json"
FAST_TCP_TIMEOUT = 1.5
APP_TIMEOUT = 3
VALIDATE_CONC = 600
MAX_TEST = 30000
ADDR_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$")


def valid_addr(addr):
    ip, port = addr.rsplit(":", 1)
    octs = [int(x) for x in ip.split(".")]
    if any(o < 1 or o > 255 for o in octs) or not 1 <= int(port) <= 65535:
        return False
    if octs[0] in (0, 10, 127) or (octs[0] == 192 and octs[1] == 168) or (octs[0] == 172 and 16 <= octs[1] <= 31):
        return False
    return not (octs[0] == 169 and octs[1] == 254)


async def fetch(session, url, kind):
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=25)) as r:
            text = await r.text()
    except Exception:
        return []
    out = []
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
            for item in data.get("data", []) or data.get("proxies", []):
                ip, port = item.get("ip"), item.get("port")
                if ip and port:
                    line = f"{ip}:{port}"
                    if ADDR_RE.match(line) and valid_addr(line):
                        out.append((line, item.get("protocols", [kind])[0] if isinstance(item.get("protocols"), list) else kind))
            return out
        except Exception:
            pass
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{") and "ip" in line:
            try:
                item = json.loads(line)
                line = f"{item.get('ip')}:{item.get('port')}"
            except Exception:
                continue
        if ADDR_RE.match(line) and valid_addr(line):
            out.append((line, kind))
    return out


async def validate_tcp(proxy, timeout=FAST_TCP_TIMEOUT):
    try:
        host, port = proxy.rsplit(":", 1)
        r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout)
        w.close()
        return True
    except Exception:
        return False


async def _validate_http(session, proxy, kind, timeout):
    for url in (TEST_URL, *FALLBACK_URLS):
        try:
            async with session.get(url, proxy=f"{kind}://{proxy}",
                                   timeout=aiohttp.ClientTimeout(total=timeout),
                                   ssl=False) as r:
                if r.status == 200:
                    await r.read()
                    return True
        except Exception:
            pass
    return False


async def validate(session, proxy, kind):
    if not await validate_tcp(proxy):
        return None
    try:
        if await _validate_http(session, proxy, kind, APP_TIMEOUT):
            return proxy
    except Exception:
        pass
    return None


async def main(conc=400):
    t0 = time.time()
    conn = aiohttp.TCPConnector(limit=100)
    async with aiohttp.ClientSession(connector=conn, headers={"User-Agent": "Mozilla/5.0"}) as s:
        res = await asyncio.gather(*[fetch(s, u, k) for u, k in SOURCES])
    seen, cand = set(), []
    try:
        with open(POOL_TXT) as f:
            for line in f:
                line = line.strip()
                m = ADDR_RE.match(line)
                if m and valid_addr(line):
                    cand.append((line, "http"))
                    seen.add(line)
    except Exception:
        pass
    for group in res:
        for p, k in group:
            if p not in seen:
                seen.add(p)
                cand.append((p, k))
    import random
    random.shuffle(cand)
    print(f"[pool] candidates={len(cand)} from {len(SOURCES)} sources", flush=True)
    # 旧池单独记录（要逐个验证：可用的留下，不可用的删掉）
    old_pool = set()
    try:
        with open(POOL_TXT) as f:
            for line in f:
                line = line.strip()
                if ADDR_RE.match(line) and valid_addr(line):
                    old_pool.add(line)
    except Exception:
        pass
    print(f"[pool] old pool={len(old_pool)} -> will re-validate", flush=True)
    # 先把旧池条目放最前面（要验证它们是否还活着）
    if old_pool:
        cand = [(p, "http") for p in old_pool] + [c for c in cand if c[0] not in old_pool]
    tested = cand[:MAX_TEST]
    alive_set = set()



    batch = 1000
    print(f"[pool] validating {len(tested)} proxies conc={conc}", flush=True)
    for i in range(0, len(tested), batch):
        conn = aiohttp.TCPConnector(limit=min(conc, 300))
        async with aiohttp.ClientSession(connector=conn, headers={"User-Agent": "Mozilla/5.0"}) as s:
            sem = asyncio.Semaphore(conc)

            async def one(p, k):
                async with sem:
                    return await validate(s, p, k)

            chunk = await asyncio.gather(*[one(p, k) for p, k in tested[i:i + batch]])
        alive_set.update(p for p in chunk if p)
        print(f"[pool] progress {min(i + batch, len(tested))}/{len(tested)} alive={len(alive_set)} t={int(time.time() - t0)}s", flush=True)
        if len(alive_set) and len(alive_set) % 1000 < batch:
            with open(POOL_TXT + ".part", "w") as f:
                f.write("\n".join(sorted(alive_set)))
    alive = sorted(alive_set)
    # 兜底：如果验证几乎全失败（上游抽风），不要把旧池清空
    if len(alive) < 200 and old_pool:
        alive = sorted(set(alive) | old_pool)
    print(f"[pool] alive={len(alive)} tested={len(tested)} elapsed={int(time.time() - t0)}s", flush=True)

    with open(POOL_JSON, "w") as f:
        json.dump({"time": int(time.time()), "proxies": alive}, f)
    tmp = POOL_TXT + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(alive) + ("\n" if alive else ""))
    os.replace(tmp, POOL_TXT)
    print(f"[pool] written {POOL_TXT} ({len(alive)} proxies)", flush=True)
    return alive


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else VALIDATE_CONC))
