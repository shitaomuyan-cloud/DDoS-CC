# -*- coding: utf-8 -*-
"""代理池清理：并发验证 proxy_pool.txt，只保留真正可用的代理并写回。"""
import asyncio
import os

import aiohttp

HERE = os.path.dirname(os.path.abspath(__file__))
POOL = os.path.join(HERE, "proxy_pool.txt")
TEST_URL = "http://httpbin.org/ip"
CONC = 600
TIMEOUT = 5


def _valid(line):
    if ":" not in line:
        return False
    ip, port = line.rsplit(":", 1)
    try:
        o = [int(x) for x in ip.split(".")]
        return len(o) == 4 and all(1 <= x <= 255 for x in o) and 1 <= int(port) <= 65535
    except Exception:
        return False


async def main():
    try:
        lines = [l.strip() for l in open(POOL) if l.strip()]
    except Exception:
        print("no pool file")
        return
    lines = [l for l in lines if _valid(l)]
    ok = []
    conn = aiohttp.TCPConnector(limit=min(CONC, 300))
    async with aiohttp.ClientSession(connector=conn, headers={"User-Agent": "Mozilla/5.0"}) as s:
        sem = asyncio.Semaphore(CONC)

        async def _tcp_ok(p):
            try:
                host, port = p.rsplit(":", 1)
                r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 1.5)
                w.close()
                return True
            except Exception:
                return False

        async def one(p):
            async with sem:
                if not await _tcp_ok(p):
                    return None
                for url in (TEST_URL, "http://icanhazip.com", "http://ifconfig.me/ip"):
                    try:
                        async with s.get(url, proxy=f"http://{p}",
                                         timeout=aiohttp.ClientTimeout(total=TIMEOUT), ssl=False) as r:
                            if r.status == 200:
                                await r.read()
                                return p
                    except Exception:
                        continue
                return None

        for i in range(0, len(lines), 1000):
            chunk = await asyncio.gather(*[one(p) for p in lines[i:i + 1000]])
            ok += [x for x in chunk if x]
            print(f"[clean] {min(i+1000, len(lines))}/{len(lines)} alive={len(ok)}", flush=True)
    kept = sorted(set(ok))
    # 只有验证出足够多结果才写回（避免上游抽风把池子清空）
    if len(kept) < max(50, int(len(lines) * 0.3)):
        print(f"[clean] kept={len(kept)} too few (of {len(lines)}, need >=30%), skip write", flush=True)
        return
    try:
        import shutil
        shutil.copyfile(POOL, POOL + ".bak")   # 写前备份，可回滚
    except Exception:
        pass
    tmp = POOL + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(kept) + ("\n" if kept else ""))
    os.replace(tmp, POOL)     # 原子替换，不会出现半截文件
    print(f"[clean] kept {len(kept)} / {len(lines)}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
