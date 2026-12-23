# -*- coding: utf-8 -*-
"""代理池清理：并发验证 proxy_pool.txt，只保留真正可用的代理并写回。"""
import asyncio
import os
import sys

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

        async def one(p):
            async with sem:
                try:
                    async with s.get(TEST_URL, proxy=f"http://{p}",
                                     timeout=aiohttp.ClientTimeout(total=TIMEOUT), ssl=False) as r:
                        if r.status == 200:
                            await r.read()
                            return p
                except Exception:
                    pass
                return None

        for i in range(0, len(lines), 1000):
            chunk = await asyncio.gather(*[one(p) for p in lines[i:i + 1000]])
            ok += [x for x in chunk if x]
            print(f"[clean] {min(i+1000, len(lines))}/{len(lines)} alive={len(ok)}", flush=True)
    kept = sorted(set(ok))
    with open(POOL, "w") as f:
        f.write("\n".join(kept) + ("\n" if kept else ""))
    print(f"[clean] kept {len(kept)} / {len(lines)}")


if __name__ == "__main__":
    asyncio.run(main())
