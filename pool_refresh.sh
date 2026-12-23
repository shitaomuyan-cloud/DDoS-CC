#!/bin/bash
# 代理池单次刷新（由 pool_daemon.sh 调用）
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$APP_DIR" || exit 1
echo "[$(date '+%F %T')] refresh start" >> pool_refresh.log
python3 proxy_pool.py 600 >> pool_refresh.log 2>&1
echo "[$(date '+%F %T')] refresh done, pool=$(wc -l < proxy_pool.txt 2>/dev/null || echo 0)" >> pool_refresh.log
