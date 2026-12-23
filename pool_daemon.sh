#!/bin/bash
# 代理池守护：每 10 分钟刷新一次
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
while true; do
  bash "$APP_DIR/pool_refresh.sh"
  sleep 600
done
