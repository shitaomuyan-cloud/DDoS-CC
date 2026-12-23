#!/usr/bin/env bash
# DDOS+CC 控制台 卸载脚本
set -uo pipefail

APP_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
say(){ printf '  %s\n' "$*"; }

echo "==> 卸载 $APP_DIR"
case "$(readlink -f "$APP_DIR")" in
  /|/root|/home|/usr|/etc|/var|/opt|/tmp) echo "拒绝卸载系统目录: $APP_DIR"; exit 1 ;;
esac

echo "==> 停止进程"
pkill -9 -f "python3 .*[a]ttack_runner[.]py" 2>/dev/null && say "attack_runner 已停止"
pkill -9 -f "[h]ping3.*--flood" 2>/dev/null && say "hping3 洪泛已停止"
for pat in "pool_daemon[.]sh" "pool_refresh[.]sh" "proxy_pool[.]py"; do
  pkill -9 -f "bash .*$pat" 2>/dev/null && say "已停止 $pat"
done
pkill -9 -f "proxy_pool[.]py" 2>/dev/null && say "proxy_pool 已停止"
PIDS="$(pgrep -f "python3 web/[s]erver.py" 2>/dev/null || true)"
if [ -n "$PIDS" ]; then
  kill -9 $PIDS 2>/dev/null && say "web server 已停止 (pid: $PIDS)"
  sleep 1
fi
if pgrep -f "python3 web/[s]erver.py" >/dev/null 2>&1; then
  echo "  [失败] web server 未退出"; exit 1
fi

if [ -d "$APP_DIR" ]; then
  echo "==> 删除目录 $APP_DIR"
  rm -rf -- "$APP_DIR" || true
fi

if [ -e "$APP_DIR" ]; then
  echo "  [失败] $APP_DIR 仍存在"
  exit 1
fi

if curl -s --max-time 2 "http://127.0.0.1:${WEB_PORT:-8899}/api/status" >/dev/null 2>&1; then
  echo "  [警告] 端口 ${WEB_PORT:-8899} 仍有面板响应"
  exit 1
fi
echo "==> 卸载完成 ✅"
