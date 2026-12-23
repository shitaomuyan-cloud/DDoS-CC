#!/usr/bin/env bash
# DDOS+CC 控制台 本地卸载脚本
# 用法: bash uninstall.sh [安装目录，默认 /root/ddos_cc]
set -uo pipefail

APP_DIR="${1:-/root/ddos_cc}"
WEB_PORT="${WEB_PORT:-8899}"
say(){ printf '  %s\n' "$*"; }

echo "==> 卸载 $APP_DIR"
case "$(readlink -f "$APP_DIR" 2>/dev/null || echo "$APP_DIR")" in
  /|/root|/home|/usr|/etc|/var|/opt|/tmp) echo "拒绝卸载系统目录: $APP_DIR"; exit 1 ;;
esac

pkill -9 -f "python3 .*[a]ttack_runner[.]py" 2>/dev/null && say "attack_runner 已停止" || true
pkill -9 -f "[h]ping3.*--flood" 2>/dev/null && say "hping3 已停止" || true
for pat in "pool_daemon[.]sh" "pool_refresh[.]sh"; do
  pkill -9 -f "bash .*$pat" 2>/dev/null && say "已停止 $pat" || true
done
pkill -9 -f "proxy_pool[.]py" 2>/dev/null && say "proxy_pool 已停止" || true
PIDS="$(pgrep -f "python3 web/[s]erver.py" 2>/dev/null || true)"
if [ -n "$PIDS" ]; then
  kill -9 $PIDS 2>/dev/null && say "web server 已停止 (pid: $PIDS)"
  sleep 1
fi
if pgrep -f "python3 web/[s]erver.py" >/dev/null 2>&1; then
  echo "  [失败] web server 未退出"; exit 1
fi
[ -d "$APP_DIR" ] && rm -rf -- "$APP_DIR"
[ -e "$APP_DIR" ] && { echo "  [失败] $APP_DIR 仍存在"; exit 1; }
if curl -s --max-time 2 "http://127.0.0.1:$WEB_PORT/api/status" >/dev/null 2>&1; then
  echo "  [警告] 端口 $WEB_PORT 仍有面板响应"; exit 1
fi
echo "==> 卸载完成 ✅"
