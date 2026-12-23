#!/usr/bin/env bash
# DDOS+CC 控制台 一键安装脚本
# 用法: bash install.sh [安装目录，默认 /root/ddos_cc]
set -euo pipefail

APP_DIR="${1:-/root/ddos_cc}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_PORT="${WEB_PORT:-8899}"

echo "==> 安装到 $APP_DIR"
mkdir -p "$APP_DIR/web/static"

# 1) 系统依赖
need=()
for bin in python3 curl ping hping3 masscan nmap; do
  command -v "$bin" >/dev/null || need+=("$bin")
done
[ ${#need[@]} -gt 0 ] && need=(python3 python3-pip curl iputils-ping hping3 masscan nmap)
if [ ${#need[@]} -gt 0 ]; then
  echo "==> 安装系统依赖: ${need[*]}"
  if command -v apt-get >/dev/null; then
    apt-get update -qq && apt-get install -y -qq "${need[@]}"
  elif command -v yum >/dev/null; then
    yum install -y "${need[@]}"
  fi
fi

# 2) Python 依赖
echo "==> 安装 Python 依赖"
python3 -m pip install --quiet aiohttp h2 2>/dev/null \
  || python3 -m pip install --quiet --break-system-packages aiohttp h2
python3 -c "import aiohttp, h2; print('  aiohttp', aiohttp.__version__, '· h2', h2.__version__)"

# 3) 复制文件
echo "==> 复制程序文件"
install -m 644 "$HERE/attack_runner.py" "$HERE/scanner.py" "$HERE/proxy_pool.py" "$HERE/reflectors.txt" "$APP_DIR/"
install -m 644 "$HERE/web/server.py" "$APP_DIR/web/"
install -m 644 "$HERE/web/static/index.html" "$HERE/web/static/world.json" "$APP_DIR/web/static/"
install -m 755 "$HERE/pool_daemon.sh" "$HERE/pool_refresh.sh" "$HERE/uninstall.sh" "$APP_DIR/"
install -m 644 "$HERE/README.md" "$APP_DIR/" 2>/dev/null || true
[ -f "$APP_DIR/proxy_pool.txt" ] || touch "$APP_DIR/proxy_pool.txt"

# 4) 首次抓取代理池（SKIP_POOL=1 可跳过）
if [ "${SKIP_POOL:-0}" != "1" ]; then
  echo "==> 首次抓取代理池 (约 1-3 分钟) ..."
  (cd "$APP_DIR" && timeout 400 python3 proxy_pool.py 400 >/dev/null 2>&1 || true) </dev/null
fi

# 5) 启动面板和代理池守护
echo "==> 启动 Web 面板 :$WEB_PORT"
pkill -f "python3 web/[s]erver.py" 2>/dev/null || true
sleep 1
(cd "$APP_DIR" && setsid env WEB_PORT="$WEB_PORT" python3 web/server.py > web/server.log 2>&1 < /dev/null &)
pkill -f "bash .*[p]ool_daemon.sh" 2>/dev/null || true
setsid bash "$APP_DIR/pool_daemon.sh" > /dev/null 2>&1 < /dev/null &

for _ in 1 2 3 4 5; do
  sleep 1
  if curl -s --max-time 3 "http://127.0.0.1:$WEB_PORT/api/status" >/dev/null; then
    echo "  面板已启动: http://127.0.0.1:$WEB_PORT"
    break
  fi
done
curl -s --max-time 3 "http://127.0.0.1:$WEB_PORT/api/status" >/dev/null \
  || { echo "  [失败] 面板没起来，看 $APP_DIR/web/server.log"; tail -5 "$APP_DIR/web/server.log" || true; exit 1; }

cat <<MSG

=============================================
 安装完成 ✅
 目录      : $APP_DIR
 面板      : http://<服务器IP>:$WEB_PORT
 卸载      : bash $APP_DIR/uninstall.sh
 停止面板  : pkill -f 'python3 web/server.py'
 停止守护  : pkill -f 'bash .*pool_daemon.sh'
 刷新代理池: python3 $APP_DIR/proxy_pool.py 400
=============================================
MSG
