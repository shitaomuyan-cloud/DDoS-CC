#!/usr/bin/env bash
# DDOS+CC 控制台 一键远程安装脚本
# 用法:
#   bash <(curl -fsSL https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
# 或:
#   curl -fsSL https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh | bash
# 环境变量:
#   APP_DIR=/root/ddos_cc   WEB_PORT=8899   SKIP_POOL=1   BRANCH=main   REPO=shitaomuyan-cloud/DDoS-CC
set -euo pipefail

REPO="${REPO:-shitaomuyan-cloud/DDoS-CC}"
BRANCH="${BRANCH:-main}"
APP_DIR="${APP_DIR:-/root/ddos_cc}"
WEB_PORT="${WEB_PORT:-8899}"
TAR_URL="${TAR_URL:-https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH}"
RAW_BASE="${RAW_BASE:-https://raw.githubusercontent.com/$REPO/$BRANCH}"

echo "==> DDOS+CC 远程安装"
echo "    仓库: $REPO ($BRANCH)"
echo "    目录: $APP_DIR"

# 0) 基础工具
command -v curl >/dev/null || { echo "缺少 curl，先安装 curl"; exit 1; }
command -v tar  >/dev/null || { echo "缺少 tar"; exit 1; }

# 1) 下载源码包（优先 codeload，失败退到 raw 逐文件）
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "==> 下载源码包"
if curl -fsSL --retry 3 --connect-timeout 15 -o "$TMP/src.tar.gz" "$TAR_URL"; then
  tar xzf "$TMP/src.tar.gz" -C "$TMP"
  SRC="$(find "$TMP" -maxdepth 1 -mindepth 1 -type d | head -1)"
else
  echo "==> codeload 不可用，改用 raw 逐文件下载"
  SRC="$TMP/src"
  mkdir -p "$SRC/web/static"
  for f in install.sh uninstall.sh remote-install.sh attack_runner.py proxy_pool.py scanner.py \
           reflectors.txt pool_daemon.sh pool_refresh.sh README.md LICENSE \
           proxy_pool.txt proxy_pool.json web/server.py web/static/index.html web/static/world.json; do
    curl -fsSL --retry 3 --connect-timeout 15 -o "$SRC/$f" "$RAW_BASE/$f" || echo "  [跳过] $f"
  done
fi
[ -d "$SRC" ] || { echo "下载失败"; exit 1; }
echo "==> 源码已下载: $SRC"

# 2) 调安装脚本（默认 SKIP_POOL 可透传）
echo "==> 执行安装"
cd "$SRC"
WEB_PORT="$WEB_PORT" APP_DIR="$APP_DIR" bash install.sh "$APP_DIR"

# 3) 校验
sleep 1
if curl -fsS --max-time 5 "http://127.0.0.1:$WEB_PORT/api/status" >/dev/null 2>&1; then
  echo "==> 安装完成 ✅ 面板: http://<服务器IP>:$WEB_PORT"
else
  echo "==> 面板未响应，检查 $APP_DIR/web/server.log"
  tail -10 "$APP_DIR/web/server.log" 2>/dev/null || true
  exit 1
fi
