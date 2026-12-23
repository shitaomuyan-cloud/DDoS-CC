#!/usr/bin/env bash
# DDOS+CC 控制台 一键远程安装脚本（安装 + 启动面板 + 启动代理池守护，全在一个脚本里）
#
# 安装：
#   bash <(curl -fsSL https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
#
# 本地卸载：bash /root/ddos_cc/uninstall.sh
#
# 可选环境变量：
#   APP_DIR=/root/ddos_cc  WEB_PORT=8899  SKIP_POOL=1  BRANCH=main  REPO=shitaomuyan-cloud/DDoS-CC
#   MIRROR=1  # 强制走加速渠道（国内服务器用；脚本也会自动探测）
set -euo pipefail

REPO="${REPO:-shitaomuyan-cloud/DDoS-CC}"
BRANCH="${BRANCH:-main}"
APP_DIR="${APP_DIR:-/root/ddos_cc}"
WEB_PORT="${WEB_PORT:-8899}"
ACTION="${1:-install}"

# 下载源：官方源 + 加速渠道，自动探测，失败自动切换
OFFICIAL_RAW="https://raw.githubusercontent.com/$REPO/$BRANCH"
OFFICIAL_TAR="https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH"
MIRRORS=(
  "https://ghproxy.net/https://raw.githubusercontent.com/$REPO/$BRANCH"
  "https://gh-proxy.com/https://raw.githubusercontent.com/$REPO/$BRANCH"
)
MIRROR_TARS=(
  "https://ghproxy.net/https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz"
  "https://gh-proxy.com/https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz"
)
RAW_BASES=()
TAR_URLS=()
if [ "${MIRROR:-0}" = "1" ]; then
  RAW_BASES=("${MIRRORS[@]}" "$OFFICIAL_RAW")
  TAR_URLS=("${MIRROR_TARS[@]}" "$OFFICIAL_TAR")
else
  RAW_BASES=("$OFFICIAL_RAW" "${MIRRORS[@]}")
  TAR_URLS=("$OFFICIAL_TAR" "${MIRROR_TARS[@]}")
fi

# 探测哪个源能通（HEAD 一个 README）
pick_base() {
  for b in "${RAW_BASES[@]}"; do
    if curl -fsSL --max-time 8 -o /dev/null "$b/README.md" 2>/dev/null; then
      echo "$b"; return 0
    fi
  done
  return 1
}

say(){ printf '  %s\n' "$*"; }

# ---------------- 安装 ----------------
echo "==> DDOS+CC 远程安装"
echo "    仓库: $REPO ($BRANCH)"
echo "    目录: $APP_DIR"

command -v curl >/dev/null || { echo "缺少 curl，请先安装 curl"; exit 1; }
command -v tar  >/dev/null || { echo "缺少 tar，请先安装 tar"; exit 1; }

# 1) 下载源码包：官方源 / 加速渠道依次尝试
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "==> 下载源码包"
SRC=""
for u in "${TAR_URLS[@]}"; do
  if curl -fsSL --retry 2 --connect-timeout 12 -o "$TMP/src.tar.gz" "$u" 2>/dev/null; then
    tar xzf "$TMP/src.tar.gz" -C "$TMP" 2>/dev/null && SRC="$(find "$TMP" -maxdepth 1 -mindepth 1 -type d | head -1)"
    [ -n "$SRC" ] && { echo "    来源: $u"; break; }
  fi
done
if [ -z "$SRC" ]; then
  BASE="$(pick_base || true)"
  [ -n "$BASE" ] || { echo "官方源和加速渠道都不通，检查网络"; exit 1; }
  echo "==> 源码包不可用，改用逐文件下载 ($BASE)"
  SRC="$TMP/src"
  mkdir -p "$SRC/web/static"
  for f in attack_runner.py pool_clean.py proxy_pool.py scanner.py reflectors.txt pool_daemon.sh pool_refresh.sh uninstall.sh \
           README.md LICENSE proxy_pool.txt proxy_pool.json web/server.py web/static/index.html web/static/world.json; do
    curl -fsSL --retry 3 --connect-timeout 15 -o "$SRC/$f" "$BASE/$f" || echo "  [跳过] $f"
  done
fi
[ -d "$SRC" ] || { echo "下载失败"; exit 1; }
echo "==> 源码已下载"

# 2) 系统依赖
need=()
for bin in python3 curl ping hping3 masscan nmap; do
  command -v "$bin" >/dev/null || need+=("$bin")
done
if [ ${#need[@]} -gt 0 ]; then
  echo "==> 安装系统依赖"
  if command -v apt-get >/dev/null; then
    apt-get update -qq && apt-get install -y -qq python3 python3-pip curl iputils-ping hping3 masscan nmap
  elif command -v yum >/dev/null; then
    yum install -y python3 python3-pip curl hping3 masscan nmap
  fi
fi

# 3) Python 依赖
echo "==> 安装 Python 依赖"
python3 -m pip install --quiet aiohttp h2 2>/dev/null \
  || python3 -m pip install --quiet --break-system-packages aiohttp h2
python3 -c "import aiohttp, h2; print('  aiohttp', aiohttp.__version__, '· h2', h2.__version__)"

# 4) 复制文件
echo "==> 部署到 $APP_DIR"
mkdir -p "$APP_DIR/web/static"
install -m 644 "$SRC/attack_runner.py" "$SRC/scanner.py" "$SRC/proxy_pool.py" "$SRC/pool_clean.py" "$SRC/reflectors.txt" "$APP_DIR/"
install -m 644 "$SRC/web/server.py" "$APP_DIR/web/"
install -m 644 "$SRC/web/static/index.html" "$SRC/web/static/world.json" "$APP_DIR/web/static/"
install -m 755 "$SRC/pool_daemon.sh" "$SRC/pool_refresh.sh" "$SRC/uninstall.sh" "$APP_DIR/"
install -m 644 "$SRC/README.md" "$APP_DIR/" 2>/dev/null || true
[ -f "$APP_DIR/proxy_pool.txt" ] || touch "$APP_DIR/proxy_pool.txt"
[ -f "$SRC/proxy_pool.txt" ] && cp -n "$SRC/proxy_pool.txt" "$APP_DIR/proxy_pool.txt" 2>/dev/null || true
[ -f "$SRC/proxy_pool.json" ] && cp -n "$SRC/proxy_pool.json" "$APP_DIR/proxy_pool.json" 2>/dev/null || true

# 5) 首次抓取代理池（SKIP_POOL=1 可跳过；已有快照就复用，没有才抓）
if [ "${SKIP_POOL:-0}" != "1" ] && [ ! -s "$APP_DIR/proxy_pool.txt" ]; then
  echo "==> 首次抓取代理池（后台进行，约 1-3 分钟，不阻塞面板启动）..."
  (cd "$APP_DIR" && setsid python3 proxy_pool.py 400 > proxy_pool_init.log 2>&1 < /dev/null &)
fi
[ -s "$APP_DIR/proxy_pool.txt" ] || : > "$APP_DIR/proxy_pool.txt"

# 6) 启动面板与代理池守护
echo "==> 启动 Web 面板 :$WEB_PORT"
pkill -f "python3 web/[s]erver.py" 2>/dev/null || true
sleep 1
(cd "$APP_DIR" && setsid env WEB_PORT="$WEB_PORT" python3 web/server.py > web/server.log 2>&1 < /dev/null &)
pkill -f "bash .*[p]ool_daemon.sh" 2>/dev/null || true
setsid bash "$APP_DIR/pool_daemon.sh" > /dev/null 2>&1 < /dev/null &

for _ in 1 2 3 4 5; do
  sleep 1
  curl -s --max-time 3 "http://127.0.0.1:$WEB_PORT/api/status" >/dev/null && break
done
curl -s --max-time 3 "http://127.0.0.1:$WEB_PORT/api/status" >/dev/null \
  || { echo "  [失败] 面板没起来，看 $APP_DIR/web/server.log"; tail -5 "$APP_DIR/web/server.log" || true; exit 1; }

cat <<MSG

=============================================
 安装完成 ✅
 目录      : $APP_DIR
 面板      : http://<服务器IP>:$WEB_PORT
 卸载      : bash $APP_DIR/uninstall.sh
=============================================
MSG
