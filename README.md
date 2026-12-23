# DDOS+CC 控制台

## 一键远程安装

**国外服务器 · 官方源**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

**国内服务器 · 加速渠道**

```bash
bash <(curl -fsSL https://ghproxy.net/https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

备用加速：

```bash
bash <(curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

安装完打开 `http://<服务器IP>:8899`。

## 本地卸载

```bash
bash /root/ddos_cc/uninstall.sh
```

## 可选环境变量

```bash
APP_DIR=/root/ddos_cc WEB_PORT=8899 SKIP_POOL=1 MIRROR=1 \
  bash <(curl -fsSL https://ghproxy.net/https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

| 变量 | 作用 |
|---|---|
| `APP_DIR` | 安装目录，默认 `/root/ddos_cc` |
| `WEB_PORT` | 面板端口，默认 `8899` |
| `SKIP_POOL` | `1` 跳过首次代理池抓取 |
| `MIRROR` | `1` 强制先走加速渠道 |

## 使用

1. 输入目标 IP / 域名
2. 点「扫描」→ 只显示真实开放端口
3. 点端口加入攻击
4. 选攻击方式
5. 点「启动攻击」/「暂停」

## 攻击方式（23 种）

- **L4（12）**：SYN / UDP / ACK / RST / FIN / PSH / NULL / XMAS / SYNA / SLOW / AMP / UFRG
- **L7（5）**：H2 / POST / HTTP / SREAD / RNG
- **CC（6）**：CC / CCP / CCS / CCU / CCJ / CCH

## 文件

| 文件 | 说明 |
|---|---|
| `remote-install.sh` | 一键远程安装 |
| `uninstall.sh` | 本地卸载 |
| `web/server.py` | 面板后端 |
| `web/static/index.html` | 控制台前端 |
| `web/static/world.json` | 世界地图数据 |
| `scanner.py` | 端口扫描与真实开放端口复检 |
| `attack_runner.py` | 攻击引擎 |
| `proxy_pool.py` | 代理池抓取与校验 |
| `pool_daemon.sh` / `pool_refresh.sh` | 代理池定时刷新 |
| `reflectors.txt` | AMP 反射器列表 |
| `proxy_pool.txt` / `proxy_pool.json` | 代理池快照 |
| `LICENSE` | MIT |
