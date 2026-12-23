# DDoS+CC 控制台

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white" alt="python">
  <img src="https://img.shields.io/badge/Platform-Linux-0f172a?style=flat-square&logo=linux&logoColor=white" alt="linux">
  <img src="https://img.shields.io/badge/UI-Dark%20Tech%202D-25d0ff?style=flat-square" alt="ui">
  <img src="https://img.shields.io/badge/License-MIT-2ffb9e?style=flat-square" alt="license">
</p>

端口扫描 + 23 种攻击向量 + 代理池轮询 + 2D 动态态势地图。

## 一键安装

**国外服务器 · 官方源**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

**国内服务器 · 加速渠道**

```bash
bash <(curl -fsSL https://ghproxy.net/https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

备用加速：`https://gh-proxy.com/https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh`

安装完打开 `http://<服务器IP>:8899`。

## 卸载

```bash
bash /root/ddos_cc/uninstall.sh
```

## 环境变量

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
4. 选攻击方式（「✦ 推荐」页会按端口自动推荐）
5. 点「启动攻击」/「暂停」

## 攻击方式（23 种）

| 层 | 方式 |
|---|---|
| L4 传输层（12） | SYN · UDP · ACK · RST · FIN · PSH · NULL · XMAS · SYNA · SLOW · AMP · UFRG |
| L7 应用层（5） | H2 · POST · HTTP · SREAD · RNG |
| CC 攻击（6） | CC · CCP · CCS · CCU · CCJ · CCH |

## 自动推荐

扫描完成后按真实开放端口 + 服务指纹打分，结果直接显示在「✦ 推荐」标签页：

| 端口特征 | 推荐 |
|---|---|
| 443 / TLS | h2 · httpflood · cch · slowpost · range |
| 80 / HTTP | httpflood · cch · ccpost · ccua · ccjson · cchead · slowpost · slowread · range |
| 22 / SSH | slow · syn · rst |
| 53 / 123 / 11211 | amp |
| 3306 / 5432 / 6379 | udp |
| 无特征 | syn · udp · httpflood 兜底 |

```bash
curl -s http://127.0.0.1:8899/api/recommend
```

## 文件

| 文件 | 说明 |
|---|---|
| `remote-install.sh` | 一键远程安装（官方源 + 加速渠道自动切换） |
| `uninstall.sh` | 本地卸载 |
| `web/server.py` | 面板后端（扫描 / 探测 / 启停 / 推荐 / 地理） |
| `web/static/index.html` | 控制台前端（2D 动态背景 + 态势地图） |
| `web/static/world.json` | 世界地图数据 |
| `scanner.py` | 端口扫描与真实开放端口复检 |
| `attack_runner.py` | 攻击引擎 |
| `proxy_pool.py` | 代理池抓取与校验 |
| `pool_daemon.sh` / `pool_refresh.sh` | 代理池定时刷新 |
| `reflectors.txt` | AMP 反射器列表 |
| `proxy_pool.txt` / `proxy_pool.json` | 代理池快照 |
| `LICENSE` | MIT |
