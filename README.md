<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f172a,50:0b3d5c,100:25d0ff&height=120&section=header&text=DDoS%2BCC%20控制台&fontSize=36&fontColor=eaf3ff&fontAlignY=42&desc=端口扫描%20·%2023%20种攻击向量%20·%20代理池轮询%20·%202D%20动态态势地图&descSize=16&descAlignY=64" width="100%"/>

<a href="https://github.com/shitaomuyan-cloud/DDoS-CC/stargazers"><img src="https://img.shields.io/github/stars/shitaomuyan-cloud/DDoS-CC?style=for-the-badge&logo=github&color=25d0ff" alt="stars"></a>
<a href="https://github.com/shitaomuyan-cloud/DDoS-CC/network/members"><img src="https://img.shields.io/github/forks/shitaomuyan-cloud/DDoS-CC?style=for-the-badge&logo=git&color=2ffb9e" alt="forks"></a>
<img src="https://img.shields.io/github/last-commit/shitaomuyan-cloud/DDoS-CC?style=for-the-badge&logo=github&color=8b7bff" alt="last commit">
<img src="https://img.shields.io/github/license/shitaomuyan-cloud/DDoS-CC?style=for-the-badge&color=ffb020" alt="license">

<br>

<img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="python">
<img src="https://img.shields.io/badge/Platform-Linux-0f172a?style=for-the-badge&logo=linux&logoColor=white" alt="linux">
<img src="https://img.shields.io/badge/UI-Dark%20Tech%202D-25d0ff?style=for-the-badge&logo=bytedance&logoColor=white" alt="ui">
<img src="https://img.shields.io/badge/Proxy%20Pool-20K%2B-2ffb9e?style=for-the-badge&logo=aws&logoColor=white" alt="pool">

<br><br>

**中文全界面 · 真端口扫描 · 代理池全量轮询 · 不限并发**

</div>

---

## ✦ 特性

<table>
<tr>
<td width="50%">

**🔍 真端口扫描**
- masscan 全端口 SYN + nmap 兜底
- 应用层复检（banner / TLS / HTTP 状态行 / redis / memcached）
- 过滤网关空转 502 假阳性，只留真正响应

</td>
<td width="50%">

**⚡ 23 种攻击向量**
- L4 传输层 12 种 · L7 应用层 5 种 · CC 6 种
- 协程并发，**不限并发数**（协程数 = 代理池大小）
- 自动推荐：按开放端口 + 指纹打分

</td>
</tr>
<tr>
<td>

**🌐 代理池**
- 78 个公开源抓取 → TCP 预检 → 应用层验证
- 手动抓取与旧池复验合并，死代理自动剔除
- 每 3 分钟自动检测清理
- HTTP / CC 类 100% 走代理，池空才直连

</td>
<td>

**🗺 2D 动态态势**
- Canvas 2D 粒子背景 + 世界地图
- 每个代理点都有曲线连向目标，流光点沿贝塞尔曲线流动
- 攻击时 12fps 节流，避免卡顿
- 双击地图全屏

</td>
</tr>
</table>

---

## 🚀 一键安装

<table width="100%" style="table-layout:fixed;word-break:break-all">
<tr>
<td width="100%">

**🌍 国外服务器 · 官方源**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

</td>
</tr>
<tr>
<td width="100%">

**🇨🇳 国内服务器 · 加速渠道**

```bash
bash <(curl -fsSL https://ghproxy.net/https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

</td>
</tr>
<tr>
<td width="100%">

**⚡ 备用加速**

```bash
bash <(curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

</td>
</tr>
</table>

> 三个源脚本内部自动切换，任一个通就用。安装完打开 `http://<服务器IP>:8899`。

### 环境变量

```bash
APP_DIR=/root/ddos_cc WEB_PORT=8899 SKIP_POOL=1 MIRROR=1 \
  bash <(curl -fsSL https://ghproxy.net/https://raw.githubusercontent.com/shitaomuyan-cloud/DDoS-CC/main/remote-install.sh)
```

| 变量 | 作用 | 默认 |
|---|---|---|
| `APP_DIR` | 安装目录 | `/root/ddos_cc` |
| `WEB_PORT` | 面板端口 | `8899` |
| `SKIP_POOL` | `1` 跳过首次代理池抓取 | `0` |
| `MIRROR` | `1` 强制先走加速渠道 | `0` |

### 卸载

```bash
bash /root/ddos_cc/uninstall.sh
```

---

## 🎯 使用

```
1. 输入目标 IP / 域名
2. 点「扫描」        → 只显示真实开放端口（带服务指纹）
3. 点端口加入攻击     → 支持多选，卡片右上角「全选」勾选框
4. 选攻击方式        → 「✦ 推荐」按端口自动推荐
5. 点「启动攻击」     → 地图显示本机 + 代理池 → 目标 的曲线
6. 点「暂停」        → 停止所有攻击进程
```

### 手动抓取代理池

点控制台「**抓取代理池**」按钮：

- 后台跑 `proxy_pool.py`，不阻塞页面
- 进度条实时显示百分比（每 3 秒轮询）
- 旧池条目逐个复验，可用的保留，不可用的删除
- 完成后自动刷新「PROXY 池」数量 + 地图代理点

---

## ⚔ 攻击方式（23 种）

| 层 | 方式 | 走代理 |
|---|---|---|
| **L4 传输层** | SYN · UDP · ACK · RST · FIN · PSH · NULL · XMAS · SYNA · SLOW · AMP · UFRG | 仅 SLOW 走代理 |
| **L7 应用层** | H2 · POST · HTTP · SREAD · RNG | 除 H2 外都走 |
| **CC 攻击** | CC · CCP · CCS · CCU · CCJ · CCH | 全部走 |

> 方法按钮右上角 **P** 徽标 = 该方式走代理池。鼠标悬停看详细备注。

### 自动推荐规则

| 端口特征 | 推荐方式 |
|---|---|
| 443 / TLS | h2 · httpflood · cch · slowpost · range |
| 80 / HTTP | httpflood · cch · ccpost · ccua · ccjson · cchead · slowpost · slowread · range |
| 22 / SSH | slow · syn · rst |
| 53 / 123 / 11211 | amp |
| 3306 / 5432 / 6379 | udp |
| 无特征端口 | syn · udp · httpflood 兜底 |

```bash
curl -s http://127.0.0.1:8899/api/recommend
```

---

## 🔌 常用接口

| 接口 | 说明 |
|---|---|
| `GET /api/status` | 面板状态（端口、代理池数量、攻击状态、推荐） |
| `GET /api/methods` | 23 种攻击方式（含中文名 / 是否走代理 / 备注） |
| `POST /api/scan` | 扫描 `{"host":"example.com"}` |
| `POST /api/ports` | 设置攻击端口 `{"ports":"80,443"}` |
| `POST /api/methods` | 设置攻击方式 `{"methods":["httpflood","cch"]}` |
| `GET /api/start` | 启动攻击 |
| `GET /api/stop` | 停止攻击 |
| `GET /api/recommend` | 自动推荐 |
| `GET /api/proxy_fetch` | 手动抓取代理池（后台） |
| `GET /api/proxy_status` | 抓取进度 `{running, percent, proxy_count}` |
| `GET /api/probe` | 服务指纹探测 |

---

## 📁 文件结构

| 文件 | 说明 |
|---|---|
| `remote-install.sh` | 一键远程安装（官方源 + 加速渠道自动切换） |
| `uninstall.sh` | 本地卸载 |
| `web/server.py` | 面板后端（扫描 / 探测 / 启停 / 推荐 / 地理 / 代理池接口） |
| `web/static/index.html` | 控制台前端（2D 粒子背景 + 态势地图 + 中文界面） |
| `web/static/world.json` | 世界地图数据 |
| `scanner.py` | 端口扫描与真实开放端口复检 |
| `attack_runner.py` | 攻击引擎（asyncio 协程并发，不限并发） |
| `proxy_pool.py` | 代理池抓取 + 旧池合并 + 验证 |
| `pool_clean.py` | 死代理清理（原子写 + 备份） |
| `pool_daemon.sh` / `pool_refresh.sh` | 代理池定时刷新 |
| `reflectors.txt` | AMP 反射器列表 |
| `proxy_pool.txt` / `proxy_pool.json` | 代理池快照 |
| `LICENSE` | MIT |

---

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:25d0ff,50:0b3d5c,100:0f172a&height=90&section=footer" width="100%"/>

**DDoS+CC 控制台** · MIT License

</div>
