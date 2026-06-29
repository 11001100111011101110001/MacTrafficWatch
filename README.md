# macOS 本地流量监控

这是一个专用于排查 macOS 异常大流量的本地监控程序。它只使用 Python 3 和 macOS 自带工具，不使用付费 API、内核扩展或收费软件。

## 数据来源

- 进程流量：持续运行 `nettop -L 0 -x -n -s 5`，解析流式 CSV 输出。
- 网卡总量：每轮采集 `netstat -ibn` 的 `<Link#...>` 行，用于和进程合计交叉校验。
- 接口识别：`networksetup -listallhardwareports` 识别 Wi-Fi、有线网；`utun*`/`tun*`/`tap*`/`ppp*` 识别 VPN。

本机已实测 `nettop` CSV 头格式如下：

```text
time,,interface,state,bytes_in,bytes_out,rx_dupe,rx_ooo,re-tx,rtt_avg,rcvsize,tx_win,tc_class,tc_mgt,cc_algo,P,C,R,W,arch,
```

第二列没有列名，程序动态命名为 `entity`。进程行形如 `WeChat.1376`，连接行形如 `tcp4 192.168.0.50:63007<->101.32.104.4:8080`，连接行会归属到它前面的进程行。

## 安装和启动

```sh
cd MacTrafficWatch
./install.sh
```

安装后会创建用户级 LaunchAgent：

```text
~/Library/LaunchAgents/com.local.mac-traffic-monitor.plist
```

因为 macOS 会对 `~/Documents` 做隐私权限保护，LaunchAgent 后台进程不能可靠读取当前目录下的脚本。`install.sh` 会把运行时脚本复制到：

```text
~/Library/Application Support/MacTrafficMonitor/traffic_monitor.py
```

安装后的默认数据库和日志也放在这个目录下：

```text
~/Library/Application Support/MacTrafficMonitor/data/traffic.sqlite3
~/Library/Application Support/MacTrafficMonitor/logs/traffic-monitor.out.log
~/Library/Application Support/MacTrafficMonitor/logs/traffic-monitor.err.log
```

如果安装时从当前目录的测试数据库迁移历史样本，安装脚本会清空 `counter_state` 基线，让安装后的第一轮采样重新建基线，避免把测试结束到正式启动之间的网卡累计流量误计为未归属流量。

服务登录后自动启动，异常退出后由 launchd 自动重启。仪表盘只绑定本机：

```text
http://127.0.0.1:8765
```

常用命令：

```sh
./start.sh
./stop.sh
./uninstall.sh
./uninstall.sh --purge
python3 traffic_monitor.py --db data/traffic.sqlite3 summary
```

`uninstall.sh` 默认保留 SQLite 数据；`--purge` 才删除本地数据库和日志。

## 数据文件

直接在当前目录手动运行时的默认数据库：

```text
data/traffic.sqlite3
```

通过 `install.sh` 安装后的默认数据库：

```text
~/Library/Application Support/MacTrafficMonitor/data/traffic.sqlite3
```

当前目录手动运行时的日志：

```text
logs/traffic-monitor.out.log
logs/traffic-monitor.err.log
```

主要表：

- `process_samples`：每 5 秒保存每个进程的下载/上传增量，并保留原始进程名和合并后的应用名。
- `connection_samples`：保存有增量的连接，尽可能记录远程 IP、端口、协议、接口和状态。
- `connections_latest`：保存最近看到的连接，即使该轮增量为 0。
- `interface_samples`：保存每个网卡接口的总计数和增量。
- `interval_audits`：保存每轮进程合计、连接合计、物理网卡合计和未归属流量。
- `alerts`：保存异常检测结果。

## 计数和去重逻辑

程序不使用 `nettop -d`。它读取 `nettop` 的累计计数，并把上一次绝对计数保存在 SQLite 中：

- 当前计数大于历史计数：差值作为本轮增量。
- 第一次见到进程、连接或接口：只建立基线，不回填历史流量。
- 计数器变小：认为进程重启、连接重建、接口归零或系统重启，本轮只重置基线。
- PID 重复使用：进程身份使用 `原始进程名 + PID + ps 启动时间`，能区分大多数 PID 复用。
- 程序退出后再启动：继续读取上次保存的绝对计数，不会把旧累计重复计算。
- 电脑睡眠唤醒：如果下一轮间隔变长，增量会按真实间隔保存，实时速度按间隔计算。

## 仪表盘内容

仪表盘显示：

- 当前实时速度，分下载和上传。
- 今天总流量，分应用合计和物理网卡合计。
- 今天流量最高的应用。
- 脚本 / 命令级流量：按 PID 和进程启动时间拆开 Python、Node、Shell 等脚本型进程。
- 最近 24 小时按小时汇总。
- 最近 7 天按日期汇总。
- 每个接口的下载、上传、合计和接口类型。
- 未能归属到应用的流量。
- 最近异常和最近交叉校验记录。

如果应用汇总里出现很大的 `Python`，优先看“脚本 / 命令级流量”表。它会把 `python script.py`、`python -m module` 和监控程序自身等不同 Python 进程拆开，并在悬浮提示里保留完整命令行。

注意：VPN 会同时产生物理网卡流量和 `utun*` 逻辑接口流量。仪表盘用 Wi-Fi/有线等物理接口作为主要整机口径，`utun*` 会单独保存，避免把 VPN 逻辑流量和底层加密流量简单相加后双计。

## 异常检测

内置阈值：

- 单个应用 10 分钟超过 1 GB。
- 单个应用 1 小时超过 5 GB。
- 整机物理网卡 1 小时超过 10 GB。
- 当天整机物理网卡超过 50 GB。

异常记录会保存时间、规则、进程、应用、PID、远程 IP、远程端口、接口、下载速度、上传速度和窗口累计流量。

## 权限说明

在 Codex 沙箱内直接运行 `nettop` 可能出现：

```text
nettop: NStatManagerCreate failed
```

这是沙箱限制，不是程序解析错误。通过 `install.sh` 安装为普通用户 LaunchAgent，或在 Terminal 中直接运行，通常可以正常读取系统网络统计。

## 手动测试

短时采集：

```sh
python3 traffic_monitor.py --db data/traffic.sqlite3 collect --samples 3 --interval 5
```

查看汇总和交叉校验：

```sh
python3 traffic_monitor.py --db data/traffic.sqlite3 summary
```

只运行网页：

```sh
python3 traffic_monitor.py --db data/traffic.sqlite3 web --host 127.0.0.1 --port 8765
```
