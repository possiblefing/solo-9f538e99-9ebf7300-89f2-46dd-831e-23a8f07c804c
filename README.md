# 遥测抓包台（Flask + UDP + PCAP）

遥测读数突然跳变时，网管可以在网页上点击“开始抓包”：系统**冻结点击瞬间滚动窗口中最近的 N 包**（标记前回看），再**收录之后到达的 M 包**（标记后），按实际接收顺序生成 Wireshark 可直接打开的 PCAP。支持多个抓包**重叠**，滚动留存、进行中抓包的报文正文与预留名额在同一个槽位池（共 S 槽）中共享；同一报文被多处引用时只占一个正文槽。PCAP 生成在**后台线程、锁外**完成，封盘期间 UDP 照常收包、网页统计照常可查、已完成抓包照常下载。

## 功能对照

| 需求 | 实现 |
| --- | --- |
| Flask 抓包页 | `app/web.py` + `app/templates/index.html` + `app/static/`，单页仪表盘，1s 轮询 |
| 可发送定长报文的本地 UDP 样例 | `app/sender.py`（`TLM1` 定长协议，含序号/时间戳/遥测读数/跳变点），CLI `scripts/udp_sender.py`，网页也可触发突发发送 |
| 接收端滚动保留最近 N 包 | `CaptureManager` 中 `deque` 滚动窗口，UDP 守护线程实时收包 |
| 点抓包留住 N 包、再收 M 包、按实收顺序出 PCAP | 创建时快照当前 N 个滚动报文（加引用钉住），随后每个到达报文按序计入该会话，满 M 即进入封盘 |
| **PCAP 生成不卡收包/统计** | 收满 M 后会话从 `collecting` 变为 `sealing`，在锁内取不可变快照，`build_pcap` 交给 `ThreadPoolExecutor` **锁外**执行；UDP 线程、已受理抓包、`/api/stats` 不与其争锁 |
| N、M、总槽、封盘名额开场设置 | 环境变量 `N_HISTORY` / `M_POST` / `SLOT_TOTAL` / `SEAL_LIMIT`（启动时读取，改后重启生效） |
| 抓包可重叠 | 每次点击独立会话；所有 `collecting` 会话都收到同样的后续报文流；`sealing` 会话不再收包但保留正文引用 |
| 槽位共享、同一报文只占一槽 | 正文只存一份（`_bodies[pid]`），引用者集合 `_owners[pid]`（`rolling` + 各 active 抓包 id）；滚动与多个重叠抓包共享同一 `Packet` 对象 |
| **封盘名额** | 每份受理的抓包在 `collecting` / `sealing` 期间占 1 个封盘名额；生成成功或失败即归还。`seal_limit` 启动时设定 |
| **两种容量都够才受理** | 准入条件：`滚动 >= N`、`seal_used < seal_limit`、`used + reserved + M <= S`；三选一不足返回 409 + `HISTORY_INSUFFICIENT` / `SEAL_FULL` / `SLOTS_FULL`，拒绝不建会话，已受理抓包与滚动收包照常 |
| **满额说明 / 有空位再开** | 拒绝响应含 `reason`、`details`（已用/预留/总槽/封盘已用/上限）与中文 `error`；名额归还后同一入口即可再次受理 |
| **网页显示可用名额与逐抓包状态** | 统计卡显示 `封盘名额 已用/上限` 与可用数；抓包表按 `收包中 / 生成中 / 可下载 / 生成失败` 四种状态渲染，失败附错误原因 |
| 下载 / 删除已完成抓包 | `GET /api/captures/<id>/pcap` 下载；失败抓包下载返回 409 `PCAP_FAILED`；`DELETE /api/captures/<id>` 删除完成或失败记录（收包/生成中 409 `IN_PROGRESS`） |
| Docker Compose 启动 | `Dockerfile`（python:3.12-slim + Flask）+ `docker-compose.yml`（原抓包页） |

## 槽位与封盘名额记账口径

- **已用槽 `used`**：池中当前唯一报文正文数。正文在仍被滚动窗口或任一 **active**（`collecting`/`sealing`）抓包引用时保留；抓包生成成功或失败后释放该会话的正文引用（PCAP 字节本身是自包含交付物，下载/删除针对抓包记录）。
- **预留槽 `reserved`**：所有 **`collecting`** 抓包尚未收齐的后续包名额之和 `Σ(M − 已收)`。`sealing` 会话已收齐，不再预留。重叠抓包会共享同一个到达正文，但名额按会话保守累计。
- **封盘名额 `seal_used`**：处于 `collecting` 或 `sealing` 的抓包数。受理时占 1 个，生成成功或失败时归还；上限 `seal_limit`（L）由 `SEAL_LIMIT` 启动设定。
- **准入**：新抓包需同时满足 `滚动 >= N`、`seal_used < L`、`used + reserved + M <= S`。N 个历史包已在池中（计入 `used`），只需为 M 个未来包增加承诺。
- 建议配置 `S >= N + M`（单个抓包的峰值段长）；需要同时保留多个重叠抓包的预留时按 `S >= 当前 used + Σ 各会话剩余 M` 理解。
- **生成顺序**：PCAP 记录严格按实收顺序 —— 冻结的 N 个历史报文按其在滚动窗口中的次序，随后 M 个后续报文按到达次序。重叠抓包共享同一份正文对象，不复制数据。

## 抓包状态机

```
collecting ──(收满 M)──> sealing ──(生成成功)──> completed（可下载）
    │                        │
    │                        └──(生成异常)──> failed（记录错误、可删除）
    └──(删除)──> 409 IN_PROGRESS（收包中/生成中均不可删）
```

`sealing` 期间 PCAP 尚未就绪：下载返回 409 `NOT_READY`，删除返回 409 `IN_PROGRESS`；已有 `completed` 抓包仍可下载、`/api/stats` 仍返回实时滚动窗口与收包计数。

## 快速开始（Docker Compose）

```bash
docker compose up --build
# 网页：http://localhost:8080
# UDP：宿主机 9999/udp -> 容器 9999/udp
```

自定义参数（开场设置）：

```bash
N_HISTORY=8 M_POST=8 SLOT_TOTAL=64 SEAL_LIMIT=4 WEB_PORT=8080 UDP_PORT=9999 \
  docker compose up --build
```

### 发送样例报文

宿主机（需要 python3，仅用标准库）：

```bash
# 先发一批凑满 N=20 历史；网页点“开始抓包”；再发 M+ 包
python3 scripts/udp_sender.py --host 127.0.0.1 --port 9999 \
  --count 80 --interval 0.05 --size 128 --jump-at 40
```

容器内：

```bash
docker compose exec pcap-web python -m app.sender \
  --host 127.0.0.1 --port 9999 --count 80 --interval 0.05 --jump-at 40
```

或用 compose 自带的一次性发送服务（在 compose 网络内以服务名 `pcap-web` 寻址）：

```bash
docker compose --profile sender run --rm udp-sender \
  --count 120 --interval 0.05 --jump-at 60
```

网页上也有“发送样例报文”面板，可设置包数/间隔/定长/跳变点，后台线程突发发送，结果实时反映在统计中。

### 推荐人工演练路径（验证“跳变前后回看”）

1. `docker compose up --build`，打开 http://localhost:8080，确认顶部配置 N=20 / M=20 / S=200。
2. 用样例发送器先发 30 包（`--count 30`，跳变点可设 15），等滚动窗口显示 20/20。
3. 网页点 **● 开始抓包**（可连点两次制造两个重叠抓包）。
4. 再发 30 包（`--count 30 --jump-at 10`），等待抓包状态变为“可下载”。
5. 点“下载 PCAP”，用 Wireshark 打开；过滤器可用 `udp`，载荷为 `TLM1` 定长报文，序号连续，读数在跳变点突变。
6. 小槽位拒绝演练：`N_HISTORY=4 M_POST=4 SLOT_TOTAL=12 SEAL_LIMIT=4` 启动，发 4 包后连点 3 次抓包——第 1、2 次受理（台账 8、12），第 3 次返回 409 `SLOTS_FULL`；此时继续发包，已受理的两个抓包照常完成。
7. 封盘名额演练：`N_HISTORY=4 M_POST=4 SLOT_TOTAL=200 SEAL_LIMIT=2` 启动，发 4 包后连点 3 次抓包——前 2 次受理，第 3 次返回 409 `SEAL_FULL`（报文槽充足、仅名额已满）；再发 4 包让前两份生成，网页“封盘名额”回到 2/2 可用后即可再开。若生成 PCAP 出现异常，该记录变为“生成失败”并同样归还名额，可删除后重试。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 抓包页 |
| GET | `/api/config` | 启动配置 N/M/S/L/端口等 |
| GET | `/api/stats` | 全量状态：计数、槽位、封盘名额与各状态计数、滚动报文、抓包列表、最近拒绝 |
| POST | `/api/captures` | 发起抓包；成功 201，拒绝 409（`HISTORY_INSUFFICIENT` / `SEAL_FULL` / `SLOTS_FULL`） |
| GET | `/api/captures` | 抓包列表（新→旧） |
| GET | `/api/captures/<id>` | 详情（含 history/post 序号） |
| GET | `/api/captures/<id>/pcap` | 下载 PCAP（收包/生成中 409 `NOT_READY`，生成失败 409 `PCAP_FAILED`，不存在 404） |
| DELETE | `/api/captures/<id>` | 删除完成或失败抓包（收包/生成中 409 `IN_PROGRESS`） |
| POST | `/api/sample/send` | 网页触发定长样例突发 `{count,interval_ms,size,jump_at}` |
| GET | `/api/sample/jobs` | 样例发送任务状态 |
| GET | `/api/health` | 健康检查 |

## 本地自测

```bash
bash tests/run_selftest.sh
# 或指定解释器：PYTHON=/path/to/python bash tests/run_selftest.sh
# 本环境把 Flask 装在了独立目录，故实际用：
#   PYTHONPATH=/tmp/pcapvenv bash tests/run_selftest.sh
```

`tests/selftest.py` 分两层：

- **Part 1 进程内**：U1 历史不足拒绝 + 正常 N+M 顺序（异步封盘）；U2 重叠抓包正文共享（12 个会话引用只对应 6 份正文）；U3 `SLOTS_FULL` 拒绝后已受理抓包与滚动继续；**U4 封盘名额**：L=2 时第三份 `SEAL_FULL`、成功后归还并可再受理；**U5 生成期间重叠收包**：用 0.6s 慢速生成器证明封盘期间 `ingest`、`stats` 不被阻塞、滚动窗口继续滑动、`sealing` 状态不可下载/删除、PCAP 顺序不变；**U6 生成失败**：失败态记录错误、归还名额与正文引用、失败记录可删、随后新抓包被受理并正常完成；**U7** 名额充足但报文槽满时仍返回 `SLOTS_FULL`（原因互不混淆）；**U8** 进程退出时封盘线程池已关闭，提交失败被记录为 `failed` 而非卡在 `sealing`。
- **Part 2 端到端**：用随机端口启动真实 `python -m app.main` 子进程（`N=4 M=4 S=16 L=2`），经 HTTP + 真实 UDP 完成：空历史/半窗拒绝 → 双重叠受理 → 第三次 `SEAL_FULL`（报文槽仍有余量）→ 发 M 包双完成 → 下载 PCAP 核对序号 `1..8` 与两抓包字节一致 → 删除/404/进行中禁删 → 新抓包段落序号 `[5..12]` → **生成期间统计与已完成下载不受影响** → 网页样例任务 → 终态不变量（封盘名额归还、`used+reserved <= S`）。

## 实测结果（本交付环境，2026-12-04）

沙箱为 Debian 12 / Python 3.11.2，**无 docker 二进制与守护进程**；为运行自测，在 `/tmp/pcapvenv` 引导了 pip 并安装 Flask 3.1.3（与容器内 `python:3.12-slim` + `requirements.txt` 同一依赖约束）。

- `python -m py_compile app/*.py tests/selftest.py scripts/udp_sender.py`：全部通过。
- `node --check app/static/app.js`：通过；`docker-compose.yml` 经 PyYAML 解析通过。
- `bash tests/run_selftest.sh`（即 README 中文档化入口，本环境 `PYTHONPATH=/tmp/pcapvenv`）：**110 项检查全部通过，0 失败**，退出码 0。关键结果：
  - **生成期间不卡收包（U5）**：把 PCAP 生成器替换为 0.6s 慢速版本，在两个 `sealing` 会话生成过程中，`ingest` 6 个报文耗时 **0.000s**、`stats()` 耗时 **0.000s**，`total_received=14`、滚动窗口仍为 N=4；封盘期间下载/删除分别被拒（`CaptureInProgress`）；生成完成后 PCAP 序号严格 `1..8`。
  - **封盘名额（U4/E4）**：L=2 时第 3 份抓包返回 `SEAL_FULL`，明细 `seal_used=2 seal_limit=2 admission_headroom=28`（报文槽充足，明确是名额问题，而非槽位问题）；两份完成后 `seal_used=0`、可再次受理并正常完成。端到端版本同样在第 3 次点击返回 `409 SEAL_FULL`，`admission_headroom=4` 仍有空位。
  - **生成失败后再受理（U6）**：注入 `RuntimeError: simulated PCAP write failure` 后，抓包转为 `failed` 并记录错误，`seal_used=0`、正文引用释放（`used=4`）；失败记录下载抛 `CaptureFailed`、删除 `200`；随后新抓包立即受理并在恢复正常生成器后完成。
  - 重叠抓包：N=M=4、S=16 下 A、B 共享历史与后续正文（refs=12 → 6 份唯一正文），PCAP 字节完全一致；第三个返回 `SEAL_FULL`；拒绝后 A、B 照常收满 M=4 并完成，PCAP 各 8 条记录、载荷序号 `1..8`。
  - 端到端“封盘期间”检查：新抓包 E、F 的 M 包到达后，`/api/stats` 响应 **0.002s**，之前已完成的 D 仍 `200` 下载且 PCAP 字节未变（`[5..12]`）；完成后封盘名额回到 `2/2`。
  - 生命周期：删除已完成抓包 `200`、重复删除/下载已删记录 `404`；删除收包中抓包 `409 IN_PROGRESS`；新抓包冻结当前滚动 `[5..8]` + 后续 `[9..12]`，PCAP 序号 `[5..12]`。
  - 网页样例端点 `POST /api/sample/send` → `202`，任务完成后累计实收 19 包、滚动仍为 N=4；页面渲染含“封盘名额”与四种状态徽章元素。
- 真实规模冒烟（N=20/M=20/S=200，脚本 `/tmp/pcap-smoke/smoke_verify.py`）：先发 30 包（第 15 包起读数跳变），滚动正确保留 seq 11–30（`used=20`）；连开 A/B 两个重叠抓包（`used=20 reserved=40`）；再发 30 包（第 2 段第 10 包即 seq40 再次跳变），A/B 均在收满 20 包后完成，PCAP 各 40 帧。用独立的 **scapy 2.8.0 `rdpcap`** 解析下载的 PCAP：40 帧全部含 Ethernet/IP/UDP/Raw，UDP 目的端口正确；载荷序号严格为 `11..50`；遥测读数序列与跳变点完全吻合（11–14=25.00，15–30=98.76，31–39=25.00，40–50=98.76，标志位一致）；逐帧复核 IPv4 头校验和与 UDP 校验和全部正确；A/B 下载字节一致。`GET /`、`/static/app.js`、`/static/style.css` 均 200；`python3 scripts/udp_sender.py --help` 在系统 Python（仅标准库）下正常。
  - 默认配置（N=20/M=20/S=200/L=4）经 Flask test client 复核：第 5 次点击返回 `409 SEAL_FULL`，中文说明“封盘名额已满：4/4 … 报文槽尚可（已用 20 + 预留 80 / 总槽 200）”。
- 回归：修复前的 60 项自测全部保留并通过；新增/改写后共 **110 项**。
- 维修后的大规模真实进程复核（N=200/M=200/S=2000/L=4，`python -m app.main` 子进程）：先发 210 包，连开 A/B 两个重叠抓包（`used=200 reserved=400`，封盘名额 2/2）；再发 400 包（间隔 0.5ms）。生成期间以 5ms 间隔轮询 `/api/stats` 32 次，最大响应 **7ms**，收包计数与发送总数一致（610），滚动窗口正常滑到 287；两份 PCAP 各 400 帧且字节完全一致。该脚本第二段从 seq 1 重新编号，故 PCAP 内序号在 210→1 处回绕，属发送器编号而非丢包。
- 真实规模冒烟（N=20/M=20/S=200，脚本 `/tmp/pcap-smoke/smoke_verify.py`）：先发 30 包（第 15 包起读数跳变），滚动正确保留 seq 11–30（`used=20`）；连开 A/B 两个重叠抓包（`used=20 reserved=40`）；再发 30 包（第 2 段第 10 包即 seq40 再次跳变），A/B 均在收满 20 包后完成，PCAP 各 40 帧。用独立的 **scapy 2.8.0 `rdpcap`** 解析下载的 PCAP：40 帧全部含 Ethernet/IP/UDP/Raw，UDP 目的端口正确；载荷序号严格为 `11..50`；遥测读数序列与跳变点完全吻合（11–14=25.00，15–30=98.76，31–39=25.00，40–50=98.76，标志位一致）；逐帧复核 IPv4 头校验和与 UDP 校验和全部正确；A/B 下载字节一致。`GET /`、`/static/app.js`、`/static/style.css` 均 200；`python3 scripts/udp_sender.py --help` 在系统 Python（仅标准库）下正常。

> 说明：以上端到端测试均以与容器 `CMD` 完全相同的入口 `python -m app.main` 在本机真实起进程、真实绑定 UDP 端口、真实 HTTP 调用完成；PCAP 经 scapy 独立解码验证，等价于 Wireshark 的解析路径。Docker Compose 的实际 `build/up` 因沙箱无容器运行时未能在此执行，需在装有 Docker 的环境按“快速开始”验证（配置与 Dockerfile 已静态核对）。

## 目录结构

```
.
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── scripts/udp_sender.py      # 宿主机样例发送 CLI 包装
├── tests/selftest.py          # 自测（单元 + HTTP/UDP 端到端）
├── tests/run_selftest.sh
├── app/
│   ├── config.py              # 启动配置（环境变量）
│   ├── pcap.py                # 手写 PCAP 封装/解析（Ethernet/IPv4/UDP + 校验和）
│   ├── sender.py               # 定长 TLM1 样例发送器 + CLI
│   ├── pool.py                # 槽位池 / 滚动窗口 / 异步封盘线程池 / 准入
│   ├── udp_receiver.py        # UDP 接收线程（IP_PKTINFO 取目的地址）
│   ├── web.py                  # Flask 路由与网页样例任务
│   ├── main.py                 # 入口：UDP 线程 + Flask；退出时释放封盘线程池
│   ├── templates/index.html
│   └── static/{style.css,app.js}
└── README.md
```

## 未完成项 / 限制

- 本构建沙箱内没有 Docker 守护进程（`docker` 命令不存在），因此 **Compose 未在本机实际构建/运行**；已用同版本 Python 3.11 + Flask 3.1 以与容器相同的入口 `python -m app.main` 完成全部端到端自测。`Dockerfile` 基于 `python:3.12-slim`，依赖仅 `Flask`，Compose 文件已通过 YAML 语法校验。Docker Compose 的 `up --build` 仍需在装有 Docker 的宿主机上按“快速开始”复验。
- PCAP 与抓包记录保存在进程内存中（槽位模型本身就是内存池），容器重启后记录清空；未做持久化卷/鉴权/多 worker（`app.run(threaded=True)` 单进程多线程，所有状态由 `RLock` 保护）。封盘线程池与进程同生命周期，进程退出时不等待在途生成（`cancel_futures=True, wait=False`）。
- `SEAL_LIMIT` 过大时，内部封盘线程数会封顶为 8（名额记账仍按 L 计算），即最多 8 个 PCAP 并发序列化；更多 `sealing` 会话会排队，但其封盘名额仍占用，直到轮到并完成/失败。
- PCAP 生成失败只按“异常”路径处理（记录错误 + 归还名额），未实现自动重试；需要时可删除失败记录后重新点抓包。
- 网页为运维工具风格的单页，未做登录鉴权，请勿直接暴露到公网。
- PCAP 链路层为合成的 Ethernet（本机地址/端口取自实际收发），Wireshark 解码 UDP 与 `TLM1` 载荷不受影响；未提供专用 Wireshark Lua  dissector（载荷以 data 展示，序号/读数可在十六进制/`tlm` 字段中按偏移查看）。
