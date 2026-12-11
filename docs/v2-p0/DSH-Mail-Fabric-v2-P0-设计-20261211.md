# DSH Mail Fabric v2 — P0 详细设计

- **状态**：**P0 定稿（owner D1–D18 全 A，2026-12-11；P1 输入冻结）**；不含代码、不安装、不改 mailbox、不 push。
- **日期／时刻**：2026-12-11 12:11 +08（落笔）；2026-12-11 14:52 +08（决策冻结更新）。
- **任务来源**：owner A 令（mail `20261211-115836-e5fb9e4c`）；owner 追加决策（mail `20261211-120145-c6b26212`，5 项，见 §18.0）；owner 基准追加（mail `20261211-120544-bb96df1e`，见 §6.6/§18.0 O6）；**owner D1–D18 全 A（mail `20261211-145228-d2d9e43c`，见 §18.1）**。
- **文档基线**：`mingyee_framework` master `7640981520e137a536d52c0ee81746551dc5a4b1`（落笔时；若并发提交后变化，以本档新增文件所在 commit 为准）。
- **v1 事实基线**：`dsh-session-mail` 源码仓 `C:\Users\USER\source\repos\dsh-custom-plugins\dsh-session-mail`（`package.json` version `0.9.0`）；v1 信箱 `C:\Users\USER\source\repos\.session-mailbox`；协议真源 `docs/计划/双会话信箱协议-PROTOCOL.md`。
- **WSL 事实基线**：WSL Ubuntu 24.04 原生 DSH `0.2.2-rc.5`，隔离 home `~/.dsh-wsl`，systemd `dsh-wsl-web.service`，`172.22.60.99:3081`，workspace `cross-platform-ui-lab`；截至 2026-12-11 11:33 回执（mail `20261211-113307-17e1ea90`）**未安装 mailbox 插件**。
- **只读声明**：本单只新增文档；未改 v1 任何文件、未改 `.session-mailbox`、未启动/重启任何服务、未安装依赖、未使用/复制任何凭据、未 push。文中所有性能数字均标注为**设计目标（待 P1 实测）**，不是实测值。
- **文档集**（本档为索引；细节分册）：
  1. 本档 `DSH-Mail-Fabric-v2-P0-设计-20261211.md`
  2. ADR 草案 7 份：`Mail-Fabric-v2-P0-ADR/ADR-001..007-*.md`
  3. `Mail-Fabric-v2-P0-威胁模型-STRIDE-20261211.md`
  4. `Mail-Fabric-v2-P0-Protocol-v0-20261211.md`
  5. `Mail-Fabric-v2-P0-迁移与切换-20261211.md`
  6. `Mail-Fabric-v2-P0-测试矩阵-20261211.md`
  7. `Mail-Fabric-v2-P1-输入冻结-20261211.md`（P1 冻结输入：D1–D18 全 A + 入口/出口门禁）

> ADR 已随 owner D1–D18 全 A 转 **Accepted**（2026-12-11）；文件暂放 `docs/计划/`，后续按文档落位规则转入 `docs/软件工程文档/ADR/`（本单不转）。

---

## 0. 一页结论

1. **v1 是单机文件信箱，不是 fabric**：同一 maildir、本地文件系统、PID 判活、`owner.json` 名册、文件权限就是全部访问控制；跨机/跨 OS 共享 maildir 会破坏 claim/atomic rename/PID 语义（v1 `README.md`「Known limitations」与 `docs/design-2026-09-18-cross-process-delivery.md:61` 已自述）。
2. **v2 的基本单位是 Realm**：Realm 是信任、密钥、角色、存储、presence 的边界；Windows（`win-a`）与 WSL（`wsl-b`）是两个 realm，**默认跨 realm 全拒**，只通过显式 peering + allowlist 放行；**不共享 Windows mailbox/role/凭据**。
3. **每 realm 一个 Broker**：Broker 独占本 realm 的存储与 role registry；DSH 会话经本地 IPC（Named Pipe / Unix Socket）访问 Broker；跨 realm 由 Broker 之间做 store-and-forward。
4. **三种 Broker 实现（Rust/Go/Node）是硬要求**：协议/行为由语言中立的 **conformance suite** 定义，三者都必须通过同一套向量与黑盒用例；部署按环境选实现，**不以 Node 单实现定协议**（owner 2026-12-11 决策）。
5. **传输 QUIC/TLS1.3 为主、WSS/TLS 为 fallback**：Transport 抽象与降级策略是协议的一部分；身份不依赖传输，降级不降安全（owner 决策）。
6. **Ed25519 envelope 是端到端权威身份**：realm 根密钥 → 会话/设备证书 → 消息签名链；mTLS 只做传输层通道认证，relay/离线/移动 store-forward 只认 envelope 签名与重放保护（owner 决策）。
7. **投递语义 = at-least-once + 幂等去重 + 端到端回执**；不宣称 exactly-once。`delivered`（到 inbox）≠ `consumed`（模型已消费）≠ `woke`（开了回合）。
8. **角色 = 每 realm 权威 registry + lease/epoch/CAS**，不做 CRDT 角色所有权；跨 realm 角色只能显式 federation，不允许共享 Windows roster（owner 决策）。
9. **移动端是完整控制端**：session/task、mail、approval、role/lease、推送、离线队列、密钥/审计，不是只读通知端（owner 决策）；P0 只设计，P1 落控制端。
10. **迁移不丢信**：v1 Bridge 单写者 + 影子导入 + 双跑 + 切换 + 回滚；v1 未签名消息以 `legacy` 信任级导入，只在本 realm 内使用，不跨 realm。
11. **三实现必须同条件基准**：Rust/Go/Node 都跑同一基准矩阵（1KB/64KB/1MB；1/100/1000 连接；单播/扇出/ACK/去重/离线重放；local IPC/QUIC/WSS；TLS 开/关对照），结论按环境推荐、不预设赢家；**移动控制端不是 Broker 实现**。
12. **决策已冻结**：owner 2026-12-11 定 **D1–D18 全 A**；P0 方向性开放决策归零；P1 输入见 `Mail-Fabric-v2-P1-输入冻结-20261211.md`。

---

## 1. 背景与现状

### 1.1 v1 的事实（本设计必须继承或明确取代的）

| # | 事实 | 证据／锚点 | v2 处置 |
|---|---|---|---|
| F1 | 信箱是本地目录 + 方向化 JSONL；每条消息一行 JSON | v1 `PROTOCOL.md` §1/§2；`.session-mailbox\*.jsonl` | 由 Broker 的 SQLite/WAL store 取代；JSONL 只作为迁移输入/审计导出 |
| F2 | role（main/split/…）是 cwd 绑定的身份；`owner.json` 名册决定谁可消费 | v1 `PROTOCOL.md` §3.6 | 变成 **realm 内 role registry + lease**；名册只作为迁移输入 |
| F3 | 直接投递按 `to_session` 进 `direct/<sessionId>.jsonl`；离线也落盘 | v1 `PROTOCOL.md` §3.9 | 变成 realm 内 inbox + 跨 realm outbox；离线队列语义见 §9 |
| F4 | presence = 2s 心跳、8s TTL、pid 判活；claims = `wx` 独占创建 + takeover | v1 `PROTOCOL.md` §3.8；v1 `docs/design-2026-09-18-cross-process-delivery.md` | 同机仍然可用；跨机改为 Broker 的会话连接 + lease/heartbeat；**不再跨 realm 用 pid** |
| F5 | 投递四态 `push/injected/relay/mailbox`；`woke` 必填；唤醒预算默认 3（本部署 8） | v1 `PROTOCOL.md` §3.8/§3.10/§3.13 | 保留“投递≠唤醒”语义；v2 增加 `wake` 策略与跨 realm 默认拒绝 |
| F6 | 文件权限是全部访问控制；无认证/授权/加密/签名；maildir 必须本地文件系统且同机 | v1 `README.md`「Security and deployment constraints」；`SECURITY.md` | v2 用 Broker + Ed25519 + TLS；同机本地 IPC 仍以 OS 用户为边界 |
| F7 | 多机共享 maildir 不可行；跨机需要租约服务，超出 v1 插件边界 | `docs/design-2026-09-18-cross-process-delivery.md:61` | v2 的 Broker 就是该租约/路由服务；**禁止跨机共享 maildir** |
| F8 | v1 已有 host affinity、rotation、跨 agent MCP bridge、ZCode native envelope | v1 `README.md`；`PROTOCOL.md` §3.6.1/§6.3 | 作为 v2 的会话生命周期/跨 agent 适配输入；v2 不重造 rotation，先兼容 |

### 1.2 新变量：WSL 原生 DSH 已经存在

2026-12-11 的回执确认：

- WSL Ubuntu 24.04 上装了 **原生 Node 24.21.0 + DSH 0.2.2-rc.5**，systemd 服务 `dsh-wsl-web.service` 监听 `172.22.60.99:3081`；home 隔离在 `~/.dsh-wsl`；workspace `cross-platform-ui-lab` 已注册（mail `20261211-092031-9ff35fdd`）。
- WSL DSH 的 profile 只有 `@deepseek-ai/dsh-base` + `@deepseek-ai/dsh-web-app`；**没有 `dsh-session-mail`、没有 mailbox 工具**（mail `20261211-113307-17e1ea90`）。
- Windows 侧当前 DSH Web 在 `http://127.0.0.1:3080`，v1 信箱在 `C:\Users\USER\source\repos\.session-mailbox`。

这带来 v1 无法处理的三类冲突：

1. **文件系统冲突**：WSL 若把 `/mnt/c/...\.session-mailbox` 当 maildir，走的是 9p/drvfs；POSIX 权限、atomic rename、`wx`、pid 语义都不可靠；且 `/mnt/c` 常见 777/000 元数据。
2. **身份冲突**：Windows 的 `main`/`split` 角色与 WSL 的 `main` 若共享，会把两个 realm 的协调信混在一个收件池；Windows `owner.json` 不能作为 WSL 的授权源。
3. **凭据冲突**：WSL 不能复制 Windows `.credentials.yaml`/DPAPI 密钥；反之亦然。v1 没有密钥概念，v2 必须把“身份密钥”与“模型凭据”分开。

### 1.3 问题陈述

> 在不共享文件系统、不共享 role/凭据、默认不信任对方的前提下，让 Windows / WSL / 未来 Linux/macOS/移动端的 DSH 会话之间可靠、可审计、可迁移地交换运维消息。

v1 的“单机文件信箱”假设在 WSL 出现后已经破裂；继续打补丁（例如把 maildir 放到 `/mnt/c`、共享 `owner.json`）会同时破坏 v1 的 claim 语义与 realm 隔离。v2 必须换一层：**Realm + Broker + 签名信封 + 显式 peering**。

---

## 2. 目标与非目标

### 2.1 目标

| # | 目标 | 可验收的判据（P1 起逐项取证） |
|---|---|---|
| G1 | **Realm 隔离** | 未显式 peering 的两个 realm 之间，任何 send/route/role 操作都返回 `E_REALM_DENIED`；无隐式回退 |
| G2 | **可靠投递** | 被 Broker 接受（`accepted`）的消息，在 TTL 内至少到达目标 realm 的 inbox 一次；重复投递不产生第二次消费 |
| G3 | **身份可验证** | 每个 envelope 可沿 `SAK → RIK → pinned realm root` 验证；篡改/伪造/过期密钥被拒 |
| G4 | **投递≠唤醒** | 回执区分 `accepted/delivered/consumed/failed/woke`；跨 realm 默认不唤醒 |
| G5 | **角色单写者** | 每个 `(realm, role)` 同时最多一个有效 lease；冲突用 epoch/CAS 拒绝，不做最终一致 |
| G6 | **跨平台** | Windows/Linux/WSL/macOS 至少各一个 Broker 实现通过 conformance；移动端控制面可用 |
| G7 | **可迁移** | v1 消息/回执/角色/游标可导入；双跑期不丢信、不重复消费；可回滚到 v1 |
| G8 | **可审计** | 每个跨 realm 消息有签名、路由、回执、拒绝原因；审计日志可导出、不可静默改写 |
| G9 | **三实现可比较** | Rust/Go/Node 通过同一 conformance；同条件基准报告（分位/方差/资源）产出；每环境推荐有数据 |

### 2.2 非目标

| # | 非目标 | 说明 |
|---|---|---|
| N1 | 本单不写代码、不安装、不改 v1 mailbox/PROTOCOL | 只交设计/ADR/威胁模型/协议草案/迁移/测试矩阵 |
| N2 | 不做全局单例“大信箱” | 不做所有 realm 共享一个 namespace/roster |
| N3 | 不做跨 realm 的共享 role | 跨 realm 只能显式 role federation/alias，不能共享 Windows roster |
| N4 | 不做 CRDT 角色所有权 | CRDT 只允许 presence/只读缓存，不允许 lease/owner |
| N5 | 不做自动发现/自动信任 | 无 mDNS 自动入网；peering 必须带外指纹确认 |
| N6 | P0 不做移动端实现 | 移动端只定范围/架构/安全要求；实现见 §17 |
| N7 | 不做 exactly-once 宣称 | 用 at-least-once + 幂等去重 + 回执，避免虚假承诺 |
| N8 | 不做 broker HA/quorum | P0 单 Broker/realm；重启安全；HA 是 P5 评估项 |
| N9 | 不把消息体当作可执行指令 | 邮件是运维信号，不是代码；见 §14.6 |

### 2.3 成功判据（P0 文档层）

- 7 份 ADR 全部有 Decision/Alternatives/Consequences/Open items，且 owner 5+1 项决策与 D1–D18 全 A 已落入。
- 威胁模型覆盖任务要求的 7 类风险（伪造、重放、越权、跨 realm 混用、离线队列、密钥、777 文件、WSL 共享），每类有 mitigation + 验证。
- Protocol v0 有 envelope/ack/dedup/federation/错误码，且与三实现 conformance 对齐。
- 迁移方案满足 v1 §6 数据治理四规则（history 与 watermark 同批、保交付、未认领原地不动、fail-closed）。
- 测试矩阵覆盖 Windows/Linux/WSL/macOS/mobile 与断网/重连/重复/角色冲突。
- 三实现基准矩阵/方法/交付/门禁写入 ADR-002 §6；报告未出不得冻结默认实现/资源上限。
- 开放决策 D1–D18 已全部 A（2026-12-11），P1 输入冻结表见 `docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`。

---

## 3. 设计原则（不可妥协）

| # | 原则 | 含义 |
|---|---|---|
| P1 | **Realm 先于一切** | 任何地址/消息/角色/密钥先问“哪个 realm”；无 realm 的输入一律拒绝或按本地默认，**绝不隐式跨 realm** |
| P2 | **默认拒绝** | 未 peering 的 realm、未 allowlist 的 principal/topic、未知 key、未知 role 一律 fail-closed |
| P3 | **不共享可变状态** | 跨 realm 不共享 maildir、不共享 SQLite、不共享 `owner.json`、不共享 PID 命名空间、不共享凭据 |
| P4 | **双层身份** | 传输层（mTLS/TLS）证明“通道是谁”，消息层（Ed25519）证明“这条消息是谁发的”；授权只认消息层链 |
| P5 | **至少一次 + 幂等** | 宁可重复投递也不丢；重复由 `(origin_realm, msg_id)` 去重；**不宣称 exactly-once** |
| P6 | **投递与唤醒分离** | 投递是数据面；唤醒是资源/安全动作，单独授权、单独预算、单独回执 |
| P7 | **角色单写者** | 一个 `(realm, role)` 同一时刻一个 lease；epoch 单调；CAS 冲突显式失败 |
| P8 | **可审计** | envelope 签名、回执签名、路由/拒绝原因、审计哈希链；日志不含密钥/正文（默认） |
| P9 | **迁移可回滚** | 迁移前快照、导入 manifest、双跑单写者、回滚演练；不删证据 |
| P10 | **诚实边界** | 同 OS 用户/宿主仍可读两个 realm 的存储；逻辑隔离不是对抗宿主 root；写进残余风险 |

---

## 4. 总体架构

### 4.1 组件图

```
┌──────────────────────────── Realm win-a (Windows) ────────────────────────────┐
│                                                                              │
│  ┌────────────┐   local IPC (Named Pipe)   ┌──────────────────────────────┐  │
│  │ DSH Session │◄──────────────────────────►│  Mail Fabric Broker (win-a)  │  │
│  │  + mf-client│   session token / SAK      │  - store (SQLite WAL)        │  │
│  └────────────┘                            │  - role registry / leases    │  │
│        │                                    │  - presence / dedup / audit  │  │
│        │ tools: mail_*, role_*, peer_*      │  - policy / routing          │  │
│        ▼                                    └──────────────┬───────────────┘  │
│  ┌────────────┐                                           │                  │
│  │ DSH Web UI │  (read-only mailbox tab / admin local only)│                  │
│  └────────────┘                                           │                  │
└───────────────────────────────────────────────────────────┼──────────────────┘
                                                            │
                              QUIC/TLS1.3 primary           │  WSS/TLS fallback
                              ALPN mf/0                     │  ALPN http/1.1 + mf.v0
                              Ed25519 envelope E2E          │  (same envelopes)
                                                            │
┌──────────────────────────── Realm wsl-b (Ubuntu/WSL) ──────┼──────────────────┐
│                                                            ▼                  │
│  ┌────────────┐   local IPC (Unix Socket)   ┌──────────────────────────────┐  │
│  │ DSH Session │◄──────────────────────────►│  Mail Fabric Broker (wsl-b)  │  │
│  │  + mf-client│                            │  - ext4 store, 0700/0600     │  │
│  └────────────┘                            │  - own role registry         │  │
│                                             │  - own RIK/SAK, no Windows   │  │
│                                             │    credentials, no /mnt/c    │  │
│                                             └──────────────────────────────┘  │
└───────────────────────────────────────────────────────────────────────────────┘

可选（P2+）：
  - Hub/Relay（无状态转发；E2E 加密时不可读正文；用于双方都在 NAT 后/移动推送）
  - Mobile control client（设备 principal，不是 realm；加密本地队列 + 推送唤醒）
  - v1 Bridge（迁移期单写者适配器，读写 v1 JSONL ↔ v2 Broker）
```

### 4.2 组件职责

| 组件 | 职责 | 明确不做 |
|---|---|---|
| **mf-client**（DSH 插件/宿主内库） | 注册会话、拿 session token、调用本地 Broker API、把投递映射为 DSH 的 `inject/followup`、上报 `consumed/failed`、维护唤醒预算 | 不直接读写 maildir；不自行签 realm 级事件；不跨 realm 直连 |
| **mf-broker** | 本 realm 的唯一存储/路由/角色/去重/审计权威；验证 envelope；执行 peering policy；store-and-forward；回执 | 不替用户做业务决策；不读模型凭据；不跨 realm 共享 DB |
| **mf-transport** | QUIC/WSS 两套实现 + 统一 `Transport` 接口；握手、帧、心跳、流控、降级 | 不做身份授权；不改 envelope 语义 |
| **mf-conformance** | 语言中立的黑盒测试驱动 + 向量/故障注入；三实现必须同一套通过 | 不是某个实现的单元测试替代品 |
| **mfctl** | 本地管理：peer 邀请/撤销、key 轮换、审计导出、健康检查 | 不暴露公网；不做远程 shell |
| **mf-bridge**（迁移期） | v1 JSONL ↔ v2 envelope 双向映射；单写者；manifest | 不在双跑期让 v1/v2 同时写同一个 inbox |
| **mf-relay**（P2） | NAT/移动场景的无状态转发；可选 E2E 加密 | 不持有 realm 私钥；不成为信任根 |
| **mobile client**（P1） | 完整控制面：session/task、mail、approval、role/lease、push、离线队列、密钥/审计 | 不是只读通知；P1 不在手机上跑 Broker |

### 4.3 信任边界

| 边界 | 信任假设 | 主要控制 |
|---|---|---|
| B1 会话 ↔ 本地 Broker | 同一 OS 用户内的协作进程；session token + OS peer credential | Named Pipe ACL / Unix socket 0700；session token；每会话 SAK |
| B2 Broker ↔ Broker | 对端 realm 可能被攻陷/伪造；网络不可信 | TLS 1.3 + mTLS/pinned TLK + Ed25519 envelope 链 + peering allowlist |
| B3 Realm ↔ Realm | 默认互不信任；owner 同人不等于同 realm | 显式 peering、带外指纹、方向/topic/principal allowlist、quota |
| B4 Windows ↔ WSL | 同一物理宿主、同一人类用户；但 OS/文件系统/PID 隔离 | 不共享 maildir/role/凭据；ext4 存储；显式 peer；E2E 加密可选 |
| B5 Broker ↔ 存储 | 本机磁盘可能被同用户/管理员读取 | 0700/0600/ACL/DPAPI/Keychain；E2E 加密（P1）；审计 |
| B6 移动端 ↔ Broker | 设备可能丢失/被 root；网络不可信 | 设备密钥（Secure Enclave/StrongBox）、生物识别、远程撤销、内容无关推送 |
| B7 消息内容 ↔ Agent | 邮件内容是不可信输入，可能含 prompt injection | 信任级标签、不自动执行、危险动作人工批准、正文不进入系统指令 |

### 4.4 数据流（一条跨 realm 消息）

1. 会话调用 `mail_send`，只给本地 Broker 一个**完整地址**（跨 realm 必须是 `mf://` 全名）。
2. Broker 认证会话（本地 token + peer credential），校验地址/role/topic/配额，分配 `msg_id`，用**会话 SAK** 签 envelope，落 outbox（`queued`），返回 `accepted + msg_id`。
3. Broker 按 peering 选路，QUIC 优先、WSS 兜底，把 envelope 发给对端 Broker。
4. 对端 Broker 验 TLS 通道 + envelope 签名链 + realm/topic/principal policy + 去重，落 inbox，回 `ack accepted`。
5. 对端按本地投递策略投到会话 inbox（可唤醒/仅投递），回 `receipt delivered`（端到端）。
6. 会话消费后由 mf-client 回 `receipt consumed` 或 `failed`；对端 Broker 把回执转发回源 Broker；源会话可查。
7. 任一步失败/超时/TTL 到期，产生带错误码的 `nack` 或 `receipt`；消息进 dead-letter/quarantine，审计留存。

---

## 5. Realm 模型（ADR-001）

### 5.1 定义

**Realm** = 一个独立的信任/管理域，拥有：

- 自己的 `realm_id`（稳定、不可复用）；
- 自己的 **Realm Identity Key（RIK）** 与密钥库；
- 自己的 Broker、存储、role registry、presence、审计；
- 自己的 owner/member 策略；
- 自己的地址命名空间 `mf://<realm>/...`。

Realm **不是**：一台机器、一个 OS 用户、一个 workspace、一个 DSH 进程、一个 owner。它们可以 1:1，也可以 1:N；本设计按 **DSH home / OS 实例** 划分（见 D1）。

### 5.2 标识与命名

- `realm_id`：`^[a-z][a-z0-9-]{2,31}$`，全局唯一、不可变、不可复用；建议可读：`win-a`、`wsl-b`、`mac-c`、`mob-d`。
- Realm 显示名、owner、创建时间、RIK 指纹放在 **realm descriptor**（签名文档）里，不参与路由。
- Realm 退役：`realm.retire` 签名公告；peer 删除/归档；密钥撤销；地址保留 90 天不可重用。

### 5.3 Realm 与 owner

- 基线：同一人类 owner 可以拥有多个 realm（Windows + WSL）；**owner 相同不构成跨 realm 授权**。
- 若存在 owner B（WSL 侧独立操作者）：realm 边界同时是 owner 边界；本文机制不变，只是 peering 的双方 owner 不同，需双方确认。
- owner 的权限通过 **realm membership** 表达，不通过 `owner.json` 共享表达；`owner.json` 只作为 v1 迁移输入（§15）。

### 5.4 Realm 生命周期

| 阶段 | 动作 | 产物 |
|---|---|---|
| 创建 | `mfctl realm init --id <realm>` 生成 RIK、初始化 store、创建本地 admin token | realm descriptor（签名）、RIK 指纹、恢复码（离线保管） |
| 入网 | 生成一次性 peer invite（带外传输，10 分钟过期） | invite token（不入日志） |
| 对等 | 双方交换 realm descriptor + RIK 指纹，带外确认，签署 peer record | `peers/<realm>.json`（双向） |
| 运行 | 正常收发、轮换、审计 | 审计链、回执 |
| 冻结 | 停止接受新 outbox；保留读；导出 | 冻结快照、manifest |
| 退役 | 签名公告、撤销 peer、销毁密钥（按保留策略） | 退役记录、密钥销毁证明 |

### 5.5 跨 realm 策略（默认全拒）

Peer record（双方各存一份，签名）至少包含：

```json
{
  "peer_realm": "wsl-b",
  "rik_fingerprint": "SHA256:...",
  "direction": "both",
  "allow": {
    "from": ["role:ops", "session:session-..."],
    "to": ["role:ops"],
    "topics": ["task", "info", "ack", "receipt"],
    "max_body_bytes": 65536,
    "attachments": false
  },
  "wake": "deny",
  "presence": "coarse",
  "quota": { "msgs_per_min": 60, "queued_bytes": 104857600 },
  "transport": { "quic": "preferred", "wss": "fallback" },
  "created_at": "...",
  "expires_at": "...",
  "sig": { "alg": "Ed25519", "key_id": "rik-wsl-b", "value": "..." }
}
```

规则：

1. **没有 peer record = 全拒**；不允许“先收后审”。
2. 方向、principal、role、topic 四者同时匹配才放行；任一不匹配 → `E_POLICY`。
3. `wake: deny` 是跨 realm 默认；要唤醒必须 peer + 目标 role/session 双重允许。
4. `presence: none|coarse`，默认 `coarse`（只暴露 online/offline，不暴露 cwd/pid/session 列表）。
5. 任何 peer 变更都要双方签名；单方删除后，已排队消息按 TTL 过期并回执 `expired/revoked`。
6. **不允许** peer record 里写“共享 Windows role/roster”；role 只能通过 §10 的显式 federation。

### 5.6 Realm 与 workspace/session 的关系

- 一个 realm 可以有多个 workspace；workspace 不构成 realm。
- 一个 session 只属于一个 realm；session id 在 realm 内唯一，跨 realm 必须带 realm。
- 同一 session id 文本在不同 realm 出现时**不保证是同一实体**；地址解析必须带 realm，禁止“按 id 全局搜索”。

---

## 6. Broker（ADR-002）

### 6.1 职责

- **唯一写入者**：本 realm 的 outbox/inbox/dedup/receipts/roles/keys/audit。
- **本地 API**：给 mf-client 提供 `send/drain/ack/receipt/role.*/presence.*/budget`。
- **路由**：按 peer record 选路；QUIC 优先/WSS 兜底；重试、TTL、dead-letter。
- **验证**：TLS 通道 + envelope 签名链 + 时间/重放 + 地址/策略/配额。
- **角色权威**：lease/epoch/CAS；不接受客户端本地判定。
- **审计**：哈希链日志；可导出；不含正文（默认）。
- **健康/指标**：队列深度、重试、拒绝码、peer 状态、内存/连接数。

### 6.2 明确不做

- 不读/不存模型凭据（`.credentials.yaml` 等）；不代理 LLM 请求。
- 不执行邮件正文；不把正文拼进系统提示。
- 不做跨 realm 的全局锁/全局角色。
- 不做公网管理面；`mfctl` 只允许本地/loopback + admin token。
- 不在 P0 做多 Broker 选主/quorum。

### 6.3 三实现（owner 2026-12-11 决策）

**硬要求**：Rust / Go / Node 三种 Broker 实现，协议与行为一致；部署按环境选；P0 文档必须写清 conformance suite、最低能力、性能/资源定位；**不以 Node 单实现定协议**。

| 维度 | Rust | Go | Node |
|---|---|---|---|
| 定位 | 高保证/边缘/低内存/高吞吐 | 标准服务端默认 | 开发/小规模/DSH 同栈/参考实现 |
| 部署 | 单静态二进制；Windows/Linux/macOS | 单静态二进制（CGO 可选） | 需要 Node 运行时；可嵌入 DSH |
| 内存/连接 | 设计目标最低（待实测） | 中等 | 最高 |
| 吞吐 | 设计目标最高（待实测） | 中高 | 中低 |
| 开发速度 | 慢 | 中 | 快 |
| 生态 | rustls/quinn/tokio/sqlite | crypto/tls/quic-go/sqlite | node:tls/ws/better-sqlite3 |
| 风险 | 开发成本、交叉编译 | GC/尾延迟 | 供应链、长稳、单线程 CPU 密集 |
| 必过 | C0–C5 + 适用 C6/C7 | C0–C5 + 适用 C6/C7 | C0–C5 + 适用 C6/C7 |

**协议不以任何实现为准**：normative spec = `Protocol-v0` + JSON schema + 状态机 + 测试向量；三实现是“同一规范的不同编码”。任何行为差异先改规范/向量，再改实现；禁止“Node 这样所以算对”。

### 6.4 最低能力（Core Profile，三实现都必须有）

| ID | 能力 | 说明 |
|---|---|---|
| C0 | 传输握手 | QUIC + WSS；版本/ALPN/证书/能力协商；ping/pong；重连 |
| C1 | Envelope | 解析/规范化/Ed25519 验签/证书链/时间窗/重放缓存 |
| C2 | 投递 | outbox/inbox、ack、receipt、去重、重试、TTL、dead-letter |
| C3 | Role | claim/renew/release/transfer/get/list；epoch/CAS/fencing |
| C4 | Federation | peer record、allowlist、方向/topic/principal、quota、revoke |
| C5 | 持久化/恢复 | 崩溃恢复、WAL、幂等、重启后续传 |
| C6 | 可观测 | 指标、审计、健康检查、错误码 |
| C7 | 性能/资源 | 单机基准、内存上限、连接数、队列上限 |

可选能力（capability flag，按实现/环境）：E2E 加密、Relay/Hub、移动推送、HA、SQL 外置存储、Web 管理页（本地）。

### 6.5 Conformance suite（语言中立）

- **形态**：独立 CLI/容器，黑盒驱动 Broker（启动、注入配置、发帧、断网、重启、杀进程），只依赖 Protocol v0 与公开 admin API。
- **输入**：场景脚本（JSON/YAML）+ 固定种子 + 故障注入；**输出**：JUnit XML、transcript、指标、差异报告。
- **层级**：
  - L0 静态：schema/错误码/字段表一致；
  - L1 单实现：握手、签名、去重、回执、role CAS、崩溃恢复；
  - L2 三实现互操作：Rust↔Go↔Node 全排列（双向、QUIC/WSS 交叉）；
  - L3 故障/混沌：断网、丢包、乱序、重复、时钟跳变、磁盘满、进程 kill -9、证书过期；
  - L4 性能/资源：固定硬件、固定消息大小、p50/p99、RSS、连接数、队列积压。
- **判据**：L1/L2 全绿；L3 无“丢已接受消息/重复消费/跨 realm 泄漏”；L4 达到各实现 profile 的目标区间（数值 P1 实测后冻结）。
- **测试向量**：canonical JSON、签名链、错误码、地址解析、边界长度、Unicode、路径穿越、重复/重放；向量文件入仓，三实现共用。
- **差异处理**：任何失败先判定“规范歧义/实现 bug/向量错”；规范歧义必须补 RFC 式澄清 + 新向量，禁止各实现私了。

### 6.6 三实现性能/资源对比（强制基准矩阵；owner 2026-12-11 追加）

**要求**：Rust/Go/Node 三实现必须做同条件性能/资源对比，不能只写“按环境选”；结论给每环境推荐，**不预设赢家**（owner mail `20261211-120544-bb96df1e`）。

| 轴 | 矩阵 |
|---|---|
| 负载 | 消息 1KB / 64KB / 1MB；连接 1 / 100 / 1000；模式：单播、角色扇出、ACK、去重、离线重放 |
| 传输 | local IPC（会话↔Broker）、QUIC、WSS；TLS 开/关对照（关 TLS 仅隔离基准实验室，非支持部署） |
| 指标 | throughput、p50/p95/p99、CPU（idle / 1k / 10k msg/s）、RSS、启动、二进制/镜像大小、fsync/durability、GC/尾延迟、故障恢复 |
| 环境 | 同硬件/内核/容器配额；Linux native + WSL + Windows；同 TLS/签名参数、同 SQLite/fsync 配置 |
| 方法 | 预热；≥5 次；报告分位与方差；同一 conformance suite；不因实现改协议；脚本/原始数据可复跑 |
| 结论 | 每环境推荐：边缘、服务端、桌面、移动网关；不预设赢家；**移动控制端 ≠ Broker 实现** |

- **1MB**：生产默认仍是 64 KiB body；1MB 是基准/实验室 profile（`max_body_bytes=1MiB` 可配），是否放生产见 D17。
- **local IPC**：测会话↔Broker 的本地路径开销，不是跨 realm 传输；与 QUIC/WSS 分开报告。
- **TLS 关**：只用于隔离 CPU/加密成本，**禁止作为生产配置**；报告必须标注 `lab-only`。
- **移动网关**：指在网关/边缘跑三实现之一（+ 推送中继），**不是**手机上的移动控制端；移动控制端是客户端（ADR-007）。
- **交付（P1）**：`bench/` 脚本、原始数据（JSONL/CSV + 环境指纹）、报告（分位/方差/每环境推荐）、资源上限建议；证据放仓外，文档只放路径/哈希。
- **门禁**：报告未出 → 不冻结“默认实现/资源上限”；数据与结论回填 ADR-002 §6 与发布说明。

> 早期假设（Node 开发/小规模、Go 标准服务端、Rust 边缘）只作为**待验证假设**，不作为结论；最终推荐以基准数据为准。

### 6.7 存储与恢复

- 推荐 SQLite WAL（三实现均可）：`outbox`、`inbox`、`dedup`、`receipts`、`peers`、`roles`、`keys`、`audit`、`presence`、`quarantine`、`schema_meta`。
- 每次状态变更一个事务；`fsync` 可配置（默认 `FULL` 用于接受消息，`NORMAL` 用于指标）。
- 崩溃恢复：启动时扫描 `outbox.state IN (queued,sending)` → 重新入队；`inbox.state=accepted` 未投递 → 重投；`dedup` 先于投递写入。
- 备份：在线快照 + WAL checkpoint；备份文件加密；恢复演练。
- 迁移：schema version + 前向迁移脚本；不兼容变更走大版本。

### 6.8 本地 API 与授权

- 传输：Windows Named Pipe `\\.\pipe\mf-<realm>`；Linux/macOS Unix socket `$XDG_RUNTIME_DIR/mf/<realm>.sock`；权限 0700/ACL 仅当前用户。
- 认证：会话启动时 `session.register`，Broker 生成 256-bit session token（仅内存/受限文件）；每次调用带 token；Broker 用 OS peer credential（Windows `GetNamedPipeClientProcessId` + SID；Linux `SO_PEERCRED`）绑定进程。
- 授权：session 只能以自己的 SAK 发信；只能 drain 自己的 inbox；role 操作需 role policy（claim 允许的 role 列表）。
- 本地 admin：`mfctl` 用单独 admin token + 本地 socket；不允许远程。
- 残余风险：同一 OS 用户可以读另一个会话的 token/密钥文件；这是 realm 内协作边界，不是对抗同用户恶意进程。见 §14.8。

---

## 7. 地址与命名

### 7.1 语法

```
address      = local-address | realm-address
local-address= ("session:" session-id) | ("role:" role-name) | ("device:" device-id)
realm-address= "mf://" realm-id "/" kind "/" name
kind         = "session" | "role" | "device"
realm-id     = 3..32 chars, [a-z][a-z0-9-]*
role-name    = 2..32 chars, [a-z][a-z0-9-]*
session-id   = canonical UUID (lowercase, hyphenated)
device-id    = "dev-" + canonical UUID
```

示例：

- `role:main`（本地 realm 的 main）
- `session:3f2a...`（本地 realm 的会话）
- `mf://wsl-b/role/ops`
- `mf://mob-d/device/dev-...`

### 7.2 规则

1. **本地简写永远不跨 realm**：`role:main` 只解析到当前 realm；要跨 realm 必须写全 `mf://`。找不到就报错，**不自动尝试 peer**。
2. Realm/role 大小写：解析时小写化并拒绝非规范输入；session/device UUID 必须小写 canonical；不做大小写折叠的“宽容匹配”。
3. 禁止空串、`..`、`/`、`\`、NUL、控制字符、超长（>255 字符）；禁止 percent-encoding 绕过；地址先做 NFC 规范化再校验。
4. 一个地址只对应一个 principal；`role` 是别名，解析结果（当前 lease holder）记录在 envelope 的 `resolved_to`（传输元数据，不改变收件地址）。
5. 地址簿/别名：realm 内可配 alias（`alias:ops` → `mf://wsl-b/role/ops`），但 alias 必须显式、可审计、可撤销；**不允许通配符跨 realm 路由**。
6. 显示与日志：地址可显示；session id 可显示；密钥指纹只显示前缀；正文不进入日志（默认）。

### 7.3 地址与 v1 的映射

| v1 | v2 |
|---|---|
| `to: "main"`（role） | `role:main` → `mf://win-a/role/main` |
| `to_session: "session-..."` | `session:session-...` → `mf://win-a/session/session-...` |
| `direct/<sessionId>.jsonl` | realm inbox（session 维度） |
| `to-<role>.jsonl` | realm inbox（role 维度，解析到 lease holder） |
| 无 realm 的旧信 | 导入时补 `origin_realm=win-a`、`trust=legacy` |

---

## 8. 消息模型

### 8.1 Envelope（签名部分）

```json
{
  "v": 0,
  "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "issued_at": "2026-12-11T04:00:00.000Z",
  "expires_at": "2026-12-18T04:00:00.000Z",
  "from": {
    "realm": "win-a",
    "kind": "session",
    "id": "session-3f2a...",
    "key_id": "sak-win-a-session-3f2a-20261211"
  },
  "to": { "realm": "wsl-b", "kind": "role", "id": "ops" },
  "topic": "task",
  "body": "锚点：docs/计划/...；commit abc1234。",
  "body_type": "text/markdown",
  "reply_to": null,
  "expect": "ack",
  "seq": 42,
  "nonce": "base64url-16bytes",
  "headers": {
    "correlation_id": "0193f1a2-...",
    "causation_id": null,
    "content_language": "zh",
    "classification": "internal"
  },
  "sig": {
    "alg": "Ed25519",
    "key_id": "sak-win-a-session-3f2a-20261211",
    "value": "base64url-64bytes"
  },
  "cert": {
    "sak_cert": "base64url(JSON SAK certificate)",
    "rik_fingerprint": "SHA256:..."
  }
}
```

字段表（完整版见 Protocol v0 §4）：

| 字段 | 必填 | 说明 |
|---|---|---|
| `v` | 是 | 协议大版本；当前 `0` |
| `id` | 是 | UUIDv7；realm 内生成；全局去重键 = `from.realm + ":" + id` |
| `issued_at` | 是 | UTC RFC3339 毫秒；仅用于时间窗/排序，不信任为精确时钟 |
| `expires_at` | 是 | TTL；接收方用本地单调时钟 + 墙钟偏差上限判断 |
| `from` | 是 | realm + principal + `key_id`；由 SAK 签名绑定 |
| `to` | 是 | realm + kind + name；跨 realm 必须显式 |
| `topic` | 是 | 受控枚举 + 扩展命名空间；见 §8.4 |
| `body` | 是 | UTF-8 文本；≤64 KiB；锚点优先；不内联二进制 |
| `body_type` | 是 | `text/plain` / `text/markdown` / `application/json`（小结构） |
| `reply_to` | 否 | 原消息 `id`；必须同 conversation 或显式允许跨 conversation |
| `expect` | 否 | `none` / `ack` / `action`；默认 `ack` |
| `seq` | 是 | 每个 `(from, to)` 单调递增；用于排序/缺口检测，不保证全局序 |
| `nonce` | 是 | 128-bit 随机；重放缓存键的一部分 |
| `headers` | 否 | 受限键值；≤4 KiB；`classification`/`correlation_id` 等 |
| `sig` | 是 | Ed25519 over JCS(signed fields)；见 §8.2 |
| `cert` | 是 | SAK 证书 + RIK 指纹；可引用缓存，但首次必须可验证 |

**传输元数据（不参与签名，不可用于授权）**：`received_at`、`transport`（quic/wss）、`peer_realm`、`hops`、`resolved_to`、`trace_id`、`size`。接收方只信签名部分；元数据仅用于审计/排障。

### 8.2 规范化与签名

- 规范化：RFC 8785 JSON Canonicalization Scheme（JCS）；UTF-8，无 BOM；数字按 JCS；未知字段**不**进入签名（避免实现差异）。
- 签名输入：对 `{v,id,issued_at,expires_at,from,to,topic,body,body_type,reply_to,expect,seq,nonce,headers}` 的 JCS 字节做 Ed25519（RFC 8032）。
- 签名算法：`Ed25519`；`key_id` 指向 SAK 证书；`cert` 提供链。
- 签名链：`SAK`（会话/设备密钥）签 envelope；`SAK` 证书由 `RIK`（realm 根密钥）签；`RIK` 由 peer 带外 pin（自签名 + 指纹确认）。详见 ADR-004。
- 回执也签名：`receipt` 用接收方 SAK 或 Broker 的 receipt key 签；防止伪造“已消费”。
- 不签名 `cert` 本身？`cert` 是验证材料，篡改会导致链验证失败；但 `cert` 里的 `sak_pub`/`session_id` 必须与 `from` 一致，且 `sak_cert` 由 RIK 签。实现必须校验“证书里的身份 = envelope.from”。
- 算法敏捷：`sig.alg` 当前只允许 `Ed25519`；未来 `Ed25519ph`/PQ 走 capability + 新版本，不静默降级。

### 8.3 信任级

| 级别 | 来源 | 可跨 realm | 说明 |
|---|---|---|---|
| `native` | v2 签名 envelope | 是（需 peer allow） | 完整链验证 |
| `legacy` | v1 导入（无签名） | **否** | 只在本 realm 内投递；标记 `trust=legacy`；不伪装成 native |
| `peer-attested` | 受信 relay/hub 附加的传输证明 | 是（但不替代 E2E 签名） | 仅作为额外审计，不作为 principal 依据 |
| `quarantined` | 验证失败/策略拒绝 | 否 | 进隔离区，人工处理 |

### 8.4 Topic 枚举

基础：`task`、`info`、`ack`、`receipt`、`blocker`、`question-for-owner`、`delivery-failed`、`lease`、`peer`、`key`、`audit`。
规则：

- 自定义 topic 必须 `x-<vendor>-<name>`；peer allowlist 默认只放基础 topic。
- `receipt`/`ack` 不触发唤醒（除非显式 `wake` 且 policy 允许）。
- `task` 可带 `expect=action`；`info` 默认 `none`；协议不强制语义，但回执要如实。
- 主题不是授权：topic 只做过滤，不替代 principal/role 检查。

### 8.5 正文、附件、大小

- `body` ≤ 64 KiB；`headers` ≤ 4 KiB；整 envelope ≤ 256 KiB（含证书）。
- 附件只允许**引用**：`headers.attachments = [{name, uri, sha256, size}]`；不内联二进制；URI 必须 `https://` 或 `mf-artifact://`；接收方自行拉取并校验。
- 不允许 HTML 直接渲染；客户端按纯文本/Markdown 安全渲染；禁止脚本/外链自动加载。
- 正文是**不可信数据**：不得拼进系统提示，不得自动执行其中的命令/工具调用；见 §14.6。

### 8.6 回执模型

回执是独立消息（`topic=receipt`），也可以是对 ack 帧的扩展；推荐独立签名消息，便于离线/跨 realm 转发。

| 状态 | 含义 | 产生方 | 是否终态 |
|---|---|---|---|
| `accepted` | 目标 Broker 已持久化并接受 | 目标 Broker | 否 |
| `delivered` | 已进目标会话 inbox | 目标 Broker/mf-client | 否（可继续 consumed/failed） |
| `consumed` | 目标模型已提交一次响应（或明确处理） | 目标 mf-client | 是 |
| `failed` | 投递/唤醒终态失败 | 目标 Broker/mf-client | 是 |
| `expired` | TTL 到期未投递/未消费 | 任一 Broker | 是 |
| `rejected` | 策略/签名/配额拒绝 | 目标 Broker | 是 |
| `revoked` | peer/role 被撤销 | 任一 Broker | 是 |

回执字段：`receipt_for`（原 msg id）、`state`、`code`、`detail`（脱敏）、`at`、`by`（realm/principal）、`sig`。回执自身也去重，`receipt` 不要求再回执（防回执风暴）。

---

## 9. 投递语义（ADR-006）

### 9.1 保证

- **At-least-once**：源 Broker 接受后，持久化 outbox；重试直到 `accepted` 或 TTL/拒绝。
- **幂等效应**：接收方按 `(from.realm, id)` 去重；重复投递只回相同状态，不重复进 inbox、不重复唤醒。
- **不承诺 exactly-once**：网络/崩溃/重放都可能产生重复传输；以去重表 + 回执保证“效果一次”。
- **不承诺全局有序**：只保证同一 `(from, to)` 的 `seq` 单调；跨 sender/跨 realm 可乱序。
- **不承诺实时**：离线队列 + 重试；时延是运维指标，不是协议保证。

### 9.2 状态机（源侧 outbox）

```
created → queued → sending → accepted → delivered → consumed
                    │           │           │
                    │           │           └→ failed / expired
                    │           └→ rejected (terminal)
                    └→ retry_wait → sending ...
                    └→ expired / cancelled
```

- `accepted` 由目标 Broker 的 `ack accepted` 驱动；`delivered/consumed/failed` 由端到端 `receipt` 驱动。
- `rejected/expired/revoked` 终态；进 dead-letter（可导出，不自动重发）。
- `cancelled`：发送方在 `accepted` 前可取消；之后只能请求撤回（不保证）。

### 9.3 去重

- 去重键：`origin_realm + ":" + msg_id`；接收方在**投递前**写入 `dedup`（事务内），重复到达直接返回原状态。
- 去重保留：≥ `max_ttl + 7d`（默认 30d）；回执保留 ≥ 90d。
- 重复类型：
  - 传输重试重复 → 返回 `ack duplicate` + 原状态；
  - 0-RTT 重放重复 → 同上；不产生第二次消费；
  - 攻击者重放 → 时间窗/重放缓存/去重三重拦截；若仍在 TTL 内且未消费，可能造成“重复投递尝试”，但不会重复消费。
- 去重表不能无限增长：TTL 清理 + 审计；清理前确保没有未终结的 outbox 引用。

### 9.4 重试与离线队列

- 退避：1s → 2s → 5s → 15s → 60s → 5m → 15m → 1h（带 ±20% jitter）；最大间隔 1h；TTL 内持续。
- 触发：连接失败、超时、`E_UNAVAILABLE`、`E_RATE_LIMIT`（带 Retry-After）；签名/策略/版本错误**不重试**。
- 离线：目标 peer 不可达时保持 `queued`；peer 恢复后按 `seq` 发送；不因队头离线阻塞其他 peer（多队列/公平调度）。
- 队列上限：每 peer `queued_bytes`/`queued_msgs`；超限 `E_QUOTA`，发送方收到拒绝（不静默丢）。
- TTL：默认 7d（task）/24h（ack/info）/1h（wake 类）；可配置；到期回执 `expired`。
- dead-letter：超过最大尝试/TTL/永久拒绝 → 存储 + 审计 + 可导出；不自动重放。
- 顺序：同一 `(from,to)` 按 `seq` 投递；缺口等待最多 30s，之后允许乱序投递并记录 `gap`；不让一条坏消息阻塞整条队列。

### 9.5 唤醒语义（投递 ≠ 唤醒）

- 本地 realm：沿用 v1 的“wake 预算 + 注入”语义；`mail_send` 回执必须带 `woke` 与 `injectReason`。
- 跨 realm：默认 `wake=deny`；只投递到 inbox，回执 `delivered, woke=false, wakeReason=cross-realm-denied`。
- 允许跨 realm 唤醒的条件（全部满足）：peer policy `wake=allow`；目标 role/session policy `allow_remote_wake`；目标 realm 的 wake 预算未耗尽；消息 topic 在允许列表；无循环。
- 唤醒预算按 `(target_realm, target_principal, sender_realm)` 计；防跨 realm 互激。
- 回执/ack 永不唤醒。
- 唤醒失败不重投（除非可重试的 provider 错误）；终态 `failed` + 回执。

### 9.6 背压与配额

- 每 peer：`msgs_per_min`、`bytes_per_min`、`queued_bytes`、`max_body_bytes`。
- 每 realm：总队列/磁盘水位；超过阈值拒绝新消息（`E_QUOTA`），保留已接受消息。
- 每 sender：防止单会话刷爆；超限 `E_RATE_LIMIT` + Retry-After。
- 慢消费者：inbox 积压 → 降级为仅投递/不唤醒；超过硬上限 → 拒绝并回执 `E_QUOTA`。
- 指标：`queue_depth`、`oldest_queued_age`、`retry_total`、`reject_total{code}`、`peer_up`。

### 9.7 失败分类

| 类别 | 例子 | 重试 | 终态 |
|---|---|---|---|
| 瞬时网络 | 连接失败、超时、`E_UNAVAILABLE` | 是 | TTL 后 `expired` |
| 限流 | `E_RATE_LIMIT` | 是（Retry-After） | TTL 后 `expired` |
| 认证/签名 | `E_SIGNATURE`、`E_KEY_EXPIRED` | 否 | `rejected` |
| 策略 | `E_REALM_DENIED`、`E_POLICY` | 否 | `rejected` |
| 版本 | `E_VERSION` | 否 | `rejected` |
| 配额 | `E_QUOTA`、`E_TOO_LARGE` | 否（可人工） | `rejected` |
| 角色 | `E_ROLE_CONFLICT`、`E_LEASE_EXPIRED` | 否 | `rejected`（或重新 claim 后新消息） |
| 内部 | `E_INTERNAL` | 有限次 | `failed` |

---

## 10. Presence 与 Role（ADR-005）

### 10.1 Presence

- 本 realm 权威：Broker 维护会话连接 + 2s 心跳 + 8s TTL（沿用 v1 参数，可配）；记录 `{realm, session_id, status, agent, workspace_id, host, attached_at, heartbeat, epoch}`。
- **不跨 realm 暴露**：默认只暴露 `online/offline/busy`；不暴露 pid/cwd/进程/会话列表。
- 跨 realm 的 `mail_budget`：本 realm 精确；对端 `remote-unknown`，除非 peer 显式 `presence=coarse`。
- Presence 不是授权：不能因为“在线”就放行；地址/策略/role 仍然检查。
- Presence 可用 CRDT/缓存：跨 realm 聚合只读缓存允许 LWW/grow-only set；**lease/owner 绝不用 CRDT**。
- 失联判定：连接断 + TTL 过期；Broker 不因 presence 失联自动改 role holder（需 lease 过期/策略）。

### 10.2 Role registry

每个 realm 一个权威 registry；role 记录：

```json
{
  "realm": "win-a",
  "role": "main",
  "holder": "session-0a7a...",
  "lease_id": "lease-0193...",
  "epoch": 7,
  "expires_at": "2026-12-11T04:01:00.000Z",
  "capabilities": ["send", "receive", "claim"],
  "fence": 7,
  "updated_at": "..."
}
```

- **单写者**：同一 `(realm, role)` 同时最多一个有效 lease。
- **Epoch**：单调递增；每次 claim/transfer 成功 +1；旧 epoch 的写/投递被 fence 拒绝。
- **CAS**：`claim(role, session, ttl, expected_epoch)` / `renew(lease_id, epoch)` / `release(lease_id, epoch)` / `transfer(to, expected_epoch)` 全部走原子 CAS。
- **TTL**：默认 60s，renew 20s；宽限 5s；过期后 role 变为 unowned，消息排队到 TTL 或按 handover policy。
- **冲突**：返回 `409 E_ROLE_CONFLICT` + 当前 epoch/holder（脱敏）；**不**用最后写入者获胜，**不**用 CRDT。
- **Handover**：`main` 等关键 role 支持 `handover=pending`（旧 holder 未消费的 role-addressed 消息转给新 holder，受 TTL/数量限制）；默认 `pending` 对 main，`drop` 对临时 role；策略可配。
- **跨 realm**：一个 realm 的 role 不能直接“属于”另一个 realm；只能通过**显式 federation**：
  - `role.grant`：A realm 的 owner/authority 签名，把 `mf://a/role/X` 在限定 topic/期限内路由到 `mf://b/role/Y`；
  - 每个 realm 的 registry 仍是自己的权威；grant 只影响路由，不复制 holder/epoch；
  - `role.revoke` 立即生效；已排队消息按 TTL 过期/回执；
  - 不允许共享 Windows roster/`owner.json`。
- **迁移**：v1 `owner.json` 的 `roleOwners` 只作为**初始 claim 提示**；导入时校验 session 存在且属于本 realm；否则 role unowned，等待显式 claim。
- **API 错误**：`E_ROLE_CONFLICT`、`E_LEASE_EXPIRED`、`E_ROLE_UNKNOWN`、`E_ROLE_FORBIDDEN`、`E_FENCE_STALE`。

### 10.3 角色与会话生命周期

- 会话 rotation/归档：mf-client 在 rotation 前 `role.transfer` 或 `release`；未释放则 lease 到期后 unowned。
- 角色属主不得归档（v1 规则）在 v2 变成：**持有有效 lease 的会话不得归档**，或归档前必须 transfer/release；Broker 拒绝归档持有 lease 的会话（通过 mfctl/session API 检查）。
- 会话离线：lease 在 TTL 后过期；pending 消息按 handover policy；不无限期保留 role 所有权。

---

## 11. 跨平台与跨网络（ADR-003 / ADR-004）

### 11.1 平台矩阵

| 平台 | Broker 形态 | 本地 IPC | 密钥保管 | 存储权限 | 状态 |
|---|---|---|---|---|---|
| Windows 10/11 | 用户级后台进程（P0，Task Scheduler 登录启动）或 Windows Service（P1 评估） | Named Pipe + ACL | DPAPI（用户）/Cert store（服务） | 目录 ACL 仅当前用户 | P1 |
| Linux | systemd user unit | Unix Socket 0700 | 文件 0600 + OS keyring（可选） | 0700/0600 | P1 |
| WSL Ubuntu | systemd user unit（同 Linux） | Unix Socket 0700 | 文件 0600；**不读 Windows DPAPI** | ext4 0700/0600；禁止 `/mnt/c` | P3 |
| macOS | launchd LaunchAgent | Unix Socket 0700 | Keychain | 0700/0600 | P2 |
| iOS/Android | 无 Broker（P1 控制端）；P2 评估 mobile host | HTTPS/QUIC to home Broker | Secure Enclave/StrongBox/Keystore | 加密本地 DB | P1/P2 |

### 11.2 传输抽象

统一接口（伪代码，P0 只定语义）：

```
Transport {
  Dial(peer, policy) -> Conn
  Accept() -> Conn
  Conn.Send(frame) / Recv() -> frame / Close()
  Capabilities { quic, multiplex, migration, zerortt, datagram }
}
```

- 帧：4 字节长度 + JSON（控制/小消息）或二进制（加密正文）；最大 1 MiB；流控 credit。
- 两种传输必须承载**同一套** `hello/envelope/ack/receipt/error`；不允许 QUIC-only 语义。
- 连接：`hello`（realm、版本、能力、nonce、TLK 指纹）→ `hello_ack`（版本、能力、RIK 指纹、策略摘要）→ 认证完成。
- 心跳：QUIC `ping`/WSS `ping`；30s 空闲；90s 判死；重连退避。
- 多路复用：QUIC 多 stream；WSS 用 app-level `stream_id` 交错。
- 背压：每 stream/连接窗口；Broker 队列水位。

### 11.3 QUIC 为主、WSS 为 fallback（owner 决策）

**决策**：QUIC/TLS1.3 为主；WebSocket/TLS 为 fallback；两套实现同一协议；P0 给降级策略。

- QUIC：ALPN `mf/0`；TLS 1.3；0-RTT 仅用于恢复的 `hello` + 幂等 envelope；连接迁移（NAT/移动）；多 stream；UDP 443。
- WSS：ALPN `http/1.1` + `Sec-WebSocket-Protocol: mf.v0`；TCP 443；代理/防火墙友好；app-level 多路复用；ping/pong。
- 降级：
  1. `auto`：先 QUIC，1.5s 超时或 UDP 不可达 → WSS；
  2. 只对**网络类失败**降级；证书/签名/版本失败**不降级**（fail-closed）；
  3. 每 peer 缓存 transport 选择 10 分钟；每 5 分钟探测 QUIC；
  4. 回执/审计记录 `transport=quic|wss`；降级不改变身份/加密强度；
  5. 允许 peer 强制 `wss-only`（企业代理）；不允许 `quic-only` 导致不可达（除非显式）。
- 0-RTT 重放：只对幂等 `hello`/已去重 envelope；role lease 变更不走 0-RTT；服务端可拒绝 0-RTT。
- 端口：UDP/TCP 443（或可配）；同机可用高位端口；不默认开公网入站。

### 11.4 跨网络拓扑

| 拓扑 | 例子 | P0/P1 | 说明 |
|---|---|---|---|
| 同机 WSL vEthernet | Windows ↔ WSL | P3 | WSL 出站到 Windows vEthernet/host gateway；不开公网；不依赖纯 loopback |
| LAN | 两台工作站 | P2 | 直连 QUIC/WSS；mTLS/pin；防火墙只开指定端口 |
| WAN 直连 | 公司外 | P2/P3 | 需要公网/端口映射；不推荐默认；优先 hub/VPN |
| Hub/Relay | 双方 NAT 后、移动 | P2 | 无状态转发；E2E 加密时不可读正文；不持有 RIK |
| 移动 | 4G/5G/Wi-Fi | P1 控制端 | QUIC 迁移 + WSS fallback；内容无关推送 |

### 11.5 时间与重放

- `issued_at` 允许 ±5 分钟偏差；超过 → `E_REPLAY/E_CLOCK`。
- TTL 用接收方单调时钟 + 持久化墙钟；检测到时钟跳变 > 5 分钟 → 告警/拒绝可疑消息。
- 重放缓存：`(realm, key_id, nonce)` 保留 24h；去重表保留 30d；0-RTT 额外限制。
- 审计记录 `skew_ms`；不因时钟偏差静默放宽。

---

## 12. 移动端（ADR-007，owner 决策：完整控制端）

### 12.1 范围

移动端是**完整控制端**，不是只读通知端。P1 至少支持：

| 能力 | 说明 |
|---|---|
| session/task | 查看/搜索/打开会话；发消息；查看任务/作业；中断/审批（受 DSH API 与 policy） |
| mail | 收件箱、会话、搜索、发信、回复、附件引用、回执状态 |
| approval | 高风险动作的批准/拒绝；带上下文与审计 |
| role/lease | 查看 role/lease；claim/renew/release/transfer（CAS；受 policy） |
| push | 内容无关唤醒；点击后拉取；可静音/分级 |
| 离线队列 | 加密本地 outbox/inbox；重连后按序发送；TTL；去重 |
| 密钥/审计 | 设备密钥（Secure Enclave/StrongBox）；生物识别；远程撤销；本地审计 |

### 12.2 架构

- **P1：移动端 = 设备 principal**（`mf://<home-realm>/device/<id>`），不是独立 realm；通过 QUIC/WSS 连 home Broker；不复制 Windows/WSL 凭据；设备密钥独立。
- **P2：移动 host**（可选）= 手机上跑 Broker + DSH 会话，成为独立 realm；只有 owner 明确要求“手机上独立跑 agent”时才做。
- 本地存储：SQLCipher/加密 DB；密钥在 Secure Enclave/StrongBox/Keystore；生物识别解锁；越狱/root 只告警，不作为唯一边界。
- 推送：APNs/FCM，payload 只含 `realm/msg_id/kind/count`，**不含正文/发件人/主题**；点击后经 TLS 拉取；推送 token 按设备撤销。
- 离线：
  - 发信：本地签名 envelope 入加密 outbox；重连发送；Broker 去重；TTL。
  - 收信：本地缓存；已读/未读；不在推送里泄露。
  - role/lease：离线只允许“意图”（intent），重连 CAS 应用；**不允许离线抢占 lease**（防 split-brain）；冲突显式失败。
- 审计：本地操作日志 + Broker 审计；导出/远程擦除。
- 平台：原生 UI + 共享 Rust core（协议/签名/存储）为推荐；iOS/Android 具体平台由 owner 指定（D11 A 的执行参数）。
- **边界**：移动控制端**不是** Broker 三实现之一；三实现基准中的“移动网关”指边缘/服务端 Broker + 推送中继，**不是手机 App**。手机端不跑 Broker（P1）；P2 才评估 mobile host。
- P1 不做：完整离线自治、手机端 Broker/HA、附件下载器、企业 MDM 集成（可后补）。

### 12.3 安全要求

- 设备丢失：远程撤销 device principal + 撤销 push token + 清除本地密钥；Broker 拒绝该设备后续请求。
- 多设备：每设备独立 principal/key；不共享私钥；审计按设备。
- 截屏/通知：默认隐藏正文预览；敏感 message 可标 `no-preview`。
- 中间人：pin 首页 realm RIK；TLS + envelope 双验证；不信任系统代理注入的根证书？企业环境需明确例外。
- 凭据：不在移动端存模型 API key/Windows 凭据；只存设备密钥与会话 token。

---

## 13. WSL 隔离（硬边界）

### 13.1 硬规则（不可协商）

| # | 规则 | 检查/执行 |
|---|---|---|
| W1 | WSL realm **不得**把 maildir/store 放在 `/mnt/c`、`/mnt/d`、`\\wsl$`、SMB/NFS/9p/drvfs | 启动时 `realpath` + `df -T`/mount 检查；命中 `9p/drvfs/cifs/nfs` → 拒绝启动 |
| W2 | WSL **不得**共享 Windows `.session-mailbox`、`owner.json`、`roleOwners` | 路径/配置检查；Broker 不读 Windows 路径；文档/测试负向用例 |
| W3 | WSL **不得**复制/读取 Windows `.credentials.yaml`、DPAPI、TLS 私钥 | 启动扫描/拒绝；权限 0600；审计 |
| W4 | WSL 的 role 与 Windows role **命名空间独立**；默认不 federation | peer record 显式 allow；`wsl-b/role/main` ≠ `win-a/role/main` |
| W5 | WSL Broker 只监听 Unix socket + 出站 peer；不监听公网 | 绑定 `127.0.0.1`/Unix socket；防火墙 |
| W6 | WSL 与 Windows 的 PID/路径/进程信息不跨 realm 使用 | presence 不含 pid/cwd 原始值；只 workspace id |
| W7 | WSL 的备份/导出不得写到 Windows 可写共享 | 备份路径检查；加密；失败关闭 |

### 13.2 网络路径（P3 验证）

- 方案 A（推荐）：Windows Broker 在 **WSL vEthernet 接口地址**（或 `0.0.0.0` + 防火墙仅允许 WSL 子网）监听专用端口（TCP/UDP 7443 可配）；WSL 侧出站到 host gateway（`ip route` 默认网关）或 `host.docker.internal`。**不能只绑定 `127.0.0.1`**：WSL2 的 host gateway 不是 loopback；若 Windows 侧只能 loopback，需在 Windows 上做 loopback→vEthernet 的 portproxy（需安全评估，P3 实测）。
- 方案 B：Windows 主动连 WSL IP `172.22.60.99:<port>`；WSL IP 可能变化，需每次发现；不如 A 稳。
- 方案 C：SSH tunnel/端口转发（临时/调试）；不作为生产默认。
- 要求：QUIC 优先（UDP），WSS fallback（TCP）；mTLS/pin；不共享文件；不开 SMB；不依赖 `localhostForwarding` 作为唯一路径（WSL 版本差异；mirrored networking 可双向 localhost，但不作唯一依赖）。
- 失败模式：WSL 重启 → IP 变/连接断；Broker 出站重连；outbox 在 ext4；不丢。
- 时钟：WSL 与 Windows 共享硬件时钟但有偏差；±5 分钟窗口；记录 skew。

### 13.3 WSL 生命周期

- systemd user unit `mf-broker.service`；`WantedBy=default.target`；`Restart=on-failure`；`UMask=0077`。
- WSL 关闭/重启：outbox/inbox 持久化；启动后重连；peer 状态 `offline`；不自动清队列。
- 升级：schema migration + 回滚；先备份。
- 资源：WSL 内存/磁盘独立配额；Broker 队列上限；不影响 Windows 生产 DSH。

### 13.4 威胁与残余

- **同宿主同用户**：Windows 用户可通过 `\\wsl$` 读 WSL 文件（若启用）；WSL 可通过 `/mnt/c` 读 Windows 用户文件。这是**逻辑隔离**，不是对抗同用户/管理员。缓解：E2E 加密（P1）、限制 `\\wsl$`、审计、敏感消息不落明文。
- **/mnt/c 777 元数据**：drvfs 可能显示 777/000，POSIX 权限不可靠；W1 直接禁止。
- **跨 realm 混淆**：地址必须带 realm；UI 明确显示 realm；禁止“同名 role 自动合并”。
- **WSL 被攻陷**：攻击者可读 WSL realm 的明文/密钥；不能伪造 Windows realm（RIK 不同、peer policy）；可发合法 WSL 消息 → 审计/配额/allowlist 限制。
- **Windows 被攻陷**：同理；可读 Windows realm；不能伪造 WSL（除非拿到 WSL RIK）。
- **共同宿主**：物理/管理员级攻击可读两个 realm；文档如实列为残余风险。

### 13.5 初始 peering 建议（D10 已定 A；本示例即冻结输入）

```
win-a  ↔  wsl-b
  direction: both
  allow.from: [win-a/role/main, wsl-b/role/ops]
  allow.to:   [wsl-b/role/ops, win-a/role/main]
  topics: [task, info, ack, receipt, blocker]
  attachments: false
  wake: deny
  presence: coarse
  quota: 60 msgs/min, 100 MiB queued
```

- 不共享 `main`；如果 owner 希望 Windows 主库与 WSL 主库互通，用**显式 role federation**（§10.2），而不是把两个 `main` 合并。
- 第一版只允许点对点文本；附件/大 payload 后开。

---

## 14. 安全与威胁模型（摘要；全文见 STRIDE 分册）

### 14.1 资产

消息正文/元数据、realm/session 私钥、role lease、presence、审计日志、可用性/配额、模型凭据（**不在本系统内**，但必须防止被邮件诱导泄露）。

### 14.2 信任边界与假设

- OS 用户边界是本地隔离的底线；同用户进程可读彼此文件（残余）。
- 网络完全不可信；对端 realm 可能被攻陷；relay 可能恶意/被控。
- 宿主管理员/root 可读一切；本设计不承诺对抗宿主 root。
- 模型/agent 可能被邮件内容诱导；邮件是 untrusted input。

### 14.3 重点威胁（任务要求的 7 类 + 扩展）

| 类别 | 代表威胁 | 主要缓解 | 验证 |
|---|---|---|---|
| 伪造 | 伪造 `from_session`/role；伪造回执；broker 冒充 | Ed25519 链（SAK→RIK→pin）；回执签名；mTLS 通道；地址/证书绑定 | 负向：改字段/换 key/自签 RIK/伪造 receipt |
| 重放 | 重放旧 envelope/0-RTT/回执 | `nonce`+时间窗+重放缓存+`msg_id` 去重；0-RTT 仅幂等 | 重放同一 envelope 10 次，只消费一次 |
| 越权 | 低权 session 发 role/跨 realm；本地 token 盗用 | session token + peer credential；role policy；peer allowlist；最小能力 | 低权 session 调 role.claim/跨 realm send → 拒绝 |
| 跨 realm 混用 | 同名 role/session 误投；`/mnt/c` 共享；Windows roster 被 WSL 使用 | realm 地址命名空间；默认 deny；WSL 硬规则；禁止共享 roster | 构造同名 `main`，断言不串池 |
| 离线队列 | 队列被读/篡改/塞满；过期消息重放；队列泄密 | 加密 at-rest（P1）；TTL；配额；签名；dead-letter 审计 | 磁盘读取/洪水/过期重放 |
| 密钥 | 私钥泄露/轮换失败/撤销不及时 | OS keystore/0600；RIK/SAK 轮换；重叠/撤销；审计；恢复码离线 | 轮换/撤销/旧钥拒绝 |
| 777 文件 | maildir/备份/导出 world-writable | 启动权限检查；0700/0600/ACL；拒绝 777；备份加密 | 设置 777 → 启动失败/告警 |
| WSL 共享 | `/mnt/c`、`\\wsl$`、共享凭据/role | §13 硬规则；路径检查；独立 RIK；显式 peer | 负向配置全部拒绝 |
| Prompt injection | 邮件正文诱导 agent 执行危险动作 | 信任级标签；不自动执行；危险动作人工批准；正文隔离 | 红队邮件含指令 → 不执行/需批准 |
| DoS | 洪水/大消息/唤醒风暴/重连风暴 | 配额/大小上限/预算/退避/公平队列 | 压测/混沌 |
| 供应链 | 三实现依赖/构建被投毒 | 锁版本/校验和/SBOM/签名发布/最小依赖 | 构建审计 |

### 14.4 密钥与权限矩阵

| 对象 | Windows | Linux/WSL | macOS | 移动 |
|---|---|---|---|---|
| RIK 私钥 | DPAPI/Cert store（用户） | 0600 文件 + keyring | Keychain | Secure Enclave/StrongBox |
| SAK 私钥 | DPAPI per session（P0 可 Broker 代持） | 0600 per session（P0 可 Broker 代持） | Keychain | 设备密钥派生 |
| TLK/mTLS | Cert store | 0600 | Keychain | Keystore |
| store | ACL 当前用户 | 0700/0600 | 0700/0600 | 加密 DB |
| 日志 | 不含密钥/正文 | 同左 | 同左 | 同左 |
| 备份 | 加密 + ACL | 加密 + 0600 | 加密 | 加密 |

### 14.5 权限检查（必须）

- 启动：store 路径不是 world-writable（POSIX `mode & 0o077 == 0`；Windows ACL 无 Everyone/Users 写）；否则拒绝启动（可 `--allow-insecure` 仅开发，需显式）。
- 运行：每次写入前检查父目录权限未变；发现放宽 → 告警/停止写入。
- 备份/导出：同权限要求；不得写到 `/mnt/c` 或共享目录。
- 记录：审计记录权限检查结果（不含敏感路径）。

### 14.6 邮件内容与 agent 安全

- 邮件正文是**不可信输入**，不得作为系统指令/工具参数直接执行。
- 客户端展示来源 realm/principal/trust 级；`legacy`/`peer-attested` 明确标识。
- 高风险动作（删文件、改生产、推送、安装、凭据操作）必须人工批准；邮件不能自带“批准”。
- 正文中的链接/附件不自动打开；附件校验 sha256；不执行。
- 跨 realm 消息默认不唤醒；即使唤醒，agent 也应先读信任级再行动。
- 防泄露：邮件正文不写入系统提示的“指令区”；日志默认不记正文；错误信息脱敏。

### 14.7 审计

- 追加写 + 哈希链（每条含前一条 hash）；每日 checkpoint 签名；保留 180d（可配）。
- 记录：msg_id、from/to realm、principal、topic、大小、transport、状态、错误码、时间、peer、role epoch；**不记录正文/密钥**。
- 导出：`mfctl audit export --from --to --realm`；加密；manifest；可校验链。
- 防篡改：同用户可改文件，但哈希链 + 外部 checkpoint（可选）可发现；不是对抗 root。

### 14.8 残余风险（必须让 owner 知情）

1. 同一 OS 用户可读同 realm 其他会话的 token/密钥文件；realm 内是协作边界。
2. 同一物理宿主的管理员可读 Windows/WSL 两个 realm 的明文；逻辑隔离不等于加密隔离。
3. WSL `\\wsl$` 若启用，Windows 用户可读 WSL 文件；建议关闭/限制，敏感内容用 E2E（P1）。
4. Broker 是 TCB；Broker 被攻陷可读本 realm 明文、伪造本 realm 消息（除非 P1 每会话密钥/硬件隔离）。
5. 移动端 root/越狱设备上的密钥可能被提取；设备证明不是绝对。
6. 三实现带来 3 倍攻击面/维护面；conformance 降低行为差异，但不能消除实现漏洞。
7. 0-RTT 重放虽被去重抑制，仍可能造成重复网络流量/日志噪音。
8. v1 legacy 消息无签名，导入后不能证明来源；只限本 realm、标记 legacy。

---

## 15. v1 → v2 迁移（摘要；全文见迁移分册）

### 15.1 映射

| v1 对象 | v2 对象 | 规则 |
|---|---|---|
| `to-<role>.jsonl` | realm inbox（role） | 逐行导入；补 `origin_realm`、`trust=legacy`；按 `roleOwners` 提示 claim |
| `direct/<sessionId>.jsonl` | realm inbox（session） | 逐行导入；session 不存在 → 保留为 orphan，不静默丢 |
| `to-<role>.archive-*.jsonl` | 归档区 | 只读导入/索引；不参与投递 |
| `owner.json` `main/split/...` | realm membership + role 初始 claim | 仅本 realm；不跨 realm；不共享 |
| `roleOwners` | role lease 初始 holder（epoch=1） | 校验 session 存在；否则 unowned |
| `.presence/*` | 丢弃（运行时重建） | 不迁移 pid/cwd；只保留 agent/workspace 映射（可选） |
| `.claims/*` | dedup/receipt 初始状态 | 已 `consumed/failed` 的映射为终态；未结算的按未投递处理 |
| `.cursor.*` | consumer offset | 迁移时保持“已投递前缀”语义；与 history 同批 |
| `.ledger/*` | audit 导入 | 只读归档；不作为授权 |
| `reply-to` | `reply_to` | 同 conversation；跨 realm 需 policy |
| `from_session` | `from.realm + from.id` | 导入时补 realm；legacy 无签名 |
| 无 `to_session` 的 role 信 | role 地址 | 按导入时 role holder/owner 提示解析；无法解析 → orphan |

### 15.2 双跑（Dual-run）

- **单写者**：迁移期 v1 inbox 只由 **Bridge** 写；v1 插件停止写/或只读；v2 Broker 不直接写 v1 文件。
- **影子导入**：先只读导入 v1 → v2（不投递），核对数量/哈希/映射；再开双向。
- **双跑窗口**：建议 14 天（可配），覆盖工作日/周末；指标：丢信=0、重复消费=0、回执一致、role 冲突=0。
- **循环防护**：Bridge 给转换消息加 `bridge_id`/`origin`；v2→v1/v1→v2 不二次转换；用 msg id 映射表。
- **唤醒**：双跑期只允许一侧唤醒；避免双唤醒；回执标注来源。
- **切换**：冻结 v1 写 → 排空 → 快照 → 导入增量 → 校验 → 切客户端 → v1 只读 N 天。
- **回滚**：停 v2 投递 → 导出未消费 v2 消息 → Bridge 转回 v1（保留原 id/映射）→ 恢复 cursor → 重启 v1 → 校验；回滚演练必须先做。

### 15.3 不兼容点（明确告知）

- v1 无签名/无 realm；v2 默认要求签名与 realm 地址。
- v1 `owner.json` 不是 v2 授权源；v2 用 membership + lease。
- v1 `to_session` 无 realm 语义；v2 本地简写不跨 realm。
- v1 的 `.presence`/pid 判活不适用于跨 realm。
- v1 的 `mail_send` 返回四态与 v2 的 `accepted/delivered/consumed` 不同；客户端需适配/兼容层。
- v1 的 Web Tab `/session-mail/mailbox` 是只读本机；v2 UI 需 realm 选择/权限。

---

## 16. 测试矩阵（摘要；全文见测试分册）

### 16.1 层级

- L0 静态：schema/错误码/字段/地址/签名向量。
- L1 单实现：手握手、签名、去重、回执、role CAS、崩溃恢复。
- L2 三实现互操作：Rust/Go/Node 全排列 × QUIC/WSS。
- L3 端到端：Windows/WSL/Linux/macOS/移动客户端。
- L4 混沌/安全：断网、重连、重复、重放、时钟、磁盘满、kill -9、权限 777、WSL `/mnt/c`。
- L5 迁移：影子/双跑/切换/回滚。
- L6 性能/soak：三实现基准、队列、内存、连接数。

### 16.2 必测场景（节选）

| ID | 场景 | 期望 |
|---|---|---|
| T-A1 | 本地 realm send/drain | 收件人收到；回执 accepted/delivered/consumed |
| T-A2 | 离线队列 | 对端离线时 queued；上线后投递；不丢 |
| T-A3 | 重复发送/重试 | 只消费一次；重复回执一致 |
| T-B1 | 跨 realm 未 peering | `E_REALM_DENIED`；无队列、无泄漏 |
| T-B2 | 跨 realm allowlist | 允许的 principal/topic 通过；其他拒绝 |
| T-B3 | QUIC 主 / WSS fallback | UDP 封 → WSS；身份/签名不变 |
| T-B4 | NAT/IP 变化/重连 | 连接迁移/重连；队列续传 |
| T-C1 | 伪造 from/role | 验签失败；拒绝；审计 |
| T-C2 | 重放 envelope/0-RTT | 去重；只消费一次 |
| T-C3 | 777/错误权限 | 启动失败/告警；不写 |
| T-C4 | WSL `/mnt/c`/共享 | 拒绝启动/拒绝 peer；不读 Windows 凭据 |
| T-D1 | role claim 冲突 | 一个成功；另一个 `E_ROLE_CONFLICT`；epoch 单调 |
| T-D2 | role 过期/交接 | 旧 holder 被 fence；pending 消息按策略 |
| T-E1 | 三实现 L0 向量 | canonical/签名/地址/错误码一致 |
| T-E2 | 三实现握手 | 版本/能力/ALPN/证书/RIK 全组合 |
| T-E7 | 三实现互操作 | Rust↔Go↔Node 全排列 × QUIC/WSS |
| T-E6 | 三实现崩溃恢复 | kill -9 后不丢已接受、不重复消费 |
| T-F1 | v1 影子导入 | 计数/哈希/manifest 一致；无投递 |
| T-F2 | 双跑/切换/回滚 | 丢信=0、重复消费=0；可回滚 |
| T-G1 | 移动离线/推送 | 内容无关；重连去重；role intent CAS |
| T-H1 | 性能/soak | 达 profile 目标；无泄漏/队列失控 |
| T-L1 | 三实现基准矩阵 | 按 ADR-002 §6；分位/方差/资源；每环境推荐有数据；不预设赢家 |

### 16.3 通过判据

- 三实现 C0–C5 全绿；C6/C7 按 profile。
- 安全负向用例 100% 拒绝/隔离，无“静默通过”。
- 迁移演练：丢信=0、重复消费=0、回滚成功。
- 性能：三实现达到各自 profile 目标（P1 实测后冻结）；无内存/队列无界增长。
- 所有结论有证据路径/命令/exit code；不接受“看起来正常”。

---

## 17. 实施阶段与工作量（估算，非承诺）

| 阶段 | 内容 | 出口判据 | 估算（人周，假设 3–4 人） |
|---|---|---|---|
| **P0（本单）** | 设计/ADR/威胁/协议/迁移/测试矩阵/基准矩阵 | owner D1–D18 全 A；P0 冻结 | 已冻结（docs-only） |
| **P1 协议基线 + conformance + 三实现骨架 + 基准 harness** | normative spec、向量、黑盒 harness；Rust/Go/Node 最小 Broker（C0–C3）；本地 realm；Windows 客户端；`bench/` 首版（Linux） | 三实现 L1/L2 绿；本地 send/drain/回执；基准报告 v0（Linux native） | 10–14 |
| **P2 本地 realm 完整 + v1 Bridge/双跑 + 基准（Windows/WSL/桌面）** | 本地 role/presence/audit；Bridge 影子导入；双跑单写者；rollback 演练；Windows/WSL/桌面基准复跑 | 双跑 14 天指标达标；回滚成功；桌面/服务端基准报告 | 7–9 |
| **P3 跨 realm（WSL 首批）+ role federation + 跨 realm 基准** | WSL Broker（systemd/ext4）；QUIC/WSS peering；allowlist；role grant；E2E 评估；跨 realm 负载/重连基准 | Windows↔WSL 跨 realm 通过；WSL 隔离负向全拒；跨 realm 基准报告 | 7–9 |
| **P4 切换 + 硬化 + 资源上限冻结** | v1→v2 切换窗口；密钥轮换/撤销；审计导出；权限/混沌；按基准冻结每环境默认实现/资源上限 | 生产切换成功；回滚可用；安全门禁；资源上限经 owner 批准 | 4–6 |
| **P5 移动控制端 + 扩展** | 移动 P1 完整控制端（iOS/Android 单平台先行）；推送/离线/审批/role；移动网关基准；可选 hub/HA | 移动端全功能验收；离线/推送/撤销；移动网关推荐 | 9–13 |
| **合计** | | | **37–51 人周**（不含移动双平台并行/硬件采购） |

> 估算是**范围/依赖**，不是日历承诺；三实现使 P1 成本约 3 倍于单实现，基准 harness 另计。关键路径 = 协议冻结 + conformance + 基准报告；移动端依赖 P1 协议与设备密钥方案。若 owner 要求三实现同时首发，P1 需要 3 条并行线 + 1 名协议 owner + 1 名基准 owner。

### 17.1 阶段门禁（no-go）

- 协议/向量未冻结 → 不进入三实现并行。
- conformance L2 未绿 → 不宣布任一实现“可用”。
- 基准报告未出/未评审 → 不冻结每环境默认实现与资源上限（D2/D18）。
- WSL 隔离负向未全拒 → 不接 WSL peering。
- 双跑指标不达标 → 不切换。
- 权限/密钥审计未过 → 不上生产。
- 基准中关闭 TLS/签名（非 lab 标注）→ 数据无效。

### 17.2 依赖与资源

- 3–4 名工程师（协议/Go/Rust/Node/移动）；1 名安全评审；1 名 SRE（Windows/WSL 服务）。
- 测试环境：Windows + WSL Ubuntu + Linux + macOS + 至少一台移动设备/模拟器；网络模拟（丢包/延迟/UDP 封）。
- 基准环境：固定硬件/内核/容器配额；Linux native + WSL + Windows；同 TLS/签名参数；脚本/原始数据/报告可复跑（ADR-002 §6）。
- 无新增生产依赖；不安装到生产直到 owner GO。
- 与现有 v1/DSh 版本的兼容：P1 先只读/旁路，不动 3080 现有 mailbox。

---

## 18. 决策状态（owner D1–D18 全 A；P0 冻结）

> **2026-12-11 owner 决策**（mail `20261211-145228-d2d9e43c`）：**D1–D18 全部选 A**。P0 方向性决策冻结；本表与 `docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md` 是 **P1 的输入基线**。后续任何偏离 A 的选择都必须作为**新决策**由 owner 明示，并同步更新 ADR / 输入冻结表 / commit。

### 18.0 owner 前置决策 O1–O6（已生效）

| # | 决策 | 落入 |
|---|---|---|
| O1 | 三实现 Rust/Go/Node，协议/行为一致；conformance suite；不以 Node 单实现定协议 | §6.3–6.6、ADR-002 |
| O2 | QUIC/TLS1.3 主，WSS/TLS fallback；两套 transport 抽象 + 降级 | §11.2–11.3、ADR-003 |
| O3 | Ed25519 envelope 端到端权威；mTLS 仅传输层；双密钥/签名链 | §8.2、§14.4、ADR-004 |
| O4 | 每 realm 权威 registry + lease/epoch/CAS；CRDT 只用于 presence/缓存；跨 realm 显式 federation；不共享 Windows roster | §10.2、ADR-005 |
| O5 | 移动端完整控制端（session/task、mail、approval、role/lease、push、离线队列、密钥/审计），不是只读通知 | §12、ADR-007 |
| O6 | 三实现必须做同条件性能/资源对比；基准矩阵/方法/交付；每环境推荐，不预设赢家；移动控制端≠Broker 实现 | §6.6、§17、ADR-002 §6 |

### 18.1 D1–D18：全 A（冻结输入）

| # | 决策 | 采纳 | 生效含义（P1 必须遵守） | 落入 |
|---|---|---|---|---|
| D1 | Realm 粒度 | **A** | 每个 DSH home/OS 实例一个 realm；P1 Windows 先 `win-a` 单 realm；WSL 为独立 `wsl-b`；不启用“一个进程加入多个 realm” | ADR-001 |
| D2 | 默认部署实现（按环境） | **A** | 基准报告后按环境推荐 + owner 拍板；**现在不预设 Go/Rust/Node 赢家**；P1 基准报告是出口 | ADR-002 |
| D3 | Conformance harness 语言 | **A** | 独立 Go/Python CLI（黑盒，不依赖任一 Broker 实现）；不得用 Node 实现自测定义协议 | ADR-002 |
| D4 | 密钥保管 P0 | **A** | OS keystore/DPAPI/0600；无口令；恢复=重新入网；P0 可 Broker 代持 SAK | ADR-004 |
| D5 | E2E 正文加密 | **A** | P1 可选；默认 TLS + at-rest ACL；P1 不把 E2E 作为强制出口，但保留 capability/设计钩子 | ADR-004/006 |
| D6 | 跨 realm 唤醒默认 | **A** | 默认 deny（只投递，不开回合）；P1 不做跨 realm 唤醒 | ADR-006 |
| D7 | Role lease TTL | **A** | 默认 60s TTL / 20s renew / 5s grace；可配但不得把 300s 设为默认 | ADR-005 |
| D8 | 跨 realm role federation | **A** | 显式 grant + 期限 + topic allowlist；不共享 Windows roster；实现落 P3 | ADR-005 |
| D9 | v1 双跑窗口 | **A** | 14 天双跑 + 1 次切换窗口；落 P2/P4 | 迁移分册 |
| D10 | WSL 首批 peering | **A** | 仅 `win-a/role/main` ↔ `wsl-b/role/ops` 的文本/task；wake deny；落 P3 | §13.5 |
| D11 | 移动平台顺序 | **A** | 单平台先行（Android 或 iOS，owner 指定）；不双平台并行；落 P5 | ADR-007 |
| D12 | 移动 host（手机跑 Broker） | **A** | P2 评估；P1 不做手机 Broker/host；移动端只做控制端 | ADR-007 |
| D13 | 附件策略 | **A** | 只允许引用（URI+sha256+size），不内联；≤8 项；P1 协议支持 | ADR-006/Protocol |
| D14 | 保留期 | **A** | 消息 30d、回执 90d、审计 180d；P1 落默认配置 | ADR-006 |
| D15 | Broker HA | **A** | P0 单 Broker/realm，重启安全；不做 Raft/quorum；P5 再评估 | ADR-002/005 |
| D16 | v1 legacy 消息跨 realm | **A** | 不跨 realm；legacy 只本地；P1/P2 迁移严格限制 | 迁移分册/Protocol |
| D17 | 1MB 大消息生产上限 | **A** | 默认 64KiB；1MB 仅 lab/opt-in；P1 基准可测 1MB，但不改生产默认 | ADR-002/Protocol |
| D18 | 基准报告验收/资源上限冻结 | **A** | P1 报告 + owner 评审后才冻结默认实现/资源上限；未出报告不冻结 | ADR-002 |

### 18.2 冻结后的执行口径

- **方向性开放决策 = 0**：D1–D18 全部 A；O1–O6 已生效；不再等待 owner 方向性裁定。
- **可授权技术细化**：D3（Go/Python 二选一）、D7（配置范围）、D13（引用字段细节）、D18（报告格式/阈值呈现）可在 A 的边界内由 P1 技术执行细化；**不得改变 A 的结论**。
- **新增/变更**：任何偏离 A 的选择 = 新决策，须 owner 明示；更新对应 ADR + P1 输入冻结表 + commit；ADR 状态变更须留痕。
- **P1 输入**：`docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`（决策表 + 入口/出口门禁 + 变更控制）。
- **ADR 状态**：ADR-001..007 全部转 **Accepted**（2026-12-11）。

---

## 19. 风险与未决

| # | 风险 | 影响 | 缓解 |
|---|---|---|---|
| R1 | 三实现行为漂移 | 互通失败/安全差异 | normative spec + conformance L2 + 差分测试 + 锁步发布 |
| R2 | 三实现成本 3× | 进度/维护 | Core Profile 最小集；可选能力分级；先 Node 参考、Go/Rust 跟进（但协议不偏 Node） |
| R3 | WSL 网络路径不稳 | 首批跨 realm 失败 | 方案 A/B 备选；WSS fallback；不依赖 localhostForwarding |
| R4 | v1 迁移丢信/重复 | 生产事故 | 影子导入 + 单写者 + manifest + 双跑指标 + 回滚演练 |
| R5 | 同用户/宿主隔离不足 | 泄密 | 如实告知；E2E（P1）；限制 `\\wsl$`；最小权限 |
| R6 | Role lease 单点 | 协调线中断 | TTL/交接策略；Broker 重启恢复；监控 |
| R7 | 移动端范围膨胀 | 延期 | P1 明确“控制端”边界；host 放 P2；单平台先行 |
| R8 | 0-RTT 重放/降级攻击 | 重复/绕过 | 仅幂等；不降身份；审计；测试 |
| R9 | Prompt injection | 越权动作 | 信任级 + 人工批准 + 不自动执行；红队 |
| R10 | 供应链 | 后门 | 锁版本/SBOM/签名/最小依赖 |

**未决技术点**（不阻塞 P0，P1 前定）：

- Conformance harness 的具体语言/运行方式（D3）。
- 三实现的 SQLite 依赖选择（纯 Go/Rust/Node native）与跨平台构建。
- WSL 网络路径的实测（方案 A/B）。
- E2E 加密的算法套件（X25519+HKP/ChaCha20-Poly1305）与密钥发现。
- 移动端共享 core 的 FFI/构建链。
- 审计 checkpoint 的外部锚（是否接 Git/对象存储）。

**未核实项（本单未实测，禁止当事实引用）**：

- WSL ↔ Windows 网络路径（方案 A/B）未做端到端实测；文中是设计/推荐，不是已验证。
- Node 的 QUIC 库选型/成熟度未验证；Node 必须补齐 QUIC 的要求是目标，不是现状。
- 三实现性能/资源数字全部未测；文中只给矩阵/方法，不给结论。
- 移动端 DSH API 对 session/task 中断、approval、role 管理的实际能力未逐项核对；P1 需以宿主 API 为准。
- 本机 `\\wsl$`/drvfs/`/mnt/c` 的当前行为未在本次设计中重新测量；WSL 隔离按设计规则与既有证据。
- 三实现 37–51 人周是范围估算，未做产能校准。
- v1 信箱的精确消息数/角色数未用于本设计结论；需要时另行按判据模板统计。

---

## 20. 附录

### 20.1 术语

| 术语 | 含义 |
|---|---|
| Realm | 信任/密钥/角色/存储的管理域 |
| RIK | Realm Identity Key（Ed25519 根） |
| SAK | Session/Agent Key（Ed25519，签 envelope） |
| TLK | Transport Link Key（mTLS/通道密钥，仅传输） |
| Envelope | 签名消息信封 |
| Ack | 逐跳传输确认（非端到端） |
| Receipt | 端到端状态回执（accepted/delivered/consumed/failed/expired/rejected） |
| Lease | role 的有期限持有权，带 epoch/fence |
| Peering | 两个 realm 的显式互信配置 |
| Legacy | 从 v1 导入、无签名的消息 |
| Conformance | 语言中立的黑盒合规测试 |

### 20.2 参考锚点

- v1 协议：`docs/计划/双会话信箱协议-PROTOCOL.md`（§2.1/§3.6/§3.8/§3.9/§3.10/§3.13/§6）。
- v1 插件：`C:\Users\USER\source\repos\dsh-custom-plugins\dsh-session-mail\README.md`（Security/部署约束/Known limitations）、`SECURITY.md`、`docs/design-2026-09-18-cross-process-delivery.md:61`。
- WSL 回执：mail `20261211-092031-9ff35fdd`（原生 DSH 成功）、`20261211-113307-17e1ea90`（profile/插件只读检查）、`20261211-102055-fe212205`（loopback 登录）。
- owner 决策：mail `20261211-120145-c6b26212`。
- 规范参考：RFC 8032（Ed25519）、RFC 8446（TLS 1.3）、RFC 9000（QUIC）、RFC 6455（WebSocket）、RFC 8785（JCS）、RFC 9562（UUIDv7）、RFC 8410（X.509 Ed25519）。

### 20.3 文档自检清单

- [x] 目标/非目标
- [x] Realm/Broker/地址/消息模型/投递语义/presence/role
- [x] 跨平台/跨网络/移动端/WSL 隔离
- [x] ADR-001..007
- [x] STRIDE 威胁模型（7 类必测）
- [x] Protocol v0（envelope/ack/dedup/federation/错误码）
- [x] v1→v2 迁移/双跑/切换/回滚
- [x] 测试矩阵（Windows/Linux/WSL/macOS/mobile；断网/重连/重复/角色冲突）
- [x] 开放决策 D1–D18 全 A（owner 2026-12-11）+ P1 输入冻结表
- [x] 三实现/conformance/QUIC 主/WSS 备/Ed25519 链/role CAS/移动全控制端（owner 5 项 + 基准 1 项）

---

> **本档结束**。owner 已定 D1–D18 全 A；P1 按 §17 + `Mail-Fabric-v2-P1-输入冻结-20261211.md` 启动：先冻结 Protocol v0 / 建 conformance + bench harness，再开三实现并行。任何偏离 A 的选择走新决策 + ADR 修订。
