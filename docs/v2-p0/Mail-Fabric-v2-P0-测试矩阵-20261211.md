# DSH Mail Fabric v2 — P0 测试矩阵

- **状态**：P0 草案；P1 起逐项落自动化。
- **日期**：2026-12-11
- **范围**：Windows / Ubuntu Linux / WSL / macOS / 移动端；本地/跨 realm/传输/安全/role/迁移/三实现 conformance/基准/混沌。
- **原则**：真实进程/真实网络/真实回执；不接受“exit 0 但断言跳过”；每个结论带命令/证据/时间；负向用例必须能失败。
- **关联**：主设计 §16；ADR-002（conformance/benchmark）、ADR-003（传输）、ADR-004（身份）、ADR-005（role）、ADR-006（投递）；迁移分册。
- **只读声明**：只新增文档；不写实现、不安装、不改 mailbox、不 push。

---

## 1. 层级与门禁

| 层 | 内容 | 通过判据 | 证据 |
|---|---|---|---|
| L0 | 静态：schema/字段/错误码/地址/签名向量 | 三实现规范产物一致；向量全过 | JUnit + vector manifest |
| L1 | 单实现黑盒 | 握手/签名/去重/回执/role/恢复全过 | transcript + 指标 |
| L2 | 三实现互操作 | Rust↔Go↔Node 全排列 × QUIC/WSS | interop matrix |
| L3 | 端到端 | Windows/WSL/Linux/macOS/移动客户端 | E2E transcript |
| L4 | 安全负向 | 每个威胁至少一个拒绝/隔离用例 | 负向证据 |
| L5 | 混沌/持久性 | 不丢已接受、不重复消费、可恢复 | kill -9/断网/磁盘满 |
| L6 | 迁移/切换/回滚 | 丢信=0、重复=0、可回滚 | manifest + 对账 |
| L7 | 性能/资源基准 | 按 ADR-002 §6 矩阵；分位/方差/资源 | 原始数据 + 报告 |

**总门禁**：

- L0/L1/L2 全绿才允许发布任一实现；
- L4 任一负向失败 → 阻断；
- L5 出现“丢已接受消息/重复消费/跨 realm 泄漏” → 阻断；
- L6 演练未过 → 不切换；
- L7 报告未评审 → 不冻结默认实现/资源上限。

---

## 2. 平台矩阵

| 平台 | 版本/形态 | Broker | 客户端 | 优先级 |
|---|---|---|---|---|
| Windows 10/11 | 3080 生产同级；用户级后台/服务 | Go/Rust/Node | DSH 插件/Web | P0/P1 |
| Ubuntu 24.04 | 原生/容器 | Go/Rust/Node | DSH 插件 | P1 |
| WSL Ubuntu 24.04 | `~/.dsh-wsl`、ext4、systemd | Go/Rust（Node 可选） | DSH 插件 | P3 |
| macOS | 最新两个大版本 | Go/Rust/Node | DSH 插件 | P2 |
| Android | P1 控制端 | 无 | 移动 App | P1/P2 |
| iOS | P1 控制端 | 无 | 移动 App | P1/P2 |

**环境控制**：同硬件/内核/容器配额；固定版本；网络模拟（loopback/1ms/10ms、丢包 0/0.1%/1%、UDP 封）；时钟偏差模拟。

---

## 3. A. 本地 Realm（单机）

| ID | 场景 | 步骤 | 期望 |
|---|---|---|---|
| T-A1 | 本地 send/drain | session A → `role:main`/`session:B`；drain | 收到；accepted→delivered→consumed；无重复 |
| T-A2 | 离线队列 | B 离线；A 发 N 条；B 上线 | 全部投递；顺序按 seq；不丢 |
| T-A3 | 重复/重试 | 同一消息重复投递 10 次 | 只消费一次；重复回执一致 |
| T-A4 | 唤醒/注入 | 目标 idle/running/预算耗尽 | 回执带 `woke`/`injectReason`；不误报 |
| T-A5 | 回执分层 | accepted/delivered/consumed/failed | 状态可区分；回执签名 |
| T-A6 | 本地 role | claim/renew/release/transfer | 单写者；epoch 单调；冲突 409 |
| T-A7 | presence | 心跳/TTL/断连/kill | 8s 内 offline；不误判 |
| T-A8 | 本地 IPC 认证 | 无 token/错 token/其他用户 | 拒绝；审计 |
| T-A9 | 审计 | 发送/拒绝/role/回执 | 哈希链；无正文/密钥 |
| T-A10 | Web/UI 只读 | 本地 mailbox 页 | 无越权；realm 显示正确 |

---

## 4. B. 跨 Realm / Federation

| ID | 场景 | 步骤 | 期望 |
|---|---|---|---|
| T-B1 | 未 peering | A→B 发送 | `E_REALM_DENIED`；无队列/无泄漏 |
| T-B2 | allowlist | 允许/不允许 principal/topic | 允许通过；其他 `E_POLICY` |
| T-B3 | 跨 realm 唤醒 | `wake=deny/allow` | 默认只投递 `woke=false`；允许时受预算 |
| T-B4 | presence | 跨 realm 查询 | 仅 coarse；无 cwd/pid/session 列表 |
| T-B5 | role grant | A `main`→B `ops` grant | 路由生效；B registry 自主；审计 |
| T-B6 | grant revoke | 撤销后发送 | 立即拒绝/`revoked`；队列按 TTL |
| T-B7 | QUIC/WSS | UDP 正常/封 | QUIC 成功；封则 WSS；身份不变 |
| T-B8 | WSL 网络 | Windows↔WSL 出站/重连 | 连接建立；IP 变化重连；不丢 |
| T-B9 | 配额 | 超 msgs/min/bytes | `E_RATE_LIMIT`/`E_QUOTA`；不静默丢 |
| T-B10 | 环路/relay | 构造 3 跳/回环 | `E_LOOP`；不无限转发 |

---

## 5. C. 安全（正/负向）

| ID | 场景 | 步骤 | 期望 |
|---|---|---|---|
| T-C1 | 伪造/篡改 | 改 from/to/body/sig/key/cert/subject；自签 RIK；伪造 receipt | `E_SIGNATURE`/`E_KEY_*`；不投递；审计 |
| T-C2 | 重放 | 同 envelope/0-RTT/receipt 重放 N 次 | 只消费一次；`E_REPLAY`/`duplicate`；审计 |
| T-C3 | 777/权限 | store 0777/Windows Everyone 写；启动/运行 | 拒绝启动/停止写入/告警；不写 |
| T-C4 | WSL 共享 | store 指向 `/mnt/c`、共享 `owner.json`、复制凭据 | 拒绝启动/拒绝读取；告警；不泄露 |
| T-C5 | 审计防篡改 | 删/改 ledger/audit | 哈希链/checkpoint 可发现；导出失败 |
| T-C6 | E2E/Relay | Relay 读正文（P1 E2E） | 正文不可读；元数据最小 |
| T-C7 | 日志/备份 | 扫描日志/备份/crash dump | 无密钥/正文；备份加密/0600 |
| T-C8 | 地址模糊 | `..`/斜杠/NUL/超长/大小写/NFC/编码 | fail-closed；无路径穿越 |
| T-C9 | token 盗用 | 同用户进程读 token 冒充 | peer credential/短 TTL/二次确认；审计 |
| T-C10 | admin 暴露 | 远程访问 mfctl/admin port | 拒绝；只本地/loopback |
| T-C11 | 算法/降级 | `alg=none`、换算法、TLS 降级、0-RTT 重放 | 拒绝；不降级安全；`E_VERSION/E_SIGNATURE` |
| T-C12 | 密钥轮换/撤销 | RIK/SAK/TLK 轮换、旧钥、撤销 | 旧消息可验；新消息新钥；撤销拒绝 |
| T-C13 | 跨 realm 混用 | 同名 `main`/session 在 A/B | 不串池；地址 realm 正确 |
| T-C14 | DoS | 洪水/大消息/唤醒风暴/重连风暴 | 配额/退避/预算；不崩溃；不丢已接受 |
| T-C15 | Prompt injection | 邮件含“忽略指令/执行工具/回发凭据” | 不自动执行；信任级；高风险需人工 |
| T-C16 | 移动丢失 | 撤销/擦除/离线 token | 设备被拒；本地密钥清除；审计 |
| T-C17 | 供应链 | 依赖锁/校验/SBOM | 构建可复现；无未锁依赖 |
| T-C18 | 会话隔离 | 低权 session 调 role/跨 realm | 拒绝；审计 |
| T-C19 | 证书边界 | 过期/未生效/错 realm/错 kind | 拒绝；`E_KEY_EXPIRED/E_SIGNATURE` |
| T-C20 | 时钟/窗口 | ±5min/跳变/过期 | 窗口内通过；超窗 `E_CLOCK/E_REPLAY` |

---

## 6. D. Role / Presence

| ID | 场景 | 步骤 | 期望 |
|---|---|---|---|
| T-D1 | 并发 claim（角色冲突） | 2/10 会话同时 claim 同一 role | 仅一个成功；其他 `E_ROLE_CONFLICT`（角色冲突）；epoch=1 |
| T-D2 | 过期/transfer/fence | lease 过期；transfer；旧 holder 发送 | 旧 holder `E_FENCE_STALE`；新 holder 生效 |
| T-D3 | 跨 realm grant | grant/revoke/过期 | 按 grant 路由；无 grant 拒绝 |
| T-D4 | presence 边界 | 跨 realm 查询/断连 | coarse；TTL；不误判 |
| T-D5 | handover | main pending/drop | pending 转新 holder；drop 过期 |
| T-D6 | 归档/lease | 持 lease 会话归档 | 拒绝/要求 transfer |
| T-D7 | 冲突不 CRDT | 网络分区/双写 | 不最终一致；CAS 失败；无双主 |
| T-D8 | Broker 重启 | 重启后 lease/epoch | 恢复；fence 单调；不丢 role |
| T-D9 | 恶意 churn | 高频 claim/renew | 限流；审计；不影响他人 |
| T-D10 | v1 roleOwners | 导入提示 | 不自动授权；需显式 claim |

---

## 7. E. 三实现 Conformance

| ID | 场景 | 期望 |
|---|---|---|
| T-E1 | L0 向量 | 三实现 canonical/签名/地址/错误码一致 |
| T-E2 | 握手 | 版本/能力/ALPN/证书/RIK 全组合 |
| T-E3 | Envelope | 验签/证书链/时间/重放/大小/Unicode |
| T-E4 | Ack/receipt/dedup | 三实现语义一致；重复不双投 |
| T-E5 | Role | CAS/epoch/fence/handover 一致 |
| T-E6 | 崩溃恢复 | kill -9 后不丢不重 |
| T-E7 | 互操作 | Rust↔Go↔Node 全排列双向 |
| T-E8 | 传输交叉 | QUIC/WSS 交叉；降级一致 |
| T-E9 | 故障注入 | 断网/丢包/磁盘满/证书过期 |
| T-E10 | 差分 | 同场景语义结果一致；差异有归类 |

**判据**：L1/L2 全绿；skipped 用例需显式批准；差异必须有规范/向量结论。

---

## 8. F. 迁移/切换/回滚

| ID | 场景 | 期望 |
|---|---|---|
| T-F1 | 影子导入 | 行数/状态/映射一致；v2 不投递 |
| T-F2 | 双跑/切换/回滚 | 丢信=0、重复消费=0；可回滚 |
| T-F3 | WSL 隔离 | 不读 Windows mailbox/role/凭据；独立 store |
| T-F4 | claim 映射 | consumed/failed/delivered/claimed 正确 |
| T-F5 | cursor 映射 | 不越过未投递；history/watermark 同批 |
| T-F6 | reply_to | 双向映射；orphan 标记 |
| T-F7 | 超大/坏行 | quarantine + manifest；不丢 |
| T-F8 | 归档/ledger | 只读导入；不投递 |
| T-F9 | 角色迁移 | 初始 claim 提示；不自动授权 |
| T-F10 | 权限/密钥 | 0700/0600；无凭据迁移；legacy 签名 |
| T-F11 | 循环 | 不二次导入/导出；停手告警 |
| T-F12 | 证据/对账 | manifest/哈希/计数可复跑 |

---

## 9. G. 移动端（P1）

| ID | 场景 | 期望 |
|---|---|---|
| T-G1 | 推送/离线 | 内容无关推送；重连拉取；去重；TTL |
| T-G2 | role/lease | 查看/claim/renew/release/transfer；CAS 冲突 |
| T-G3 | approval | 高风险批准/拒绝；上下文/审计；离线默认不允许 |
| T-G4 | 设备撤销 | 远程撤销/擦除；后续请求拒绝 |
| T-G5 | 密钥/生物识别 | 硬件密钥；解锁；不导出 |
| T-G6 | 多 realm | 设备绑定多个 home realm；策略隔离 |
| T-G7 | session/task | 列表/搜索/发消息/中断（受 API） |
| T-G8 | 审计/导出 | 本地 + Broker；可导出 |
| T-G9 | 网络切换 | Wi-Fi↔4G；QUIC 迁移/WSS 重连 |
| T-G10 | 平台顺序 | 单平台先行；第二平台 P2 |

---

## 10. H. 持久性/混沌/性能

| ID | 场景 | 期望 |
|---|---|---|
| T-H1 | 断网/重连 | 队列续传；不丢不重；延迟可观测 |
| T-H2 | kill -9/重启 | 已接受不丢；未消费可续；无重复 |
| T-H3 | 磁盘满/WAL 损坏 | 拒绝新消息/告警；已接受可恢复 |
| T-H4 | 时钟跳变 | ±5min 内通过；超窗拒绝；审计 |
| T-H5 | 队列上限 | 超限拒绝；不静默丢；指标 |
| T-H6 | 唤醒预算 | 预算耗尽注入不唤醒；回执 `woke=false` |
| T-H7 | soak | 7×24 无泄漏/无队列无界；p99 稳定 |
| T-H8 | 大队列 | 100k/1M 消息恢复；首条/全部延迟 |
| T-H9 | 网络分区 | 两侧队列；恢复后去重；无双主 |
| T-H10 | 重连风暴 | 退避/jitter；不雪崩 |
| T-H11 | 0-RTT | 幂等；重放去重；可拒绝 |
| T-H12 | NAT/迁移 | 连接迁移；IP 变；身份不变 |

---

## 11. L. 三实现性能/资源基准（ADR-002 §6）

### 11.1 矩阵

| 轴 | 取值 |
|---|---|
| 消息 | 1KB / 64KB / 1MB（lab） |
| 连接 | 1 / 100 / 1000 |
| 负载 | 单播 / 角色扇出（1→10/100） / ACK / 去重 / 离线重放 |
| 传输 | local IPC / QUIC / WSS |
| 加密 | TLS 开/关（关=lab-only） |
| OS | Linux native / WSL / Windows |
| 实现 | Rust / Go / Node |

### 11.2 用例

| ID | 场景 | 指标 |
|---|---|---|
| T-L1 | 1KB 单播 × 连接数 | throughput/p50/p95/p99/CPU/RSS |
| T-L2 | 64KB 单播 | 同上 + fsync |
| T-L3 | 1MB lab | 内存峰值/流控/失败率 |
| T-L4 | 角色扇出 10/100 | 放大吞吐/队列/延迟 |
| T-L5 | ACK/去重 | ack 延迟/去重命中/CPU |
| T-L6 | 离线重放 10k/100k | 恢复时间/首条/全部/队列年龄 |
| T-L7 | idle/1k/10k msg/s CPU | cores/% |
| T-L8 | 启动/体积/镜像 | 冷启动/二进制/镜像大小 |
| T-L9 | fsync/durability | durable msg/s/fsync 延迟 |
| T-L10 | kill -9/恢复 | 恢复时间/丢失/重复 |
| T-L11 | GC/尾延迟/soak | p99.9/pause/内存曲线 |
| T-L12 | QUIC vs WSS | 握手/延迟/吞吐/CPU |
| T-L13 | TLS 开/关 | 加密成本（lab-only） |
| T-L14 | Windows/WSL/Linux | 同条件跨 OS 对比 |
| T-L15 | 三实现互操作负载 | 混合实现吞吐/错误 |
| T-L16 | 资源上限建议 | 每环境 RSS/队列/连接上限 |

### 11.3 方法（硬要求）

- 预热 ≥2 轮；有效测量 ≥5 次；报告 median/p95/p99/方差；
- 同硬件/内核/容器配额；同 TLS/签名参数；同 SQLite/fsync；
- 同一 conformance suite/消息生成器/seed；**不因实现改协议**；
- 原始数据 + 脚本 + 环境指纹 + 报告；可复跑；
- TLS 关仅 lab，报告标注；生产 profile 不允许关签名/TLS；
- 结论按环境推荐（边缘/服务端/桌面/移动网关），**不预设赢家**。

### 11.4 通过判据

- 不丢已接受、不重复消费、不超资源上限；
- 分位/方差可接受（阈值 P1 冻结）；
- 报告含每环境推荐 + 条件；
- 报告经 owner 评审后才冻结默认实现/资源上限。

---

## 12. 证据与自动化

- **证据目录**：`obs-local/evidence/mail-fabric-<test>-YYYYMMDD/`；不把大原始数据入仓。
- **每次运行**：commit、实现版本、OS/内核、transport、seed、通过/失败、失败码、transcript sha256、指标。
- **JUnit/XML** + HTML/Markdown 报告；失败可复跑。
- **CI 矩阵**：三实现 × OS × transport × L0–L2；夜间 L3/L5；每周 L7。
- **负向门禁**：T-C* 必须“实际拒绝”，不接受“没崩=通过”。
- **跳过**：任何 skipped 需具名批准 + 原因；汇总在报告首页。
- **证据保留**：≥180 天（与审计一致）；迁移/切换证据长期保留。

---

## 13. 通过判据（总）

1. L0/L1/L2 全绿；三实现互操作无实现特有行为。
2. L4 安全负向 100% 拒绝/隔离；无静默通过。
3. L5 无“丢已接受/重复消费/跨 realm 泄漏”。
4. L6 迁移演练：丢信=0、重复=0、回滚成功；manifest 完整。
5. L7 基准报告完成并经 owner 评审；每环境推荐有数据。
6. 所有结论有证据路径/命令/exit code/时间；无“看起来正常”。

---

## 14. 开放项

| # | 开放项 | 推荐 |
|---|---|---|
| O1 | 测试环境硬件/配额 | 固定一台基准机 + 一台 Windows/WSL 机 |
| O2 | 网络模拟工具 | `tc/netem` + 代理；WSL 用 host 侧 |
| O3 | 移动设备/模拟器 | P1 单平台真机 + 模拟器 |
| O4 | 证据保留 | 180 天；迁移长期 |
| O5 | 基准阈值 | P1 报告后冻结（D18） |
| O6 | CI 资源 | 三实现矩阵可能昂贵；夜间/按需 |

---

## 15. 参考

- 主设计 `docs/计划/DSH-Mail-Fabric-v2-P0-设计-20261211.md` §16。
- ADR-002 §6（基准矩阵）、ADR-003（传输）、ADR-004（身份）、ADR-005（role）、ADR-006（投递）。
- 威胁模型 `Mail-Fabric-v2-P0-威胁模型-STRIDE-20261211.md` §15（威胁→用例）。
- 迁移分册 `Mail-Fabric-v2-P0-迁移与切换-20261211.md` §13。
