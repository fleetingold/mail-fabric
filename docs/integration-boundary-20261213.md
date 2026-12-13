# ADR: DSH × Mail-Fabric 集成边界

- **Status**: Proposed — A/B/C 已由主库派单裁定；阶段执行需 owner 明确 GO。本文只定边界，不实施、不 live。
- **Date**: 2026-12-13
- **Base**: `mail-fabric` `master` @ `f9cffa5`；worktree `..\mail-fabric-integration-boundary-20261213`，分支 `docs/integration-boundary-20261213`。
- **Scope**: 文档 only；不改代码、不改 `spec/`、不 push、不读/写生产 mailbox、`owner.json`、DPAPI、`.credentials.yaml` 或 Mail-Fabric 生产 state。
- **Anchors**: [`architecture-boundary-20261211.md`](./architecture-boundary-20261211.md)、[`realm-boundary-v0.md`](./realm-boundary-v0.md)、[`registry-grant-lease-20261213.md`](./registry-grant-lease-20261213.md)、[`quota-rate-limit-20261213.md`](./quota-rate-limit-20261213.md)、[`journal-retention-20261213.md`](./journal-retention-20261213.md)；DSH 侧 `dsh-custom-plugins/dsh-session-mail` 的 `README.md` / `SECURITY.md`；协议冻结面 `spec/protocol-v0.md`（wire `mf/0`）。

## 1. 背景

DSH 本机的会话间投递由 `dsh-session-mail` 提供：maildir 里的 directional JSONL、claim、role inbox、presence、wake。Mail-Fabric 提供的是跨 realm/跨网络的签名 envelope、broker/transport、policy/registry/RIK、quota。两者解决的问题不同，但都需要回答同一个问题：**一条消息在两侧之间怎么过边界，谁说了算。**

本 ADR 固定三条裁定：

| 决策 | 内容 | 直接推论 |
|---|---|---|
| **A** | Mail-Fabric 是**并行 fabric**，不替代 `dsh-session-mail` 作为 DSH 本机会话间 transport。 | 不存在"拆掉 session-mail 换 Mail-Fabric"的 cutover；cutover 只扩大到约定的 fabric 范围（跨 realm、远端副本、审计面）。本机唤醒/投递仍是 session-mail。 |
| **B** | bridge 放 **`dsh-custom-plugins`**，是独立 package/进程，不是 DSH core，也不是 `dsh-session-mail` 的子模块。 | bridge 可删除而不破坏两侧；两侧代码都不 import bridge。 |
| **C** | session / role / wake 的真源留在 **`dsh-session-mail`**。 | bridge 的映射与游标只是派生缓存，丢失可重建；不得另写一套 role roster、wake 账本或 maildir 格式。 |

## 2. 三仓定位与依赖方向

```text
┌─────────────────────────────┐        ┌──────────────────────────────────┐
│ mail-fabric (本仓)           │        │ dsh-custom-plugins                │
│ core: mf/0 envelope/broker  │◄───────│ bridge (新 package, 运行独立进程) │
│ transport/policy/RIK/quota  │  单向   │  - 只此一处同时接触两侧            │
│ 不 import DSH / 不读 maildir │        │  - 可删除                         │
└─────────────────────────────┘        └──────────────┬───────────────────┘
                                                       │ 只按文件契约读写
                                                       ▼
                                        ┌──────────────────────────────────┐
                                        │ dsh-session-mail (DSH 侧)         │
                                        │ maildir / owner.json / presence  │
                                        │ claims / wake / ledger            │
                                        │ 不 import Mail-Fabric，不 import  │
                                        │ bridge                            │
                                        └──────────────────────────────────┘
```

**依赖规则（硬）**

1. `mail-fabric` 的 core 不 import `dsh-session-mail`、`@deepseek-ai/*`、`cordis`，不引用 `.session-mailbox` / `owner.json`（现有 `npm run boundary:check` 已覆盖）。
2. `dsh-session-mail` 不 import Mail-Fabric，也不 import bridge；它只按自己的文件契约被读写。
3. bridge 是唯一同时接触两侧的组件：对 Mail-Fabric 走其公开适配面（adapter API / CLI / 严格 JSON），对 session-mail 走文档化的 maildir 文件契约，**不 import 其内部模块**。
4. 反向依赖为零：Mail-Fabric 不知道 DSH 存在；`dsh-session-mail` 不知道 Mail-Fabric 存在；删掉 bridge，两侧各自可独立运行。
5. bridge 不得位于 `dsh-session-mail` 包内，也不得并入 `mail-fabric` 仓库。它属于 `dsh-custom-plugins` 的独立目录（工作名 `mail-fabric-bridge`，最终名另定）。

## 3. 数据真源

### 3.1 真源表

| 事实 | 真源 | 写入者 | bridge 的权限 | 冲突裁决 |
|---|---|---|---|---|
| 会话地址 / 是否存在可投递的 DSH 会话（mailbox 视角） | `dsh-session-mail` 的 `direct/<sessionId>.jsonl`、`.presence/<id>.json`、`peers/*.json` | session-mail / 各 MCP 适配器 | **只读**；不得凭空创建会话 | 以 session-mail 事实为准；bridge 不推断"应该在线" |
| role 归属 | `owner.json` 的 `roleOwners`（PROTOCOL §3.6/§6.3） | session-mail（换届时机械改指） | **只读**；绝不写 | 以 `owner.json` 为准；与 Mail-Fabric registry 不一致时 fail-closed（§7） |
| wake 预算与结算 | `.wake.json`、`.ledger/<date>.jsonl`、`.claims/` | session-mail | **不写、不扣、不合成** | 只有 session-mail 能说 `woke`；bridge 回执最多是 staged/injected |
| maildir 消息与 claim | `direct/*.jsonl`、role inbox、`.claims/<role>/<msgId>.json` | session-mail（bridge 在 canary 后可 append 入站消息，但不 claim） | 只 append；不写 claim/presence/ledger/owner.json | session-mail 的 claim 是最终消费判据 |
| Mail-Fabric envelope 合法性与签名 | `spec/` + MF trust store（RIK pin、SAK 证书） | MF broker / adapter | 不自行验签、不二次签名 | MF 拒绝即失败，bridge 不降级 |
| MF dedupe / spool 顺序 | `transport-journal[.seq].jsonl` | MF transport | 通过 MF 接口使用，不直接改 | `(origin_realm, msg_id)` 去重以 MF 为准 |
| MF policy / registry / grant / lease / epoch | `registry.json` 等 MF state | MF authority（管理 CLI） | **只读**，不复制为本地策略 | MF 的 `E_ROLE_FORBIDDEN` / `E_FENCE_STALE` / `E_LEASE_EXPIRED` 即终态 |
| MF quota / 限流 | `quota.json` + `quota-config.json` | MF | 只消费 `E_RATE_LIMIT.retry_after_ms`，不改计数 | 以 MF 计数为准 |
| RIK / 信任根 | MF 的 realm 信任 store | realm authority | 不持有 RIK 私钥；只持有自己的 SAK | 未知/撤销 key 一律拒绝 |
| bridge 映射、游标、幂等键 | bridge 自己的 state 目录 | bridge | 唯一所有者 | 不是真源；丢失后从两侧日志重建，不丢消息 |

### 3.2 真源不变量

- **I1 单写者**：每个事实只有一个写入者。bridge 不写 `owner.json`、`.presence`、`.wake.json`、`.ledger`、`.claims`。
- **I2 映射可重建**：bridge state 是索引/缓存；删除后用源侧日志 + 幂等键重建，不产生第二份"事实"。
- **I3 不复制策略**：bridge 不实现 Mail-Fabric 的 role/lease/quota 判定，只转达结果；也不把 MF role 写回 `owner.json`。
- **I4 不复制凭据**：RIK/SAK 私钥、DPAPI、`.credentials.yaml`、任何 session-mail 凭据都不跨边界复制（§5）。
- **I5 两个去重域独立**：session-mail 的 claim 去重与 MF 的 `(origin_realm, msg_id)` 去重各自成立；跨边界只承诺 **at-least-once + bridge 幂等**，不承诺端到端 exactly-once。
- **I6 wake 只在一个地方结算**：session-mail。MF 的 ack/receipt 不是 wake，bridge 不把 receipt 变成 wake。

## 4. 身份映射

### 4.1 地址与 principal

Mail-Fabric 的 DSH session 引用已有冻结先例：`spec/protocol-v0.md` D-03 规定 `session-<uuid>` 是 `from.id` / `to.id` / `session:` 地址的规范 DSH 会话引用。映射如下：

| DSH 侧 | MF 侧 | 规则 |
|---|---|---|
| `session-<uuid>`（DSH 平台） | `kind=session`，`id=session-<uuid>` | **逐字保留**；realm 见 §4.2 |
| `sess_<uuid>`（ZCode/Kimi/MiniMax/Qoder/Trae/WorkBuddy/灵犀） | principal `sess-<uuid>`（下划线→连字符，小写） | 保留原 id 到 `ext.dsh_session_id`；不由形状推断 agent；agent 未解析时写 `unknown`，不默认 `zcode` |
| `session_<32hex>`（旧 ZCode 库） | `session-<32hex>`，仅导入路径 | 只用于离线导入；不作为 live 地址 |
| role 名（`main`、`frontend` 等） | `to.kind=role`，`id=<role>` | 只接受 bridge 配置里**显式声明**的 role 对；不做大小写折叠、不自动建 role |

约束：

- MF 的 principal/role 语法是 `^[a-z][a-z0-9-]{2,127}$` / role 2..32。`session-<uuid>`、`sess-<uuid>` 均落在语法内；任何不满足的 id（例如含下划线、长度越界）必须显式改写并在 `ext` 保留原文，**不得截断**后投递。
- 一个 DSH 会话只对应一个 MF principal；一个 MF principal 只对应一个 DSH 会话 id。映射表是双射，冲突即配置错误。
- `to_session` 优先于 role 寻址。role 寻址只在 canary 之后、且 `owner.json` 与 MF registry 的 holder 一致时启用。

### 4.2 Realm 与 RIK

- DSH 本机是**一个 trust domain**，映射到 Mail-Fabric 的一个 realm（建议 `win-a`；最终由 owner 确认，见 §9）。
- **RIK 是 realm 根**，不是会话身份：不给每个 session 发 RIK，也不把 RIK 私钥放进 DSH profile、maildir 或 bridge。
- bridge 以**自己的 SAK**签名/发言：subject/`from.id` 是 bridge principal（例如 `dsh-bridge`），`from.key_id` 指向该 SAK；SAK 证书由 realm RIK 签发，RIK 只以公钥 pin 的形式出现在 MF trust store。
- 跨 realm 只认 RIK 签名的 grant（ADR-005 / `realm-boundary-v0` W4）；DSH 侧不共享 Windows roster，也不把 `owner.json` 导出成 MF registry。
- 密钥轮换/撤销走 MF 既有 trust 流程；bridge 不做自定义 CA，不缓存超出 trust 声明有效期的验证结果。

### 4.3 不复制凭据（硬）

- 不把 RIK/SAK 私钥、PFX、DPAPI blob、`.credentials.yaml`、token 写入 DSH profile、maildir、bridge 配置或日志。
- bridge 日志只允许出现 key **前缀/指纹**（例如 `SHA256:` 前缀），不出现私钥、完整 token、消息正文。
- bridge 的配置只引用路径、realm、role 对、topic 映射等非秘密项；敏感路径本身也不进仓库。

## 5. 消息映射（字段级最小集）

| 方向 | 源 | 目标 | 规则 |
|---|---|---|---|
| DSH → MF | maildir 行（已由 session-mail 消费/结算的消息） | MF envelope | `id` 由 bridge 生成 UUIDv7；`from` = 源 session 的 principal；`to` = 目标 session 或 role；`topic` 映射见下；`body` 原样 UTF-8；`issued_at` 取源 `ts`，`expires_at` 按 MF 默认窗口；`reply_to` 只有能映射回 MF id 时才填 |
| MF → DSH | MF envelope | maildir direct/role 行 | 保留 MF `id` 到 `ext.mf_id`；生成 maildir 消息 id；`from_session` = 映射后的源；`to_session` 优先；`expect`/`reply_to` 仅在可回映时填；**不携带 wake 指令** |
| topic | DSH topic | MF topic | 内置 `task`/`info`/`ack`/`receipt`/`blocker`/`question-for-owner` 逐字映射；其余映射为 `x-dsh-<sanitized>`（≤64，符合 `^x-[a-z0-9]+-[a-z0-9-]{1,48}$`），原 topic 进 `ext.dsh_topic`；不可映射则拒绝，不静默降级成 `info` |
| body | 文本 | `text/plain` | 不截断；超过 MF 体积上限显式拒绝并留回执，不做"截断后发送" |
| receipt/ack | MF ack/receipt | bridge 日志 | 默认**不**回注成新 maildir 消息（防回执风暴）；需要时用 opt-in 的 `x-dsh-receipt` topic，单独开关 |

`seq` 由 bridge 按 `(from, to)` 维护并**先持久化后发送**；崩溃恢复从已确认的 `seq` 继续，绝不复用给另一条消息。顺序语义见 §7.3。

## 6. 阶段与门槛

所有阶段默认 **dry-run**；写生产需要 owner 明确 GO。每阶段结束都留证据（仓外），失败即停在上一阶段。

| 阶段 | 做什么 | 写权限 | 退出门槛 |
|---|---|---|---|
| **P0 离线导入** | 对 maildir 与 MF state 的只读快照跑转换器；抽样核对 id/role/topic/body hash | 只写临时目录；生产 0 写 | 样本 100% 可解析、0 未映射、0 凭据落盘；快照 SHA256 记录 |
| **P1 shadow** | bridge 只读两侧，把"将要执行的动作"写入 shadow journal；不投递、不唤醒 | 生产 0 写 | 连续 7 天 shadow 决策与两侧独立决策的差异全部有分类；journal 可重放；0 未知差异 |
| **P2 canary** | 选 1 个非 `main` role + 1 个 topic + 单向；只允许 session 寻址；开写入 | 只 append 指定 direct 池 | 连续 3 天：0 重复投递、0 丢失、0 越权、wake 计数与 session-mail 单独运行一致；kill switch 演练通过 |
| **P3 双跑** | 扩大到已批准的 role/topic 集；同一条逻辑消息两侧各一份，但**只有 session-mail 可 wake**；接收侧按 bridge 幂等键去重 | 同 P2 + MF 方向 | 连续 14 天：lag p95 达标、dedupe 冲突 0、ordering 违例 0、role drift 未解决 0、回滚演练通过 |
| **P4 cutover 门槛/回滚** | 把约定范围正式切到 fabric（本机 transport 不变） | 按批准范围 | owner GO + P3 指标 + bridge 健康/保留期覆盖最大停机时间；回滚 = 停 bridge、撤配置、按快照恢复；session-mail 不受影响 |

**关于"cutover"的限定**：按决策 A，P4 不改变 DSH 本机会话间 transport，不卸载/不替换 `dsh-session-mail`。它只把跨 realm/远端副本/审计这一层切到 fabric。任何"移除 session-mail"的方案都不在本 ADR 的选项内。

## 7. 失败模式

### 7.1 wake

- **风险**：bridge 误报 `woke`、重复唤醒、或在 MF 重投时重复扣预算。
- **约束**：bridge 不调用 DSH 的唤醒 API，不写 `.wake.json`，不扣预算；MF → DSH 的消息只是 maildir 输入，是否开回合由 session-mail 按 `delivery`/`maxConsecutiveWakes` 决定。
- **观测**：以 `.ledger` 与回执为准；bridge 回执只允许 `staged` / `injected` / `delivered`，不得出现 `woke: true`。
- **失败处置**：发现重复唤醒 → 停 bridge，按 `.ledger` 对账；不通过"再发一封"补偿。

### 7.2 dedupe

- **两个域**：maildir claim 以 `(role, msgId)` 认领；MF 以 `(origin_realm, msg_id)` 去重。
- **bridge 幂等键**：`sha256(source_side | realm | source_msg_id)`，在产生副作用前**先持久化**映射（write-ahead），再发送/append；崩溃后重放同一键必须被识别为已完成。
- **可接受结果**：跨边界 at-least-once；目标侧去重后恰好消费一次。**不承诺**跨边界 exactly-once（两个存储无法共享事务）。
- **检测**：同一幂等键出现第二条目标消息、或 MF `ack.state=duplicate` 率异常 → 告警并停写。

### 7.3 ordering

- session-mail：按文件 append 顺序、按收件人；无全局顺序。
- MF：`seq` 按 `(from, to)` 单调；journal/spool 保序。
- bridge：**按源流 FIFO**，不跨流重排；并发源按 `(源 ts, 源 msg id)` 稳定 tie-break。跨 transport 不承诺全局顺序。
- 乱序/缺口：游标出现缺口时停在该流并告警，不跳过；已投递的消息不因补洞而重排。

### 7.4 role 不同步

- `owner.json` 的 `roleOwners` 没有 epoch/lease；MF registry 有 holder/lease/epoch/TTL。两者生命周期不同，**不做双向同步**。
- 每次 role 寻址前读两侧事实：`owner.json` 的 holder 与 MF registry 的 holder/lease 必须同时成立；任一失败 → fail-closed（MF `E_ROLE_FORBIDDEN` / `E_FENCE_STALE` / `E_LEASE_EXPIRED`），**不得回退成按 session 投递**（policy-design §2.6 的"不降级"）。
- 换届/transfer 期间的在途消息绑定当时的 lease/epoch；epoch 变化后不自动改投，按失败处理并留审计。
- bridge 不自动修 `owner.json`，也不自动改 MF registry；只报告 drift。

### 7.5 bridge 停机

- DSH 侧：maildir 继续由 session-mail 服务，bridge 不在唤醒路径上，**DSH 本机投递不受影响**；DSH → MF 的镜像 lag 增长。
- MF 侧：journal/outbox 保留；恢复后从游标重放，幂等键兜底；保留期必须大于最大计划停机时间（否则先扩保留期或停写）。
- 告警阈值：lag、未确认队列、重复率、drift 数、bridge 心跳；超过阈值自动停写（fail-closed），不静默丢消息。
- kill switch：停进程 + 撤配置即可；不删 maildir、不删 MF journal、不恢复任何"中间状态"。

### 7.6 其他

- **文件/进程崩溃**：bridge 的映射与游标用 tmp+rename 原子写；半条记录视为未完成，重放而不是猜测。
- **quota/backpressure**：遵守 `E_RATE_LIMIT.retry_after_ms`；队列有界，满了就 backpressure + 告警，不丢消息、不改 quota 计数。
- **时钟**：排序 tie-break 用源 `ts`；`issued_at`/`expires_at` 按 MF 规则，不因本地时钟偏移偷偷延长有效期。
- **信任失败**：未知/撤销 RIK、SAK subject 不匹配、realm 不符 → 终态失败，不降级、不重试成明文。

## 8. 明确非目标

1. **不把 Mail-Fabric 并入 `dsh-custom-plugins`**（反之亦然）：bridge 是独立 package，fabric 核心留在 mail-fabric 仓。
2. **不改 `dsh-session-mail` 的真源**：不重写 `owner.json`、不另写 wake 账本、不 fork maildir 格式、不替换其 claim/ledger 语义。
3. **不 live**：本 ADR 不启动 bridge、不改 DSH profile、不重启 3080、不读写生产 mailbox/MF state、不 push。
4. **不替代 session-mail transport**（决策 A）：不移除、不卸载、不"切走"本机会话间投递。
5. **不复制凭据**：RIK/SAK 私钥、DPAPI、`.credentials.yaml` 不跨边界。
6. **不承诺全局 exactly-once / 全局顺序**：只承诺各域内去重 + 按流 FIFO + bridge 幂等。
7. **不做 role 双向同步**：`owner.json` 与 MF registry 各自演进，冲突 fail-closed。
8. **不改冻结协议**：`spec/`、`mf/1.0.0`、wire `mf/0` 不动；bridge 只消费既有 envelope/ack/receipt 语义。

## 9. 未决问题（需 owner 裁定）

| # | 问题 | 建议 | 影响 |
|---|---|---|---|
| Q1 | realm id 是否用 `win-a`，是否一机一 realm | 是；一机一 realm | 身份/RIK/跨 realm grant |
| Q2 | bridge principal 名与 SAK 签发者 | `dsh-bridge`，由 realm authority 离线签发 | 审计归属、密钥托管 |
| Q3 | P2 先做哪个方向 | 先 DSH → MF（镜像，风险低） | canary 范围 |
| Q4 | MF → DSH 是否在 P3 开启 | 先只做镜像；入站另立 ADR | 重复投递/唤醒风险 |
| Q5 | role 寻址何时放开 | P3 之后，且仅在 holder 一致时 | role 越权/drift |
| Q6 | bridge state 放哪、保留多久 | 仓外本地目录；保留期 ≥ MF journal 保留期 | 可重建性/停机恢复 |

## 10. 验证与回滚（本 ADR 自身）

- 变更仅一个文档文件；`git diff --stat` 应只有 `docs/integration-boundary-20261213.md`（如另加索引，最多再加 `docs/README.md`）。
- 静态边界核对：`npm run boundary:check` 仍 PASS；本仓 core 不出现 DSH 引用（既有 guard 覆盖）。
- 不运行 bridge、不启动服务、不读写生产 state；无网络、无 push。
- 回滚：删除 worktree/branch，或 revert 本文提交；无外部状态需要恢复。

## 11. 验收清单（给实施阶段的检查项）

- [ ] 三仓依赖方向可被 CI 机械检查：mail-fabric core 无 DSH；session-mail 无 MF/bridge；bridge 是唯一同时依赖两侧的包。
- [ ] bridge 代码/配置/日志中无 RIK/SAK 私钥、DPAPI、`.credentials.yaml`、完整 token。
- [ ] bridge 不写 `owner.json`、`.presence`、`.wake.json`、`.ledger`、`.claims`（静态扫描 + 运行时审计）。
- [ ] 同一源消息重放 10 次，目标侧只消费一次；MF 侧只出现一次 envelope。
- [ ] 停 bridge 30 分钟后恢复：DSH 本机投递无中断；镜像从游标续传，0 丢失、0 重复消费。
- [ ] role 换届/lease 过期期间发 role 消息：两侧一致 fail-closed，无 session 回退。
- [ ] kill switch 演练：停 bridge 后 DSH 与 MF 各自独立健康；恢复不回放已结算消息。
