# ADR addendum: DSH × Mail-Fabric 集成裁决（Q1–Q6）

- **Status**: **Accepted** — owner 经主库 2026-12-14 00:12（+08:00）裁定；本文是
  [`integration-boundary-20261213.md`](./integration-boundary-20261213.md) §9 的唯一有效补充，§9 六行按本文转为已裁定。
- **Date**: 2026-12-13（记录落地 2026-12-14 00:12 +08:00）。
- **Base**: `mail-fabric` `origin/master` @ `724bc27`；worktree
  `..\mail-fabric-integration-decisions-20261213`，branch `docs/integration-decisions-20261213`。
- **Scope**: 文档 + bridge 默认值/测试的规范；**不改** `spec/`、**不写** `dsh-custom-plugins`、
  不 live、不读写生产 mailbox/MF state、不 push。
- **Anchors**: ADR 全文（尤其 §2 依赖方向、§3 真源表、§4 身份、§5 字段映射、§6 阶段、§7 失败模式）；
  `spec/protocol-v0.md`（`from`/`kind`/`id`/`key_id` 规则、§5.1、D-03）；`spec/schemas/envelope.v0.schema.json`、
  `spec/schemas/sak-cert.v0.schema.json`；bridge P0 骨架
  `..\dsh-custom-plugins-mail-fabric-bridge`（`dsh-mail-fabric-bridge/config.mjs`、`README.md`、`tests/config.spec.mjs`）。

## 1. 裁定总表

| # | 问题 | 裁定（owner） | 规范性后果（本文生效） |
|---|---|---|---|
| **Q1** | realm id 与粒度 | **`win-a`；一机一 realm** | DSH 本机 = 一个 trust domain = 一个 MF realm；WSL 独立 `wsl-b`；一个 bridge 进程只配一个 realm；realm 不可从消息推断、不可按会话/角色细分 |
| **Q2** | bridge principal 与 SAK 签发者 | **`dsh-bridge`；realm authority 离线签发 SAK** | bridge 只持有自己的 SAK，不持有 RIK 私钥；`dsh-bridge` 是稳定别名/审计名；wire 身份必须是 spec 合法 principal（§2.2 推论） |
| **Q3** | P2 先做哪个方向 | **先 DSH → MF** | P2 只有 outbound mirror；入站代码路径不存在/不可开启；bridge `direction` 只接受 `outbound-mirror` |
| **Q4** | MF → DSH 是否在 P3 开启 | **不；另立 ADR** | 入站默认关闭；任何 MF → DSH append 必须先有独立 ADR + owner GO；P3 只做出站双跑 |
| **Q5** | role 寻址何时放开 | **P3 之后，且 holder 一致** | 默认 `roleAddressing=off`、`roleBindings=[]`；放开需两侧 holder/lease/epoch 同时成立，失败 fail-closed，**不得回退成 session 投递** |
| **Q6** | bridge state 放哪、保留多久 | **仓外本地 state；保留 ≥ MF journal 保留期** | `stateDir` 必填、绝对、仓外；新增 retention 配置且校验 `>= journal retention`；state 可重建、无秘密 |

**不在本 addendum 内**：协议/`spec/` 任何变更、MF → DSH 入站实现、role 双向同步、wake 语义变更、
bridge 代码落地（跨仓，另派，见 §3.3）、任何生产/DSH live 操作。

## 2. 逐条裁定

### 2.1 Q1 — realm `win-a`，一机一 realm

**裁定**：Windows DSH 本机的 Mail-Fabric realm 固定为 `win-a`。realm 的粒度是
**一个 DSH home / OS 实例**，不是会话、角色、租户或 workspace；WSL 是独立 realm `wsl-b`；
一个 MF 进程/一个 bridge 进程只加入一个 realm。

**理由**：与冻结 `D1-A`（每 DSH home/OS 实例一个 realm）、ADR-001 和
[`realm-boundary-v0.md`](./realm-boundary-v0.md) 一致；RIK 是 realm 根，跨 realm 只认 RIK
签名的 grant，不共享 Windows roster、maildir、`owner.json` 或凭据。

**规范性约束**：

1. bridge 配置 `realm` 默认 `win-a`；同一进程出现两个 realm 或运行期切换 realm = 配置错误，拒绝启动。
2. realm 只来自部署配置，**不得**从 DSH 路径、`owner.json`、session id、hostname 自动推断。
3. 改 realm（例如机器重装/迁移）= 新部署 + 新 state dir + 新 SAK + 新 trust pin，不是改一个字段；
   旧 state 不迁移、不合并。
4. 跨 realm 的 envelope 仍走既有默认拒绝；放行只经 RIK 签名 grant（M1 线）。
5. 本地 trust store 的 `realm` 必须等于配置 realm；不一致即 `E_REALM_*` fail-closed。

**验收锚点**：bridge config 单测（默认值、非法 realm、双 realm 拒绝）；trust store realm 不匹配测试；
跨 realm 默认 deny 仍由 L2/L3 覆盖。

**回退**：realm 变更需要 owner 新裁定 + 迁移 runbook；本裁定本身不产生运行时状态，删除 worktree/分支即回退。

### 2.2 Q2 — `dsh-bridge` + realm authority 离线 SAK

**裁定**：bridge 的 MF principal 名为 `dsh-bridge`；其 SAK 由 **realm authority 离线签发**
（RIK 签名 SAK 证书），bridge 只持有该 SAK 的私钥和 RIK 公钥 pin。RIK 私钥不进 DSH profile、
不进 maildir、不进 bridge 配置、不进仓库。

**理由**：审计归属清晰（fabric 侧看到的是 bridge，不是某个 DSH 会话）；密钥托管与轮换集中在
realm authority；bridge 可删除而不破坏两侧；满足 ADR §4.3 的不复制凭据。

**wire 形态（由冻结 spec 强制，不是新裁定）**：`spec/protocol-v0.md` §5.1 要求
`from` 必须等于 SAK 证书 subject，且 `sig.key_id == from.key_id`；`from.kind` 只能是
`session`/`device`/`legacy`，`from.id` 只能是 `session-<uuid>` / `dev-<uuid>` / `legacy:<...>`。
因此 **`from.id = "dsh-bridge"` 在 `mf/0` 下不可编码**（除非新 freeze）。实现口径：

| 侧 | 值 | 说明 |
|---|---|---|
| SAK subject | `kind=device`，`id=dev-<uuid>` | `dev-<uuid>` 由 realm authority 分配，稳定不变；与 `session-<uuid>` 二选一，推荐 `device` |
| `from` | 与 SAK subject 逐字一致 | `from.key_id` = 该 SAK 的 key id |
| `sig.key_id` | `== from.key_id` | 冻结规则 |
| `dsh-bridge` | `ext.dsh_bridge = "dsh-bridge"`（稳定审计别名）+ key id 中体现 | 便于搜索/审计，不冒充 wire id |
| 源 DSH 会话/角色 | `ext.dsh_from`（principal 或 role），并做双射校验 | 不放 `from.id`；源身份真源仍是 session-mail |

**理由补充**：bridge 不是 DSH 会话，也不是移动设备；`device` 是 spec 中唯一非会话的
可路由 principal kind。若 owner 坚持字面 `from.id=dsh-bridge`，必须另立 freeze 决策；
本 addendum 不覆盖协议冻结。

**密钥与审计约束**：

1. SAK 私钥只存受限文件/密钥库；仓库、profile、maildir、日志、回执、bridge config 均不出现私钥、
   PFX、DPAPI blob、token。日志只允许 `SHA256:` 指纹前缀。
2. SAK 证书的 `capabilities` 最小化（出站仅 `send`；需要 receive 时另行批准）；`valid_until` 不得超过
   RIK/部署策略上限。
3. 轮换/吊销走 realm authority；吊销后 bridge 必须 fail-closed，不缓存超过 trust 声明有效期的结果。
4. bridge 不得自签 SAK、不得代签其他 DSH 会话、不得把 SAK 复用给第二个 realm 或第二台机器。
5. 审计链：MF 侧按 `dev-<uuid>` + key id 审计；bridge 侧 per-message 记录 `ext.dsh_from`、幂等键、
   源 `msg id`；两侧以幂等键对账。

**验收锚点**：合成 RIK/SAK 链测试（正确 subject 通过；错误 subject、错误 `key_id`、伪造签名、
过期、吊销全部 fail-closed）；hygiene/secret 扫描 0 命中；日志样例无秘密（M1.3）。

**回退**：吊销 SAK + 停 bridge；不删 journal、不删 maildir；重新签发新 SAK 后从游标重放。

### 2.3 Q3 — P2 只做 DSH → MF

**裁定**：P2 canary 与 P3 双跑的第一方向固定为 **DSH → MF（出站镜像）**。MF → DSH 入站不在
P2/P3 的默认范围内（见 Q4）。

**规范性约束**：

1. bridge 配置 `direction` 只接受 `outbound-mirror`；`inbound-*`/`bidirectional` 一律
   `E_DIRECTION_UNSUPPORTED`，不静默降级。
2. P2 canary 的“1 个非 `main` role + 1 个 topic + 单向”按 ADR §6 执行，但**寻址必须是
   `to_session`**；role 寻址仍关闭（Q5）。canary 的“非 main role”指目标会话当前持有的角色，
   不是 `to.kind=role`。
3. 出站失败语义：MF 拒绝即终态失败并留回执/审计；不本地降级、不改写成明文、不重试成另一地址。
4. 出站不触发 DSH wake；bridge 回执只能是 `staged`/`injected`/`delivered`，不得出现 `woke: true`。
5. P2 的 SLO 只有镜像 lag、失败率、重复率；不承诺端到端 exactly-once（ADR §7.2）。

**验收锚点**：config 拒绝 inbound 的负向测试；dry-run 计划不含入站动作；canary 回执/审计样例。

**回退**：停 bridge + 撤配置；DSH 本机投递不受影响；MF journal 保留，恢复后从游标续传。

### 2.4 Q4 — MF → DSH 另立 ADR

**裁定**：**不**在 P3 默认开启 MF → DSH；在独立 ADR 被 owner 接受前，bridge 不 append 任何
maildir 消息、不 claim、不唤醒、不写 `.presence`/`.wake.json`/`.ledger`。

**独立 ADR 必须先回答**（否则不得开工）：

1. wake 权限：MF → DSH 是否允许触发回合，谁扣预算，重复投递如何不重复扣；
2. 去重：maildir claim 与 MF `(origin_realm,msg_id)` 两个域如何对账，bridge 幂等键覆盖窗口；
3. 回执：MF ack/receipt 是否回注成 maildir 消息，如何防回执风暴；
4. 循环防护：DSH → MF → DSH 的环如何检测（`ext.bridge_id`/`ext.direction`/幂等键）；
5. 内容信任：MF body 是否原样落 maildir，topic/expect/reply_to 的映射与配额；
6. 失败/回滚：bridge 停机的 lag、journal 保留、kill switch、回滚后不重放已结算消息；
7. role 寻址：与 Q5 的 holder 一致性方案如何复用；
8. 审计：谁看得到入站消息的源 realm/principal，日志与保留期。

**触发条件**：P3 连续 14 天指标达标 + owner GO + 上述 ADR Accepted。在此之前入站状态是
`NOT_IMPLEMENTED`，不是“默认关闭的开关”。

**验收锚点**：静态扫描无入站 append/claim/wake 路径；bridge README/配置保持入站拒绝。

**回退**：不适用（无入站实现）；若未来 ADR 落地，回退 = 停 bridge + 撤入站配置，maildir 不受影响。

### 2.5 Q5 — role 寻址：P3 后且 holder 一致

**裁定**：role 寻址（`to.kind=role`）在 **P3 双跑完成之后**才允许评估开启，且必须满足
“holder 一致”：`owner.json` 的 `roleOwners` holder 与 MF registry 的 holder/lease/epoch
同时成立；任一不一致即 fail-closed，**不得回退成按 session 投递**。

**规范性约束**：

1. bridge 默认 `roleAddressing: off`、`roleBindings: []`；开启必须是显式配置
   `roleAddressing: holder-verified` + 非空 `roleBindings`，缺一拒绝启动。
2. 每次 role 寻址前做双侧 preflight：
   - `owner.json` 的 holder == 配置/映射中的 session；
   - MF registry holder == 同一 session principal，且 `lease_id` 未过期、`role_epoch`/`registry_epoch`
     不落后、role 未 revoke；
   - topic 在配置的 role topic allowlist 内。
3. 失败即 MF 终态错误（`E_ROLE_FORBIDDEN`/`E_FENCE_STALE`/`E_LEASE_EXPIRED`），bridge 只报告
   drift，不修 `owner.json`、不修 registry、不改投。
4. 换届/transfer 期间的在途消息绑定当时 lease/epoch；epoch 变化后不自动改投。
5. role 名大小写不折叠；只接受显式声明的 role；未声明 = 拒绝。
6. role 寻址开启后仍保留 `to_session` 优先；role 只作为显式授权后的补充。

**验收锚点**：fail-closed 矩阵（holder 不一致、lease 过期、epoch 回退、role 撤销、未声明 role、
大小写变体、drift）；“不回退 session”负向测试；P3 指标记录（14 天 lag/dedupe/ordering/drift）。

**回退**：把 `roleAddressing` 改回 `off` 并清空 `roleBindings`；在途消息按失败处理，不重放成 session。

### 2.6 Q6 — 仓外 state，保留 ≥ journal

**裁定**：bridge 的映射/游标/幂等键/回执缓存放在**仓外本地 state 目录**；保留期不得短于
MF journal 的保留期；state 是派生数据，必须可从两侧日志 + 幂等键重建，丢失不丢消息。

**规范性约束**：

1. `stateDir` **必填**、绝对路径、词法上位于仓库之外；P0 不自动创建目录；realpath/符号链接检查
   在 P1 落地（ADR §3.1/§7.6）。
2. 推荐路径（不强制、必须显式配置）：Windows `%LOCALAPPDATA%\mail-fabric-bridge\<realm>`；
   WSL `$XDG_STATE_HOME/mail-fabric-bridge/<realm>`。不得放进 DSH profile、maildir、
   `.session-mailbox`、仓库或同步盘。
3. 新增 `retentionDays`（默认 `0` = 不自动删除，等价继承 journal 的无界默认）：生产建议配
   `30`，并把 journal 的 `max_age_days` 调到 ≤ 30。校验规则：
   - journal `max_age_days = 0`（不删/无界）时，bridge 只能配 `0`；
   - journal `max_age_days > 0` 时，`retentionDays >= journal max_age_days`；
   - `retentionDays = 0` 必须显式（默认即此值），不得把“短保留”当默认。
   清理默认 dry-run，`--apply` 才执行；清理不得删未确认/未结算的幂等键。
4. 写路径 tmp + rename 原子写；半条记录视为未完成，重放而不是猜测；崩溃恢复从已确认游标继续，
   幂等键先持久化后发送（write-ahead）。
5. state 不含秘密（RIK/SAK 私钥、DPAPI、token、消息正文之外的凭据）；备份与 journal 同等级，
   不单独进仓库。
6. 停机恢复：保留期必须大于最大计划停机时间；不足时先扩保留期或停写，不静默丢消息。

**验收锚点**：config 测试（缺 stateDir、相对路径、仓内路径、缺 repoRoot、retention < journal、
无界显式配置）；原子写/崩溃重放测试（P1）；重建演练（M5.2）。

**回退**：停 bridge，保留 state/journal 供重建；删除 state 目录只丢缓存，不丢消息。

## 3. bridge 默认值与测试变更（跨仓规范）

> 本节是给 `dsh-custom-plugins` 的**变更规范**，本会话不写该仓。P0 骨架现存于
> `..\dsh-custom-plugins-mail-fabric-bridge`（branch `feat/mail-fabric-bridge-skeleton`，
> base `dsh-custom-plugins` `429e647`），其 `BRIDGE_DEFAULTS` 注释仍写 “Q1–Q6 stay owner
> decisions”，需按本节更新。建议另派一个独立会话/工作树执行，并在 mail-fabric 侧只保留本规范。

### 3.1 逐字段默认值

| 字段 | 现值（P0 骨架） | 目标默认/规则 | 依据 | 必配测试 |
|---|---|---|---|---|
| `enabled` | `false` | 不变；true 仍 `E_SKELETON_NOT_LIVE`（P0） | ADR §6 | flag 关闭空操作；true 拒绝 |
| `realm` | `'win-a'`（注释“Q1 占位”） | `'win-a'`，**已裁定**；注释改为 ADR addendum §2.1；拒绝多 realm/运行期切换 | Q1 | 默认值；非法 realm；双 realm 拒绝 |
| `principal` | `'dsh-bridge'`（注释“Q2 占位”） | `'dsh-bridge'`，**已裁定**；作为稳定别名/审计名，不是 wire `from.id`（§2.2） | Q2 | 默认值；非法 principal |
| `sakKeyId` | 无 | 新增；启用签名时必填；作为 `from.key_id` 的稳定值，与 SAK 证书 subject 绑定，且不得出现在 trust 的 `revoked_key_ids`；命名体现 `dsh-bridge` 别名 | Q2 | 缺省/被吊销/与 subject 不匹配拒绝（P1） |
| `direction` | `'outbound-mirror'` | 不变；显式拒绝 `inbound-*`/`bidirectional`（含负向测试） | Q3/Q4 | 拒绝 inbound；错误码稳定 |
| `dryRun` | `true` | 不变；P0 强制 true，false 拒绝 | ADR §6 | `dryRun=false` 拒绝 |
| `roleBindings` | `[]` | 默认 `[]`；非空只在 `roleAddressing=holder-verified` 时允许 | Q5 | 空/未声明/重复/大小写冲突 |
| `roleAddressing` | 无 | 新增；默认 `'off'`；仅接受 `'off'`/`'holder-verified'` | Q5 | 默认 off；非法值；绑定非空但 off 拒绝 |
| `stateDir` | 必填、绝对、仓外 | 不变；补 realpath/符号链接检查（P1）与 retention 校验 | Q6 | 仓内/相对/缺省/符号链接（P1） |
| `retentionDays` | 无 | 新增；默认 `0`（不删除）；journal 无界时只能 `0`；否则 `>= journal max_age_days`；生产建议 30 | Q6 | 小于 journal 拒绝；无界配对；清理 dry-run |
| 入站 | 未实现 | 保持未实现；不引入 inbound 配置开关 | Q4 | 静态扫描无 append/claim/wake |

### 3.2 文档/测试同步项

1. `config.mjs`：删除 “Q1–Q6 stay owner decisions”/“placeholder” 注释，改为
   “ADR §9 已由 `docs/integration-decisions-20261213.md` 裁定，bridge 默认值按该 addendum”。
2. `tests/config.spec.mjs`：把 `ADR placeholder defaults` 测试改名为
   `accepted ADR defaults (addendum 2026-12-13)`；保留断言值，新增 §3.1 的负向用例。
3. `README.md`：Q1–Q6 表从“占位/待 owner”改为“已裁定 + 落点”；新增 retention/roleAddressing/
   sakKeyId 行；`from`/`signer` 歧义段改为 §2.2 的 wire 结论（`dev-<uuid>` + `ext.dsh_bridge`）。
4. `tests/boundary.spec.mjs`：保持/加强静态扫描（无 fs/网络/进程/唤醒/凭据/MF import）；新增
   “无 inbound 路径、无 wake、无 claim”的断言。
5. 变更只落 `dsh-mail-fabric-bridge/**`；不合并进 mail-fabric、不改 `dsh-session-mail`、
   不 live、不 push。

### 3.3 派单边界

- mail-fabric 本会话：只产出本文与路线图；**不写** `dsh-custom-plugins`。
- bridge 变更：另派独立会话/工作树（建议 branch `feat/mail-fabric-bridge-decisions-20261213`，
  从 `feat/mail-fabric-bridge-skeleton` rebase），完成后回执“commit + 测试计数 + 未 push”。
- 若该 worktree 已被其他会话占用，先 `git worktree list`/`git status` 核对，再决定新建工作树，
  不覆盖他人未提交改动。

## 4. 阶段门槛（按裁定更新）

| 阶段 | 方向 | role 寻址 | 写入 | 退出门槛 |
|---|---|---|---|---|
| P0 离线导入 | —（只读快照） | off | 临时目录 | 100% 可解析、0 未映射、0 凭据落盘、快照 SHA256 |
| P1 shadow | DSH → MF | off | shadow journal | 连续 7 天差异全部分类、可重放、0 未知差异 |
| P2 canary | **DSH → MF only** | off（Q5） | 指定 direct 池 append | 3 天：0 重复/丢失/越权；wake 与 session-mail 单独运行一致；kill switch |
| P3 双跑 | DSH → MF | **P3 完成后评估**（Q5） | P2 + MF 方向 | 14 天：lag p95、dedupe 冲突 0、ordering 0、drift 未解决 0 |
| P4 cutover | 约定范围（出站） | 按 Q5 结论 | 按批准范围 | owner GO + P3 指标 + 保留期覆盖停机 + 回滚演练 |
| 入站 | **MF → DSH** | — | — | **必须先有独立 ADR（Q4）**；在此之前 NOT_IMPLEMENTED |

## 5. 不变量（重申，全部保持不变）

1. **单写者**：bridge 不写 `owner.json`、`.presence`、`.wake.json`、`.ledger`、`.claims`。
2. **映射可重建**：bridge state 是索引/缓存，删除后从两侧日志 + 幂等键重建。
3. **不复制策略/凭据**：RIK/SAK、DPAPI、`.credentials.yaml`、token 不跨边界、不进仓库/日志。
4. **两个去重域独立**：跨边界只承诺 at-least-once + bridge 幂等，不承诺端到端 exactly-once。
5. **wake 只在 session-mail 结算**：MF ack/receipt 不是 wake；bridge 回执不出现 `woke: true`。
6. **协议冻结**：`spec/`、`mf/1.0.0`、wire `mf/0` 不动；本 addendum 不新增 wire 类型。

## 6. 后续未决（不属于 Q1–Q6）

| # | 事项 | 归属 | 备注 |
|---|---|---|---|
| A | bridge wire principal 最终选 `dev-<uuid>` 还是 `session-<uuid>` | bridge ADR / M1.3 | 两者都 spec 合法；推荐 `device`；`dsh-bridge` 仅作别名 |
| B | SAK 签发/轮换/吊销的具体离线 runbook 与工具 | M1.3 | 合成密钥先行；不碰生产密钥 |
| C | `retentionDays` 的部署取值 | 各部署 owner | 默认 30；必须 ≥ journal；0 需显式 |
| D | holder 一致性如何在两侧不做双向同步的前提下机械证明 | Q5 / P3 设计 | 每次寻址前双侧读 + 审计，不写回 |
| E | MF → DSH 独立 ADR | Q4 | 未接受前不得开工 |

## 7. 验证与回滚（本文自身）

- 变更仅文档：`git diff --stat` 应只有 `docs/integration-decisions-20261213.md`、
  `docs/max-hardening-roadmap-20261213.md`、`docs/README.md`（索引）。
- 静态核对：`npm run verify:freeze` PASS（`spec/` 未动）、`npm run boundary:check` PASS、
  `npm run lint:spec` PASS；不运行 bridge、不启动服务、无网络、无 push。
- 文档内链接全部相对路径且目标存在；Q1–Q6 与 ADR §9 一一对应。
- 回滚：revert 本文提交或删除 worktree/分支；无外部状态需要恢复。

## 8. 验收清单（bridge 实施阶段）

- [ ] bridge config 默认值 = §3.1；注释不再出现“placeholder/待 owner”。
- [ ] `direction` 拒绝入站；无 inbound append/claim/wake 路径（静态扫描）。
- [ ] `roleAddressing` 默认 `off`；开启需显式绑定 + 双侧 holder 一致；失败不回退 session。
- [ ] `stateDir` 必填/绝对/仓外；`retentionDays` 校验 ≥ journal；清理默认 dry-run。
- [ ] SAK subject == `from`；`sig.key_id == from.key_id`；`dsh-bridge` 仅在 `ext`/审计出现。
- [ ] 代码/配置/日志/测试夹具无 RIK/SAK 私钥、DPAPI、`.credentials.yaml`、完整 token。
- [ ] 同一源消息重放 10 次，目标侧只消费一次、MF 侧只出现一次 envelope（P1/P2）。
- [ ] 停 bridge 30 分钟后恢复：DSH 本机投递无中断；镜像从游标续传，0 丢失、0 重复消费。
- [ ] role 换届/lease 过期：两侧一致 fail-closed，无 session 回退。
- [ ] kill switch 演练：停 bridge 后两侧独立健康；恢复不回放已结算消息。
