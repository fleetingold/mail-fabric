# DSH Mail Fabric v2 — P0 迁移、双跑、切换与回滚

- **状态**：P0 草案；待 owner 评审。**本单不执行迁移**，只定义方案/判据/演练。
- **日期**：2026-12-11
- **范围**：v1 `.session-mailbox` → v2 Realm/Broker；Bridge 映射；影子导入；双跑；切换；回滚；v1 退役
- **不在范围**：代码实现、具体脚本、生产窗口执行、凭据迁移（**不迁移凭据**）
- **关联**：主设计 §15；v1 `PROTOCOL.md` §6（数据治理四规则）；ADR-005（role）、ADR-006（投递）
- **只读声明**：只新增文档；不写实现、不安装、不改 mailbox、不 push；不含真实消息/密钥。

---

## 1. 原则（不可妥协）

| # | 原则 | 含义 |
|---|---|---|
| M1 | **不丢信** | 已接受/未消费的消息必须可投递；迁移不删证据 |
| M2 | **不重复消费** | 迁移/双跑/回滚都靠映射 + 去重；宁可延迟不可双消费 |
| M3 | **单写者** | 同一时刻一个 inbox 只有一个写入者（v1 或 Bridge/v2） |
| M4 | **history 与 watermark 同批** | 消息行与 cursor/claim 状态同一变更批次，禁止先删行后改游标 |
| M5 | **未认领/不可达行原地不动** | 默认不删/不搬；每条移动行进 manifest |
| M6 | **fail-closed** | 计数/哈希/映射不一致 → 停手，不切换 |
| M7 | **可回滚** | 切换前完成回滚演练；回滚不依赖“再猜一次” |
| M8 | **不迁移凭据/密钥** | 模型凭据/Windows DPAPI/WSL 密钥不跨 realm 复制 |
| M9 | **legacy 不冒充 native** | v1 无签名消息标记 `legacy`，只在本 realm 内；不跨 realm |
| M10 | **证据可复跑** | 快照/清单/哈希/命令/时间戳；证据放仓外 |

---

## 2. v1 现状盘点

### 2.1 目录与对象

| 对象 | 路径（示例） | 语义 | 迁移处置 |
|---|---|---|---|
| 角色收件箱 | `to-main.jsonl`、`to-split.jsonl`、`to-harness.jsonl`、`to-cetc-framework-ui*.jsonl` | 方向化 JSONL；role 收件 | 导入为 realm inbox（role） |
| 会话暂存池 | `direct/<sessionId>.jsonl` | 按 session 的离线/点对点信 | 导入为 realm inbox（session） |
| 归档 | `to-*.archive-YYYYMMDD.jsonl`、`archive/` | 已处理/轮换归档 | 只读导入/索引；不投递 |
| 认领 | `.claims/<role>/<msgId>.json` | claimed/delivered/consumed/failed | 映射为 dedup/receipt 初始状态 |
| 游标 | `.cursor.<role>.json` | “已全部投递的前缀长度” | 映射为 consumer offset；与 history 同批 |
| presence | `.presence/<sessionId>.json` | 2s 心跳/8s TTL/pid | 丢弃，运行时重建 |
| ledger | `.ledger/<YYYY-MM-DD>.jsonl` | 投递/结算元数据 | 只读导入审计归档 |
| 名册 | `owner.json` | main/split/... + roleOwners | 迁移为 membership/初始 claim 提示 |
| 轮换 | `.rotations/*.json` | 换届审计 | 只读归档 |
| 跨 agent | `peers/*.json` | MCP 适配器 last-seen | 不当作 realm peer；按需映射 agent 身份 |
| 唤醒 | `.wake.json`、`.liveness/` | 运行时控制 | 不迁移 |
| 迁移工具 | `migrate-stalled-prefix.ps1` | v1 停滞前缀迁移 | 作为 §6 规则参考实现；不直接复用到 v2 |

### 2.2 v1 消息字段（示例）

```json
{"id":"20261211-115836-e5fb9e4c","ts":"2026-12-11T11:58:36","from":"主库","from_session":"session-...","topic":"info","body":"...","expect":"ack","reply-to":"20261211-...","page":null}
```

- `id` 不是 UUID；v2 需要新 `msg_id` + 映射。
- `from`/`from_session` 无签名；不能证明来源。
- `reply-to` 是 v1 id；需要双向映射。
- `topic` 无枚举校验；可能任意字符串。
- `body` 明文；无大小上限（v1 无强制）。
- 无 realm、无签名、无 TTL、无回执状态机。

### 2.3 v1 的已知边界

- 同机 + 本地文件系统；跨机共享 maildir 不可行（v1 `design-2026-09-18-cross-process-delivery.md:61`）。
- 文件权限是全部访问控制；无认证/加密/签名（v1 `SECURITY.md`）。
- `owner.json` 是纪律层，不是安全边界；可被同目录写者改写。
- 多进程 claim 依赖 `wx` + atomic rename + pid；跨机无效。
- 唤醒预算/注入语义与 DSH 版本相关。

---

## 3. 不兼容点（必须显式处理）

| # | v1 | v2 | 处置 |
|---|---|---|---|
| I1 | 无 realm | 地址必须带 realm | 导入时补 `origin_realm`；本地简写不跨 realm |
| I2 | 无签名 | Ed25519 envelope | legacy 用 `legacy` 信任级 + 导入签名；不冒充 native |
| I3 | `id` 格式任意 | UUIDv7 | 新 id + `ext.legacy_id` + 映射表 |
| I4 | `from_session` 自动盖戳 | SAK 证书绑定 | legacy 标记；native 必须链验证 |
| I5 | `owner.json` 授权 | realm membership + role lease | 仅初始 claim 提示；需显式确认 |
| I6 | cursor = 已投递前缀 | per-message 状态 + dedup | 逐消息映射；history/watermark 同批 |
| I7 | claim 文件 | dedup/receipt 表 | 终态映射；未结算按未投递 |
| I8 | 无 TTL | TTL | 导入时设默认 TTL；过期策略 |
| I9 | 无跨 realm | realm/peer | legacy 不跨 realm；native 显式 peering |
| I10 | 四态回执 | accepted/delivered/consumed/... | 映射表 + 客户端适配 |

---

## 4. 目标映射

### 4.1 地址

| v1 | v2 |
|---|---|
| role `main` | `mf://win-a/role/main`（本地简写 `role:main`） |
| `to_session` | `mf://win-a/session/<session-id>` |
| `direct/<sessionId>` | realm inbox（session） |
| 无 `to_session` 的 role 信 | role 地址；解析到初始/当前 lease holder |
| `from: "主库"` + `from_session` | `from.realm=win-a`；`from.kind=session`（若有 session）或 `legacy`（无 session） |
| `reply-to` | `reply_to`（映射后的 v2 id） |

### 4.2 消息

| v1 字段 | v2 字段 | 规则 |
|---|---|---|
| `id` | `id`（新 UUIDv7）+ `ext.legacy_id` | 映射表；`msg_id` 全局唯一 |
| `ts` | `issued_at` | 本地→UTC；保留原值 |
| — | `expires_at` | `ts + TTL`（默认 task 7d/info 24h；可配） |
| `from` | `from.kind=legacy` + `from.id=legacy:<v1-from>` | 无 session 时；`ext.legacy_from` |
| `from_session` | `from.kind=session` + `from.id` | 若 session 存在；否则 legacy |
| — | `from.realm=win-a` | 导入 realm |
| `to_session` | `to.kind=session` + `to.id` | 目标 session 不存在 → orphan/保留 |
| role 收件箱 | `to.kind=role` + `to.id=<role>` | 解析到 lease holder |
| `topic` | `topic` | 基础枚举；未知 → `x-legacy-<slug>`（≤64） |
| `body` | `body` | UTF-8；超 64KiB → 截断？**不**；标记 `E_TOO_LARGE`/分段？见 §11 |
| `expect` | `expect` | 缺省 `ack` |
| `reply-to` | `reply_to` | 映射表；找不到 → `null` + `ext.legacy_reply_to` |
| `page` | `headers.page` | 可选 |
| — | `headers.classification=legacy` | 明确信任级 |
| — | `sig`/`cert` | 由 `legacy-import` 密钥签（见 §4.3） |

### 4.3 legacy 信任表示

- v1 消息无签名；不能证明原发送者。
- 迁移时由 Bridge 用 **legacy-import key**（realm RIK 签发的专用 SAK，`capabilities=["import"]`）签一个 v2 envelope：
  - `from.kind=legacy`，`from.id=legacy:<v1-from>`，`from.key_id=legacy-import`；
  - `ext.legacy_id`、`ext.legacy_from_session`、`ext.source_file`、`ext.source_line`；
  - `headers.classification=legacy`；
  - `sig` 是“Bridge 导入认证”，不是原发送者认证；
  - `cert` 链到 realm RIK。
- v2 客户端展示 `legacy`；**禁止跨 realm**；**禁止**自动执行高风险动作。
- 若 v1 消息超 64KiB：不截断；在 v2 中作为 `attachment` 引用或 `legacy-large` 存储，主 envelope 放摘要/引用；见 §11。

### 4.4 claim/cursor

| v1 状态 | v2 状态 |
|---|---|
| claim `consumed` | dedup + receipt `consumed`（终态） |
| claim `failed` | dedup + receipt `failed`（终态） |
| claim `delivered` | dedup + inbox `delivered`（待 consumed） |
| claim `claimed` 未 delivered | 视为未投递（queued）；不丢 |
| 无 claim + 行号 < cursor | 需要人工/规则判定：cursor 只代表“已投递前缀”，不等于 consumed；按 claim 优先，无 claim 则标 `legacy-unknown`，不自动当 consumed |
| 无 claim + 行号 ≥ cursor | 未投递；导入 queued |
| cursor | 新 consumer offset；与 history 同批；不得越过未投递行 |

> **关键**：v1 cursor 是“已全部投递的前缀”，不是“已消费”。迁移不能把 cursor 当 consumed，否则丢消费。按 §2.3/M4 处理，逐行 manifest。

---

## 5. 迁移架构

```
┌────────────────────────── Realm win-a ──────────────────────────┐
│  v1 .session-mailbox (JSONL)                                     │
│        │ 只读（影子期）                                            │
│        ▼                                                         │
│  mf-bridge (single writer) ──► v2 Broker (win-a) store           │
│        │                         │                               │
│        │ 回滚时反向导出           │ v2 inbox/receipts/roles       │
│        ▼                         ▼                               │
│  v1 inbox (cutover 前唯一写者)   v2 clients                      │
└──────────────────────────────────────────────────────────────────┘
```

- **影子期**：v1 是唯一投递权威；Bridge 只读 v1 → 写 v2 shadow（不投递/不唤醒）；v2 只读验证。
- **双跑期**：v1 仍是生产权威；v2 只处理显式测试地址/影子；**不把同一消息同时投给 v1 和 v2 的同一会话**。
- **切换后**：v2 是唯一投递权威；v1 只读；Bridge 停止写 v1（除回滚）。
- **Bridge 是唯一跨系统写者**；v1 插件在切换前保持主写，切换后停写。

> “双跑”在本文定义为**两套系统并行运行、单一路径投递**；不是双写/双投。若 owner 要真正的双投，需要 per-message `delivery_owner`，风险高，列为开放决策。

---

## 6. 阶段

### M0 盘点/批准（P0 后，1–2 天）

- 只读盘点 v1 目录、文件、行数、大小、角色、session、claim/cursor 状态；
- 确认迁移范围（哪些 role/session/归档）；
- owner 批准迁移窗口/回滚策略；
- 产物：inventory（JSON/CSV）+ 计数口径 + 证据路径。

### M1 快照/演练（1 天）

- 复制（不移动）`.session-mailbox` 到只读快照；计算每文件 sha256；
- 在隔离环境跑 Bridge 影子导入（不投递）；
- 演练回滚（用快照/测试消息）；
- 产物：snapshot manifest、哈希、Bridge 版本、演练记录。

### M2 影子导入（2–3 天）

- Bridge 只读 v1，导入到 v2 shadow store；
- 映射 v1 id ↔ v2 id、reply_to、claims、cursor、roles；
- 对账：文件/行/角色/session/状态/哈希；差异逐条 manifest；
- v2 不投递/不唤醒；只读 UI/查询验证；
- 产物：import manifest、diff=0（或批准例外）、shadow 查询报告。

### M3 双跑/影子观察（建议 14 天）

- v1 生产权威继续；Bridge 持续增量导入（只读 v1）；
- v2 影子接收/验证/查询；可选测试 role/session 做端到端（显式地址，不影响生产）；
- 指标：丢信=0、重复消费=0、映射失败=0、role 冲突=0、延迟/积压；
- 产物：每日对账、指标、异常清单；owner 每周 review。

### M4 切换窗口（2–4 小时，owner 指定）

1. 预检：v1 无在飞写入；Bridge 追平；快照；回滚演练已过；
2. 冻结 v1 写（禁用插件/只读）；排空 v1 inbox 到会话；
3. 最终增量导入；对账（计数/哈希/映射/claims/cursor）；
4. 启用 v2 客户端；v2 Broker 主投递；v1 只读；
5. 冒烟：本地/跨 role/跨 realm（若已 peering）/回执/role claim/离线；
6. 观察 72h；异常 → 回滚。

### M5 切换后（30 天）

- v1 只读保留；v2 主用；
- 回执/审计/队列监控；
- 处理 legacy/orphan/超大字消息；
- 产物：切换报告、遗留清单、回滚窗口关闭记录。

### M6 退役（owner 批准后）

- 归档 v1 目录（不删）；保留只读导出；
- 撤销 v1 插件/脚本；保留快照与 manifest；
- 更新 AGENTS/PROTOCOL 指向 v2（**本单不做**，后续单独任务）。

---

## 7. 数据治理（对齐 v1 §6）

1. **同批迁移**：任何“退役停滞前缀/压缩收件箱/重算 cursor”动作，history 与 watermark 必须同一批次；禁止先删行后改游标。
2. **保交付**：迁移不得丢未送达的信；判据 = 离线收件人下次物化仍能收到；回归可复跑。
3. **未认领/不可达行原地不动**：默认不删/不搬；每条移动行进 manifest。
4. **fail-closed**：重算 cursor 覆盖不了保留前缀 → 停手、不写游标；宁可留停滞。
5. **只增不删**：归档/导出不删除原文件；证据保留。
6. **逐行 manifest**：`{source_file,line_no,v1_id,v2_id,state,hash,ts,operator}`；可对账。
7. **不迁移凭据/密钥**：模型凭据、DPAPI、TLS 私钥、`.credentials.yaml` 不进入迁移包。

---

## 8. 单写者与循环防护

- **影子期**：v1 插件写；Bridge 只读；v2 shadow 只读。
- **双跑期**：v1 插件写；Bridge 只读导入；v2 测试地址独立；**不**把 v2 消息写回 v1。
- **切换后**：v2 写；v1 只读；Bridge 停写 v1（除回滚）。
- **回滚期**：v1 写；v2 停投递；Bridge 把未消费 v2 消息导出到 v1；v1 插件恢复。
- **循环防护**：映射表 + `ext.bridge_id` + `ext.direction`；同一 v1 id 不二次导入；同一 v2 id 不二次导出；检测到循环 → 停手。
- **唤醒**：影子/双跑期 v2 不唤醒；切换后按 v2 策略；避免双唤醒。
- **回执**：双跑期 v1 回执为准；v2 回执只用于影子对账；切换后 v2 为准。

---

## 9. 切换前置条件（硬门）

| 门 | 判据 |
|---|---|
| G1 快照 | 全目录快照 + 每文件 sha256；可恢复 |
| G2 对账 | 文件/行/角色/session/claim/cursor 计数一致；差异有批准 |
| G3 映射 | v1 id ↔ v2 id 100% 可解析；reply_to 链完整（或标记 orphan） |
| G4 回滚演练 | 在隔离环境成功回滚；时间/步骤/验证有记录 |
| G5 权限 | v2 store 0700/0600；无 777；WSL 不 `/mnt/c` |
| G6 密钥 | RIK/SAK 已生成/保管；legacy-import 证书就绪 |
| G7 客户端 | v2 客户端可发/收/回执/role；旧客户端兼容策略 |
| G8 owner GO | 窗口/回滚/范围明确；生产变更批准 |

---

## 10. 回滚

### 10.1 触发

- 丢信/重复消费/映射错误/role 双主/权限异常/客户端不可用；
- 切换后 72h 内；或 owner 决定。

### 10.2 步骤

1. 停止 v2 投递/唤醒（保留 store/审计）；
2. 导出未 `consumed` 的 v2 消息 + 回执 → Bridge；
3. Bridge 转回 v1 JSONL：
   - 原 v1 消息 → 原 v1 id（映射表）；
   - v2 原生消息 → 合成 v1 id `mf2-<uuid>`；
   - 保留 reply_to 链；
4. 恢复 v1 cursor/claim：**不得越过未投递行**；fail-closed；
5. 重新启用 v1 插件；v1 主投递；
6. 对账：消息数/状态/映射；重复由映射表标注；
7. 观察；修复后再次切换需重新走门禁。

### 10.3 回滚判据

- 未消费 v2 消息 100% 导出（manifest）；
- v1 可投递/可消费；
- 无重复消费（映射去重）；
- 回滚在目标窗口内完成（建议 ≤2h，演练验证）；
- 证据完整。

### 10.4 回滚不做什么

- 不删除 v2 store/审计；
- 不重置密钥；
- 不把 v2 已消费消息重新投给 v1（避免重复）；
- 不修改历史已归档文件。

---

## 11. 边界数据

| 类型 | 处置 |
|---|---|
| 超大 body（>64KiB） | 不截断；存 `legacy-large` blob（加密/ACL），envelope body 放摘要 + 引用；或标记需人工处理；不跨 realm |
| 非法 UTF-8/坏行 | 跳过并进 `quarantine` + manifest；不静默丢 |
| 重复 v1 id | 以文件+行号区分；映射表保留冲突；人工裁定 |
| unknown topic | `x-legacy-<slug>`；不跨 realm |
| orphan session/role | 保留为 orphan inbox；不投递；可查询/人工处理 |
| 归档/ledger | 只读导入/索引；不参与投递；可审计 |
| 附件（v1 无） | 无；v2 附件只引用 |
| 凭据/密钥 | **不迁移**；发现即隔离/告警 |

---

## 12. 角色/名册迁移

- `owner.json.main/split/...` → realm membership 提示；不自动授权；
- `roleOwners` → 初始 claim 提示（epoch=1），校验 session 存在且属于本 realm；
- 无法解析 → role unowned；显式 `role.claim`；
- `main` 先迁移（协调线），其他 role 按需；
- 切换前确认每个活跃 role 有 holder 或明确 unowned；
- 不共享 Windows roster 到 WSL；WSL 独立 registry（ADR-005）。

---

## 13. 测试与演练

| ID | 场景 | 期望 |
|---|---|---|
| M-T1 | 快照/恢复 | 每文件哈希一致；可读 |
| M-T2 | 影子导入 | 行数/状态/映射一致；无投递 |
| M-T3 | claim 映射 | consumed/failed/delivered/claimed 正确 |
| M-T4 | cursor 映射 | 不越过未投递；history/watermark 同批 |
| M-T5 | reply_to 链 | 双向映射；orphan 标记 |
| M-T6 | 超大/坏行 | quarantine + manifest；不丢 |
| M-T7 | 双跑 14 天 | 丢信=0、重复消费=0、映射失败=0 |
| M-T8 | 切换 | v2 收发/回执/role；v1 只读 |
| M-T9 | 回滚 | 未消费消息导出；v1 可消费；无重复 |
| M-T10 | 权限/密钥 | 0700/0600；无凭据迁移；legacy 签名 |
| M-T11 | WSL | 不读 Windows mailbox/role；独立 store |
| M-T12 | 循环 | 不二次导入/导出；停手告警 |

**演练要求**：至少一次全量切换+回滚演练（隔离环境），用真实规模快照；证据含命令/时间/计数/哈希。

---

## 14. 时间线与工作量（估算）

| 阶段 | 时长 | 备注 |
|---|---|---|
| M0 盘点/批准 | 1–2 天 | 只读 |
| M1 快照/演练 | 1 天 | 隔离环境 |
| M2 影子导入 | 2–3 天 | 含对账 |
| M3 双跑 | 14 天（建议） | 生产 v1；v2 影子/测试 |
| M4 切换 | 2–4 小时窗口 | owner GO |
| M5 切换后 | 30 天 | v1 只读 |
| M6 退役 | owner 批准后 | 归档不删 |

> 与主设计 §17 的 P2/P4 对应；双跑窗口是 D9 开放决策。

---

## 15. 开放决策

| # | 决策 | 推荐 | 需 owner |
|---|---|---|---|
| MD1 | 双跑语义 | **影子/单路径投递**（非双投） | 是 |
| MD2 | v2→v1 合成 id | `mf2-<uuid>`；映射表保留 | 是（可授权） |
| MD3 | 双跑窗口 | 14 天 | 是（D9） |
| MD4 | v1 只读保留 | 30 天 | 是 |
| MD5 | legacy 消息展示/审批 | 明确 `legacy`；高风险需人工 | 是 |
| MD6 | 初始 role holder | `roleOwners` 提示 + 显式确认 | 是 |
| MD7 | 超大消息处置 | legacy-large blob + 引用；不跨 realm | 是 |
| MD8 | 归档/ledger 导入 | 只读索引；不投递 | 可授权 |
| MD9 | 切换窗口时长 | 2–4h；按演练 | 是 |
| MD10 | 回滚时限 | ≤2h（演练验证） | 是 |

---

## 16. 参考

- 主设计 `docs/计划/DSH-Mail-Fabric-v2-P0-设计-20261211.md` §15。
- v1 `PROTOCOL.md` §6（数据治理四规则）、§3.8/§3.10（claim/回执）。
- v1 `migrate-stalled-prefix.ps1`（参考实现；不直接复用）。
- ADR-005（role）、ADR-006（投递）、测试矩阵。
