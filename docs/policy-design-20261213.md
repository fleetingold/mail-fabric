# Peer / Topic / Role 版本化方案（设计稿）

- **状态**：Draft（方案文档，**不实现**）
- **日期**：2026-12-13
- **基线**：`master` @ `37b85ca`；worktree `mail-fabric-policy-design`，分支 `docs/policy-design-20261213`
- **骨架 commit**：`d398e1c`（`docs(policy): skeleton for peer/topic/role versioning design`）
- **性质**：只写文档。**不改 `spec/`、不写实现、不 push、不改 `mf/1.0.0` 冻结面。**
- **上游依据**：`spec/protocol-v0.md`（`mf/0`，冻结于 `mf/1.0.0`）、`spec/errors.v0.json`、
  `spec/schemas/envelope.v0.schema.json`、ADR-001/004/005/006、`docs/realm-boundary-v0.md`

> **本切片只方案，不实现。** 下文出现的字段名、错误码映射、状态机、判定顺序均为**提案**，
> 不代表 `mf/0` 已具备该能力；任何落地须先有新 owner 决策 + 新 release identity（见 §9）。

## 0. 关键决策一览

| ID | 决策 | 依据/理由 |
|---|---|---|
| K1 | 新能力放**新声明的顶层字段** `policy`，不放 `ext`、不放 `from`/`to` 内部 | `from`/`to` 是 `additionalProperties:false`；`ext` 未知键被忽略；顶层才可扩展 |
| K2 | wire 主版本保持 `v=0`，用**次版本 + capability** 承载；`policy.v` 独立版本号 | `v` 是 `const 0`，改主版本等于重开协议 |
| K3 | **拒绝降级**：能力缺失 → `E_UNSUPPORTED`，禁止静默放行 | 协议已有此原则，本文把它落到 policy 面并补发送侧门禁 |
| K4 | role 授权 = **registry + lease + epoch/fence**，wire 只带**证明引用**，不复制 registry 状态 | 对齐 ADR-005；跨 realm 不共享 holder/epoch |
| K5 | topic 从"过滤器"升级为**可授权命名空间**，默认拒绝，无通配符 | 现状明确禁止 topic 当授权，需要显式模型 |
| K6 | principal 绑定 = **SAK 证书 subject + 有效 lease + topic scope** 三元同时成立 | 单靠 `from` 无法证明 role |
| K7 | 跨 realm role **只认 RIK 签名 grant**，默认无 grant 即不可达 | ADR-005 D-005.6；W4 不许共享 registry |
| K8 | 迁移走 **off → observe → enforce** 分阶段，每阶段单开关可回滚 | 不能一次性切断 v0 对端 |

---

## 1. 现状：已有字段与缺口

### 1.1 wire 里已有的

| 能力 | 位置 | 现状 |
|---|---|---|
| realm / kind / id 地址语法 | `spec/protocol-v0.md:96-106` | 已有，`kind` 含 `role`；无通配路由（`:111`） |
| 信封 `from`（principal） | `spec/protocol-v0.md:185-188`；`spec/schemas/envelope.v0.schema.json:93-103` | `realm/kind/id/key_id`，**无 role 声明**，`additionalProperties:false` |
| 信封 `to`（destination） | `spec/protocol-v0.md:189-190`；schema `:104-113` | `realm/kind/id`，**无 epoch/fence**，`additionalProperties:false` |
| `topic` 枚举与自定义 | `spec/protocol-v0.md:191`、`:232-237`；schema `:71-91` | 有枚举；自定义 `^x-[a-z0-9]+-[a-z0-9-]{1,48}$` |
| `headers.role_epoch` | `spec/protocol-v0.md:255`；schema `:158` | 字段存在、**语义未定义**、可省略、非必选 |
| `ext`（签名扩展） | `spec/protocol-v0.md:199`、`:262`；schema `:45` | 已进签名集（D-09），但未知键"忽略" |
| 未知字段禁令 | `spec/protocol-v0.md:136-137` | 未知顶层字段**必须忽略**，且**不得用于授权/路由** |
| 版本与能力协商 | `spec/protocol-v0.md:61-69` | `version:{min,max}` 取交集；能力缺失 → `E_UNSUPPORTED`；**禁止静默降级** |
| v0 已有 `role-federation` 能力名 | `spec/protocol-v0.md:66` | 名字占位，语义未定义 |
| 策略检查位 | `spec/protocol-v0.md:222-223`（验证顺序第 7 步） | 只有占位，无输入契约 |
| 错误码（已定义未实现） | `spec/errors.v0.json:175-218` | `E_ROLE_CONFLICT(3004)`…`E_FENCE_STALE(3008)` 全在表内 |
| 去重与重放 | `spec/protocol-v0.md:352-367`、`:369-377` | msg 级 dedup + `(realm,key_id,nonce)` 重放缓存，24 h |
| 角色权威设计（未进 wire） | `docs/v2-p0/ADR/ADR-005-Role注册与租约-20261211.md:34-107` | registry/lease/epoch/CAS/grant 已定 |
| 边界规则 | `spec/protocol-v0.md:455-475` | W2 禁共享 maildir/roster；W4 每 realm 独立 role 命名空间；W5 仅 loopback/unix |
| 冻结时的显式延期 | `spec/protocol-v0.md:25-26`、`:493` | federation/role lease 明确"引用但不在此规范"，P3/P5 |

### 1.2 缺口清单

| ID | 缺口 | 证据（文件:行） | 影响 |
|---|---|---|---|
| G1 | `from` 无 role 声明：发送方无法证明"我以 role X 发言" | `spec/protocol-v0.md:185-188`；schema `:93-103` | 伪造 role（§3 T1）无解 |
| G2 | `to` 无 epoch/fence：收件方无法判断消息来自陈旧 holder | schema `:104-113` | 僵尸主/迟到消息无法拒绝 |
| G3 | `headers.role_epoch` 语义空转，且 headers 可整体省略 | `spec/protocol-v0.md:255`；schema `:158` | 无 fence 强制，无法当授权输入 |
| G4 | topic 明确只做过滤、拒绝当授权 | `spec/protocol-v0.md:237` | topic 级最小权限不可表达 |
| G5 | 未知字段"必须忽略且不得用于授权" → 任何叠加式扩展天然无效 | `spec/protocol-v0.md:136-137` | additive 扩展必须走**声明字段 + capability** |
| G6 | 第 7 步策略检查无输入契约、无判定顺序、无失败码细分 | `spec/protocol-v0.md:222-223`、`:229-230` | 实现可自由解释 → 互操作破裂 |
| G7 | 无 policy/authorization 对象；`ext` 键被忽略 | `spec/protocol-v0.md:199`；D-09 `:52` | 没有可作授权的签名材料载体 |
| G8 | 降级无禁令落到 policy 面：老对端忽略新字段后仍照常投递 | `spec/protocol-v0.md:68-69`（原则）vs `:136-137`（忽略规则） | 安全能力"降级即放行" |
| G9 | 角色撤销/过期没有 wire 公告契约（`lease` topic 只有名字） | `spec/protocol-v0.md:234-235` | 撤销靠带外，无法审计 |
| G10 | grant/revoke 只有 ADR 文本，无 schema、无错误映射、无续期语义 | ADR-005 `:167-187` | 跨 realm 角色无法互操作 |
| G11 | 无"能力必需集"概念：未知能力被忽略，`required` 语义缺失 | `spec/protocol-v0.md:63-69` | 对端无法强制对方具备 policy 能力 |

### 1.3 四个"似是而非"的现有近似物（为何都不能当授权）

1. **`ext`**：进了签名集（D-09），但协议同时说未知键忽略（`:199`）——签名只证明"没被篡改"，不证明"被理解"，故不可作授权。
2. **`headers.role_epoch`**：只是白名单里的可选整数（`:255`），无 holder、无 lease、无 registry 关联，可被发送方任意填写。
3. **SAK 证书 `capabilities`**：只约束"允许的操作"（`:218-219`），是身份能力，不是角色归属。
4. **`to.kind=role`**：只表达"投给某 role"，不表达"谁是该 role 的合法 holder"，路由与授权被混为一谈。

---

## 2. 版本化方案（提案）

三个正交维度，分别定版本：**wire（`v` + capability）**、**policy 语义（`policy.v`）**、**realm 策略模式（off/observe/enforce）**。

### 2.1 为什么只能做"顶层 additive"

证据链（全部来自冻结面，未改动）：

1. `v` 是 `const 0`（`spec/protocol-v0.md:181`；schema `:23`），换主版本＝重开协议，不叫 additive。
2. `from`/`to` 是 `additionalProperties:false`（schema `:102`、`:112`），**物理上无法**往里加 role/epoch，否则老接收方直接 `E_PROTO`。
3. 顶层 `additionalProperties:true`（schema `:49`），且协议规定未知顶层字段忽略（`:136-137`）——既允许扩展，又明确规定"忽略"。
4. 因此唯一位置是：**新增一个被显式声明的顶层字段**，并在同一 release 里把它加入签名集（现签名集见 `:203-205`）。

结论：`policy` 必须是**声明字段**，一旦声明就不再是"未知字段"，`:136-137` 的忽略规则不再适用；同时必须补一条新规则：**声明了但本端不支持 → 拒绝，不得路由**。否则"忽略"会变成降级通道。

### 2.2 `policy` 对象提案（v1）

```json
"policy": {
  "v": 1,
  "role": "main",
  "lease_id": "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "role_epoch": 7,
  "registry_epoch": 12,
  "topic_scope": ["task", "info"],
  "grant_id": null
}
```

| 字段 | 必需 | 规则 |
|---|---|---|
| `v` | 是 | policy 语义版本；本端支持 1，其他 → `E_UNSUPPORTED` |
| `role` | 是 | 复用 `role-name` 语法（`spec/protocol-v0.md:105`），**单 role** |
| `lease_id` | 是 | `lease-<uuid>`；同 realm 由 registry 校验，跨 realm 仅审计 |
| `role_epoch` | 是 | ≥1；对端 registry epoch 不一致 → `E_FENCE_STALE` |
| `registry_epoch` | 是 | 签发时本 realm registry 版本，用于检测拆分脑/回滚 |
| `topic_scope` | 否 | 省略＝该 role 的默认 scope；显式列出时必须为本端授权的**子集** |
| `grant_id` | 条件 | `from.realm != to.realm` 且 `to.kind=role` 时必需；否则 `E_REALM_DENIED` |

**不在 `policy` 里放**：holder 全量、registry 快照、presence、配额计数——这些要么是本地权威，要么会扩大泄漏面。

### 2.3 拒绝降级：四道门

| 门 | 位置 | 规则 | 失败码 |
|---|---|---|---|
| R1 声明门 | 解析/校验 | `policy` 键存在但本端不支持该 `policy.v` → 终止，不得"忽略后照常投递" | `E_UNSUPPORTED` |
| R2 能力门 | 握手/peer 记录 | 对端未声明 `policy/1` 而信封带 `policy` → 终止（落实 `:68-69`） | `E_UNSUPPORTED` |
| R3 钉住门 | 签名 peer 记录 | 已绑定 peer 的 `required_capabilities` 含 `policy/1`，对端缺失 → 拒绝，不许"临时降级" | `E_POLICY` |
| R4 发送门 | 本端发送前 | `enforce_send` 模式下，目标 peer 未声明 `policy/1` 时**本地拒绝**发 role 寻址/跨 realm 信封，不把风险丢给对端 | `E_UNSUPPORTED` |

补一条反模式禁令：**`ext.policy`、`headers.role_epoch` 一律不得作为授权输入**，出现即审计；`ext` 只能承载非授权元数据。

### 2.4 role registry + lease（对齐 ADR-005，不重设计）

- 每 realm 唯一权威 registry，Broker 独占写（ADR-005 `:34-38`）；wire **只带证明引用**。
- lease 有 `epoch`/`fence`，每次 claim/transfer +1；旧 epoch 写 → `E_FENCE_STALE`（ADR-005 `:59-62`）。
- `role_epoch` 与 registry 当前 epoch 不等 → 拒绝；`lease_id` 已过期 → `E_LEASE_EXPIRED`；无此 role → 发送侧统一 `E_ROLE_FORBIDDEN`（不区分"不存在"与"无权"，见 §3 T3）。
- **撤销公告**：`topic=lease`，payload `{state: granted|renewed|released|revoked|expired, role, lease_id, epoch, at}`，由 RIK 签名（realm authority）。
- **吊销是粘性的**：revoke tombstone 保留 ≥ `max(lease TTL, grant validity) + skew`，保留期内任何旧 `(lease_id, epoch)` 不得复活；排队中的 role 寻址消息改终态 `revoked`（`spec/protocol-v0.md:348`）。
- 交付时**再查一次** registry（受理时查一次不够）：受理→投递之间可能发生 revoke。

### 2.5 topic 授权

模型：`(realm, kind, role) × topic × direction(send|receive) → allow|deny`，**默认拒绝**。

| 场景 | 默认 | 依据 |
|---|---|---|
| 同 realm session→session，内置 topic | allow | 保持 v0 行为，不回归（`:234-235`） |
| 投给 role | deny，除非 lease/grant 的 `topic_scope` 覆盖 | G4 |
| 跨 realm（任意 kind） | deny，除非有 grant | ADR-005 `:95-101` |
| `x-` 自定义 topic | deny，除非逐条显式列出 | `:236` 要求"允许 by policy" |

- **无通配符**（v1）：不要 `x-vendor-*`，避免前缀扫描与权限放大。
- **枚举抗性**：未授权与不存在的 topic 返回**同一错误**（`E_ROLE_FORBIDDEN`），`detail` 不回显 topic，同步路径不做提前返回（避免时序差），并对探测施加 `E_RATE_LIMIT`/`E_QUOTA`。
- 注意边界：内置 topic 枚举是**公开**的（`:234-235`），不存在保密问题；要保护的是 `x-` 命名空间的**注册**与 role 的**scope 成员关系**。

### 2.6 principal 绑定与判定顺序

"以 role 发言"成立需**三元同时成立**（K6）：

1. `from` 与 SAK 证书 subject 一致（已有，`:216-219`）；
2. `policy` 的 role/lease 由本 realm registry 证明 holder == `from.id`；
3. `topic` ∈ 该 role 的 `topic_scope` ∩（跨 realm 时）grant 允许集。

插入现有验证顺序第 7 步（`:222-223`）的细化：

```
7a 能力门（R1/R2）        → E_UNSUPPORTED
7b 身份-角色绑定            → E_ROLE_FORBIDDEN / E_PRINCIPAL_UNKNOWN
7c epoch/fence + lease 时效 → E_FENCE_STALE / E_LEASE_EXPIRED
7d topic scope / grant      → E_ROLE_FORBIDDEN / E_REALM_DENIED
7e 吊销复核（交付前再查）    → E_POLICY
→ 通过后才可路由/投递（原文 "Only after step 7 may an envelope be routed or delivered."）
```

**不降级原则**：role 校验失败**不得**回退成"按 session 身份投递"。回退＝权限混淆，必须失败并审计。

跨 realm：只认 RIK 签名 grant（ADR-005 `:167-187`），grant 只影响**路由**，不复制 holder/epoch；无 grant 即 `E_REALM_DENIED`（`:229`）。

### 2.7 错误码映射（不新增码）

| 情形 | 码 | num | 出处 |
|---|---|---|---|
| 能力/版本不支持 | `E_UNSUPPORTED` | 1002 | `errors.v0.json:30-38` |
| role 无权 / 不存在（发送侧统一） | `E_ROLE_FORBIDDEN` | 3007 | `:202-208` |
| lease 过期 | `E_LEASE_EXPIRED` | 3005 | `:184-190` |
| epoch 陈旧 | `E_FENCE_STALE` | 3008 | `:211-217` |
| 跨 realm 无 grant | `E_REALM_DENIED` | 2002 | `:67-74` |
| 本地 principal 不存在 | `E_PRINCIPAL_UNKNOWN` | 2003 | `:76-82` |
| 其他策略拒绝 | `E_POLICY` | 3000 | `:139-146` |

沿用 D-04 先例（`spec/protocol-v0.md:47`）：**不新增错误码**，用 `detail.reason` 细分，`detail` 必须脱敏（`:403-404`）。

---

## 3. 威胁模型

每条给出：攻击场景 → 前提 → 检测 → 缓解 → 残余风险。编号与 §6 测试矩阵一一对应。

### T1 伪造 role

- **场景**：会话 A 发送 `to.kind=role`，同时自称 `main`；或只在 `headers.role_epoch` 填数；或把 role 写进 `ext`；或重放他人的 `policy` 块。
- **前提**：现状 `from` 无 role（G1），接收方无从判断；`ext`/header 都可自由填。
- **检测**：`policy.lease_id` 在 registry 查无 holder==`from.id`；`from.id` 与 SAK subject 不符；`ext.policy` 出现。
- **缓解**：K1/K6 —— role 只在签名 `policy` 里；lease 由 Broker 权威证明；`ext`/header 明确非授权；失败即拒。
- **残余**：holder 密钥被盗 → 在撤销生效前仍可冒用（受 TTL 60s 与 revoke 约束）；Broker store 被改则全盘失守（属宿主机威胁）。

### T2 跨 realm 冒充

- **场景**：B realm 有同名 `main`，向 A 投递；或用 legacy 桥导入伪造来源（`:239-249`）；或期望"共享 roster"简化配置。
- **前提**：跨 realm 无 grant；W2/W4 明令不许共享 maildir/roster（`:460-464`）。
- **检测**：`from.realm != to.realm` 且缺 `grant_id`；grant 的 `(from_realm, from_role, to_role, topics, window)` 不覆盖；legacy 跨 realm。
- **缓解**：K7 —— realm 全限定无通配（`:111`）；grant 由接收方 realm authority 确认（ADR-005 `:241`）；默认不可达（`E_REALM_DENIED`）。
- **残余**：grant 配得过宽（部门级默认放行）；靠配额/期限/审计与"默认无 grant"兜底。

### T3 topic 枚举

- **场景**：攻击者遍历 `x-vendor-*` 与 role 的 scope，通过错误码差异（`E_ROLE_UNKNOWN` vs `E_ROLE_FORBIDDEN`）、`ack.detail`、回执状态或响应时间判断"某 topic 是否被注册/某 role 是否订阅"。
- **前提**：错误细分与时序差异；`x-` 命名空间可猜测。
- **检测**：短窗口内大量不同 topic 的拒绝 + 命中；拒绝对数与投递数比例异常。
- **缓解**：统一错误与 detail；判定顺序固定（先签名后策略，不做 topic 存在性早返）；`x-` 无通配；探测限流（`E_RATE_LIMIT` 可重试，`:419-420`）；审计留存。
- **残余**：内置 topic 枚举公开（`:234-235`），不可保护也不需要；时序差异只能压低不能消除。

### T4 重放

- **场景**：(a) 重放 `policy` 信封（旧 epoch）争取重复投递；(b) 重放 lease 公告/revoke 造成拒绝服务或状态回滚；(c) 重放 grant。
- **前提**：现有重放防护是 msg 级 dedup + `(realm,key_id,nonce)` 24h 缓存 + ±5 min 窗口（`:352-377`）。
- **检测**：dedup 命中；nonce 命中；`(lease_id, epoch)` 单调性被破坏；grant 有效期外。
- **缓解**：沿用 dedup/replay；**新增单调约束**：`(role, lease_id, epoch)` 只增不减，回退即 `E_FENCE_STALE`；revoke 为粘性墓碑；角色/密钥变更禁用 0-RTT（`:374-375`）；grant 带 `valid_from/valid_until`。
- **残余**：超出 24h 缓存窗口的重放若 nonce 未复用则仍被时间窗挡；dedup 保留期（`:360`）是最短防线，配置缩短需审计。

### T5 撤销 / 过期

- **场景**：revoke 已发出但队列中 role 寻址消息照投；lease 过期但在 ±5 min 时钟容差内继续被接受；分区期间一方看不到 revoke。
- **前提**：受理与投递分离；TTL 与时钟容差窗口。
- **检测**：交付前 registry 复核失败；lease `expires_at < now`；registry `epoch` 回退。
- **缓解**：**受理 + 投递双查**；交付前失败即终态 `expired`/`revoked`（`:348`）；registry 不可用时对 role 寻址 **fail-closed**（排队，`E_UNAVAILABLE` 可重试，`spec/errors.v0.json:283-290`），不 fail-open；revoke 立即生效并审计（ADR-005 `:99`）。
- **残余**：TTL 与时钟容差构成固有窗口（默认 60s + 5min 容差，ADR-005 `:83`、`:372`）；分区期间只能靠本地过期兜底，恢复后需对账。

### T6 Broker 绕过

- **场景**：本地进程直接写 maildir/对端 store 注入消息；跨 realm 连非授权 socket；本地 API 未鉴权导致任意本机进程可注入；客户端侧"校验"被当作权威。
- **前提**：策略只在 Broker 执行；v0 本地 API 不在协议内（`spec/protocol-v0.md:90`）。
- **检测**：store 写入来源非 Broker；连接主体与 `from` 不匹配；`mf/0` 信封无 Broker 审计记录。
- **缓解**：W2/W5/W7 + P1 权限（`:455-475`）；Windows 命名管道活 DACL（`docs/pipe-acl-20261213.md`）；本地 API 必须鉴权并把连接主体绑定到 principal（`E_AUTH`）；客户端校验**只作提前失败**，不作授权依据；Broker 单写者 + 审计。
- **残余**：同 OS 用户/管理员/SYSTEM 级威胁无法在协议层解决；密钥若未进 keystore 则被同用户进程读取（W3 约束的是跨 realm 复制，不是同用户隔离）。

---

## 4. 兼容矩阵

维度：发送方 wire（`v0` / `v0+policy`）× 接收方（同）× 目的地（session/device / role）× 同/跨 realm × 接收方模式（off/observe/enforce）。

| # | 发送方 | 接收方 | 目的地 | 模式 | 预期 | 依据/备注 |
|---|---|---|---|---|---|---|
| C1 | v0 | v0 | session | — | 允许 | 基线，不回归 |
| C2 | v0 | v0 | role | — | 允许（无校验） | **已知缺口**，基线行为 |
| C3 | v0+policy | v0 | session | — | 接收方忽略 `policy` | `:136-137`；**这是唯一无法在接收侧修复的组合**，只能靠 R4 在发送侧拦 role/跨 realm |
| C4 | v0+policy | v0 | role | — | **发送方本地拒绝**（R4） | 否则等于静默降级 |
| C5 | v0 | v0+policy | session | off/observe/enforce | 允许 | 兼容白名单，避免一次性切断 |
| C6 | v0 | v0+policy | role | off | 允许 | 迁移期过渡 |
| C7 | v0 | v0+policy | role | observe | 允许 + 审计"would-deny" | 影子模式 |
| C8 | v0 | v0+policy | role | enforce | 拒绝 `E_ROLE_FORBIDDEN` | 切换点，需先完成发送侧升级 |
| C9 | v0+policy | v0+policy | role | enforce | 允许（lease+epoch+topic 均通过） | 目标态 |
| C10 | v0+policy | v0+policy | role | enforce | `E_FENCE_STALE` | epoch 不匹配 |
| C11 | v0+policy | v0+policy | role | enforce | `E_LEASE_EXPIRED` | lease 过期 |
| C12 | v0+policy | v0+policy | role | enforce | `E_ROLE_FORBIDDEN` | topic 不在 scope（与"不存在"同码） |
| C13 | v0+policy | v0+policy | cross-realm role | enforce | 无 grant → `E_REALM_DENIED`；有 grant → 允许 | ADR-005 D-005.6 |
| C14 | v0+policy(`v=2`) | v0+policy(max 1) | 任意 | enforce | `E_UNSUPPORTED` | 未知 policy 语义不得忽略 |
| C15 | v0+policy | v0+policy | receipt(`topic=receipt`) | enforce | 允许，但受 wake-deny 约束 | `:333-336`；ack 为逐跳不受策略约束（`:84`、`:292-295`） |

---

## 5. 迁移

阶段化，**每阶段一个开关**，向后可退。

| 阶段 | 动作 | 退出判据 | 回滚 |
|---|---|---|---|
| P0 | 本方案 + owner 决策；**不落地** | 决策记录 | 无需 |
| P1 | 能力上线与 registry 初始化：`owner.json.roleOwners` 导入为**初始 claim 提示**（`epoch=1`，非授权源，ADR-005 `:196-201`）；`main/split` 名册仅作 membership 提示（`:199`）；`.claims`/`.cursor` 不迁移 role 状态（`:200`） | registry 可读、审计写入 | 停用 registry，回 v1 行为 |
| P2 | 模式 `observe`：只记 would-deny，不拦 | 7 天；would-deny 全部归因；无未解释项 | 切回 `off` |
| P3 | 模式 `enforce`，**仅同 realm role 寻址** | 无 T1/T5 类误杀；发送侧 R4 已生效 | 切回 `observe` |
| P4 | 跨 realm 启用 grant（默认无 grant） | grant 台账完整、双方确认留痕（ADR-005 `:241`） | 撤销全部 grant |
| P5 | 移除兼容白名单（C5/C6），v0 发送方投 role 一律拒绝 | 能力普查证据：无 v0-only 发送方 | 恢复白名单 |

关键顺序约束：**先发送侧（R4）再接收侧（enforce）**。否则 C8 会把仍在用 v0 的发送方一次性打死。

---

## 6. 测试矩阵（计划，本切片不实现）

层级沿用 `spec/protocol-v0.md:426-434`；注意 L2/L3 在 `mf/1.0.0` 是 **pending**，`L0/L1` 才可执行（`:448-451`），下表为落地切片的验收设计。

| ID | 威胁 | Tier | 用例 | 期望 | 证据 |
|---|---|---|---|---|---|
| M1 | T1 | L2 | `policy.role=main` 但 lease holder 是他人 | `E_ROLE_FORBIDDEN` | 错误帧 + 审计行 |
| M2 | T1 | L2 | 仅改 `headers.role_epoch` 冒充 | 不生效（非授权输入） | 审计"ignored-authz-input" |
| M3 | T1 | L2 | `ext.policy` 出现 | 审计 + 不授权 | 审计行 |
| M4 | T2 | L3 | 跨 realm role 无 grant | `E_REALM_DENIED` | 错误帧 |
| M5 | T2 | L3 | 跨 realm grant 期限外 | `E_REALM_DENIED` | 错误帧 |
| M6 | T3 | L2 | 未授权 topic vs 不存在 topic | **同码同 detail**（字节级比对） | 两份错误帧 diff |
| M7 | T3 | L2 | 高频 topic 探测 | 触发 `E_RATE_LIMIT` | 限流计数 |
| M8 | T4 | L2 | 重放同 `policy` 信封 | dedup：单次投递 | dedup 表 + 投递计数 |
| M9 | T4 | L2 | `(lease_id, epoch)` 回退 | `E_FENCE_STALE` | 错误帧 |
| M10 | T4 | L2 | 重放 revoke | 幂等，不复活 | tombstone 查询 |
| M11 | T5 | L2 | 受理后、投递前 revoke | 终态 `revoked`，不投递 | 状态机轨迹 |
| M12 | T5 | L2 | lease 过期后发送 | `E_LEASE_EXPIRED` | 错误帧 |
| M13 | T5 | L2 | registry 不可用 + role 寻址 | 排队 + `E_UNAVAILABLE`（fail-closed） | 队列深度 |
| M14 | T6 | L1 | boundary 负向向量（W2/W4） | `E_POLICY` + `detail.boundary_rule` | 已有 L1 通道 |
| M15 | T6 | L3 | 非授权连接主体投递 | `E_AUTH` | 连接审计 |
| M16 | 降级 | L2 | C14（不支持 `policy.v`） | `E_UNSUPPORTED`，不投递 | 错误帧 |
| M17 | 降级 | L2 | C4（对 v0-only 对端发 role） | 发送侧本地拒绝 | 发送日志 |
| M18 | 兼容 | L2 | C5/C6/C7 | 允许 + would-deny 审计 | observe 报表 |

每条必须含**负向对照**与可独立复跑脚本（按 owner 习惯 §5）。

---

## 7. 回滚

| 层面 | 回滚动作 | 注意 |
|---|---|---|
| 运行时 | 模式开关 `enforce → observe → off` | 单开关，无需回滚数据 |
| 能力协商 | 停止声明 `policy/1` | 对端 R2/R3 会拒；需同步降级对端或先撤 R3 钉住 |
| wire | `policy` 字段可选；`off` 模式下接收方按 `:136-137` 忽略 | 仅限"未声明字段"阶段；声明后不可再依赖忽略 |
| 数据 | 保留 registry + 审计 + tombstone，不做破坏性回退 | lease 靠 TTL 自然过期；tombstone 不可提前删 |
| spec | 本切片未改 spec，无回滚对象 | 落地后按 release identity 回退 |

回滚验证：以 `observe` 基线重放，would-deny 归零、投递计数与 dedup 计数一致、无消息静默丢弃。

---

## 8. 本切片边界（只方案，不实现）

明确**不做**：

- 不改 `spec/` 任何文件：`protocol-v0.md`、`control-v0.md`、`conformance-v0.md`、`schemas/*`、`vectors/*`、`errors.v0.json`、`CHANGELOG-v0.md`；
- 不写实现：不碰 `packages/core/impl/{node,go,rust}`、不加 `mf-impl.json` 能力位、不加 conformance 场景；
- 不动 `adapters/`、`migrate/`、`scripts/`；
- 不 push、不建仓外产物、不改任何运行中的 stack。

本文**仅**产出：本文档 + 一个 docs 提交。

---

## 9. 与冻结面的关系

- 冻结声明：语义变更需**新 owner 决策 + 新 release identity + 重生成向量**（`spec/protocol-v0.md:508-509`）。
- 本文的 `policy/1` 属**语义新增**，不是补丁；它对应的正是被显式延期的 Q-S10（`spec/protocol-v0.md:493`：federation/role/mobile → P3/P5）与 `:25-26`（"referenced but not normative here"）。
- 因此落地路径固定为：owner 决策 → 新 release（如 `mf/1.1.0`，wire 仍 `mf/0`）→ spec/schema/vector 变更 → 实现 → L2/L3 证据。**不能**在 `mf/1.0.0` 里静默改读法。
- 现有的 `role-federation` 能力名（`:66`）可作为 grant 面能力的现成名字，语义需在新 release 里补。

---

## 10. 未决项

| # | 未决 | 建议（第一项=推荐） | 需谁定 |
|---|---|---|---|
| O1 | 字段名与位置：顶层 `policy` vs `authz` vs 嵌入某处 | **顶层 `policy`**；`from`/`to` 物理不可扩展 | owner |
| O2 | 是否废弃 `headers.role_epoch` | **下一 release 标废弃**，仍接受但明确非授权（保兼容） | owner |
| O3 | fence 绑定形态：`policy.role_epoch` + `registry_epoch` vs 单独 `fence` | **前者**，两 epoch 语义不同不可合并 | owner |
| O4 | 单 role vs 多 role | **单 role**；多 role 留给 `policy.v=2` 的 `roles[]`，避免授权组合爆炸 | owner |
| O5 | 降级拒绝用新码还是复用 | **复用** `E_UNSUPPORTED`/`E_POLICY`，沿用 D-04 不加码 | owner |
| O6 | revoke tombstone / grant 保留期 | `max(lease TTL, grant validity) + skew`，且不短于审计 180d | owner |
| O7 | registry 不可用时 role 寻址 fail-closed 还是 fail-open | **fail-closed**（排队可重试），可用性让位于正确性 | owner |
| O8 | `x-` topic 是否允许 realm 前缀/通配 | **不允许通配**；是否加 realm 前缀待定 | owner |
| O9 | 本方案是否拆两个 release（policy/1 与 grant 分开） | **拆**：policy/1 先行，grant 随后，降风险 | owner |
| O10 | 谁来有权切 `enforce` 开关 | 建议 realm authority + 审计留痕，按 realm 粒度 | owner |

---

## 11. 引用

- `spec/protocol-v0.md`（`mf/0` 冻结面，含 §1 能力、§5 信封、§8 去重重放、§11 边界）
- `spec/schemas/envelope.v0.schema.json`（`:49` 顶层可扩展、`:93-113` principal/destination 封闭）
- `spec/errors.v0.json`（`:139-218` policy/role 码段）
- `docs/v2-p0/ADR/ADR-005-Role注册与租约-20261211.md`（registry/lease/epoch/CAS/grant）
- `docs/v2-p0/ADR/ADR-001-Realm与身份边界-20261211.md`
- `docs/v2-p0/ADR/ADR-004-身份与信封签名-20261211.md`
- `docs/v2-p0/ADR/ADR-006-投递语义与去重回执-20261211.md`
- `docs/realm-boundary-v0.md`、`docs/pipe-acl-20261213.md`
- `docs/v2-p0/Mail-Fabric-v2-P0-威胁模型-STRIDE-20261211.md`、`Mail-Fabric-v2-P0-测试矩阵-20261211.md`
