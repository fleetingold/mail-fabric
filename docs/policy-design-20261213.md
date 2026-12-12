# Peer / Topic / Role 版本化方案（设计稿）

- **状态**：Draft（方案文档，**不实现**）
- **日期**：2026-12-13
- **基线**：`master` @ `37b85ca`（worktree `mail-fabric-policy-design`，分支 `docs/policy-design-20261213`）
- **性质**：只写文档。**不改 `spec/`、不写实现、不 push、不改 `mf/1.0.0` 冻结面。**
- **上游依据**：`spec/protocol-v0.md`（`mf/0`，冻结于 `mf/1.0.0`）、ADR-001/004/005/006、`docs/realm-boundary-v0.md`

> **本切片只方案，不实现。** 本文中出现的字段名、错误码、状态机、API 语义均为提案描述，
> 不代表 `mf/0` 已具备的能力；任何落地必须先有新 owner 决策 + 新 release identity（见 §6）。

---

## 1. 现状：已有字段与缺口

### 1.1 wire 里已有的

| 能力 | 位置 | 现状 |
|---|---|---|
| realm / kind / id 地址语法 | `spec/protocol-v0.md:96-106` | 已有，`kind` 含 `role` |
| 信封 `from`（principal） | `spec/protocol-v0.md:185-188`；`spec/schemas/envelope.v0.schema.json:93-103` | `realm/kind/id/key_id`，**无 role 声明** |
| 信封 `to`（destination） | `spec/protocol-v0.md:189-190`；`spec/schemas/envelope.v0.schema.json:104-113` | `realm/kind/id`，**无 epoch/fence** |
| `topic` 枚举与自定义 | `spec/protocol-v0.md:191`、`:232-237`；schema `:71-91` | 有枚举，无授权语义 |
| `headers.role_epoch` | `spec/protocol-v0.md:255`；schema `:158` | 字段存在但**语义未定义**，非签名必选 |
| `ext`（签名扩展） | `spec/protocol-v0.md:199`、`:262`；schema `:45` | 被签名，但未知键"忽略" |
| 未知字段禁令 | `spec/protocol-v0.md:136-137` | 未知顶层字段**不得用于授权/路由** |
| 策略检查位 | `spec/protocol-v0.md:222-223`（验证顺序第 7 步）、`:229-230` | 占位：只写了错误映射 |
| 错误码（已定义未实现） | `spec/protocol-v0.md:412-413` | `E_ROLE_CONFLICT/E_LEASE_EXPIRED/E_ROLE_UNKNOWN/E_ROLE_FORBIDDEN/E_FENCE_STALE` |
| 去重与重放 | `spec/protocol-v0.md:352-377` | 只有 msg 级 dedup 与 `(realm,key_id,nonce)` 重放缓存 |
| 跨 realm 边界规则 | `spec/protocol-v0.md:461-464` | `shared_role_registry` MUST be false；W4 每 realm 独立 role 命名空间 |
| 角色权威设计 | `docs/v2-p0/ADR/ADR-005-Role注册与租约-20261211.md:34-107` | registry/lease/epoch/CAS/grant 已定，**未进 wire** |

### 1.2 缺口清单

| ID | 缺口 | 证据（文件:行） | 影响 |
|---|---|---|---|
| G1 | `from` 无 role 声明：发送方无法证明"我以 role X 发言" | `spec/protocol-v0.md:185-188`；schema `:93-103` | 伪造 role（§3.1）无解 |
| G2 | `to` 无 epoch/fence：role 收件人无法判断是否陈旧 holder 的消息 | schema `:104-113` | 僵尸主/迟到消息无法拒绝 |
| G3 | `headers.role_epoch` 语义空转，且 headers 可被省略 | `spec/protocol-v0.md:255`；schema `:158` | 无 fence 强制 |
| G4 | topic 只做过滤，明确拒绝当授权 | `spec/protocol-v0.md:237` | topic 级最小权限不可表达 |
| G5 | 未知字段不得用于授权 → 任何"叠加式"扩展都无效 | `spec/protocol-v0.md:136-137` | additive 扩展必须走**声明字段 + capability** |
| G6 | 第 7 步策略检查无输入契约 | `spec/protocol-v0.md:222-223` | 实现可自由解释 → 互操作破 |
| G7 | 无 policy/authorization 对象；`ext` 键"忽略" | `spec/protocol-v0.md:199` | 无签名策略材料载体 |
| G8 | 降级无禁令：老 peer 忽略新字段后仍可投递 | `spec/protocol-v0.md:136-137` | 安全降级为"默认放行" |
| G9 | 角色撤销/过期没有 wire 公告 | `spec/protocol-v0.md:235`（有 `lease` topic，无 payload 契约） | 撤销靠带外 |
| G10 | grant/revoke 只有 ADR 文本，无 schema/错误映射 | ADR-005 `:167-187` | 跨 realm 角色无法互操作 |

---

## 2. 版本化方案（提案）

> 三个正交维度：**wire 版本**、**role 授权**、**topic 授权**。本文只定语义与门禁，不定最终字节。

### 2.1 wire 扩展原则：v1 additive + 拒绝降级

- 保持 `v=0` 不变（`spec/protocol-v0.md:181`），把新能力放进**新声明的顶层字段**，而不是 `ext`。
- 新增字段必须进入**签名集合**（`spec/protocol-v0.md:203-205`）。
- capability 协商：`hello` 增加 `policy` 能力位；两端不相交 → **拒绝**，不是降级放行。
- 降级拒绝规则（G8）：peer 声明 `policy/1` 但本端不支持 → `E_POLICY` 终止，禁止"忽略未知字段后照常投递"。

**待定**：字段名 `policy` vs `authz`；是否复用 `headers.role_epoch`（倾向废弃该 header，改入 `policy` 对象）。

### 2.2 role registry + lease（对齐 ADR-005，不重设计）

- 每 realm 唯一权威 registry，Broker 独占写（ADR-005 `:34-38`）。
- lease 携带 `epoch`/`fence`，单调递增；旧 epoch 写 → `E_FENCE_STALE`（ADR-005 `:59-62`）。
- wire 只承载**引用与证明**：`role`、`lease_id`、`epoch`、`registry_epoch`；不复制 registry 状态。
- 撤销/过期：`topic=lease` 公告 + 签名，含 `lease_id/epoch/state(revoked|expired)/at`。

**待定**：fence 与 `to` 的绑定形态（`to` 内嵌 vs `policy.audience`）。

### 2.3 topic 授权

- topic 从"过滤器"升级为**可授权的命名空间**：`x-<vendor>-<name>` 保持开放，内置 topic 显式授权。
- 授权主体是 `(role, topic, direction)`，默认拒绝；`policy` 对象声明本端允许的 `(topic, role)` 集合。
- 枚举面收敛（G4 + §3.3）：未授权 topic 与不存在 topic 返回**同一错误**，不泄漏存在性。

**待定**：授权表放 registry 还是独立 policy store；`x-` 命名空间是否需要 realm 前缀。

### 2.4 principal 绑定

- 三元绑定：`from`（session/device 身份）= SAK 证书 subject（`spec/protocol-v0.md:216-219`）+ 有效 role lease + topic scope。
- 只有三者同时成立，"以 role 发言"才成立；缺一 → `E_ROLE_FORBIDDEN`（不降级为 session 身份投递）。
- 跨 realm：只认 RIK 签名 grant（ADR-005 `:95-101`），不共享 roster，不做 presence 推断。

**待定**：一个信封是否允许多 role（倾向单 role，避免授权组合爆炸）。

---

## 3. 威胁模型

| # | 威胁 | 攻击面 | 缓解（提案） |
|---|---|---|---|
| T1 | 伪造 role | `from` 无 role 声明（G1） | role 声明必须由 lease 证明，且进入签名集 |
| T2 | 跨 realm 冒充 | 同名 role 跨 realm | grant-only；`E_REALM_DENIED`；不共享 registry |
| T3 | topic 枚举 | 错误码/回执区分存在性 | 统一错误、统一时序、回执不区分 |
| T4 | 重放 | 旧 lease 公告/旧 grant 重放 | `(realm,key_id,nonce)` + lease_id/epoch 单调 |
| T5 | 撤销/过期窗口 | 撤销后仍排队消息 | revoke 生效即拒；`E_LEASE_EXPIRED`；审计 |
| T6 | broker 绕过 | 客户端直连/本地 API 越过策略 | 策略只由 Broker 执行；客户端侧校验仅作提前失败 |

（各条展开待补，见 §7 未决项。）

---

## 4. 兼容矩阵 / 迁移 / 测试矩阵 / 回滚

- **兼容矩阵**：`mf/0` × `mf/0+policy` × 未来 `mf/0-policy/1` 的对端组合与预期结果。
- **迁移**：v1 `owner.json.roleOwners` → 初始 claim 提示（ADR-005 `:196-201`），非授权源。
- **测试矩阵**：正向 + 负向（伪造/降级/重放/绕过）逐条对应 §3 威胁编号。
- **回滚**：关闭 capability 位即回到 `mf/0` 行为；不删除已写审计；不回收已发 lease。

---

## 5. 本切片边界

**只方案，不实现**：

- 不新增/修改 `spec/` 下任何文件（含 schema、vectors、CHANGELOG）；
- 不写任何实现代码、不改 `mf-impl.json`、不加 conformance 场景；
- 不 push、不建仓外产物；
- 本文若被采纳，落地需：新 owner 决策 → 新 release identity → spec 变更 → 实现 → 向量。

---

## 6. 与冻结面的关系

`spec/protocol-v0.md:508-509` 明确：语义变更需要新 owner 决策 + 新 release identity + 重生成向量。
本文提出的 `policy/1` 属于**语义新增**，因此不能作为 `mf/1.0.0` 的补丁，只能作为下一 release 的输入。

---

## 7. 未决项

| # | 未决 | 建议 |
|---|---|---|
| O1 | `policy` vs `authz` 字段名；是否废弃 `headers.role_epoch` | 待 owner |
| O2 | fence 绑定形态：`to` 内嵌 vs `policy.audience` | 待 owner |
| O3 | topic 授权存储位置与粒度 | 待 owner |
| O4 | 单 role vs 多 role | 倾向单 role |
| O5 | 降级拒绝的错误码与回执语义（`E_POLICY` 还是新增） | 待 owner |

---

## 8. 引用

- `spec/protocol-v0.md`（`mf/0` 冻结面）
- `spec/schemas/envelope.v0.schema.json`
- `spec/errors.v0.json`
- `docs/v2-p0/ADR/ADR-005-Role注册与租约-20261211.md`
- `docs/v2-p0/ADR/ADR-001-Realm与身份边界-20261211.md`
- `docs/v2-p0/ADR/ADR-004-身份与信封签名-20261211.md`
- `docs/realm-boundary-v0.md`
