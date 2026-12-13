# RIK wire 首切片：grant/revoke 公告与自动 import（设计稿）

- **Status**: Draft — 只方案 + 可执行草案；**不实现 wire、不改 `spec/`、不 push、不碰 DSH/mailbox/生产**。
- **Date**: 2026-12-13（Asia/Shanghai）
- **Base**: `mail-fabric` `origin/master` @ `724bc27`；worktree `..\mail-fabric-rik-wire`，
  分支 `docs/rik-wire-design-20261213`。
- **上游**：`spec/protocol-v0.md`（`mf/0`，冻结为 `mf/1.0.0`）、
  [`cross-realm-rik-20261213.md`](./cross-realm-rik-20261213.md)（入站验证 + `peer-grants.json`）、
  [`rust-rik-cli-20261213.md`](./rust-rik-cli-20261213.md)（`mf-rik-bundle/1` 离线 bundle）、
  [`policy-design-20261213.md`](./policy-design-20261213.md)（版本化/四道门/模式）、
  [`registry-grant-lease-20261213.md`](./registry-grant-lease-20261213.md)（registry/lease/epoch）。
- **边界**：本切片只产出本文档 + 一个 docs 提交。`spec/` 零 diff；`packages/` 零 diff；
  不读/写 `~/.dsh`、mailbox、role/credential、生产 state；不 push。

> 本文的字段名、错误 reason、状态机顺序均为**提案**。落地前需 owner GO + 新 release identity
> （建议 `mf/1.1.0`，wire 仍 `mf/0`）；当前 `mf/1.0.0` 冻结面不动。

## 0. 结论（决策表）

| ID | 决策 | 理由 |
|---|---|---|
| **W1** | 公告载体 = 普通 `mf/0` envelope 的 **`body`**；`topic=peer`、`body_type=application/json`、`to.kind=role, to.id=mf-authority`；**不新增顶层字段、不改 envelope schema** | `body` 在签名集内（`spec/protocol-v0.md:203-205`）；控制消息与数据消息分离，避免 `ext` 的非授权歧义 |
| **W2** | 复用已实现的 **`mf-rik-bundle/1`** 作为 wire 载荷；**不新增 bundle 版本**；分片 = 多个完整签名 bundle + `mf-rik-sync/1` 清单，不做字节级拆包 | bundle 已含严格解析、JCS+Ed25519、1024 条/4 MiB 上限、逐记录验签、幂等/粘性 revoke；字节拆包会破坏“整包原子”语义 |
| **W3** | 新增 **`mf-rik-sync/1`** 控制文档（digest/manifest/request/complete），只做收敛，不做授权、不做删除 | 离线/乱序/分片需要清单；删除只能由 revoke 表达，清单缺项**不等于**撤销 |
| **W4** | 能力名 `rik-bundle/1`、`rik-sync/1`；目标 release `mf/1.1.0`（wire `mf/0` 不变） | `mf/0` 允许新 capability（未知能力忽略）；语义新增必须走新 release，不能静默改 `mf/1.0.0` 读法 |
| **W5** | 首切片 **signer == issuer**：bundle `signer_realm`、每条记录签发方、envelope `from.realm` 三者必须相同；**拒绝 relay bundle** | 把“谁证明这批记录”收缩到 realm 自身；relay 只允许离线恢复路径，wire 面二期再评估 |
| **W6** | wire 去重/同步状态放**侧车** `mf-peer-announce/1`，`peer-grants.json` 仍是 `mf-peer-grants/1` | 离线 CLI、入站 verifier、回滚全部不受影响；侧车丢失最多重放，不丢授权 |
| **W7** | 撤销**粘性且立即生效**；grant 更新沿用现有 `role_epoch/registry_epoch` 规则，**不引入 revision** | 复用 `peer-grants` verifier 的既有语义（`docs/cross-realm-rik-20261213.md` §Verification order） |
| **W8** | `announce_mode = off/observe/enforce` 与 `policy.mode` **两个独立开关** | 公告导入可先 observe；policy enforce 仍读同一 store，互不绑死 |
| **W9** | 全部失败 **fail-closed**；只复用 `spec/errors.v0.json` 现有码，细分走 `detail.reason` | 沿用 D-04；不新增错误码 |
| **W10** | 本切片不改 `spec/`；新 release 的 schema/vector 变更留到实现切片之后 | 冻结面约束（`spec/protocol-v0.md:34-38`、`:508-509`） |

## 1. 现状与缺口

### 1.1 已有的（base `724bc27`）

| 能力 | 位置 | 状态 |
|---|---|---|
| `mf/0` envelope，`body` 在签名集 | `spec/protocol-v0.md:199-205` | 冻结；`body` ≤1 MiB、string |
| `topic=peer` / `topic=lease` | `spec/protocol-v0.md:234-235` | 已有枚举，语义未定义 |
| `to.kind=role` | `spec/schemas/envelope.v0.schema.json:104-113` | 已有；`from.kind` **不含 role**（`session/device/legacy`） |
| 入站 RIK grant 验证 + 粘性 revoke | `packages/core/impl/{node,go,rust}/.../peer-grants*` | 已实现；store `mf-peer-grants/1`，**out-of-band 写入** |
| 离线 bundle `mf-rik-bundle/1` | `packages/core/impl/rust/src/rik_cli/bundle.rs`；`docs/rust-rik-cli-20261213.md` | 已实现；JCS+Ed25519、1024 条/4 MiB、导入幂等/epoch fence/粘性 revoke |
| `policy/1` 与 off/observe/enforce | `docs/policy-v1-observe-20261213.md`、`docs/rust-policy-enforce-20261213.md` | 已实现；`realm-authority` 是**模式开关授权**，不是角色名 |

### 1.2 缺口

| ID | 缺口 | 影响 |
|---|---|---|
| G1 | grant/revoke 只能靠带外写 `peer-grants.json` | 无法在线撤销；收不到 revoke 的 store 永远有效 |
| G2 | 没有 issuer 侧“从 registry 签发 `role-grant`/`role-grant-revoke`”的路径 | 离线 CLI 只能从**已确认 store**导出，签发方没有可发的签名记录 |
| G3 | 没有 wire 去重（bundle id）、没有离线/乱序/分片收敛 | 重连后靠人工补；无法证明双方状态一致 |
| G4 | 没有 broker 消费的 peer 控制面 | `topic=peer` 目前会被当普通消息路由/拒绝 |
| G5 | 没有公告模式与回滚开关 | 不能先 observe 再 enforce |

## 2. 载体与版本化

### 2.1 Envelope 形状（零 schema 变更）

```json
{
  "v": 0,
  "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "issued_at": "2026-12-14T00:00:00.000Z",
  "expires_at": "2026-12-15T00:00:00.000Z",
  "from": { "realm": "win-a", "kind": "session",
            "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71",
            "key_id": "sak-win-a-authority-1" },
  "to": { "realm": "win-b", "kind": "role", "id": "mf-authority" },
  "topic": "peer",
  "body_type": "application/json",
  "body": "{\"format\":\"mf-rik-bundle/1\",...}",
  "expect": "ack",
  "seq": 0,
  "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
  "headers": {},
  "sig": { "alg": "Ed25519", "key_id": "sak-win-a-authority-1", "value": "..." },
  "cert": { "sak_cert": "...", "rik_fingerprint": "..." }
}
```

- `body` 是 bundle 的 JSON **字符串**；建议 JCS 紧凑序列化，但接收方以严格解析 + 重新 JCS 验签为准。
- envelope 的 SAK 签名只证明“发送会话属于 realm A”；**授权仍由 bundle 的 RIK 签名证明**。
- `from.realm == bundle.signer_realm == 每条记录的 from_realm`（W5）。
- `to.realm` 必须是本 realm；`to.kind=role, to.id=mf-authority` 为**保留目的地**，由 broker 消费，不投递给会话。

### 2.2 为什么不放 `ext` / 新顶层字段

1. `ext` 虽在签名集（D-09），但协议明确未知键忽略且不得用于授权（`spec/protocol-v0.md:136-137`、`:199`）；
   把公告放 `ext` 会重演“签名 ≠ 被理解”的降级通道。
2. 新顶层字段需要改签名集、schema、vector，等于新 wire 语义；而 `body` 已在签名集内，且公告是**独立控制消息**，
   不需要在普通数据消息上内联授权材料。
3. 数据面的 `policy.grant_id` 内联证明保持不变；本设计只新增**控制面**。

### 2.3 Release 与 capability

建议新 release **`mf/1.1.0`**（wire 仍 `mf/0`）：

- 新增 capability：`rik-bundle/1`、`rik-sync/1`；
- 保留 role `mf-authority`：仅用于 `topic=peer` 的控制消息，broker 消费，不允许本地 registry 注册同名 role；
- 明确“声明了 `rik-bundle/1` 的对端才可收公告”；未声明 → 发送侧本地拒绝（不静默降级）；
- 不改 `envelope.v0.schema.json`、不改 `protocol-v0.md` 的现有字段/签名集；新 release 只加实现能力与测试向量。
- `mf/1.1.0` 的 spec/vector 变更留到实现切片，经 owner 决策后单独提交；**本切片不动**。

## 3. 载荷：复用 `mf-rik-bundle/1`

### 3.1 格式与 wire 约束

严格按 [`rust-rik-cli-20261213.md`](./rust-rik-cli-20261213.md) §2：9 个顶层键、JCS body、Ed25519、
记录逐条 RIK 签名、4 MiB/1024 条上限。wire 额外约束：

| 约束 | wire 值 | 失败 |
|---|---|---|
| 单 bundle 规范字节 | ≤ **512 KiB** | `E_PROTO/bundle_too_large` |
| 单 bundle 记录数 | ≤ **256** | `E_PROTO/bundle_too_many_records` |
| `realm` | 必须等于本地 realm 与 `to.realm` | `E_REALM_DENIED/bundle_wrong_realm` |
| `signer_realm` | 必须等于 `from.realm` 且 pinned | `E_REALM_DENIED/bundle_signer_unpinned` |
| 每条记录签发方 | 必须等于 `signer_realm`（首切片） | `E_POLICY/bundle_relay_unsupported` |
| scope | grant bundle 只含 grants；revoke bundle 只含 revokes | `E_POLICY/bundle_scope` |
| `created_at/expires_at` | `created_at ≤ now ≤ expires_at`；`expires_at ≤ created_at+30d` | `E_POLICY/bundle_expired` / `bundle_not_yet_valid` |
| 目标 | 每条 `to_realm == local` | `E_REALM_DENIED/record_foreign_target` |

> 离线 bundle 的 `signer_realm` 可以是接收方（恢复快照）；**wire 首切片不允许**这种 relay 语义，
> 保持“issuer 自己公告自己签发的记录”。

批量导出时按 ≤256 条/≤512 KiB 自动拆成多个 bundle，每个 bundle 独立 `bundle_id` 和签名；
接收方逐个整包应用，不存在“半个签名包”。

### 3.2 Issuer 侧签发（当前缺失，首切片必须补）

现状：`registry.json` 的 `grant-create` 只写本地 authority 记录（[`registry-grant-lease-20261213.md`](./registry-grant-lease-20261213.md) §1.3），
没有 RIK 签名的 `role-grant`；`mf-rik` 只能从**已确认 store**导出。因此新增：

```text
mf-rik grant-sign  --state-dir <dir> --realm <A> --trust <file> \
                   --rik-key <seed> --rik-key-id <id> \
                   --from-role <role> --to-realm <B> --to-role <role> \
                   --topics a,b --valid-from <ts> --valid-until <ts> \
                   [--from-principal <session>] [--max-msgs-per-min N] \
                   --out <bundle.json> [--now <ts>] [--dry-run]
mf-rik revoke-sign --state-dir <dir> --realm <A> --trust <file> \
                   --rik-key <seed> --rik-key-id <id> --grant-id <id> \
                   --out <bundle.json> [--now <ts>] [--dry-run]
```

- 从本地 registry 读 `role_epoch`/`registry_epoch`/topics/窗口；构造 `role-grant` 记录，JCS 后由 RIK 签；
- 写入 bundle（signer=issuer、realm=receiver），复用现有 bundle 编码/原子写；
- `revoke-sign` 从 registry 的 revoked grant 读 binding，签 `role-grant-revoke`；
- 私钥仍只走 `--rik-key` seed 文件；无 KMS/DPAPI（沿用离线 CLI 限制）。
- 同一 `bundle_id` 不得复用；重试重发同一 bundle（dedup 幂等），内容变更必须新 bundle。

## 4. 新增控制文档 `mf-rik-sync/1`

只用于收敛，不携带授权记录，不删除任何 grant。严格 10 键：

```json
{
  "format": "mf-rik-sync/1",
  "sync_id": "sync-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "signer_realm": "win-a",
  "realm": "win-b",
  "op": "digest",
  "created_at": "2026-12-14T00:00:00.000Z",
  "expires_at": "2026-12-15T00:00:00.000Z",
  "state_digest": "sha256:...",
  "bundles": [{ "bundle_id": "bundle-...", "sha256": "...", "kind": "grant", "records": 12 }],
  "sig": { "alg": "Ed25519", "key_id": "rik-win-a-1", "value": "..." }
}
```

| `op` | 语义 | `bundles` |
|---|---|---|
| `digest` | 声明当前状态摘要 | 可空；接收方比对 `state_digest` |
| `manifest` | 列出代表当前状态的完整 bundle 集合 | 全部当前 bundle；接收方求差集 |
| `request` | 请求缺失 bundle id | 只填缺失项；发送方重发 |
| `complete` | 确认某 `sync_id` 已收齐 | 可空；发送方停止重发 |

- `state_digest = sha256(JCS({"grants":[{grant_id, role_epoch, registry_epoch, sha256(record)}...],
  "revokes":[{grant_id, sha256(record)}...]}))`，两侧按 `grant_id` 排序。
- `manifest` 缺项**不等于撤销**；只有签名 revoke 才能让 grant 失效。旧 bundle 未被列出只表示“不再重发”。
- 发送方保留 bundle 缓存（建议 30d，覆盖离线窗口）；缓存淘汰后重新签发新 bundle，接收方幂等。
- `mf-rik-sync/1` 与 bundle 同 carrier、同 `topic/to`；接收方按 `format` 分派。

## 5. 状态机与验证顺序（fail-closed）

### 5.1 入站顺序

```text
1  envelope 常规校验（v/地址/尺寸/签名链/时间窗/peer）      → E_*（现有）
2  dedup/replay（origin_realm,msg_id；realm,key_id,nonce）   → ack duplicate / E_REPLAY
3  控制面判定：topic=peer && to=role:mf-authority && body_type=json
4  严格解析 body；format=mf-rik-bundle/1 | mf-rik-sync/1     → E_PROTO / E_UNSUPPORTED
5  announce_mode == off → 拒绝/审计，不写状态                  → E_UNSUPPORTED/announce_disabled
6  bundle 整包验证（见 5.2）；sync 文档验签/窗口                → E_*（见 §7）
7  observe：只写审计，返回 would-apply 摘要                    → 不写 store
8  enforce：事务性 import；写 store + 侧车 + 审计              → E_UNAVAILABLE 失败即不写
9  投递前复核：grant 仍有效/未撤销；否则终态 revoked/denied    → 现有 receipt 状态
10 发 receipt（`accepted`/`rejected`）；envelope 重放只回 ack `duplicate`，不把控制消息投给会话
```

### 5.2 Bundle 整包验证（复用离线导入顺序）

严格按 [`rust-rik-cli-20261213.md`](./rust-rik-cli-20261213.md) §4：

1. 严格 JSON/schema；`realm == local`；`created_at ≤ now ≤ expires_at`。
2. scope 校验（grant/revoke 不混导）。
3. bundle 签名：`signer_realm` pinned；`sig.key_id == pin`；JCS body Ed25519。
4. 每条记录：结构、`to_realm == local`、issuer pinned、记录签名、grant 未过期 / revoke 不在未来。
5. bundle 内去重：同 `grant_id` 字节完全相同 → 保留一条；不同 → 整包拒绝。
6. 读 store：缺失按空；损坏 `peer_grant_store_invalid`，不修复、不覆盖。
7. 同 id 已存在：字节相同 → no-op；任一 epoch 降低 → `E_FENCE_STALE`；两 epoch 都没升但内容变 →
   `E_FENCE_STALE/grant_epoch_conflict`；任一 epoch 升高 → 更新。
8. revoke 粘性：导入 grant 不删除/覆盖既有 revoke；revoke 先于 grant 签名检查，replay 旧 grant 永远 `grant_revoked`。
9. 全部通过后**一次性**写 store；任何拒绝都在写入前；`--dry-run` 不写 store/审计。

### 5.3 关键不变量

| 不变量 | 说明 |
|---|---|
| I1 粘性撤销 | 同一 `grant_id` 一旦有有效 revoke，任何后续 grant（即使 epoch 更高）都不得复活；复活必须新 `grant_id` |
| I2 单调 epoch | 同一 `grant_id` 的 `role_epoch`/`registry_epoch` 只增不减；回退拒绝 |
| I3 整包原子 | 一个 bundle 的 store 变更要么全做、要么全不做；不存在“部分记录生效” |
| I4 控制面不投递 | `topic=peer` + `to=mf-authority` 永远不进会话队列；失败只回 receipt |
| I5 清单不删除 | `mf-rik-sync/1` 缺项不触发删除/撤销 |
| I6 失败不降级 | 公告失败不影响既有 store 的授权；但损坏 store 仍 fail-closed 拒绝跨 realm |
| I7 离线可重放 | 同一 bundle 可重复发送；接收方按 bundle id + 记录内容幂等 |

## 6. 去重、重放、离线、乱序、分片

### 6.1 三层去重

| 层 | 键 | 保留 | 命中行为 |
|---|---|---|---|
| envelope | `(origin_realm, msg_id)` | 30d（现有） | `ack.state=duplicate`，不再处理 |
| bundle | `(signer_realm, bundle_id)` | `max(expires_at, now)+7d`，侧车 | 不再写 store；receipt `accepted` + `detail.duplicate=true` |
| 记录 | `(issuer_realm, grant_id, JCS(record) 或 revoke)` | 跟随 store | `unchanged` / no-op，仍写一条审计 |

- 同 `bundle_id` 不同字节 → `E_POLICY/bundle_id_conflict`，告警，不覆盖。
- 同 `grant_id` 同 epoch 不同字节 → `E_FENCE_STALE/grant_epoch_conflict`（沿用离线导入）。
- 侧车 `seen_bundles` 满（建议 100k）→ 只淘汰已过期项；无过期可淘汰则新包 `E_UNAVAILABLE/announce_cache_full`，不静默丢。

### 6.2 重放与时间

- envelope 的 `(realm,key_id,nonce)` 24h 重放缓存不变（`spec/protocol-v0.md:369-377`）。
- bundle 可跨 envelope 重试：同一 bundle 换新 envelope id/nonce 重发，bundle id 去重。
- bundle `expires_at` 允许最长 30d，覆盖离线窗口；envelope `expires_at` 建议 ≤24h，过期后重封。
- grant 的 `valid_from/valid_until` 决定授权窗口；`revoke` 的 `revoked_at` 决定生效点，不受 envelope 时间影响。
- 时钟容差 ±5min（现有）；超出 `E_CLOCK`。

### 6.3 离线、乱序、分片

- **离线**：issuer 保留 bundle 缓存；重连后重发未确认 bundle；接收方幂等。
- **乱序**：不依赖到达顺序；由 epoch 单调 + 粘性 revoke 决定最终状态。旧 bundle 到达 → no-op 或 `E_FENCE_STALE`，
  不覆盖新状态；revoke 先到 → 先建 tombstone，后到 grant 仍 `grant_revoked`。
- **分片**：一个 bundle 是完整签名单元；大批量拆成多个 ≤256 条/≤512 KiB 的 bundle。
  `mf-rik-sync/1 manifest` 列出当前集合；接收方按 `bundle_id` 求差集，发 `request`，发送方重发缺失 bundle。
  不存在字节级“半个签名包”；因此任何收到的 bundle 都可独立验证/应用，缺片只影响收敛，不产生半可信状态。
- **多 issuer/分片 realm**：状态按 `(issuer_realm, grant_id)` 隔离；不同 issuer 之间不假设全局顺序。
  每个 issuer 独立维护 bundle 集合与 digest；侧车按 issuer 分桶。

### 6.4 收敛算法（草案）

```text
on peer connect / every 5m:
  send mf-rik-sync/1 {op:digest, state_digest}
  if remote_digest != local_digest:
    send {op:manifest, bundles:[...]}
    missing = remote.manifest - local.seen_bundles
    if missing: send {op:request, bundles:missing}
    for b in missing: peer resends bundle b
    after all applied and digest matches: send {op:complete, sync_id}
```

- digest 不一致但 manifest 一致 → 记录 `announce_digest_mismatch` 告警（可能 store 损坏/不同 realm 视图），
  不自动删除任何 grant。
- 收敛失败不阻塞数据面；enforce 下未导入的 grant 仍按“无 grant”拒绝。

## 7. 失败映射（不新增错误码）

| 情形 | 码 | `detail.reason` | 状态变更 |
|---|---|---|---|
| body 非 JSON / 重复键 / 未知键 / 超限 | `E_PROTO` | `bundle_invalid` / `bundle_too_large` | 无 |
| 未知 `format` 或版本 | `E_UNSUPPORTED` | `announce_version` | 无 |
| 本端未启用公告（off） | `E_UNSUPPORTED` | `announce_disabled` | 无 |
| envelope 签名/cert 失败 | `E_SIGNATURE` | `envelope_signature_invalid` | 无 |
| bundle 签名失败 | `E_SIGNATURE` | `bundle_signature_invalid` | 无 |
| signer 未 pin / realm 不匹配 | `E_REALM_DENIED` | `bundle_signer_unpinned` / `bundle_wrong_realm` | 无 |
| relay（signer != issuer） | `E_POLICY` | `bundle_relay_unsupported` | 无 |
| 记录签名失败 | `E_SIGNATURE` | `record_signature_invalid` | 无 |
| 记录目标 realm 非本地 | `E_REALM_DENIED` | `record_foreign_target` | 无 |
| epoch 回退/同 epoch 冲突 | `E_FENCE_STALE` | `grant_epoch_rollback` / `grant_epoch_conflict` | 无 |
| grant 已 revoke 后重放 | `E_POLICY` | `grant_revoked` | 无（保持 revoked） |
| bundle 过期/未生效 | `E_POLICY` | `bundle_expired` / `bundle_not_yet_valid` | 无 |
| 同 bundle id 冲突 | `E_POLICY` | `bundle_id_conflict` | 无，告警 |
| store 损坏/不可读 | `E_UNAVAILABLE` | `peer_grant_store_invalid` | 无，拒绝所有导入 |
| store 写失败/侧车写失败 | `E_UNAVAILABLE` | `announce_persist_failed` | 回滚到写前；不部分提交 |
| 同步缺片 | `E_UNAVAILABLE` | `announce_sync_incomplete` | 无；可重试 |
| 限流 | `E_RATE_LIMIT` | — | 无，可重试 |

**签名有效但语义失败的 revoke**（如 binding 不匹配）：只对**指定 grant_id** 写本地 deny tombstone
（`source=invalid-revoke`），并审计；不因一条畸形 revoke 拒绝整个 realm。
**签名无效的 revoke**：直接拒绝，不写状态（任何人都能发，不能造成 DoS）。

## 8. 侧车 `mf-peer-announce/1`

`peer-grants.json` 保持 `mf-peer-grants/1` 不变；wire 元数据写 `<state-dir>/peer-announce.json`：

```json
{
  "format": "mf-peer-announce/1",
  "realm": "win-b",
  "updated_at": "2026-12-14T00:00:00.000Z",
  "issuers": {
    "win-a": {
      "last_digest": "sha256:...",
      "seen_bundles": {
        "bundle-0193...": { "at": "...", "expires_at": "...", "kind": "grant" }
      },
      "pending_sets": {
        "sync-0193...": { "seen": ["bundle-a"], "expected": 3, "expires_at": "..." }
      },
      "local_denies": {
        "grant-0193...": { "at": "...", "reason": "invalid-revoke" }
      }
    }
  }
}
```

- 严格 JSON、关闭键集、数量上限、0600、tmp+fsync+rename。
- **写顺序**：先 `peer-grants.json`（授权事实），再 `peer-announce.json`（去重/同步元数据），最后审计。
  崩溃在两步之间 → 重放 bundle 是幂等 no-op，侧车补齐；不会出现“侧车说已应用但 store 没有”。
- 侧车损坏：丢弃/重建侧车，不阻断 store 读取；重放 bundle 幂等；但仍告警 `announce_sidecar_corrupt`。
- 侧车删除 = 安全回滚到“无 wire 状态”；不丢授权。
- `local_denies` 是本地安全叠加，优先于 grant；用于回滚/隔离可疑 issuer，不删除签名证据。
- 审计：`peer-announce-audit.jsonl` 追加 `received/verified/applied/duplicate/rejected`，
  含 `envelope_id`、`bundle_id`、`issuer`、`decision`、`code`、`reason`；不含正文/密钥；保留 180d。
  审计写失败返回 `E_UNAVAILABLE/audit_write_failed`，但已写入的 store 不回滚（沿用离线 CLI 的已知限制）。

## 9. 兼容矩阵

| # | 发送方 | 接收方 | 载荷/模式 | 预期 |
|---|---|---|---|---|
| C1 | 无公告 | 任意 | — | 基线；依赖 out-of-band store，不回归 |
| C2 | bundle v1 | off | `rik-bundle/1` 已声明 | `E_UNSUPPORTED/announce_disabled`，不写状态 |
| C3 | bundle v1 | observe | 任意 | 验签通过；审计 would-apply；不写 store；receipt `accepted` + `detail.mode=observe` |
| C4 | bundle v1 | enforce | 有效 grant | 事务性 import；receipt accepted；后续数据面可用 |
| C5 | bundle v1 | enforce | 有效 revoke | 立即粘性撤销；pending 消息终态 revoked |
| C6 | bundle v1 | enforce | 伪造/过期/异地 | 对应码；store 不变；receipt rejected |
| C7 | bundle v1 | 旧接收方（未声明能力） | 发送侧能力门 | 本地拒绝发送（R4 同类），不静默降级 |
| C8 | bundle v1 | 旧接收方（强行发送） | topic=peer/to=mf-authority | 旧端按普通 role 寻址处理，通常 `E_ROLE_UNKNOWN`；**不得**产生授权 |
| C9 | relay bundle（signer!=issuer） | enforce | — | `E_POLICY/bundle_relay_unsupported`（首切片） |
| C10 | 混合 grant+revoke bundle | 任意 | — | `E_POLICY/bundle_scope`；拆成两个 bundle |
| C11 | 同 bundle 重放 | 任意 | — | bundle dedup → duplicate，不重复写 |
| C12 | revoke 先于 grant | 任意 | — | 先 tombstone；后到 grant `grant_revoked` |
| C13 | grant 先于 revoke，乱序重放 | 任意 | — | revoke 粘性；旧 grant 不复活 |
| C14 | `mf-rik-sync/2`（未来） | 本端 | — | `E_UNSUPPORTED/announce_version` |
| C15 | 侧车缺失/损坏 | 任意 | — | 重建侧车；store 可读；重放幂等 |
| C16 | enforce → observe/off 回滚 | 本地 | — | 已导入 grant 仍有效（签名事实）；发送侧停发；`local_denies` 可隔离 |

## 10. 迁移 off → observe → enforce 与回滚

`announce_mode` 按 issuer 或全局配置；`policy.mode` 独立。

| 阶段 | 动作 | 退出判据 | 回滚 |
|---|---|---|---|
| P0 | owner 决策 + 本设计 | 决策记录 | 无 |
| P1 | issuer `grant-sign/revoke-sign` + 接收端 bundle 验证/导入（**无 wire**，CLI dry-run） | 固定 fixture 三语言一致；store 字节不变 | 删除命令/分支 |
| P2 | 单对 peer wire **observe**：验签 + would-apply 审计，不写 store | 7d；would-apply 全可归因；与 out-of-band store diff=0 | 切回 off |
| P3 | 单对 peer **enforce**：自动 import；保留 out-of-band 兜底 | 无 T1/T5 误杀；revoke 端到端 <5s；无 store 冲突 | 切回 observe；`local_denies` 隔离 |
| P4 | 全量 issuer enforce；发送侧开启公告；out-of-band 只作恢复 | 全 peer digest 一致；无未解释 reject | 停发 + 切 observe |
| P5 | 关闭常规 out-of-band 写入；保留 break-glass recovery CLI | 审计/演练通过 | 恢复 out-of-band |

**顺序约束**：先 P1（issuer 能签）再 P2（observe）再 P3（enforce）；没有 issuer 签名路径就没有可公告的内容。
**回滚**：模式单开关；已导入 grant 是有效签名事实，不自动删除；如需隔离，写 `local_denies`（可审计、可撤销），
不删 store、不删 tombstone。侧车可删；`peer-grants.json` 不受影响。

## 11. Node / Go / Rust 分工

| 切片 | Node | Go | Rust |
|---|---|---|---|
| N1 bundle 验证/导入库 | 参考实现 `src/rik/announce.mjs`；严格解析/JCS/验签；fixture 生成 | `internal/rik` 对齐 | 复用 `rik_cli/bundle.rs`，抽 wire 入口 |
| N2 issuer 签发 | `grant-sign/revoke-sign` CLI；从 registry 取 epoch/topics | 同语义 CLI | 同语义 CLI |
| N3 wire 接收 | server 控制面分支、observe/enforce、receipt、侧车 | 同 | 同（较后） |
| N4 sync | manifest/digest/request/complete、限流 | 同 | 同 |
| N5 共享 fixture | `packages/core/impl/fixtures/rik-wire/`：固定 seed、envelope+bundle 字节、cases.json | 重放 | 重放 |

- **参考顺序**：Node N1 → Go N1 → Rust N1；Node N2 → Go/Rust；N3 先 Node+Go，Rust 最后；N4 三语言一起收口。
- 所有实现必须重放同一 `cases.json`，断言 `{ack, receipt_state, code, store_changed, sidecar_changed}` 一致。
- 不新增 spec 向量；fixture 只进实现测试，待 `mf/1.1.0` 再提升为 spec vector。

## 12. 测试矩阵（计划）

| ID | 类别 | 用例 | 期望 |
|---|---|---|---|
| T1 | 正向 | 单 grant bundle，enforce | accepted；store 新增；数据面可用 |
| T2 | 正向 | 单 revoke bundle，enforce | accepted；tombstone；pending 终态 revoked |
| T3 | 正向 | observe | accepted(observe)；store 字节不变；审计 would-apply |
| T4 | 负向 | 伪造 bundle 签名 | `E_SIGNATURE`；无写 |
| T5 | 负向 | 伪造记录签名 | `E_SIGNATURE`；整包拒绝 |
| T6 | 负向 | tampered record | `E_SIGNATURE`；无写 |
| T7 | 负向 | signer 未 pin | `E_REALM_DENIED`；无写 |
| T8 | 负向 | realm/to.realm 不匹配 | `E_REALM_DENIED`；无写 |
| T9 | 负向 | relay bundle | `E_POLICY/bundle_relay_unsupported`；无写 |
| T10 | 负向 | 混合 scope | `E_POLICY/bundle_scope`；无写 |
| T11 | 负向 | 过期/未生效 bundle | `E_POLICY`；无写 |
| T12 | 负向 | 重复 JSON key / 未知 key / BOM | `E_PROTO`；无写 |
| T13 | 负向 | 超 512 KiB / 256 条 | `E_PROTO`；无写 |
| T14 | 重放 | 同 envelope 重放 | ack duplicate；单次应用 |
| T15 | 重放 | 同 bundle 换 envelope 重放 | bundle dedup；store 不变 |
| T16 | 重放 | revoke 后重放旧 grant | `grant_revoked`；不复活 |
| T17 | 乱序 | revoke 先到、grant 后到 | tombstone 先生效；grant 拒绝 |
| T18 | 乱序 | epoch 回退 | `E_FENCE_STALE`；不覆盖 |
| T19 | 乱序 | 同 epoch 内容冲突 | `E_FENCE_STALE/grant_epoch_conflict`；告警 |
| T20 | 冲突 | 同 bundle_id 不同字节 | `E_POLICY/bundle_id_conflict`；告警 |
| T21 | 分片 | 3 bundle 集合，缺 1 片 | 已收片幂等应用；`announce_sync_incomplete`；补齐后 digest 一致 |
| T22 | 分片 | 重复片/乱序片 | 幂等；不重复写 |
| T23 | 离线 | 断开 24h 后重连，重发旧 bundle | 幂等；状态收敛 |
| T24 | 在线撤销 | 受理后投递前收到 revoke | 终态 revoked；不投递 |
| T25 | 故障 | store 写失败 | `E_UNAVAILABLE`；无部分提交；可重试 |
| T26 | 故障 | store→侧车之间崩溃 | 重启重放幂等；侧车补齐；授权正确 |
| T27 | 故障 | store 损坏 | `E_UNAVAILABLE/peer_grant_store_invalid`；不覆盖 |
| T28 | 故障 | 侧车损坏 | 重建；store 可读；告警 |
| T29 | 降级 | 旧接收方未声明能力 | 发送侧本地拒绝，不发 |
| T30 | 降级 | 未知 `mf-rik-sync/2` | `E_UNSUPPORTED`；无写 |
| T31 | 权限 | 恶意 revoke 签名 | 拒绝；不影响任何 grant |
| T32 | 权限 | 签名有效但 binding 错 | 仅该 grant 本地 deny；告警 |
| T33 | 配额 | 公告洪水 | `E_RATE_LIMIT`；store 不退化 |
| T34 | 兼容 | 离线 CLI 与 wire 共用 store | 互不破坏；字节/语义一致 |
| T35 | 三语言 | 全 cases.json | Node/Go/Rust decision 完全一致 |

每条负向用例必须有正向对照；每条“已修复”必须有回滚对照（owner 习惯 §5）。

## 13. 威胁与残余

| 威胁 | 缓解 | 残余 |
|---|---|---|
| 伪造公告 | envelope SAK + bundle/记录 RIK 双签；未 pin 一律拒 | RIK 泄露 = realm 身份泄露，需 key revoke/恢复流程 |
| 重放旧 grant | bundle/记录 dedup + epoch 单调 + 粘性 tombstone | 超出保留期的离线重放仍受 grant 窗口约束 |
| 抑制 revoke | 重连 digest/manifest 对账；revoke 可重发 | 长期分区期间无法证明“没有新 revoke”；靠 TTL/审计 |
| 拆脑冲突 | 同 epoch 不同内容拒绝 + 告警；issuer 侧单写者 | issuer 自身 registry 拆脑属其权威域 |
| relay 扣留/选择 | 首切片禁 relay；issuer 直发 | 二期若开 relay，需显式策略与审计 |
| 降级 | capability 门 + 保留目的地 + 不允许“忽略后照常投递” | 旧接收方若本地存在同名 role，可能误投控制消息；保留名 + 能力门降低 |
| DoS | 512 KiB/256 条/30d、速率/容量上限、dedup | 大 realm 全量 sync 仍有带宽成本 |
| store/侧车被宿主机改 | 严格解析、原子写、fail-closed、审计 | 宿主管理员威胁不在协议层 |
| 时钟偏移 | ±5min、doc 窗口 | 极端时钟需运维 |

## 14. 未决项（需 owner）

| # | 未决 | 推荐（第一项=推荐） |
|---|---|---|
| O1 | 保留 role 名：`mf-authority` vs `realm-authority` vs 可配置会话 | **`mf-authority`**；避免与既有“realm-authority 模式开关”混淆 |
| O2 | wire 是否允许 relay bundle | **首切片不允许**；issuer 直发，二期再评估 |
| O3 | wire bundle 上限 512 KiB/256 条是否合适 | **是**；给 envelope 留足头部/证书空间 |
| O4 | 自动 import 是否等于接收方确认 | **是**：enforce + pin + allowlist 即确认；逐 grant 人工审批留作可选策略 |
| O5 | 签名有效但语义失败的 revoke | **只对该 grant 本地 deny**（不全局拒绝） |
| O6 | sync 用 manifest 全量对比 vs seq/delta | **首版 manifest 全量**（当前规模足够）；delta 留二期 |
| O7 | bundle `expires_at` 上限 | **30d**；envelope ≤24h，过期重封 |
| O8 | issuer 私钥形态 | 沿用 seed 文件；KMS/DPAPI 单列，不阻塞首切片 |
| O9 | 是否现在建 `mf/1.1.0` release | **先实现 + 证据，再走 owner 决策/release**；本切片不建 |
| O10 | `max_msgs_per_min` 是否在首切片计数 | **否**；先签名携带，配额切片再实现 |

## 15. 下一步实现切片

### S1（第一个可执行切片，建议 1–2 天，Node 参考 + Rust 复用）

1. `grant-sign/revoke-sign`：从 registry 构造并 RIK 签名记录，导出 `mf-rik-bundle/1`（issuer 侧）。
2. bundle 验证/导入库：Node 严格解析/JCS/验签/epoch/粘性 revoke；与 Rust `rik_cli/bundle.rs` 共享 fixture。
3. 侧车 `mf-peer-announce/1`：bundle dedup、审计；store 仍 `mf-peer-grants/1`。
4. CLI：`import --dry-run`/`observe`，不接 transport。
5. 验收：`cases.json` Node↔Rust 一致；store 字节在 dry-run 不变；损坏 store fail-closed。

### S2（wire observe，Node+Go）

1. server 控制面：`topic=peer` + `to=mf-authority` + `body_type=json` → 解析/验签/observe。
2. capability `rik-bundle/1` 门；旧对端不发送。
3. receipt：`accepted`（observe 用 `detail.mode` 标记）/`rejected`；envelope 重放回 ack `duplicate`；控制消息不投递。
4. 验收：两进程真实 envelope；observe 零 store 写入；伪造/重放/过期全拒。

### S3（enforce + 在线 revoke，三语言）

1. enforce 事务性 import；store→侧车→审计顺序；崩溃恢复。
2. 在线 revoke：受理/投递双查；pending 队列终态 revoked + receipt。
3. RIK key revoke 时批量失效该 key 的 grant（本地 deny）。
4. 验收：revoke 端到端 <5s；崩溃注入无部分提交；三语言 parity。

### S4（sync，三语言）

1. `mf-rik-sync/1` digest/manifest/request/complete；限流/缓存/过期。
2. 离线 24h、缺片、乱序、重复片；收敛测试。
3. 验收：双方 digest 一致；缺片可重试；清单缺项不删除 grant。

## 16. 本切片验证与回滚

本切片只加本文档：

```powershell
git -C ..\mail-fabric-rik-wire status --short --branch
git -C ..\mail-fabric-rik-wire diff 724bc27 -- spec      # 必须为空
git -C ..\mail-fabric-rik-wire diff 724bc27 -- packages  # 必须为空
git -C ..\mail-fabric-rik-wire log --oneline -2
```

- 不运行实现门（无代码变更）；`spec/` 与 `packages/` 零 diff 是唯一充分判据。
- 回滚：删除分支/工作树即可；不迁移数据、不写生产、不改冻结面。

## 17. 引用

- `spec/protocol-v0.md`（§1 能力、§5 envelope/签名集、§8 去重重放、§11 边界）
- `spec/schemas/envelope.v0.schema.json`（`from.kind`、`to.kind`、`body`、`topic`）
- `spec/errors.v0.json`（现有错误码与重试分类）
- [`cross-realm-rik-20261213.md`](./cross-realm-rik-20261213.md)（入站验证/store/粘性 revoke）
- [`rust-rik-cli-20261213.md`](./rust-rik-cli-20261213.md)（`mf-rik-bundle/1`、导入顺序、限制）
- [`registry-grant-lease-20261213.md`](./registry-grant-lease-20261213.md)（registry/lease/epoch/tombstone）
- [`policy-design-20261213.md`](./policy-design-20261213.md)（版本化、四道门、off/observe/enforce）
- `docs/v2-p0/ADR/ADR-004-身份与信封签名-20261211.md`、`ADR-005-Role注册与租约-20261211.md`
- [`integration-boundary-20261213.md`](./integration-boundary-20261213.md)（不 import DSH/不读写 mailbox）
