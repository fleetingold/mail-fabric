# Rust RIK 离线 grant/revoke bundle CLI（2026-12-13）

Status: **Rust `IMPLEMENTED`（本地离线导入/导出；未 push）**。Base master
`44a3004`，分支 `feat/rust-rik-cli`，worktree `..\mail-fabric-rik-cli`。
WIP `4bf8c0b`（scaffold），实现提交 `34d150b`，本文档为分支 head 的收口提交。
`spec/` 无 diff（`git diff master -- spec` 为空）；不改 `policy/1`、不改 mf/0、
不做 wire 公告；不读/不写 mailbox、DSH、凭据或生产状态。

Scope：给已确认的 `<state-dir>/peer-grants.json` 增加一条**离线管理面**：
把 RIK 签名的 grant/revoke 记录导出为严格 JSON bundle，再在另一个同 realm
实例导入。记录仍是入站 verifier 已经消费的 `role-grant` /
`role-grant-revoke`，没有新增 wire 字段或协议语义。

## 1. CLI

新 bin `mf-rik`（`packages/core/impl/rust/src/bin/mf-rik.rs`）：

```powershell
# cwd = packages/core/impl/rust
cargo build --release --bin mf-rik
target\release\mf-rik.exe grant-export  --state-dir <dir> --realm <realm> --trust <file> `
  --rik-key <seed-file> --rik-key-id <id> --out <bundle> (--grant-id <id> | --all) `
  [--now <RFC3339>] [--expires-at <RFC3339>] [--bundle-id bundle-<uuidv7>]
target\release\mf-rik.exe grant-import  --state-dir <dir> --realm <realm> --trust <file> `
  --bundle <file> [--now <RFC3339>] [--dry-run]
target\release\mf-rik.exe revoke-export ...   # 与 grant-export 同形，导 revoke
target\release\mf-rik.exe revoke-import ...   # 与 grant-import 同形，导 revoke
```

输出单行 JSON：成功 `{"ok":true,...}` 退出 0；领域拒绝
`{"ok":false,"error":{code,reason,message}}` 退出 2；用法错误退出 3。
使用 `spec/errors.v0.json` 现有 error code，不新增协议码。

`--rik-key` 只接受 32-byte Ed25519 seed 文件：64 个十六进制字符或 43 个
base64url 字符。`--rik-key-id` 必须等于 trust 中该 realm 的 `rik_key_id`，
seed 推导出的公钥必须等于 `rik_pub`。transport 模块仍不持私钥、不签名；只有
这个离线 CLI 为 bundle 签名。

## 2. Bundle 格式（`mf-rik-bundle/1`）

```json
{
  "format": "mf-rik-bundle/1",
  "bundle_id": "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "signer_realm": "win-b",
  "realm": "win-b",
  "created_at": "2026-12-13T04:00:00.000Z",
  "expires_at": "2026-12-14T04:00:00.000Z",
  "grants": [ { "type": "role-grant", "…": "…", "sig": { "alg": "Ed25519", "key_id": "rik-win-a-1", "value": "…" } } ],
  "revokes": [],
  "sig": { "alg": "Ed25519", "key_id": "rik-win-b-1", "value": "…" }
}
```

- 顶层严格 9 键；`sig` 在 JCS body 外。body 为其余 8 键（`format`,
  `bundle_id`, `signer_realm`, `realm`, `created_at`, `expires_at`,
  `grants`, `revokes`）的 RFC 8785 JCS，Ed25519 由 `signer_realm` 的 RIK 签。
- 解析器拒绝非法 UTF-8/BOM、重复键、未知/缺失键、非规范时间戳、非
  `bundle-<uuidv7>` id、非 base64url 64-byte 签名、超过 4 MiB 或单数组
  1024 条。
- `realm` 是目标 realm，导入时必须等于本地 realm；`signer_realm` 是导出方
  realm，必须在导入方 trust 中 pinned。两者可以是不同 realm（前者是
  receiver 快照/中继）。
- `grants` 与 `revokes` 元素与现有 store 记录逐字段一致，仍由**记录签发方**
  RIK 签名；bundle 签名只绑定这批记录的完整性和来源，不能替代记录签名。
- `grant-export` 的 bundle 只含 `grants`（`revokes` 为空）；`revoke-export`
  只含 `revokes`。`grant-import`/`revoke-import` 拒绝另一类非空的 bundle
  （`bundle_scope`），避免一条命令隐式处理两类记录。

## 3. 导出

1. 校验 `--realm` 在 trust 中 pinned，`--rik-key-id` 与 pin 一致，seed 公钥
   与 `rik_pub` 一致；任一处不一致 `E_REALM_DENIED/bundle_key_mismatch`。
2. 读取确认 store：缺失 `peer_grant_store_missing`，损坏
   `peer_grant_store_invalid`，均 fail-closed。
3. 选择 `--grant-id` 或 `--all`（两者互斥、必须给一个），按 `grant_id`
   排序；未知 id `E_POLICY/grant_unknown`。
4. 每条记录重新校验：`to_realm == realm`、issuer pinned、记录签名有效；
   grant 已过期或 revoke 时间在未来都拒绝导出（与导入对称）。
5. 生成 bundle，JCS + Ed25519 签名；默认 `expires_at = now + 24h`（可用
   `--expires-at` 覆盖，必须不早于 `--now`）；`bundle_id` 默认新 UUIDv7
   （可用 `--bundle-id` 固定，供 fixture/复现）。
6. 原子写输出文件（同目录 temp + fsync + rename + 目录 fsync，0600），stdout
   返回 `bundle_id`、`out`、`sha256`、计数。

## 4. 导入

验证顺序（全部 fail-closed）：

1. 严格 JSON/schema；`realm == local`；`created_at <= now <= expires_at`
   （过期 `E_POLICY/bundle_expired`，未来 `bundle_not_yet_valid`）。
2. scope 校验（grant/revoke 不能混导）。
3. bundle 签名：`signer_realm` pinned、`sig.key_id` 等于 pin、JCS body
   Ed25519 验签（失败 `bundle_signature_invalid`）。
4. 每条记录：结构、`to_realm == local`、issuer pinned、记录签名、grant
   未过期 / revoke 不在未来。
5. **bundle 内去重**：同 `grant_id` 的 JCS 字节完全相同 → 只保留一条并计数
   `*_duplicate`；不同 → `bundle_duplicate_conflict` 整包拒绝。
6. 读取 store：缺失按空 store；损坏 `peer_grant_store_invalid`，不修复、
   不覆盖。
7. **同 id 已存在**：字节相同 → no-op（幂等）；任一元数据低于已存记录 →
   `E_FENCE_STALE/grant_epoch_rollback`；role/registry epoch 都没升高但内容
   变了 → `E_FENCE_STALE/grant_epoch_conflict`；任一 epoch 升高 → 更新。
   已存在 revoke 且新 grant 不满足其 realm/role 绑定时拒绝
   `grant_revoke_binding_mismatch`。
8. **revoke 粘性**：导入 grant 不会删除/覆盖已存在的 revoke；revoke 先于
   grant 签名被检查（现有 verifier），因此 replay 旧 grant 始终
   `grant_revoked`。同一 revoke 重复导入 → `unchanged`；不同 binding →
   `revoke_conflict`。只有 revoke、没有对应 grant 的包可以导入（预撤销），
   等 grant 日后到达时仍然生效。
9. 所有检查通过后，才一次性写 store（现有 `save_peer_grant_store`：严格
   校验 + temp + fsync + rename + 目录 fsync）。任何拒绝都发生在写入前；
   `--dry-run` 只输出计划，不写 store/audit。

成功输出包含 `dry_run`、`applied`（是否写 store）、`changed`（是否有
add/update）、`counts` 和每条记录的 `action`（`add|update|unchanged`）。
`changed=false` 的重复导入不改写 store 字节，但仍追加一条审计。

## 5. 审计

每个**通过校验**的导入（含 no-op；不含 `--dry-run`，不含被拒绝的包）向
`<state-dir>/peer-grants-audit.jsonl` 追加一行：

```json
{"at":"2026-12-13T04:00:00.000Z","op":"peer-grants.grant-import","realm":"win-b",
 "bundle_id":"bundle-…","signer_realm":"win-b","bundle_created_at":"…",
 "bundle_expires_at":"…","changed":true,
 "counts":{"grants_added":1,"grants_duplicate":0,…},
 "records":[{"kind":"grant","grant_id":"grant-…","action":"add","revoked":false}]}
```

审计行是我方管理面事实，不是 wire 公告，也不参与授权判断。

## 6. 测试与证据

实现位置：

- `packages/core/impl/rust/src/rik_cli/{mod,bundle,key}.rs`
- `packages/core/impl/rust/src/bin/mf-rik.rs`
- `packages/core/impl/rust/src/transport/peer_grants.rs`（新增
  `verify_peer_record_signature` / `grant_revoke_binds` 两个只读 helper）
- `packages/core/impl/rust/tests/rik_cli.rs`（黑盒）
- `packages/core/impl/node/test/rik-bundle-parity.test.mjs`（Node 侧验签）
- `packages/core/impl/fixtures/rik-cli/`（Node 生成的固定签名 fixture）
- `packages/core/impl/rust/tests/rik-export-parity.mjs`（live export parity）

Gate（2026-12-13 +08:00，worktree 内实际执行，日志在
`~/.dsh/obs-local/evidence/rust-rik-cli-20261213/`）：

| Gate | 结果 |
|---|---|
| `cargo test` | 137 passed，0 failed（111 lib + 7 cross-realm + 1 policy_control + 10 registry_cli + 8 rik_cli） |
| `cargo build --release --locked` | 0 errors |
| `npm test` | 191 tests，190 pass，1 skip（Windows Unix socket），0 fail |
| `npm run rik:test` | 3/3 pass |
| `npm run rik:rust-test` | 8/8 pass |
| `npm run rik:rust-parity` | PASS：grant 1873 B / revoke 905 B 与 Node 生成 bundle 逐字节一致，Node 验签通过 |
| `npm run verify:freeze` | PASS，20 artifacts，manifest SHA256 `2ee04aec…` |
| `npm run lint:spec` | 135/135 PASS |
| `npm run hygiene:check` | PASS |
| `git diff master -- spec` | 空 |

`tests/rik_cli.rs` 的 22 条共享 fixture case（Node 生成、
`fixtures/rik-cli/cases.json`）：valid、dry-run、principal-bound、duplicate
（同 record 重复去重）、duplicate-conflict、forged-bundle、forged-record、
tampered-record、expired-grant-window、foreign-target、unpinned-issuer、
bundle-expired、foreign-realm、unpinned-signer、corrupt JSON、duplicate JSON
key、grant/revoke scope、epoch rollback、revoke valid、revoke forged、revoke
scope、revoke replay（已 revoke 后 replay 旧 grant 仍 `grant_revoked`）。
另有黑盒用例：重复导入幂等且 store 字节不变、dry-run 零写入、损坏 store
fail-closed 且不覆盖、拒绝导入不改 store/不写审计/不留 temp 文件、导出
key mismatch/unknown grant/usage error、导出 byte-parity + round-trip。

Node↔Rust parity 是双向的：Node 用固定 seed 生成并自验 bundle/记录签名，
Rust 导入同一批字节并断言相同 code/reason；Rust 导出的 bundle 与 Node
生成的目标逐字节相同（JCS、Ed25519 确定性、键排序和 pretty 格式都一致）。

## 7. 限制

- **导出需要显式 seed 文件**：没有 KMS/DPAPI/keyring 集成，没有权限位强制
  （生产使用需由宿主保证 0600/ACL）；transport 仍不签名。seed 泄露等于该
  realm 的 bundle 签名能力泄露，但记录签名仍需各 issuer RIK。
- **导出要求本地 realm 在 trust 中 pinned**；否则无法签名（fail-closed）。
- **bundle 签名者只证明“谁导出了这批记录”**：它可以重放/选择/扣留记录，
  但不能伪造 issuer 记录签名；授权仍逐条回到 issuer RIK。
- **无并发锁**：管理 CLI 假设单写者；并发导入是 last-writer-wins，audit 追加
  也未加锁。
- **非跨文件事务**：先原子写 store，再追加 audit；audit 写失败返回
  `E_UNAVAILABLE/audit_write_failed`，但已写入的 store 不回滚。
- **`bundle_id` 只用于审计/溯源**：幂等性按记录内容判定，没有 bundle 级
  replay cache；同一 bundle 可再次导入，结果是 no-op + 一条新审计。
- **过期 grant 不能导入或导出**；`valid_from` 在未来的 grant 可以预导入，
  由 verifier 在使用时继续判 `grant_not_yet_valid`。
- **grant 更新必须严格升 epoch**；同 epoch 改内容拒绝（`grant_epoch_conflict`），
  需要 issuer 重新签发。
- **revoke 只有本地粘性**：没有在线撤销传播；收不到 revoke 的 store 仍保留
  grant 有效。
- **RIK 撤销列表未接入记录验签**：与现有 peer-grant verifier 一致；trust 的
  `revoked_key_ids` 当前不影响 grant/revoke 记录验签。
- 上限：bundle 4 MiB；`grants`/`revokes` 各 1024 条。
- 没有 wire 公告、没有 `policy/1`/`spec` 变更、没有 mailbox/DSH/生产状态
  读写。

## 8. 未做

- wire 上的 `grant`/`revoke` 公告与接收路径（本切片明确只做离线文件）。
- 在线撤销传播、bundle 级 replay/配额、跨 bundle 事务。
- Node/Go 的 import/export CLI（只有 fixture/签名/导出 parity，没有命令
  parity）。
- 从本地 registry 的 `grant-create` 自动签发 `role-grant` 记录（仍由 issuer
  RIK 在别处签发；本 CLI 只搬运已签名记录）。
- RIK 轮换/恢复、KMS/DPAPI、权限位强制、并发锁。

## 9. 验证与回滚

```powershell
# cwd = <worktree>\packages\core\impl\rust
cargo test
cargo build --release --locked
node ..\node\test\rik-bundle-parity.test.mjs

# cwd = <worktree>
npm test
npm run rik:rust-test
npm run rik:rust-parity
npm run verify:freeze
npm run lint:spec
git diff master -- spec    # 必须为空
```

回滚：revert `34d150b`（实现/测试/fixture/脚本）与本文档提交，或直接删除
worktree；本切片不迁移数据、不改 `spec/`、不写生产 store、不改 transport/
policy 求值器，无运行时状态需要回滚。分支不 push。
