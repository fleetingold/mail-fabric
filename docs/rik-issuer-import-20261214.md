# RIK M1 S1：issuer 签发 + 离线 bundle 导入核心（2026-12-14）

Status: **Node `IMPLEMENTED`，Rust `IMPLEMENTED`（issuer 签发 + 离线导入；不做 wire）。**
Base `mail-fabric` `9e6df5f`；worktree `..\mail-fabric-rik-issuer`，分支
`feat/rik-issuer-import-20261214`；WIP `d6046da`，实现提交 `f456717`；**不 push**。
本切片不改 `spec/`、不改 `policy/1`、不接 transport、不做 relay/公告/sync，
不读写 mailbox、DSH、role/credential 或生产状态。

上游设计：[`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md) §3.2、§5、
§15 S1；[`rust-rik-cli-20261213.md`](./rust-rik-cli-20261213.md)（`mf-rik-bundle/1`）。

## 0. 结论

- **issuer 侧**新增 `grant-sign` / `revoke-sign`：只读本地 `registry.json`，把已存在的
  grant 构造成 `role-grant` / `role-grant-revoke`，逐条 RIK 签名，再用同一 issuer RIK
  签 `mf-rik-bundle/1`；`signer_realm == issuer realm`，`realm == grant.to_realm`
  （首切片 signer==issuer，W5）。
- **接收侧**新增 Node 参考导入核心 `src/rik/announce.mjs`：严格解析/JCS/Ed25519、
  epoch 单调、revoke 粘性、整包原子、dry-run、原子写 store、追加审计；行为与现有
  Rust `rik_cli/bundle.rs` 对齐。
- **Node↔Rust 已实测逐字节一致**：22 条既有导入 fixture、3 种签发（grant/principal/
  revoke）的 bundle 字节、签发后导入的 store/audit 字节、stdout JSON（错误消息除外）
  全部相同；总计 62 项 parity 检查通过。

## 1. CLI

入口：

```text
Node: node packages/core/impl/node/src/rik-cli.mjs <command> ...
Rust: packages/core/impl/rust/target/<profile>/mf-rik.exe <command> ...
```

```text
grant-sign  --state-dir <registry-dir> --realm <issuer> --trust <file>
            --rik-key <seed-file> --rik-key-id <id> --out <bundle>
            (--grant-id <id> |
             --from-role <role> --to-realm <realm> --to-role <role>
             --topics a,b --valid-from <ts> --valid-until <ts>)
            [--from-principal <p>] [--now <ts>] [--expires-at <ts>]
            [--bundle-id bundle-<uuidv7>] [--dry-run]

revoke-sign --state-dir <registry-dir> --realm <issuer> --trust <file>
            --rik-key <seed-file> --rik-key-id <id> --grant-id <id> --out <bundle>
            [--now <ts>] [--expires-at <ts>] [--bundle-id bundle-<uuidv7>] [--dry-run]

grant-import|revoke-import --state-dir <receiver-dir> --realm <receiver>
            --trust <file> --bundle <file> [--now <ts>] [--dry-run]
```

- 单行 JSON：成功 `{"ok":true,...}` 退出 0；领域拒绝
  `{"ok":false,"error":{code,reason,message}}` 退出 2；用法错误退出 3。
- 只复用 `spec/errors.v0.json` 现有错误码；细分走 `reason`，不新增协议码。
- `--now`/`--expires-at`/selector 时间必须是规范 UTC（`...Z`、毫秒），与 Rust
  `parse_timestamp` 同口径。
- 签发输出含 `dry_run`、`written`、`bundle_id`、`out`、`sha256`、`signer_realm`、
  `realm`、`created_at`、`expires_at`、`counts`、`records`；dry-run 也计算 `sha256`
  但不写文件。
- `--grant-id` 与六段 selector 互斥；selector 必须六项齐全，命中 0 条
  `E_POLICY/grant_unknown`，多于 1 条 `E_POLICY/grant_ambiguous`。

## 2. Issuer 签发语义

1. 读取 registry（只读）：`realm` 必须等于 `--realm`，否则
   `E_REALM_DENIED/registry_realm_mismatch`。
2. trust 必须 pinned 该 realm；`--rik-key-id` 等于 pin，seed 推导公钥等于
   `rik_pub`，否则 `E_REALM_DENIED/bundle_signer_unpinned|bundle_key_mismatch`。
3. 选中 grant：必须存在于本地 registry、`from_realm == registry.realm`、
   `to_realm != issuer`。`grant-sign` 拒绝已 revoked 的 grant
   （`E_POLICY/grant_revoked`）和已过期窗口（`E_POLICY/grant_expired`）；
   `revoke-sign` 只接受 registry 中已 revoked 的 grant
   （`E_POLICY/grant_not_revoked`），`revoked_at` 不得在未来。
4. 记录字段：`role_epoch = roles[from_role].role_epoch`、
   `registry_epoch = registry.registry_epoch`、`topics` 排序、
   `valid_from/valid_until` 取自 registry grant、`issued_at = --now`；
   `from_principal` 默认 `null`，提供时必须匹配记录 principal 形（1–128，
   `[A-Za-z0-9][A-Za-z0-9._:-]*`）。
5. 记录 JCS 后由 issuer RIK 签；bundle 8 键 JCS 后再由**同一** RIK 签。
   `bundle_id` 默认新 UUIDv7，可由 `--bundle-id` 固定；`expires_at` 默认
   `now + 24h`，可由 `--expires-at` 覆盖，必须 `>= now` 且窗口 ≤30d。
6. 输出 bundle 文件原子写（同目录 temp + fsync + rename + 目录 fsync，0600）。
7. **不写 registry、不写审计**：签发是只读管理操作；授权事实仍由 registry
   `grant-create` / `grant-revoke` 维护。

## 3. 导入语义（Node 参考 + Rust 复用）

验证/导入顺序（fail-closed，与 `rust-rik-cli-20261213.md` §4 一致）：

1. ≤4 MiB；严格 JSON（重复键、BOM、非法 UTF-8、尾随数据拒绝）；顶层严格 9 键；
   `format`、`bundle-<uuidv7>`、`signer_realm`/`realm` 形；`realm == local`；
   `created_at <= now <= expires_at`。
2. scope：grant bundle 只含 grants，revoke bundle 只含 revokes；空包拒绝。
3. bundle 签名：`signer_realm` pinned、`sig.key_id` 等于 pin、8 键 JCS Ed25519。
4. 每条记录：结构、`to_realm == local`、issuer pinned、记录签名、grant 窗口未结束 /
   revoke 不在未来。
5. bundle 内同 `grant_id` 重复且 JCS 字节相同 → 去重计数；不同 → 整包拒绝
   `bundle_duplicate_conflict`。
6. 读 store：缺失按空；损坏 `E_POLICY/peer_grant_store_invalid`，不修复、不覆盖。
7. 同 id 已存在：字节相同 → `unchanged`（幂等 no-op）；任一 epoch 降低 →
   `E_FENCE_STALE/grant_epoch_rollback`；两 epoch 都没升但内容变 →
   `E_FENCE_STALE/grant_epoch_conflict`；任一升高 → `update`。
8. revoke 粘性：导入 grant 不删除/覆盖既有 revoke；revoke binding 不匹配拒绝；
   同一 revoke 重复导入 `unchanged`，不同 revoke `E_POLICY/revoke_conflict`。
9. 全部检查通过后一次性写 store；`--dry-run` 不写 store、不写审计；成功导入
   （含 no-op）追加一行 `peer-grants-audit.jsonl`。
10. store 写失败 `E_UNAVAILABLE/peer_grant_store_write_failed`；审计写失败
    `E_UNAVAILABLE/audit_write_failed`，已写 store 不回滚（已知限制）。

**relay 说明**：签发路径强制 `signer_realm == issuer`；导入核心为兼容既有离线
receiver-snapshot export，仍接受“pinned signer ≠ 记录 issuer”的离线 bundle。
本切片不实现 wire relay，也没有把该兼容面暴露成公告能力。

## 4. 实现位置

| 层 | 文件 |
|---|---|
| Node 导入核心 | `packages/core/impl/node/src/rik/announce.mjs` |
| Node issuer | `packages/core/impl/node/src/rik/issuer.mjs` |
| Node CLI | `packages/core/impl/node/src/rik-cli.mjs` |
| Rust issuer | `packages/core/impl/rust/src/rik_cli/issuer.rs` |
| Rust CLI/参数 | `packages/core/impl/rust/src/rik_cli/mod.rs` |
| Rust 复用 | `packages/core/impl/rust/src/rik_cli/bundle.rs`（仅把写文件/TTL helper 提到 crate 可见） |
| Node 测试 | `packages/core/impl/node/test/rik-import.test.mjs`、`rik-issuer.test.mjs` |
| Rust 测试 | `packages/core/impl/rust/tests/rik_issuer.rs` |
| 共享 fixture | `packages/core/impl/fixtures/rik-issuer/`（固定合成 seed，仅测试） |
| parity | `packages/core/impl/rust/tests/rik-issuer-parity.mjs` |

`fixtures/rik-issuer/registry.json` 由真实 registry 操作生成（init → 7 次 lease
操作得到 `role_epoch=7` → 4 次 renew 得到 `registry_epoch=12` → `grant-create`），
不是手写 JSON；`registry-revoked.json` 再执行 `grant-revoke`（epoch 13）。Node
参考签发器产出两个 committed bundle；Rust 必须逐字节复现。

## 5. 测试矩阵与结果

要求的负向/边界用例均有覆盖：

| 类别 | 用例 | 断言 |
|---|---|---|
| valid | issuer 签 grant → win-b 导入 | `changed=true`；store 写入；既有 `verifyInboundGrant` 对共享 valid envelope `allowed=true` |
| valid | issuer 签 revoke → 导入 | `revokes_added=1`；同一 envelope `grant_revoked` |
| forged | bundle 签名伪造 / 记录签名伪造 / 记录被改 | `E_REALM_DENIED/bundle_signature_invalid`、`grant_signature_invalid`；store 不变 |
| expired | bundle 过期 / grant 窗口结束 / revoke 未来 | `E_POLICY/bundle_expired`、`grant_expired`、`revoke_not_yet_valid` |
| duplicate | bundle 内同记录重复 / 同 id 冲突 | 去重计数 / `E_PROTO/bundle_duplicate_conflict` |
| duplicate | 同一 bundle 重复导入 | `changed=false`、store 字节不变、审计 +1 |
| epoch | 回退 / 同 epoch 冲突 / 升 epoch 更新 | `E_FENCE_STALE/grant_epoch_rollback`、`grant_epoch_conflict`；升 epoch 走 `update` |
| revoke | revoke 先到、旧 grant 后到 | tombstone 先建；重放 grant 仍 `grant_revoked` |
| corrupt | 非法 JSON / 重复键 / 损坏 store | `E_PROTO/bundle_json`；`E_POLICY/peer_grant_store_invalid`，不覆盖 |
| dry-run | 签发 / 导入 | 不写 bundle、store、审计；输出 `dry_run/written` 正确 |
| 原子写 | 成功/拒绝后 | 无 `*.tmp`；拒绝不写目标文件 |
| audit | 成功导入（含 no-op） | 单行 JSONL，字段/字节与 Rust 一致 |
| issuer 负向 | 已 revoke 再签 grant、未 revoke 签 revoke、错 key、错 realm、未知 grant、坏时间、坏 bundle id、非法 principal | 各自 `E_POLICY/E_REALM_DENIED/E_PROTO`；不写输出 |
| selector | `--grant-id` vs 六段 selector | 生成字节完全相同 |
| principal | `--from-principal` | 记录携带该值且签名可验；导入后 envelope 仍放行 |

实际执行（2026-12-14 01:5x–02:0x +08:00，worktree 内）：

| Gate | 结果 |
|---|---|
| `npm run rik:test` | 16 tests，16 pass，0 fail |
| `npm test` | 226 tests，225 pass，1 skip（Windows Unix socket），0 fail |
| `npm run rik:issuer-rust-test` | 5 passed，0 failed |
| `cargo test` | 147 passed，0 failed（116 lib + 7 cross-realm + 1 policy_control + 10 registry_cli + 8 rik_cli + 5 rik_issuer） |
| `npm run rik:issuer-parity` | PASS：62 项 Node/Rust 逐字节/同 verdict |
| `npm run rik:rust-test` | 8 passed（既有导入/导出回归） |
| `npm run rik:rust-parity` | PASS：export 1873 B / revoke 905 B 字节一致 |
| `cargo build --release --locked` | 0 errors（44.31s） |
| `npm run conformance:node` | 161 passed / 0 failed / 9 skipped，PASS |
| `npm run verify:freeze` | PASS，20 artifacts，manifest `2ee04aec…851f0` |
| `npm run lint:spec` | 135/135 PASS |
| `npm run boundary:check` | PASS |
| `git diff 9e6df5f -- spec` | 空 |

`npm run hygiene:check` 在本 worktree 与 base `9e6df5f` 上**同样** exit 1：2 条既有
private-path WARN（`docs/quota-distributed-design-20261213.md:928`、
`scripts/win-a-test/README.md:13`），本切片未新增、未修复，属既有基线。

证据（仓外）：`~/.dsh/obs-local/evidence/rik-issuer-import-20261214/`
（`anchors.txt`、`node-rik-test.txt`、`node-test.txt`、`cargo-test.txt`、
`rust-issuer-test.txt`、`issuer-parity.txt`、`conformance.txt`、`freeze-lint.txt`、
`boundary.txt`、`build-release-hygiene.txt`、`cli-demo.txt`）。

## 6. 限制 / 未做

- **无 wire**：不发/不收 `topic=peer`，不做 capability `rik-bundle/1`、receipt、
  observe/enforce、sync/manifest、relay；没有 `mf-rik-sync/1`。
- **无 bundle 级 sidecar**：`bundle_id` 只进审计；幂等按记录内容判定，同一 bundle
  可重复导入为 no-op。`mf-peer-announce/1` 的去重/缓存留到 wire 切片。
- **无在线撤销传播**：收不到 revoke 的 store 仍保留 grant；revoke 粘性只在本地
  store 内。
- **审计只记 accepted**（含 no-op）；拒绝与 dry-run 不写审计，与现有 Rust 一致。
- **非跨文件事务**：先原子写 store，再追加 audit；audit 失败不回滚 store。
- **无并发锁**：管理 CLI 假设单写者；并发导入 last-writer-wins。
- **seed 仍是显式文件**：无 KMS/DPAPI/keyring/权限位强制；transport 不持私钥。
- **RIK 撤销列表未接入记录验签**：与既有 peer-grant verifier 一致。
- **记录 schema 无 `max_msgs_per_min`**：本切片不加字段（O10：先签名携带不可行，
  因为现有 `role-grant` 是严格 15 键）。
- 过期 grant 不能签发/导入；`valid_from` 在未来的 grant 可预导入，由 verifier
  在使用时判 `grant_not_yet_valid`。
- grant 更新必须严格升 role/registry epoch；同 epoch 改内容拒绝。

## 7. 验证与回滚

```powershell
# cwd = ..\mail-fabric-rik-issuer
npm run rik:test
npm run rik:issuer-rust-test
npm run rik:issuer-parity
npm run rik:rust-test
npm run rik:rust-parity
npm test
npm run conformance:node
npm run verify:freeze
npm run lint:spec
git diff 9e6df5f -- spec          # 必须为空
cd packages/core/impl/rust; cargo test; cargo build --release --locked
```

回滚：`git revert 059b2ad`（或删除 worktree/分支）。本切片只新增离线 CLI、模块、
测试、fixture 与脚本；不改 `spec/`/`policy/1`/transport，不迁移数据，不写生产 store；
测试只使用系统临时目录与合成 seed。分支不 push。

## 8. 引用

- [`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md)（§3.2 issuer、§5 验证顺序、§15 S1）
- [`rust-rik-cli-20261213.md`](./rust-rik-cli-20261213.md)（bundle 格式/导入顺序/限制）
- [`cross-realm-rik-20261213.md`](./cross-realm-rik-20261213.md)（peer-grant verifier）
- [`registry-grant-lease-20261213.md`](./registry-grant-lease-20261213.md)（registry epoch/tombstone）
- `spec/protocol-v0.md`、`spec/errors.v0.json`
