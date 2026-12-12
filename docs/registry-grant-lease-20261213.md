# grant/lease/registry 切片 — 2026-12-13

Status: **Node `IMPLEMENTED`，Go `IMPLEMENTED`，Rust `IMPLEMENTED`（本地 store/CLI；未接 transport enforce/RIK）。**
这是 O9 拆分后的第二段（`policy/1` observe 先行，grant/lease 随后）。本切片只做
**本地 registry store + 管理 CLI**，不接 transport enforce，不改 `policy/1` 求值器，
不改 `spec/`，不 push，不读 DSH/mailbox/role/credential/生产状态。

Anchors:

- Base：`master` @ `9f23a8c`；worktree `..\mail-fabric-registry`，分支
  `feat/grant-lease-registry`。
- WIP：`c327eb0`（`wip(registry): scaffold grant/lease/registry slice`）。
- 实现：`60c9aab`（`feat(registry): add local grant/lease store and management CLIs`）。
- Rust 对齐：`feat/rust-registry-grant-lease` @ `5f8cc73`，详见
  [`rust-registry-grant-lease-20261213.md`](./rust-registry-grant-lease-20261213.md)。
- 证据（仓外）：`~/.dsh/obs-local/evidence/registry-grant-lease-20261213/`
  （`node-test.txt`、`parity.txt`、`go-registry-verbose.txt`、`go-test.txt`、
  `npm-test.txt`、`freeze-lint.txt`、`conformance.txt`、`cli-demo.txt`、`anchors.txt`）。

## 1. 已实现

### 1.1 本地 registry store（Node `src/registry.mjs`，Go `internal/registry`）

单文件 `registry.json`（`registry = "mf-registry/1"`），字段：

| 区块 | 内容 |
|---|---|
| 顶层 | `registry`、`realm`、`registry_epoch`、`updated_at`、`roles`、`grants`、`tombstones`、`audit` |
| `roles[role]` | `role`、`holder`（principal）、`lease_id`、`role_epoch`、`fence`（=`role_epoch`）、`topics`、`lease_ttl_ms`、`expires_at`、`handover`、`revoked`、`updated_at` |
| `grants[grant_id]` | `from_realm`（必须=本地 realm）、`to_realm`、`from_role`、`to_role`、`topics`、`valid_from`、`valid_until`、`revoked`、`revoked_at`、`created_at`、`updated_at` |
| `tombstones` | `lease:<lease_id>` 或 `grant:<grant_id>`；`reason` ∈ released/transferred/revoked/expired；`at`、`retain_until` |
| `audit[]` | `seq`（严格递增）、`at`、`op`、`registry_epoch`、`role`/`lease_id`/`grant_id`/`role_epoch`；上限 10000，`maintain --apply` 清 180 天前条目 |

约束与校验：

- **严格 JSON**：复用 transport 的 strict parser（重复键、深度 32、BOM/非法 UTF-8、
  NaN/Infinity、尾随数据全部拒绝），并额外做关闭键集校验（每层未知/缺失字段、
  类型、范围、时间戳规范性）。
- **范围**：role `^[a-z][a-z0-9-]{1,31}$`；realm `^[a-z][a-z0-9-]{2,31}$`；
  principal `^[a-z][a-z0-9-]{2,127}$`；lease/grant `<prefix>-<uuid>`；topic 仅内置或
  `x-<vendor>-<name>`，**无通配符**，≤64 且去重；TTL 1s–24h（默认 60s）；
  grant 有效期 ≤3650d；epoch 为安全整数，role epoch ≥1。
- **不变量**：`fence = role_epoch`；holder/lease/expiry 三者同空或同非空；revoked
  role 不得有 holder；grant topics 必须是本地 `from_role` topic scope 的子集；
  audit 末条 `registry_epoch` 必须等于 store 的 `registry_epoch`；epoch=0 时不得
  出现角色/授权/墓碑；lease 墓碑 epoch 必须落后于当前 role epoch；grant 墓碑必须
  指向已 revoked 的 grant。
- **原子写**：tmp 文件 + fsync + rename + 目录 fsync（Windows 目录 fsync 尽力而为）；
  权限 0600，目录 0700。失败不覆盖旧文件，不留 `*.tmp`。
- **损坏 fail-closed**：缺失 → `E_UNAVAILABLE/registry_not_initialized`；不可读 →
  `E_UNAVAILABLE/registry_unreadable`；JSON/schema/不变量损坏 →
  `E_UNAVAILABLE/registry_corrupt`（retryable）。损坏时任何 mutation 都拒绝，
  不修复、不重写。

### 1.2 租约、epoch/fence 与吊销

- `lease-claim`：`expected_epoch=0` 仅可新建（epoch=1）；已有记录必须
  `expected_epoch == role_epoch`，否则 `E_FENCE_STALE`（附 `current_epoch`）；
  活跃租约冲突 → `E_ROLE_CONFLICT`（`holder_hint` 只给前缀，不泄露全量 holder）；
  过期/未占用/已吊销记录可重新 claim，`role_epoch+1`，旧的 lease 生成墓碑。
- `lease-renew`：校验 `lease_id` + `role_epoch` + 未过期；`role_epoch` 不变，
  续 `expires_at`，`registry_epoch+1`。
- `lease-release`：校验绑定后置 unowned，`role_epoch+1`，写 `released` 墓碑。
- `lease-transfer`：校验旧租约后换 holder + 新 lease，`role_epoch+1`，写
  `transferred` 墓碑。
- `lease-revoke`：authority 操作；校验当前 lease/epoch 后置 revoked/unowned，
  `role_epoch+1`，写 `revoked` 墓碑；重复 revoke 幂等（不改 epoch、不重复写）。
- 每次 applied mutation `registry_epoch+1` 并追加一条 audit；dry-run 不写、不递增、
  不追加。旧 `(lease_id, epoch)` 在墓碑期内不可复活；墓碑 GC 后 role 记录仍保留
  更高 epoch，旧租约/旧 epoch 依旧失败。

### 1.3 跨 realm grant

- `grant-create`：`from_realm` 必须等于 registry realm（否则
  `E_REALM_DENIED/grant_issuer_not_local`），`to_realm` 必须不同；`from_role` 必须
  已注册；topics ⊆ 本地 role scope（防扩权）；窗口合法且未关闭；同 id 已存在或
  墓碑未过期 → `E_POLICY/grant_exists`。
- `grant-check`：纯函数，不写状态。未知 grant、目标 realm/role 不匹配统一
  `E_REALM_DENIED`（分别 `grant_unknown` / `grant_target_mismatch`）；不在窗口 →
  `grant_not_yet_valid` / `grant_expired`；revoked 或活跃墓碑 → `grant_revoked`；
  topic 不在 grant → `E_ROLE_FORBIDDEN/topic_scope_denied`，**不回声 topic**。
- **未接 transport**：`policy/1` 求值器与 transport 未改动；`grant-check` 只供管理/
  测试调用，不要把它当作 wire enforce。

### 1.4 保留期（O6）

`retention_ms = max(lease_ttl_ms, grant_validity_ms) + clock_skew_ms`，且硬下限
**180 天**：

- lease 墓碑：`retain_until = max(at + max(lease_ttl, 60s) + 5min, at + 180d)`。
- grant 墓碑：`retain_until = max(now + max(from_role.lease_ttl, validity) + 5min,
  now + 180d, valid_until + 5min)`，覆盖“授权窗口尚未结束就被 revoke”的情况。
- `maintain` 默认 dry-run，`--apply` 才删除 `now >= retain_until` 的墓碑；同时清理
  180 天前 audit（保留的最后一条 audit 与新的 `registry_epoch` 对齐）。

### 1.5 管理 CLI（Node + Go，语义/字节一致）

```text
init --state-dir <dir> --realm <realm> [--now <ts>]
show | verify | role-list | grant-list | report | audit --state-dir <dir> [--now] [--all] [--limit N]
role-get --state-dir <dir> --role <role>
lease-claim --state-dir <dir> --role <role> --holder <principal> --expected-epoch <n>
            [--ttl-ms <ms>] [--topics a,b] [--handover pending|drop] [--lease-id <id>] [--dry-run]
lease-renew --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> [--ttl-ms <ms>] [--dry-run]
lease-release --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> [--dry-run]
lease-transfer --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> --holder <principal> [--ttl-ms <ms>] [--dry-run]
lease-revoke --state-dir <dir> --role <role> --lease-id <id> [--role-epoch <n>] [--dry-run]
grant-create --state-dir <dir> --from-realm <realm> --to-realm <realm> --from-role <role>
             --to-role <role> --topics a,b --valid-from <ts> --valid-until <ts> [--grant-id <id>] [--dry-run]
grant-revoke --state-dir <dir> --grant-id <id> [--dry-run]
grant-check --state-dir <dir> --grant-id <id> --to-realm <realm> --to-role <role> --topic <topic>
maintain --state-dir <dir> [--now <ts>] [--apply] [--dry-run]
```

入口：

- Node：`node packages/core/impl/node/src/registry-cli.mjs <op> ...`
- Go：`go build -trimpath -o bin/mf-registry.exe ./cmd/mf-registry`（cwd
  `packages/core/impl/go`），然后 `bin/mf-registry.exe <op> ...`

输出一行 JSON：成功 `{"ok":true,...}`，退出 0；管理拒绝/损坏
`{"ok":false,"error":{code,message,retryable,reason?,detail?}}`，退出 2；用法错误退出 3。
不新增 wire 错误码，复用 `spec/errors.v0.json` 的现有码。

### 1.6 Rust 实现（本切片补齐）

Rust 在 `packages/core/impl/rust/src/registry/` 实现同一 `mf-registry/1` schema、
同一 CLI 语义和同一字节快照格式；入口为独立 bin
`target/release/mf-registry.exe`（crate 增加 `src/lib.rs`，`mf-broker` 行为不变）。
严格 JSON 复用 Rust transport scanner；写路径为 tmp + fsync + rename；
损坏 fail-closed；lease/grant/tombstone/audit、`--dry-run`、180d 保留期与 Node/Go
一致。固定 fixture 由 Node CLI 生成：27 条确定性命令的 stdout 与每一步
`registry.json` 快照均与 Rust 逐字节一致。详见
[`rust-registry-grant-lease-20261213.md`](./rust-registry-grant-lease-20261213.md)。

## 2. 测试

| 区域 | Node/Go 用例 | 结果 |
|---|---|---|
| init/缺失/损坏 | 二次 init、缺失、非法 JSON、重复键、未知字段、短墓碑、audit 回归 | 全部 `E_UNAVAILABLE` fail-closed，文件不被覆盖 |
| 伪造/CAS | stale/future expected epoch、伪造 lease id、冲突 holder hint 截断、grant 外来 issuer、grant 扩权 | `E_FENCE_STALE`/`E_LEASE_EXPIRED`/`E_ROLE_CONFLICT`/`E_REALM_DENIED`/`E_POLICY` |
| epoch 递增 | claim/renew/transfer/release/re-claim/revoke/grant 全序列 | role epoch 与 registry epoch 单调；audit 同步 |
| 过期/吊销 | TTL 到期 renew、过期重 claim、revoke 幂等、墓碑 GC 后旧 lease 仍失败 | 期望失败码；墓碑 ≥180d |
| 跨 realm | 无 grant、目标不匹配、窗口外、revoked、grant 墓碑 | 统一 `E_REALM_DENIED`/`E_ROLE_FORBIDDEN` |
| topic 枚举 | 未授权内置 topic vs 不存在 `x-` topic | 错误对象深相等、无 topic 回声、无通配符 |
| dry-run/报告 | 所有 mutation、maintain preview/apply | 不写文件；`report` 计数/问题列表 |
| 原子写 | 成功/失败/dry-run 后无 `*.tmp`，快照可重新 strict load | 通过 |
| Node↔Go parity | 16 条固定命令（含成功与拒绝），JSON 深比较 + `registry.json` 字节比较 | 16/16 一致；sha256 相同 |
| Node↔Rust parity | 27 条固定命令（含成功与拒绝），stdout 与每步快照逐字节比较 | 27/27 一致 |

实际执行（2026-12-13 05:02–05:04 +08:00）：

```powershell
node --test packages/core/impl/node/test/registry.test.mjs
# 18 tests, 18 pass, 0 fail
node --test packages/core/impl/node/test/registry-parity.test.mjs
# 1 test, 1 pass (16 commands, snapshot byte-identical)
cd packages/core/impl/go; go test -count=1 -v ./internal/registry
# 14 tests, PASS; go test ./... all packages ok
npm test
# 128 tests, 127 pass, 0 fail, 1 skip (Unix socket on Windows)
node packages/core/bin/mf-conformance.mjs run --impl node
node packages/core/bin/mf-conformance.mjs run --impl go
# 161 pass / 0 fail / 9 skipped each
node packages/core/conformance/l2/run-l2.mjs --impl node
node packages/core/conformance/l2/run-l2.mjs --impl go
# L2 11/11 each
npm run verify:freeze
# PASS mf/1.0.0: 20 spec artifacts match
npm run lint:spec
# L0 135/135 PASS
git diff master -- spec
# empty
cd packages/core/impl/rust; cargo test
# 91 lib + 1 policy_control + 10 registry_cli = 102 passed
cd ../../../..
npm run registry:rust-test
# 10 passed
npm run registry:rust-parity
# PASS: 27 Node/Rust registry steps byte-identical
```

CLI demo（同一固定命令序列跑 Node 与 Go）：

```text
node registry.json sha256: FFD04E66510190E9C5D598F6C4049F189717FBBDAB6EB95A366E4D992B9A8406
go   registry.json sha256: FFD04E66510190E9C5D598F6C4049F189717FBBDAB6EB95A366E4D992B9A8406
identical: True
```

证据文件见 `~/.dsh/obs-local/evidence/registry-grant-lease-20261213/`。测试只使用
临时目录与字面量 fixture，不读 DSH/邮箱/role/credential/生产目录。

## 3. 验证与回滚

验证：

```powershell
npm run verify:freeze
npm run lint:spec
git diff master -- spec            # 必须为空
npm run registry:test
npm run registry:parity
cd packages/core/impl/go; go test -count=1 ./...
npm test
```

回滚：删除/回退本分支的 `60c9aab`（及本文档提交）即可；本切片不迁移数据、不改
`spec/`、不写生产 store、不改 transport/policy 求值器，因此没有运行时状态需要回滚。
若已在测试目录生成 registry，删除该测试目录即可（不涉及生产）。分支不要 push。

## 4. 未做 / 下一段

- **不接 transport enforce**：`policy/1` 求值器、hello capability、transport 均未改；
  没有 wire grant 授权、没有 lease 公告（`topic=lease`）、没有受理/投递双查。
- **RIK 签名未做**：grant 目前是本地 authority 记录，尚无 Ed25519 RIK 签名/验签
  （本切片不引入密钥材料）。跨 realm 真正互操作前需补签名、双方确认与审计。
- **Rust 本地切片已补齐**：Rust `registry.json` store、lease/grant/tombstone/audit、
  `--dry-run`、180d 保留期与独立 `mf-registry` CLI 已实现，并与 Node 固定 fixture
  逐字节对齐；Rust registry 仍未接入 transport enforce 或 `policy/1` 求值器。
- **未做**：`role.transfer` 的 successor/handover 策略、presence、配额、
  `E_RATE_LIMIT` 限流、transport 侧受理/投递复核、frozen L2/L3 scenario 变更。
- **限制**：holder 全量只在本地管理 CLI 可见，冲突错误只给 16 字符前缀；管理 CLI
  是 authority 接口，不是网络 API；registry 文件被宿主机管理员改写仍属宿主机威胁。
