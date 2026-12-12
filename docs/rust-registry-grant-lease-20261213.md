# Rust registry/grant/lease 首切片 — 2026-12-13

Status: **Rust `IMPLEMENTED`（本地管理 store + CLI + 固定 fixture parity）**；仍**不接
transport enforce、不做 RIK 跨 realm、不改 `policy/1` 语义、不 push**。

Anchors:

- Base：`master` @ `446f2be`。
- Worktree：`..\mail-fabric-rust-registry`，分支 `feat/rust-registry-grant-lease`。
- WIP：`553bf5f`（scaffold + CLI 入口）。
- 实现：`5f8cc73`（store/CLI、Node fixture、Rust 测试）。
- 对齐对象：Node `packages/core/impl/node/src/registry.mjs` / `registry-cli.mjs`；
  Go `packages/core/impl/go/internal/registry`（master 已含 Node/Go 切片）。
- 证据（仓外）：`~/.dsh/obs-local/evidence/rust-registry-grant-lease-20261213/`
  （`cargo-build-release.txt`、`cargo-test.txt`、`npm-rust-test.txt`、
  `npm-rust-parity.txt`、`npm-test.txt`、`verify-freeze.txt`、`lint-spec.txt`、
  `spec-diff.txt`）。

## 1. 已实现

### 1.1 Store（`packages/core/impl/rust/src/registry/`）

单文件 `registry.json`（`registry = "mf-registry/1"`），字段与 Node/Go 完全一致：

| 区块 | 内容 |
|---|---|
| 顶层 | `registry`、`realm`、`registry_epoch`、`updated_at`、`roles`、`grants`、`tombstones`、`audit` |
| `roles[role]` | `role`、`holder`、`lease_id`、`role_epoch`、`fence`、`topics`、`lease_ttl_ms`、`expires_at`、`handover`、`revoked`、`updated_at` |
| `grants[grant_id]` | `from_realm`、`to_realm`、`from_role`、`to_role`、`topics`、`valid_from`、`valid_until`、`revoked`、`revoked_at`、`created_at`、`updated_at` |
| `tombstones` | `lease:<lease_id>` / `grant:<grant_id>`；reason ∈ released/transferred/revoked/expired；`at`、`retain_until` |
| `audit[]` | `seq` 严格递增、`at`、`op`、`registry_epoch`、`role`/`lease_id`/`grant_id`/`role_epoch`；上限 10000 |

约束/校验与 Node/Go 对齐：

- **严格 JSON**：复用 `transport::json` 的 strict scanner（BOM/非法 UTF-8、重复键、
  深度 32、NaN/Infinity、尾随数据、孤立代理项拒绝），再对每层做关闭键集、类型、
  范围、时间戳规范性与跨区块不变量校验。
- **范围**：role/realm/principal 正则、lease/grant `<prefix>-<uuid>`、topic 内置或
  `x-<vendor>-<name>`（无通配符、≤64、去重）、TTL 1s–24h、grant 有效期 ≤3650d、
  epoch 安全整数、role epoch ≥1。
- **不变量**：`fence = role_epoch`；holder/lease/expiry 同空或同非空；revoked role
  不得有 holder；grant topics ⊆ 本地 from_role scope；audit 末条 epoch 与 store 一致；
  epoch=0 不得有 role/grant/tombstone；lease 墓碑 epoch 落后当前 role epoch；grant
  墓碑只能指向已 revoked 的 grant。
- **原子写**：tmp + fsync + rename + 目录 fsync（Windows 目录 fsync 尽力而为）；
  权限 0600、目录 0700；失败不覆盖旧文件、清理 `*.tmp`。
- **损坏 fail-closed**：缺失 → `E_UNAVAILABLE/registry_not_initialized`；不可读 →
  `E_UNAVAILABLE/registry_unreadable`；JSON/schema/不变量损坏 →
  `E_UNAVAILABLE/registry_corrupt`（retryable）。损坏时任何 mutation 都拒绝、
  不修复、不重写。

### 1.2 租约、epoch/fence、grant 与保留期

- `lease-claim`：expected_epoch=0 仅可新建；已有记录必须匹配当前 `role_epoch`，
  否则 `E_FENCE_STALE`；活跃冲突 → `E_ROLE_CONFLICT`（holder_hint 只给 16 字符
  前缀）；过期/未占用/已吊销可重新 claim，`role_epoch+1`，旧 lease 写墓碑。
- `lease-renew`：校验 lease/epoch/未过期；续 TTL，role_epoch 不变。
- `lease-release` / `lease-transfer` / `lease-revoke`：校验绑定后递增 epoch；
  release/transfer/revoke 写对应墓碑；重复 revoke 幂等（不改 epoch、不写文件、
  `applied=false`）。
- 每次 applied mutation `registry_epoch+1` 并追加 audit；dry-run 不写、不递增、
  不追加。
- `grant-create`：from_realm 必须=本地 realm、to_realm 必须不同、from_role 已注册、
  topics ⊆ role scope、窗口合法且未关闭；同 id 已存在或活跃墓碑 → `E_POLICY/grant_exists`。
- `grant-check`：纯函数；未知/目标不匹配/窗口外/revoked 统一 `E_REALM_DENIED`；
  topic 不在 grant → `E_ROLE_FORBIDDEN/topic_scope_denied`，不回声 topic。
- 墓碑保留 `max(lease TTL, grant validity) + clock skew`，硬下限 **180 天**；
  `maintain` 默认 dry-run，`--apply` 才删除到期墓碑并清理 180 天前 audit。

### 1.3 CLI 入口

```powershell
# 构建（cwd = packages/core/impl/rust）
cargo build --release
target/release/mf-registry.exe init --state-dir <dir> --realm win-a
target/release/mf-registry.exe show|verify|role-list|role-get|grant-list|grant-check|report|audit --state-dir <dir> [--now] [--all] [--limit N]
target/release/mf-registry.exe lease-claim --state-dir <dir> --role main --holder session-<uuid> --expected-epoch 0 [--topics task,info] [--ttl-ms 60000] [--handover pending|drop] [--lease-id <id>] [--dry-run]
target/release/mf-registry.exe lease-renew|lease-release|lease-transfer|lease-revoke --state-dir <dir> ...
target/release/mf-registry.exe grant-create|grant-revoke|grant-check --state-dir <dir> ...
target/release/mf-registry.exe maintain --state-dir <dir> [--apply] [--dry-run]
```

输出一行 JSON：成功 `{"ok":true,...}` 退出 0；管理拒绝/损坏 `{"ok":false,"error":{...}}`
退出 2；用法错误退出 3。复用 `spec/errors.v0.json` 现有码，不新增 wire 码。
Rust crate 增加 `src/lib.rs`（现有模块改为 lib target）与独立 `mf-registry` bin；
`mf-broker` 行为不变。

## 2. 测试

| 区域 | 用例 | 结果 |
|---|---|---|
| Node↔Rust 固定 fixture | 27 条确定性命令（显式 lease/grant id + 固定时间戳），stdout JSON 逐字节、每一步 `registry.json` 快照逐字节比较 | 27/27 一致 |
| Rust 单元 | 名称/范围、严格时间戳、有序 JSON、快照序列化 | 91 passed |
| Rust 黑盒 | 缺失/损坏 fail-closed、重复 init、伪造/过期/revoke/epoch、grant 拒绝、dry-run 不写、原子写、墓碑 ≥180d、CLI 用法 | 10 passed |
| 现有 Rust | policy control + transport/journal/TLS 等 | 1 + 既有用例全部 passed |
| Node 全量 | `npm test`（含 Node↔Go registry parity） | 183 tests，182 pass，0 fail，1 skip（Windows Unix socket） |
| 冻结/规范 | `npm run verify:freeze`、`npm run lint:spec`、`git diff master -- spec` | 20 artifacts / 135 L0 / spec diff 空 |

实际执行（2026-12-13 +08:00）：

```powershell
cd packages/core/impl/rust
$env:CARGO_INCREMENTAL='0'; cargo build --release
# Finished release profile, 0 errors

cargo test
# 91 lib + 1 policy_control + 10 registry_cli = 102 passed, 0 failed

cd ../../../..
npm run registry:rust-test
# 10 passed, 0 failed
npm run registry:rust-parity
# PASS: 27 Node/Rust registry steps byte-identical

npm test
# tests 183, pass 182, fail 0, skip 1
npm run verify:freeze
# PASS mf/1.0.0: 20 spec artifacts match
npm run lint:spec
# L0 static: 135/135 passed
git diff master -- spec
# empty
```

固定 fixture 生成器：`packages/core/impl/rust/tests/fixtures/registry/generate.mjs`
（用 Node CLI 生成 `commands.json` + 每步快照；Rust 测试只读 fixture，不依赖 Node）。
测试只用临时目录与字面量 fixture，不读 DSH/邮箱/role/credential/生产目录。

## 3. 未做 / 限制

- **不接 transport enforce**：没有 wire grant 授权、lease 公告（`topic=lease`）、
  受理/投递双查；`policy/1` 求值器、hello capability、transport 均未改。
- **RIK 未做**：grant 仍是本地 authority 记录，没有 Ed25519 RIK 签名/验签，也没有
  跨 realm 真实互操作；跨 realm 双方确认与审计留待后续。
- **未做**：`role.transfer` successor/handover 策略、presence、配额、`E_RATE_LIMIT`、
  transport 侧复核、frozen L2/L3 scenario 变更。
- **限制**：holder 全量只在本地管理 CLI 可见，冲突错误只给 16 字符前缀；管理 CLI
  是 authority 接口，不是网络 API；宿主机管理员改写 registry 仍属宿主机威胁。
- Rust registry 与 `policy/1` 仍是两条线：registry 没有接入 Rust policy observe
  的 caller-supplied view。

## 4. 验证与回滚

验证：

```powershell
cd packages/core/impl/rust
cargo test
cargo build --release
cd ../../../..
npm run registry:rust-test
npm run registry:rust-parity
npm test
npm run verify:freeze
npm run lint:spec
git diff master -- spec            # 必须为空
```

回滚：回退本分支 `5f8cc73`（实现/测试）与文档提交即可；本切片不迁移数据、不改
`spec/`、不写生产 store、不改 transport/policy 求值器，因此没有运行时状态需要回滚。
测试目录生成的 registry 删除即可（不涉及生产）。分支不 push。
