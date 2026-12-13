# RIK M1.3：在线 revoke 传播 + RIK 轮换（2026-12-14）

Status: **Node `IMPLEMENTED`、Go `IMPLEMENTED`（revoke 在线生效 + 轮换接收/数据面）；
Rust `NOT_IMPLEMENTED`（零代码 diff，仅本文件标状态）。**
Base `mail-fabric` `0c904df`；worktree `..\mail-fabric-m13-revoke-rotation`，分支
`feat/m13-revoke-rotation-20261214`；WIP `91e37a8`，实现 `9405108`，docs `2c8f886`，
epoch 测试 `21eb56a`；**不 push**。
`spec/`、`mf/1.0.0`、`packages/core/impl/rust` 零 diff。
上游：[`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md) §8、§15 S3；
[`rik-wire-observe-20261214.md`](./rik-wire-observe-20261214.md)（M1.2 observe 基线）；
[`rik-issuer-import-20261214.md`](./rik-issuer-import-20261214.md)（导入核心）。

## 0. 结论

- **在线 revoke**：新增 `--announce-mode enforce-revoke`。在 M1.2 的
  `off|observe` 之上，只对**验签通过的 revoke bundle** 做本地生效：
  原子写 `peer-grants.json` tombstone + 侧车 `local_denies` + 两处审计；
  数据面 `verifyInboundGrant` 在下一条入站消息即见 `grant_revoked`。
  `observe` 语义不变（零 store 写）；grant bundle 在 `enforce-revoke` 下仍是
  would-apply、不写 store（完整 enforce 留 S3）。
- **不做 relay**：沿用 M1.2 的 `signer_realm == envelope.from.realm` 与
  `record.from_realm == signer_realm` 约束；轮换只换签名 key，不改 relay 面。
- **RIK 轮换**：`mf-rik-rotation/1` 旧/新双签记录 + `mf-rik-keyring/1` 轮换链
  侧车；Node CLI 提供 `rotate` / `rollback`，issuer `grant-sign` / `revoke-sign`
  与 receiver `*-import` / `transport-serve` 都可选 `--rik-keyring`。
  旧 key 在 overlap 窗口内继续验签，窗口后 fail-closed；回滚 = 反向轮换记录，
  history 只增不删，可再次正向轮换。
- **trust 文件不重写**：trust 仍是 root anchor（首把 RIK），轮换链必须从 trust
  pin 起逐跳连续。envelope/SAK 链与 `mf/1.0.0` 不变；因此同一 SAK 下，新 key
  签的 bundle 可被接收，而 envelope 准入仍按原 root RIK 验证。
- **不改** `spec/`、`mf/1.0.0`、registry 语义；不接生产 wire；不碰 DSH/mailbox；
  不做 KMS/DPAPI。
- 测试：Node + Go 重放同一 fixture；revoke 在线生效、旧 grant 重放、epoch、
  轮换新旧 key、overlap 过期、轮换链篡改、回滚。

## 1. 在线 revoke（enforce-revoke）

### 1.1 模式

```text
Node: transport-serve ... --announce-mode off|observe|enforce-revoke [--rik-keyring <file>]
Go:   transport-serve ... --announce-mode off|observe|enforce-revoke [--rik-keyring <file>]
```

- `off`：拒绝公告，不声明能力（M1.2 不变）。
- `observe`：验签 + would-apply + 侧车 + 审计，不写 store（M1.2 不变）。
- `enforce-revoke`：能力声明与 `observe` 相同（`rik-bundle/1`、`rik-sync/1`）；
  - revoke bundle：验签、binding/冲突检查全部通过后，**一次原子写** store
    （`updated_at = now`），侧车记 `seen_bundles` +
    `local_denies[grant_id] = {at, reason:"revoked"}`，追加
    `peer-grants-audit.jsonl`（`source="wire"`）与 announce 审计；
    ack `accepted` + `detail.decision="applied"` + `applied` + counts/records。
  - grant bundle：与 `observe` 相同（would-apply、不写 store），ack
    `detail.mode="enforce-revoke"`、`decision="would-apply"`；对端可据此区分。
  - 已应用 revoke 的重放：bundle 去重 `duplicate`；新 envelope + 新 bundle 同
    revoke 记录 → `applied` 且 `applied=false`（`unchanged`），不重复写。
- 数据面：`verifyInboundGrant` 每条消息重读 store；revoke 一旦落盘，下一
  入站 envelope 即 `E_REALM_DENIED/grant_revoked`（在线生效，无需重启）。
- 回滚：切回 `observe`/`off` 只停止**新** revoke 的本地应用；已应用的签名
  revoke 是既成事实，保持粘性。`local_denies` 保留可审计；解除隔离/删
  tombstone 属后续（本切片不提供隐式复活路径）。

### 1.2 写入顺序与失败

`planBundle`（纯内存）→ 原子写 store → 侧车 → `peer-grants-audit` →
announce 审计 → ack。任一步失败按现有错误码 fail-closed：

- store 写失败：`E_UNAVAILABLE/peer_grant_store_write_failed`，ack rejected，
  无部分提交；重试安全。
- 侧车/announce 审计失败：`E_UNAVAILABLE/announce_persist_failed` /
  `audit_write_failed`；store 已生效则如实返回失败，对端重试走 unchanged。
- store 损坏：`E_UNAVAILABLE/peer_grant_store_invalid`，不修复、不覆盖。
- 签名/binding/epoch/scope/relay 任一失败：整包拒绝，store 零写。

### 1.3 边界

- 不做 grant 自动 import（完整 `enforce` 仍属 S3）；不做投递前 pending
  终态变更（`pending → revoked` 需要 outbox 投递态，本切片只保证下一条
  入站被拒）。
- 不实现“签名有效但 binding 错 → 只写 local_deny 不拒绝整包”的 §7 细分；
  本切片整包原子拒绝，避免部分生效。
- 不做公告限流（T33 留后续）。

## 2. RIK 轮换

### 2.1 记录 `mf-rik-rotation/1`

严格 13 键；前 11 键 JCS 后被 old/new 两把 key 分别签名：

```json
{
  "format": "mf-rik-rotation/1",
  "v": 0,
  "realm": "win-a",
  "old_key_id": "rik-win-a-1",
  "old_pub": "<base64url 32B>",
  "old_fingerprint": "SHA256:<64 hex>",
  "new_key_id": "rik-win-a-2",
  "new_pub": "<base64url 32B>",
  "new_fingerprint": "SHA256:<64 hex>",
  "rotated_at": "2026-12-13T04:00:00.000Z",
  "overlap_until": "2026-12-20T04:00:00.000Z",
  "sig_old": { "alg": "Ed25519", "key_id": "rik-win-a-1", "value": "..." },
  "sig_new": { "alg": "Ed25519", "key_id": "rik-win-a-2", "value": "..." }
}
```

- `old_key_id != new_key_id`；pub 32B；fingerprint 必须匹配对应 pub；
  `rotated_at <= overlap_until`，overlap 1h..30d，`rotated_at` 不得在未来
  （+5min 现有容差）。
- 两把 key 都必须能验签；缺一即 `E_SIGNATURE/rotation_signature_invalid`。
- 记录本身不授权数据面；它只证明 key 连续性。

### 2.2 轮换链 `mf-rik-keyring/1`

侧车（默认 `<state-dir>/rik-keyring.json`，原子写 0600）：

```json
{
  "format": "mf-rik-keyring/1",
  "v": 0,
  "realms": {
    "win-a": {
      "root_key_id": "rik-win-a-1",
      "active_key_id": "rik-win-a-2",
      "keys": {
        "rik-win-a-1": { "rik_pub": "...", "rik_fingerprint": "SHA256:..." },
        "rik-win-a-2": { "rik_pub": "...", "rik_fingerprint": "SHA256:..." }
      },
      "rotations": [ { "format": "mf-rik-rotation/1", "...": "..." } ]
    }
  },
  "updated_at": "2026-12-13T04:00:00.000Z"
}
```

校验链（fail-closed）：

1. `root_key_id` + `keys[root].rik_pub/fingerprint` 必须等于 trust 文件 pin。
2. `rotations[i].old_key_id == (i==0 ? root : rotations[i-1].new_key_id)`，
   且 old/new 的 pub/fingerprint 与 `keys` 一致；链上 `rotated_at` 单调不减。
3. `active_key_id == rotations[-1].new_key_id`（无轮换时 == root）。
4. 每把 key 的接受窗口：active 无限期；非 active key 接受至“使它退役的那条
   记录”的 `overlap_until`。rollback 后旧 key 重新 active，新 key 进入其
   overlap 窗口。
5. keyring 损坏/链断/与 trust pin 不符 → `E_REALM_DENIED/keyring_*` 或
   `E_UNAVAILABLE/keyring_invalid`，**不回退**到单 pin 静默放行（除非显式
   未提供 `--rik-keyring`）。

### 2.3 验签接入

- 新增可选 `--rik-keyring <file>`（Node/Go 的 `transport-serve`、Node 的
  `grant-sign|revoke-sign|grant-import|revoke-import`）。未提供时行为与 M1.2
  完全一致（只认 trust pin）。
- 提供时：bundle `sig.key_id`、每条记录 `sig.key_id` 必须在该 realm 的
  accepted-key 集合内；用对应 key 验签。旧 key 超出 `overlap_until` →
  `E_REALM_DENIED/bundle_key_retired`（bundle 先验签）或
  `grant_key_retired` / `revoke_key_retired`（记录层）。
- 数据面 `verifyInboundGrant` 同样按 accepted-key 集合验 grant/revoke 记录；
  keyring 损坏 → fail-closed deny。
- issuer `grant-sign` / `revoke-sign` 给出 `--rik-keyring` 时，seed 必须匹配
  `active_key_id`，否则 `E_REALM_DENIED/bundle_key_mismatch`；这样轮换后
  新 bundle 自动用新 key 签。
- trust 文件、envelope/SAK 链不变；轮换只作用于 RIK 签名的 grant/revoke/
  bundle/sync 文档。transport envelope 的 SAK 轮换属后续 runbook。

### 2.4 CLI

```text
rik rotate   --state-dir <dir> --realm <realm> --trust <file>
             --old-key <seed> --old-key-id <id>
             --new-key <seed> --new-key-id <id>
             [--keyring <file>] [--now <ts>] [--overlap-seconds N] [--dry-run]
rik rollback --state-dir <dir> --realm <realm> --trust <file>
             --key <seed> --key-id <current-active>
             --to-key <seed> --to-key-id <prior>
             [--keyring <file>] [--now <ts>] [--overlap-seconds N] [--dry-run]
```

- `rotate`：keyring 不存在 → 以 trust pin 为 root 新建；存在 → 链必须校验通过，
  且 `active_key_id == old_key_id`（防止并发双写/跳签）。追加记录、
  `active_key_id = new`、原子写 keyring。私钥仍只走显式 seed 文件。
- `rollback`：目标 key 必须已在 keyring 中；追加 `current → target` 反向记录，
  `active = target`；history 不删。等价于一次正常轮换，因此可再次正向轮换。
- 输出单行 JSON：`ok`、`dry_run`、`written`、`realm`、`active_key_id`、
  `overlap_until`、`rotation`、`keyring_sha256`。
- 不写 trust、不写 registry、不动 store；失败退出 2/3 与现有 CLI 一致。

### 2.5 回滚安全

- 轮换/回滚都只追加记录并原子替换 keyring；旧 key 材料与历史不删除。
- 回滚后旧 key 重新 active，新 key 在其 overlap 窗口内仍可验证历史 bundle；
  窗口后新 key 记录 fail-closed。
- keyring 被截断/篡改/链断：拒绝加载，不静默降级（fail-closed）。
- 回滚 CLI 不删除 store 中任何 grant/revoke；轮换不影响授权事实。

## 3. 实现位置

| 层 | 文件 |
|---|---|
| Node 轮换记录/链 | `packages/core/impl/node/src/rik/keyring.mjs`（新增） |
| Node 导入核心接入 | `src/rik/announce.mjs`（accepted-key 验签） |
| Node issuer 切换 | `src/rik/issuer.mjs`（active key 校验） |
| Node 数据面 | `src/transport/peer-grants.mjs`（keyring-aware） |
| Node wire/模式 | `src/rik/wire.mjs`（`enforce-revoke`、apply） |
| Node CLI/server | `src/rik-cli.mjs`、`src/transport/server.mjs`、`cli.mjs` |
| Go 轮换链 | `internal/transport/rik_keyring.go`（新增） |
| Go 数据面/wire/CLI | `peer_grants.go`、`rik_wire.go`、`server.go`、`cmd/mf-broker/main.go` |
| 共享 fixture | `packages/core/impl/fixtures/rik-revoke-rotation/`（`generate.mjs`、`cases.json`） |
| Node 测试 | `test/rik-revoke-rotation.test.mjs`、`test/rik-enforce-revoke.test.mjs` |
| Go 测试 | `internal/transport/rik_revoke_rotation_test.go` |
| Rust | **NOT_IMPLEMENTED**；`packages/core/impl/rust` 零 diff |

Go 没有 issuer/rotation CLI（与 M1.1 一致：Go 只做接收侧）；Go 的
`ParseRikKeyring` / `LoadRikKeyringFile` / `acceptedRikKeys` 与 Node 链校验
逐条对齐，并重放同一 `cases.json`。

## 4. 测试矩阵与结果

| 类别 | 用例 | 断言 |
|---|---|---|
| revoke 在线 | 有效 revoke → enforce-revoke | accepted/applied；store tombstone；`verifyInboundGrant` 立即 `grant_revoked` |
| revoke 重放 | 旧 grant bundle 重放（同/新 envelope） | 不复活；store revoke 仍在；数据面仍 denied |
| revoke 乱序 | revoke 先到、grant 后到 | tombstone 先生效；后到 grant 不授权 |
| revoke 幂等 | 同 bundle 重放 / 新 bundle 同记录 | duplicate / applied=false；store 字节不变 |
| revoke 负向 | 伪造签名/binding 不符/坏 store/scope/relay | 对应码；store 零写 |
| revoke 回滚 | enforce-revoke → observe | 新 revoke 不再应用；已应用保持 sticky |
| epoch | enforce-revoke 下 grant epoch 回退 | `E_FENCE_STALE/grant_epoch_rollback`；store 不变 |
| 轮换 正向 | old→new | active=new；old/new 记录均可验；keyring 原子写 |
| 轮换 新旧 key | 旧 key 在 overlap 内 / 过期后 | 窗口内 accepted；过期 `bundle_key_retired` |
| 轮换 链 | 断链/root 不匹配/未链接 key/时间倒退/篡改签名 | 全部 `keyring_*`/`E_SIGNATURE`，零放行 |
| 轮换 回滚 | old→new→old | active=old；history 2 条；新 key 在 overlap 内仍可验证 |
| issuer 切换 | `grant-sign --rik-keyring` 用 active key | 新 key bundle 可导入；旧 key 报 `bundle_key_mismatch` |
| 数据面 | 新 key grant/revoke 经 `verifyInboundGrant` | allowed / `grant_revoked`；旧 key 过期 `grant_key_retired` |
| Node/Go | 同 fixture cases | parseBundle 接受/拒绝、reason、revoke enforce ack 一致 |

实际执行（2026-12-14 03:4x–04:xx +08:00，worktree 内）：

| Gate | 结果 |
|---|---|
| `npm run rik:revoke-rotation-test` | 31 tests，31 pass（22 rotation + 9 enforce-revoke） |
| `npm test` | 305 tests，304 pass，1 skip（Windows Unix socket），0 fail |
| `npm run rik:revoke-rotation-go-test` | PASS（11 shared cases + keyring 篡改 + 数据面 + enforce + loopback） |
| `go test ./...` | 全部 package pass（transport 18.8s；第 2 次重试通过，首次为下述既有 grantquota 并发 flake）；`go build ./...` 0 error |
| `npm run conformance:node` | 161 passed / 0 failed / 9 skipped，PASS |
| `npm run verify:freeze` | PASS，20 artifacts，`2ee04aec…851f0` |
| `npm run lint:spec` | 135/135 PASS |
| `npm run boundary:check` | PASS |
| `npm run hygiene:check` | PASS |
| `git diff 0c904df -- spec` | 空 |
| `git diff 0c904df -- packages/core/impl/rust` | 空 |

Go 全量套件在本机曾出现既有 `internal/grantquota` 并发锁用例
`TestConcurrentChecksAdmitExactlyTheLimit` 偶发失败（base `0c904df` 单独重跑
5 次也出现 1 次同错）；与本切片无关，复跑其余套件均 pass，单独
`go test ./internal/grantquota` pass。

证据（仓外）：`~/.dsh/obs-local/evidence/rik-revoke-rotation-20261214/`。

## 5. 限制 / 未做（明确不声称）

- **无完整 enforce**：grant 自动 import、投递前 pending 终态、outbox 重评为
  revoked 属 S3；本切片只保证下一条入站被拒。
- **无 relay**：沿用 M1.2 的 issuer 直发约束。
- **无 KMS/DPAPI**：私钥仍是显式 seed 文件；无权限位强制、无 key ring。
- **无 trust 重写 / SAK 轮换**：`--rik-keyring` 只扩展 RIK 记录验签；envelope
  的 SAK 证书链仍按 trust pin 验证，SAK/RIK 同步轮换属后续 runbook。
- **无 Go rotation CLI**：Go 只做接收/验签；签发与 rotate/rollback 在 Node CLI。
- **无 Rust**：`NOT_IMPLEMENTED`，零代码 diff。
- **无跨进程锁**：轮换/导入假设单写者；并发 rotate 可能 last-writer-wins。
- **无旧 key 强删/强隔离**：overlap 到期后自然 fail-closed；没有主动 key
  revoke / 批量失效 grant 列表。
- **无公告限流**、无 pending 的投递前双查。

## 6. 验证与回滚

```powershell
# cwd = ..\mail-fabric-m13-revoke-rotation
npm run rik:revoke-rotation-test
npm run rik:revoke-rotation-go-test
npm test
npm run conformance:node
npm run verify:freeze
npm run lint:spec
npm run boundary:check
npm run hygiene:check
cd packages/core/impl/go; go test ./...; go build ./...
git diff 0c904df -- spec                       # 必须为空
git diff 0c904df -- packages/core/impl/rust    # 必须为空
```

回滚：`git revert <commit>`（或删除 worktree/分支）。本切片只新增模式、侧车、
CLI、测试与 fixture；不迁移生产数据、不改 `spec/`/`mf/1.0.0`、不发生产 wire。

## 7. 引用

- [`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md)（§4 sync、§7 失败映射、§8 侧车、§15 S3）
- [`rik-wire-observe-20261214.md`](./rik-wire-observe-20261214.md)（M1.2 observe 接收）
- [`rik-issuer-import-20261214.md`](./rik-issuer-import-20261214.md)（S1 离线导入核心）
- [`cross-realm-rik-20261213.md`](./cross-realm-rik-20261213.md)（peer-grant verifier / 粘性 revoke）
- `spec/protocol-v0.md`、`spec/errors.v0.json`
