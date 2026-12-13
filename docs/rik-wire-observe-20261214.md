# RIK M1.2：wire observe 接收侧（Node + Go，2026-12-14）

Status: **Node `IMPLEMENTED`、Go `IMPLEMENTED`；observe-only，无 relay、无 enforce、无 wire 发送器。**
Base `mail-fabric` `2b5f063`；worktree `..\mail-fabric-rik-wire-observe`，分支
`feat/rik-wire-observe-20261214`；**不 push**。`spec/`、`mf/1.0.0`、
Rust 实现零 diff。

上游：[`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md) §2–§8、§15 S2；
[`rik-issuer-import-20261214.md`](./rik-issuer-import-20261214.md)（离线导入核心，本切片复用）。

## 0. 结论

- 接收 `topic=peer`、`to.kind=role`、`to.id=mf-authority`、`body_type=application/json`
  的控制消息；`body` 内严格分派 `mf-rik-bundle/1` 与 `mf-rik-sync/1`。
- **observe-only**：验签 + would-apply 计划 + 侧车 + 审计；**不写** `peer-grants.json`。
  `--announce-mode` 只接受 `off|observe`；`enforce` 显式拒绝（留 S3）。
- **三层 dedup**：envelope（现有 journal，重放 `duplicate`/`E_REPLAY`）、bundle
  （`peer-announce.json` 的 `seen_bundles`，同 id 同 sha=duplicate，同 id 异 sha=
  `E_POLICY/bundle_id_conflict`）、record（读 store 做 would-apply，不落盘）。
- **不 relay**：bundle `signer_realm` 必须等于 envelope `from.realm`，且每条记录
  `from_realm` 必须等于 bundle `signer_realm`；否则 `E_POLICY/bundle_relay_unsupported`。
- **wire 上限独立于离线包**：512 KiB / 256 条；离线 CLI 的 4 MiB / 1024 条读法不变。
- **digest/manifest 最小收敛**：sync 文档严格 10 键/RIK 验签；digest 比对
  `state_digest`（sha256/JCS，口径与设计 §4 一致）；manifest 对 `seen_bundles` 求差集，
  写 `pending_sets`；request/complete 记录/清理。只做接收侧，不发送。
- Node 与 Go 重放同一 `fixtures/rik-wire/cases.json`，逐 case 的 ack/decision/
  reason/missing/revoked/侧车/审计一致。

## 1. 入口与开关

```text
Node: transport-serve ... --announce-mode off|observe [--announce-state-dir <dir>]
Go:   transport-serve ... --announce-mode off|observe [--announce-state-dir <dir>]
```

- 默认 `off`，v0 传输行为不变；`--announce-state-dir` 默认等于 `--state-dir`，
  侧车/审计写 announce 目录，`peer-grants.json` 仍只从 store 目录读取。
- `observe` 时 hello 额外声明 `rik-bundle/1`、`rik-sync/1`；`off` 时**不声明**，
  与 `policy/1` 的静默降级防护同一思路。
- 控制面在 envelope 签名/证书准入之后、realm policy/quota 门之前处理；控制消息不投递，
  但仍走 journal 的 envelope dedup/replay 持久化（30d/24h 语义沿用现有配置）。
- 同一 envelope 重放 → `ack.state=duplicate`；同 nonce 不同 id → `E_REPLAY`。
  被拒绝的控制 envelope 也会占用 dedup key；重试必须换新 envelope id/nonce。

## 2. 三层 dedup

| 层 | 键 | 落点 | 命中行为 |
|---|---|---|---|
| envelope | `(origin_realm,msg_id)` / `(realm,key_id,nonce)` | 现有 journal | `duplicate` / `E_REPLAY`，不再进控制处理 |
| bundle | `(signer_realm,bundle_id)` + `sha256(body bytes)` | `peer-announce.json` | 同 sha：`accepted` + `detail.duplicate=true`；异 sha：`E_POLICY/bundle_id_conflict` |
| record | `(grant_id, JCS(record))` | `peer-grants.json`（只读） | would-apply `unchanged`/`update`/`add`；epoch 回退/冲突仍 `E_FENCE_STALE` |

- bundle 重复路径**先命中侧车、后读 store**：即使 store 损坏，已记录 bundle 的重放仍是
  幂等 duplicate；新 bundle 才会 fail-closed `E_UNAVAILABLE/peer_grant_store_invalid`。
- 侧车 `seen_bundles` 保留 `bundle.expires_at + 7d`，写时淘汰过期项；上限 100k，
  无过期可淘汰时 `E_UNAVAILABLE/announce_cache_full`，不静默丢。

## 3. 侧车与审计

`<announce-state-dir>/peer-announce.json`：

```json
{
  "format": "mf-peer-announce/1",
  "realm": "win-b",
  "updated_at": "2026-12-13T04:00:00.000Z",
  "issuers": {
    "win-a": {
      "last_digest": "sha256:...",
      "seen_bundles": {
        "bundle-...": {
          "at": "...", "expires_at": "...", "kind": "grant",
          "records": 1, "sha256": "..."
        }
      },
      "pending_sets": {
        "sync-...": { "seen": ["bundle-..."], "expected": 3, "expires_at": "..." }
      },
      "local_denies": {}
    }
  }
}
```

- 严格关闭键集；原子写（同目录 temp + fsync + rename + 0600）。`last_digest` 可为 null。
- 侧车损坏：丢弃/重建 + 审计 `warning=announce_sidecar_corrupt`；不阻断 store 读取。
- 审计：`peer-announce-audit.jsonl` 追加一行/控制消息，含 `decision`
  (`would-apply`/`duplicate`/`rejected`/`sync-*`)、`bundle_id`/`sync_id`、`reason`、
  `code`、counts/records 或 missing/match；不含正文、密钥、绝对路径。

## 4. `mf-rik-sync/1` 最小收敛

严格 10 键、RIK 签名（JCS 9 键 body）、signer pinned、`realm==local`、时间窗；
`state_digest = sha256:<64 hex>`；`bundles` 每项 4 键、≤256 项。

| op | 本实现 |
|---|---|
| `digest` | 计算本地 store digest（sha256/JCS，按 grant_id 排序），比对并写 `last_digest`；不一致审计 `announce_digest_mismatch` |
| `manifest` | 对 `seen_bundles` 求差集；`seen`/`missing` 进 ack detail 与审计，`pending_sets[sync_id]={seen,expected,expires_at}`；有缺片审计 `announce_sync_incomplete` |
| `request` | 记录请求集合到 `pending_sets`，审计 `requested` |
| `complete` | 删除对应 `pending_sets`，审计 `cleared` |

**限制**：observe 不写 store，所以 digest 在收到 would-apply bundle 后不会变化；
本切片证明“验签 + 差集 + 待补集合”可收敛到一份清单，不声称 store 已与对端一致。
真正的 store 收敛属于 enforce/S3。

## 5. 失败映射（复用现有错误码，细分 reason）

| 情形 | code / reason |
|---|---|
| body 非严格 JSON | `E_PROTO/bundle_json` |
| 未知 format/版本 | `E_UNSUPPORTED/announce_version` |
| `announce_mode=off` | `E_UNSUPPORTED/announce_disabled` |
| bundle / sync 签名失败 | `E_SIGNATURE/bundle_signature_invalid`、`E_SIGNATURE/announce_signature_invalid` |
| 记录签名失败 | `E_SIGNATURE/record_signature_invalid` |
| signer 未 pin / 目标 realm 不符 | `E_REALM_DENIED/...` |
| relay | `E_POLICY/bundle_relay_unsupported` |
| grant+revoke 混包 | `E_POLICY/bundle_scope` |
| 过期/未生效 | `E_POLICY/bundle_expired` / `bundle_not_yet_valid` |
| 同 bundle id 异字节 | `E_POLICY/bundle_id_conflict` |
| epoch 回退/冲突 | `E_FENCE_STALE/grant_epoch_rollback` / `grant_epoch_conflict` |
| store 损坏 | `E_UNAVAILABLE/peer_grant_store_invalid` |
| 侧车写失败 | `E_UNAVAILABLE/announce_persist_failed` |
| 审计写失败 | `E_UNAVAILABLE/audit_write_failed` |

`ack.payload.detail` 承载 `{reason, mode, decision, duplicate, bundle_id, sha256, counts,
records, missing, match, ...}`；不含正文。

## 6. 实现位置

| 层 | 文件 |
|---|---|
| Node 控制面/侧车/sync | `packages/core/impl/node/src/rik/wire.mjs` |
| Node 导入核心（重构出只读计划） | `packages/core/impl/node/src/rik/announce.mjs`（`planBundle`、`storeStateDigestAt`，新增 wire 上限/relay 选项） |
| Node server/CLI | `packages/core/impl/node/src/transport/server.mjs`、`cli.mjs`、`errors.mjs`、`main.mjs` |
| Go 控制面/侧车/sync | `packages/core/impl/go/internal/transport/rik_wire.go` |
| Go server/CLI | `packages/core/impl/go/internal/transport/server.go`、`wire.go`、`cmd/mf-broker/main.go` |
| 共享 fixture | `packages/core/impl/fixtures/rik-wire/`（`generate.mjs`、`cases.json`、20 cases） |
| Node 测试 | `packages/core/impl/node/test/rik-wire.test.mjs` |
| Go 测试 | `packages/core/impl/go/internal/transport/rik_wire_test.go` |

## 7. 测试矩阵（共享 cases + 真实 loopback）

| 类别 | 用例 | 断言 |
|---|---|---|
| valid | grant / revoke / offline bundle | accepted；decision would-apply；store 字节不变；sidecar 1 条；audit 1 条 |
| forged | bundle 签名 / 记录签名 | `E_SIGNATURE`；无 store/sidecar；audit rejected |
| relay | win-b 签 win-a 记录 | `E_POLICY/bundle_relay_unsupported`；无写 |
| corrupt | body 非法 JSON / store 损坏 / sidecar 损坏 | `E_PROTO` / `E_UNAVAILABLE` / 重建侧车 + warning |
| replay | 同 envelope / 同 bundle 新 envelope | `duplicate` / `detail.duplicate=true`；只处理一次 |
| conflict | 同 bundle id 异字节 | `E_POLICY/bundle_id_conflict`；sidecar 保留首个 sha |
| epoch | 回退 | `E_FENCE_STALE/grant_epoch_rollback`；store 不变 |
| offline | 旧 `created_at`、窗口内到达 | accepted；store 不变 |
| out-of-order | 已确认 revoke 后重放旧 grant | would-apply `unchanged` + `revoked=true`；不复活 |
| sync | digest match/mismatch、manifest 缺片/齐全、request/complete | match/missing/pending 精确；audit warning 正确 |
| off | off 模式真实 hello | 不声明 `rik-bundle/1`/`rik-sync/1`；`E_UNSUPPORTED/announce_disabled` |
| mode | Node/Go 同 cases | 逐 case 的 ack/decision/reason/missing/revoked 一致 |
| ordering | store 损坏时重复 bundle | 仍幂等 duplicate；新 bundle 才 fail-closed |

实际执行（2026-12-14 03:0x–03:2x +08:00，worktree 内）：

| Gate | 结果 |
|---|---|
| `npm run rik:wire-test` | 31 tests，31 pass，0 fail |
| `npm test` | 257 tests，256 pass，1 skip（Windows Unix socket），0 fail |
| `npm run rik:wire-go-test` | PASS（20 个共享 case 子测试 + 4 个专项） |
| `go test ./...` | 全部 package pass（transport 32.1s）；`go build ./...` 0 error |
| `npm run conformance:node` | 161 passed / 0 failed / 9 skipped，PASS |
| `npm run verify:freeze` | PASS，20 artifacts，`2ee04aec…851f0` |
| `npm run lint:spec` | 135/135 PASS |
| `npm run boundary:check` | PASS |
| `npm run hygiene:check` | PASS |
| `npm run rik:test` | 16 tests，16 pass（离线核心回归） |
| `git diff 2b5f063 -- spec` | 空 |
| `git diff 2b5f063 -- packages/core/impl/rust` | 空 |

证据（仓外）：`~/.dsh/obs-local/evidence/rik-wire-observe-20261214/`
（`node-test.txt`、`rik-test.txt`、`rik-wire-node.txt`、`rik-wire-go.txt`、`go-test.txt`、
`conformance.txt`、`freeze.txt`、`lint-spec.txt`、`boundary.txt`、`hygiene.txt`）。

## 8. 限制 / 未做（明确不声称）

- **无 enforce**：wire 不写 `peer-grants.json`；在线 revoke 传播、受理/投递双查、pending
  终态 revoked 属 S3。`--announce-mode enforce` 被拒绝，不静默降级。
- **无 relay**：首切片按 W5 只接受 issuer 直发；relay 离线恢复面未暴露成公告能力。
- **无发送器**：本切片只做接收；issuer 侧签名/导出沿用 M1.1 的 `grant-sign`/`revoke-sign`。
- **digest 不收敛 store**：见 §4；只证明清单/digest 可对账。
- **无跨进程锁**：假设 broker 单写者；并发控制消息可能 last-writer-wins。
- **控制消息进 journal**：为复用 envelope dedup；不投递、但会在 journal 留记录。
- **无公告限流**：quota 门不覆盖控制面；T33 留后续。
- **无 `local_denies` 写入**：字段保留为空，回滚/隔离接口属后续。
- **无 KMS/keyring**：不持私钥，验签只用 trust store 公钥。

## 9. 验证与回滚

```powershell
# cwd = ..\mail-fabric-rik-wire-observe
npm run rik:wire-test
npm run rik:wire-go-test
npm test
npm run conformance:node
npm run verify:freeze
npm run lint:spec
npm run boundary:check
npm run hygiene:check
git diff 2b5f063 -- spec                       # 必须为空
git diff 2b5f063 -- packages/core/impl/rust    # 必须为空
```

回滚：`git revert <commit>`（或删除 worktree/分支）。本切片只新增 Node/Go 模块、CLI 开关、
测试与 fixture；不迁移数据、不写生产 store、不发生产 wire、不改 `spec/`/`mf/1.0.0`。

## 10. 引用

- [`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md)（W1–W10、§3.1 wire 约束、§5/§7/§8）
- [`rik-issuer-import-20261214.md`](./rik-issuer-import-20261214.md)（S1 离线导入核心）
- [`rust-rik-cli-20261213.md`](./rust-rik-cli-20261213.md)（`mf-rik-bundle/1`）
- [`cross-realm-rik-20261213.md`](./cross-realm-rik-20261213.md)（`peer-grants` verifier）
- `spec/protocol-v0.md`、`spec/errors.v0.json`、`spec/schemas/ack.v0.schema.json`
