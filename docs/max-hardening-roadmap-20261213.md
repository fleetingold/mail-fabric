# Mail-Fabric 最大集加固路线图（M1–M5）— 2026-12-13

- **Status**: **planning baseline, owner 已裁定 Q1–Q6**；本路线图不改变冻结协议，不 push、不发布、
  不 live。执行需 owner 逐步 GO。
- **Date**: 2026-12-13（记录落地 2026-12-14 00:12 +08:00）。
- **Base**: `mail-fabric` `origin/master` @ `724bc27`。本地 `master` `f9cffa5` 落后 3 个 release
  提交，不作为基线。
- **输入裁定**: [`integration-decisions-20261213.md`](./integration-decisions-20261213.md)
  （Q1 realm `win-a` 一机一 realm；Q2 `dsh-bridge` + 离线 SAK；Q3 先 DSH→MF；Q4 入站另立 ADR；
  Q5 role 寻址 P3 后且 holder 一致；Q6 仓外 state、保留 ≥ journal）。
- **并行设计输入（未合并，另会话）**：branch `docs/rik-wire-design-20261213` @ `426e1af`
  （`docs/rik-wire-design-20261213.md`，RIK wire 公告/自动 import 设计）与 branch
  `docs/quota-distributed-design-20261213` @ `aba1195`（`docs/quota-distributed-design-20261213.md`，
  grant 配额/多 broker 设计）。本路线图引用它们，不重复、不覆盖其决策。
- **口径**: “最大集” = 冻结协议不变、不跳安全门的前提下，把每条线**真正剩余的**缺口
  （NOT_IMPLEMENTED、已合并切片的边界、跨语言/跨平台缺口、门控项）排进 2–4 个独立 worktree；
  每项有依赖、风险、验收、回滚。不是重做已合并的切片。

## 1. 现状基线（2026-12-14 核对）

**已在 `724bc27`（不是待集成）**：

| 线 | 已合并 | 证据/锚点 |
|---|---|---|
| M1 | 跨 realm RIK-signed grant 入站校验（Node/Go/Rust，19 fixture 用例、粘性 revoke）；Rust `mf-rik` 离线 grant/revoke bundle CLI（`mf-rik-bundle/1`）；`peer-grants.json` | `docs/cross-realm-rik-20261213.md`、`docs/rust-rik-cli-20261213.md` |
| M2 | quota/1 本地库（Node/Go）+ transport gate（accept/send/outbox）+ CLI；`E_RATE_LIMIT`/`E_UNAVAILABLE` | `docs/quota-rate-limit-20261213.md`、`docs/quota-transport-20261213.md` |
| M3 | Go QUIC（quic-go，Go↔Rust 11/11）；Rust `--features quic`；Node QUIC 已移除；optional CI workflow；默认 CI QUIC-free | `docs/go-quic-20261213.md`、`docs/quic-ci-20261213.md`、`docs/node-quic-supply-chain-review-20261213.md` |
| M4 | release gate/SBOM/checksums/required-checks/version gate；dep triage；mTLS（Node/Go/Rust）；pipe ACL；policy v1 observe/enforce（Node/Go/Rust）；beta.1 tag | `docs/release-engineering-20261213.md`、`docs/dependency-triage-20261213.md`、`docs/mtls-first-slice-20261213.md`、`docs/policy-enforce-go-20261213.md` |
| M5 | journal 保留/轮转/压缩（Node/Go/Rust） | `docs/journal-retention-20261213.md` |

**仍缺（本路线图要收口）**：

| 线 | 缺口 |
|---|---|
| **M1** | RIK wire 公告/自动 import（设计稿已有，未实现；需新 release identity）；issuer 侧签名/bundle 公告缺失；SAK 离线签发/轮换/吊销 runbook 与工具；grant/revoke 运维审计面 |
| **M2** | **Rust quota 全缺**；grant 维度 `max_msgs_per_min`（设计稿建议独立 `grant-quota.json`）；`E_QUOTA` 硬上限；多 broker/共享目录计数（设计稿有条件）；quota 运维状态/审计 |
| **M3** | QUIC mTLS；流/帧/idle/flow-control/内存上限；Windows/WSL + hosted 证据；支持矩阵/构建要求文档 |
| **M4** | beta.2 候选（版本面/notes/clean-clone）；公开发布 dry-run；威胁模型/密钥托管/披露文档；供应链复扫与证明；签名 tag 决策 |
| **M5** | health/metrics/logs；备份/恢复/保留演练；部署/升级/回滚 runbook；bridge P1 shadow 运维（另仓） |

> 冻结与基线：`verify:freeze` PASS（20 artifacts，manifest SHA256 `2ee04aec…`）；L0 135/135；
> L3 162/162；Node/Go/Rust L1+L2 全绿。任何线不得把这些基线改红。

## 2. 工作树与分支命名

- 路径：`..\mail-fabric-<line>-<slug>`；分支：`feat/<line>-<slug>`；集成分支 `integ/<line>-landing`。
- 一 worktree 一任务；不跨 worktree 改同一 seam；`spec/` 只在主树（集成/发布）改，本路线图不改。
- 本地 commit 不 push；合并到 `master` 由主库/主树在 owner GO 后批量执行。
- 每个 worktree 回执含：commit、测试计数、`verify:freeze` 结果、证据路径（仓外）、未 push 声明。

## 3. M1 — RIK / 身份与信任

**目标**：在已合并的“入站可验证 + 离线 bundle”之上，补齐 SAK 离线生命周期、wire 公告（门控）与
运维审计；三实现行为一致，不静默改 `mf/0`。

| ID | Worktree / branch | 范围 | 依赖 | 风险 | 验收 |
|---|---|---|---|---|---|
| **M1.1** | `..\mail-fabric-m1-sak-authority` / `feat/m1-sak-authority` | realm authority 离线 SAK 签发/轮换/吊销：RIK 签 SAK、bridge subject `dev-<uuid>`、capabilities 最小化、trust pin、合成密钥 fixtures、runbook；**不碰生产密钥** | Q2；M1 已合并的 cert/SAK 链 | **H**：密钥托管/熵/Windows ACL/DPAPI；误签或私钥进仓 | 合成 RIK 签发 SAK 通过；错误 subject/`key_id`/签名/过期/吊销全部 fail-closed；仓库与日志 0 私钥命中；runbook 在临时目录可复跑 |
| **M1.2** | `..\mail-fabric-m1-rik-wire` / `feat/m1-rik-wire` | **门控**：实现 `docs/rik-wire-design-20261213.md` @`426e1af` 的 W1–W10：公告走普通 envelope `body`（`topic=peer`）、复用 `mf-rik-bundle/1`、`mf-rik-sync/1` 清单、侧车 `mf-peer-announce/1`、三层去重、失败 fail-closed、只复用现有 error code；补 issuer 侧签名；Node/Go/Rust 分工按设计 §11 | 设计被 owner 接受 + **新 release identity**（建议 `mf/1.1.0`，wire 仍 `mf/0`）；M1.1（issuer SAK） | **H**：wire 语义新增、离线/乱序/分片收敛、旧 peer 兼容、冻结误伤 | 未获 GO 前 **NOT STARTED**；获批后：公告→导入→验证端到端；同 bundle 重放 no-op；sticky revoke；乱序/分片收敛；跨实现一致；`spec/` 仍零 diff（新 release 另立） |
| **M1.3** | `..\mail-fabric-m1-grant-audit` / `feat/m1-grant-audit` | grant/revoke 运维审计与回归：bundle 导入/导出审计行、state 重建、fuzz/负向矩阵（伪造/过期/错误 realm/重复键/非规范时间）、Node/Go/Rust 行为对照；运维手册 | M1 已合并；M1.1 | **M**：审计可篡改；fuzz 发现历史差异；文档与实现漂移 | 同 bundle 导入两次 = no-op 且审计恰一行；fuzz/负向用例 0 崩溃、0 误接受；三实现 allowed/code/reason 一致；状态目录临时化 |

**M1 退出标准**：SAK 可离线签发/轮换/吊销；wire 公告要么按新 release 落地、要么明确 NOT STARTED；
grant/revoke 运维有审计、有重建、有负向矩阵。三实现不出现身份/信任分歧。

## 4. M2 — Quota / 限流与背压

**目标**：补齐 Rust 与 grant 维度，把“本地精确”做强，把“共享/分布式”做成有前置探测的
条件项；拒绝可观测、可重试、不丢消息。

| ID | Worktree / branch | 范围 | 依赖 | 风险 | 验收 |
|---|---|---|---|---|---|
| **M2.1** | `..\mail-fabric-m2-rust-quota` / `feat/m2-rust-quota` | Rust quota/1 store + `mf-quota` CLI + transport gate（accept/send/outbox），与 Node/Go 共享 fixture/parity；`policy.info`/status 诚实上报；按 quota-dist 设计 §8 的本地优先口径 | 已合并的 Node/Go quota + gate | **M–H**：Rust 严格 JSON/锁/原子写；与 Rust policy gate 的调用顺序 | Rust 与 Node/Go 同一 quota 决策 fixture 全一致；`E_RATE_LIMIT.retry_after_ms` 一致；`cargo test --locked` / `build --release --locked` 0 error；无 Node 依赖 |
| **M2.2** | `..\mail-fabric-m2-grant-quota` / `feat/m2-grant-quota` | grant 维度 `max_msgs_per_min`：按设计 §3 新增独立 `grant-quota.json` / `grant-quota-config.json`（不改 v1 状态语义）；固定 60s 窗口；决策顺序与原子性；Node/Go 先，Rust 随 M2.1；观测/审计 | M1 grant store；M2.1（Rust parity） | **M**：grant 生命周期/epoch 绑定；滚动升级旧二进制忽略新文件；窗口/时钟 | 有/无 grant 两种路径矩阵；同 grant 60s 窗口计数精确；旧二进制可忽略；`E_RATE_LIMIT` 只在该报的地方报；重启计数保持 |
| **M2.3** | `..\mail-fabric-m2-quota-dist` / `feat/m2-quota-dist` | **条件项**：按设计 §5 的共享目录 shard + fenced lease + reservation blocks + capability probe（exclusive create/atomic replace/fsync/lock）；仅在同一 role 由多个 broker 服务时启用；探测失败即 fail-closed 或静态分区 | M2.2；**共享卷 capability probe 通过 + owner GO** | **H**：SMB/NFS 语义不可假设；限额超发；租约/时钟/崩溃 | 未过 probe 前 **不启用**；probe 通过后：并发多 broker 0 超发、reservation 下界（受控欠用）、断网/重启 fail-closed、回滚到本地模式 |
| **M2.4** | `..\mail-fabric-m2-quota-ops` / `feat/m2-quota-ops` | quota 运维：`E_QUOTA` 硬上限（队列/字节，区分非重试；设计稿列为 deferred，本线纳入最大集）、status/audit、锁竞争 bench、上限矩阵文档；不改 wire | M2.1/M2.2 | **M**：背压与 journal/queue 交互；指标基数 | `E_QUOTA` 与 `E_RATE_LIMIT` 可区分；队列满不丢消息；bench p95/丢包=0；status 显示 mode/state/dimensions |

**M2 退出标准**：Rust 不再 NOT_IMPLEMENTED；grant 维度可精确计数；分布式只在探测通过后启用；
所有拒绝可观测且语义正确（可重试 vs 不可重试）。

## 5. M3 — QUIC / 传输加固

**目标**：在已合并的 Go QUIC 之上补齐 mTLS、资源上限与跨平台证据；Node 无 QUIC 的决定保持不变。

| ID | Worktree / branch | 范围 | 依赖 | 风险 | 验收 |
|---|---|---|---|---|---|
| **M3.1** | `..\mail-fabric-m3-quic-mtls` / `feat/m3-quic-mtls` | QUIC mTLS（双向客户端证书）；pinned CA/SNI/ALPN `mf/0`；缺/错/过期/自签/未知 CA 全拒；Go↔Rust 双向互操作 | 已合并的 Go QUIC + TLS/mTLS 语义 | **H**：TLS 1.3 证书验证时序、early data、ALPN 降级 | 正/负矩阵全通过；`peer_fingerprint`/`client_cert_*` facts 正确；无证书不降级到 server-auth；握手失败映射 `E_TLS` |
| **M3.2** | `..\mail-fabric-m3-quic-limits` / `feat/m3-quic-limits` | 流数/帧大小/idle timeout/flow-control/内存上限；超限 fail-closed 或背压（按协议）；滥用/慢读/半开连接测试与 bench | M3.1 | **M**：DoS/内存；与 journal/queue 背压交互 | 上限矩阵（1/100/1000 连接、1KB/64KB/1MiB lab）；超限有稳定错误码；RSS/CPU 记录；无 OOM/进程崩溃 |
| **M3.3** | `..\mail-fabric-m3-quic-matrix` / `feat/m3-quic-matrix` | Windows/WSL 互通、hosted optional CI 证据、QUIC 支持矩阵/构建要求/已知限制文档；Node 无 QUIC 的说明 | M3.1–M3.2 | **L–M**：WSL 网络/防火墙差异；hosted runner 不稳定 | WSL↔Windows 双向用例；`quic-optional.yml` 手动 run 证据（或明确 NOT_RUN）；文档列 build flags/Go/Rust 版本/端口/ALPN |

**M3 退出标准**：QUIC 可被文档化支持（mTLS + 上限 + 矩阵）；默认构建与默认 CI 仍不引入 QUIC
依赖；Node 的 `NOT_IMPLEMENTED` 诚实上报，不被“补齐”成假实现。

## 6. M4 — 发布 / 安全（公开 beta 可切换）

**目标**：从已合并的 release/security 基线出发，产出 beta.2 候选与公开发布 dry-run；公开切换
本身仍由 owner 执行。

| ID | Worktree / branch | 范围 | 依赖 | 风险 | 验收 |
|---|---|---|---|---|---|
| **M4.1** | `..\mail-fabric-m4-release-train` / `release/m4-beta2` | beta.2 候选：版本面 12 处、`release:version`、SBOM、checksums、release notes、clean-clone 安装/冒烟；`release.yml`/required-checks 端到端复核；**不打 tag、不 push** | M1/M2/M3 已合并部分；基线 release 工具 | **M**：版本面漂移；clean-clone 网络/缓存；artifact 膨胀 | `npm run release:version` 0；`release:test` 0；SBOM/checksums dry-run；clean clone `npm ci`+`npm test` 0 fail；tarball 无 `target/`/`bin/`；beta.2 候选 commit 记录 |
| **M4.2** | `..\mail-fabric-m4-public-switch-dryrun` / `docs/m4-public-switch-dryrun` | 公开发布 dry-run：本地跑 pre-switch gates（CI green、blocking=0、required-checks payload、secret/hygiene、无私有路径），输出 gap 列表与证据；真实切换由 owner 在桌面会话执行 | M4.1 | **H**：可见性切换不可逆；私仓 free plan 限制（branch protection/secret scanning 403/422） | dry-run 清单 100% 有结论（PASS/GAP/BLOCKED）；`required-checks.mjs --print-payload` 可解析；0 私有路径/凭据；切换/回滚步骤逐条可执行 |
| **M4.3** | `..\mail-fabric-m4-security-pack` / `feat/m4-security-pack` | 安全文档包：威胁模型更新（RIK/SAK/mTLS/ACL/quota/QUIC/桥）、密钥托管与轮换、支持/不支持矩阵、披露流程；逐条引用代码/测试锚点 | 基线安全切片 + M1.1/M3.1 | **M**：文档与实现漂移；链接/锚点失效 | 文档逐条引用代码/测试；`SECURITY.md` 流程可执行；链接全绿；与 `spec/` 冻结不冲突 |
| **M4.4** | `..\mail-fabric-m4-supply-chain` / `feat/m4-supply-chain` | 供应链复扫：OSV/govulncheck/cargo-audit（含新模式）、SBOM 证明、签名 tag 决策、required checks 与 CI 权限复核；新依赖（quic-go/x-crypto）版本矩阵 | M4.1 | **M**：扫描网络不可用；Go/Rust 工具链升级连带 | 复扫 blocking=0（或逐条 rationale）；SBOM 可复现；CI 权限最小化；签名 tag 方案二选一并记录 |

**M4 退出标准**：beta.2 候选可复现；公开发布 dry-run 无未知 GAP；安全文档能回答“信任根/密钥
托管/支持矩阵/披露”；仍未 push/未发布，切换需 owner GO。

## 7. M5 — 运维（可运行、可恢复、可回滚）

**目标**：在已合并的 journal 保留之上，让 broker/bridge 在真实部署里可观测、可备份、可恢复、
可升级；所有演练在临时目录/隔离 state 进行，不碰生产。

| ID | Worktree / branch | 范围 | 依赖 | 风险 | 验收 |
|---|---|---|---|---|---|
| **M5.1** | `..\mail-fabric-m5-observability` / `feat/m5-observability` | health/ready；结构化日志；指标（journal bytes/segments、队列、lag、dedupe、quota rejects、QUIC conns）；日志无正文/凭据；基于已合并的 journal 保留 | 基线 journal 保留 | **M**：日志泄露；指标基数爆炸 | `/health` `/ready` 语义与错误码；保留 dry-run/apply 测试；日志样例 0 秘密；指标 smoke（Node/Go，Rust 可选） |
| **M5.2** | `..\mail-fabric-m5-backup-restore` / `feat/m5-backup-restore` | 备份/恢复 + 保留期 apply 演练；从 journal 重建派生 state；RPO/RTO 记录；kill switch 演练 | M5.1 | **H**：恢复后重放/去重边界；备份含秘密 | 恢复演练：停→备份→恢复→重放→0 丢失/0 重复消费；RTO ≤ 30 min（记录实测）；kill switch 后两侧独立健康 |
| **M5.3** | `..\mail-fabric-m5-deploy` / `docs/m5-deploy` | 部署/升级/回滚 runbook：Windows 服务或用户会话计划任务、systemd user unit、磁盘布局/ACL、端口/防火墙、监控告警、incident 模板；**不装生产** | M5.1/M5.2 | **M**：服务账户/权限；升级顺序；回滚不彻底 | runbook 在隔离环境逐步可执行；升级/回滚各一次演练；状态/健康检查有命令与预期输出 |
| **M5.4** | `dsh-custom-plugins` 侧 worktree（另仓另派）/ `feat/mail-fabric-bridge-ops` | bridge P1 shadow journal 运维：stateDir、`retentionDays` 与 journal 对齐（Q6）、lag/失败指标、kill switch、盘占上限、重建演练；**本会话不写** | M1.1（SAK）、Q6、M5.2 | **H**：跨仓协调；state 与 journal 保留错配 | shadow 7 天可重放；lag/失败率可见；kill switch 演练；state 删除后重建 0 丢消息；回执含未 push |

**M5 退出标准**：任一进程崩溃/磁盘满/保留到期可诊断、可恢复、可回滚；运维动作有命令、有预期
输出、有证据；bridge 运维与 mail-fabric 侧 journal 保留期对齐。

## 8. 依赖与波次

```text
W0（并行 4）  M1.1 sak-authority   M2.1 rust-quota     M3.1 quic-mtls      M5.1 observability
W1（并行 5）  M1.3 grant-audit     M2.2 grant-quota    M3.2 quic-limits    M5.2 backup-restore
              M4.3 security-pack
W2（并行 5）  M1.2 rik-wire*       M2.3 quota-dist*    M2.4 quota-ops      M3.3 quic-matrix
              M4.1 release-train
W3（并行 3）  M4.2 public-switch-dryrun   M4.4 supply-chain   M5.3 deploy
W4（并行 2）  M5.4 bridge-ops（另仓）     （M1.2/M2.3 未获批则保持 NOT STARTED，不阻塞 beta.2）
```

`*` = 门控项：M1.2 需 owner 接受 wire 设计 + 新 release identity；M2.3 需共享卷 capability probe
通过 + owner GO。**关键路径**：M1.1 → M1.2*；M3.1 → M3.2 → M3.3；M4.1 → M4.2/M4.4；
M5.1 → M5.2 → M5.3。

**合并顺序**：每条线先本地绿，再由主库按 W0→W4 批量合并；同一时刻只允许一条线改 policy gate/
server/journal seam；合并前做冲突模拟（`git merge-tree` 或临时 worktree）。

## 9. 风险登记（Top 7）

| # | 风险 | 等级 | 触发信号 | 缓解 |
|---|---|---|---|---|
| R1 | wire 语义新增被当“补丁”塞进冻结面（M1.2） | **H** | `verify:freeze` 失败、`spec/` diff 非空、旧 peer 行为变化 | 新 release identity + owner GO；`spec/` 零 diff 直到新 release；兼容矩阵/旧 peer 拒绝而非静默 |
| R2 | 密钥托管失误（SAK/RIK 私钥进仓/日志） | **H** | hygiene/secret 命中、日志出现 key 材料 | 只用合成密钥；ACL/受限目录；日志仅指纹；提交前扫描 |
| R3 | 分布式 quota 超发/共享卷语义不成立（M2.3） | **H** | capability probe 失败、SMB/NFS 缓存不一致、并发计数漂移 | 探测先行；失败即 fail-closed/静态分区；默认不启用；回滚本地模式 |
| R4 | QUIC/依赖供应链（quinn/ring/quic-go/C 工具链） | **M–H** | 默认构建引入 quinn；Go 版本被迫升级 | 默认构建 feature-gated；optional CI；`cargo tree`/lock 审计；版本矩阵记录 |
| R5 | 公开发布不可逆（可见性/权限/secret scanning） | **H** | dry-run 出现未知 GAP；私仓 plan 限制未解 | owner GO；dry-run 先行；切换/回滚步骤逐条演练 |
| R6 | 运维数据丢失（保留/压缩/恢复） | **H** | retention apply 后 dedup 窗口异常；恢复后重复 | 默认 dry-run；备份先行；恢复演练；保留期 > 最大停机 |
| R7 | “最大集”范围膨胀导致线间互相阻塞 | **M** | 单 worktree 跨 3 条线；回执延迟 | 一 worktree 一线；波次门；每线退出标准；超界即拆 |

## 10. 全局验收（每条线都必须满足）

1. **构建 0 error**：`cargo build --release --locked`、`go build ./...`、Node 无编译；Rust 变更需
   `--no-incremental` 的干净重建记录（按 owner 习惯）。
2. **测试可独立复跑**：每条命令在干净 worktree 可复跑；不依赖上一个 worktree 的临时产物。
3. **冻结不变**：`npm run verify:freeze` PASS；`spec/` 无 diff；`npm run lint:spec` 135/135。
4. **边界不变**：`npm run boundary:check` PASS；core 无 DSH/maildir/凭据引用。
5. **证据仓外**：测试日志、bench、矩阵放 `$HOME/obs/evidence/<line>-20261213/`，不入仓。
6. **不 push / 不发布 / 不 live**：tag、公开切换、生产部署、DSH profile 变更都需 owner GO。
7. **回滚可执行**：每个 worktree 提供“停用/回退/恢复”三行；无生产状态时明确写“无外部状态需恢复”。

## 11. 明确不在本路线图

1. `spec/`/`mf/1.0.0` 任何就地变更；M1.2 的新语义必须走新 release identity。
2. MF → DSH 入站实现（Q4：另立 ADR，未接受前不开工）。
3. role 双向同步、把 `owner.json` 导成 MF registry。
4. Node QUIC 恢复（已按供应链评审移除）。
5. Rust named pipe/Unix socket、Rust sender outbox/receipt 的补齐（独立 transport backlog；
   若 owner 要并入，另开 M3/M5 子项）。
6. 生产部署、公网 broker、真实跨机 realm、移动端控制面。

## 12. 需要 owner 的决策（按波次）

| 波次 | 决策 | 选项（推荐在前） |
|---|---|---|
| W0 | 是否按本路线图开工，先起哪 4 个 worktree | A. M1.1/M2.1/M3.1/M5.1 并行（推荐）；B. 先 M4.1 发布线；C. 只做 M1/M5 |
| W1 | M1.1 SAK 托管方式 | A. 受限目录 + ACL + 合成密钥先行（推荐）；B. DPAPI/系统密钥库；C. 外部 HSM（成本高） |
| W2 | M1.2 RIK wire 是否接受设计并立新 release | A. 接受 `mf/1.1.0`（wire 仍 `mf/0`），按设计实现（推荐）；B. 只保留离线 bundle；C. 改设计后再议 |
| W2 | M2.3 分布式 quota 是否值得做 | A. 先做 capability probe，通过才继续（推荐）；B. 只做本地/grant 层；C. 直接上共享目录（不推荐） |
| W3 | beta.2 版本号/是否打 tag | A. 0.1.0-beta.2 本地候选，不打 tag（推荐）；B. 直接 beta.1 重打；C. 跳过 beta.2 |
| W4 | 公开发布切换时点 | A. dry-run 全绿后 owner 手动切换（推荐）；B. 延后到 M5 完成；C. 仅私仓发布 |

## 13. 回滚

- 单 worktree：revert 本分支 commit / 删除 worktree 与分支；测试 state 都在临时目录。
- 单线：回到上一个绿点；不触碰 `master`。
- 门控项（M1.2/M2.3）：未启用前无运行时状态；启用后回滚 = 关闭开关 + 停进程 + 保留 state/journal，
  不删证据、不回放已结算消息。
- 发布候选：丢弃 beta.2 候选 commit；已生成 `dist/` 可删；无 tag/无 push。
- 运维演练：恢复前先备份；演练使用隔离 state 目录；失败即停，不 apply retention。
