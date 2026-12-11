# Mail Fabric v2 — P1 输入冻结（D1–D18 全 A）

- **状态**：**P1 冻结输入**。owner 2026-12-11 定 **D1–D18 全部 A**（mail `20261211-145228-d2d9e43c`）；O1–O6 已生效。P1 以此为基线，不再重开方向性讨论。
- **日期**：2026-12-11
- **上游**：P0 设计 `docs/计划/DSH-Mail-Fabric-v2-P0-设计-20261211.md`（P0 commit `cfa1868eb79aa992c05ad2ba888122d6caf2f972`）；ADR-001..007 已转 Accepted。
- **用途**：P1（协议冻结 + conformance + 三实现骨架 + 基准 harness + 本地 realm + Windows 客户端）的唯一决策输入。实现细节可细化，但**不得改变 A 的结论**。
- **只读声明**：本档只新增/更新文档；不写码、不安装、不改 mailbox 数据/插件、不 push。

---

## 1. 冻结结论（一页）

1. **18/18 A**：D1–D18 全部选 A；方向性开放决策 = 0。
2. **O1–O6 已生效**：三实现 / QUIC 主 WSS 备 / Ed25519 envelope 权威 + mTLS 传输 / realm role registry lease-epoch-CAS / 移动完整控制端 / 三实现基准矩阵。
3. **P1 不提前做 P2–P5**：不做 v1 迁移切换、不做 WSL peering、不做移动端、不做 HA、不把 1MB 放生产默认。
4. **任何偏离 A = 新决策**：必须 owner 明示 + ADR 修订 + 更新本冻结表 + commit；禁止“实现时顺手改”。
5. **收据**：P1 启动/阶段回执必须引用本档路径 + 对应 D#。

---

## 2. D1–D18 冻结表

| # | 决策 | 采纳 | P1 必须遵守 | ADR/分册 |
|---|---|---|---|---|
| D1 | Realm 粒度 | **A** | 每 DSH home/OS 实例一个 realm；P1 Windows 先 `win-a` 单 realm；WSL `wsl-b` 独立；一个进程不加入多个 realm | ADR-001 |
| D2 | 默认部署实现 | **A** | 基准报告后按环境推荐 + owner 拍板；现在不预设 Go/Rust/Node 赢家；P1 出口含基准报告 | ADR-002 |
| D3 | Conformance harness 语言 | **A** | 独立 Go/Python CLI（黑盒，不依赖任一 Broker 实现）；不用 Node 实现自测定义协议 | ADR-002 |
| D4 | 密钥保管 P0 | **A** | OS keystore/DPAPI/0600；无口令；恢复=重新入网；P0 可 Broker 代持 SAK | ADR-004 |
| D5 | E2E 正文加密 | **A** | P1 可选；默认 TLS + at-rest ACL；P1 不以 E2E 为强制出口；保留 capability/钩子 | ADR-004/006 |
| D6 | 跨 realm 唤醒默认 | **A** | 默认 deny（只投递）；P1 不做跨 realm 唤醒 | ADR-006 |
| D7 | Role lease TTL | **A** | 60s TTL / 20s renew / 5s grace；可配但不得把 300s 设为默认 | ADR-005 |
| D8 | 跨 realm role federation | **A** | 显式 grant + 期限 + topic allowlist；不共享 Windows roster；实现落 P3 | ADR-005 |
| D9 | v1 双跑窗口 | **A** | 14 天双跑 + 1 次切换窗口；落 P2/P4 | 迁移分册 |
| D10 | WSL 首批 peering | **A** | 仅 `win-a/role/main` ↔ `wsl-b/role/ops` 文本/task；wake deny；落 P3 | P0 §13.5 |
| D11 | 移动平台顺序 | **A** | 单平台先行（Android 或 iOS）；不双平台并行；平台由 owner 在 P5 前指定 | ADR-007 |
| D12 | 移动 host | **A** | P2 评估；P1 不做手机 Broker/host；移动端只做控制端 | ADR-007 |
| D13 | 附件策略 | **A** | 只允许引用（URI+sha256+size），不内联；≤8 项；P1 协议支持 | ADR-006/Protocol |
| D14 | 保留期 | **A** | 消息 30d、回执 90d、审计 180d；P1 落默认配置 | ADR-006 |
| D15 | Broker HA | **A** | P0/P1 单 Broker/realm，重启安全；不做 Raft/quorum；P5 再评估 | ADR-002/005 |
| D16 | v1 legacy 跨 realm | **A** | 不跨 realm；legacy 只本地；P1/P2 严格限制 | 迁移分册/Protocol |
| D17 | 1MB 大消息 | **A** | 默认 64KiB；1MB 仅 lab/opt-in；P1 基准可测 1MB，不改生产默认 | ADR-002/Protocol |
| D18 | 基准报告/资源上限 | **A** | P1 报告 + owner 评审后才冻结默认实现/资源上限；未出报告不冻结 | ADR-002 |

> 说明：D3/D7/D13/D18 的**执行细节**可在 A 的边界内技术细化（Go/Python 二选一、配置范围、引用字段、报告格式/阈值呈现）；不得改变 A 的结论。

---

## 3. O1–O6（已生效）

| # | 决策 | P1 落点 |
|---|---|---|
| O1 | Rust/Go/Node 三实现，协议/行为一致；conformance；不以 Node 单实现定协议 | Core Profile C0–C5 + L1/L2 conformance；三实现骨架 |
| O2 | QUIC/TLS1.3 主，WSS/TLS fallback；两套 transport 抽象 + 降级 | Transport 接口、握手、降级/探测；三实现都实现 QUIC+WSS（Node 缺口=风险，不豁免 Core） |
| O3 | Ed25519 envelope 端到端权威；mTLS 仅传输层；双密钥/签名链 | RIK/SAK/TLK、证书链、重放缓存、回执签名 |
| O4 | 每 realm 权威 registry + lease/epoch/CAS；CRDT 只用于 presence/缓存；跨 realm 显式 federation；不共享 Windows roster | role API/CAS/fence/handover；跨 realm grant 设计（实现 P3） |
| O5 | 移动端完整控制端（session/task、mail、approval、role/lease、push、离线队列、密钥/审计） | P5 实现；P1 只需协议/密钥/角色接口兼容 |
| O6 | 三实现同条件性能/资源基准；每环境推荐，不预设赢家；移动控制端≠Broker | P1 建 `bench/`、跑 Linux native 首版；报告 v0 |

---

## 4. ADR 状态

| ADR | 主题 | 状态 |
|---|---|---|
| ADR-001 | Realm/身份边界 | Accepted（2026-12-11） |
| ADR-002 | Broker 三实现 + conformance | Accepted |
| ADR-003 | QUIC 主 + WSS 备 | Accepted |
| ADR-004 | Ed25519 envelope + mTLS 传输 | Accepted |
| ADR-005 | Role registry/lease/epoch/CAS | Accepted |
| ADR-006 | At-least-once + 去重 + 回执 | Accepted |
| ADR-007 | 移动端完整控制端 | Accepted |

> 文件暂放 `docs/计划/Mail-Fabric-v2-P0-ADR/`；按文档落位规则转 `docs/软件工程文档/ADR/` 是后续文档动作，不影响 P1 引用。

---

## 5. P1 范围与门禁

### 5.1 P1 必做

1. **Protocol v0 冻结**：envelope/ack/receipt/dedup/federation/role/错误码 + JSON schema + 测试向量。
2. **Conformance harness**：语言中立黑盒 CLI；L0/L1/L2；故障注入；CI 矩阵。
3. **三实现骨架**：Rust/Go/Node 最小 Broker，Core Profile C0–C3；同版本/锁步。
4. **本地 realm**：`win-a` 单 realm；本地 IPC；send/drain/receipt/role/presence/audit；Windows 客户端。
5. **基准 harness + 报告 v0**：ADR-002 §6 矩阵；Linux native 首版；原始数据/脚本/报告/资源上限建议。
6. **安全基线**：权限检查（0700/0600/无 777）、签名链、重放/去重、审计哈希链、无凭据迁移。

### 5.2 P1 不做（P2–P5）

- v1 迁移/双跑/切换（P2/P4）。
- WSL peering 与 role federation 实现（P3；P1 只冻结设计）。
- 移动端实现（P5）。
- 手机 Broker / mobile host（P2 评估）。
- HA/Raft（P5 评估）。
- 1MB 生产默认（D17 A：仅 lab）。
- E2E 强制（D5 A：P1 可选）。

### 5.3 P1 入口（全部满足才开工）

- [ ] owner D1–D18 全 A（P0 方向性评审通过；本档已冻结）。
- [ ] P0 设计/ADR/Protocol/迁移/测试矩阵已评审（本档 + P0 文档）。
- [ ] P1 任务会话/工作树/边界明确（独立 worktree；不碰生产/3080/v1 mailbox）。
- [ ] 三实现负责人/协议 owner/bench owner 明确。
- [ ] 测试环境（Windows + Linux + WSL）与固定硬件/容器配额可用。

### 5.4 P1 出口（全部满足才算完成）

- [ ] Protocol v0 冻结（版本号/变更记录/向量）。
- [ ] Conformance L0/L1/L2 全绿；三实现互操作无实现特有行为。
- [ ] 本地 realm：send/drain/receipt/role/presence/audit 通过；Windows 客户端可用。
- [ ] 基准报告 v0（Linux native）经 owner 评审；每环境推荐有数据；不预设赢家。
- [ ] 安全负向：伪造/重放/777/未授权/跨 realm 拒绝通过。
- [ ] 无丢已接受/无重复消费；证据/命令/时间可复跑。
- [ ] **不**做 v1 切换、**不**碰生产、**不** push（按 owner 指定推送会话）。

---

## 6. P1 工作流（建议）

| 流 | 内容 | 出口 |
|---|---|---|
| W1 协议 | Protocol v0 + schema + 向量 + 变更控制 | 冻结版本 |
| W2 conformance | 独立 CLI + 场景/故障注入 + CI 矩阵 | L1/L2 绿 |
| W3 Rust | 最小 Broker C0–C3 + 本地 realm | conformance |
| W4 Go | 同上 | conformance |
| W5 Node | 同上；Node QUIC 风险单列 | conformance |
| W6 bench | 脚本/原始数据/报告/资源上限 | 报告 v0 |
| W7 Windows 客户端 | 工具面/本地 IPC/唤醒/回执 | 本地 E2E |
| W8 安全 | 权限/密钥/重放/审计 | 负向通过 |

> 三实现并行但共享**同一套**规范/向量；任何实现不得先改协议。W6 与 W1–W5 并行，数据回填 ADR-002 §6。

---

## 7. 可授权技术细化（不改 A）

| 项 | 边界 | 建议 owner |
|---|---|---|
| D3 harness 语言 | Go 或 Python；必须独立进程/黑盒 | 技术 owner |
| D7 TTL 配置范围 | 默认 60/20/5；可配上下限；不得 300s 默认 | 技术 owner |
| D13 引用字段 | URI+sha256+size；≤8；不内联 | 技术 owner |
| D18 报告格式/阈值呈现 | 分位/方差/每环境推荐；阈值待数据 | 技术 owner + owner 评审 |
| SQLite 依赖 | 三实现各自选型；必须同语义/durability | 技术 owner |
| Node QUIC | 必须补齐；临时偏差=新决策 | 技术 owner → owner（若需偏差） |
| WSL 网络路径 | A/B 方案；P3 实测；P1 只做设计 | 技术 owner |

---

## 8. 变更控制

1. **冻结表是输入，不是建议**：P1 任务卡/设计/代码注释引用 `D#` + 本档路径。
2. **偏离 A**：停止实现 → 提 `blocker`/`question-for-owner` → owner 新决策 → 更新 ADR + 本档 + commit → 再继续。
3. **ADR 修订**：Accepted ADR 的 Decision 变更需新 ADR 或明确修订记录；不得静默改。
4. **版本**：本档变更需版本号/日期/变更摘要；旧版保留可追溯。
5. **证据**：每次决策变更附 owner mail id + commit；不引用聊天口头结论。

---

## 9. 交接与回执

- 本档路径：`docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`
- P0 主设计：`docs/计划/DSH-Mail-Fabric-v2-P0-设计-20261211.md`
- ADR：`docs/计划/Mail-Fabric-v2-P0-ADR/ADR-001..007-*.md`
- P0 commit：`cfa1868eb79aa992c05ad2ba888122d6caf2f972`
- 本档更新 commit：以实现本档的 docs-only commit 为准（回执给出）。
- 下一步：P1 任务会话按本档 §5.3 入口开工；先冻结 Protocol v0、建 conformance + bench harness。

> **本档结束**。任何“P1 这样做行不行”的问题，先查本档 + 对应 ADR；查不到再问 owner，不自行改 A。
