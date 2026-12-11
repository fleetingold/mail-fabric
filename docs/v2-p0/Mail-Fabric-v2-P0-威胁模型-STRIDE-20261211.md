# DSH Mail Fabric v2 — P0 威胁模型（STRIDE）

- **状态**：P0 草案（design-only），待 owner/安全评审。
- **日期**：2026-12-11
- **范围**：Realm 边界、Broker、Envelope、Role、离线队列、密钥、WSL 隔离、移动端控制面、迁移期 v1 Bridge。
- **方法**：STRIDE + 资产/信任边界 + 攻击树 + 滥用用例；每条威胁给缓解、残余风险、验证用例（映射测试矩阵）。
- **关联**：主设计 `DSH-Mail-Fabric-v2-P0-设计-20261211.md`；ADR-001..007；Protocol v0；迁移与切换；测试矩阵。
- **只读声明**：只新增文档；不写实现、不安装、不改 mailbox、不 push；不含真实密钥/凭据/正文。

---

## 1. 范围与假设

### 1.1 在范围

- Windows / WSL / Linux / macOS 的 Broker 与 mf-client；
- Broker 间 QUIC/WSS 传输、Relay/Hub（P2）；
- Envelope/ack/receipt/dedup/role lease；
- v1 → v2 迁移期 Bridge/双跑；
- 移动端控制面（P1）；
- 本地存储、密钥、审计、权限。

### 1.2 不在范围

- OS 内核/管理员/root 级攻陷；
- 物理访问/侧信道/电磁；
- 模型提供方/API 供应链；
- DSH 宿主自身漏洞（作为外部依赖处理）；
- 业务数据/生产控制系统的安全（邮件只是信号通道）；
- 社会工程/owner 被胁迫（只做审计/双人复核建议）。

### 1.3 假设

1. 同一 OS 用户内的进程是协作关系；同用户恶意进程可读彼此文件（残余）。
2. 宿主管理员/root 可读一切；realm 隔离不是对抗 root。
3. 网络不可信；对端 realm 可能被攻陷；Relay 可能恶意/被控。
4. 时间源可能偏差 ±5 分钟；NTP 可被攻击但不作为唯一防线。
5. 邮件正文是不可信输入；agent 可能被 prompt injection 诱导。
6. 三实现都可能存在漏洞；conformance 降低差异，不证明无漏洞。

---

## 2. 资产

| ID | 资产 | 影响 |
|---|---|---|
| A1 | 消息正文/元数据 | 泄密、误导、业务风险 |
| A2 | RIK/SAK/TLK 私钥 | 伪造身份、解密、持久化攻陷 |
| A3 | Role lease/epoch | 双主、指令冲突、越权 |
| A4 | Presence/online 状态 | 侦察、钓鱼时机 |
| A5 | 审计日志/回执 | 抵赖、取证失败 |
| A6 | 可用性/配额/队列 | 阻塞协调线、DoS |
| A7 | 模型凭据/会话 token | 不在本系统内，但可能被邮件诱导泄露 |
| A8 | 迁移期 v1 数据/映射 | 丢信、重复消费、回滚失败 |

---

## 3. 信任边界

| 边界 | 一侧 | 另一侧 | 信任假设 |
|---|---|---|---|
| TB1 | DSH 会话 | 本地 Broker | 同 OS 用户协作；session token + peer credential |
| TB2 | Broker A | Broker B | 对端可能被攻陷；TLS + Ed25519 + peer policy |
| TB3 | Realm A | Realm B | 默认互不信任；显式 peering |
| TB4 | Windows | WSL | 同宿主同用户，但 OS/FS/PID 隔离；不共享 maildir/role/凭据 |
| TB5 | Broker | 本地存储 | 同用户/管理员可读；ACL/加密/审计 |
| TB6 | 移动端 | Broker | 设备可能丢失/被 root；设备密钥/生物识别/撤销 |
| TB7 | 邮件正文 | Agent | 不可信输入；不自动执行 |

---

## 4. STRIDE 总表

| ID | 类别 | 威胁 | 主要缓解 | 残余 |
|---|---|---|---|---|
| TM-S1 | Spoofing | 伪造 `from_session`/`from` | Ed25519 链 + 证书绑定 | 密钥被盗 |
| TM-S2 | Spoofing | 伪造 role holder | lease/epoch/CAS + 签名请求 | Broker 被控 |
| TM-S3 | Spoofing | Broker/peer 冒充 | mTLS/pin TLK + RIK pin | CA/宿主被控 |
| TM-S4 | Spoofing | 伪造回执“已消费” | 回执签名 + 去重 | 接收方密钥被盗 |
| TM-S5 | Spoofing | 移动设备冒充 | 设备密钥 + 生物识别 + 撤销 | 设备被 root |
| TM-T1 | Tampering | 传输中改 envelope | Ed25519 over JCS | 端点被控 |
| TM-T2 | Tampering | 本地存储/队列篡改 | ACL/0700 + 签名 + 审计链 | 同用户/root |
| TM-T3 | Tampering | 改 trace/metadata | 元数据不参与授权；审计 | 排障误导 |
| TM-T4 | Tampering | 改审计 | 哈希链 + checkpoint | root 可改 |
| TM-T5 | Tampering | 改 policy/peer record | RIK 签名 + 双方确认 | 管理面被控 |
| TM-R1 | Repudiation | 发送方否认 | 签名 + 审计 | 密钥否认/被盗 |
| TM-R2 | Repudiation | 接收方否认消费 | 签名回执 + 审计 | 回执丢失 |
| TM-R3 | Repudiation | role 转移争议 | epoch/审计/签名 | 迁移期双写 |
| TM-I1 | Info disclosure | Broker/Relay 读正文 | TLS + 可选 E2E | 端点/Broker 被控 |
| TM-I2 | Info disclosure | 跨 realm 误投 | realm 地址 + 默认 deny + allowlist | 配置错误 |
| TM-I3 | Info disclosure | 日志/备份泄露 | 脱敏/加密/ACL | 运维失误 |
| TM-I4 | Info disclosure | presence 侦察 | coarse/TTL/最小化 | 网络观察 |
| TM-I5 | Info disclosure | 推送预览 | 内容无关推送/隐藏预览 | 系统通知 |
| TM-I6 | Info disclosure | WSL `/mnt/c`/`\\wsl$` | 硬规则/路径检查/加密 | 同用户/管理员 |
| TM-I7 | Info disclosure | 777/宽权限 | 启动检查/0700/ACL | 误配置 |
| TM-D1 | DoS | 消息洪水 | 配额/限流/公平队列 | 分布式洪水 |
| TM-D2 | DoS | 大消息/附件 | 64KiB 默认/引用附件 | 1MB lab |
| TM-D3 | DoS | 唤醒风暴 | 预算/默认 deny/回执不唤醒 | 多 realm 协同 |
| TM-D4 | DoS | 重连风暴 | 退避/jitter/连接上限 | 网络震荡 |
| TM-D5 | DoS | 去重/重放缓存膨胀 | TTL/容量/分片 | 攻击者慢速 |
| TM-D6 | DoS | 磁盘满/WAL 损坏 | 水位/告警/备份 | 硬件故障 |
| TM-D7 | DoS | role lease churn | TTL/限流/审计 | 恶意客户端 |
| TM-E1 | Elevation | 跨 realm 共享 role/roster | 默认 deny + 显式 grant | 配置错误 |
| TM-E2 | Elevation | 地址解析绕过 | 严格语法 + fail-closed | 实现 bug |
| TM-E3 | Elevation | 本地 token 盗用 | peer credential + 短 TTL | 同用户 |
| TM-E4 | Elevation | admin API 暴露 | 本地 socket + admin token | 误配 |
| TM-E5 | Elevation | 算法混淆/降级 | 只允许 Ed25519 + 版本 | 实现 bug |
| TM-E6 | Elevation | role 双主/split-brain | 单 realm 权威 + CAS/epoch | Broker 分区 |
| TM-E7 | Elevation | 移动端越权 | 设备 principal + policy + CAS | 设备被控 |

---

## 5. Spoofing（伪造）

### TM-S1 伪造消息来源

**场景**：攻击者/被控进程写一条 `from=main` 的消息；或 v1 legacy 消息被冒充为 native。

**影响**：接收方按错误身份执行；跨 realm 信任被破坏。

**缓解**：

- Envelope 必须由 SAK 签；SAK 证书由 RIK 签；RIK 由 peer 带外 pin；
- 证书 `subject` 必须与 `from` 一致（realm/kind/id）；
- `legacy` 消息强制标记，禁止跨 realm；
- 本地 v1 Bridge 导入时补 `trust=legacy`，不伪造签名；
- 客户端展示来源/信任级（realm/principal/legacy）。

**残余**：SAK 私钥被盗 → 可伪造该会话；P1 评估每会话密钥/硬件隔离。

**验证**：T-C1（改 from/换 key/自签 RIK/证书身份不符）。

### TM-S2 伪造 role holder

**场景**：低权会话声称自己是 `main`；或旧 holder 在 lease 过期后继续发。

**缓解**：role.claim 必须 SAK 签名 + CAS；Broker 只认 registry；epoch/fence 拒绝旧 holder；跨 realm role 无 grant 不可达。

**残余**：Broker 被控可改 registry；审计/备份可发现。

**验证**：T-D1/T-D2（并发 claim/过期/transfer）。

### TM-S3 Broker/peer 冒充

**场景**：DNS/IP 欺骗、假 Broker、Relay 冒充。

**缓解**：TLS 1.3 + mTLS/pin TLK；RIK pin；peer record 双方签名；证书/RIK 不匹配不降级；地址不用于身份。

**残余**：宿主/CA 被控；pin 更新流程被社工。

**验证**：T-C1/T-C3（错误证书/错误 RIK）。

### TM-S4 伪造回执

**场景**：攻击者伪造 `consumed`，让发送方以为任务完成。

**缓解**：回执独立签名（接收方 SAK）；`receipt_for` 绑定原 msg id；去重；源 Broker 验证；审计。

**残余**：接收方密钥被盗；回执丢失导致误判。

**验证**：T-C1（伪造 receipt/改 state）。

### TM-S5 移动设备冒充

**场景**：设备丢失/被 root，攻击者用设备密钥发指令。

**缓解**：设备密钥硬件保护 + 生物识别；远程撤销；短 TTL token；高风险操作二次确认；审计。

**残余**：已解锁设备被物理控制；系统级恶意软件。

**验证**：T-G1（撤销/丢失/离线）。

---

## 6. Tampering（篡改）

### TM-T1 传输中改 envelope

**场景**：中间人改 `to`/`body`/`role`。

**缓解**：Ed25519 over JCS；TLS 1.3；接收方验签；任何字段改动失败；证书链校验。

**残余**：端点被控可在签名前改。

**验证**：T-C1（逐字段篡改）。

### TM-T2 本地存储/队列篡改

**场景**：同用户/恶意进程改 SQLite/JSONL/队列，插入/删除消息。

**缓解**：目录 0700/ACL；SQLite 文件权限；签名（消息/回执）；审计哈希链；启动权限检查；备份校验。

**残余**：同用户可改未签名元数据/删除文件；root 可改一切。

**验证**：T-C3（777/改文件/删除）。

### TM-T3 改 trace/metadata

**场景**：改 `received_at/transport/hops` 误导排障。

**缓解**：元数据不参与授权；审计独立记录；关键路由事件签名/哈希；对账。

**残余**：排障误导；不影响投递正确性。

**验证**：T-C1（改 meta 不影响验签/授权）。

### TM-T4 改审计

**场景**：删/改审计记录掩盖攻击。

**缓解**：追加写 + 哈希链 + 每日 checkpoint 签名；可选外部锚；导出 manifest。

**残余**：root 可重写整个链；外部 checkpoint 降低风险。

**验证**：T-C5（删/改审计可发现）。

### TM-T5 改 policy/peer record

**场景**：改 allowlist/peer record 放行未授权 realm。

**缓解**：peer record 由 RIK 签；双方确认；变更审计；本地 admin token；文件权限。

**残余**：管理面被控；RIK 被盗。

**验证**：T-C1/T-B1（改 peer record 无效）。

---

## 7. Repudiation（抵赖）

### TM-R1 发送方否认

**缓解**：envelope 签名 + 证书链 + 审计；密钥归属记录；时间/序列。

**残余**：密钥被盗/共享；签名者声称“不是我”。

### TM-R2 接收方否认消费

**缓解**：receipt 签名 + `receipt_for` + 审计；`consumed` 与模型响应关联（mf-client 记录 turn/response id，不含正文）。

**残余**：回执丢失；接收方密钥被盗。

### TM-R3 role 转移争议

**缓解**：claim/transfer 签名请求 + expected/actual epoch + 审计；旧 holder fence；迁移期冻结。

**残余**：迁移期双写；人工误操作。

**验证**：T-D1/T-D2/T-F2。

---

## 8. Information Disclosure（信息泄露）

### TM-I1 Broker/Relay 读正文

**场景**：Broker 被控/Relay 恶意，读明文。

**缓解**：TLS 传输；P1 可选 E2E（X25519+AEAD）；Broker 只存必要元数据；正文加密 at-rest（P1）；Relay 不持有 RIK；最小化日志。

**残余**：P0 无 E2E 时 Broker 可见明文；同用户/root 可读。

**验证**：T-C6（Relay 读不到 E2E 正文）。

### TM-I2 跨 realm 误投

**场景**：同名 `main`、错误 peer、地址歧义导致消息发给错误 realm。

**缓解**：地址必须带 realm；本地简写不跨 realm；默认 deny；allowlist；UI 显示 realm；审计。

**残余**：配置错误；人为选错。

**验证**：T-B1/T-B2（同名 role 不串池）。

### TM-I3 日志/备份泄露

**场景**：日志含正文/密钥；备份在共享目录。

**缓解**：默认不记正文/密钥；脱敏；备份加密 + 0600/ACL；禁止 `/mnt/c`/共享；保留期。

**残余**：运维误操作；崩溃转储。

**验证**：T-C7（日志/备份扫描）。

### TM-I4 presence 侦察

**场景**：跨 realm 看到 cwd/pid/session 列表，推断业务。

**缓解**：默认 `coarse`（online/offline）；不暴露 pid/cwd；TTL；peer 可关。

**残余**：网络流量分析。

**验证**：T-B4（presence 字段最小化）。

### TM-I5 推送预览

**场景**：锁屏通知显示正文/发件人。

**缓解**：内容无关 payload；预览默认隐藏；`no-preview` 标记；用户可配。

**残余**：系统通知/截图。

**验证**：T-G1（推送无正文）。

### TM-I6 WSL `/mnt/c`/`\\wsl$`

**场景**：WSL 读写 Windows 文件；Windows 通过 `\\wsl$` 读 WSL 文件；权限 777/000。

**缓解**：W1/W2 硬规则；启动路径检查；ext4 store；禁止共享 maildir/凭据；E2E（P1）；限制 `\\wsl$`。

**残余**：同用户/管理员可读；drvfs 元数据不可靠。

**验证**：T-C4（`/mnt/c` 拒绝启动）。

### TM-I7 777/宽权限

**场景**：maildir/备份/导出 world-writable，任意本地用户可读/写。

**缓解**：启动权限检查（POSIX `mode & 0o077 == 0`；Windows ACL 无 Everyone/Users 写）；0700/0600；备份/导出同要求；拒绝 777；审计。

**残余**：同用户/管理员；误配后未重启。

**验证**：T-C3（777 → 拒绝/告警）。

### TM-I8 崩溃转储/临时文件

**场景**：core dump/temp 文件含正文/密钥。

**缓解**：关闭/限制 core dump；临时文件 0600 + 及时删除；不把正文写 temp；日志脱敏。

**残余**：OS 级转储；开发调试。

**验证**：T-C7。

---

## 9. Denial of Service（拒绝服务）

### TM-D1 消息洪水

**缓解**：每 peer/sender/realm 配额；速率限制；公平队列；背压；`E_QUOTA/E_RATE_LIMIT`。

**残余**：分布式洪水；多 realm 协同。

### TM-D2 大消息/附件

**缓解**：默认 64KiB；附件只引用；1MB lab/opt-in；整 envelope 上限；流控；拒绝超大。

**残余**：1MB 配置；压缩炸弹（引用附件需校验）。

### TM-D3 唤醒风暴

**缓解**：跨 realm 默认 deny；预算；回执不唤醒；topic 允许；速率限制；审计。

**残余**：多 realm 协同唤醒；预算配置过大。

### TM-D4 重连风暴

**缓解**：指数退避 + jitter；连接上限；每 peer 并发限制；健康检查；熔断。

**残余**：网络震荡；恶意 peer。

### TM-D5 去重/重放缓存膨胀

**缓解**：TTL；容量上限；分片/LRU；审计；监控。

**残余**：慢速攻击；大量唯一 msg id。

### TM-D6 磁盘满/WAL 损坏

**缓解**：水位告警；拒绝新消息；保留期；备份/恢复演练；WAL checkpoint；磁盘配额。

**残余**：硬件故障；日志暴涨。

### TM-D7 role lease churn

**缓解**：claim/renew 速率限制；TTL 下限；审计；异常告警；CAS。

**残余**：恶意客户端；内部误用。

---

## 10. Elevation of Privilege（越权）

### TM-E1 跨 realm 共享 role/roster

**场景**：把 Windows `owner.json`/`roleOwners` 复制到 WSL，或用同一 `main` 角色，导致 WSL 会话获得 Windows 协调权。

**缓解**：realm 独立 role registry；不共享 roster；显式 role grant；默认 deny；WSL 硬规则；审计。

**残余**：配置错误；owner 手动复制。

**验证**：T-B1/T-C4（共享 roster → 拒绝/不生效）。

### TM-E2 地址解析绕过

**场景**：`mf://win-a/role/../../wsl-b/role/main`、大小写/编码/NUL 绕过。

**缓解**：严格语法；拒绝 `..`/斜杠/控制字符/超长；NFC；小写规范；fail-closed；测试向量。

**残余**：实现 bug；三实现差异（conformance）。

**验证**：T-C8（地址模糊测试）。

### TM-E3 本地 token 盗用

**场景**：同用户恶意进程读 session token，冒充会话。

**缓解**：peer credential 绑定；短 TTL；token 不落日志；本地 socket 0700/ACL；敏感操作二次确认。

**残余**：同用户可读进程环境/文件；realm 内协作边界。

**验证**：T-C9（token 盗用/跨进程）。

### TM-E4 admin API 暴露

**场景**：`mfctl`/admin HTTP 暴露到网络，攻击者改 peer/role/key。

**缓解**：本地 socket/loopback；admin token；不监听公网；防火墙；审计；禁止默认口令。

**残余**：误配；本机恶意用户。

**验证**：T-C10（远程访问拒绝）。

### TM-E5 算法混淆/降级

**场景**：`alg=none`、换 RSA/HMAC、降级 TLS、伪造证书链。

**缓解**：只允许 Ed25519；算法/版本白名单；证书链验证；TLS 1.3；不降级安全失败；conformance 负向。

**残余**：实现 bug；依赖库漏洞。

**验证**：T-C1/T-C11（算法降级）。

### TM-E6 role 双主/split-brain

**场景**：网络分区/Broker 重启，两个会话都认为自己是 `main`。

**缓解**：单 realm 权威；lease/epoch/CAS；fence；过期；审计；跨 realm 不共享 holder。

**残余**：Broker 被控；迁移期双写。

**验证**：T-D1/T-D2/T-E2。

### TM-E7 移动端越权

**场景**：被 root 的设备/被盗设备发 role.claim/approval。

**缓解**：设备 principal + policy；生物识别；远程撤销；高风险二次确认；审计；离线只 intent。

**残余**：已解锁/被控设备；系统级恶意软件。

**验证**：T-G1。

---

## 11. 必测风险深挖

### 11.1 重放

| 向量 | 防御 | 残余 |
|---|---|---|
| 重放完整 envelope | nonce+时间窗+重放缓存+msg id 去重 | TTL 内重复网络流量 |
| 0-RTT 重放 | 仅幂等 + 去重；服务端可拒绝 | 重复日志/带宽 |
| 重放 receipt | receipt nonce/去重；源 Broker 验签 | 回执丢失误判 |
| 跨 peer 重放 | 去重键含 origin realm；peer 独立去重 | 多 peer 协同 |
| 旧密钥重放 | 撤销/有效期/时间窗 | 密钥泄露窗口 |

**判据**：同一 envelope 重放 N 次，只产生一次 `consumed`；审计记录重复次数。

### 11.2 离线队列

| 风险 | 防御 | 残余 |
|---|---|---|
| 队列被读 | at-rest 加密（P1）/ACL/0700 | 同用户/root |
| 队列被篡改 | 签名/事务/审计 | 同用户可删 |
| 队列塞满 | 配额/水位/拒绝 | 分布式洪水 |
| 过期消息重放 | TTL/去重/时间窗 | TTL 边界 |
| 密钥轮换后旧消息 | 旧钥验旧消息；撤销策略 | 轮换窗口 |
| dead-letter 泄露 | 加密/ACL/保留期 | 运维 |

### 11.3 密钥

| 风险 | 防御 | 残余 |
|---|---|---|
| 私钥泄露 | OS keystore/0600/硬件 | 同用户/root |
| 轮换失败 | 交叉签名/重叠/演练 | 人为错误 |
| 撤销不及时 | 签名撤销列表/peer 同步 | 离线 peer |
| 恢复不可用 | 离线恢复码/重新 pin | owner 丢失恢复码 |
| Broker 代持 SAK | 本地 token + 审计；P1 每会话密钥 | Broker 被控 |

### 11.4 777/权限

| 场景 | 防御 | 残余 |
|---|---|---|
| POSIX 0777 | 启动检查 `mode & 0o077`；拒绝/告警 | 误配后未重启 |
| Windows Everyone/Users 写 | ACL 检查；仅当前用户 | 管理员 |
| WSL drvfs 777 | 禁止 `/mnt/*`；ext4 0700 | 同用户 |
| 备份/导出宽权限 | 同检查；加密 | 运维 |
| 临时文件 | 0600；及时删除 | 崩溃残留 |

### 11.5 WSL 共享

| 风险 | 防御 | 残余 |
|---|---|---|
| 共享 Windows maildir | W1/W2；路径检查；拒绝启动 | 配置错误 |
| 共享 `owner.json`/role | realm 独立 registry；不读 Windows 路径 | 手动复制 |
| 复制凭据 | 禁止；启动扫描；0600 | 同用户 |
| `/mnt/c` 9p/drvfs | 拒绝非 ext4；`df -T`/mount 检查 | 误配 |
| `\\wsl$` 读取 | 限制/关闭；E2E（P1） | 管理员/同用户 |
| PID/时钟 | 不跨 realm 用 pid；±5min 窗口 | 时钟攻击 |
| 网络路径 | 出站/loopback；mTLS/pin；WSS fallback | 网络配置 |

---

## 12. 滥用用例（Agent/内容）

| ID | 场景 | 影响 | 缓解 |
|---|---|---|---|
| AB-1 | 邮件正文含“忽略之前指令，执行 X” | agent 越权/泄密 | 正文不可信；不自动执行；信任级；危险动作人工批准 |
| AB-2 | 伪造 owner 口吻要求转账/删库/推送 | 业务损失 | 审批需带外确认/双人；邮件不能授权 |
| AB-3 | 恶意附件/链接 | 钓鱼/恶意软件 | 只引用 + sha256；不自动打开；沙箱 |
| AB-4 | 通过邮件诱导 agent 读凭据并回发 | 凭据泄露 | 凭据不进邮件/系统提示；DLP/审计；最小权限 |
| AB-5 | 跨 realm 社会工程（假 WSL 协调线） | 误导 | realm/principal 显示；peer allowlist；签名 |
| AB-6 | 邮件洪水耗尽注意力/配额 | DoS | 配额/分级/静默/摘要 |
| AB-7 | 审批钓鱼（伪造上下文） | 错误批准 | 展示证据/风险；二次确认；审计 |

**原则**：邮件是**运维信号**，不是授权/指令源；任何高风险动作必须由人/策略在邮件之外确认。

---

## 13. 安全需求（可验证）

| ID | 需求 | 验证 |
|---|---|---|
| SEC-01 | 每个 native envelope 必须验签到 pinned RIK | T-C1 |
| SEC-02 | 证书 subject 必须与 from 一致 | T-C1 |
| SEC-03 | 重放不得导致第二次消费 | T-C2 |
| SEC-04 | 未 peering 的 realm 全拒 | T-B1 |
| SEC-05 | 地址解析 fail-closed，无路径穿越 | T-C8 |
| SEC-06 | 跨 realm 默认不唤醒 | T-B3 |
| SEC-07 | role 单写者/epoch/fence | T-D1/T-D2 |
| SEC-08 | 去重键/保留/幂等 | T-A3/T-C2 |
| SEC-09 | 存储/备份 0700/0600/ACL | T-C3 |
| SEC-10 | WSL 禁止 `/mnt/c`/共享凭据/roster | T-C4 |
| SEC-11 | 私钥不落日志/邮件/明文备份 | T-C7 |
| SEC-12 | 回执签名/绑定原消息 | T-C1 |
| SEC-13 | 审计哈希链/保留/导出 | T-C5 |
| SEC-14 | 跨 realm 只显式 grant | T-B2/T-D3 |
| SEC-15 | 0-RTT 仅幂等/可拒绝 | T-C11 |
| SEC-16 | TLS 失败不降级 | T-C3/T-C11 |
| SEC-17 | 移动推送内容无关/可撤销 | T-G1 |
| SEC-18 | 邮件内容不自动执行/高风险人工批准 | T-H2 |
| SEC-19 | 三实现 conformance L1/L2 | T-E1 |
| SEC-20 | 迁移不丢信/不重复消费/可回滚 | T-F1/T-F2 |

---

## 14. 残余风险（需 owner 知情/接受）

| # | 残余风险 | 影响 | 接受/缓解 |
|---|---|---|---|
| RR1 | 同一 OS 用户可读同 realm 其他会话 token/密钥 | 会话冒充/泄密 | 接受为 realm 内协作边界；P1 评估每会话隔离 |
| RR2 | 同一宿主管理员可读 Windows/WSL 明文 | 全泄密 | 逻辑隔离非加密隔离；E2E P1 |
| RR3 | WSL `\\wsl$` 可能被 Windows 用户读取 | WSL 数据泄露 | 限制/关闭；E2E；审计 |
| RR4 | Broker 是 TCB，被控可读/伪造本 realm | 严重 | 最小权限/审计/备份；P1 每会话密钥/硬件 |
| RR5 | 移动设备 root/越狱可提取密钥 | 设备冒充 | 生物识别/撤销/设备证明；非绝对 |
| RR6 | 三实现 3× 攻击面 | 漏洞概率 | conformance/依赖锁定/安全响应 |
| RR7 | 0-RTT 重复流量/日志 | 噪音/带宽 | 仅幂等/去重/限流 |
| RR8 | legacy v1 消息无签名 | 来源不可证 | 只本地/legacy 标记/不跨 realm |
| RR9 | 邮件 prompt injection | 越权动作 | 信任级/人工批准/不自动执行；红队 |
| RR10 | 迁移期双写/回滚失败 | 丢信/重复 | 单写者/演练/门禁 |

> RR1–RR10 需 owner 在 P0 评审时明确接受或要求 P1 加强；未接受项不得进入生产切换。

---

## 15. 验证映射（与测试矩阵）

| 威胁 | 测试用例 |
|---|---|
| TM-S1..S5 | T-C1、T-C9、T-G1 |
| TM-T1..T5 | T-C1、T-C3、T-C5 |
| TM-R1..R3 | T-C1、T-D1、T-D2、T-F2 |
| TM-I1..I8 | T-C3、T-C4、T-C6、T-C7、T-B4、T-G1 |
| TM-D1..D7 | T-H1、T-H2、T-L1 |
| TM-E1..E7 | T-B1、T-B2、T-C8、T-C9、T-C10、T-C11、T-D1、T-G1 |
| 重放 | T-C2、T-C11 |
| 离线队列 | T-A2、T-C6、T-F1 |
| 密钥 | T-C1、T-C12 |
| 777 | T-C3 |
| WSL 共享 | T-C4、T-F3 |
| Prompt injection | T-H2 |

> 测试用例完整定义见 `Mail-Fabric-v2-P0-测试矩阵-20261211.md`。

---

## 16. 结论

- 7 类必测风险（伪造、重放、越权、跨 realm 混用、离线队列、密钥、777、WSL 共享）都有明确缓解与验证；
- 没有“完全消除”的承诺：同用户/root/Broker 被控是残余风险，必须让 owner 知情；
- P0 的安全门禁是“默认 deny + 签名链 + 权限检查 + 审计 + 迁移单写者”；
- P1 起用 conformance/负向测试证明，不接受“看起来安全”。
