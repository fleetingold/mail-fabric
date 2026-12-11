# DSH Mail Fabric v2 — Protocol v0 草案

- **状态**：P0 草案；**未冻结**。P1 前冻结为 `mf/0` normative spec。
- **日期**：2026-12-11
- **范围**：Broker 间（以及移动控制端↔Broker）的 wire protocol：帧、握手、envelope、ack、receipt、dedup、federation、role 操作、错误码、版本/能力。
- **不在范围**：本地存储 schema、UI、迁移脚本、具体实现语言。
- **规范用语**：MUST / MUST NOT / SHOULD / MAY 按 RFC 2119 解释。
- **关联**：主设计 §8/§9/§10/§11；ADR-003（传输）、ADR-004（身份）、ADR-005（role）、ADR-006（投递）。
- **只读声明**：只新增文档；不写实现、不安装、不改 mailbox、不 push。

---

## 1. 术语

| 术语 | 含义 |
|---|---|
| Realm | 信任/密钥/角色/存储的管理域（ADR-001） |
| Broker | 每 realm 的权威服务（ADR-002） |
| Envelope | 端到端签名消息 |
| Ack | 逐跳传输确认（非端到端） |
| Receipt | 端到端状态回执（自身也是签名 envelope） |
| SAK/RIK/TLK | 会话密钥/Realm 根密钥/传输密钥（ADR-004） |
| Dedup | 按 `(origin_realm,msg_id)` 的幂等表 |
| Peer | 显式 federation 的对端 realm |
| Frame | 传输层消息单元 |
| Local API | 会话↔本 realm Broker 的本地 IPC（Named Pipe/Unix Socket） |

---

## 2. 传输绑定

### 2.1 QUIC（主）

- ALPN：`mf/0`。
- TLS 1.3；证书/密钥按 ADR-004；mTLS 或 pin TLK。
- 连接：一条双向控制 stream（`stream_id=0`）+ 多条单向数据 stream（每条 envelope 或 batch）。
- 帧：控制 stream 上 4 字节大端长度 + UTF-8 JSON；数据 stream 同上。
- 0-RTT：仅恢复连接 + 幂等 `hello`/已去重 envelope；服务端可拒绝（`E_EARLY_DATA_REJECTED`，回 1-RTT）。
- 连接迁移：由 QUIC 处理；realm 身份由证书/RIK 决定，不由 IP/端口决定。

### 2.2 WebSocket/TLS（fallback）

- ALPN：`http/1.1`；`Sec-WebSocket-Protocol: mf.v0`。
- TLS 1.3；mTLS 或 pin TLK。
- 每条 WebSocket **binary** message 是一个 frame（4 字节长度 + JSON）；或直接 JSON text frame（实现二选一，按 capability 协商；默认 binary）。
- 多路复用：frame 头含 `stream_id`；ACK/控制帧 `stream_id=0`。
- 心跳：WebSocket ping/pong + 应用层 `ping`；30s 空闲，90s 判死。

### 2.3 降级

- `auto`：QUIC 1.5s 超时/UDP 不可达 → WSS；
- 证书/RIK/版本/签名失败**不降级**（`E_AUTH`/`E_SIGNATURE`/`E_VERSION`）；
- 每 peer 缓存选择 10 分钟；5 分钟探测 QUIC；
- 回执/审计记录 `transport`；降级不改变 envelope 语义。

---

## 3. 帧格式

```
+--------+--------+--------+--------+-----------------------------+
|  len (4 bytes, big-endian)         |  JSON UTF-8 (len bytes)     |
+--------+--------+--------+--------+-----------------------------+
```

- `len` ≤ 1 MiB；`len=0` 非法。
- JSON 必须是单个对象（batch 除外）；UTF-8；无 BOM；不允许 NaN/Infinity。
- 未知顶层字段：接收方 MUST 忽略（前向兼容），但 MUST NOT 用于授权/路由。
- 批量：`{"type":"batch","v":0,"payload":{"frames":[...]}}`，≤32 帧；batch 内帧按序处理，单个失败不影响其他帧（各自 ack/error）。

通用帧：

```json
{
  "type": "hello|hello_ack|envelope|ack|role|peer|key|ping|pong|error|batch",
  "v": 0,
  "id": "frame-uuid-optional",
  "ts": "2026-12-11T04:00:00.000Z",
  "stream_id": 0,
  "payload": { }
}
```

---

## 4. Envelope

### 4.1 结构（签名部分）

```json
{
  "v": 0,
  "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "issued_at": "2026-12-11T04:00:00.000Z",
  "expires_at": "2026-12-18T04:00:00.000Z",
  "from": {
    "realm": "win-a",
    "kind": "session",
    "id": "session-3f2a...",
    "key_id": "sak-win-a-session-3f2a-20261211"
  },
  "to": { "realm": "wsl-b", "kind": "role", "id": "ops" },
  "topic": "task",
  "body": "锚点：docs/计划/...；commit abc1234。",
  "body_type": "text/markdown",
  "reply_to": null,
  "expect": "ack",
  "seq": 42,
  "nonce": "base64url-16bytes",
  "headers": {
    "correlation_id": "0193f1a2-...",
    "causation_id": null,
    "content_language": "zh",
    "classification": "internal"
  },
  "ext": {},
  "sig": {
    "alg": "Ed25519",
    "key_id": "sak-win-a-session-3f2a-20261211",
    "value": "base64url-64bytes"
  },
  "cert": {
    "sak_cert": "base64url(JSON SAK certificate)",
    "rik_fingerprint": "SHA256:..."
  }
}
```

### 4.2 字段

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `v` | int | 是 | 当前 `0`；其他 → `E_VERSION` |
| `id` | string | 是 | UUIDv7；`from.realm` 内生成；全局去重键 |
| `issued_at` | string | 是 | RFC3339 UTC 毫秒；±5min 窗口 |
| `expires_at` | string | 是 | > `issued_at`；TTL 上限（默认 30d） |
| `from` | object | 是 | `realm/kind/id/key_id`；与证书 subject 一致 |
| `from.kind` | enum | 是 | `session` / `device` / `legacy`（仅迁移导入，本地） |
| `from.id` | string | 是 | session UUID / device id；`legacy` 时为 `legacy:<v1-from>` |
| `from.key_id` | string | 是 | SAK/device key id；`legacy` 时为 `legacy-import`；与 `sig.key_id` 一致 |
| `to` | object | 是 | `realm/kind/id`；跨 realm 必须全名 |
| `to.kind` | enum | 是 | `session` / `role` / `device` |
| `topic` | string | 是 | 基础枚举或 `x-<vendor>-<name>`；≤64 |
| `body` | string | 是 | UTF-8；≤64 KiB（1MB 仅 lab profile） |
| `body_type` | enum | 是 | `text/plain` / `text/markdown` / `application/json` |
| `reply_to` | string/null | 否 | 原 `id`；必须存在/可验证（或显式允许） |
| `expect` | enum | 否 | `none`/`ack`/`action`；默认 `ack` |
| `seq` | int | 是 | 每个 `(from,to)` 单调递增；0≤seq<2^63 |
| `nonce` | string | 是 | base64url 128-bit；唯一 |
| `headers` | object | 否 | ≤4 KiB；键/值受限；见 §4.4 |
| `ext` | object | 否 | 签名扩展；≤1 KiB；未知键忽略 |
| `sig` | object | 是 | Ed25519 over JCS；见 §4.3 |
| `cert` | object | 是 | SAK 证书 + RIK 指纹；首次必须可验证 |

**legacy 约束**：`from.kind=legacy` 只允许迁移 Bridge 导入的 v1 消息；`key_id=legacy-import`，证书由 realm RIK 签发且 `capabilities=["import"]`；`headers.classification=legacy`；**禁止跨 realm**；客户端必须显示 legacy 信任级。它不是“原发送者签名”，只证明“本 realm 的 Bridge 导入了这条 v1 消息”。

**非签名元数据**（可加在 envelope 外层或 frame `meta`，不参与签名/授权）：`received_at`、`transport`、`peer_realm`、`hops`、`resolved_to`、`trace_id`、`size`。

### 4.3 规范化与签名

- 规范化：RFC 8785 JCS，UTF-8，无 BOM，数字按 JCS。
- 签名输入：对以下字段的 JCS 字节做 Ed25519：
  `v,id,issued_at,expires_at,from,to,topic,body,body_type,reply_to,expect,seq,nonce,headers,ext`
- 排除：`sig`、`cert`、所有非签名元数据。
- `sig.alg` 只允许 `Ed25519`；`sig.key_id` == `from.key_id`。
- 证书校验：
  1. `cert.sak_cert` 是 RIK 签的 SAK 证书；
  2. 证书 `realm/subject/kind/id/sak_pub` 与 `from` 一致；
  3. 证书有效期覆盖 `issued_at`；
  4. RIK 指纹 == peer record pinned fingerprint；
  5. 证书 `capabilities` 包含所需操作；
  6. 撤销列表未命中。
- 失败 → `E_SIGNATURE`/`E_KEY_EXPIRED`/`E_KEY_REVOKED`；不投递、不回显细节。

### 4.4 Headers 白名单（v0）

`correlation_id`、`causation_id`、`content_language`、`classification`（`public|internal|secret`）、`attachments`（≤8 项，引用 URI+sha256+size）、`receipt_for`、`receipt_state`、`receipt_code`、`wake`（bool）、`no_preview`（bool）、`role_epoch`（int）。
其他键：`x-*` 允许（≤1 KiB），非 `x-*` 未知键 MUST 拒绝（`E_PROTO`），避免隐式语义。

### 4.5 大小与附件

- 单 envelope ≤256 KiB（含证书）；body ≤64 KiB（默认）；headers ≤4 KiB；ext ≤1 KiB。
- 1 MB body 仅 lab/opt-in profile；生产默认 64 KiB（D17）。
- 附件只允许引用：`headers.attachments=[{name,uri,sha256,size}]`；URI 必须 `https://` 或 `mf-artifact://`；不内联二进制；接收方自行拉取 + 校验。

---

## 5. 握手

### 5.1 `hello`

```json
{
  "type": "hello",
  "v": 0,
  "id": "frame-...",
  "ts": "...",
  "payload": {
    "realm": "wsl-b",
    "version": { "min": 0, "max": 0 },
    "capabilities": ["quic", "wss", "e2e", "role-federation"],
    "nonce": "base64url-16bytes",
    "tls_fingerprint": "SHA256:...",
    "rik_fingerprint": "SHA256:...",
    "time": "2026-12-11T04:00:00.000Z"
  }
}
```

### 5.2 `hello_ack`

```json
{
  "type": "hello_ack",
  "v": 0,
  "payload": {
    "realm": "win-a",
    "version": { "min": 0, "max": 0 },
    "capabilities": ["quic", "wss", "e2e"],
    "nonce": "base64url-16bytes",
    "rik_fingerprint": "SHA256:...",
    "policy_digest": "sha256:...",
    "server_time": "2026-12-11T04:00:01.000Z"
  }
}
```

规则：

- 双方 MUST 校验版本交集、peer record、RIK 指纹、TLS 通道；失败 → `error` + 关闭。
- `connection_id = SHA256(client_nonce || server_nonce || client_realm || server_realm)`；审计用。
- 能力交集为空/缺 Core → `E_UNSUPPORTED`。
- `hello` 可 0-RTT；`hello_ack` 必须 1-RTT（防止放大/重放）。
- 认证失败不泄露“realm 是否存在”（统一 `E_AUTH`/`E_REALM_DENIED` 外观，审计区分）。

---

## 6. Ack（逐跳）

```json
{
  "type": "ack",
  "v": 0,
  "id": "frame-...",
  "ts": "...",
  "payload": {
    "ack_for": "0193f1a2-...",
    "state": "accepted|duplicate|rejected",
    "code": null,
    "detail": null,
    "at": "2026-12-11T04:00:02.000Z",
    "by": { "realm": "wsl-b", "broker": "broker-wsl-b" }
  }
}
```

- `ack` 是**逐跳**的：只证明目标 Broker 收到/持久化；不转发、不代表消费。
- `accepted`：已持久化 inbox（或 outbox，按方向）；`duplicate`：去重命中，返回原状态；`rejected`：终态，带错误码。
- `ack` 不要求签名（TLS 通道认证）；但审计记录 `connection_id`；若跨 relay，relay 可加传输证明，不改变 ack 语义。
- 发送方 MUST 在 `accepted` 后才把 outbox 标记 `accepted`；`duplicate` 按原状态处理。
- `ack` 超时：按 §9 重试；不因无 ack 假定失败（可能已接受）。

---

## 7. Receipt（端到端）

Receipt 是一条**签名 envelope**，`topic=receipt`，由接收方 SAK/设备密钥签；可跨 realm 路由/离线。

```json
{
  "v": 0,
  "id": "0193f1a2-...",
  "issued_at": "...",
  "expires_at": "...",
  "from": { "realm": "wsl-b", "kind": "session", "id": "session-...", "key_id": "sak-..." },
  "to": { "realm": "win-a", "kind": "session", "id": "session-..." },
  "topic": "receipt",
  "body": "",
  "body_type": "text/plain",
  "reply_to": "0193f1a2-original",
  "expect": "none",
  "seq": 7,
  "nonce": "...",
  "headers": {
    "receipt_for": "0193f1a2-original",
    "receipt_state": "accepted|delivered|consumed|failed|expired|rejected|revoked",
    "receipt_code": null,
    "wake": false
  },
  "sig": { "alg": "Ed25519", "key_id": "sak-...", "value": "..." },
  "cert": { "sak_cert": "...", "rik_fingerprint": "..." }
}
```

规则：

- `receipt_for` 必须等于原 `id`；`to` 必须是原 `from`（或显式审计代理）。
- `receipt` 自身去重；**不要求**再回执（防风暴）。
- 状态语义见 §7.1；`woke` 只在 `delivered/failed` 回执的 headers 里，`ack` 没有。
- 回执丢失：源侧可 `receipt.query`（本地 API）或最终按 TTL `expired`；不假设“没回执=失败”。
- 回执签名失败 → 不更新状态；审计；告警。

### 7.1 状态

| 状态 | 含义 | 终态 |
|---|---|---|
| `accepted` | 目标 Broker 已持久化（可选回执） | 否 |
| `delivered` | 已进目标会话 inbox | 否 |
| `consumed` | 模型已提交一次响应/明确处理 | 是 |
| `failed` | 投递/唤醒终态失败 | 是 |
| `expired` | TTL 到期 | 是 |
| `rejected` | 策略/签名/配额拒绝 | 是 |
| `revoked` | peer/role 撤销 | 是 |

---

## 8. Dedup（去重）

### 8.1 键与写入

- 键：`origin_realm + ":" + msg_id`（`origin_realm = from.realm`）。
- 接收方 MUST 在**投递前**、同一事务内写 dedup + inbox/accepted 状态。
- 唯一约束冲突 → 读取原状态，返回 `ack duplicate`/原 receipt；MUST NOT 再投递。
- 去重保留：≥ `max_ttl + 7d`（默认 30d）；回执 90d；清理前确认无未终结引用。

### 8.2 重复处理

| 重复类型 | 行为 |
|---|---|
| 传输重试 | `ack duplicate` + 原状态；不重复 inbox |
| 0-RTT 重放 | 同上；记录 `early_data` 审计 |
| 攻击者重放 | 时间窗/重放缓存/去重；不重复消费 |
| 重复 receipt | 按 receipt 自身 msg id 去重；不重复更新 |
| 去重表缺失/损坏 | fail-closed：拒绝投递 + 告警（不“重新投递”猜测） |

### 8.3 重放缓存

- 键：`(from.realm, from.key_id, nonce)`；TTL 24h；容量上限。
- 时间窗：`abs(now - issued_at) <= 5min`；`expires_at > now`。
- 时钟偏差 >5min → `E_CLOCK`/告警；不静默放宽。
- 0-RTT：仅幂等；role/key 变更禁 0-RTT；服务端可拒绝。

---

## 9. 重试 / TTL / 路由

- 可重试：连接失败/超时/`E_UNAVAILABLE`/`E_RATE_LIMIT`；退避 1s→1h + jitter。
- 不重试：`E_SIGNATURE`/`E_POLICY`/`E_VERSION`/`E_QUOTA`/`E_TOO_LARGE`/`E_ROLE_*`。
- TTL：`expires_at` 由发送方设；接收方用本地单调时钟 + 墙钟偏差；到期 → `expired` + dead-letter。
- 路由：按 `to.realm` 选直接 peer；无 peer → `E_NO_ROUTE`；不自动经第三方转发（除非 peer `relay=true`）。
- 环路：`hops`/`trace` 上限 3；重复 peer → `E_LOOP`；TTL 递减。
- 顺序：每 `(from,to)` 按 `seq`；缺口等待 30s；之后允许乱序并记录 `gap`；不让队头阻塞。

---

## 10. Federation（peering）

### 10.1 带外邀请

1. A `mfctl peer invite --realm wsl-b` 生成一次性 token（10 分钟过期；不入日志）。
2. 带外（人工/安全通道）把 token + A 的 RIK 指纹给 B。
3. B `mfctl peer accept --token ... --rik ...`，双方交换 realm descriptor/peer record，人工核对指纹短码。
4. 双方签名保存 peer record；启用 allowlist。

### 10.2 Peer record

```json
{
  "v": 0,
  "type": "peer-record",
  "local_realm": "win-a",
  "peer_realm": "wsl-b",
  "peer_rik_fingerprint": "SHA256:...",
  "direction": "both",
  "allow": {
    "from": ["role:main", "session:session-..."],
    "to": ["role:ops"],
    "topics": ["task", "info", "ack", "receipt", "blocker"],
    "max_body_bytes": 65536,
    "attachments": false
  },
  "wake": "deny",
  "presence": "coarse",
  "quota": { "msgs_per_min": 60, "queued_bytes": 104857600 },
  "transport": { "quic": "preferred", "wss": "fallback" },
  "valid_from": "...",
  "valid_until": "...",
  "sig": { "alg": "Ed25519", "key_id": "rik-win-a", "value": "..." }
}
```

- 双方各存一份；`local_realm`/`peer_realm` 对称；`sig` 由各自 RIK 签。
- 默认 `direction=both`，也可 `a-to-b`/`b-to-a`。
- 无 record/不匹配 → `E_REALM_DENIED`/`E_POLICY`。
- 变更/撤销：`peer.revoke` 签名；立即停止新消息；已排队按 TTL/`revoked`。

### 10.3 路由与中继

- 默认只直连 peer；`relay=true` 才允许经 hub。
- 中继不持有 RIK；可读元数据；E2E 时不可读正文。
- 环路：`hops` 上限 3；同一 msg 不得经同一 realm 两次；命中 → `E_LOOP`。
- 广播/扇出：P0 不做跨 realm 广播；role fanout 只限本 realm + 显式 grant。

### 10.4 Key update / revoke

- `key.update` 帧：新 RIK/SAK 证书/交叉签名；peer 验证后更新 pin；重叠期旧钥仍验旧消息。
- `key.revoke`：签名撤销；peer 更新撤销列表；新消息拒绝；旧消息标记。
- 轮换失败/不匹配 → 告警；不自动信任新钥（需双方确认）。

---

## 11. Role 操作

### 11.1 本地 API（会话→Broker）

```json
{
  "type": "role",
  "v": 0,
  "payload": {
    "op": "claim|renew|release|transfer|get|list",
    "realm": "win-a",
    "role": "main",
    "session": "session-...",
    "lease_id": "lease-...",
    "epoch": 7,
    "expected_epoch": 7,
    "ttl": 60,
    "nonce": "...",
    "at": "...",
    "sig": { "alg": "Ed25519", "key_id": "sak-...", "value": "..." }
  }
}
```

- 请求由 SAK 签；Broker 验签 + CAS。
- `claim` 的 `expected_epoch=0` 表示新建；其他必须匹配当前 epoch。
- 成功返回 `{lease_id, epoch, expires_at, fence}`；冲突 `E_ROLE_CONFLICT`；过期 `E_LEASE_EXPIRED`；旧 fence `E_FENCE_STALE`。
- 单 realm 权威；不跨 realm 复制 holder/epoch。

### 11.2 跨 realm grant（RIK 签）

```json
{
  "type": "role",
  "v": 0,
  "payload": {
    "op": "grant|revoke",
    "from_realm": "win-a",
    "to_realm": "wsl-b",
    "from_role": "main",
    "to_role": "ops",
    "topics": ["task", "info", "blocker"],
    "max_msgs_per_min": 30,
    "valid_from": "...",
    "valid_until": "...",
    "sig": { "alg": "Ed25519", "key_id": "rik-win-a", "value": "..." }
  }
}
```

- grant 是路由许可，不是 holder 复制；每个 realm registry 仍自主。
- 接收方 MUST 确认（双方签名/审计）；默认无 grant。
- revoke 立即生效；已排队消息按 TTL/`revoked`。

---

## 12. 错误码

### 12.1 结构

```json
{
  "type": "error",
  "v": 0,
  "ts": "...",
  "payload": {
    "code": "E_REALM_DENIED",
    "num": 2002,
    "message": "cross-realm denied",
    "retryable": false,
    "retry_after_ms": null,
    "detail": { "realm": "wsl-b" },
    "connection_id": "..."
  }
}
```

- `message` 稳定英文短句；`detail` 脱敏；不回显密钥/正文/路径。
- `retryable` 与 §9 一致；`retry_after_ms` 仅限流/暂时不可用。

### 12.2 码表

| code | num | 含义 | retryable |
|---|---|---|---|
| `E_PROTO` | 1000 | 帧/JSON/字段非法 | 否 |
| `E_VERSION` | 1001 | 协议版本不支持 | 否 |
| `E_UNSUPPORTED` | 1002 | 能力不支持 | 否 |
| `E_TOO_LARGE` | 1003 | 超过大小上限 | 否 |
| `E_AUTH` | 2000 | 传输/会话认证失败 | 否 |
| `E_REALM_UNKNOWN` | 2001 | 未知 realm | 否 |
| `E_REALM_DENIED` | 2002 | 跨 realm 未授权/无 peer | 否 |
| `E_PRINCIPAL_UNKNOWN` | 2003 | 地址/会话不存在 | 否 |
| `E_SIGNATURE` | 2004 | 签名/证书链失败 | 否 |
| `E_KEY_EXPIRED` | 2005 | 密钥过期 | 否 |
| `E_KEY_REVOKED` | 2006 | 密钥撤销 | 否 |
| `E_REPLAY` | 2007 | 重放/时间窗 | 否 |
| `E_CLOCK` | 2008 | 时钟偏差过大 | 否 |
| `E_EARLY_DATA_REJECTED` | 2009 | 0-RTT 被拒 | 是（1-RTT） |
| `E_POLICY` | 3000 | topic/principal/方向不允许 | 否 |
| `E_QUOTA` | 3001 | 配额/队列满 | 否（人工） |
| `E_RATE_LIMIT` | 3002 | 限流 | 是 |
| `E_TTL_EXPIRED` | 3003 | 消息过期 | 否 |
| `E_ROLE_CONFLICT` | 3004 | role CAS 冲突 | 否 |
| `E_LEASE_EXPIRED` | 3005 | lease 过期 | 否 |
| `E_ROLE_UNKNOWN` | 3006 | role 不存在 | 否 |
| `E_ROLE_FORBIDDEN` | 3007 | 无权操作 role | 否 |
| `E_FENCE_STALE` | 3008 | 旧 epoch/fence | 否 |
| `E_NO_ROUTE` | 4000 | 无路由/peer 不在线 | 是（TTL 内） |
| `E_PEER_OFFLINE` | 4001 | 对端离线（已排队） | 是 |
| `E_DELIVERY_FAILED` | 4002 | 终态投递失败 | 否 |
| `E_DUPLICATE` | 4003 | 重复（幂等成功） | 不适用 |
| `E_LOOP` | 4004 | 路由环路 | 否 |
| `E_CANCELLED` | 4005 | 发送方取消 | 否 |
| `E_INTERNAL` | 5000 | 内部错误 | 有限 |
| `E_UNAVAILABLE` | 5001 | 暂时不可用 | 是 |
| `E_SHUTDOWN` | 5002 | 正在关闭 | 是 |

> `E_DUPLICATE` 不是错误；ack/receipt 可用 `state=duplicate` 表达，不强制发 error。

---

## 13. 版本与能力

- `v` 是协议大版本；当前 `0`。不兼容变更 → `1`；返回 `E_VERSION`。
- `version {min,max}` 握手协商；取交集；无交集 → `E_VERSION`。
- `capabilities`：`quic`、`wss`、`e2e`、`role-federation`、`relay`、`push`、`ha`、`external-sql`、`web-admin`。
- 缺失能力 → `E_UNSUPPORTED`；不允许静默降级身份/安全。
- 新增可选字段：放 `ext`（签名）或非签名 meta；未知顶层字段忽略但不可用于授权。
- 行为变更必须同时更新 conformance 向量；三实现锁步（ADR-002）。

---

## 14. 安全考虑（规范级）

1. 验签前不得信任任何 `from/to/topic/headers`；验签后才能路由/投递。
2. 证书 subject 必须与 `from` 一致；`key_id` 必须一致；算法只允许 Ed25519。
3. 时间窗/重放/去重三层；0-RTT 仅幂等；role/key 变更禁 0-RTT。
4. 不泄露 realm 是否存在：认证失败统一外观，审计区分。
5. 错误详情脱敏；不返回密钥/正文/路径；不提供签名 oracle。
6. 大小/深度/批次上限；JSON 解析防深度/重复键/NaN；地址严格语法。
7. TLS 1.3；禁用弱套件；证书/RIK 不匹配不降级。
8. 审计记录连接/peer/msg 状态/错误码；不记正文/密钥。
9. 迁移期 legacy 消息不冒充 native；不跨 realm。
10. 任何“管理员/调试”后门必须本地、显式、审计；不默认开启。

---

## 15. 示例（非真实签名）

### 15.1 最小 envelope

```json
{
  "v": 0,
  "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "issued_at": "2026-12-11T04:00:00.000Z",
  "expires_at": "2026-12-18T04:00:00.000Z",
  "from": { "realm": "win-a", "kind": "session", "id": "session-3f2a", "key_id": "sak-3f2a" },
  "to": { "realm": "wsl-b", "kind": "role", "id": "ops" },
  "topic": "task",
  "body": "anchor: docs/plan/x.md; commit abc1234",
  "body_type": "text/plain",
  "reply_to": null,
  "expect": "ack",
  "seq": 1,
  "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
  "headers": { "classification": "internal" },
  "ext": {},
  "sig": { "alg": "Ed25519", "key_id": "sak-3f2a", "value": "<base64url>" },
  "cert": { "sak_cert": "<base64url>", "rik_fingerprint": "SHA256:<hex>" }
}
```

### 15.2 Ack

```json
{ "type": "ack", "v": 0, "payload": { "ack_for": "0193f1a2-...", "state": "accepted", "code": null, "at": "2026-12-11T04:00:02.000Z", "by": { "realm": "wsl-b", "broker": "broker-wsl-b" } } }
```

### 15.3 Receipt

```json
{ "type": "envelope", "v": 0, "payload": { "v": 0, "id": "0193f1a2-...", "topic": "receipt", "headers": { "receipt_for": "0193f1a2-...", "receipt_state": "consumed" }, "...": "..." } }
```

---

## 16. 测试向量（P1 生成）

必须入仓的向量：

- canonical JCS：字段顺序/Unicode/数字/转义；
- 签名：正确/篡改/换 key/证书 subject 不符/过期/撤销；
- 地址：合法/非法/`..`/大小写/NFC/超长/控制字符；
- 去重：重复/并发/崩溃/0-RTT；
- 握手：版本/能力/ALPN/证书/RIK 不匹配；
- 错误码：每个码的触发条件/retryable；
- federation：peer record/allowlist/revoke/loop；
- role：claim/renew/release/transfer/CAS 冲突/fence；
- 大小边界：64KiB/256KiB/1MiB（lab）；
- 时钟：±5min/跳变/过期。

> P1 用语言中立 harness 生成/验证；向量是发布门禁的一部分（ADR-002）。

---

## 17. 开放问题

| # | 问题 | 推荐 |
|---|---|---|
| Q1 | Receipt 用独立 envelope 还是专用 frame | 独立 envelope（可路由/离线/签名）；frame 仅本地优化 |
| Q2 | Ack 是否签名 | 不签（TLS 通道）；跨 relay 可加传输证明 |
| Q3 | `cert` 每次携带还是按 key_id 引用 | 首次必须携带/可验证；之后可引用缓存 + `key.query` |
| Q4 | 1MB 消息是否进 v0 | lab profile；生产 64KiB（D17） |
| Q5 | Relay 是否允许修改 meta | 只允许附加 trace/transport；不改签名部分 |
| Q6 | 跨 realm role grant 的确认流程 | 双方 RIK 签 + 人工确认；默认无 |
| Q7 | 移动端 receipt 签名密钥 | 设备 SAK；离线可排队，恢复后签名发送 |

---

## 18. 参考

- 主设计 `docs/计划/DSH-Mail-Fabric-v2-P0-设计-20261211.md` §8–§11。
- ADR-003（传输）、ADR-004（身份）、ADR-005（role）、ADR-006（投递）。
- RFC 2119、RFC 8032、RFC 8446、RFC 9000、RFC 6455、RFC 8785、RFC 9562。
