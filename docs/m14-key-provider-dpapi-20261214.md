# RIK M1.4 首切片：key-provider 抽象 + Windows DPAPI（2026-12-14）

Status: **Node `IMPLEMENTED`（本切片）；Rust / Go `IMPLEMENTED`（后续 parity 切片，
见 [`m14-key-provider-dpapi-parity-20261215.md`](./m14-key-provider-dpapi-parity-20261215.md)）。**
Base `mail-fabric` `2566dbe`；worktree `..\mail-fabric-m14-dpapi`，分支
`feat/m14-key-provider-dpapi`；WIP `3296135`，fix `301717b`；**不 push**。
`spec/`、`mf/1.0.0`、wire、DSH/mailbox/生产状态零 diff；未碰 WSL/3090；未生成或打印私钥。

上游：[`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md) §O8、
[`rik-issuer-import-20261214.md`](./rik-issuer-import-20261214.md) §7、
[`rik-revoke-rotation-20261214.md`](./rik-revoke-rotation-20261214.md) §8。

## 0. 结论

- 在 RIK seed 读取前增加 **key-provider** 抽象，只回答“seed 文件字节从哪里来”：
  - `plaintext`（默认）：沿用原有显式 seed 文件读取、64 hex / 43 base64url 解码与
    错误码，现有命令零改动保持兼容。
  - `dpapi`：读取 Windows DPAPI **CurrentUser** blob，解密后仍按同一 seed 编码解析。
- CLI 新增显式 provider flag（不传 = `plaintext`）：
  `grant-sign`/`revoke-sign` 用 `--rik-key-provider`；`rotate` 用
  `--old-key-provider` / `--new-key-provider`；`rollback` 用
  `--key-provider` / `--to-key-provider`。轮换支持明文旧 key + DPAPI 新 key 的
  迁移组合，反向回滚同理。
- DPAPI 解密在 `pwsh`（优先）或 `powershell.exe` 子进程中完成：**blob 走 stdin，
  明文 seed 以 base64 只回 stdout**；blob、seed 均不进入进程参数、环境变量或
  命令行。子进程 stderr 一律丢弃，错误只返回固定 reason，不带明文/诊断片段。
- 任何失败 fail-closed：不支持平台、helper 缺失、超时、blob 缺失/过大/头
  非法/密文损坏/截断/异 master-key、解密结果不是合法 seed，都在构造私钥前抛错，
  不写 bundle、不写 keyring、不返回 key。
- 解密后的临时 Buffer 在 `loadRikKey` 内用完即 `fill(0)`；PKCS#8 DER 也在
  `createPrivateKey` 后清零。Node/OpenSSL 内部的 `KeyObject` 无法清零，属已知
  边界（见 §4）。
- 测试：新增 16/16 pass；全量 `npm test` 350 tests、349 pass、0 fail、1 skip
  （既有 Unix socket 平台跳过）。DPAPI round-trip 与 CLI 同字节 parity 均以真实
  Windows DPAPI 执行。

## 1. key-provider 抽象

### 1.1 接口与选择

`packages/core/impl/node/src/rik/key-provider.mjs`：

```text
normalizeKeyProvider(value) -> "plaintext" | "dpapi"     (undefined/null/"" => plaintext)
readSeedBytes(file, provider) -> Buffer                   (raw seed-file bytes)
loadRikKey(file, keyId, provider)                         (issuer.mjs, unchanged shape)
```

- 只有 `plaintext` / `dpapi` 两个值；其他值
  `E_PROTO/rik_key_provider_invalid`，不读文件。
- provider 只改变“字节来源”。seed 编码、key-id 1..=128 校验、PKCS#8 前缀与
  Ed25519 公钥推导均为共享代码，避免两条读取路径的语义漂移。
- 现有 `loadRikKey(file, keyId)` 两参调用行为不变（默认 `plaintext`）。

### 1.2 DPAPI（CurrentUser）调用

```text
Node ── blob bytes ──stdin──> PowerShell helper
                                Add-Type System.Security（5.1 兼容）
                                ProtectedData.Unprotect(blob, null, CurrentUser)
Node <── base64(seed text) ──stdout── helper
```

- helper 选择：`pwsh` → 回退 `powershell.exe`；探测一次后按进程缓存。非 Windows
  直接 `rik_dpapi_unsupported`，不尝试任何替代解密。
- 脚本是模块内**常量**，通过 `-EncodedCommand` 传入；调用方不能把数据插进脚本。
- blob 在 Node 侧先做结构预检：`01000000` 版本 + DPAPI provider GUID
  `d08c9ddf0115d1118c7a00c04fc297eb`；blob 上限 16384 B，明文上限 4096 B。
- 子进程 `-NoProfile -NonInteractive`、`windowsHide`、30 s 超时、1 MiB 输出上限；
  只看 `status === 0` 与 stdout，stderr 不进入错误或日志。
- 解密结果必须是 1..4096 B 的 base64；否则
  `rik_dpapi_unprotect_failed`，不解析 key。
- 未使用 `LocalMachine` scope、未使用 optional entropy、未实现服务账户/cert
  store 分支；本切片只承诺 CurrentUser。

### 1.3 失败码

| reason | code | 触发点 | 输出 |
|---|---|---|---|
| `rik_key_provider_invalid` | `E_PROTO` | provider 不在白名单 | 无 |
| `rik_key_unreadable` / `rik_key_too_large` / `rik_key_invalid` / `rik_key_id_invalid` | `E_PROTO` | plaintext 读取/解码/key-id（原语义不变） | 无 key |
| `rik_dpapi_unreadable` | `E_PROTO` | blob 文件缺失/不可读 | 无 |
| `rik_dpapi_too_large` | `E_PROTO` | blob > 16384 B | 无 |
| `rik_dpapi_blob_invalid` | `E_PROTO` | 版本/provider 头不符 | 无 |
| `rik_dpapi_helper_failed` | `E_PROTO` | helper 无法启动/超时/输出非 base64 | 无 |
| `rik_dpapi_unprotect_failed` | `E_PROTO` | DPAPI 拒绝解密（含损坏、截断、异 master-key） | 无 |
| `rik_dpapi_unsupported` | `E_PROTO` | 非 Windows 环境选择 dpapi | 无 |
| `rik_key_invalid` | `E_PROTO` | 解密成功但内容不是合法 seed | 无 |

所有错误 message 只含固定描述；不含 blob、明文、子进程 stdout/stderr、seed
hex/base64。CLI 仍输出一行 JSON（`{ok:false,error:{code,reason,message}}`），
exit 2；`--dry-run`/正常路径退出码不变。

## 2. CLI

```text
grant-sign|revoke-sign ... --rik-key <seed-or-blob> --rik-key-id <id>
                           [--rik-key-provider plaintext|dpapi]
rotate ... --old-key <seed-or-blob> --old-key-id <id> [--old-key-provider ...]
           --new-key <seed-or-blob> --new-key-id <id> [--new-key-provider ...]
rollback ... --key <seed-or-blob> --key-id <id> [--key-provider ...]
             --to-key <seed-or-blob> --to-key-id <id> [--to-key-provider ...]
```

- 不传 provider 时行为与 M1.3 完全一致；未知 flag/缺值仍是 usage error（exit 3）。
- seed 路径的 bundle 输出、keyring 输出、JSON 字段与 exit code 均未改动。
- 只读：本切片没有 `protect`/`keygen` 命令。`dpapiProtectBytes` 仅作为
  test/provisioning helper 导出，CLI 不可达；它不生成密钥、不打印明文。

## 3. 测试与证据

执行（2026-12-14 06:49 +08:00，worktree 内）：

```powershell
node --test packages/core/impl/node/test/rik-key-provider.test.mjs
npm test
npm run verify:freeze
npm run lint:spec
npm run boundary:check
npm run hygiene:check   # 见 §3.3，base 既有失败
```

### 3.1 新增 `rik-key-provider.test.mjs`（16/16 pass，约 18.5 s）

| 类别 | 用例 |
|---|---|
| 兼容 | 默认/null/空 provider = plaintext；显式 plaintext 公钥与基线一致；缺失/坏 seed/超长 seed 各自原错误码 |
| DPAPI round-trip | CurrentUser protect → provider 读取 → 公钥与明文路径一致；两 blob 推导同一 key 且可 Ed25519 签名/验签 |
| fail-closed | 缺失 blob、>16384 B、坏 provider 头、密文篡改、截断、异 master-key（模拟错用户）、解密后非 seed |
| 不泄漏 | 损坏 blob 的异常对象序列化、CLI 失败 stdout/stderr 均不含解密 seed |
| CLI | DPAPI 与 plaintext `grant-sign` 输出 **bundle 字节相同 / sha256 相同**；缺失/损坏 blob 不写 bundle；未知 provider 拒绝；DPAPI 轮换失败不写 keyring |
| 迁移 | `rotate` 明文旧 key → DPAPI 新 key；`rollback` DPAPI → 明文，keyring active key 正确 |

### 3.2 回归

- 既有 RIK 6 套（bundle parity、import、issuer、wire、revoke/rotation、enforce-revoke）
  `78/78 pass`。
- 全量 `npm test`：`350 tests, 349 pass, 0 fail, 1 skip`；skip 为既有
  `unix socket server ...`（Windows 平台跳过），非本切片新增。
- `npm run verify:freeze` PASS（20 artifacts，manifest
  `2ee04aec…`）；`npm run lint:spec` PASS（135/135）；
  `npm run boundary:check` PASS（6/6 exemptions，无新增禁止引用）。

### 3.3 环境与“错用户”口径

- Windows 10 企业版 LTSC 19044；Node `v24.14.0`；`pwsh 7.6.11` 与
  Windows PowerShell `5.1.19041.7940` 均验证可用。
- 测试进程身份为 `nt authority\system`（本会话宿主），DPAPI 作用域仍是
  CurrentUser（即 SYSTEM 自身的用户 profile）。
- **真第二个 Windows profile 在本机不可用**，不能真实执行“用户 A 加密、用户 B
  解密”。因此“错用户”用例改写合法 blob 的 master-key GUID（offset 24..40），
  让 DPAPI 解析到当前用户不可读的 master key；失败路径与跨用户一致，均
  `rik_dpapi_unprotect_failed`。这是**模拟**，不是跨用户实测；文档与测试注释
  均明确标注，不冒充。
- `npm run hygiene:check --fail-on-paths` 在 base `2566dbe` 即失败：
  `docs/m52b-cold-standby-drill-20261214.md:63,64,118` 使用用户 profile 环境变量
  路径（3 findings）。本切片未改该文件；为避免夹带无关改动，未在此分支修复，
  记录为 base 既有失败。

## 4. 边界与未做

- 本首切片仅 Node `mf-rik`；Rust `mf-rik` 与 Go key-provider seam 的 DPAPI parity
  已在后续切片补齐（见
  [`m14-key-provider-dpapi-parity-20261215.md`](./m14-key-provider-dpapi-parity-20261215.md)），
  不再作为未做项。
- 不做 key 生成、不做明文→DPAPI 的正式 provisioning CLI、不强制 seed 文件权限、
  不接 KMS/HSM/cert store、不做 `LocalMachine`/服务账户、不做 entropy。
- 不把 DPAPI 解密结果写入日志、审计、证据或 bundle 之外的任何文件；不新增
  状态文件。bundle/keyring 输出格式不变。
- 不改 `spec/`、`mf/1.0.0`、transport wire、DSH、mailbox、生产目录；不碰
  WSL/3090；不 push。
- 已知残余：Node/OpenSSL `KeyObject` 无法显式清零；PowerShell 子进程内明文
  Buffer 生命周期由运行时管理。二者都是“内存中短暂存在”，不落盘、不进日志。

## 5. 验证与回滚

验证：

```powershell
cd ..\mail-fabric-m14-dpapi
npm run rik:key-provider-test
npm test
git diff --stat 2566dbe..HEAD   # 应只含 Node RIK key-provider/CLI/test/docs/package
```

回滚：分支与 worktree 均为本地、未 push；`git checkout 2566dbe -- .` 或直接
删除 worktree 即可回到基线。测试只使用系统临时目录；无生产状态写入，无需数据
回滚。

## 6. 引用

- [`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md) §O8（issuer 私钥
  形态：seed 文件 + KMS/DPAPI 单列）
- [`rik-issuer-import-20261214.md`](./rik-issuer-import-20261214.md) §7（seed 仍为
  显式文件、无 KMS/DPAPI）
- [`rik-revoke-rotation-20261214.md`](./rik-revoke-rotation-20261214.md) §8
- [`ADR-004-身份与信封签名-20261211.md`](./v2-p0/ADR/ADR-004-身份与信封签名-20261211.md)
  （Windows 用户级进程用 DPAPI 的托管方向）
