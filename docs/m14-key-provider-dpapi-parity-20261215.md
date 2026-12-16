# RIK M1.4 后续切片：Rust / Go DPAPI parity（2026-12-15）

Status: **Rust `IMPLEMENTED`；Go `IMPLEMENTED`（key-provider seam，Go 尚无 RIK issuer CLI）；
Node 保持不变。**
Base `mail-fabric` `a301b81`；worktree `..\mail-fabric-m14-dpapi-rust-go`，分支
`feat/m14-key-provider-dpapi-rust-go`；**不 push**。
`spec/`、`mf/1.0.0`、wire、DSH/mailbox、生产状态零 diff；未碰 WSL/3090；未生成或打印私钥。
上游：[`m14-key-provider-dpapi-20261214.md`](./m14-key-provider-dpapi-20261214.md)（Node 首切片）。

## 0. 结论

- **Rust `mf-rik`**：新增 `rik_cli/key_provider.rs`，与 Node 同语义的 `plaintext`（默认）
  和 Windows DPAPI **CurrentUser** 读取路径；`grant-export` / `revoke-export` /
  `grant-sign` / `revoke-sign` 支持 `--rik-key-provider plaintext|dpapi`；两参
  `load_rik_key` 行为不变。DPAPI 与 plaintext 输出的 bundle 字节与 committed Node
  fixture 相同。
- **Go `internal/rik`**：新增 key-provider seam：`NormalizeKeyProvider`、
  `ReadSeedBytes`、`LoadRikKey`、`DPAPIUnprotectBytes` / `DPAPIProtectBytes`
  与 `RikKey.Destroy`；错误码/reason、seed 编码、key-id 校验与 Node 一致。Go base
  没有 RIK issuer 命令/`mf-rik` CLI（本轮未造伪 CLI），因此 Go 的 parity 落在
  provider/API 层，供后续 Go signer 直接调用 `LoadRikKey(file, keyId, provider)`。
- **真实 Windows DPAPI**：Node protect 的 CurrentUser blob 同时被 Node、Rust CLI 和
  Go `LoadRikKey` 读取；Rust/Go 也各自执行真实 CurrentUser protect/unprotect
  round-trip。损坏/截断/异 master-key/非 seed 均 fail-closed，不写 bundle/keyring。
- **密钥边界**：helper 脚本为常量；blob/明文只走 stdin/stdout base64，绝不进入进程
  参数、环境变量或命令行；stderr 丢弃；错误 message 不含 blob/seed。临时明文 Buffer
  按实现清零（见 §2）；Rust `SigningKey`/Node `KeyObject` 这类 live key 对象仍无
  显式清零 API，属已知边界。
- **测试全量**：Node `369 tests / 368 pass / 0 fail / 1 skip`；Rust `188 passed /
  0 failed`；Go `go test ./...` 全包通过（`internal/rik` 8/8）；Node↔Rust↔Go
  DPAPI parity script `12/12 PASS`；freeze/lint/boundary/hygiene 全绿（见 §3）。

## 1. 实现与接线

### 1.1 Rust

| 项 | 位置 |
|---|---|
| key-provider + DPAPI helper | `packages/core/impl/rust/src/rik_cli/key_provider.rs` |
| seed 解码 / 清零 / `load_rik_key_with_provider` | `packages/core/impl/rust/src/rik_cli/key.rs` |
| CLI flags 与 usage | `packages/core/impl/rust/src/rik_cli/mod.rs` |
| 测试 | `packages/core/impl/rust/tests/rik_key_provider.rs`（9 项） |
| 跨实现 parity | `packages/core/impl/rust/tests/rik-key-provider-parity.mjs` |

- provider 归一化：缺省 / 空串 / `plaintext` → plaintext；`dpapi` → dpapi；其他值在
  读文件前返回 `E_PROTO/rik_key_provider_invalid`，不读文件、不写输出。
- 明文路径保留原有读取/大小/编码/key-id 错误；无效 UTF-8 仍返回既有 Rust
  `E_PROTO/rik_key_invalid`（reason 与 Node 一致，message 保持 Rust 既有文案）。
- DPAPI path：`pwsh` 优先、`powershell.exe` 回退；探针 10s、helper 30s、输出上限
  1 MiB；helper 启动/超时/输出超限 → `rik_dpapi_helper_failed`；非零退出/非法
  base64 → `rik_dpapi_unprotect_failed`；解密结果 >4096 B → `rik_key_too_large`；
  非 Windows/无 helper → `rik_dpapi_unsupported`。
- 每次 helper 读取后清零 base64 stdout；写入线程的输入副本、解码后的 seed、
  base64 解码缓冲均以 volatile 写清零；`SigningKey` 构造后清零本地 seed 数组。
  `RikKey` 内的 `SigningKey` 无零化 API，未伪称已清零。

### 1.2 Go

| 项 | 位置 |
|---|---|
| key-provider / DPAPI / seed / key | `packages/core/impl/go/internal/rik/keyprovider.go` |
| Windows 隐藏窗口 + `CREATE_NO_WINDOW` | `keyprovider_windows.go` |
| 非 Windows 空实现 | `keyprovider_other.go` |
| 单元 + 真实 DPAPI 测试 | `keyprovider_test.go`（8 项） |
| Node blob 互操作（显式 tag） | `keyprovider_interop_test.go` |

- `NormalizeKeyProvider` 与 Node 相同（空串 = `plaintext`）；`ReadSeedBytes` /
  `LoadRikKey` 支持相同错误 reason 与 seed 编码（64 hex / 43 base64url）。
- helper 同样固定脚本、stdin blob/base64 stdout、stderr 丢弃、30s/10s/1MiB 限额；
  helper 参数只含固定 flag 与常量脚本的 UTF-16LE base64，测试注入 fake executor 断言
  blob 只走 stdin 且 argv 不含 blob/seed。
- 临时 raw seed、解码 seed、base64 缓冲、helper stdout 均 `zeroBytes`；`RikKey.Destroy`
  清零 Ed25519 私钥字节（调用方仍须在结束后显式调用）。`DPAPIProtectBytes` 仅为
  test/provisioning helper，CLI 不可达。

### 1.3 错误映射（Rust/Go 与 Node 同 reason）

| reason | code | 触发 |
|---|---|---|
| `rik_key_provider_invalid` | `E_PROTO` | provider 不在白名单 |
| `rik_key_unreadable` / `rik_key_too_large` / `rik_key_invalid` / `rik_key_id_invalid` | `E_PROTO` | plaintext 读取/解码/key-id |
| `rik_dpapi_unreadable` | `E_PROTO` | DPAPI blob 文件缺失/不可读 |
| `rik_dpapi_too_large` | `E_PROTO` | blob > 16384 B |
| `rik_dpapi_blob_invalid` | `E_PROTO` | blob < 64 B、版本/provider 头不符 |
| `rik_dpapi_helper_failed` | `E_PROTO` | helper 启动失败/超时/输出超限/非法输出 |
| `rik_dpapi_unprotect_failed` | `E_PROTO` | 当前用户 DPAPI 拒绝解密（损坏/截断/异 master-key） |
| `rik_dpapi_unsupported` | `E_PROTO` | 非 Windows 或无 PowerShell helper |
| `rik_key_invalid` | `E_PROTO` | 解密成功但不是合法 seed |

Rust CLI 仍输出单行 JSON，领域拒绝 exit 2、usage exit 3；--dry-run 与 bundle/keyring
格式未变。

## 2. 明文清零与 no-secret-on-argv

- 不把 seed 或 blob 作为参数传给 PowerShell：脚本经 `-EncodedCommand` 传常量，
  blob/明文只走子进程 stdin，明文 seed 只以 base64 回 stdout；子进程 stderr 置空，
  错误只返回固定 reason/message。
- CLI argv 只有 seed/blob **路径**与 provider 名；没有把 seed 内容放进 flag/env 的入口。
- Rust 临时缓冲：文件 raw、解码 seed、base64 解码 Vec、helper 输入副本、helper
  stdout 均清零后丢弃。
- Go 临时缓冲：raw、解码 seed、base64 解码缓冲、helper stdout 均清零；私钥对象由
  `RikKey.Destroy()` 显式清零。
- 已知残余：PowerShell 进程内部明文生命周期由 .NET 运行时管理；live `SigningKey` /
  Node `KeyObject` 不能显式清零；调用方若复制 Go 私钥切片也无法由库清零。上述路径
  不落盘、不进日志/证据。

## 3. 测试与证据

执行环境：Windows 10 企业版 LTSC 19044；Node `v24.14.0`；Rust/Cargo `1.99.1`；
Go `1.27.5 windows/amd64`；测试进程身份为 `nt authority\system`，DPAPI 作用域为
CurrentUser（SYSTEM 自身 profile）。与 Node 首切片相同：本机无第二个 Windows
profile，因此“异用户”用例以改写合法 blob 的 master-key GUID（offset 24..40）模拟
DPAPI 解析到当前用户不可读的 master key，**是模拟，不是跨用户实测**。

| Gate | 结果 |
|---|---|
| `npm test` | `369 tests, 368 pass, 0 fail, 1 skip`（既有 Unix socket Windows 平台跳过），exit 0 |
| `cargo test --locked` | `188 passed, 0 failed`（123 lib + 65 integration，含 `rik_key_provider` 9/9） |
| `go test ./...` | 全包 pass（`internal/rik` 8/8；含真实 Windows DPAPI round-trip/fail-closed） |
| `npm run rik:key-provider-rust-test` | 9 passed |
| `npm run rik:key-provider-go-test` | `internal/rik` 8 passed |
| `npm run rik:key-provider-parity` | `12/12 PASS`：Node plaintext/DPAPI bundle == Rust DPAPI bundle == committed fixture；Go 读取 Node DPAPI blob 公钥一致 |
| `npm run verify:freeze` | PASS，20 artifacts，manifest `2ee04aec…851f0` |
| `npm run lint:spec` | PASS，135/135 |
| `npm run boundary:check` | PASS，6/6 exemptions |
| `npm run hygiene:check` | PASS，0 credential/sensitive/private-path findings |
| `cargo build --release --locked` | 0 errors |
| `go build ./...` | 0 errors |

新增测试覆盖：

- Rust：provider 归一化/plaintext 兼容；缺失/坏 seed/超长/key-id/未知 provider；
  blob 预检与 protect 输入校验；真实 CurrentUser round-trip 同公钥、Ed25519 签名
  验证、两 blob 确定性；损坏/截断/异 master-key/非 seed fail-closed 且无 seed 泄漏；
  CLI grant-sign/revoke-sign/export DPAPI 输出与 Node fixture 字节一致；失败不写
  bundle；未知 provider 拒绝。
- Go：同 provider/plaintext 错误矩阵；blob 预检/protect 校验；helper argv 常量与
  blob 仅 stdin 断言；真实 CurrentUser round-trip/签名验证/两 blob；损坏/截断/异
  master-key/非 seed fail-closed；`Destroy` 清零；Node blob 互操作（tag 显式启用）。
- 跨实现：Node 真实 DPAPI protect fixture seed → Node/Rust 签名 bundle 字节与 sha256
  一致 → Go `LoadRikKey` 派生公钥与明文 seed 一致；输出无 seed 文本。

证据（仓外）：`~/.dsh/obs-local/evidence/m14-dpapi-rust-go-20261215/`
（`anchors.txt`、`node-test.txt`、`rust-test.txt`、`go-test.txt`、
`go-rik-test.txt`、`rust-key-provider-test.txt`、`go-key-provider-test.txt`、
`parity.txt`、`gates.txt`、`builds.txt`、`diff-stat.txt`）。

## 4. 边界与未做

- 不改 `spec/`、`mf/1.0.0`、wire、DSH、mailbox、生产目录；不碰 WSL/3090；不 push。
- 不做 key 生成、不做明文→DPAPI 正式 provisioning CLI、不做 `LocalMachine`/服务
  账户/cert store/entropy、不强制 seed 文件权限；不新增状态/审计文件。
- Go 当前不新增 RIK issuer/sign CLI，也没有由此引入网络/transport 行为；它只提供
  key-provider seam 与测试，未来 Go signer 复用同一 `LoadRikKey`。
- Node 首切片代码零改动；仅新增 Rust/Go 实现与文档/测试接线。
- 已存在边界同 Node：live key 对象与 PowerShell 进程内明文不能被库完全零化。

## 5. 验证与回滚

验证：

```powershell
cd ..\mail-fabric-m14-dpapi-rust-go
npm run rik:key-provider-rust-test
npm run rik:key-provider-go-test
npm run rik:key-provider-parity
cargo test --manifest-path packages/core/impl/rust/Cargo.toml --locked
go test -C packages/core/impl/go ./...
npm test
npm run verify:freeze
npm run lint:spec
npm run boundary:check
```

回滚：分支/worktree 本地且未 push；`git checkout a301b81 -- .` 或直接移除 worktree
（删除 worktree 前保留证据目录）；测试只用系统临时目录，不写生产状态，无需数据回滚。

## 6. 引用

- [`m14-key-provider-dpapi-20261214.md`](./m14-key-provider-dpapi-20261214.md)
- [`rik-issuer-import-20261214.md`](./rik-issuer-import-20261214.md) §7
- [`rik-revoke-rotation-20261214.md`](./rik-revoke-rotation-20261214.md) §8
- [`rik-wire-design-20261213.md`](./rik-wire-design-20261213.md) §O8
- [`ADR-004-身份与信封签名-20261211.md`](./v2-p0/ADR/ADR-004-身份与信封签名-20261211.md)
