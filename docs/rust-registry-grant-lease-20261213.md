# Rust registry/grant/lease 首切片 — 2026-12-13

Status: **WIP**（store/CLI 实现中；不接 transport enforce、不做 RIK 跨 realm、不改
`policy/1` 语义、不 push）。

Anchors:

- Base：`master` @ `446f2be`。
- Worktree：`..\mail-fabric-rust-registry`，分支 `feat/rust-registry-grant-lease`。
- 对齐对象：Node `packages/core/impl/node/src/registry.mjs` / `registry-cli.mjs`，
  Go `packages/core/impl/go/internal/registry`（master 已含 Node/Go 切片）。

## 1. 范围

- 单文件 `registry.json`（`mf-registry/1`）：role/principal/topic 绑定、
  lease/role_epoch/fence、registry_epoch、grant、tombstone、audit。
- 严格 JSON（BOM/非法 UTF-8/重复键/深度/NaN/尾随数据）、关闭键集、范围与
  不变量校验；损坏 fail-closed。
- 原子写：tmp + fsync + rename + 目录 fsync；0600/0700；失败不覆盖。
- Rust CLI：init/show/verify/role-list/role-get/lease-*/grant-*/report/maintain/audit；
  mutation `--dry-run`。
- 墓碑保留 `max(lease TTL, grant validity)+skew`，硬下限 180 天。

## 2. 不做

- transport enforce / wire grant 授权 / lease 公告；
- RIK 签名与跨 realm 真实互操作；
- 修改 `policy/1` 求值器或现有 Rust transport 语义；
- 读取 DSH、mailbox、role、credential、生产目录。

## 3. 交付（待补）

- store/CLI 实现与入口；
- Node↔Rust 固定 fixture parity（命令 JSON 深比较 + `registry.json` 字节比较）；
- 伪造/过期/revoke/epoch 负向用例；
- 验证命令、证据路径、未做项。
