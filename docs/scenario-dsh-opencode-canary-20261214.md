# 场景定义：DSH ↔ OpenCode 跨 runtime 派单/回执（dry-run PoC）

- 状态：草案（未验证、未推送）
- 基线：mail-fabric `master` @ `e32479a`（本文档在此基础上新增，不改代码）
- 关联：`dsh-mail-fabric-bridge/docs/canary-body-20261214.md`（bridge canary 首段）
- 日期：2026-12-14

## 1. 目的与边界

把「DSH 会话派任务给 OpenCode、OpenCode 执行并以提交作为回执」这一当前靠人工 CLI 的协作，建模成 Mail-Fabric 的**一条正式场景**，并给出**只做 dry-run 计划**的最小验证步骤。

本文档**不**包含、本阶段也**不做**：

- 不发送任何 envelope（`dryRun` 保持 `true`，bridge P0 也拒绝 `false`）
- 不实现 inbound（Q3/Q4：仍为 `NOT_IMPLEMENTED`）
- 不读生产 mailbox、不写 mailbox、不改 `dsh-session-mail` 的生产语义
- 不重启 3080（Windows 宿主）与 3081（`dsh-wsl-web.service`）；只读 3090，验证阶段最多只重建/重启 3090
- 不 npm publish、不 push 本仓

## 2. 术语与角色

| Mail-Fabric 概念 | 本场景取值 |
|---|---|
| realm | 一台机器 / 一个 DSH home（Q1 已定：一个实例 = 一个 realm） |
| principal | DSH 侧：主库统筹会话；OpenCode 侧：固定项目 agent |
| role（DSH 内部） | `main`（主库）、`harness`（本仓）——沿用 `.session-mailbox` 既有 identities |
| role（OpenCode 侧，本场景新增） | `opencode-crossplat`（示例名，可按项目派生） |
| roleBindings | `{ role: "opencode-crossplat", sessionId: "<OpenCode 固定会话 id>" }` |
| canaryRole | 只镜像一个角色的 observer 事实；本场景取 `opencode-crossplat` |

约定：OpenCode 侧「固定会话」由 CLI 的 `-s <sessionID>` / `-c` 复用一条会话实现（等价于一个长期 principal 的收件箱），会话 id 必须在 bridge 的 `roleBindings` 里登记，幂等键沿用 envelope `id`。

## 3. 场景定义

**S1 任务派发（dry-run）**

DSH 侧产生一条"任务卡"事实：`role=opencode-crossplat`、`phase=append`、`body=<任务正文>`（≤64 KiB，纯文本）。该事实经 `dsh-session-mail` 的只读 observer 发布，bridge 的 `observer-consumer` 消费后生成计划：

```
plan = { sendable: true, content: { available: true, body, bytes }, source: <不含 body> }
```

本阶段**只生成计划**，不调用 `transport.send`；`sendable=true` 的含义是"下游适配器具备完整内容"，不代表已发送。

**S2 执行与回执锚点（无 mailbox 参与）**

OpenCode 在同一会话中执行任务（读文件/写文档/提交），回执以 **git commit（sha + 变更文件清单）** 作为权威锚点。DSH 侧以读取该 commit 作为回执消费方式；**不**经由 Mail-Fabric 回传。

**S3（后续 P1，本文档不验证）**

- send 真正落地：新增 `opencode-cli` transport adapter（`envelope.body` → `opencode run --dir <repo> -s <sessionId> "<body>"`）
- inbound：OpenCode 侧回执封装为 envelope 反向回到 DSH（补齐 `NOT_IMPLEMENTED`）
- 幂等/去重：envelope `id` + `seq` 落 bridge 的 dedupe journal（`stateDir`）

## 4. 数据链路与字段

```
dsh-session-mail (observer.mjs, observer=true, observerBodyRoles=[role])
  └─ append(role, body)  ──►  sessionMailObserver 服务（只读订阅）
        └─ bridge/observer-consumer.mjs  ──► plan { sendable, content.body, source(无 body) }
              └─ transports/mock.mjs（本阶段唯一 transport；send 永不被调用）
```

关键约束（来自代码）：

- `observer` 开关默认 `false`；`observerBodyRoles` 默认 `[]`（默认不带 body）
- body 只能挂在 `append` 且 role 命中白名单；`claim`/`deliver` 永远无 body
- 超过 64 KiB body → `E_BODY_TOO_LARGE`
- `source` 会被重建且**不含** body（只有 `content.body` 一份）
- bridge `enabled=true` 时必须给 `canaryRole`；`stateDir` 必须是绝对路径且在插件仓之外
- `dryRun=false` 在 P0 构造时被拒绝

## 5. 前置条件与当前缺口（基于 2026-12-14 只读实测）

| 编号 | 缺口 | 实测证据 | 影响 |
|---|---|---|---|
| G1 | 3090 容器内 `dsh-session-mail` 为旧版：无 `observer.mjs`，`index.mjs` 中 `observerBodyRoles` 出现 0 次 | `docker exec dsh-web grep -c observer /opt/plugins/dsh-session-mail/index.mjs` = 0 | 即使配置 `observer: true` 也不会产生带 body 的事实 |
| G2 | 3090 容器内无 bridge 插件 | `/opt/plugins` 仅 8 个包，无 `dsh-mail-fabric-bridge` | 无消费者 |
| G3 | 容器 profile 的 `cordis.patch.yml` 无 `observer` 键 | `grep -nE "observer" profile/cordis.patch.yml` 无命中 | observer 默认关 |
| G4 | `dryRun` 在 P0 被强制 `true` | `config.mjs` 中 `dryRun=false` 抛错 | 不能真发（本场景不需要） |
| G5 | inbound `NOT_IMPLEMENTED` | bridge README / 代码注释 | 回执只能走 git 锚点 |
| G6 | 容器看不到 `<repos>\dsh-custom-plugins` | 容器 `/mnt` 仅 `host-credentials.yaml` | 插件须经构建上下文烘进镜像，或额外挂载 |

补充实测事实（3090 = dsh-docker，与 3080/3081 无关）：

- 容器 `dsh-web`，镜像 `dsh-web:0.2.2-rc.5`，`0.0.0.0:3090 -> 3080`，`restart=unless-stopped`
- `DSH_HOME=<DSH_HOME>`，profile=`<DSH_HOME>/profiles/web`，插件=`/opt/plugins`
- 启动链路：计划任务 `dsh-docker-start` → `start-dsh-docker.sh`（CIFS 挂载 + 复制 compose/profile + `docker compose up -d --force-recreate`）
- 会话树经 SMB 与 3080 共用同一份（`dshhome/sessions`）

## 6. 最小验证步骤（dry-run）

> 以下步骤**不含**真正发送。G1/G2 需要重建 3090 镜像（只影响 3090 容器）；是否现在做由主库裁定。

**Step 0 只读基线（已完成，可复跑）**

```powershell
schtasks /query /tn dsh-docker-start /v /fo list | Select-String 'Last Run Time|Last Result'
wsl -d Ubuntu -u root -- bash -lc 'docker inspect dsh-web --format "{{.Name}} {{.Config.Image}} {{.State.Health.Status}}"'
wsl -d Ubuntu -u root -- bash -lc 'docker exec dsh-web grep -cE "observer" /opt/plugins/dsh-session-mail/index.mjs'
```

判据：容器 healthy；`observer` 计数 `0`（确认旧版，缺口 G1 成立）。

**Step 1 备份 3090 镜像（可回滚前提）**

```bash
docker tag dsh-web:0.2.2-rc.5 dsh-web:0.2.2-rc.5.bak-20261214
```

**Step 2 更新构建上下文与 profile（本地文件，不 push）**

- `dsh-ops/docker/prepare-context.ps1`：插件清单加入 `dsh-mail-fabric-bridge`（`dsh-session-mail` 取仓库当前版本，含 `observer.mjs`）
- `dsh-ops/docker/profile/package.json`：添加 `"@fleetingold/dsh-mail-fabric-bridge": "file:/opt/plugins/dsh-mail-fabric-bridge"`
- `dsh-ops/docker/profile/cordis.patch.yml`：
  - `session-mail` 行加 `observer: true`、`observerBodyRoles: ['opencode-crossplat']`
  - 新增 `insert` 行：`id: mail-fabric-bridge`、`name: '@fleetingold/dsh-mail-fabric-bridge'`、
    `config: { enabled: true, canaryRole: opencode-crossplat, stateDir: <DSH_HOME>/canary-bridge }`

**Step 3 生成 `context.tgz` 并重建（仅 3090）**

```powershell
powershell -File <dsh-ops>\docker\prepare-context.ps1
wsl -d Ubuntu -- bash -lc 'tar -czf <DSH_HOME_HOST>/context.tgz -C <dsh-ops>/docker/context .'
wsl -d Ubuntu -- bash <dsh-ops>/docker/build-in-wsl.sh
```

**Step 4 装配验证（不下发任何 send）**

```bash
docker exec dsh-web sh -lc 'ls <DSH_HOME>/profiles/web/node_modules/@fleetingold | grep mail-fabric'
docker logs --tail 80 dsh-web 2>&1 | grep -Ei 'mail-fabric|observer|E_'
```

判据：bridge 已安装；日志无 `E_CONFIG_*`；bridge 处于"等待 `sessionMailObserver`"的 pending 状态（observer 未起时不报错）。

**Step 5 产生一条带 body 的 append 事实**

在 OpenCode 固定会话（`-s <sessionId>`）或 DSH 侧脚本里，构造一条 `role=opencode-crossplat`、`phase=append`、`body=<任务卡>` 的事实喂给真实 `dsh-session-mail/observer.mjs`（可参照 `dsh-mail-fabric-bridge/harness/synthetic-canary.mjs` 的合成方式），观察 bridge plan：

判据（全部满足才 PASS）：

| 判据 | 口径 | 期望 |
|---|---|---|
| plan.sendable | observer 事实带非空 body 且 role 命中 | `true` |
| content.body | 与输入 body 逐字一致 | 一致 |
| source 无 body | 检查 plan.source 序列化 | 不含 body |
| 发送次数 | mock transport `send` 调用计数 | `0` |
| stateDir | `<DSH_HOME>/canary-bridge` | 未被创建（P0 只做路径校验） |
| 反向用例 | role 不命中 / body 为空 / body 非字符串 | `sendable=false` / `E_BODY_INVALID` |

**Step 6 OpenCode 执行并落回执锚点**

同一 pinned 会话执行任务（如"刷新待补清单"），产出 git commit；DSH 侧记录 `commit sha + 变更文件清单` 作为回执。

判据：`git log --oneline -1` 的 commit 只含预期文件；工作树 clean；未 push。

## 7. 风险与回滚

| 风险 | 影响 | 处置 |
|---|---|---|
| 重建镜像覆盖 tag | 无法快速回滚 | Step 1 必须先生成 `.bak-20261214` tag |
| 重建窗口 | 3090 短时不可用 | 3080/3081 不受影响；选择低峰 |
| 会话树 SMB 共用 | 重建后重新挂载，若 3080 正写同一 session 可能短暂锁竞争 | 重建前确认 3080 无长事务；必要时缩短窗口 |
| observer 带 body | 正文进入计划对象 | 只允许隔离 role；body ≤64 KiB；不落生产 mailbox |
| 容器 maildir 是伪目录 | observer 事件来自 `/opt/dsh/<literal-windows-maildir>` | 本 PoC 接受（dry-run，不读生产）；若需真实邮件事件，改 maildir 为容器内路径另议 |
| 误碰 3080/3081 | 生产 Web 中断 | 全程只用 `dsh-web` 容器与 `dsh-docker-start` 任务 |

回滚：

```bash
docker tag dsh-web:0.2.2-rc.5.bak-20261214 dsh-web:0.2.2-rc.5
cd /root/dsh-docker && docker compose up -d --force-recreate
```

或恢复 `dsh-ops/docker` 三个文件后重建。

## 8. 后续阶段（P1，不在本文验证）

1. `dryRun` 受控放开 + 签名/幂等/日志（bridge P1）
2. 新增 `opencode-cli` transport adapter（envelope.body → `opencode run -s <sessionId>`）
3. inbound 回执（OpenCode → DSH）与去重
4. role 生命周期：会话轮换时更新 `roleBindings`

## 9. 附录：证据锚点

- bridge 入口与配置：`dsh-mail-fabric-bridge/index.mjs`（`name='mail-fabric-bridge'`、`Config` 字段、`apply` 在 `enabled=false` 时空操作）
- 观察者接线：`dsh-mail-fabric-bridge/wiring.mjs`（`OBSERVER_SERVICE_NAME='sessionMailObserver'`、`ctx.inject(['sessionMailObserver'])`）
- 配置校验：`dsh-mail-fabric-bridge/config.mjs`（`stateDir` 绝对且在仓外、`dryRun=false` 拒绝、`canaryRole` 必填）
- transport 接缝：`dsh-mail-fabric-bridge/transport.mjs`、`transports/mock.mjs`、`transports/mail-fabric-cli.mjs`
- observer 侧：`dsh-session-mail/observer.mjs`、`dsh-session-mail/index.mjs`（`observer` 默认 `false`、`observerBodyRoles` 默认 `[]`）
- canary 合成：`dsh-mail-fabric-bridge/harness/synthetic-canary.mjs`、`docs/canary-body-20261214.md`
- 3090 实测：容器 `dsh-web` / 镜像 `dsh-web:0.2.2-rc.5` / `/opt/plugins` 8 包 / `observer` 计数 0（2026-12-14 02:16–02:37 只读）
