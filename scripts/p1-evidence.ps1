# Historical P1 skeleton evidence (pre-freeze). For mf/1.0.0 use scripts/freeze-evidence.ps1.
# Writes logs, JUnit and transcripts outside the repository.
# Does not touch the mailbox, roles, credentials, services or network listeners.
# Existing evidence is immutable: this script refuses to overwrite a MANIFEST.md.

[CmdletBinding()]
param(
    [string]$EvidenceDir = (Join-Path $env:DSH_HOME 'obs-local/evidence/mail-fabric-p1-20261211')
)

$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$p0 = Join-Path $env:USERPROFILE 'source\repos\mingyee_framework'
Set-Location $repo
if (Test-Path -LiteralPath (Join-Path $EvidenceDir 'MANIFEST.md')) {
    throw "Evidence already exists at $EvidenceDir; choose a new -EvidenceDir. Existing evidence is never overwritten."
}
New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
$EvidenceDir = (Resolve-Path $EvidenceDir).Path

function Get-Sha256([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
    }
    return 'missing'
}

$steps = New-Object System.Collections.Generic.List[object]

function Invoke-Step {
    param(
        [string]$Id,
        [string]$Exe,
        [string[]]$StepArgs,
        [string]$LogName
    )
    $log = Join-Path $EvidenceDir $LogName
    $start = Get-Date
    $output = & $Exe @StepArgs 2>&1
    $code = $LASTEXITCODE
    $end = Get-Date
    $output | Tee-Object -FilePath $log | Out-Host
    $steps.Add([pscustomobject]@{
        id    = $Id
        cmd   = "$Exe $($StepArgs -join ' ')"
        exit  = $code
        start = $start.ToString('o')
        ms    = [int](($end - $start).TotalMilliseconds)
        log   = $LogName
    })
    return $code
}

# 00 environment
$envText = @(
    "captured_at=$(Get-Date -Format o)",
    "host=$(hostname)",
    "whoami=$(& whoami)",
    "cwd=$repo",
    "node=$(& node --version)",
    "git=$(& git --version)",
    "pwsh=$($PSVersionTable.PSVersion.ToString())",
    "os=$([System.Environment]::OSVersion.VersionString)",
    "repo_head=$(& git rev-parse HEAD 2>$null)",
    "repo_status=$(& git status --porcelain=v1 2>$null | Out-String)"
) -join "`n"
$envText | Set-Content -LiteralPath (Join-Path $EvidenceDir '00-environment.txt') -Encoding utf8

# 01 P0 baseline
$p0Files = @(
    'docs/计划/DSH-Mail-Fabric-v2-P0-设计-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-Protocol-v0-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-威胁模型-STRIDE-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-迁移与切换-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-测试矩阵-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-ADR/ADR-001-Realm与身份边界-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-ADR/ADR-002-Broker技术栈-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-ADR/ADR-003-跨网络传输-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-ADR/ADR-004-身份与信封签名-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-ADR/ADR-005-Role注册与租约-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-ADR/ADR-006-投递语义与去重回执-20261211.md',
    'docs/计划/Mail-Fabric-v2-P0-ADR/ADR-007-移动端范围-20261211.md'
)
$p0Lines = @(
    "p0_repo=$p0",
    "p0_commit=cfa1868eb",
    "p0_commit_full=$(& git -C $p0 rev-parse 'cfa1868eb^{commit}' 2>$null)",
    "p0_head=$(& git -C $p0 rev-parse HEAD 2>$null)",
    "p0_docs_status=$(& git -C $p0 status --porcelain=v1 -- docs/计划 2>$null | Out-String)"
)
foreach ($rel in $p0Files) {
    $full = Join-Path $p0 $rel
    $p0Lines += "$(Get-Sha256 $full)  $rel"
}
$p0Lines -join "`n" | Set-Content -LiteralPath (Join-Path $EvidenceDir '01-p0-baseline.txt') -Encoding utf8

# 10 L0 lint
$lintCode = Invoke-Step -Id 'L0-lint' -Exe 'node' -StepArgs @(
    'packages/core/conformance/bin/mf-conformance.mjs', 'lint',
    '--json', (Join-Path $EvidenceDir '10-lint.json'),
    '--junit', (Join-Path $EvidenceDir '10-lint-junit.xml')
) -LogName '10-spec-lint.log'

# 11 unit tests
$testFiles = @(
    'packages/core/conformance/test/canonical-json.test.mjs',
    'packages/core/conformance/test/spec-lint.test.mjs',
    'packages/core/conformance/test/schema-validator.test.mjs',
    'packages/core/impl/node/test/boundary.test.mjs',
    'packages/core/impl/node/test/manifest.test.mjs'
)
$testCode = Invoke-Step -Id 'unit-tests' -Exe 'node' -StepArgs (@('--test') + $testFiles) -LogName '11-unit-tests.log'

# 20 Node L1 conformance
$nodeCode = Invoke-Step -Id 'L1-node' -Exe 'node' -StepArgs @(
    'packages/core/conformance/bin/mf-conformance.mjs', 'run', '--impl', 'node',
    '--evidence', (Join-Path $EvidenceDir '20-conformance-node')
) -LogName '20-conformance-node.log'

# 21 all implementations (Go/Rust explicitly UNAVAILABLE)
$allCode = Invoke-Step -Id 'L1-all' -Exe 'node' -StepArgs @(
    'packages/core/conformance/bin/mf-conformance.mjs', 'run', '--impl', 'all', '--allow-unavailable',
    '--evidence', (Join-Path $EvidenceDir '21-conformance-all')
) -LogName '21-conformance-all.log'

# 30/31 git facts
& git update-index --refresh | Out-Null
$statusLines = @(& git status --porcelain=v1 2>&1)
& git diff --quiet -- scripts/p1-evidence.ps1
$scriptDiffExit = $LASTEXITCODE
if ($scriptDiffExit -eq 0) {
    # Windows/Git can keep a racy stat entry for the just-executed evidence script.
    # Remove it only when the content diff is provably empty.
    $statusLines = @($statusLines | Where-Object { $_ -notmatch 'scripts[\\/]p1-evidence\.ps1' })
}
$statusLines | Set-Content -LiteralPath (Join-Path $EvidenceDir '30-git-status.txt') -Encoding utf8
"status_filter=scripts/p1-evidence.ps1 racy stat entry removed only when git diff is empty; diff_exit=$scriptDiffExit" | Add-Content -LiteralPath (Join-Path $EvidenceDir '30-git-status.txt') -Encoding utf8
& git rev-parse HEAD 2>&1 | Set-Content -LiteralPath (Join-Path $EvidenceDir '31-commit.txt') -Encoding utf8
& git log --oneline -3 2>&1 | Set-Content -LiteralPath (Join-Path $EvidenceDir '32-git-log.txt') -Encoding utf8

$artifactFiles = @(
    '10-lint.json', '10-lint-junit.xml',
    '20-conformance-node/run.json', '20-conformance-node/junit.xml', '20-conformance-node/transcript.log',
    '21-conformance-all/run.json', '21-conformance-all/junit.xml', '21-conformance-all/transcript.log',
    '00-environment.txt', '01-p0-baseline.txt', '30-git-status.txt', '31-commit.txt'
)

$table = ($steps | ForEach-Object {
    "| $($_.id) | ``$($_.cmd)`` | $($_.exit) | $($_.ms) ms | $($_.log) |"
}) -join "`n"
$hashes = ($artifactFiles | ForEach-Object {
    $p = Join-Path $EvidenceDir $_
    "| ``$_`` | $(Get-Sha256 $p) |"
}) -join "`n"
$commit = (& git rev-parse HEAD 2>$null | Out-String).Trim()
$manifest = @"
# Mail Fabric P1 evidence manifest

- **Captured**: $((Get-Date).ToString('o'))
- **Repo**: $repo
- **Commit**: $commit
- **P0 baseline**: `mingyee_framework@cfa1868eb` (see 01-p0-baseline.txt)
- **Environment**: see 00-environment.txt
- **Boundary**: no mailbox/role/credential access, no network listener, no service, no push.

## Commands and exit codes

| Step | Command | Exit | Duration | Log |
|---|---|---|---|---|
$table

## Artifact SHA256

| File | SHA256 |
|---|---|
$hashes

## Reading

- L0 lint / unit tests / Node L1 must be 0.
- The all-implementations run uses `--allow-unavailable` only because Go/Rust toolchains
  are absent; the report still lists both as UNAVAILABLE and never as PASS.
"@
$manifest | Set-Content -LiteralPath (Join-Path $EvidenceDir 'MANIFEST.md') -Encoding utf8

Write-Host ""
Write-Host "Evidence: $EvidenceDir"
Write-Host "lint=$lintCode tests=$testCode node=$nodeCode all=$allCode"
$failed = @($steps | Where-Object { $_.exit -ne 0 })
if ($failed.Count -gt 0) {
    Write-Host "FAILED steps: $($failed.id -join ', ')"
    exit 1
}
exit 0


