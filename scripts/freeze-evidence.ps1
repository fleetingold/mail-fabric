# mf/1.0.0 freeze evidence. Writes logs, JUnit, transcripts and MANIFEST.md outside the repo.
# Does not touch the mailbox, roles, credentials, services, production or network listeners.
# Existing evidence is immutable: this script refuses to overwrite a MANIFEST.md.

[CmdletBinding()]
param(
    [string]$EvidenceDir = (Join-Path $env:DSH_HOME 'obs-local/evidence/mail-fabric-p1-20261211/freeze-mf-1.0.0')
)

$ErrorActionPreference = 'Continue'
$repo = 'C:\Users\USER\source\repos\mail-fabric'
$p0 = 'C:\Users\USER\source\repos\mingyee_framework'
$p1InputCommit = 'c807ec59a1e37edf1fce8c3cfb03bc65d7e7629e'
$p1InputPath = 'docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md'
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

$steps = [System.Collections.Generic.List[object]]::new()

function Invoke-Step {
    param(
        [string]$Id,
        [string]$Exe,
        [string[]]$StepArgs,
        [string]$LogName,
        [int]$Expected = 0
    )
    $log = Join-Path $EvidenceDir $LogName
    $start = Get-Date
    $output = & $Exe @StepArgs 2>&1
    $code = $LASTEXITCODE
    $end = Get-Date
    $output | Tee-Object -FilePath $log | Out-Host
    $steps.Add([pscustomobject]@{
        id       = $Id
        cmd      = "$Exe $($StepArgs -join ' ')"
        exit     = $code
        expected = $Expected
        start    = $start.ToString('o')
        ms       = [int](($end - $start).TotalMilliseconds)
        log      = $LogName
    })
    return $code
}

# 00 environment and toolchains
$goCommand = Get-Command go -ErrorAction SilentlyContinue
$rustCommand = Get-Command rustc -ErrorAction SilentlyContinue
$cargoCommand = Get-Command cargo -ErrorAction SilentlyContinue
$goVersion = if ($goCommand) { (& go version 2>&1 | Out-String).Trim() } else { 'UNAVAILABLE (go not on PATH)' }
$rustVersion = if ($rustCommand) { (& rustc --version 2>&1 | Out-String).Trim() } else { 'UNAVAILABLE (rustc not on PATH)' }
$cargoVersion = if ($cargoCommand) { (& cargo --version 2>&1 | Out-String).Trim() } else { 'UNAVAILABLE (cargo not on PATH)' }
$tag = (& git describe --tags --exact-match HEAD 2>$null | Out-String).Trim()
$head = (& git rev-parse HEAD 2>$null | Out-String).Trim()
$status = (& git status --porcelain=v1 2>$null | Out-String).Trim()
$envText = @(
    "captured_at=$(Get-Date -Format o)",
    "host=$(hostname)",
    "whoami=$(& whoami)",
    "cwd=$repo",
    "node=$(& node --version)",
    "npm=$(& npm --version 2>$null)",
    "git=$(& git --version)",
    "pwsh=$($PSVersionTable.PSVersion.ToString())",
    "os=$([System.Environment]::OSVersion.VersionString)",
    "repo_head=$head",
    "repo_tag=$tag",
    "repo_branch=$(& git rev-parse --abbrev-ref HEAD 2>$null)",
    "repo_status=$status",
    "go=$goVersion",
    "rust=$rustVersion",
    "cargo=$cargoVersion"
) -join "`n"
$envText | Set-Content -LiteralPath (Join-Path $EvidenceDir '00-environment.txt') -Encoding utf8

# 01 freeze identity: tag, commit, release manifest, P0/P1 decision anchors
$manifest = Join-Path $repo 'spec/freeze-mf-1.0.0.json'
$p1InputHash = 'unavailable'
if (Test-Path -LiteralPath $p0) {
    $p1InputHash = (& git -C $p0 show "${p1InputCommit}:$p1InputPath" 2>$null |
        node -e "const c=require('node:crypto');const chunks=[];process.stdin.on('data',d=>chunks.push(d)).on('end',()=>console.log(c.createHash('sha256').update(Buffer.concat(chunks)).digest('hex')))" |
        Out-String).Trim()
}
$identity = @(
    "release=mf/1.0.0",
    "protocol=mf/0",
    "wire_major=0",
    "tag=$tag",
    "commit=$head",
    "tag_object=$(& git rev-parse mf/1.0.0 2>$null)",
    "tag_commit=$(& git rev-parse 'mf/1.0.0^{commit}' 2>$null)",
    "release_manifest=$manifest",
    "release_manifest_sha256=$(Get-Sha256 $manifest)",
    "p0_baseline=cfa1868eb79aa992c05ad2ba888122d6caf2f972",
    "p0_decision_commit=$p1InputCommit",
    "p1_input_path=$p1InputPath",
    "p1_input_sha256=$p1InputHash",
    "expected_p1_input_sha256=f3e0dbf1ce898ecb04714d6dbc9d9a4b44cac7e4130a248da5a29713d498f1c1",
    "git_status=$status"
) -join "`n"
$identity | Set-Content -LiteralPath (Join-Path $EvidenceDir '01-freeze-identity.txt') -Encoding utf8

# 02 vector regeneration must be deterministic; 03 freeze manifest must match
$null = Invoke-Step -Id 'vectors-regenerate' -Exe 'node' -StepArgs @('scripts/gen-p1-vectors.mjs') -LogName '02-vector-regen.log'
$null = Invoke-Step -Id 'vectors-diff' -Exe 'git' -StepArgs @('diff', '--exit-code', '--', 'spec/vectors') -LogName '02-vector-diff.log'
$null = Invoke-Step -Id 'freeze-manifest-check' -Exe 'node' -StepArgs @('scripts/freeze-manifest.mjs', '--check') -LogName '03-freeze-manifest-check.log'

# 03b negative tamper check: a mutated spec copy MUST fail the manifest check
$negRoot = Join-Path $EvidenceDir ("negative-tamper-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $negRoot -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $repo 'spec') -Destination $negRoot -Recurse
Add-Content -LiteralPath (Join-Path $negRoot 'spec/protocol-v0.md') -Value "`n<!-- tampered copy for the negative freeze-manifest check -->" -Encoding utf8
$negLog = Join-Path $EvidenceDir '03b-negative-tamper.log'
$negStart = Get-Date
$negOut = & node scripts/freeze-manifest.mjs --check --root $negRoot 2>&1
$negCode = $LASTEXITCODE
$negEnd = Get-Date
$negOut | Tee-Object -FilePath $negLog | Out-Host
$steps.Add([pscustomobject]@{
    id       = 'freeze-manifest-tamper-negative'
    cmd      = "node scripts/freeze-manifest.mjs --check --root <tampered-copy>"
    exit     = $negCode
    expected = 2
    start    = $negStart.ToString('o')
    ms       = [int](($negEnd - $negStart).TotalMilliseconds)
    log      = '03b-negative-tamper.log'
})

# 10/11/20/21: L0, unit tests, Node L1, all implementations
$null = Invoke-Step -Id 'L0-lint' -Exe 'node' -StepArgs @(
    'conformance/bin/mf-conformance.mjs', 'lint',
    '--json', (Join-Path $EvidenceDir '10-lint.json'),
    '--junit', (Join-Path $EvidenceDir '10-lint-junit.xml')
) -LogName '10-spec-lint.log'

$testFiles = @(
    'conformance/test/canonical-json.test.mjs',
    'conformance/test/spec-lint.test.mjs',
    'conformance/test/schema-validator.test.mjs',
    'impl/node/test/boundary.test.mjs',
    'impl/node/test/manifest.test.mjs'
)
$null = Invoke-Step -Id 'unit-tests' -Exe 'node' -StepArgs (@('--test') + $testFiles) -LogName '11-unit-tests.log'

$null = Invoke-Step -Id 'L1-node' -Exe 'node' -StepArgs @(
    'conformance/bin/mf-conformance.mjs', 'run', '--impl', 'node',
    '--evidence', (Join-Path $EvidenceDir '20-conformance-node')
) -LogName '20-conformance-node.log'

$null = Invoke-Step -Id 'L1-all' -Exe 'node' -StepArgs @(
    'conformance/bin/mf-conformance.mjs', 'run', '--impl', 'all', '--allow-unavailable',
    '--evidence', (Join-Path $EvidenceDir '21-conformance-all')
) -LogName '21-conformance-all.log'

# 30/31/32: git and tag facts
& git update-index --refresh | Out-Null
@(& git status --porcelain=v1 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '30-git-status.txt') -Encoding utf8
@(& git rev-parse HEAD 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '31-commit.txt') -Encoding utf8
@(& git log --oneline -5 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '32-git-log.txt') -Encoding utf8
@(& git cat-file -p mf/1.0.0 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '33-tag.txt') -Encoding utf8
@(& git show --stat --oneline -1 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '34-freeze-commit.txt') -Encoding utf8

$artifactFiles = @(
    '10-lint.json', '10-lint-junit.xml', '11-unit-tests.log',
    '20-conformance-node/run.json', '20-conformance-node/junit.xml', '20-conformance-node/transcript.log',
    '20-conformance-node/command.json',
    '21-conformance-all/run.json', '21-conformance-all/junit.xml', '21-conformance-all/transcript.log',
    '21-conformance-all/command.json',
    '00-environment.txt', '01-freeze-identity.txt', '02-vector-diff.log',
    '03-freeze-manifest-check.log', '03b-negative-tamper.log',
    '30-git-status.txt', '31-commit.txt', '32-git-log.txt', '33-tag.txt', '34-freeze-commit.txt'
)

$table = ($steps | ForEach-Object {
    "| $($_.id) | ``$($_.cmd)`` | $($_.exit) | $($_.expected) | $($_.ms) ms | $($_.log) |"
}) -join "`n"
$hashes = ($artifactFiles | ForEach-Object {
    $p = Join-Path $EvidenceDir $_
    "| ``$_`` | $(Get-Sha256 $p) |"
}) -join "`n"
$manifestHash = Get-Sha256 $manifest
$finalHead = (& git rev-parse HEAD 2>$null | Out-String).Trim()
$finalTag = (& git describe --tags --exact-match HEAD 2>$null | Out-String).Trim()
$evidenceTemplate = @'
# Mail Fabric Protocol v0 freeze evidence — mf/1.0.0

- **Captured**: __CAPTURED__
- **Repo**: __REPO__
- **Commit**: __HEAD__
- **Tag**: __TAG__
- **Release manifest**: `spec/freeze-mf-1.0.0.json` SHA256 `__MANIFEST_HASH__`
- **P0 decision commit**: `mingyee_framework@__P1_COMMIT__`
- **P1 input**: `__P1_PATH__` SHA256 `__P1_HASH__` (expected `f3e0dbf1ce898ecb04714d6dbc9d9a4b44cac7e4130a248da5a29713d498f1c1`)
- **Environment/toolchains**: see 00-environment.txt (Node available; Go/Rust expected UNAVAILABLE)
- **Boundary**: no mailbox/role/credential access, no network listener, no service, no production, no push.

## Commands and exit codes

| Step | Command | Exit | Expected | Duration | Log |
|---|---|---|---|---|---|
__TABLE__

## Artifact SHA256

| File | SHA256 |
|---|---|
__HASHES__

## Reading

- L0 lint must be 135/135; unit tests 16/16; Node L1 161 pass / 0 fail / 9 skipped.
- The all-implementation run uses `--allow-unavailable` only because Go/Rust toolchains
  are absent; both are listed as UNAVAILABLE and never as PASS.
- The tamper check is a **negative** test: a mutated spec copy must exit 2. A zero exit
  would mean the manifest is not binding.
- This bundle proves the spec freeze and the P1 skeleton checks. It is **not** a P1 exit
  certificate: L2/L3, local realm, bench report and Windows client are still pending.
'@
$evidenceManifest = $evidenceTemplate
$evidenceManifest = $evidenceManifest.Replace('__CAPTURED__', (Get-Date).ToString('o'))
$evidenceManifest = $evidenceManifest.Replace('__REPO__', $repo)
$evidenceManifest = $evidenceManifest.Replace('__HEAD__', $finalHead)
$evidenceManifest = $evidenceManifest.Replace('__TAG__', $finalTag)
$evidenceManifest = $evidenceManifest.Replace('__MANIFEST_HASH__', $manifestHash)
$evidenceManifest = $evidenceManifest.Replace('__P1_COMMIT__', $p1InputCommit)
$evidenceManifest = $evidenceManifest.Replace('__P1_PATH__', $p1InputPath)
$evidenceManifest = $evidenceManifest.Replace('__P1_HASH__', $p1InputHash)
$evidenceManifest = $evidenceManifest.Replace('__TABLE__', $table)
$evidenceManifest = $evidenceManifest.Replace('__HASHES__', $hashes)
$evidenceManifest | Set-Content -LiteralPath (Join-Path $EvidenceDir 'MANIFEST.md') -Encoding utf8

Write-Host ""
Write-Host "Evidence: $EvidenceDir"
Write-Host "tag=$finalTag commit=$finalHead manifest=$manifestHash"
$failed = @($steps | Where-Object { $_.exit -ne $_.expected })
if ($failed.Count -gt 0) {
    Write-Host "FAILED steps: $($failed.id -join ', ')"
    exit 1
}
exit 0
