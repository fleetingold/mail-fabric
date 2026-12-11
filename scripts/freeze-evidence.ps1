# mf/1.0.0 freeze + toolchain/L2 evidence. Writes logs, JUnit, transcripts, bench data
# and MANIFEST.md outside the repo. Does not touch mailbox/role/credentials, production,
# services or the network. Existing evidence is immutable: refuses to overwrite MANIFEST.md.

[CmdletBinding()]
param(
    [string]$EvidenceDir = (Join-Path $env:DSH_HOME 'obs-local/evidence/mail-fabric-p1-20261211/l2-behavior-20261211')
)

$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$p0 = Join-Path $env:USERPROFILE 'source\repos\mingyee_framework'
$p1InputCommit = 'c807ec59a1e37edf1fce8c3cfb03bc65d7e7629e'
$p1InputPath = 'docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md'
$freezeTag = 'mf/1.0.0'
Set-Location $repo

# The toolchains are installed on this host but may not be on the current process PATH.
foreach ($p in @('C:\Program Files\Go\bin', 'C:\ProgramData\chocolatey\bin')) {
    if ((Test-Path -LiteralPath $p) -and (($env:PATH -split ';') -notcontains $p)) {
        $env:PATH = "$p;$env:PATH"
    }
}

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
        [string]$WorkDir = $repo,
        [int]$Expected = 0
    )
    $log = Join-Path $EvidenceDir $LogName
    $start = Get-Date
    Push-Location -LiteralPath $WorkDir
    try {
        $output = & $Exe @StepArgs 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    $end = Get-Date
    $output | Tee-Object -FilePath $log | Out-Host
    if (-not (Test-Path -LiteralPath $log)) {
        New-Item -ItemType File -Path $log | Out-Null
    }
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
$goVersion = if (Get-Command go -ErrorAction SilentlyContinue) { (& go version 2>&1 | Out-String).Trim() } else { 'UNAVAILABLE (go not on PATH)' }
$rustVersion = if (Get-Command rustc -ErrorAction SilentlyContinue) { (& rustc --version 2>&1 | Out-String).Trim() } else { 'UNAVAILABLE (rustc not on PATH)' }
$cargoVersion = if (Get-Command cargo -ErrorAction SilentlyContinue) { (& cargo --version 2>&1 | Out-String).Trim() } else { 'UNAVAILABLE (cargo not on PATH)' }
$head = (& git rev-parse HEAD 2>$null | Out-String).Trim()
$freezeCommit = (& git rev-parse "${freezeTag}^{commit}" 2>$null | Out-String).Trim()
$describe = (& git describe --tags --always --dirty 2>$null | Out-String).Trim()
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
    "repo_describe=$describe",
    "freeze_tag=$freezeTag",
    "freeze_commit=$freezeCommit",
    "repo_branch=$(& git rev-parse --abbrev-ref HEAD 2>$null)",
    "repo_status=$status",
    "go=$goVersion",
    "rust=$rustVersion",
    "cargo=$cargoVersion"
) -join "`n"
$envText | Set-Content -LiteralPath (Join-Path $EvidenceDir '00-environment.txt') -Encoding utf8

# 01 freeze identity: tag/commit, release manifest, P0/P1 decision anchors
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
    "freeze_tag=$freezeTag",
    "freeze_tag_object=$(& git rev-parse $freezeTag 2>$null)",
    "freeze_commit=$freezeCommit",
    "head=$head",
    "head_describe=$describe",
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

# 02 vectors are deterministic; 03 release manifest matches; 03b tamper check must fail
$null = Invoke-Step -Id 'vectors-regenerate' -Exe 'node' -StepArgs @('scripts/gen-p1-vectors.mjs') -LogName '02-vector-regen.log'
$null = Invoke-Step -Id 'vectors-diff' -Exe 'git' -StepArgs @('diff', '--exit-code', '--', 'spec/vectors') -LogName '02-vector-diff.log'
$null = Invoke-Step -Id 'freeze-manifest-check' -Exe 'node' -StepArgs @('scripts/freeze-manifest.mjs', '--check') -LogName '03-freeze-manifest-check.log'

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

# 10/11: L0 and unit tests
$null = Invoke-Step -Id 'L0-lint' -Exe 'node' -StepArgs @(
    'packages/core/conformance/bin/mf-conformance.mjs', 'lint',
    '--json', (Join-Path $EvidenceDir '10-lint.json'),
    '--junit', (Join-Path $EvidenceDir '10-lint-junit.xml')
) -LogName '10-spec-lint.log'

$testFiles = @(
    'packages/core/conformance/test/canonical-json.test.mjs',
    'packages/core/conformance/test/spec-lint.test.mjs',
    'packages/core/conformance/test/schema-validator.test.mjs',
    'packages/core/impl/node/test/boundary.test.mjs',
    'packages/core/impl/node/test/manifest.test.mjs',
    'migrate/test/v1-import.test.mjs'
)
$null = Invoke-Step -Id 'unit-tests' -Exe 'node' -StepArgs (@('--test') + $testFiles) -LogName '11-unit-tests.log'
$null = Invoke-Step -Id 'migration-dry-run' -Exe 'node' -StepArgs @(
    'migrate/v1-import.mjs', '--input', 'migrate/fixtures/v1-sample.jsonl', '--dry-run'
) -LogName '16-migration-dry-run.log'

# 12-15: build/test Go and Rust with the installed toolchains
$null = Invoke-Step -Id 'go-test' -Exe 'go' -StepArgs @('test', './...') -WorkDir (Join-Path $repo 'packages/core/impl/go') -LogName '12-go-test.log'
$null = Invoke-Step -Id 'go-build' -Exe 'go' -StepArgs @('build', '-trimpath', '-o', 'bin/mf-broker.exe', './cmd/mf-broker') -WorkDir (Join-Path $repo 'packages/core/impl/go') -LogName '13-go-build.log'
$null = Invoke-Step -Id 'cargo-test' -Exe 'cargo' -StepArgs @('test') -WorkDir (Join-Path $repo 'packages/core/impl/rust') -LogName '14-cargo-test.log'
$null = Invoke-Step -Id 'cargo-build' -Exe 'cargo' -StepArgs @('build', '--release') -WorkDir (Join-Path $repo 'packages/core/impl/rust') -LogName '15-cargo-build.log'

# 20-23: same conformance suite, one result per implementation and all together
$null = Invoke-Step -Id 'L1-node' -Exe 'node' -StepArgs @(
    'packages/core/conformance/bin/mf-conformance.mjs', 'run', '--impl', 'node',
    '--evidence', (Join-Path $EvidenceDir '20-conformance-node')
) -LogName '20-conformance-node.log'
$null = Invoke-Step -Id 'L1-go' -Exe 'node' -StepArgs @(
    'packages/core/conformance/bin/mf-conformance.mjs', 'run', '--impl', 'go',
    '--evidence', (Join-Path $EvidenceDir '21-conformance-go')
) -LogName '21-conformance-go.log'
$null = Invoke-Step -Id 'L1-rust' -Exe 'node' -StepArgs @(
    'packages/core/conformance/bin/mf-conformance.mjs', 'run', '--impl', 'rust',
    '--evidence', (Join-Path $EvidenceDir '22-conformance-rust')
) -LogName '22-conformance-rust.log'
$null = Invoke-Step -Id 'L1-all' -Exe 'node' -StepArgs @(
    'packages/core/conformance/bin/mf-conformance.mjs', 'run', '--impl', 'all',
    '--evidence', (Join-Path $EvidenceDir '23-conformance-all')
) -LogName '23-conformance-all.log'

# 50-51: L2 behavior slice and L2 envelope-verification bench
$null = Invoke-Step -Id 'L2-all' -Exe 'node' -StepArgs @(
    'packages/core/conformance/l2/run-l2.mjs', '--impl', 'all',
    '--json', (Join-Path $EvidenceDir '50-l2/run.json'),
    '--junit', (Join-Path $EvidenceDir '50-l2/junit.xml'),
    '--evidence', (Join-Path $EvidenceDir '50-l2')
) -LogName '50-l2.log'
$null = Invoke-Step -Id 'bench-l2' -Exe 'node' -StepArgs @(
    'packages/core/bench/l2-harness.mjs', '--impl', 'all',
    '--out', (Join-Path $EvidenceDir '51-bench-l2/bench-l2-round1.json'),
    '--report', (Join-Path $EvidenceDir '51-bench-l2/bench-l2-round1.md')
) -LogName '51-bench-l2.log'

# 40: first-round control-path bench (no message-path claims)
$null = Invoke-Step -Id 'bench-control-path' -Exe 'node' -StepArgs @(
    'packages/core/bench/harness.mjs', '--impl', 'all',
    '--out', (Join-Path $EvidenceDir '40-bench/bench-round1.json'),
    '--report', (Join-Path $EvidenceDir '40-bench/bench-round1.md')
) -LogName '40-bench-control.log'

# 30-34: git/tag facts (always write the status file, even when clean)
& git update-index --refresh | Out-Null
$statusOut = @(& git status --porcelain=v1 2>&1)
if ($statusOut.Count -eq 0) { '' | Set-Content -LiteralPath (Join-Path $EvidenceDir '30-git-status.txt') -Encoding utf8 }
else { $statusOut | Set-Content -LiteralPath (Join-Path $EvidenceDir '30-git-status.txt') -Encoding utf8 }
@(& git rev-parse HEAD 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '31-commit.txt') -Encoding utf8
@(& git log --oneline -5 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '32-git-log.txt') -Encoding utf8
@(& git cat-file -p $freezeTag 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '33-tag.txt') -Encoding utf8
@(& git show --stat --oneline -1 2>&1) | Set-Content -LiteralPath (Join-Path $EvidenceDir '34-head-commit.txt') -Encoding utf8

$artifactFiles = @(
    '10-lint.json', '10-lint-junit.xml', '11-unit-tests.log', '16-migration-dry-run.log',
    '12-go-test.log', '13-go-build.log', '14-cargo-test.log', '15-cargo-build.log',
    '20-conformance-node/run.json', '20-conformance-node/junit.xml', '20-conformance-node/transcript.log', '20-conformance-node/command.json',
    '21-conformance-go/run.json', '21-conformance-go/junit.xml', '21-conformance-go/transcript.log', '21-conformance-go/command.json',
    '22-conformance-rust/run.json', '22-conformance-rust/junit.xml', '22-conformance-rust/transcript.log', '22-conformance-rust/command.json',
    '23-conformance-all/run.json', '23-conformance-all/junit.xml', '23-conformance-all/transcript.log', '23-conformance-all/command.json',
    '40-bench/bench-round1.json', '40-bench/bench-round1.md',
    '50-l2/run.json', '50-l2/junit.xml', '50-l2/transcript.log',
    '51-bench-l2/bench-l2-round1.json', '51-bench-l2/bench-l2-round1.md',
    '00-environment.txt', '01-freeze-identity.txt', '02-vector-diff.log',
    '03-freeze-manifest-check.log', '03b-negative-tamper.log',
    '30-git-status.txt', '31-commit.txt', '32-git-log.txt', '33-tag.txt', '34-head-commit.txt'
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
$evidenceTemplate = @'
# Mail Fabric mf/1.0.0 freeze + L2/toolchain evidence

- **Captured**: __CAPTURED__
- **Repo**: __REPO__
- **HEAD**: __HEAD__ (__DESCRIBE__)
- **Freeze tag**: `__FREEZE_TAG__` @ `__FREEZE_COMMIT__`
- **Release manifest**: `spec/freeze-mf-1.0.0.json` SHA256 `__MANIFEST_HASH__`
- **P0 decision commit**: `mingyee_framework@__P1_COMMIT__`
- **P1 input**: `__P1_PATH__` SHA256 `__P1_HASH__`
- **Toolchains**: __GO__; __RUST__; __CARGO__; Node __NODE__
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

- L0 must be 135/135; unit tests now include the migration importer (19/19 expected).
- Node, Go and Rust each run the same frozen conformance suite: expected **161 pass /
  0 fail / 9 skipped / 0 unavailable** per implementation.
- The strict all-implementation run (no `--allow-unavailable`) is expected **213 pass /
  0 fail / 9 skipped / 0 unavailable**; Go/Rust must be real builds, never PASS by
  availability waiver.
- L2 behavior slice (P2 extension, not frozen protocol): each implementation must pass the
  same 11 cases for Ed25519 envelope verification, durable dedup, durable spool and
  transport.info; expected **33/33 pass** for all three. Transport itself is
  **NOT_IMPLEMENTED** and is not claimed.
- Go/Rust `test` and release builds must exit 0. `Cargo.lock` is committed for the Rust
  build; the binaries themselves are ignored build outputs.
- The control-path bench is **control-path only** (`bench/control-path.v0.json`); the L2
  bench is local Ed25519 verification at 1KB/64KB/1MB-lab only
  (`bench/l2-path.v0.json`). QUIC/WSS/local IPC and 1/100 network connections are
  **NOT_IMPLEMENTED**, not faked. Message-path/transport numbers are not claimed.
- The migration dry run reads only the synthetic fixture; no Windows mailbox data.
- The tamper check is a negative test: a mutated spec copy must exit 2. The release
  manifest check must still pass on the untouched tree, proving no spec drift after the
  `mf/1.0.0` tag.
- This is not a P1 exit certificate: L2 transport/local IPC, L3 interop, local realm,
  Windows client and the full bench matrix remain pending.
'@
$evidenceManifest = $evidenceTemplate
$evidenceManifest = $evidenceManifest.Replace('__CAPTURED__', (Get-Date).ToString('o'))
$evidenceManifest = $evidenceManifest.Replace('__REPO__', $repo)
$evidenceManifest = $evidenceManifest.Replace('__HEAD__', $finalHead)
$evidenceManifest = $evidenceManifest.Replace('__DESCRIBE__', $describe)
$evidenceManifest = $evidenceManifest.Replace('__FREEZE_TAG__', $freezeTag)
$evidenceManifest = $evidenceManifest.Replace('__FREEZE_COMMIT__', $freezeCommit)
$evidenceManifest = $evidenceManifest.Replace('__MANIFEST_HASH__', $manifestHash)
$evidenceManifest = $evidenceManifest.Replace('__P1_COMMIT__', $p1InputCommit)
$evidenceManifest = $evidenceManifest.Replace('__P1_PATH__', $p1InputPath)
$evidenceManifest = $evidenceManifest.Replace('__P1_HASH__', $p1InputHash)
$evidenceManifest = $evidenceManifest.Replace('__GO__', $goVersion)
$evidenceManifest = $evidenceManifest.Replace('__RUST__', $rustVersion)
$evidenceManifest = $evidenceManifest.Replace('__CARGO__', $cargoVersion)
$evidenceManifest = $evidenceManifest.Replace('__NODE__', (& node --version))
$evidenceManifest = $evidenceManifest.Replace('__TABLE__', $table)
$evidenceManifest = $evidenceManifest.Replace('__HASHES__', $hashes)
$evidenceManifest | Set-Content -LiteralPath (Join-Path $EvidenceDir 'MANIFEST.md') -Encoding utf8

Write-Host ""
Write-Host "Evidence: $EvidenceDir"
Write-Host "freeze=$freezeTag@$freezeCommit head=$finalHead manifest=$manifestHash"
$failed = @($steps | Where-Object { $_.exit -ne $_.expected })
if ($failed.Count -gt 0) {
    Write-Host "FAILED steps: $($failed.id -join ', ')"
    exit 1
}
exit 0
