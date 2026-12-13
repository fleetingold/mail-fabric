#!/usr/bin/env pwsh
# Thin PowerShell wrapper for the loopback-only win-a-test harness.
# All runtime keys/state/evidence stay outside this repository.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
& node (Join-Path $here "win-a-test.mjs") @args
exit $LASTEXITCODE
