param(
  [Parameter(Mandatory = $true)][int]$ProcessId,
  [int]$IntervalMs = 10000
)

# Broker process sampler for the M5.2a soak. One long-lived process rather than one
# spawn per sample: 10 s cadence over 30 min is 180 samples, and a spawn per sample
# would inject avoidable jitter into the load generator. Emits one compact JSON line
# per sample; the line is the raw OS fact (no derivation, no smoothing).

$ErrorActionPreference = 'SilentlyContinue'

while ($true) {
  try {
    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($null -eq $process) {
      [Console]::Out.WriteLine('{"alive":false}')
      break
    }
    $line = [ordered]@{
      at          = [DateTime]::UtcNow.ToString('o')
      pid         = $ProcessId
      alive       = $true
      rss_bytes   = [int64]$process.WorkingSet64
      private_bytes = [int64]$process.PrivateMemorySize64
      cpu_seconds = [math]::Round($process.TotalProcessorTime.TotalSeconds, 3)
      handles     = [int]$process.HandleCount
      threads     = [int]$process.Threads.Count
    }
    [Console]::Out.WriteLine(($line | ConvertTo-Json -Compress))
  } catch {
    $message = $_.Exception.Message.Replace('"', "'")
    [Console]::Out.WriteLine('{"alive":false,"error":"' + $message + '"}')
    break
  }
  Start-Sleep -Milliseconds $IntervalMs
}
