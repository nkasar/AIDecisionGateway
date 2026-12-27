<#
.SYNOPSIS
  Checks that alerts really arrive: stops one token service replica and freezes Redis, waits for both emails, starts them
  again and waits for the all-clear.

.EXAMPLE
  docker compose -f docker-compose.yml -f docker-compose.durable.yml -f docker-compose.ha.yml -f docker-compose.alerts.yml up --build -d --wait
  ./scripts/alerts.ps1

.NOTES
  Stops and pauses containers of the compose project in this folder only, and always starts them again. About 5 minutes.
#>
param(
    [string]$Prometheus = "http://localhost:9490",
    [string]$Mailpit = "http://localhost:8025",
    [string[]]$ComposeFiles = @("docker-compose.yml", "docker-compose.durable.yml", "docker-compose.ha.yml", "docker-compose.alerts.yml")
)
$ErrorActionPreference = "Stop"
$root = Join-Path $PSScriptRoot ".."
$compose = @("compose") + ($ComposeFiles | ForEach-Object { @("-f", (Join-Path $root $_)) })
function Invoke-Docker([string[]]$Arguments) {
    $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $out = & docker @Arguments 2>&1; if ($LASTEXITCODE -ne 0) { throw "docker $($Arguments -join ' ') failed: $out" }; return $out }
    finally { $ErrorActionPreference = $eap }
}
function Get-First([string]$Service) { "$(@(Invoke-Docker ($compose + @("ps", "-q", $Service)))[0])".Trim() }
function Get-Query([string]$Query) { @((Invoke-RestMethod "$Prometheus/api/v1/query?query=$([Uri]::EscapeDataString($Query))").data.result) }
function Test-Mail([string]$Status, [string]$Alert, [string]$About) {
    foreach ($m in @((Invoke-RestMethod "$Mailpit/api/v1/messages?limit=200").messages | Where-Object { $_.Subject -like "*$Status*$Alert*" -and [DateTimeOffset]$_.Created -ge $script:Since })) {
        $mail = Invoke-RestMethod "$Mailpit/api/v1/message/$($m.ID)"
        if ("$($mail.Text) $($mail.HTML)" -match $About) { return $true }
    }
    return $false
}
$failed = 0
function Wait-For([string]$What, [scriptblock]$Done, [int]$Seconds) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $Seconds) {
        if (& $Done) { Write-Host ("  ok    {0} ({1:0} s)" -f $What, $sw.Elapsed.TotalSeconds) -ForegroundColor Green; return }
        Start-Sleep -Seconds 3
    }
    Write-Host "  FAIL  $What (not within $Seconds s)" -ForegroundColor Red
    $script:failed++
}

$script:Since = [DateTimeOffset]::UtcNow
Write-Host "Before" -ForegroundColor Cyan
Wait-For "every service reports, nothing is down" { (Get-Query "gateway:replicas:running < gateway:replicas:expected").Count -eq 0 -and
    (Get-Query "gateway:replicas:expected").Count -eq 9 -and (Get-Query "gateway_dependency_up == 0 or up == 0").Count -eq 0 -and
    (Get-Query "gateway_dependency_up").Count -ge 4 -and (Get-Query "up").Count -eq 3 } 120
foreach ($name in "gateway_check_failures_total", "gateway_audit_waiting", "gateway_audit_not_stored_total", "gateway_audit_chain_broken",
    "gateway_audit_chain_unchecked_seconds", "gateway_decision_duration_milliseconds_bucket", "gateway_enforcement_calls_total") {
    Wait-For "the rules' $name exists" { (Get-Query "count($name)").Count -gt 0 } 30
}

$sts = Get-First "sts"; $redis = Get-First "redis"
$script:Since = [DateTimeOffset]::UtcNow
Write-Host "One token service replica stopped, Redis frozen" -ForegroundColor Cyan
try {
    Invoke-Docker @("stop", "-t", "5", $sts) | Out-Null
    Invoke-Docker @("pause", $redis) | Out-Null
    Wait-For "an email about the token service" { Test-Mail "FIRING" "ReplicaMissing" "sts" } 180
    Wait-For "an email about Redis" { Test-Mail "FIRING" "DependencyDown" "redis" } 180
} finally {
    Invoke-Docker @("unpause", $redis) | Out-Null
    Invoke-Docker @("start", $sts) | Out-Null
}
Write-Host "Both back" -ForegroundColor Cyan
Wait-For "the all-clear for the token service" { Test-Mail "RESOLVED" "ReplicaMissing" "sts" } 240
Wait-For "the all-clear for Redis" { Test-Mail "RESOLVED" "DependencyDown" "redis" } 240
if ($failed -gt 0) { Write-Host "$failed check(s) failed. Alerts now:" -ForegroundColor Red; Get-Query "ALERTS" | ForEach-Object { $_.metric | ConvertTo-Json -Compress }; exit 1 }
Write-Host "Alerts arrive, and so do the all-clears." -ForegroundColor Green
