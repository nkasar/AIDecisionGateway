# Disaster recovery for the durable compose stack (P3.7, docs/runbooks/disaster-recovery.md).
#
#   ./scripts/dr.ps1 backup  [-Dir backups/2026-12-14]   back up everything the gateway can't rebuild
#   ./scripts/dr.ps1 restore -Dir backups/2026-12-14     put a backup back, then verify it
#   ./scripts/dr.ps1 verify                              check the audit and registry chains and row counts
#   ./scripts/dr.ps1 drill                               backup, restore, verify: the rehearsal (exit 1 if anything differs)
#
# What a backup holds:
#   - PostgreSQL: registrydb (registry and its event chain), auditdb (the decision audit chain, kill switches), approvaldb (approvals and
#     their event chain), openfga (OpenFGA's datastore: model and tuples), each as a pg_dump custom-format file;
#   - OpenFGA's model and tuples again, as JSON through its API (portable to another datastore or OpenFGA version);
#   - Redis (limits, run ledger, a copy of the kill switches), as an RDB snapshot;
#   - the STS token-signing keys and the approval service's grant-signing key (their volumes);
#   - backup.json: when, what, row counts per table, and the audit chain's head at backup time.
# The policy bundle signing key is not here: it lives in the CI secret store (POLICY_SIGNING_KEY), see the runbook.
#
# DEVELOPMENT ONLY as written: it uses the compose stack's throwaway credentials. A real deployment keeps the same
# steps but uses its own database credentials, a secrets store for the keys, and encrypted, off-site backup storage.
param(
    [Parameter(Position = 0, Mandatory)][ValidateSet("backup", "restore", "verify", "drill")][string]$Action,
    [string]$Dir,
    [string[]]$ComposeFiles = @("docker-compose.yml", "docker-compose.durable.yml", "docker-compose.ha.yml"),
    [string]$Sts = "http://localhost:5100",
    [string]$Pdp = "http://localhost:5200",
    [string]$Registry = "http://localhost:5500",
    [string]$Keycloak = "http://localhost:8081/realms/gateway",
    [string]$OpenFga = "http://localhost:18080"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$ComposeFiles = @($ComposeFiles | ForEach-Object { "$_" -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$compose = @("compose") + ($ComposeFiles | ForEach-Object { @("-f", (Join-Path $root $_)) })
$databases = @("registrydb", "auditdb", "approvaldb", "openfga")
# Keys kept on volumes, by service and path in its container.
$keyVolumes = @(@{ Service = "sts"; Path = "/keys"; Name = "sts-keys" }, @{ Service = "approvals"; Path = "/keys"; Name = "approval-keys" })
# Everything that holds a connection or a cache; stopped during a restore, started after.
$appServices = @("pdp", "proxy", "mcp-proxy", "registry", "approvals", "sts", "openfga", "registry-ui", "lb")

# docker writes progress to stderr, which Windows PowerShell 5.1 turns into a stopping error: keep stderr apart and
# judge by the exit code. Returns stdout lines.
function Invoke-Compose {
    $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $out = @(& docker @compose @args 2>&1); $code = $LASTEXITCODE } finally { $ErrorActionPreference = $eap }
    $isError = { $_ -is [System.Management.Automation.ErrorRecord] }
    if ($code -ne 0) { throw "docker compose $($args -join ' ') failed ($code): $(@($out | Where-Object $isError | ForEach-Object { "$_" }) -join ' ')" }
    $out | Where-Object { -not (& $isError) } | ForEach-Object { "$_" }
}
function Invoke-Psql([string]$Db, [string]$Sql) { Invoke-Compose exec -T postgres psql -U gateway -d $Db -At -c $Sql }
function Get-RunningServices { @(Invoke-Compose ps --services --status running) }

# Exact row counts of every table, per database: compared after a restore.
function Get-RowCounts {
    $counts = [ordered]@{}
    foreach ($db in $databases) {
        $sql = "select table_name || '=' || (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text " +
               "from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE' order by 1"
        foreach ($line in @(Invoke-Psql $db $sql)) { if ($line) { $p = $line -split "=", 2; $counts["$db.$($p[0])"] = [long]$p[1] } }
    }
    $counts
}

function Get-AdminToken {
    $body = @{ grant_type = "client_credentials"; client_id = "gateway-admin"; client_secret = "dev-only-gateway-admin-secret" }
    (Invoke-RestMethod -Method Post "$Sts/connect/token" -ContentType "application/x-www-form-urlencoded" -Body $body).access_token
}
function Get-UserToken([string]$User) {
    # Development-only password grant (see scripts/demo.ps1).
    $body = @{ grant_type = "password"; client_id = "demo-cli"; username = $User; password = "dev-only-$User" }
    (Invoke-RestMethod -Method Post "$Keycloak/protocol/openid-connect/token" -ContentType "application/x-www-form-urlencoded" -Body $body).access_token
}

# The chains a restore must keep: the decision audit (hash chain over every decision) and the registry's event log.
function Test-Chains {
    $audit = Invoke-RestMethod "$Pdp/v1/audit/verify" -Headers @{ Authorization = "Bearer $(Get-AdminToken)" }
    $registry = Invoke-RestMethod "$Registry/v1/events:verify" -Headers @{ Authorization = "Bearer $(Get-UserToken 'alice')" }
    [pscustomobject]@{ AuditValid = [bool]$audit.valid; AuditRecords = [long]$audit.recordsChecked; AuditMessage = $audit.message
                       RegistryValid = [bool]$registry.valid; RegistryMessage = "$($registry.message)" }
}

function Wait-Healthy {
    Invoke-Compose up -d --wait --wait-timeout 300 | Out-Null
    # The decision service answers once its OpenFGA store, policy bundle and audit sink are ready.
    $deadline = (Get-Date).AddMinutes(3)
    while ($true) {
        try { Invoke-RestMethod "$Pdp/health" | Out-Null; Get-AdminToken | Out-Null; return } catch { if ((Get-Date) -gt $deadline) { throw } }
        Start-Sleep -Seconds 2
    }
}

function Backup-Gateway([string]$To) {
    New-Item -ItemType Directory -Force $To | Out-Null
    $To = (Resolve-Path $To).Path
    Write-Host "Backing up to $To" -ForegroundColor Cyan
    $before = Test-Chains

    foreach ($db in $databases) {
        Write-Host "  PostgreSQL: $db"
        Invoke-Compose exec -T postgres pg_dump -U gateway -Fc -f "/tmp/$db.dump" $db | Out-Null
        Invoke-Compose cp "postgres:/tmp/$db.dump" (Join-Path $To "$db.dump") | Out-Null
        Invoke-Compose exec -T postgres rm -f "/tmp/$db.dump" | Out-Null
    }

    Write-Host "  OpenFGA: model and tuples (JSON)"
    $stores = @((Invoke-RestMethod "$OpenFga/stores").stores)
    $fga = foreach ($store in $stores) {
        $models = @((Invoke-RestMethod "$OpenFga/stores/$($store.id)/authorization-models").authorization_models)
        $tuples = New-Object System.Collections.Generic.List[object]; $token = ""
        do {
            $page = Invoke-RestMethod -Method Post "$OpenFga/stores/$($store.id)/read" -ContentType "application/json" `
                -Body (@{ page_size = 100; continuation_token = $token } | ConvertTo-Json)
            foreach ($t in $page.tuples) { $tuples.Add($t.key) }
            $token = $page.continuation_token
        } while ($token)
        [pscustomobject]@{ store = $store; latestModel = $models | Select-Object -First 1; tuples = $tuples }
    }
    ConvertTo-Json -Depth 50 -InputObject @($fga) | Out-File -Encoding utf8 (Join-Path $To "openfga.json")

    Write-Host "  Redis: snapshot"
    Invoke-Compose exec -T redis redis-cli --rdb /tmp/dump.rdb | Out-Null
    Invoke-Compose cp "redis:/tmp/dump.rdb" (Join-Path $To "redis.rdb") | Out-Null

    foreach ($v in $keyVolumes) {
        Write-Host "  Keys: $($v.Name)"
        $target = Join-Path $To $v.Name
        if (Test-Path $target) { Remove-Item -Recurse -Force $target }
        Invoke-Compose cp "$($v.Service):$($v.Path)" $target | Out-Null
    }

    $manifest = [ordered]@{
        takenAt = [DateTimeOffset]::UtcNow.ToString("o"); databases = $databases; keys = @($keyVolumes | ForEach-Object { $_.Name })
        audit = @{ valid = $before.AuditValid; records = $before.AuditRecords }; rowCounts = Get-RowCounts
        openFgaTuples = @($fga | ForEach-Object { @{ store = $_.store.name; tuples = $_.tuples.Count } })
    }
    ConvertTo-Json -Depth 10 -InputObject $manifest | Out-File -Encoding utf8 (Join-Path $To "backup.json")
    Write-Host ("Backup done: audit chain valid={0} with {1} records; {2} tables counted." -f $before.AuditValid, $before.AuditRecords, $manifest.rowCounts.Count) -ForegroundColor Green
    $manifest
}

function Restore-Gateway([string]$From) {
    $From = (Resolve-Path $From).Path
    $manifest = Get-Content -Raw (Join-Path $From "backup.json") | ConvertFrom-Json
    Write-Host "Restoring the backup taken at $($manifest.takenAt) from $From" -ForegroundColor Cyan
    foreach ($db in $databases) { if (-not (Test-Path (Join-Path $From "$db.dump"))) { throw "$db.dump is missing from $From" } }

    # 1. Stop everything that uses the databases or caches their state. PostgreSQL and Redis keep running.
    $running = Get-RunningServices
    $stop = @($appServices | Where-Object { $running -contains $_ })
    Write-Host "  Stopping: $($stop -join ', ')"
    Invoke-Compose stop @stop | Out-Null

    # 2. Databases: drop, recreate, restore.
    foreach ($db in $databases) {
        Write-Host "  PostgreSQL: $db"
        Invoke-Compose cp (Join-Path $From "$db.dump") "postgres:/tmp/$db.dump" | Out-Null
        Invoke-Compose exec -T postgres dropdb -U gateway --if-exists --force $db | Out-Null
        Invoke-Compose exec -T postgres createdb -U gateway $db | Out-Null
        Invoke-Compose exec -T postgres pg_restore -U gateway --no-owner --exit-on-error -d $db "/tmp/$db.dump" | Out-Null
        Invoke-Compose exec -T postgres rm -f "/tmp/$db.dump" | Out-Null
    }

    # 3. Redis: replace the snapshot while Redis is stopped, so it loads it on start.
    $rdb = Join-Path $From "redis.rdb"
    if (Test-Path $rdb) {
        Write-Host "  Redis: snapshot"
        $dataDir = "$(Invoke-Compose exec -T redis redis-cli CONFIG GET dir | Select-Object -Last 1)".Trim()
        Invoke-Compose stop redis | Out-Null
        Invoke-Compose cp $rdb "redis:$dataDir/dump.rdb" | Out-Null
        Invoke-Compose start redis | Out-Null
    }

    # 4. Signing keys: the containers are stopped, so copy into their volumes.
    foreach ($v in $keyVolumes) {
        $source = Join-Path $From $v.Name
        if (-not (Test-Path $source)) { continue }
        Write-Host "  Keys: $($v.Name)"
        Invoke-Compose cp "$source/." "$($v.Service):$($v.Path)" | Out-Null
    }

    # 5. Start and verify.
    Write-Host "  Starting the stack"
    Wait-Healthy
    Test-Restore $manifest
}

function Test-Restore($Manifest) {
    $chains = Test-Chains
    $now = Get-RowCounts
    $problems = New-Object System.Collections.Generic.List[string]
    if (-not $chains.AuditValid) { $problems.Add("audit chain: $($chains.AuditMessage)") }
    if (-not $chains.RegistryValid) { $problems.Add("registry event chain: $($chains.RegistryMessage)") }
    if ($Manifest) {
        if ($chains.AuditRecords -lt $Manifest.audit.records) { $problems.Add("audit: $($chains.AuditRecords) records, the backup had $($Manifest.audit.records)") }
        foreach ($p in $Manifest.rowCounts.PSObject.Properties) {
            # Rows written since the restore (the stack is running) may add to a table, never take away.
            if (-not $now.Contains($p.Name)) { $problems.Add("$($p.Name): table missing") }
            elseif ($now[$p.Name] -lt [long]$p.Value) { $problems.Add("$($p.Name): $($now[$p.Name]) rows, the backup had $($p.Value)") }
        }
    }
    Write-Host ("Verify: audit chain valid={0} ({1} records), registry chain valid={2}, {3} tables counted." -f `
        $chains.AuditValid, $chains.AuditRecords, $chains.RegistryValid, $now.Count) -ForegroundColor Cyan
    if ($problems.Count -gt 0) { $problems | ForEach-Object { Write-Host "  PROBLEM: $_" -ForegroundColor Red }; return $false }
    Write-Host "  Everything in the backup is back, and the chains verify." -ForegroundColor Green
    $true
}

if (-not $Dir) { $Dir = Join-Path $root ("backups/" + [DateTime]::UtcNow.ToString("yyyyMMdd-HHmmss")) }
switch ($Action) {
    "backup"  { Backup-Gateway $Dir | Out-Null }
    "restore" { if (-not (@(Restore-Gateway $Dir) | Select-Object -Last 1)) { exit 1 } }
    "verify"  { $m = if (Test-Path (Join-Path $Dir "backup.json")) { Get-Content -Raw (Join-Path $Dir "backup.json") | ConvertFrom-Json } else { $null }
                if (-not (@(Test-Restore $m) | Select-Object -Last 1)) { exit 1 } }
    "drill"   {
        # The rehearsal: back up the running stack, restore that backup over it, and check nothing was lost and every
        # chain still verifies. The backup is kept, so a failed drill can be restored again by hand.
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Backup-Gateway $Dir | Out-Null
        $ok = @(Restore-Gateway $Dir) | Select-Object -Last 1
        Write-Host ("Drill {0} in {1:N0} s (backup kept in {2})." -f $(if ($ok) { "passed" } else { "FAILED" }), $sw.Elapsed.TotalSeconds, $Dir) -ForegroundColor $(if ($ok) { "Green" } else { "Red" })
        if (-not $ok) { exit 1 }
    }
}
