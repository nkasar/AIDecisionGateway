<#
.SYNOPSIS
  Chaos checks for the HA stack (P3.7): stops one dependency at a time and checks that the gateway fails open or closed
  as designed, then recovers once the dependency is back. Works in Windows PowerShell 5.1 and PowerShell 7.

.DESCRIPTION
  What each outage should do (tier = the tool's risk tier):
    a token service replica, stopped or frozen             the other replica answers (after 8 s when frozen); used proofs
                                                           stay used, also when every replica restarts
    a decision service, HTTP proxy or MCP proxy replica   the other replica answers; nothing is refused
    one decision service replica frozen (paused)           the other replica answers after 9.5 s
    every decision service replica frozen                  the proxies answer 503
    OpenFGA                                                relationship checks fail closed (FGA.UNAVAILABLE), every tier
    Redis                                                  kill switches hold, also in a restarted replica and when Redis
                                                           comes back without them; revoked tokens and limits fail
                                                           closed from tier 2 (CONSENT.REVOCATIONS_UNAVAILABLE,
                                                           BUDGET.UNAVAILABLE); tier 0-1 calls carry on
    the injection classifier (a guardrail provider)        tier 0-1 calls carry on; tier 2+ fail closed (GUARDRAIL.UNAVAILABLE)
    PostgreSQL                                             with the durable overlay it is also OpenFGA's datastore, so
                                                           relationship checks fail closed (FGA.UNAVAILABLE); audit
                                                           failures alone fail closed from tier 2 (AUDIT.UNAVAILABLE);
                                                           the audit records of the outage are written afterwards
    OpenFGA, Redis or PostgreSQL frozen (paused)           as when it is stopped, and every answer within the time limit
    the registry service                                   every service keeps its last snapshot; nothing changes
    the approval service                                   calls that need a person aren't run (APPROVAL.UNAVAILABLE);
                                                           the rest carry on
    the policy bundle (replaced with a broken file)        the last good bundle stays active; nothing changes
    the SIEM (answers 503) or the SIEM exporter (stopped)  decisions carry on; once it is back, the export catches up
                                                           with nothing missing (P3.6)

.EXAMPLE
  docker compose -f docker-compose.yml -f docker-compose.durable.yml -f docker-compose.ha.yml up --build -d --wait
  ./scripts/demo.ps1
  ./scripts/chaos.ps1

.NOTES
  Uses the throwaway development clients and Keycloak users that scripts/demo.ps1 uses. Stops and starts containers of
  the compose project in this folder only, and starts every one it stopped, also when a check fails.
#>
param(
    [string]$Sts = "http://localhost:5100",
    [string]$Pdp = "http://localhost:5200",
    [string]$Proxy = "http://localhost:5300",
    [string]$McpProxy = "http://localhost:5400",
    [string]$Keycloak = "http://localhost:8081/realms/gateway",
    [string]$MockSiem = "http://localhost:5920",
    [string[]]$ComposeFiles = @("docker-compose.yml", "docker-compose.durable.yml", "docker-compose.ha.yml"),
    # Only these outages, by compose service name (sts, pdp, proxy, mcp-proxy, openfga, redis, guardrails-ml, postgres,
    # registry, approvals, mock-siem, siem-export) or "policy"; all of them when empty.
    [string[]]$Only = @()
)
$ErrorActionPreference = "Stop"
$Only = @($Only | ForEach-Object { "$_" -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })   # -Only a,b from -File too
$root = Join-Path $PSScriptRoot ".."
$compose = @("compose") + ($ComposeFiles | ForEach-Object { @("-f", (Join-Path $root $_)) })
$Secrets = @{
    "invoice-assistant" = "dev-only-invoice-assistant-secret"
    "support-copilot"   = "dev-only-support-copilot-secret"
    "report-bot"        = "dev-only-report-bot-secret"
}
$Results = New-Object System.Collections.Generic.List[object]
function Add-Check([string]$Label, [string]$Got, [string]$Want) {
    $Results.Add([pscustomobject]@{ Scenario = $Label; Got = $Got; Expected = $Want; OK = $(if ($Got -eq $Want) { "yes" } else { "NO" }) })
}

# ---- Tokens and DPoP (as in scripts/demo.ps1) ------------------------------------------------------------------------
$script:DpopKeys = @{}
$script:Nonces = @{}
function ConvertTo-Base64Url([byte[]]$Bytes) { [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
function New-DpopKey { [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256) }
function New-DpopProof($Key, [string]$Method, [string]$Url, [string]$Token, [string]$Nonce = "") {
    $q = $Key.ExportParameters($false).Q
    $header = [ordered]@{ typ = "dpop+jwt"; alg = "ES256"; jwk = [ordered]@{ kty = "EC"; crv = "P-256"; x = (ConvertTo-Base64Url $q.X); y = (ConvertTo-Base64Url $q.Y) } }
    $claims = [ordered]@{ jti = [guid]::NewGuid().ToString("N"); htm = $Method; htu = $Url; iat = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    if ($Token) { $claims.ath = ConvertTo-Base64Url ([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($Token))) }
    if ($Nonce) { $claims.nonce = $Nonce }
    $utf8 = [Text.Encoding]::UTF8
    $signed = "$(ConvertTo-Base64Url $utf8.GetBytes(($header | ConvertTo-Json -Compress -Depth 4))).$(ConvertTo-Base64Url $utf8.GetBytes(($claims | ConvertTo-Json -Compress)))"
    "$signed.$(ConvertTo-Base64Url $Key.SignData($utf8.GetBytes($signed), [Security.Cryptography.HashAlgorithmName]::SHA256))"
}
function Get-Origin([string]$Url) { ([Uri]$Url).GetLeftPart([UriPartial]::Authority) }
function Add-Auth([hashtable]$Headers, [string]$Token, [string]$Method, [string]$Url) {
    $key = $script:DpopKeys[$Token]
    if ($key) { $Headers["Authorization"] = "DPoP $Token"; $Headers["DPoP"] = New-DpopProof $key $Method $Url $Token $script:Nonces[(Get-Origin $Url)] }
    else { $Headers["Authorization"] = "Bearer $Token" }
    return $Headers
}
function Request-Token([hashtable]$Body) {
    $key = New-DpopKey
    $r = Invoke-RestMethod -Method Post "$Sts/connect/token" -Headers @{ DPoP = (New-DpopProof $key "POST" "$Sts/connect/token" "") } -ContentType "application/x-www-form-urlencoded" -Body $Body
    if ($r.token_type -eq "DPoP") { $script:DpopKeys[$r.access_token] = $key }
    $r.access_token
}
function Get-DelegatedToken([string]$User, [string]$Agent) {
    $user = (Invoke-RestMethod -Method Post "$Keycloak/protocol/openid-connect/token" -ContentType "application/x-www-form-urlencoded" `
        -Body @{ grant_type = "password"; client_id = "demo-cli"; username = $User; password = "dev-only-$User" }).access_token
    Request-Token @{ grant_type = "urn:ietf:params:oauth:grant-type:token-exchange"; client_id = $Agent; client_secret = $Secrets[$Agent]
                     subject_token = $user; subject_token_type = "urn:ietf:params:oauth:token-type:access_token" }
}
function Get-AgentToken([string]$Agent) { Request-Token @{ grant_type = "client_credentials"; client_id = $Agent; client_secret = $Secrets[$Agent] } }

# ---- Calls ------------------------------------------------------------------------------------------------------------
# A decision: "<Decision> <last reason code>" (the one that settled it), or "HTTP <status>" when the call itself failed.
function Get-Decision([string]$Token, [string]$Tool, [hashtable]$Arguments, [string]$RunId = "") {
    $request = @{ tool = $Tool; arguments = $Arguments }
    if ($RunId) { $request.runId = $RunId }
    $body = $request | ConvertTo-Json -Depth 5
    try {
        $r = Invoke-RestMethod -Method Post "$Pdp/v1/decisions" -Headers (Add-Auth @{} $Token "POST" "$Pdp/v1/decisions") -ContentType "application/json" -Body $body -TimeoutSec 30
        $script:LastDecision = $r.decisionId
        $code = if ($r.decision -like "Permit*") { "" } else { " $(@($r.reasons)[-1].code)" }
        return "$($r.decision -replace 'WithObligations', '')$code"
    } catch {
        $status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { "unreachable" }
        return "HTTP $status"
    }
}
function Get-ProxyStatus([string]$Token, [string]$Path, [int]$Seconds = 30) {
    try { return "$([int](Invoke-WebRequest -UseBasicParsing "$Proxy$Path" -Headers (Add-Auth @{} $Token "GET" "$Proxy$Path") -TimeoutSec $Seconds).StatusCode)" }
    catch { if ($_.Exception.Response) { return "$([int]$_.Exception.Response.StatusCode)" } else { return "unreachable" } }
}
function Get-McpStatus([string]$Token) {
    $body = '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
    for ($attempt = 1; ; $attempt++) {
        $headers = Add-Auth @{ Accept = "application/json, text/event-stream" } $Token "POST" "$McpProxy/mcp"
        try {
            $r = Invoke-WebRequest -UseBasicParsing -Method Post "$McpProxy/mcp" -Headers $headers -ContentType "application/json" -Body $body -TimeoutSec 30
            $n = "$($r.Headers['DPoP-Nonce'])"; if ($n) { $script:Nonces[(Get-Origin $McpProxy)] = $n }
            return "$([int]$r.StatusCode)"
        } catch {
            $resp = $_.Exception.Response
            if (-not $resp) { return "unreachable" }
            $n = try { "$($resp.Headers['DPoP-Nonce'])" } catch { "" }
            if (-not $n) { $n = try { @($resp.Headers.GetValues('DPoP-Nonce'))[0] } catch { "" } }
            if ($n) { $script:Nonces[(Get-Origin $McpProxy)] = "$n" }
            if ($attempt -eq 1 -and $n -and [int]$resp.StatusCode -eq 401) { continue }   # use_dpop_nonce: once more with it
            return "$([int]$resp.StatusCode)"
        }
    }
}
# One call, which may take no longer than a decision may (9 s, plus up to 1 s for the caller's proof before it starts).
function Get-Timed([string]$Name, [scriptblock]$Call, [string]$Want) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $got = & $Call
    $took = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
    Write-Host "  $Name`: $took s"
    Add-Check $Name $(if ($took -le 11) { $got } else { "$got after $took s" }) $Want
}
# The same call N times: "all <answer>", or the answers that differed.
function Repeat([int]$Times, [scriptblock]$Call) {
    $answers = @(1..$Times | ForEach-Object { & $Call })
    $distinct = @($answers | Select-Object -Unique)
    if ($distinct.Count -eq 1) { "all $($distinct[0])" } else { ($answers | Group-Object | ForEach-Object { "$($_.Count)x $($_.Name)" }) -join ", " }
}
function Wait-For([scriptblock]$Done, [int]$Seconds = 60) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $Seconds) { if (& $Done) { return $true }; Start-Sleep -Milliseconds 500 }
    return $false
}

# ---- Containers --------------------------------------------------------------------------------------------------------
$script:Stopped = New-Object System.Collections.Generic.List[string]
function Invoke-Docker([string[]]$Arguments) {
    $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { $out = & docker @Arguments 2>&1; if ($LASTEXITCODE -ne 0) { throw "docker $($Arguments -join ' ') failed: $out" }; return $out }
    finally { $ErrorActionPreference = $eap }
}
function Get-Containers([string]$Service) { @((Invoke-Docker ($compose + @("ps", "-q", $Service))) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
function Stop-One([string]$Id) { Invoke-Docker @("stop", "-t", "5", $Id) | Out-Null; $script:Stopped.Add($Id) }
function Start-One([string]$Id) { Invoke-Docker @("start", $Id) | Out-Null; $script:Stopped.Remove($Id) | Out-Null }
# Frozen: it keeps its connections and takes new ones, but answers nothing.
function Freeze-One([string]$Id) { Invoke-Docker @("pause", $Id) | Out-Null; $script:Stopped.Add($Id) }
function Unfreeze-One([string]$Id) { Invoke-Docker @("unpause", $Id) | Out-Null; $script:Stopped.Remove($Id) | Out-Null }
# Waits until each replica itself answers, asked from the load balancer's container. One that is frozen while it still
# starts refuses connections, as a stopped one does, and says nothing about a frozen one.
function Wait-Ready([string]$Service) {
    $lb = @(Get-Containers "lb")[0]
    foreach ($id in (Get-Containers $Service)) {
        $url = "http://$($id.Substring(0, 12)):8080/health"
        $ready = Wait-For { try { Invoke-Docker @("exec", $lb, "wget", "-q", "-T", "2", "-O", "/dev/null", $url) | Out-Null; $true } catch { $false } } 60
        if (-not $ready) { throw "The $Service replica $id isn't ready." }
    }
    Start-Sleep -Seconds 6   # the load balancer keeps addresses for 5 s: now it knows them all
}
# Stops a service's containers (or the first one only), runs the checks, and always starts them again.
function With-Outage([string]$Name, [string]$Service, [scriptblock]$During, [scriptblock]$Recovered, [switch]$OneReplica, [switch]$Frozen) {
    if ($Only.Count -gt 0 -and $Only -notcontains $Service) { return }
    Write-Host "Outage: $Name" -ForegroundColor Cyan
    $ids = Get-Containers $Service
    if ($OneReplica) { $ids = @($ids[0]) }
    if ($ids.Count -eq 0) { Add-Check "$Name`: service is running" "no container" "running"; return }
    try {
        foreach ($id in $ids) { if ($Frozen) { Freeze-One $id } else { Stop-One $id } }
        & $During
    } finally {
        foreach ($id in $ids) { if ($Frozen) { Unfreeze-One $id } else { Start-One $id } }
    }
    Add-Check "$Name`: recovered after restart" $(if (Wait-For $Recovered 120) { "yes" } else { "no" }) "yes"
}

# ---- Run ---------------------------------------------------------------------------------------------------------------
Write-Host "Signing in (bob and dave with support-copilot, report-bot)..." -ForegroundColor Cyan
$bob = Get-DelegatedToken "bob" "support-copilot"     # support-copilot is tier 2: DPoP-bound
$dave = Get-DelegatedToken "dave" "support-copilot"   # only for the approval check (his runs are left tainted)
$bot = Get-AgentToken "report-bot"
$run = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
# Different arguments every call, so the same call repeated isn't taken for an agent stuck in a loop (LOOP.REPEATED).
$script:n = 0
function Kb { $script:n++; @{ query = "printer $script:n" } }                                # kb.search: tier 0, injection guardrail
function Ticket { $script:n++; @{ queue = "support"; title = "Chaos check $run-$script:n" } }  # tickets.create: tier 2, injection guardrail
$healthy = { (Get-Decision $bob "kb.search" (Kb)) -eq "Permit" -and (Get-Decision $bob "tickets.create" (Ticket)) -eq "Permit" }
# Each decision service replica connects to Redis again by itself, and which replica a call meets is chance. So ask until
# 8 in a row are fine (all 8 on the same one: 1 in 128). Not more: tickets.create allows 60 calls a minute.
$allHealthy = {
    foreach ($i in 1..8) { if ((Get-Decision $bob "tickets.create" (Ticket)) -ne "Permit") { return $false } }
    (Get-Decision $bob "kb.search" (Kb)) -eq "Permit"
}

Add-Check "baseline: kb.search (tier 0)" (Get-Decision $bob "kb.search" (Kb)) "Permit"
Add-Check "baseline: tickets.create (tier 2)" (Get-Decision $bob "tickets.create" (Ticket)) "Permit"
Add-Check "baseline: report-bot GET INV-42 through the proxy" (Get-ProxyStatus $bot "/tools/invoices/INV-42") "200"
Add-Check "baseline: MCP tools/list" (Get-McpStatus $bob) "200"

# A token for report-bot, asked for with this DPoP proof: "200", or the status and what the STS said.
function Get-TokenStatus([string]$Proof) {
    $body = @{ grant_type = "client_credentials"; client_id = "report-bot"; client_secret = $Secrets["report-bot"] }
    try {
        Invoke-RestMethod -Method Post "$Sts/connect/token" -Headers @{ DPoP = $Proof } -ContentType "application/x-www-form-urlencoded" -Body $body -TimeoutSec 30 | Out-Null
        return "200"
    } catch {
        $status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { "unreachable" }
        $text = "$($_.ErrorDetails.Message)"
        if (-not $text -and $_.Exception.Response -is [Net.HttpWebResponse]) {   # Windows PowerShell leaves the body unread
            $text = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd()
        }
        $why = try { ($text | ConvertFrom-Json).error_description } catch { "" }
        return "$status $why".Trim()
    }
}
function New-TokenProof { New-DpopProof (New-DpopKey) "POST" "$Sts/connect/token" "" }
if ($Only.Count -eq 0 -or $Only -contains "sts") {
    # Two replicas, one memory: whichever a proof reaches first, neither takes it again.
    $proof = New-TokenProof
    Add-Check "sts: a proof works once" (Get-TokenStatus $proof) "200"
    Add-Check "sts: and never again, on either replica" (Repeat 8 { Get-TokenStatus $proof }) "all 400 This DPoP proof was already used."
    Add-Check "sts: both replicas publish the same signing keys" "$(@(1..8 | ForEach-Object { @((Invoke-RestMethod "$Sts/.well-known/jwks.json").keys | ForEach-Object { $_.kid }) -join "," } | Select-Object -Unique).Count)" "1"
}
With-Outage "one token service replica" "sts" -OneReplica -During {
    Add-Check "sts replica down: 10 tokens" (Repeat 10 { Get-TokenStatus (New-TokenProof) }) "all 200"
} -Recovered { (Repeat 4 { Get-TokenStatus (New-TokenProof) }) -eq "all 200" }
if ($Only.Count -eq 0 -or $Only -contains "sts") { Wait-Ready "sts" }
With-Outage "one frozen token service replica" "sts" -OneReplica -Frozen -During {
    $met = "no request met it"
    foreach ($i in 1..15) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $got = Get-TokenStatus (New-TokenProof)
        $took = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
        if ($got -ne "200" -or $took -gt 10) { $met = "$got after $took s"; break }
        if ($took -ge 7.5) { $met = "200"; Write-Host "  token request $i met the frozen replica: $took s"; break }
    }
    Add-Check "sts replica frozen: a request that met it is answered by the other" $met "200"
} -Recovered { (Repeat 4 { Get-TokenStatus (New-TokenProof) }) -eq "all 200" }
if ($Only.Count -eq 0 -or $Only -contains "sts") {
    Write-Host "Restarting every token service replica" -ForegroundColor Cyan
    $proof = New-TokenProof
    $first = Get-TokenStatus $proof
    foreach ($id in (Get-Containers "sts")) { Invoke-Docker @("restart", "-t", "5", $id) | Out-Null }
    Add-Check "sts restarted: tokens again" $(if (Wait-For { (Get-TokenStatus (New-TokenProof)) -eq "200" } 40) { "yes" } else { "no" }) "yes"
    Add-Check "sts restarted: a proof used before is still refused" "$first, then $(Get-TokenStatus $proof)" "200, then 400 This DPoP proof was already used."
    Add-Check "sts restarted: a token from before still works" (Get-Decision $bob "kb.search" (Kb)) "Permit"
}

With-Outage "one decision service replica" "pdp" -OneReplica -During {
    Add-Check "pdp replica down: 20 decisions" (Repeat 20 { Get-Decision $bob "kb.search" (Kb) }) "all Permit"
} -Recovered { (@(Get-Containers "pdp")).Count -ge 2 -and (Get-Decision $bob "kb.search" (Kb)) -eq "Permit" }

if ($Only.Count -eq 0 -or $Only -contains "pdp") { Wait-Ready "pdp" }
With-Outage "one frozen decision service replica" "pdp" -OneReplica -Frozen -During {
    # Each call may meet the frozen replica first: it goes to the other one within the time the proxy waits.
    # Which replica a call meets is chance, so ask until one has met the frozen one (15 misses in a row: 1 in 30,000).
    $met = "no call met it"
    foreach ($i in 1..15) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $got = Get-Decision $bob "kb.search" (Kb)
        $took = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
        if ($got -ne "Permit" -or $took -gt 11) { $met = "$got after $took s"; break }
        if ($took -ge 9) { $met = "Permit"; Write-Host "  decision $i met the frozen replica: $took s"; break }
    }
    Add-Check "pdp replica frozen: a decision that met it is answered by the other" $met "Permit"
    1..4 | ForEach-Object { Get-Timed "pdp replica frozen: tool call $_ through the proxy" { Get-ProxyStatus $bot "/tools/invoices/INV-42" } "200" }
} -Recovered { (Repeat 4 { Get-Decision $bob "kb.search" (Kb) }) -eq "all Permit" }

With-Outage "the whole decision service, frozen" "pdp" -Frozen -During {
    Add-Check "every pdp replica frozen: the proxy says it is unavailable" (Get-ProxyStatus $bot "/tools/invoices/INV-42" 60) "503"
} -Recovered { (Repeat 4 { Get-Decision $bob "kb.search" (Kb) }) -eq "all Permit" }

With-Outage "one HTTP proxy replica" "proxy" -OneReplica -During {
    # Paced: report-bot's calls count against its limits (a 429 here is the limit, not the outage).
    Add-Check "proxy replica down: 6 tool calls" (Repeat 6 { Start-Sleep -Milliseconds 300; Get-ProxyStatus $bot "/tools/invoices/INV-42" }) "all 200"
} -Recovered { (Get-ProxyStatus $bot "/tools/invoices/INV-42") -eq "200" }

With-Outage "one MCP proxy replica" "mcp-proxy" -OneReplica -During {
    Add-Check "mcp-proxy replica down: 10 MCP requests" (Repeat 10 { Get-McpStatus $bob }) "all 200"
} -Recovered { (Get-McpStatus $bob) -eq "200" }

With-Outage "OpenFGA" "openfga" -During {
    # An invoice nobody has asked about, so no cached answer: the relationship check can't run.
    Add-Check "openfga down: report-bot reads an unseen invoice (tier 1)" (Get-Decision $bot "invoices.get" @{ invoiceId = "INV-C$run" }) "Deny FGA.UNAVAILABLE"
} -Recovered {
    # Unseen invoices again: INV-42's answer is cached, so a Permit for it says nothing about OpenFGA. Several calls, so
    # both decision service replicas are asked; any answer but FGA.UNAVAILABLE means OpenFGA answered.
    @(1..4 | ForEach-Object { $script:n++; Get-Decision $bot "invoices.get" @{ invoiceId = "INV-R$run-$script:n" } } |
        Where-Object { $_ -notmatch '^(Permit|Deny)' -or $_ -like "*FGA.UNAVAILABLE" }).Count -eq 0
}

# report-bot is stopped before the outage. Redis then loses its copy, as after a crash; PostgreSQL still has it.
$admin = @{ Authorization = "Bearer $((Invoke-RestMethod -Method Post "$Sts/connect/token" -ContentType "application/x-www-form-urlencoded" `
    -Body @{ grant_type = "client_credentials"; client_id = "gateway-admin"; client_secret = "dev-only-gateway-admin-secret" }).access_token)" }
$switchTested = $Only.Count -eq 0 -or $Only -contains "redis"
function Get-Stopped { Get-Decision $bot "invoices.get" @{ invoiceId = "INV-42" } }
try {
if ($switchTested) {
    Invoke-RestMethod -Method Post "$Pdp/v1/killswitch" -Headers $admin -ContentType "application/json" `
        -Body (@{ scope = "Agent"; target = "report-bot"; reason = "chaos check" } | ConvertTo-Json) | Out-Null
    Add-Check "baseline: a kill switch stops report-bot" (Repeat 2 { Get-Stopped }) "all Deny KILLSWITCH.AGENT"
}
With-Outage "Redis" "redis" -During {
    # New processes, which know nothing yet and can't ask Redis.
    foreach ($id in (Get-Containers "pdp")) { Invoke-Docker @("restart", "-t", "5", $id) | Out-Null }
    Add-Check "redis down: restarted decision services answer" $(if (Wait-For { (Get-Decision $bob "kb.search" (Kb)) -eq "Permit" } 120) { "yes" } else { "no" }) "yes"
    Add-Check "redis down: the kill switch still stops report-bot" (Repeat 2 { Get-Stopped }) "all Deny KILLSWITCH.AGENT"
    Add-Check "redis down: kb.search (tier 0) carries on" (Get-Decision $bob "kb.search" (Kb)) "Permit"
    Add-Check "redis down: tickets.create (tier 2) fails closed" (Get-Decision $bob "tickets.create" (Ticket)) "Deny CONSENT.REVOCATIONS_UNAVAILABLE"
} -Recovered $allHealthy
if ($switchTested) {
    $redis = @(Get-Containers "redis")[0]
    Invoke-Docker @("exec", $redis, "redis-cli", "DEL", "dg:killswitch") | Out-Null
    Start-Sleep -Seconds 2   # past every replica's snapshot
    Add-Check "redis lost its copy: the kill switch still stops report-bot" (Repeat 2 { Get-Stopped }) "all Deny KILLSWITCH.AGENT"
    Add-Check "redis lost its copy: it gets it back" $(if (Wait-For { "$(Invoke-Docker @("exec", $redis, "redis-cli", "HLEN", "dg:killswitch"))".Trim() -eq "1" } 30) { "yes" } else { "no" }) "yes"
}
} finally {
    if ($switchTested) {
        Invoke-RestMethod -Method Delete "$Pdp/v1/killswitch/Agent/report-bot" -Headers $admin | Out-Null
        Add-Check "redis back: report-bot is released" (Repeat 2 { Get-Stopped }) "all Permit"
    }
}

With-Outage "the injection classifier" "guardrails-ml" -During {
    Add-Check "classifier down: kb.search (tier 0) carries on" (Get-Decision $bob "kb.search" (Kb)) "Permit"
    Add-Check "classifier down: tickets.create (tier 2) fails closed" (Get-Decision $bob "tickets.create" (Ticket)) "Deny GUARDRAIL.UNAVAILABLE"
} -Recovered $healthy

With-Outage "PostgreSQL" "postgres" -During {
    Add-Check "postgres down: tickets.create (tier 2) fails closed" (Get-Decision $bob "tickets.create" (Ticket)) "Deny FGA.UNAVAILABLE"
    $script:DuringOutage = $script:LastDecision
} -Recovered $healthy
if ($Only.Count -eq 0 -or $Only -contains "postgres") {
    # Its audit record couldn't be stored then: the decision service kept it and writes it now.
    $auditor = @{ Authorization = "Bearer $((Invoke-RestMethod -Method Post "$Sts/connect/token" -ContentType "application/x-www-form-urlencoded" `
        -Body @{ grant_type = "client_credentials"; client_id = "gateway-admin"; client_secret = "dev-only-gateway-admin-secret" }).access_token)" }
    $found = Wait-For { try { (Invoke-RestMethod "$Pdp/v1/audit/decisions/$script:DuringOutage" -Headers $auditor).decisionId -eq $script:DuringOutage } catch { $false } }
    Add-Check "postgres back: the refusal during the outage is in the audit" $(if ($found) { "yes" } else { "no" }) "yes"
    Add-Check "postgres back: the audit chain is intact" "$((Invoke-RestMethod "$Pdp/v1/audit/verify" -Headers $auditor).valid)" "True"
}

# The same services frozen instead of stopped: the answers are the same, and in time.
With-Outage "frozen OpenFGA" "openfga" -Frozen -During {
    Get-Timed "openfga frozen: tickets.create (tier 2) fails closed in time" { Get-Decision $bob "tickets.create" (Ticket) } "Deny FGA.UNAVAILABLE"
} -Recovered $healthy
With-Outage "frozen Redis" "redis" -Frozen -During {
    Get-Timed "redis frozen: kb.search (tier 0) carries on in time" { Get-Decision $bob "kb.search" (Kb) } "Permit"
    Get-Timed "redis frozen: tickets.create (tier 2) fails closed in time" { Get-Decision $bob "tickets.create" (Ticket) } "Deny CONSENT.REVOCATIONS_UNAVAILABLE"
} -Recovered $allHealthy
With-Outage "frozen PostgreSQL" "postgres" -Frozen -During {
    Get-Timed "postgres frozen: tickets.create (tier 2) fails closed in time" { Get-Decision $bob "tickets.create" (Ticket) } "Deny FGA.UNAVAILABLE"
} -Recovered $healthy

With-Outage "the registry service" "registry" -During {
    Add-Check "registry down: kb.search (last snapshot)" (Get-Decision $bob "kb.search" (Kb)) "Permit"
    Add-Check "registry down: tickets.create (last snapshot)" (Get-Decision $bob "tickets.create" (Ticket)) "Permit"
    Add-Check "registry down: report-bot GET INV-42 through the proxy" (Get-ProxyStatus $bot "/tools/invoices/INV-42") "200"
} -Recovered $healthy

# A run that read untrusted content (P3.3): in it, a ticket needs a person's approval (policy "tainted-run"). The taint
# also holds dave's other runs with support-copilot for a while (P3.4), so bob's calls stay the clean probe.
$taintedRun = "chaos-run-$run"
Invoke-RestMethod -Method Post "$Pdp/v1/runs/taint" -Headers (Add-Auth @{} $dave "POST" "$Pdp/v1/runs/taint") -ContentType "application/json" `
    -Body (@{ source = "chaos web page"; runId = $taintedRun } | ConvertTo-Json) | Out-Null
Add-Check "baseline: a ticket in a tainted run waits for a person" (Get-Decision $dave "tickets.create" (Ticket) $taintedRun) "RequireApproval APPROVAL.REQUESTED"
With-Outage "the approval service" "approvals" -During {
    # Not run either way (RequireApproval is never forwarded); the agent is told no request could be opened.
    Add-Check "approvals down: a call that needs a person isn't run" (Get-Decision $dave "tickets.create" (Ticket) $taintedRun) "RequireApproval APPROVAL.UNAVAILABLE"
    Add-Check "approvals down: other calls carry on" (Get-Decision $bob "tickets.create" (Ticket)) "Permit"
} -Recovered { (Get-Decision $dave "tickets.create" (Ticket) $taintedRun) -eq "RequireApproval APPROVAL.REQUESTED" }

if ($Only.Count -eq 0 -or $Only -contains "policy") {
Write-Host "Outage: the policy bundle (a broken file on every replica)" -ForegroundColor Cyan
$pdps = Get-Containers "pdp"
$work = Join-Path ([IO.Path]::GetTempPath()) "dg-chaos-$run"
New-Item -ItemType Directory -Force $work | Out-Null
try {
    Invoke-Docker @("cp", "--quiet", "$($pdps[0]):/app/policy/bundle.json", (Join-Path $work "bundle.json")) | Out-Null
    [IO.File]::WriteAllText((Join-Path $work "broken.json"), "{ this is not a bundle")
    foreach ($id in $pdps) { Invoke-Docker @("cp", "--quiet", (Join-Path $work "broken.json"), "${id}:/app/policy/bundle.json") | Out-Null }
    Start-Sleep -Seconds 5   # two polls
    Add-Check "broken bundle: decisions unchanged (last good bundle)" (Repeat 6 { Get-Decision $bob "kb.search" (Kb) }) "all Permit"
} finally {
    foreach ($id in $pdps) { Invoke-Docker @("cp", "--quiet", (Join-Path $work "bundle.json"), "${id}:/app/policy/bundle.json") | Out-Null }
    Remove-Item -Recurse -Force $work
}
}

# ---- SIEM export (P3.6): an outage of the SIEM or of the exporter delays the export and loses nothing ---------------
# The admin client's token without DPoP (as scripts/demo.ps1 does), for the audit's record count.
$siemAdmin = (Invoke-RestMethod -Method Post "$Sts/connect/token" -ContentType "application/x-www-form-urlencoded" `
    -Body @{ grant_type = "client_credentials"; client_id = "gateway-admin"; client_secret = "dev-only-gateway-admin-secret" }).access_token
function Get-AuditCount { (Invoke-RestMethod "$Pdp/v1/audit/verify" -Headers @{ Authorization = "Bearer $siemAdmin" }).recordsChecked }
function Get-SiemDecisions { @((Invoke-RestMethod "$MockSiem/stats").streams | Where-Object { $_.stream -eq "decisions" })[0] }
function Test-SiemCaughtUp { $want = Get-AuditCount; $s = Get-SiemDecisions; [bool]($s -and $s.position -ge $want) }
function Get-SiemProblems { $st = Invoke-RestMethod "$MockSiem/stats"; "$($st.rejected) rejected, $((@($st.streams | ForEach-Object { @($_.gaps).Count + @($_.chainBreaks).Count }) | Measure-Object -Sum).Sum) gaps or chain breaks" }
if ($Only.Count -eq 0 -or $Only -contains "mock-siem") {
    Write-Host "Outage: the SIEM (answers 503 for 20 s)" -ForegroundColor Cyan
    Invoke-RestMethod -Method Post "$MockSiem/outage?seconds=20" | Out-Null
    Add-Check "siem down: decisions carry on" (Repeat 10 { Get-Decision $bob "kb.search" (Kb) }) "all Permit"
    Add-Check "siem down: the export catches up afterwards" $(if (Wait-For { Test-SiemCaughtUp } 120) { "yes" } else { "no" }) "yes"
    Add-Check "siem down: nothing missing or broken" (Get-SiemProblems) "0 rejected, 0 gaps or chain breaks"
}
With-Outage "siem exporter down" "siem-export" {
    Add-Check "siem exporter down: decisions carry on" (Repeat 10 { Get-Decision $bob "kb.search" (Kb) }) "all Permit"
} { Test-SiemCaughtUp }
if ($Only.Count -eq 0 -or $Only -contains "siem-export") {
    Add-Check "siem exporter down: resumed with nothing missing" (Get-SiemProblems) "0 rejected, 0 gaps or chain breaks"
}

if ($script:Stopped.Count -gt 0) { Write-Host "Still stopped: $($script:Stopped -join ', ')" -ForegroundColor Red }
$Results | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
$failed = @($Results | Where-Object { $_.OK -ne "yes" })
if ($failed.Count -gt 0) { Write-Host "$($failed.Count) check(s) did not match." -ForegroundColor Red; exit 1 }
Write-Host "All $($Results.Count) chaos checks behaved as designed." -ForegroundColor Green
