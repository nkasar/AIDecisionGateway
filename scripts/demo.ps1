<#
.SYNOPSIS
  End-to-end walk through the decision gateway: sign in -> token exchange -> decision -> audit.
  Runs 3 agents against 6 tools (one in shadow mode), a batch, and real tool calls through the gateway proxy, and prints each result. Works in Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
  docker compose up --build -d
  ./scripts/demo.ps1

.NOTES
  Uses the throwaway development clients from src/DecisionGateway.Sts/appsettings.Development.json and
  the throwaway Keycloak users from deploy/keycloak/gateway-realm.json. Users sign in to Keycloak through
  the dev-only 'demo-cli' password-grant client; -UseDevLogin uses the STS stand-in instead.
#>
param(
    [string]$Sts = "http://localhost:5100",
    [string]$Pdp = "http://localhost:5200",
    [string]$Proxy = "http://localhost:5300",
    [string]$McpProxy = "http://localhost:5400",
    [string]$Keycloak = "http://localhost:8081/realms/gateway",
    [switch]$UseDevLogin
)
$ErrorActionPreference = "Stop"

# Development-only test client secrets (see appsettings.Development.json).
$Secrets = @{
    "invoice-assistant" = "dev-only-invoice-assistant-secret"
    "support-copilot"   = "dev-only-support-copilot-secret"
    "report-bot"        = "dev-only-report-bot-secret"
    "gateway-admin"     = "dev-only-gateway-admin-secret"
    "gateway-proxy"     = "dev-only-gateway-proxy-secret"
}

function Wait-Ready {
    $urls = @("$Sts/health", "$Pdp/health", "$Proxy/health", "$McpProxy/health")
    if (-not $UseDevLogin) { $urls += $Keycloak }
    foreach ($url in $urls) {
        for ($i = 0; $i -lt 120; $i++) {
            try { Invoke-RestMethod $url -TimeoutSec 2 | Out-Null; break } catch { Start-Sleep -Seconds 1 }
        }
    }
}

function Get-UserToken([string]$User) {
    if ($UseDevLogin) {
        return (Invoke-RestMethod -Method Post "$Sts/dev/login" -ContentType "application/json" -Body (@{ username = $User } | ConvertTo-Json)).access_token
    }
    # Development-only password grant (Keycloak 'demo-cli' client); real agent apps use authorization code + PKCE.
    $body = @{ grant_type = "password"; client_id = "demo-cli"; username = $User; password = "dev-only-$User" }
    (Invoke-RestMethod -Method Post "$Keycloak/protocol/openid-connect/token" -ContentType "application/x-www-form-urlencoded" -Body $body).access_token
}

function Get-DelegatedToken([string]$User, [string]$Agent) {
    $body = @{
        grant_type         = "urn:ietf:params:oauth:grant-type:token-exchange"
        client_id          = $Agent
        client_secret      = $Secrets[$Agent]
        subject_token      = (Get-UserToken $User)
        subject_token_type = "urn:ietf:params:oauth:token-type:access_token"
    }
    (Invoke-RestMethod -Method Post "$Sts/connect/token" -ContentType "application/x-www-form-urlencoded" -Body $body).access_token
}

function Get-AgentToken([string]$Agent) {
    $body = @{ grant_type = "client_credentials"; client_id = $Agent; client_secret = $Secrets[$Agent] }
    (Invoke-RestMethod -Method Post "$Sts/connect/token" -ContentType "application/x-www-form-urlencoded" -Body $body).access_token
}

# Idempotency keys are unique per run, so the demo can be re-run against the same stack.
$run = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$Results = New-Object System.Collections.Generic.List[object]

function Add-Result([string]$Label, $r, [string]$Expect, [string]$ExpectShadow) {
    $relationship = ($r.stages | Where-Object { $_.stage -eq "Relationship" }).detail
    $ok = ($r.decision -eq $Expect) -and ("$($r.shadowDecision)" -eq $ExpectShadow)
    $decision = if ($r.shadowDecision) { "$($r.decision) (shadow: $($r.shadowDecision))" } else { $r.decision }
    $Results.Add([pscustomobject]@{
        Scenario = $Label
        Decision = $decision
        Expected = if ($ExpectShadow) { "$Expect (shadow: $ExpectShadow)" } else { $Expect }
        OK       = if ($ok) { "yes" } else { "NO" }
        Reason   = $r.reasons[0].code
        FGA      = $relationship
        Ms       = [math]::Round($r.durationMs, 1)
    })
}

function Invoke-Decision([string]$Label, [string]$Token, [string]$Tool, [hashtable]$Arguments, [string]$Expect, [string]$ExpectShadow = "", [hashtable]$Headers = @{}) {
    $body = @{ tool = $Tool; arguments = $Arguments } | ConvertTo-Json -Depth 5
    $Headers["Authorization"] = "Bearer $Token"
    $r = Invoke-RestMethod -Method Post "$Pdp/v1/decisions" -Headers $Headers -ContentType "application/json" -Body $body
    Add-Result $Label $r $Expect $ExpectShadow
    return $r
}

Wait-Ready
$idp = if ($UseDevLogin) { "STS dev login" } else { "Keycloak" }
Write-Host "Signing users in with $idp and exchanging tokens at the STS ($Sts)..." -ForegroundColor Cyan
$aliceInvoice = Get-DelegatedToken "alice" "invoice-assistant"
$bobInvoice   = Get-DelegatedToken "bob"   "invoice-assistant"
$bobSupport   = Get-DelegatedToken "bob"   "support-copilot"
$carolSupport = Get-DelegatedToken "carol" "support-copilot"
$reportBot    = Get-AgentToken "report-bot"
$admin        = Get-AgentToken "gateway-admin"
$pepToken     = Get-AgentToken "gateway-proxy"

Write-Host "Asking the decision service ($Pdp)..." -ForegroundColor Cyan
# invoice-assistant (delegated, tier 3) for alice (finance)
Invoke-Decision "alice/invoice-assistant: read INV-42"           $aliceInvoice "invoices.get" @{ invoiceId = "INV-42" } "Permit" | Out-Null
Invoke-Decision "alice/invoice-assistant: pay 500 on INV-42"     $aliceInvoice "payments.pay" @{ invoiceId = "INV-42"; amount = 500; currency = "USD" } "PermitWithObligations" | Out-Null
Invoke-Decision "alice/invoice-assistant: pay 1,200 on INV-42"   $aliceInvoice "payments.pay" @{ invoiceId = "INV-42"; amount = 1200; currency = "USD" } "RequireApproval" | Out-Null
Invoke-Decision "alice/invoice-assistant: pay 6,000 (limit 5k)"  $aliceInvoice "payments.pay" @{ invoiceId = "INV-42"; amount = 6000; currency = "USD" } "Deny" | Out-Null
Invoke-Decision "alice/invoice-assistant: email internal"        $aliceInvoice "email.send"   @{ to = "ap@contoso.com"; subject = "Remittance" } "PermitWithObligations" | Out-Null
Invoke-Decision "alice/invoice-assistant: email external"        $aliceInvoice "email.send"   @{ to = "billing@fabrikam.com"; subject = "Remittance" } "RequireApproval" | Out-Null
Invoke-Decision "alice/invoice-assistant: search KB (not granted)" $aliceInvoice "kb.search"  @{ query = "vpn" } "Deny" | Out-Null
# bob (support) through the same agent: the agent may pay, bob may not
Invoke-Decision "bob/invoice-assistant: pay 100 on INV-42"       $bobInvoice   "payments.pay" @{ invoiceId = "INV-42"; amount = 100; currency = "USD" } "Deny" | Out-Null
# support-copilot (delegated, tier 2)
Invoke-Decision "bob/support-copilot: search KB"                 $bobSupport   "kb.search"      @{ query = "reset vpn" } "Permit" | Out-Null
Invoke-Decision "bob/support-copilot: ticket in support queue"   $bobSupport   "tickets.create" @{ queue = "support"; title = "VPN down" } "PermitWithObligations" | Out-Null
Invoke-Decision "bob/support-copilot: ticket in finance queue"   $bobSupport   "tickets.create" @{ queue = "finance"; title = "Refund" } "Deny" | Out-Null
Invoke-Decision "bob/support-copilot: read INV-77 (no access)"   $bobSupport   "invoices.get"   @{ invoiceId = "INV-77" } "Deny" | Out-Null
Invoke-Decision "carol/support-copilot: consent expired"         $carolSupport "kb.search"      @{ query = "printer" } "Deny" | Out-Null
# report-bot (autonomous, tier 1)
Invoke-Decision "report-bot: read INV-42"                        $reportBot    "invoices.get" @{ invoiceId = "INV-42" } "Permit" | Out-Null
Invoke-Decision "report-bot: read INV-42 again (cached)"         $reportBot    "invoices.get" @{ invoiceId = "INV-42" } "Permit" | Out-Null
Invoke-Decision "report-bot: read INV-77 (no access)"            $reportBot    "invoices.get" @{ invoiceId = "INV-77" } "Deny" | Out-Null
Invoke-Decision "report-bot: pay (tier too low)"                 $reportBot    "payments.pay" @{ invoiceId = "INV-42"; amount = 10; currency = "USD" } "Deny" | Out-Null

# Shadow mode: analytics.query is newly onboarded and has no grants yet; calls go through, the audit shows what would be denied.
Invoke-Decision "bob/support-copilot: analytics.query (shadow)" $bobSupport "analytics.query" @{ query = "tickets per week" } "Permit" "Deny" | Out-Null

# Batch: three tool calls planned in one agent turn, decided in one round trip.
$batchBody = @{ requests = @(
    @{ tool = "invoices.get"; arguments = @{ invoiceId = "INV-42" } },
    @{ tool = "payments.pay"; arguments = @{ invoiceId = "INV-42"; amount = 1200; currency = "USD" } },
    @{ tool = "kb.search";    arguments = @{ query = "vpn" } }
) } | ConvertTo-Json -Depth 6
$batch = Invoke-RestMethod -Method Post "$Pdp/v1/decisions:batch" -Headers @{ Authorization = "Bearer $aliceInvoice" } -ContentType "application/json" -Body $batchBody
$expectBatch = "Permit", "RequireApproval", "Deny"
for ($i = 0; $i -lt 3; $i++) { Add-Result ("batch[{0}] alice/invoice-assistant: {1}" -f $i, $batch.results[$i].reasons[0].code) $batch.results[$i] $expectBatch[$i] "" }

# Enforcement point identity: the proxy asks for the agent and is recorded in the audit.
$viaPep = Invoke-Decision "report-bot via gateway-proxy: read INV-42" $reportBot "invoices.get" @{ invoiceId = "INV-42" } "Permit" "" @{ "X-Pep-Authorization" = "Bearer $pepToken" }
$pepRecord = Invoke-RestMethod "$Pdp/v1/audit/decisions/$($viaPep.decisionId)" -Headers @{ Authorization = "Bearer $admin" }
$pepOk = $pepRecord.enforcementPoint -eq "pep:gateway-proxy"
$Results.Add([pscustomobject]@{ Scenario = "audit names the PEP"; Decision = "$($pepRecord.enforcementPoint)"; Expected = "pep:gateway-proxy"; OK = $(if ($pepOk) { "yes" } else { "NO" }) })
$status = 0
try { Invoke-RestMethod -Method Post "$Pdp/v1/decisions" -Headers @{ Authorization = "Bearer $reportBot"; "X-Pep-Authorization" = "Bearer $reportBot" } -ContentType "application/json" -Body '{"tool":"kb.search","arguments":{"query":"x"}}' | Out-Null; $status = 200 }
catch { $status = [int]$_.Exception.Response.StatusCode }
$Results.Add([pscustomobject]@{ Scenario = "agent token as PEP token is refused"; Decision = "HTTP $status"; Expected = "HTTP 401"; OK = $(if ($status -eq 401) { "yes" } else { "NO" }) })

# Through the gateway proxy: the agent calls /tools/..., the proxy decides, swaps the agent token for a
# 60-second token only that tool accepts, and forwards. The tool APIs have no published ports.
function Invoke-Tool([string]$Label, [string]$Method, [string]$Path, [string]$Token, $Body, [int]$Expect, [hashtable]$Headers = @{}) {
    if ($Token) { $Headers["Authorization"] = "Bearer $Token" }
    $params = @{ Method = $Method; Uri = "$Proxy$Path"; Headers = $Headers; UseBasicParsing = $true }
    if ($null -ne $Body) { $params.ContentType = "application/json"; $params.Body = ($Body | ConvertTo-Json -Depth 5) }
    $status = 0; $content = $null
    try { $resp = Invoke-WebRequest @params; $status = [int]$resp.StatusCode; $content = $resp.Content | ConvertFrom-Json }
    catch { if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode } else { throw } }
    $Results.Add([pscustomobject]@{ Scenario = $Label; Decision = "HTTP $status"; Expected = "HTTP $Expect"; OK = $(if ($status -eq $Expect) { "yes" } else { "NO" }) })
    return $content
}

$inv = Invoke-Tool "proxy: alice/invoice-assistant GET invoice INV-42" GET "/tools/invoices/INV-42" $aliceInvoice $null 200
$seenOk = $inv.seenBy.subject -eq "user:alice" -and $inv.seenBy.actors[0] -eq "agent:invoice-assistant" -and $inv.seenBy.decisionId -like "dec_*"
$Results.Add([pscustomobject]@{ Scenario = "tool saw user + agent + decision"; Decision = "$($inv.seenBy.subject) via $($inv.seenBy.actors -join ",")"; Expected = "user:alice via agent:invoice-assistant"; OK = $(if ($seenOk) { "yes" } else { "NO" }) })
Invoke-Tool "proxy: bob/support-copilot GET INV-77 (no access)" GET "/tools/invoices/INV-77" $bobSupport $null 403 | Out-Null
Invoke-Tool "proxy: no agent token"                      GET  "/tools/invoices/INV-42" $null $null 401 | Out-Null
Invoke-Tool "proxy: ticket without Idempotency-Key"      POST "/tools/queues/support/tickets" $bobSupport @{ title = "VPN down" } 428 | Out-Null
$t1 = Invoke-Tool "proxy: ticket in support queue"       POST "/tools/queues/support/tickets" $bobSupport @{ title = "VPN down" } 201 @{ "Idempotency-Key" = "demo-vpn-1-$run" }
$t2 = Invoke-Tool "proxy: same ticket retried (same key)" POST "/tools/queues/support/tickets" $bobSupport @{ title = "VPN down" } 200 @{ "Idempotency-Key" = "demo-vpn-1-$run" }
$Results.Add([pscustomobject]@{ Scenario = "retry returned the same ticket"; Decision = "$($t1.id) / $($t2.id)"; Expected = "same id"; OK = $(if ($t1.id -and $t1.id -eq $t2.id) { "yes" } else { "NO" }) })
Invoke-Tool "proxy: ticket in finance queue"             POST "/tools/queues/finance/tickets" $bobSupport @{ title = "Refund" } 403 @{ "Idempotency-Key" = "demo-refund-1-$run" } | Out-Null
Invoke-Tool "proxy: body tries to change the queue"      POST "/tools/queues/support/tickets" $bobSupport @{ queue = "finance"; title = "x" } 400 @{ "Idempotency-Key" = "demo-x-1-$run" } | Out-Null
Invoke-Tool "proxy: tool with no HTTP route"             POST "/tools/payments" $aliceInvoice @{ amount = 10 } 404 | Out-Null

# Through the gateway MCP proxy: agents connect to one MCP endpoint and see only registered, pin-verified
# tools they may use. Calls are decided, obligations met, and forwarded with a tool token.
function Add-Check([string]$Label, [string]$Got, [string]$Want) {
    $Results.Add([pscustomobject]@{ Scenario = $Label; Decision = $Got; Expected = $Want; OK = $(if ($Got -eq $Want) { "yes" } else { "NO" }) })
}
$script:rpcId = 100
function Invoke-Mcp([string]$Token, [string]$Method, $Params, [string]$Key) {
    $script:rpcId++
    $headers = @{ Authorization = "Bearer $Token"; Accept = "application/json, text/event-stream" }
    if ($Key) { $headers["Idempotency-Key"] = $Key }
    $body = @{ jsonrpc = "2.0"; id = $script:rpcId; method = $Method; params = $Params } | ConvertTo-Json -Depth 8 -Compress
    $resp = Invoke-WebRequest -UseBasicParsing -Method Post "$McpProxy/mcp" -Headers $headers -ContentType "application/json" -Body $body
    $data = ($resp.Content -split "`n" | Where-Object { $_ -like "data: *" } | Select-Object -First 1)
    if ($data) { $data = $data.Substring(6) } else { $data = $resp.Content }
    return ($data | ConvertFrom-Json).result
}
function Invoke-McpTool([string]$Label, [string]$Token, [string]$Tool, [hashtable]$Arguments, [string]$Key, [string]$Expect) {
    $r = Invoke-Mcp $Token "tools/call" @{ name = $Tool; arguments = $Arguments } $Key
    $payload = $r.content[0].text | ConvertFrom-Json
    $got = if ($r.isError) { $payload.error } else { "ok" }
    Add-Check $Label $got $Expect
    return $payload
}

# RFC 9728: an unauthenticated client is pointed to the protected resource metadata.
$challenge = ""
try { Invoke-WebRequest -UseBasicParsing -Method Post "$McpProxy/mcp" -ContentType "application/json" -Body "{}" | Out-Null }
catch {
    $resp = $_.Exception.Response
    $challenge = try { "$($resp.Headers['WWW-Authenticate'])" } catch { "" }
    if (-not $challenge) { $challenge = "$($resp.Headers.WwwAuthenticate)" }
}
Add-Check "mcp: no token -> 401 with resource_metadata" $(if ($challenge -like "*resource_metadata=*") { "points to metadata" } else { "missing: $challenge" }) "points to metadata"
$prm = Invoke-RestMethod "$McpProxy/.well-known/oauth-protected-resource/mcp"
Add-Check "mcp: RFC 9728 metadata names the resource" $prm.resource "$McpProxy/mcp"
$catalog = (Invoke-RestMethod "$McpProxy/").tools
Add-Check "mcp: upstream tools match their pins" (($catalog | ForEach-Object { "$($_.tool)=$($_.status)" }) -join ", ") "payments.pay=Verified, email.send=Verified"

$aliceList = (Invoke-Mcp $aliceInvoice "tools/list" @{}).tools.name -join ","
Add-Check "mcp: tools/list for alice/invoice-assistant" $aliceList "email.send,payments.pay"
$bobList = (Invoke-Mcp $bobSupport "tools/list" @{}).tools.name -join ","
Add-Check "mcp: tools/list for bob/support-copilot" $(if ($bobList) { $bobList } else { "(none)" }) "(none)"

$pay1 = Invoke-McpTool "mcp: alice pays 500 on INV-42"            $aliceInvoice "payments.pay" @{ invoiceId = "INV-42"; amount = 500; currency = "USD" } "demo-pay-1-$run" "ok"
$pay2 = Invoke-McpTool "mcp: same payment retried (same key)"     $aliceInvoice "payments.pay" @{ invoiceId = "INV-42"; amount = 500; currency = "USD" } "demo-pay-1-$run" "ok"
Add-Check "mcp: retry returned the same payment" $(if ($pay1.paymentId -and $pay1.paymentId -eq $pay2.paymentId) { "same payment for $($pay1.requestedFor)" } else { "$($pay1.paymentId) / $($pay2.paymentId)" }) "same payment for user:alice"
Invoke-McpTool "mcp: payment without Idempotency-Key"              $aliceInvoice "payments.pay" @{ invoiceId = "INV-42"; amount = 500; currency = "USD" } "" "idempotency_key_required" | Out-Null
Invoke-McpTool "mcp: alice pays 1,200 (needs approval)"            $aliceInvoice "payments.pay" @{ invoiceId = "INV-42"; amount = 1200; currency = "USD" } "demo-pay-2-$run" "approval_required" | Out-Null
Invoke-McpTool "mcp: bob pays via invoice-assistant"               $bobInvoice   "payments.pay" @{ invoiceId = "INV-42"; amount = 100; currency = "USD" } "demo-pay-3-$run" "access_denied" | Out-Null
Invoke-McpTool "mcp: alice emails ap@contoso.com"                  $aliceInvoice "email.send"   @{ to = "ap@contoso.com"; subject = "Remittance" } "demo-mail-1-$run" "ok" | Out-Null
Invoke-McpTool "mcp: alice emails outside contoso.com"             $aliceInvoice "email.send"   @{ to = "billing@fabrikam.com"; subject = "Remittance" } "demo-mail-2-$run" "approval_required" | Out-Null
Invoke-McpTool "mcp: unregistered upstream tool export_contacts"   $aliceInvoice "export_contacts" @{} "demo-x-$run" "tool_unavailable" | Out-Null

# Kill switch: stop support-copilot everywhere, then restore it.
$adminHeaders = @{ Authorization = "Bearer $admin" }
Invoke-RestMethod -Method Post "$Pdp/v1/killswitch" -Headers $adminHeaders -ContentType "application/json" `
    -Body (@{ scope = "Agent"; target = "support-copilot"; reason = "demo incident" } | ConvertTo-Json) | Out-Null
Invoke-Decision "KILL SWITCH on support-copilot: search KB"      $bobSupport   "kb.search" @{ query = "reset vpn" } "Deny" | Out-Null
Invoke-RestMethod -Method Delete "$Pdp/v1/killswitch/Agent/support-copilot" -Headers $adminHeaders | Out-Null
Invoke-Decision "kill switch lifted: search KB"                  $bobSupport   "kb.search" @{ query = "reset vpn" } "Permit" | Out-Null

$Results | Format-Table -AutoSize -Wrap

$verify = Invoke-RestMethod "$Pdp/v1/audit/verify" -Headers $adminHeaders
Write-Host ("Audit chain: valid={0}, records={1} ({2})" -f $verify.valid, $verify.recordsChecked, $verify.message) -ForegroundColor Cyan

$failed = @($Results | Where-Object { $_.OK -ne "yes" }).Count
if ($failed -gt 0) { Write-Host "$failed scenario(s) did not match the expected decision." -ForegroundColor Red; exit 1 }
Write-Host "All $($Results.Count) scenarios returned the expected decision." -ForegroundColor Green
