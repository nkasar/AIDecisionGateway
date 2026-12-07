<#
.SYNOPSIS
  End-to-end walk through the decision gateway: sign in -> token exchange -> decision -> audit.
  Runs 3 agents against 5 tools and prints each decision. Works in Windows PowerShell 5.1 and PowerShell 7.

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
}

function Wait-Ready {
    $urls = @("$Sts/health", "$Pdp/health")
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

$Results = New-Object System.Collections.Generic.List[object]

function Invoke-Decision([string]$Label, [string]$Token, [string]$Tool, [hashtable]$Arguments, [string]$Expect) {
    $body = @{ tool = $Tool; arguments = $Arguments } | ConvertTo-Json -Depth 5
    $r = Invoke-RestMethod -Method Post "$Pdp/v1/decisions" -Headers @{ Authorization = "Bearer $Token" } -ContentType "application/json" -Body $body
    $relationship = ($r.stages | Where-Object { $_.stage -eq "Relationship" }).detail
    $Results.Add([pscustomobject]@{
        Scenario = $Label
        Decision = $r.decision
        Expected = $Expect
        OK       = if ($r.decision -eq $Expect) { "yes" } else { "NO" }
        Reason   = $r.reasons[0].code
        FGA      = $relationship
        Ms       = [math]::Round($r.durationMs, 1)
    })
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
