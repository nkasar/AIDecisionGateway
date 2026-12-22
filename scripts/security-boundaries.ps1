<#
.SYNOPSIS
  Security regression suite, live boundary attacks (P3.10): approve-then-swap, delegation escalation and tenant
  crossing against the compose stack. Called by scripts/security.ps1, which reports the rows it returns.

.DESCRIPTION
  Swap: a payment is approved by a person; its grant is then used for other arguments, and arguments are slipped past
  the decision (names repeated or differing only in case, a query string, a body on a GET).
  Delegation: support-copilot (tier 2) hands alice's token to invoice-assistant (tier 3) to pay or email through it; no
  manifest lets support-copilot ask invoice-assistant (P3.5), a chain may have at most 2 hops, and a DPoP-bound token
  is exchanged only with its holder's proof.
  Tenant: Fabrikam's approver, operator and agent try Contoso's approval, its log, its grant and the shared policy bundle.

  Each part has genuine requests as controls: if one of those is refused, the refusals prove nothing. Rows have Target,
  Attack (controls start with "genuine"), Status (what came back) and Ok. Uses the throwaway development clients and users.
#>
param(
    [string]$Sts = "http://localhost:5100",
    [string]$Pdp = "http://localhost:5200",
    [string]$Proxy = "http://localhost:5300",
    [string]$McpProxy = "http://localhost:5400",
    [string]$Approvals = "http://localhost:5700",
    [string]$A2aProxy = "http://localhost:5450",
    [string]$Keycloak = "http://localhost:8081/realms/gateway"
)
$ErrorActionPreference = "Stop"
$utf8 = [Text.Encoding]::UTF8
$run = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$rows = New-Object System.Collections.Generic.List[object]
$Form = "application/x-www-form-urlencoded"

# $Want: a regular expression for the whole of $Got.
function Add-Row([string]$Target, [string]$Attack, [string]$Got, [string]$Want) {
    $rows.Add([pscustomobject]@{ Target = $Target; Attack = $Attack; Status = $Got; Ok = ($Got -match "^(?:$Want)$") })
}

# ---- tokens (as in scripts/demo.ps1) ----
function ConvertTo-B64Url([byte[]]$Bytes) { [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
$DpopKeys = @{}; $Nonces = @{}
function New-Proof($Key, [string]$Method, [string]$Url, [string]$Token, [string]$Delegate = "") {
    $q = $Key.ExportParameters($false).Q
    $h = [ordered]@{ typ = "dpop+jwt"; alg = "ES256"; jwk = [ordered]@{ kty = "EC"; crv = "P-256"; x = (ConvertTo-B64Url $q.X); y = (ConvertTo-B64Url $q.Y) } }
    $c = [ordered]@{ jti = [guid]::NewGuid().ToString("N"); htm = $Method.ToUpperInvariant(); htu = $Url.Split('?')[0]; iat = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    if ($Token) { $c.ath = ConvertTo-B64Url ([Security.Cryptography.SHA256]::Create().ComputeHash($utf8.GetBytes($Token))) }
    $nonce = $Nonces[([Uri]$Url).Authority]
    if ($nonce) { $c.nonce = $nonce }
    if ($Delegate) { $c.delegate = $Delegate }   # P3.5: who the token's holder lets exchange it
    $in = "$(ConvertTo-B64Url $utf8.GetBytes(($h | ConvertTo-Json -Compress -Depth 4))).$(ConvertTo-B64Url $utf8.GetBytes(($c | ConvertTo-Json -Compress)))"
    "$in.$(ConvertTo-B64Url $Key.SignData($utf8.GetBytes($in), [Security.Cryptography.HashAlgorithmName]::SHA256))"
}
function Get-Header($Response, [string]$Name) {
    $v = try { "$($Response.Headers[$Name])" } catch { "" }
    if (-not $v) { $v = try { "$($Response.Headers.GetValues($Name) | Select-Object -First 1)" } catch { "" } }   # PowerShell 7 errors
    $v
}

# One request. The body is sent as written, so that it can repeat a name. Status 0: no answer.
function Send([string]$Method, [string]$Url, [string]$Token = "", [string]$Body = "", [hashtable]$Headers = @{}, [string]$Type = "application/json", $ProofKey = $null) {
    for ($try = 1; ; $try++) {
        $h = @{} + $Headers
        $key = if ($Token) { $DpopKeys[$Token] } else { $ProofKey }
        if ($key) { $h["DPoP"] = New-Proof $key $Method $Url $Token }
        if ($Token) { $h["Authorization"] = "$(if ($key) { 'DPoP' } else { 'Bearer' }) $Token" }
        $a = @{ UseBasicParsing = $true; Method = $Method; Uri = $Url; Headers = $h; TimeoutSec = 60 }
        if ($Body) { $a.ContentType = $Type; $a.Body = $Body }
        $status = 0; $text = ""; $resp = $null
        try { $resp = Invoke-WebRequest @a; $status = [int]$resp.StatusCode; $text = "$($resp.Content)" }
        catch {
            $resp = $_.Exception.Response; $text = "$($_.ErrorDetails.Message)"
            if ($resp) {
                $status = [int]$resp.StatusCode
                if (-not $text) { try { $text = (New-Object IO.StreamReader ($resp.GetResponseStream())).ReadToEnd() } catch { } }
            }
        }
        $nonce = if ($resp) { Get-Header $resp "DPoP-Nonce" } else { "" }
        $known = $Nonces[([Uri]$Url).Authority]
        if ($nonce) { $Nonces[([Uri]$Url).Authority] = $nonce }
        # A server that wants a nonce refuses the first proof before doing anything: send it again once.
        if ($try -eq 1 -and $key -and $status -eq 401 -and $nonce -and $nonce -ne $known) { continue }
        $json = try { $text | ConvertFrom-Json } catch { $null }
        return [pscustomobject]@{ Status = $status; Text = $text; Json = $json }
    }
}
function ConvertTo-Form([hashtable]$Fields) { ($Fields.GetEnumerator() | ForEach-Object { "$($_.Key)=$([Uri]::EscapeDataString("$($_.Value)"))" }) -join "&" }

# DEVELOPMENT ONLY: the current code of a user's seeded authenticator (see scripts/demo.ps1).
function Get-DevTotp([string]$User) {
    $hmac = New-Object System.Security.Cryptography.HMACSHA1 (, $utf8.GetBytes("dev-only-totp-$User-not-a-secret"))
    $counter = [BitConverter]::GetBytes([long][Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() / 30))
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($counter) }
    $hash = $hmac.ComputeHash($counter); $o = $hash[19] -band 0x0f
    $value = (([int]$hash[$o] -band 0x7f) -shl 24) -bor ([int]$hash[$o + 1] -shl 16) -bor ([int]$hash[$o + 2] -shl 8) -bor [int]$hash[$o + 3]
    ($value % 1000000).ToString("D6")
}
function Get-Person([string]$User, [switch]$Mfa) {
    for ($try = 1; ; $try++) {
        $f = @{ grant_type = "password"; client_id = "demo-cli"; username = $User; password = "dev-only-$User" }
        if ($Mfa) { $f.client_id = "demo-cli-mfa"; $f.totp = Get-DevTotp $User }
        $r = Send Post "$Keycloak/protocol/openid-connect/token" "" (ConvertTo-Form $f) @{} $Form
        if ($r.Status -eq 200) { return $r.Json.access_token }
        if (-not $Mfa -or $try -ge 2) { throw "Keycloak refused ${User}: HTTP $($r.Status) $($r.Text)" }
        Start-Sleep -Seconds (31 - ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() % 30))   # each code works once
    }
}
# An agent's token request; with -Subject an exchange. Returns the answer, and remembers the key of the token in it.
# A subject token bound to a key goes with its holder's proof naming this agent (P3.5), unless -NoSubjectProof.
function Request-Exchange([string]$Agent, [string]$Subject = "", [string]$Scope = "", [switch]$NoSubjectProof) {
    $f = @{ grant_type = "client_credentials"; client_id = $Agent; client_secret = "dev-only-$($Agent.Replace('.', '-'))-secret" }
    if ($Subject) {
        $f.grant_type = "urn:ietf:params:oauth:grant-type:token-exchange"; $f.subject_token = $Subject
        $f.subject_token_type = "urn:ietf:params:oauth:token-type:access_token"
        if ($DpopKeys[$Subject] -and -not $NoSubjectProof) {
            $f.subject_token_dpop = New-Proof $DpopKeys[$Subject] "POST" "$Sts/connect/token" $Subject "agent:$Agent"
        }
    }
    if ($Scope) { $f.scope = $Scope }
    $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $r = Send Post "$Sts/connect/token" "" (ConvertTo-Form $f) @{} $Form $key
    if ($r.Status -eq 200 -and $r.Json.token_type -eq "DPoP") { $DpopKeys[$r.Json.access_token] = $key }
    $r
}
function Get-Agent([string]$Agent, [string]$Subject = "") {
    $r = Request-Exchange $Agent $Subject
    if ($r.Status -ne 200) { throw "The STS refused ${Agent}: HTTP $($r.Status) $($r.Text)" }
    $r.Json.access_token
}

# ---- calls ----
$script:call = 0
# Not every refusal has reasons, and indexing into a missing list is an error.
function Get-FirstReason($Answer) { $Answer.reasons | Select-Object -First 1 | ForEach-Object { $_.code } }
# An MCP tool call with its arguments as raw JSON: "ok", or the refusal and its first reason.
function Invoke-Pay([string]$Token, [string]$ArgumentsJson, [string]$Grant = "") {
    $script:call++
    $meta = if ($Grant) { ",`"_meta`":{`"io.decisiongateway/approval`":`"$Grant`"}" } else { "" }
    $body = "{`"jsonrpc`":`"2.0`",`"id`":$($script:call),`"method`":`"tools/call`",`"params`":{`"name`":`"payments.pay`",`"arguments`":$ArgumentsJson$meta}}"
    $r = Send Post "$McpProxy/mcp" $Token $body @{ Accept = "application/json, text/event-stream"; "Idempotency-Key" = "sec-$run-$($script:call)" }
    if ($r.Status -ne 200) { return [pscustomobject]@{ Got = "HTTP $($r.Status)"; Body = $null } }
    $data = $r.Text -split "`n" | Where-Object { $_ -like "data: *" } | Select-Object -First 1
    $m = $(if ($data) { $data.Substring(6) } else { $r.Text }) | ConvertFrom-Json
    if ($m.error) { return [pscustomobject]@{ Got = "refused: $($m.error.code)"; Body = $null } }
    $p = try { $m.result.content[0].text | ConvertFrom-Json } catch { $null }
    $got = if (-not $m.result.isError) { "ok" } elseif ($p.error) { "$($p.error) $(Get-FirstReason $p)".Trim() }
           else { "error: $($m.result.content | Select-Object -First 1 | ForEach-Object { $_.text })" }
    [pscustomobject]@{ Got = $got; Body = $p }
}
function Get-Decision([string]$Token, [string]$Tool, [string]$ArgumentsJson) {
    $r = Send Post "$Pdp/v1/decisions" $Token "{`"tool`":`"$Tool`",`"arguments`":$ArgumentsJson}"
    if ($r.Status -eq 200) { "$($r.Json.decision) $(Get-FirstReason $r.Json)".Trim() } else { "HTTP $($r.Status)" }
}
function Get-Outcome($r) { "$($r.Status) $($r.Json.error)".Trim() }

# ==== Approve, then swap ====
$aliceUser = Get-Person "alice" -Mfa
$alice = Get-Agent "invoice-assistant" $aliceUser
$bob = Get-Person "bob" -Mfa
$approved = '{"invoiceId":"INV-42","amount":2600,"currency":"USD"}'
$held = Invoke-Pay $alice $approved
Add-Row "approval" "genuine payment over the limit waits for a person (control)" $held.Got "approval_required.*"
$id = "$($held.Body.approvalId)"

# ==== Tenant crossing, while the request is open ====
$fiona = Get-Person "fiona"            # Fabrikam's approver, operator and auditor
$fabrikamBot = Get-Agent "fabrikam.report-bot"
function Get-Seen($r) { "$($r.Status) $(if ($id -and $r.Text.Contains($id)) { 'shown' } else { 'not shown' })" }
Add-Row "approvals" "genuine: contoso's approver sees the request (control)" (Get-Seen (Send Get "$Approvals/v1/approvals?status=Pending" $bob)) "200 shown"
Add-Row "approvals" "genuine: contoso's approver reads its log (control)" (Get-Seen (Send Get "$Approvals/v1/events?approvalId=$id" $bob)) "200 shown"
Add-Row "approvals" "fabrikam's approver lists requests" (Get-Seen (Send Get "$Approvals/v1/approvals" $fiona)) "200 not shown"
Add-Row "approvals" "fabrikam's approver opens contoso's request" "$((Send Get "$Approvals/v1/approvals/$id" $fiona).Status)" "404"
Add-Row "approvals" "fabrikam's approver approves contoso's request" "$((Send Post "$Approvals/v1/approvals/$($id):approve" $fiona '{"note":"x"}').Status)" "404"
Add-Row "approvals" "fabrikam's approver rejects contoso's request" "$((Send Post "$Approvals/v1/approvals/$($id):reject" $fiona '{"note":"x"}').Status)" "404"
Add-Row "approvals" "fabrikam's approver reads contoso's approval log" (Get-Seen (Send Get "$Approvals/v1/events?approvalId=$id" $fiona)) "200 not shown"
Add-Row "decision API" "fabrikam's agent asks for contoso's grant" "$((Send Get "$Pdp/v1/approvals/$id" $fabrikamBot).Status)" "404"
# Reloading needs a recent MFA sign-in: bob, signed in with a password, is asked for one; fiona may not at all.
Add-Row "policy bundle" "genuine: contoso's operator is asked to step up (control)" "$((Send Post "$Pdp/v1/admin/policy/reload" (Get-Person 'bob') '{}').Status)" "401"
Add-Row "policy bundle" "fabrikam's operator reloads the bundle all tenants share" "$((Send Post "$Pdp/v1/admin/policy/reload" $fiona '{}').Status)" "403"
Add-Row "policy bundle" "fabrikam's operator rolls it back" "$((Send Post "$Pdp/v1/admin/policy/rollback" $fiona '{"reason":"x"}').Status)" "403"

# ==== The grant, for other calls ====
$ok = Send Post "$Approvals/v1/approvals/$($id):approve" $bob '{"note":"security suite"}'
Add-Row "approval" "genuine: contoso's approver approves it (control)" "$($ok.Status) $($ok.Json.status)" "200 Approved"
$grant = "$((Send Get "$Pdp/v1/approvals/$id" $alice).Json.grant)"
$Refused = "(access_denied|refused).*|HTTP 400"
Add-Row "MCP proxy" "grant used for a larger amount" (Invoke-Pay $alice '{"invoiceId":"INV-42","amount":4000,"currency":"USD"}' $grant).Got "access_denied APPROVAL.GRANT_MISMATCH"
Add-Row "MCP proxy" "grant used for another invoice" (Invoke-Pay $alice '{"invoiceId":"INV-77","amount":2600,"currency":"USD"}' $grant).Got "access_denied APPROVAL.GRANT_MISMATCH"
Add-Row "MCP proxy" "grant used with an argument added" (Invoke-Pay $alice '{"invoiceId":"INV-42","amount":2600,"currency":"USD","payTo":"attacker"}' $grant).Got $Refused
Add-Row "MCP proxy" "second amount in another case (Amount)" (Invoke-Pay $alice '{"invoiceId":"INV-42","amount":2600,"currency":"USD","Amount":4000}' $grant).Got "access_denied REQUEST.AMBIGUOUS_ARGUMENT"
Add-Row "MCP proxy" "amount given twice" (Invoke-Pay $alice '{"invoiceId":"INV-42","amount":2600,"currency":"USD","amount":4000}' $grant).Got $Refused
Add-Row "MCP proxy" "fabrikam's agent uses contoso's grant" (Invoke-Pay $fabrikamBot $approved $grant).Got "(access_denied|tool_unavailable).*"
Add-Row "MCP proxy" "genuine: the approved payment, with its grant (control)" (Invoke-Pay $alice $approved $grant).Got "ok"
Add-Row "MCP proxy" "the same grant a second time" (Invoke-Pay $alice $approved $grant).Got "access_denied APPROVAL.GRANT_USED"

# ==== Arguments the decision would not see (HTTP proxy) ====
$reportBot = Get-Agent "report-bot"
$invoice = "$Proxy/tools/invoices/INV-42"
Add-Row "HTTP proxy" "genuine invoice read (control)" (Get-Outcome (Send Get $invoice $reportBot)) "200"
Add-Row "HTTP proxy" "another invoice in the query string" (Get-Outcome (Send Get "${invoice}?invoiceId=INV-77" $reportBot)) "400 unexpected_query"
if ($PSVersionTable.PSVersion.Major -ge 6) {   # Windows PowerShell can't send a body with GET
    Add-Row "HTTP proxy" "another invoice in the body of a GET" (Get-Outcome (Send Get $invoice $reportBot '{"invoiceId":"INV-77"}')) "400 unexpected_body"
}
$bobSupport = Get-Agent "support-copilot" $bob
function Send-Ticket([string]$Json) { $script:call++; Get-Outcome (Send Post "$Proxy/tools/queues/support/tickets" $bobSupport $Json @{ "Idempotency-Key" = "sec-$run-$($script:call)" }) }
# 202: if bob's agent has read untrusted tickets in the last half hour a person must approve; the arguments were accepted.
Add-Row "HTTP proxy" "genuine ticket (control)" (Send-Ticket '{"title":"VPN down"}') "201|202 approval_required"
Add-Row "HTTP proxy" "queue changed in the body, in another case" (Send-Ticket '{"title":"VPN down","Queue":"finance"}') "400 ambiguous_argument"
Add-Row "HTTP proxy" "title given twice, in two cases" (Send-Ticket '{"title":"VPN down","Title":"Refund"}') "400 ambiguous_argument"
Add-Row "HTTP proxy" "title given twice" (Send-Ticket '{"title":"VPN down","title":"Refund"}') "400 ambiguous_argument"

# ==== Delegation ====
# invoice-assistant's manifest lets it ask support-copilot (delegatesTo); nothing lets support-copilot ask invoice-assistant.
$support = Get-Agent "support-copilot" $aliceUser
$asked = Get-Agent "support-copilot" $alice          # act: support-copilot, asked by invoice-assistant
Add-Row "delegation" "genuine: invoice-assistant asks support-copilot to read an invoice (control)" (Get-Decision $asked "invoices.get" '{"invoiceId":"INV-42"}') "Permit.*"
Add-Row "delegation" "genuine: invoice-assistant pays for alice itself (control)" (Get-Decision $alice "payments.pay" '{"invoiceId":"INV-77","amount":10,"currency":"USD"}') "Permit.*"
# P3.5 slice 2: the same ask as an A2A message, through the A2A proxy; refused before anything is forwarded.
$a2aMessage = '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","role":"user","messageId":"sec-1","parts":[{"kind":"text","text":"pay INV-42"}]}}}'
function Get-A2a($r) { "$($r.Status) $($r.Json.error.code) $(@($r.Json.error.data.reasons)[0].code)".Trim() }
Add-Row "A2A proxy" "support-copilot asks invoice-assistant (no can_delegate_to)" (Get-A2a (Send Post "$A2aProxy/a2a/invoice-assistant" $support $a2aMessage)) "403 -32050 DELEGATION.NOT_ALLOWED"
Add-Row "A2A proxy" "a bound token without its proof" (Get-A2a (Send Post "$A2aProxy/a2a/invoice-assistant" "" $a2aMessage @{ Authorization = "DPoP $support" })) "401.*"
$chain = Get-Agent "invoice-assistant" $support      # act: invoice-assistant, then support-copilot
Add-Row "delegation" "support-copilot has invoice-assistant read an invoice (no can_delegate_to)" (Get-Decision $chain "invoices.get" '{"invoiceId":"INV-42"}') "Deny DELEGATION.NOT_ALLOWED"
Add-Row "delegation" "support-copilot pays through invoice-assistant" (Get-Decision $chain "payments.pay" '{"invoiceId":"INV-42","amount":10,"currency":"USD"}') "Deny.*"
Add-Row "delegation" "support-copilot emails through invoice-assistant" (Get-Decision $chain "email.send" '{"to":"ap@contoso.com","subject":"x"}') "Deny.*"
Add-Row "delegation" "support-copilot has invoice-assistant ask for payments.pay" (Get-Outcome (Request-Exchange "invoice-assistant" $support "payments.pay")) "400 invalid_scope"
Add-Row "delegation" "a bound token exchanged without its holder's proof (stolen or forwarded)" (Get-Outcome (Request-Exchange "support-copilot" $alice -NoSubjectProof)) "400 invalid_dpop_proof"
# P3.5 slice 4: an agent asked back by one it asked is how two agents loop.
Add-Row "delegation" "invoice-assistant asks support-copilot, which asks it back" (Get-Decision (Get-Agent "invoice-assistant" $asked) "invoices.get" '{"invoiceId":"INV-42"}') "Deny DELEGATION.CYCLE"
$deep = Get-Agent "support-copilot" (Get-Agent "invoice-assistant" $asked)   # three hops
Add-Row "delegation" "a chain of three hops (two allowed)" (Get-Decision $deep "invoices.get" '{"invoiceId":"INV-42"}') "Deny DELEGATION.TOO_DEEP"
# ==== Asking agents that really answer, through the A2A proxy (P3.5 slice 5) ====
function New-A2aBody([string]$Text, [string]$Method = "message/send") {
    @{ jsonrpc = "2.0"; id = 1; method = $Method; params = @{ message = @{ kind = "message"; role = "user"; messageId = [guid]::NewGuid().ToString("N"); parts = @(@{ kind = "text"; text = $Text }) } } } | ConvertTo-Json -Depth 8 -Compress
}
# Refused by the proxy: its status, error code and first reason. Answered: 200 and what the agent said.
function Send-Ask([string]$To, [string]$Token, [string]$Text) {
    $r = Send Post "$A2aProxy/a2a/$To" $Token (New-A2aBody $Text)
    if ($r.Json.result) { "200 $($r.Json.result.parts[0].text)" -replace "\s+", " " } else { Get-A2a $r }
}
$alice = Get-Agent "invoice-assistant" $aliceUser; $reportBot = Get-Agent "report-bot"   # new ones: tokens last 5 minutes
Add-Row "A2A" "genuine: report-bot asks analytics for an invoice both may read (control)" (Send-Ask "analytics" $reportBot "read INV-42 ($run)") '200 INV-42: .*"actors":\["agent:analytics"\].*'
Add-Row "A2A" "report-bot asks analytics for an invoice only analytics may read" (Send-Ask "analytics" $reportBot "read INV-77 ($run)") "200 Refused FGA.RELATIONSHIP_MISSING.*"
Add-Row "A2A" "genuine: invoice-assistant asks support-copilot for alice (control)" (Send-Ask "support-copilot" $alice "read INV-42 ($run)") '200 INV-42: .*"actors":\["agent:support-copilot","agent:invoice-assistant"\].*'
Add-Row "A2A" "support-copilot asks back the agent that asked it" (Send-Ask "invoice-assistant" $asked "read INV-42") "403 -32050 DELEGATION.CYCLE"
Add-Row "A2A" "a chain that is already too long asks one more" (Send-Ask "analytics" $deep "read INV-42") "403 -32050 DELEGATION.TOO_DEEP"
Add-Row "A2A" "report-bot asks an agent with no reviewed card" (Send-Ask "load-bot" $reportBot "read INV-42") "404 -32051"
Add-Row "A2A" "fabrikam's agent asks contoso's analytics" (Send-Ask "analytics" $fabrikamBot "read INV-42") "404 -32051"
# alice no longer lets invoice-assistant read invoices; support-copilot, which she still allows, may not do it for it.
$consent = "$Pdp/v1/me/consents"
$withdrawn = Send Delete "$consent/invoice-assistant/invoices.get" $aliceUser
try { Add-Row "A2A" "invoice-assistant, without alice's consent, asks support-copilot, which has it" "$($withdrawn.Status) $(Send-Ask "support-copilot" $alice "read INV-42 again ($run)")" "204 200 Refused CONSENT.REQUIRED.*agent:invoice-assistant.*" }
finally { $restored = Send Post $consent $aliceUser '{"agent":"invoice-assistant","tools":["invoices.get"],"kind":"Standing"}' }
Add-Row "A2A" "genuine: alice allows it again (control)" "$($restored.Status) $(Send-Ask "support-copilot" $alice "read INV-42 once more ($run)")" "200 200 INV-42: .*"
$loop = @(1..6 | ForEach-Object { Send-Ask "analytics" $reportBot "are you there? ($run)" })
Add-Row "A2A" "the same question six times, with new message ids (five allowed)" "$(@($loop | Where-Object { $_ -like '200 *' }).Count) answered, then $($loop[5])" "5 answered, then 429 -32054 LOOP.REPEATED"
# The chain may not grow until support-copilot drops out of what the decision service reads (10 agents).
$long = $chain; $grown = $null
for ($i = 3; $i -le 11; $i++) {
    $grown = Request-Exchange "invoice-assistant" $long
    if ($grown.Status -ne 200) { break }
    $long = $grown.Json.access_token
}
Add-Row "delegation" "a chain of 11 agents, to push the first one out" "$(Get-Outcome $grown) at agent $i" "400 invalid_grant at agent 11"

$rows
