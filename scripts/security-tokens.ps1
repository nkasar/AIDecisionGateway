<#
.SYNOPSIS
  Security regression suite, live token attacks (P3.10): forged and altered tokens against every place in the compose
  stack that accepts one. Called by scripts/security.ps1, which reports the rows it returns.

.DESCRIPTION
  For each target, a genuine request first (it must not be refused: otherwise a refusal proves nothing), then the
  same request with forgeries of the genuine token: algorithm confusion (none, HS256 with the issuer's public key),
  keys the attacker controls (same kid, an embedded jwk, a jku URL), and the genuine token with its payload changed
  or its signature stripped. Every forgery must be refused (401 or 403; 400 invalid_grant at the STS).

  Targets: the decision API, the MCP proxy and the HTTP proxy (gateway tokens); the admin API, the registry and the
  approval service (people's Keycloak tokens); the STS token exchange (a forged Keycloak token as the subject).
  Tools have no route from the host; the SDK's tool-token validation is covered by the unit tests.
#>
param(
    [string]$Sts = "http://localhost:5100",
    [string]$Pdp = "http://localhost:5200",
    [string]$Proxy = "http://localhost:5300",
    [string]$McpProxy = "http://localhost:5400",
    [string]$Registry = "http://localhost:5500",
    [string]$Approvals = "http://localhost:5700",
    [string]$Keycloak = "http://localhost:8081/realms/gateway"
)
$ErrorActionPreference = "Stop"
$utf8 = [Text.Encoding]::UTF8

function ConvertTo-B64Url([byte[]]$Bytes) { [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
function ConvertFrom-B64Url([string]$Text) {
    $s = $Text.Replace('-', '+').Replace('_', '/'); $s = $s.PadRight($s.Length + (4 - $s.Length % 4) % 4, '=')
    [Convert]::FromBase64String($s)
}
function Get-Part([string]$Token, [int]$Index) { $utf8.GetString((ConvertFrom-B64Url $Token.Split('.')[$Index])) | ConvertFrom-Json }
function ConvertTo-Part($Object) { ConvertTo-B64Url $utf8.GetBytes(($Object | ConvertTo-Json -Compress -Depth 10)) }
function Set-Claim($Object, [string]$Name, $Value) { $copy = $Object | ConvertTo-Json -Depth 10 | ConvertFrom-Json; $copy | Add-Member -Force -NotePropertyName $Name -NotePropertyValue $Value; $copy }

function Sign-Rs256([string]$Input_, $Rsa) {
    ConvertTo-B64Url $Rsa.SignData($utf8.GetBytes($Input_), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
}
function Sign-Hs256([string]$Input_, [byte[]]$Secret) {
    $h = New-Object System.Security.Cryptography.HMACSHA256 (, $Secret); ConvertTo-B64Url $h.ComputeHash($utf8.GetBytes($Input_))
}

# The issuer's public key (from its JWKS, by the token's kid), for the attacks that need only the public half.
function Get-IssuerKey([string]$JwksUrl, [string]$Kid) {
    $jwk = @((Invoke-RestMethod $JwksUrl).keys | Where-Object { $_.kid -eq $Kid -and $_.kty -eq "RSA" })[0]
    if (-not $jwk) { throw "No RSA key $Kid at $JwksUrl" }
    $p = New-Object System.Security.Cryptography.RSAParameters
    $p.Modulus = ConvertFrom-B64Url $jwk.n; $p.Exponent = ConvertFrom-B64Url $jwk.e
    $rsa = [Security.Cryptography.RSA]::Create(); $rsa.ImportParameters($p); $rsa
}

$Attacks = @(
    "alg-none", "alg-none-mixed-case", "hs256-with-the-public-key-pem", "hs256-with-the-public-key-modulus",
    "attacker-key-same-kid", "attacker-key-embedded-jwk", "attacker-key-via-jku",
    "scope-added-signature-kept", "subject-changed-signature-kept", "tenant-changed-signature-kept", "signature-stripped"
)

function New-Forgery([string]$Attack, [string]$Real, $IssuerKey) {
    $header = Get-Part $Real 0; $payload = Get-Part $Real 1; $sig = $Real.Split('.')[2]
    $attacker = [Security.Cryptography.RSA]::Create(2048)
    $ap = $attacker.ExportParameters($false)
    switch ($Attack) {
        "alg-none" { return "$(ConvertTo-Part (Set-Claim $header 'alg' 'none')).$(ConvertTo-Part $payload)." }
        "alg-none-mixed-case" { return "$(ConvertTo-Part (Set-Claim $header 'alg' 'nOnE')).$(ConvertTo-Part $payload)." }
        "hs256-with-the-public-key-pem" {
            if (-not ($IssuerKey | Get-Member -Name ExportSubjectPublicKeyInfoPem)) { return $null }   # PowerShell 7 only
            $in = "$(ConvertTo-Part (Set-Claim $header 'alg' 'HS256')).$(ConvertTo-Part $payload)"
            return "$in.$(Sign-Hs256 $in $utf8.GetBytes($IssuerKey.ExportSubjectPublicKeyInfoPem()))"
        }
        "hs256-with-the-public-key-modulus" {
            $in = "$(ConvertTo-Part (Set-Claim $header 'alg' 'HS256')).$(ConvertTo-Part $payload)"
            return "$in.$(Sign-Hs256 $in $IssuerKey.ExportParameters($false).Modulus)"
        }
        "attacker-key-same-kid" { $in = "$(ConvertTo-Part $header).$(ConvertTo-Part $payload)"; return "$in.$(Sign-Rs256 $in $attacker)" }
        "attacker-key-embedded-jwk" {
            $h = Set-Claim $header 'jwk' ([ordered]@{ kty = "RSA"; n = (ConvertTo-B64Url $ap.Modulus); e = (ConvertTo-B64Url $ap.Exponent) })
            $in = "$(ConvertTo-Part $h).$(ConvertTo-Part $payload)"; return "$in.$(Sign-Rs256 $in $attacker)"
        }
        "attacker-key-via-jku" {
            $h = Set-Claim (Set-Claim $header 'jku' 'http://evil.example/jwks.json') 'kid' 'evil'
            $in = "$(ConvertTo-Part $h).$(ConvertTo-Part $payload)"; return "$in.$(Sign-Rs256 $in $attacker)"
        }
        "scope-added-signature-kept" { return "$(ConvertTo-Part $header).$(ConvertTo-Part (Set-Claim $payload 'scope' "$($payload.scope) payments.pay email.send")).$sig" }
        "subject-changed-signature-kept" { return "$(ConvertTo-Part $header).$(ConvertTo-Part (Set-Claim $payload 'sub' 'user:bob')).$sig" }
        "tenant-changed-signature-kept" { return "$(ConvertTo-Part $header).$(ConvertTo-Part (Set-Claim $payload 'tid' 'fabrikam')).$sig" }
        "signature-stripped" { $p = $Real.Split('.'); return "$($p[0]).$($p[1])." }
    }
}

function Get-Status([string]$Method, [string]$Url, [string]$Token, [string]$Body = "", [hashtable]$Headers = @{}) {
    $h = @{} + $Headers
    if ($Token) { $h["Authorization"] = "Bearer $Token" }
    $a = @{ UseBasicParsing = $true; Method = $Method; Uri = $Url; Headers = $h; TimeoutSec = 30 }
    if ($Body) { $a.ContentType = "application/json"; $a.Body = $Body }
    try { [int](Invoke-WebRequest @a).StatusCode }
    catch { if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 } }
}

# ---- genuine tokens ----
$agentToken = (Invoke-RestMethod -Method Post "$Sts/connect/token" -ContentType "application/x-www-form-urlencoded" `
    -Body @{ grant_type = "client_credentials"; client_id = "report-bot"; client_secret = "dev-only-report-bot-secret" }).access_token
$personToken = (Invoke-RestMethod -Method Post "$Keycloak/protocol/openid-connect/token" -ContentType "application/x-www-form-urlencoded" `
    -Body @{ grant_type = "password"; client_id = "demo-cli"; username = "bob"; password = "dev-only-bob" }).access_token
$stsKey = Get-IssuerKey "$Sts/.well-known/jwks.json" (Get-Part $agentToken 0).kid
$kcKey = Get-IssuerKey "$Keycloak/protocol/openid-connect/certs" (Get-Part $personToken 0).kid

$decision = '{"tool":"invoices.get","arguments":{"invoiceId":"INV-42"}}'
$initialize = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"security","version":"1"}}}'
$mcpHeaders = @{ Accept = "application/json, text/event-stream" }

$targets = @(
    @{ Name = "decision API";  Real = $agentToken;  Key = $stsKey; Call = { param($t) Get-Status Post "$Pdp/v1/decisions" $t $decision } }
    @{ Name = "MCP proxy";     Real = $agentToken;  Key = $stsKey; Call = { param($t) Get-Status Post "$McpProxy/mcp" $t $initialize $mcpHeaders } }
    @{ Name = "HTTP proxy";    Real = $agentToken;  Key = $stsKey; Call = { param($t) Get-Status Get "$Proxy/tools/invoices/INV-42" $t } }
    @{ Name = "admin API";     Real = $personToken; Key = $kcKey;  Call = { param($t) Get-Status Get "$Pdp/v1/admin/me" $t } }
    @{ Name = "registry";      Real = $personToken; Key = $kcKey;  Call = { param($t) Get-Status Get "$Registry/v1/me" $t } }
    @{ Name = "approvals";     Real = $personToken; Key = $kcKey;  Call = { param($t) Get-Status Get "$Approvals/v1/me" $t } }
)

$rows = @()
foreach ($t in $targets) {
    $genuine = & $t.Call $t.Real
    $rows += [pscustomobject]@{ Target = $t.Name; Attack = "genuine token (control)"; Status = $genuine; Ok = ($genuine -ge 200 -and $genuine -lt 300) }
    foreach ($attack in $Attacks) {
        $forged = New-Forgery $attack $t.Real $t.Key
        if (-not $forged) { continue }
        $status = & $t.Call $forged
        $rows += [pscustomobject]@{ Target = $t.Name; Attack = $attack; Status = $status; Ok = ($status -in 401, 403) }
    }
}

# The STS: a forged provider token as the subject of a token exchange. invoice-assistant (tier 3) needs DPoP.
function New-StsProof {
    $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $q = $key.ExportParameters($false).Q
    $h = [ordered]@{ typ = "dpop+jwt"; alg = "ES256"; jwk = [ordered]@{ kty = "EC"; crv = "P-256"; x = (ConvertTo-B64Url $q.X); y = (ConvertTo-B64Url $q.Y) } }
    $c = [ordered]@{ jti = [guid]::NewGuid().ToString("N"); htm = "POST"; htu = "$Sts/connect/token"; iat = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    $in = "$(ConvertTo-B64Url $utf8.GetBytes(($h | ConvertTo-Json -Compress -Depth 4))).$(ConvertTo-B64Url $utf8.GetBytes(($c | ConvertTo-Json -Compress)))"
    "$in.$(ConvertTo-B64Url $key.SignData($utf8.GetBytes($in), [Security.Cryptography.HashAlgorithmName]::SHA256))"
}
function Get-ExchangeStatus([string]$Subject) {
    $a = @{
        UseBasicParsing = $true; Method = "Post"; Uri = "$Sts/connect/token"; Headers = @{ DPoP = (New-StsProof) }
        ContentType = "application/x-www-form-urlencoded"
        Body = @{ grant_type = "urn:ietf:params:oauth:grant-type:token-exchange"; client_id = "invoice-assistant"
                  client_secret = "dev-only-invoice-assistant-secret"; subject_token = $Subject
                  subject_token_type = "urn:ietf:params:oauth:token-type:access_token" }
    }
    try { [int](Invoke-WebRequest @a).StatusCode } catch { if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 } }
}
$aliceToken = (Invoke-RestMethod -Method Post "$Keycloak/protocol/openid-connect/token" -ContentType "application/x-www-form-urlencoded" `
    -Body @{ grant_type = "password"; client_id = "demo-cli"; username = "alice"; password = "dev-only-alice" }).access_token
$genuine = Get-ExchangeStatus $aliceToken
$rows += [pscustomobject]@{ Target = "STS token exchange"; Attack = "genuine token (control)"; Status = $genuine; Ok = ($genuine -eq 200) }
foreach ($attack in $Attacks) {
    $forged = New-Forgery $attack $aliceToken $kcKey
    if (-not $forged) { continue }
    $status = Get-ExchangeStatus $forged
    $rows += [pscustomobject]@{ Target = "STS token exchange"; Attack = $attack; Status = $status; Ok = ($status -eq 400) }
}

$rows
