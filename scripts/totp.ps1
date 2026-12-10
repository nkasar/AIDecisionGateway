<#
.SYNOPSIS
  DEVELOPMENT ONLY: prints the current authenticator code of a seeded test user (alice, bob or carol).

.DESCRIPTION
  The Keycloak realm (deploy/keycloak/gateway-realm.json) gives each throwaway test user a TOTP authenticator with a
  well-known secret, so the dev stack can ask for MFA. Keycloak asks for this code when you sign in to the admin
  portal (http://localhost:5600), and when a tier-3 tool or a tier-3 approval needs a fresh MFA sign-in.
  Each code works once and changes every 30 seconds.

.EXAMPLE
  ./scripts/totp.ps1 bob
.EXAMPLE
  $code = ./scripts/totp.ps1 alice   # the code is the script's output
#>
param([Parameter(Mandatory)][ValidateSet("alice", "bob", "carol")][string]$User)

$secret = "dev-only-totp-$User-not-a-secret"
$hmac = New-Object System.Security.Cryptography.HMACSHA1 (,[Text.Encoding]::UTF8.GetBytes($secret))
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$counter = [BitConverter]::GetBytes([long][Math]::Floor($now / 30))
if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($counter) }
$hash = $hmac.ComputeHash($counter)
$o = $hash[19] -band 0x0f
$value = (([int]$hash[$o] -band 0x7f) -shl 24) -bor ([int]$hash[$o + 1] -shl 16) -bor ([int]$hash[$o + 2] -shl 8) -bor [int]$hash[$o + 3]
$code = ($value % 1000000).ToString("D6")
Write-Host "$User's code, valid for $(30 - $now % 30) more seconds:"
$code
