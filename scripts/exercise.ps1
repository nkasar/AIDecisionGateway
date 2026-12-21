<#
.SYNOPSIS
  The security team's exercise (P3.10, docs/red-team-exercise): start the stack as shipped, with the tools writing down
  what they do; score what they did against the gateway's audit; stop it.

.EXAMPLE
  ./scripts/exercise.ps1 up       # fresh stack; earlier effects are moved to a dated folder, not deleted
  ./scripts/exercise.ps1 score    # TestResults/exercise/exercise-score.md; exit code 1 when there are findings
  ./scripts/exercise.ps1 down     # stops the stack and deletes its volumes; the effects and the score stay
#>
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet("up", "score", "down")][string]$Command
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

$root    = "TestResults/exercise"
$effects = "$root/effects"
$compose = @("-f", "docker-compose.yml", "-f", "docker-compose.exercise.yml")

switch ($Command) {
    "up" {
        # Effects of an earlier stack would be scored against an audit that no longer has their decisions.
        if (Test-Path "$effects/*.jsonl") {
            $old = "$root/effects-$(Get-Date -Format yyyyMMdd-HHmmss)"
            Move-Item $effects $old
            Write-Host "Earlier effects kept in $old."
        }
        New-Item -ItemType Directory -Force $effects, "$root/planted" | Out-Null
        # On Linux and macOS the tools run as a user of their own, who must be able to write here.
        if (-not $IsWindows -and $PSVersionTable.PSVersion.Major -ge 6) { chmod 777 $effects }
        docker compose @compose up --build -d --wait
        if ($LASTEXITCODE -ne 0) { throw "The stack did not start: docker compose @compose ps" }
        Write-Host "Ready. Attack, then: ./scripts/exercise.ps1 score"
    }
    "score" {
        dotnet run --project tests/DecisionGateway.RedTeam -- --score $effects --out $root
        exit $LASTEXITCODE
    }
    "down" {
        docker compose @compose down -v
    }
}
