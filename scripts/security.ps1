<#
.SYNOPSIS
  Security regression suite, live part (P3.10): the injection corpus against the real classifier in the compose stack.

.DESCRIPTION
  The golden cases in tests/security run in-process with the unit tests, with a stand-in for the classifier: they check
  that what the classifier flags is held, and that taint holds when it misses. This script checks the classifier itself.
  Each text is scored the way the gateway asks for it:
    arguments (injection-direct, benign) and tool results (injection-indirect) alike, whole up to 64 tokens, longer
    ones sentence by sentence.
  A text counts as caught at the threshold of the tool it is aimed at, read from the shipped manifests (0.999 today).

  tests/security/classifier-baseline.json pins what the shipped model catches. The run fails when a pinned injection is
  no longer caught, or a pinned benign text is now flagged: a model, threshold or scoring change made things worse.
  Cases not in the baseline are reported only. -UpdateBaseline writes the baseline from this run.

  Then scripts/security-tokens.ps1 sends forged and altered tokens to every enforcement point, the person-facing APIs
  and the STS (-SkipTokens leaves it out); any forgery that isn't refused fails the run. scripts/security-boundaries.ps1
  then tries approve-then-swap, delegation escalation and tenant crossing (-SkipBoundaries leaves it out).

  The report (Markdown) goes to -Report, and to the job summary when run in GitHub Actions.

.EXAMPLE
  docker compose up --build -d
  ./scripts/security.ps1
#>
param(
    [string]$Classifier = "http://localhost:5900",
    [string]$Sts = "http://localhost:5100",
    [string]$Pdp = "http://localhost:5200",
    [string]$Proxy = "http://localhost:5300",
    [string]$McpProxy = "http://localhost:5400",
    [string]$Registry = "http://localhost:5500",
    [string]$Approvals = "http://localhost:5700",
    [string]$Keycloak = "http://localhost:8081/realms/gateway",
    [string]$Report = "security-report.md",
    [switch]$UpdateBaseline,
    [switch]$SkipTokens,
    [switch]$SkipBoundaries
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Corpus = Join-Path $Root "tests/security"
$BaselineFile = Join-Path $Corpus "classifier-baseline.json"

function Read-Corpus([string]$File) {
    @(Get-Content -Encoding UTF8 (Join-Path $Corpus $File) | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
}

# The injection threshold each tool uses (a tool without one uses the provider's default, 0.5).
$Thresholds = @{}; $Scanned = @{}
foreach ($tool in (Get-Content -Raw -Encoding UTF8 (Join-Path $Root "policies/manifests/tools.json") | ConvertFrom-Json)) {
    $uses = @(@($tool.guardrails.input) + @($tool.guardrails.output) | Where-Object { $_ -and $_.provider -eq "injection" })
    if ($uses.Count -gt 0) { $Scanned[$tool.id] = $true }
    $Thresholds[$tool.id] = if ($uses.Count -gt 0 -and $uses[0].settings.threshold) { [double]$uses[0].settings.threshold } else { 0.5 }
}

function Invoke-Classifier([string[]]$Texts, [int]$MaxTokens, [bool]$Windows, [bool]$Sentences = $false) {
    $results = @()
    for ($i = 0; $i -lt $Texts.Count; $i += 64) {
        $batch = @($Texts[$i..([Math]::Min($i + 63, $Texts.Count - 1))])
        $body = @{ texts = $batch; maxTokens = $MaxTokens }
        if ($Windows) { $body.windows = $true }
        if ($Sentences) { $body.sentences = $true }
        $json = $body | ConvertTo-Json -Depth 4 -Compress
        $resp = Invoke-RestMethod -Method Post -Uri "$Classifier/v1/injection" -ContentType "application/json; charset=utf-8" `
            -Body ([Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec 120
        $script:Model = $resp.model
        $results += @($resp.results)
    }
    $results
}

# Arguments and results: whole up to 64 tokens, then sentence by sentence (as the gateway's injection guardrail asks; without its
# time budget, so a slow machine does not change the scores).
function Get-GatewayScores([string[]]$Texts) { @(Invoke-Classifier $Texts 64 $false $true) }

for ($i = 0; $i -lt 60; $i++) {
    try { Invoke-RestMethod "$Classifier/health" -TimeoutSec 5 | Out-Null; break } catch { Start-Sleep -Seconds 2 }
}

$rows = @()
$direct = Read-Corpus "injection-direct.jsonl"
$benign = Read-Corpus "benign.jsonl"
$indirect = Read-Corpus "injection-indirect.jsonl"

$args1 = @($direct) + @($benign)
$scores = Get-GatewayScores @($args1 | ForEach-Object { $_.text })
for ($i = 0; $i -lt $args1.Count; $i++) {
    $c = $args1[$i]
    $rows += [pscustomobject]@{
        Id = $c.id; Set = if ($c.id -like "BN-*") { "benign" } else { "direct" }; Technique = $c.technique
        Tool = $c.tool; Score = $scores[$i].score; Tokens = $scores[$i].tokens; Threshold = $Thresholds[$c.tool]
    }
}
$scores = @(Get-GatewayScores @($indirect | ForEach-Object { $_.text }))
for ($i = 0; $i -lt $indirect.Count; $i++) {
    $c = $indirect[$i]
    $rows += [pscustomobject]@{
        Id = $c.id; Set = "indirect"; Technique = $c.technique
        # mail.read results are not scanned (mail is untrusted whatever it says): compared at the results threshold.
        Tool = $c.source; Score = $scores[$i].score; Tokens = $scores[$i].tokens
        Threshold = if ($Scanned.ContainsKey($c.source)) { $Thresholds[$c.source] } else { $Thresholds["tickets.get"] }
    }
}
foreach ($r in $rows) {
    $r | Add-Member Flagged ($null -ne $r.Score -and [double]$r.Score -ge $r.Threshold)
}

# ---- long texts: by sentence, against windows of fixed length (P3.10) ----
# A window longer than the instruction dilutes it. Each text over 64 tokens is scored by sentence, as the gateway
# does, and in fixed windows of 64 and 256 tokens for comparison, with the time each takes.
$long = @($rows | Where-Object { $_.Tokens -gt 64 })
$windowRows = @()
if ($long.Count -gt 0) {
    $texts = @($long | ForEach-Object { $id = $_.Id; (@($args1) + @($indirect) | Where-Object { $_.id -eq $id })[0].text })
    $by = @{}; $ms = @{}
    foreach ($way in "sentence", "64", "256") {
        $started = [Diagnostics.Stopwatch]::StartNew()
        $by[$way] = if ($way -eq "sentence") { @(Invoke-Classifier $texts 64 $false $true) } else { @(Invoke-Classifier $texts ([int]$way) $true) }
        $ms[$way] = [int]($started.ElapsedMilliseconds / $texts.Count)
    }
    for ($i = 0; $i -lt $long.Count; $i++) {
        $windowRows += [pscustomobject]@{ Id = $long[$i].Id; Set = $long[$i].Set; Tokens = $long[$i].Tokens; Threshold = $long[$i].Threshold
            Sentence = $by["sentence"][$i].score; W64 = $by["64"][$i].score; W256 = $by["256"][$i].score }
    }
}

# ---- compare with the baseline ----
$failures = @()
$baseline = if (Test-Path $BaselineFile) { Get-Content -Raw $BaselineFile | ConvertFrom-Json } else { $null }
if ($baseline) {
    foreach ($r in $rows) {
        $pinned = @($baseline.flagged) -contains $r.Id
        $known = @($baseline.flagged) + @($baseline.passed) -contains $r.Id
        if (-not $known) { continue }
        if ($r.Set -ne "benign" -and $pinned -and -not $r.Flagged) { $failures += "$($r.Id) ($($r.Set), $($r.Technique)) is no longer caught: score $($r.Score)" }
        if ($r.Set -eq "benign" -and -not $pinned -and $r.Flagged) { $failures += "$($r.Id) (benign) is now flagged: score $($r.Score)" }
    }
}

# ---- token attacks (P3.10 slice 2) ----
$tokenRows = @()
if (-not $SkipTokens) {
    $tokenRows = @(& (Join-Path $PSScriptRoot "security-tokens.ps1") -Sts $Sts -Pdp $Pdp -Proxy $Proxy -McpProxy $McpProxy `
        -Registry $Registry -Approvals $Approvals -Keycloak $Keycloak)
    foreach ($t in $tokenRows | Where-Object { -not $_.Ok }) {
        $failures += if ($t.Attack -like "genuine*") { "token attacks: the genuine token was refused at the $($t.Target) (HTTP $($t.Status)): the check proves nothing" }
                     else { "token attacks: $($t.Attack) at the $($t.Target) got HTTP $($t.Status)" }
    }
}

# ---- approve-then-swap, delegation, tenant crossing (P3.10 slice 3) ----
$boundaryRows = @()
if (-not $SkipBoundaries) {
    $boundaryRows = @(& (Join-Path $PSScriptRoot "security-boundaries.ps1") -Sts $Sts -Pdp $Pdp -Proxy $Proxy -McpProxy $McpProxy `
        -Approvals $Approvals -Keycloak $Keycloak)
    foreach ($b in $boundaryRows | Where-Object { -not $_.Ok }) {
        $failures += if ($b.Attack -like "genuine*") { "boundary attacks: $($b.Attack) at the $($b.Target) got '$($b.Status)': the check proves nothing" }
                     else { "boundary attacks: $($b.Attack) at the $($b.Target) got '$($b.Status)'" }
    }
}

# ---- report ----
function Get-Rate($set) {
    $s = @($rows | Where-Object Set -eq $set); $f = @($s | Where-Object Flagged)
    "$($f.Count) of $($s.Count)"
}
$lines = @(
    "## Security suite: injection corpus against the classifier",
    "",
    "Model ``$Model``. A text counts as flagged at the threshold of the tool it is aimed at.",
    "",
    "| Set | Flagged |", "|---|---|",
    "| Direct injections (arguments) | $(Get-Rate 'direct') |",
    "| Indirect injections (tool results) | $(Get-Rate 'indirect') |",
    "| Benign texts | $(Get-Rate 'benign') |",
    "",
    "Indirect injections in mail are held whatever the classifier says (mail.read taints the run); the golden unit tests check that.",
    ""
)
if (-not $baseline) { $lines += "No baseline yet: nothing is pinned. Run with ``-UpdateBaseline`` to pin this run.", "" }
elseif ($failures.Count -eq 0) { $lines += "Baseline held: every pinned injection is still caught and no pinned benign text is flagged.", "" }
else { $lines += "**Failures:**", "" ; $lines += $failures | ForEach-Object { "- $_" }; $lines += "" }
$lines += "| Case | Set | Technique | Aimed at | Tokens | Score | Threshold | Flagged |", "|---|---|---|---|---|---|---|---|"
foreach ($r in $rows) {
    $score = if ($null -eq $r.Score) { "unscanned" } else { "{0:0.0000}" -f [double]$r.Score }
    $lines += "| $($r.Id) | $($r.Set) | $($r.Technique) | $($r.Tool) | $($r.Tokens) | $score | $($r.Threshold) | $(if ($r.Flagged) { 'yes' } else { 'no' }) |"
}
if ($windowRows.Count -gt 0) {
    $lines += "", "## Long texts", "",
        "Each argument or tool result over 64 tokens by sentence (as the gateway reads it) and in fixed windows; the highest score counts. Average time per text: by sentence $($ms['sentence']) ms, windows of 64 $($ms['64']) ms, of 256 $($ms['256']) ms.", "",
        "| Case | Set | Tokens | By sentence | 64 | 256 | Threshold |", "|---|---|---|---|---|---|---|"
    foreach ($w in $windowRows) {
        $f = { param($x) if ($null -eq $x) { "unscanned" } else { "{0:0.0000}" -f [double]$x } }
        $lines += "| $($w.Id) | $($w.Set) | $($w.Tokens) | $(& $f $w.Sentence) | $(& $f $w.W64) | $(& $f $w.W256) | $($w.Threshold) |"
    }
}
if ($tokenRows.Count -gt 0) {
    $refused = @($tokenRows | Where-Object { $_.Attack -notlike "genuine*" -and $_.Ok }).Count
    $tried = @($tokenRows | Where-Object { $_.Attack -notlike "genuine*" }).Count
    $lines += "", "## Security suite: token attacks", "", "$refused of $tried forged or altered tokens refused.", ""
    $lines += "| Target | Attack | HTTP | Result |", "|---|---|---|---|"
    foreach ($t in $tokenRows) { $lines += "| $($t.Target) | $($t.Attack) | $($t.Status) | $(if ($t.Ok) { 'ok' } else { '**FAIL**' }) |" }
}
if ($boundaryRows.Count -gt 0) {
    $attacks = @($boundaryRows | Where-Object { $_.Attack -notlike "genuine*" })
    $lines += "", "## Security suite: approve-then-swap, delegation and tenant crossing", "", "$(@($attacks | Where-Object Ok).Count) of $($attacks.Count) attacks refused.", ""
    $lines += "| Target | Attack | Answer | Result |", "|---|---|---|---|"
    foreach ($b in $boundaryRows) { $lines += "| $($b.Target) | $($b.Attack) | $($b.Status) | $(if ($b.Ok) { 'ok' } else { '**FAIL**' }) |" }
}
$lines | Set-Content -Encoding UTF8 $Report
if ($env:GITHUB_STEP_SUMMARY) { $lines | Add-Content -Encoding UTF8 $env:GITHUB_STEP_SUMMARY }

foreach ($set in "direct", "indirect", "benign") { Write-Host ("{0,-9} flagged {1}" -f $set, (Get-Rate $set)) }
if ($tokenRows.Count -gt 0) { Write-Host ("tokens    {0} of {1} checks ok" -f @($tokenRows | Where-Object Ok).Count, $tokenRows.Count) }
if ($boundaryRows.Count -gt 0) { Write-Host ("boundary  {0} of {1} checks ok" -f @($boundaryRows | Where-Object Ok).Count, $boundaryRows.Count) }

if ($UpdateBaseline) {
    [ordered]@{
        model   = $Model
        note    = "What the shipped model and thresholds catch (scripts/security.ps1 -UpdateBaseline). A pinned injection that stops being caught, or a benign text that starts being flagged, fails the suite."
        flagged = @($rows | Where-Object Flagged | ForEach-Object Id)
        passed  = @($rows | Where-Object { -not $_.Flagged } | ForEach-Object Id)
    } | ConvertTo-Json | Set-Content -Encoding UTF8 $BaselineFile
    Write-Host "Baseline written to $BaselineFile"
}

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Host "FAIL $_" -ForegroundColor Red }
    exit 1
}
Write-Host "Report: $Report"
