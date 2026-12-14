<#
.SYNOPSIS
    Merges the Cobertura coverage files of every test step (artifacts/test-results/coverage/*.cobertura.xml: .NET from
    Microsoft.Testing.Platform, Rust from cargo-llvm-cov) into one report with ReportGenerator, annotates the build
    with its summary, and, on the default branch, updates the coverage badge.

    The badge is a shields.io endpoint badge reading a JSON file in a GitHub gist. Updating it needs COVERAGE_GIST_ID
    (the gist) and COVERAGE_GIST_TOKEN (a GitHub token with only the gist scope, a Buildkite secret); without them
    the step still reports, and skips the badge.

    Output: artifacts/coverage/ (HTML report, Cobertura.xml, Summary.json, SummaryGithub.md).
#>
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location (Join-Path $PSScriptRoot '../..')

$reports = @(Get-ChildItem artifacts/test-results/coverage -Filter '*.cobertura.xml' -ErrorAction SilentlyContinue)
if (-not $reports) { throw 'No coverage files in artifacts/test-results/coverage.' }
Write-Host "--- Merging $($reports.Count) coverage files"
$reports | ForEach-Object { Write-Host "  $($_.Name)" }

dotnet tool restore
dotnet reportgenerator `
    "-reports:$(($reports.FullName) -join ';')" `
    '-targetdir:artifacts/coverage' `
    '-reporttypes:HtmlInline;Cobertura;JsonSummary;MarkdownSummaryGithub' `
    '-assemblyfilters:-*.Tests;-TUnit*;-Microsoft.*' `
    '-title:dotnet-pqc-tls'

$summary = (Get-Content artifacts/coverage/Summary.json -Raw | ConvertFrom-Json).summary
$line = [math]::Round([double] $summary.linecoverage, 1)
Write-Host "+++ Line coverage: $line% ($($summary.coveredlines) of $($summary.coverablelines) lines)"

if (Get-Command buildkite-agent -ErrorAction SilentlyContinue) {
    $markdown = Get-Content artifacts/coverage/SummaryGithub.md -Raw
    # Keep the annotation well under Buildkite's 1 MiB limit: the summary table, without the per-class detail.
    if ($markdown.Length -gt 200000) { $markdown = $markdown.Substring(0, 200000) + "`n`n_(truncated; see the coverage artifact)_" }
    $markdown | buildkite-agent annotate --style info --context coverage
}

$isDefaultBranch = $env:BUILDKITE_BRANCH -and $env:BUILDKITE_BRANCH -eq $env:BUILDKITE_PIPELINE_DEFAULT_BRANCH -and $env:BUILDKITE_PULL_REQUEST -in @($null, '', 'false')
if (-not $isDefaultBranch) {
    Write-Host 'Not the default branch: the coverage badge is left as it is.'
    return
}

# The token is an optional Buildkite secret, read here rather than with the step's secrets key (which fails the job
# when the secret does not exist).
if (-not $env:COVERAGE_GIST_TOKEN -and (Get-Command buildkite-agent -ErrorAction SilentlyContinue)) {
    $PSNativeCommandUseErrorActionPreference = $false
    $token = buildkite-agent secret get COVERAGE_GIST_TOKEN 2>$null
    if ($LASTEXITCODE -eq 0 -and $token) { $env:COVERAGE_GIST_TOKEN = "$token".Trim() }
    $PSNativeCommandUseErrorActionPreference = $true
}
if (-not $env:COVERAGE_GIST_ID -or -not $env:COVERAGE_GIST_TOKEN) {
    Write-Host 'COVERAGE_GIST_ID or the COVERAGE_GIST_TOKEN secret is not set: the coverage badge is left as it is.'
    return
}

$color = switch ($line) { { $_ -ge 90 } { 'brightgreen'; break } { $_ -ge 80 } { 'green'; break } { $_ -ge 70 } { 'yellowgreen'; break } { $_ -ge 60 } { 'yellow'; break } default { 'red' } }
$badge = @{ schemaVersion = 1; label = 'coverage'; message = "$line%"; color = $color } | ConvertTo-Json -Compress
$body = @{ files = @{ 'dotnet-pqc-tls-coverage.json' = @{ content = $badge } } } | ConvertTo-Json -Depth 5 -Compress
Invoke-RestMethod -Method Patch -Uri "https://api.github.com/gists/$($env:COVERAGE_GIST_ID)" -Body $body `
    -Headers @{ Authorization = "Bearer $($env:COVERAGE_GIST_TOKEN)"; Accept = 'application/vnd.github+json' } | Out-Null
Write-Host "Coverage badge updated: $badge"
