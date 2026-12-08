
param(
    [Parameter(Mandatory = $true)]
    [string]$ManifestPath,

    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [Parameter(Mandatory = $true)]
    [ValidateSet(
        "all",
        "brute-force-detection",
        "privilege-escalation",
        "suspicious-login"
    )]
    [string]$AnalyticsRule
)

$ErrorActionPreference = "Stop"

Import-Module powershell-yaml -ErrorAction Stop

if (-not (Test-Path -LiteralPath $ManifestPath)) {
    throw "Manifest not found: $ManifestPath"
}

$manifest = Get-Content -LiteralPath $ManifestPath -Raw |
    ConvertFrom-Yaml

$availableRules = @($manifest.content.analytics_rules)

if ($AnalyticsRule -eq "all") {
    $selectedRules = @(
        $availableRules | Where-Object { $_.enabled -eq $true }
    )
}
else {
    $selectedRules = @(
        $availableRules | Where-Object {
            $_.enabled -eq $true -and
            $_.path -like "*/$AnalyticsRule"
        }
    )
}

if ($selectedRules.Count -eq 0) {
    throw "No enabled analytics rule found for selection: $AnalyticsRule"
}

$manifest.content.analytics_rules = $selectedRules

$outputDirectory = Split-Path -Parent $OutputPath

if ($outputDirectory -and -not (Test-Path $outputDirectory)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force |
        Out-Null
}

$manifest |
    ConvertTo-Yaml |
    Set-Content -LiteralPath $OutputPath -Encoding utf8

Write-Host "=========================================="
Write-Host "DEPLOYMENT CONTENT SELECTION"
Write-Host "=========================================="
Write-Host "Selection: $AnalyticsRule"
Write-Host "Rules selected: $($selectedRules.Count)"

foreach ($rule in $selectedRules) {
    Write-Host "[SELECTED] $($rule.path)"
}

Write-Host "[PASS] Selected manifest generated."
