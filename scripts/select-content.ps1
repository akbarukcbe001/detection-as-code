
param(
    [Parameter(Mandatory = $true)]
    [string]$ManifestPath,

    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [Parameter(Mandatory = $true)]
    [ValidateSet("common", "industry", "customer", "standalone")]
    [string]$Scope,

    [string]$Industry,

    [string]$Customer,

    [string]$Rule
)

$ErrorActionPreference = "Stop"

Import-Module powershell-yaml -ErrorAction Stop

# --------------------------------------------------
# 1. Validate input files
# --------------------------------------------------

if (-not (Test-Path -LiteralPath $ManifestPath)) {
    throw "Manifest not found: $ManifestPath"
}

$manifest = Get-Content -LiteralPath $ManifestPath -Raw |
    ConvertFrom-Yaml

if ($manifest.version -ne 2) {
    throw "Unsupported manifest version. Expected version 2."
}

$analytics = $manifest.content.analytics_rules

if (-not $analytics) {
    throw "Analytics rules section not found in manifest."
}

# --------------------------------------------------
# 2. Resolve requested content scope
# --------------------------------------------------

switch ($Scope) {

    "common" {
        $selectedRules = @($analytics.common)
        $selectionLabel = "common"
    }

    "industry" {
        if ([string]::IsNullOrWhiteSpace($Industry)) {
            throw "Industry is required when Scope is industry."
        }

        if (@($analytics.industries.Keys) -notcontains $Industry) {
            throw "Industry '$Industry' is not defined in the manifest."
        }

        $selectedRules = @($analytics.industries[$Industry])
        $selectionLabel = "industry/$Industry"
    }

    "customer" {
        if ([string]::IsNullOrWhiteSpace($Customer)) {
            throw "Customer is required when Scope is customer."
        }

        if (@($analytics.customers.Keys) -notcontains $Customer) {
            throw "Customer '$Customer' is not defined in the manifest."
        }

        $selectedRules = @($analytics.customers[$Customer])
        $selectionLabel = "customer/$Customer"
    }

    "standalone" {
        $selectedRules = @($analytics.standalone)
        $selectionLabel = "standalone"
    }
}

# --------------------------------------------------
# 3. Filter enabled rules
# --------------------------------------------------

$selectedRules = @(
    $selectedRules | Where-Object {
        $_.enabled -eq $true
    }
)

# --------------------------------------------------
# 4. Optional individual rule selection
# --------------------------------------------------

if (-not [string]::IsNullOrWhiteSpace($Rule)) {

    $selectedRules = @(
        $selectedRules | Where-Object {
            $_.name -eq $Rule
        }
    )

    $selectionLabel = "$selectionLabel/$Rule"
}

if ($selectedRules.Count -eq 0) {
    throw "No enabled analytics rules found for selection: $selectionLabel"
}

# --------------------------------------------------
# 5. Build scope-filtered version 2 manifest
# --------------------------------------------------

$industryOutput = [ordered]@{}

foreach ($key in $analytics.industries.Keys) {
    $industryOutput[$key] = @()
}

$customerOutput = [ordered]@{}

foreach ($key in $analytics.customers.Keys) {
    $customerOutput[$key] = @()
}

$filteredAnalytics = [ordered]@{
    common     = @()
    industries = $industryOutput
    customers  = $customerOutput
    standalone = @()
}

switch ($Scope) {

    "common" {
        $filteredAnalytics.common = $selectedRules
    }

    "industry" {
        $filteredAnalytics.industries[$Industry] = $selectedRules
    }

    "customer" {
        $filteredAnalytics.customers[$Customer] = $selectedRules
    }

    "standalone" {
        $filteredAnalytics.standalone = $selectedRules
    }
}

$manifest.content.analytics_rules = $filteredAnalytics

# --------------------------------------------------
# 6. Generate selected manifest
# --------------------------------------------------

$outputDirectory = Split-Path -Parent $OutputPath

if ($outputDirectory -and -not (Test-Path $outputDirectory)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force |
        Out-Null
}

$manifest |
    ConvertTo-Yaml |
    Set-Content -LiteralPath $OutputPath -Encoding utf8

# --------------------------------------------------
# 7. Selection summary
# --------------------------------------------------

Write-Host ""
Write-Host "=========================================="
Write-Host "SENTINEL CONTENT SELECTION"
Write-Host "=========================================="
Write-Host "Manifest version : $($manifest.version)"
Write-Host "Scope            : $selectionLabel"
Write-Host "Rules selected   : $($selectedRules.Count)"
Write-Host ""

foreach ($selectedRule in $selectedRules) {
    Write-Host "[SELECTED] $($selectedRule.name)"
}

Write-Host ""
Write-Host "Output manifest  : $OutputPath"
Write-Host "[PASS] Selected manifest generated."
