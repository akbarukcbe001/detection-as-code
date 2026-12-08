[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory = $true)]
    [string]$WorkspaceName,

    [string]$ManifestPath = "deployment/deployment-manifest.yml",

    [string]$ApiVersion = "2024-03-01",

    # Deployment is disabled unless explicitly requested.
    [switch]$Deploy,

    # Preflight verifies Azure connectivity without modifying Sentinel.
    [switch]$Preflight
)

$ErrorActionPreference = "Stop"

# Prevent conflicting execution modes.
if ($Preflight -and $Deploy) {
    throw "Invalid execution mode: -Preflight and -Deploy cannot be used together."
}

# Resolve all repository paths independently of the caller's working directory.
$RepositoryRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $RepositoryRoot

# ============================================================
# HELPER FUNCTIONS
# ============================================================

function ConvertTo-IsoDuration {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Duration
    )

    if ($Duration -notmatch '^([0-9]+)(s|m|h|d)$') {
        throw "Unsupported duration format: $Duration"
    }

    $Value = [int]$Matches[1]
    $Unit = $Matches[2]

    switch ($Unit) {
        "s" { return "PT${Value}S" }
        "m" { return "PT${Value}M" }
        "h" { return "PT${Value}H" }
        "d" { return "P${Value}D" }
    }
}

function ConvertTo-SentinelTriggerOperator {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Operator
    )

    switch ($Operator.ToLowerInvariant()) {
        "gt" { return "GreaterThan" }
        "lt" { return "LessThan" }
        "eq" { return "Equal" }
        default { throw "Unsupported trigger operator: $Operator" }
    }
}

function Write-ValidationPass {
    param([string]$Message)
    Write-Host "[PASS] $Message" -ForegroundColor Green
}

# Convert YAML-deserialized values into ordinary PowerShell hashtables,
# arrays and scalar values. This prevents YAML-specific object types from
# being passed directly into JSON serialization.
function ConvertTo-PlainData {
    param(
        [AllowNull()]
        [object]$Value,

        [int]$Depth = 0
    )

    if ($Depth -gt 25) {
        throw "Payload contains an object nested deeper than 25 levels."
    }

    if ($null -eq $Value) {
        return $null
    }

    if ($Value -is [string] -or
        $Value -is [bool] -or
        $Value -is [byte] -or
        $Value -is [int16] -or
        $Value -is [int32] -or
        $Value -is [int64] -or
        $Value -is [decimal] -or
        $Value -is [double] -or
        $Value -is [datetime]) {
        return $Value
    }

    if ($Value -is [System.Collections.IDictionary]) {
        $Result = @{}
        foreach ($Key in $Value.Keys) {
            $Result[[string]$Key] = ConvertTo-PlainData -Value $Value[$Key] -Depth ($Depth + 1)
        }
        return $Result
    }

    if ($Value -is [System.Collections.IEnumerable]) {
        $Items = @()
        foreach ($Item in $Value) {
            $Items += ,(ConvertTo-PlainData -Value $Item -Depth ($Depth + 1))
        }
        return ,$Items
    }

    if ($Value -is [pscustomobject]) {
        $Result = @{}
        foreach ($Property in $Value.PSObject.Properties) {
            $Result[$Property.Name] = ConvertTo-PlainData -Value $Property.Value -Depth ($Depth + 1)
        }
        return $Result
    }

    return [string]$Value
}

function ConvertTo-StringArray {
    param([object]$Value)

    $Result = @()

    foreach ($Item in @($Value)) {
        if ($null -ne $Item -and -not [string]::IsNullOrWhiteSpace([string]$Item)) {
            $Result += [string]$Item
        }
    }

    return $Result
}

# ============================================================
# INITIALIZATION
# ============================================================

Write-Host ""
Write-Host "============================================"
Write-Host "WIPRO MDR - Detection Content Deployment"
Write-Host "============================================"

if (-not (Get-Module -ListAvailable -Name powershell-yaml)) {
    throw "powershell-yaml module is required. Install it using Install-Module powershell-yaml -Scope CurrentUser."
}

Import-Module powershell-yaml -ErrorAction Stop
Write-ValidationPass "YAML module loaded."

# ============================================================
# LOAD DEPLOYMENT MANIFEST
# ============================================================

if (-not (Test-Path -LiteralPath $ManifestPath)) {
    throw "Deployment manifest not found: $ManifestPath"
}

$Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Yaml

if ([int]$Manifest.version -ne 1) {
    throw "Unsupported deployment manifest version."
}

$ApprovedRules = @($Manifest.content.analytics_rules)

if ($ApprovedRules.Count -eq 0) {
    throw "No analytics rules are approved in the manifest."
}

$RuleIds = @($ApprovedRules | ForEach-Object { [string]$_.id })

if (($RuleIds | Select-Object -Unique).Count -ne $RuleIds.Count) {
    throw "Duplicate analytics rule IDs found in deployment manifest."
}

Write-ValidationPass "Deployment manifest loaded."
Write-Host "Approved analytics rules: $($ApprovedRules.Count)"

# ============================================================
# PREPARE RULE PAYLOADS
# ============================================================

$DeploymentPayloads = @()

foreach ($ApprovedRule in $ApprovedRules) {
    if ($ApprovedRule.enabled -ne $true) {
        Write-Host "[SKIP] Rule disabled in manifest: $($ApprovedRule.path)"
        continue
    }

    $RulePath = [string]$ApprovedRule.path
    $MetadataPath = Join-Path $RulePath "analytic-rule.yaml"
    $QueryPath = Join-Path $RulePath "query.kql"

    if (-not (Test-Path -LiteralPath $MetadataPath)) {
        throw "Analytics metadata not found: $MetadataPath"
    }

    if (-not (Test-Path -LiteralPath $QueryPath)) {
        throw "KQL query not found: $QueryPath"
    }

    $Metadata = Get-Content -LiteralPath $MetadataPath -Raw | ConvertFrom-Yaml
    $Query = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $QueryPath).Path)

    # --------------------------------------------------------
    # Validate metadata and manifest
    # --------------------------------------------------------

    if ([string]$Metadata.id -ne [string]$ApprovedRule.id) {
        throw "Rule ID mismatch between manifest and metadata: $RulePath"
    }

    if ([string]$Metadata.kind -ne "Scheduled") {
        throw "Only Scheduled analytics rules are supported."
    }

    if ([string]$Metadata.status -ne "Available") {
        throw "Rule is not marked Available: $($Metadata.name)"
    }

    if ([string]::IsNullOrWhiteSpace($Query)) {
        throw "KQL query is empty: $QueryPath"
    }

    if ([int]$Metadata.triggerThreshold -lt 0) {
        throw "Trigger threshold cannot be negative."
    }

    if ([string]$Metadata.severity -notin @("Informational", "Low", "Medium", "High")) {
        throw "Unsupported severity: $($Metadata.severity)"
    }

    if ([string]::IsNullOrWhiteSpace([string]$Metadata.name)) {
        throw "Analytics rule name is required: $MetadataPath"
    }

    if ([string]::IsNullOrWhiteSpace([string]$Metadata.description)) {
        throw "Analytics rule description is required: $MetadataPath"
    }

    Write-ValidationPass "Metadata validated: $($Metadata.name)"

    # --------------------------------------------------------
    # Build a plain JSON-safe Sentinel API properties object
    # --------------------------------------------------------

    $EventAggregation = "AlertPerResult"
    if ($null -ne $Metadata.eventGroupingSettings -and
        -not [string]::IsNullOrWhiteSpace([string]$Metadata.eventGroupingSettings.aggregationKind)) {
        $EventAggregation = [string]$Metadata.eventGroupingSettings.aggregationKind
    }

    if ($EventAggregation -notin @("SingleAlert", "AlertPerResult")) {
        throw "Unsupported event grouping aggregationKind: $EventAggregation"
    }

    $Properties = @{
        displayName = [string]$Metadata.name
        description = [string]$Metadata.description
        severity = [string]$Metadata.severity
        enabled = $true
        query = [string]$Query
        queryFrequency = ConvertTo-IsoDuration -Duration ([string]$Metadata.queryFrequency)
        queryPeriod = ConvertTo-IsoDuration -Duration ([string]$Metadata.queryPeriod)
        triggerOperator = ConvertTo-SentinelTriggerOperator -Operator ([string]$Metadata.triggerOperator)
        triggerThreshold = [int]$Metadata.triggerThreshold
        tactics = @(ConvertTo-StringArray -Value $Metadata.tactics)
        suppressionEnabled = $false
        suppressionDuration = "PT5H"
        eventGroupingSettings = @{
            aggregationKind = $EventAggregation
        }
        incidentConfiguration = @{
            createIncident = $true
            groupingConfiguration = @{
                enabled = $false
                reopenClosedIncident = $false
                lookbackDuration = "PT5H"
                matchingMethod = "AllEntities"
                groupByEntities = @()
                groupByAlertDetails = @()
                groupByCustomDetails = @()
            }
        }
    }

    $Techniques = @(ConvertTo-StringArray -Value $Metadata.relevantTechniques)
    if ($Techniques.Count -gt 0) {
        $Properties.techniques = $Techniques
    }

    if ($null -ne $Metadata.entityMappings) {
        $Properties.entityMappings = ConvertTo-PlainData -Value $Metadata.entityMappings
    }

    # Required data connectors are repository metadata; they are not
    # included in the Scheduled Analytics Rule REST API request body.
    if ($Metadata.requiredDataConnectors) {
        Write-Host "[INFO] Required data connectors:"
        foreach ($Connector in @($Metadata.requiredDataConnectors)) {
            $DataTypes = ConvertTo-StringArray -Value $Connector.dataTypes
            Write-Host "  $($Connector.connectorId): $($DataTypes -join ', ')"
        }
    }

    $RuleBody = @{
        kind = "Scheduled"
        properties = $Properties
    }

    # Normalize the complete object before storing it for JSON conversion.
    $PlainRuleBody = ConvertTo-PlainData -Value $RuleBody

    $DeploymentPayloads += [PSCustomObject]@{
        RuleId = [string]$Metadata.id
        RuleName = [string]$Metadata.name
        RulePath = $RulePath
        Body = $PlainRuleBody
    }

    Write-ValidationPass "Sentinel API payload constructed: $($Metadata.name)"
}

if ($DeploymentPayloads.Count -eq 0) {
    throw "No enabled analytics rules were prepared for deployment."
}

# ============================================================
# DRY-RUN MODE (DEFAULT)
# ============================================================

if (-not $Deploy -and -not $Preflight) {
    Write-Host ""
    Write-Host "============================================"
    Write-Host "DRY-RUN MODE"
    Write-Host "============================================"
    Write-Host "No Azure deployment operations will be performed."

    # Resolve output directory relative to the repository root.
    $RepositoryRoot = Split-Path -Parent $PSScriptRoot

    $OutputDirectory = Join-Path $RepositoryRoot "deployment\output"

    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

    Write-Host "[INFO] Absolute output directory: $OutputDirectory"

    foreach ($Payload in $DeploymentPayloads) {
        Write-Host ""
        Write-Host "Rule: $($Payload.RuleName)"
        Write-Host "Rule ID: $($Payload.RuleId)"

        # Serialize each property separately first. This gives a clear
        # diagnostic message if an individual nested value is problematic.
        foreach ($PropertyName in $Payload.Body.properties.Keys) {
            Write-Host "[DEBUG] Serializing property: $PropertyName"
            $null = ConvertTo-Json -InputObject $Payload.Body.properties[$PropertyName] -Depth 20 -Compress
        }

        Write-Host "[DEBUG] Serializing complete Sentinel request body..."
        $JsonPayload = ConvertTo-Json -InputObject $Payload.Body -Depth 25 -Compress

        if ([string]::IsNullOrWhiteSpace($JsonPayload)) {
            throw "JSON serialization returned an empty payload for rule $($Payload.RuleId)."
        }

        $OutputFile = Join-Path $OutputDirectory "$($Payload.RuleId).json"
        [System.IO.File]::WriteAllText(
            $OutputFile,
            $JsonPayload,
            [System.Text.UTF8Encoding]::new($false)
        )

        if (-not (Test-Path -LiteralPath $OutputFile)) {
            throw "Payload file was not created: $OutputFile"
        }

        Write-ValidationPass "Payload saved: $OutputFile"
        Write-Host "[INFO] Payload size: $((Get-Item -LiteralPath $OutputFile).Length) bytes"
    }

    Write-Host ""
    Write-Host "============================================"
    Write-Host "[PASS] Dry-run completed."
    Write-Host "No Azure resources were modified."
    Write-Host "============================================"
    return
}

# ============================================================
# DEPLOYMENT MODE
# ============================================================

Write-Host ""
Write-Host "============================================"
Write-Host "AZURE DEPLOYMENT MODE"
Write-Host "============================================"
Write-Warning "Deployment mode was explicitly requested. Only manifest-approved analytics rules will be submitted."

# Verify Azure CLI authentication.
$AccountJson = az account show --output json
if ($LASTEXITCODE -ne 0) {
    throw "Azure CLI authentication failed."
}

$Account = $AccountJson | ConvertFrom-Json
Write-ValidationPass "Azure authentication verified."
Write-Host "Subscription: $($Account.name)"
Write-Host "Subscription ID: $($Account.id)"

# Resolve the existing workspace; this script does not create infrastructure.
$WorkspaceId = az monitor log-analytics workspace show `
    --resource-group $ResourceGroupName `
    --workspace-name $WorkspaceName `
    --query id `
    --output tsv

if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($WorkspaceId)) {
    throw "Existing Log Analytics workspace not found."
}

Write-ValidationPass "Existing workspace located."

# Verify that Microsoft Sentinel is onboarded to the existing workspace.
$OnboardingUrl = "https://management.azure.com${WorkspaceId}/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=$ApiVersion"

az rest --method get --url $OnboardingUrl --output none
if ($LASTEXITCODE -ne 0) {
    throw "Microsoft Sentinel onboarding verification failed."
}

Write-ValidationPass "Microsoft Sentinel onboarding verified."

# ============================================================
# PREFLIGHT MODE — NO SENTINEL RESOURCE MODIFICATIONS
# ============================================================

if ($Preflight) {
    Write-Host ""
    Write-Host "============================================"
    Write-Host "PREFLIGHT SUCCESSFUL"
    Write-Host "============================================"
    Write-ValidationPass "Azure authentication and access checks verified."
    Write-ValidationPass "Tenant and subscription verified."
    Write-ValidationPass "Log Analytics workspace verified."
    Write-ValidationPass "Microsoft Sentinel onboarding verified."

    Write-Host ""
    Write-Host "[INFO] Preflight mode completed."
    Write-Host "[INFO] No analytics rules were created or modified."

    return
}

# ------------------------------------------------------------
# Deploy and verify only the approved analytics rules.
# ------------------------------------------------------------

foreach ($Payload in $DeploymentPayloads) {
    Write-Host ""
    Write-Host "Deploying: $($Payload.RuleName)"

    $RuleUrl = "https://management.azure.com${WorkspaceId}/providers/Microsoft.SecurityInsights/alertRules/$($Payload.RuleId)?api-version=$ApiVersion"
    $RepositoryRoot = Split-Path -Parent $PSScriptRoot
    $OutputFile = Join-Path $RepositoryRoot "deployment\output\$($Payload.RuleId).json"

    if (-not (Test-Path -LiteralPath $OutputFile)) {
        throw "Generated payload file not found: $OutputFile. Run dry-run first."
    }
    az rest `
        --method put `
        --url $RuleUrl `
        --headers "Content-Type=application/json" `
        --body "@$OutputFile" `
        --output none

    if ($LASTEXITCODE -ne 0) {
        throw "Deployment failed: $($Payload.RuleName)"
    }

    Write-ValidationPass "Deployment request completed: $($Payload.RuleName)"

    # Retrieve the rule and verify the returned resource.
    $ResponseJson = az rest `
        --method get `
        --url $RuleUrl `
        --output json

    if ($LASTEXITCODE -ne 0) {
        throw "Unable to retrieve deployed rule: $($Payload.RuleName)"
    }

    $Response = $ResponseJson | ConvertFrom-Json

    if ($Response.name -ne $Payload.RuleId) {
        throw "Deployed rule ID verification failed."
    }

    if ($Response.properties.displayName -ne $Payload.RuleName) {
        throw "Deployed rule name verification failed."
    }

    if ($Response.properties.enabled -ne $true) {
        throw "Deployed rule is not enabled."
    }

    Write-ValidationPass "Verified: $($Payload.RuleName)"
}

Write-Host ""
Write-Host "============================================"
Write-Host "[PASS] Detection content deployment completed."
Write-Host "============================================"
