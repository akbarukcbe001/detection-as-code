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
# VERSION 2 MANIFEST LOADER AND SCOPE ENFORCEMENT
# ============================================================

function Get-SelectedAnalyticsRules {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Manifest
    )

    # Validate manifest version.
    if ([int]$Manifest.version -ne 2) {
        throw "Unsupported deployment manifest version. Expected version 2."
    }

    $Analytics = $Manifest.content.analytics_rules

    if ($null -eq $Analytics) {
        throw "Manifest analytics_rules section is missing."
    }

    # Collect every populated scope independently.
    $PopulatedScopes = @()

    if (@($Analytics.common).Count -gt 0) {
        $PopulatedScopes += [PSCustomObject]@{
            Name  = "common"
            Rules = @($Analytics.common)
        }
    }

    if (@($Analytics.standalone).Count -gt 0) {
        $PopulatedScopes += [PSCustomObject]@{
            Name  = "standalone"
            Rules = @($Analytics.standalone)
        }
    }

    foreach ($IndustryName in $Analytics.industries.Keys) {
        $Rules = @($Analytics.industries[$IndustryName])

        if ($Rules.Count -gt 0) {
            $PopulatedScopes += [PSCustomObject]@{
                Name  = "industry/$IndustryName"
                Rules = $Rules
            }
        }
    }

    foreach ($CustomerName in $Analytics.customers.Keys) {
        $Rules = @($Analytics.customers[$CustomerName])

        if ($Rules.Count -gt 0) {
            $PopulatedScopes += [PSCustomObject]@{
                Name  = "customer/$CustomerName"
                Rules = $Rules
            }
        }
    }

    # Exactly one scope must be populated.
    if ($PopulatedScopes.Count -eq 0) {
        throw "No analytics rules selected in Version 2 manifest."
    }

    if ($PopulatedScopes.Count -ne 1) {
        $ScopeNames = ($PopulatedScopes.Name -join ", ")

        throw "Scope segregation violation. Only one scope is permitted. Found: $ScopeNames"
    }

    $SelectedScope = $PopulatedScopes[0]

    # Validate every selected rule.
    foreach ($Rule in $SelectedScope.Rules) {

        if ([string]::IsNullOrWhiteSpace([string]$Rule.id)) {
            throw "Rule ID is missing in scope $($SelectedScope.Name)."
        }

        if ([string]::IsNullOrWhiteSpace([string]$Rule.name)) {
            throw "Rule name is missing in scope $($SelectedScope.Name)."
        }

        if ($Rule.enabled -ne $true) {
            throw "Disabled rule found in selected manifest: $($Rule.name)"
        }

        # Enforce the expected source format for each scope.
        if ($SelectedScope.Name -eq "standalone") {

            if ([string]::IsNullOrWhiteSpace([string]$Rule.path)) {
                throw "Standalone rule must specify a package path: $($Rule.name)"
            }
        }
        else {

            if ([string]::IsNullOrWhiteSpace([string]$Rule.definition)) {
                throw "JSON definition path missing: $($Rule.name)"
            }

            if ([string]::IsNullOrWhiteSpace([string]$Rule.query)) {
                throw "KQL query path missing: $($Rule.name)"
            }
        }
    }

    # Validate unique rule IDs.
    $RuleIds = @(
        $SelectedScope.Rules |
        ForEach-Object { ([string]$_.id).ToLowerInvariant() }
    )

    if (($RuleIds | Select-Object -Unique).Count -ne $RuleIds.Count) {
        throw "Duplicate analytics rule IDs found in selected scope."
    }

    Write-ValidationPass "Version 2 manifest validated."
    Write-ValidationPass "Scope segregation verified."

    Write-Host "Selected scope: $($SelectedScope.Name)"
    Write-Host "Selected rules: $($SelectedScope.Rules.Count)"

    return $SelectedScope.Rules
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
# LOAD VERSION 2 DEPLOYMENT MANIFEST
# ============================================================

if (-not (Test-Path -LiteralPath $ManifestPath)) {
    throw "Deployment manifest not found: $ManifestPath"
}

$Manifest = Get-Content -LiteralPath $ManifestPath -Raw |
    ConvertFrom-Yaml

$ApprovedRules = @(
    Get-SelectedAnalyticsRules -Manifest $Manifest
)

if ($ApprovedRules.Count -eq 0) {
    throw "No approved analytics rules found."
}

Write-ValidationPass "Deployment manifest loaded."
Write-Host "Approved analytics rules: $($ApprovedRules.Count)"



# ============================================================
# PREPARE UNIFIED SENTINEL RULE PAYLOADS
# ============================================================

function Resolve-RepositoryFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RelativePath
    )

    if ([string]::IsNullOrWhiteSpace($RelativePath)) {
        throw "Content file path cannot be empty."
    }

    $FullPath = [System.IO.Path]::GetFullPath(
        (Join-Path $RepositoryRoot $RelativePath)
    )

    $RootPrefix = [System.IO.Path]::GetFullPath($RepositoryRoot).TrimEnd(
        [System.IO.Path]::DirectorySeparatorChar
    ) + [System.IO.Path]::DirectorySeparatorChar

    if (-not $FullPath.StartsWith(
        $RootPrefix,
        [System.StringComparison]::OrdinalIgnoreCase
    )) {
        throw "Content path escapes repository root: $RelativePath"
    }

    if (-not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
        throw "Content file not found: $RelativePath"
    }

    return $FullPath
}

$DeploymentPayloads = @()

# Identify the selected scope from the filtered manifest.
$Analytics = $Manifest.content.analytics_rules

if (@($Analytics.common).Count -gt 0) {
    $SelectedScopeName = "common"
}
elseif (@($Analytics.standalone).Count -gt 0) {
    $SelectedScopeName = "standalone"
}
else {
    $SelectedScopeName = $null

    foreach ($IndustryName in $Analytics.industries.Keys) {
        if (@($Analytics.industries[$IndustryName]).Count -gt 0) {
            $SelectedScopeName = "industry/$IndustryName"
        }
    }

    foreach ($CustomerName in $Analytics.customers.Keys) {
        if (@($Analytics.customers[$CustomerName]).Count -gt 0) {
            $SelectedScopeName = "customer/$CustomerName"
        }
    }
}

if ([string]::IsNullOrWhiteSpace($SelectedScopeName)) {
    throw "Unable to identify selected analytics content scope."
}

Write-Host ""
Write-Host "Selected content adapter: $SelectedScopeName"

foreach ($ApprovedRule in $ApprovedRules) {

    if ($ApprovedRule.enabled -ne $true) {
        throw "Disabled rule found during payload generation: $($ApprovedRule.name)"
    }

    # ========================================================
    # ADAPTER 1: JSON DEFINITION + SEPARATE KQL
    # Common / Industry / Customer
    # ========================================================

    if ($SelectedScopeName -ne "standalone") {

        $DefinitionPath = Resolve-RepositoryFile `
            -RelativePath ([string]$ApprovedRule.definition)

        $QueryPath = Resolve-RepositoryFile `
            -RelativePath ([string]$ApprovedRule.query)

        $Definition = Get-Content -LiteralPath $DefinitionPath -Raw |
            ConvertFrom-Json

        $Query = [System.IO.File]::ReadAllText($QueryPath)

        if ([string]::IsNullOrWhiteSpace($Query)) {
            throw "KQL query is empty: $QueryPath"
        }

        # Verify manifest ID against JSON definition.
        if ([string]$Definition.ruleId -ne [string]$ApprovedRule.id) {
            throw "Rule ID mismatch between manifest and JSON definition: $($ApprovedRule.name)"
        }

        if ([string]$Definition.kind -ne "Scheduled") {
            throw "Unsupported analytics rule kind: $($Definition.kind)"
        }

        $Properties = $Definition.properties

        if ($null -eq $Properties) {
            throw "JSON definition has no properties object: $DefinitionPath"
        }

        # Validate required Sentinel fields.
        $RequiredFields = @(
            "displayName",
            "description",
            "severity",
            "enabled",
            "queryFrequency",
            "queryPeriod",
            "triggerOperator",
            "triggerThreshold",
            "tactics"
        )

        foreach ($Field in $RequiredFields) {
            if ($null -eq $Properties.$Field) {
                throw "Required JSON property '$Field' is missing: $($ApprovedRule.name)"
            }
        }

        if ([string]::IsNullOrWhiteSpace([string]$Properties.displayName)) {
            throw "Rule displayName cannot be empty: $($ApprovedRule.name)"
        }

        if ([string]$Properties.severity -notin @(
            "Informational", "Low", "Medium", "High"
        )) {
            throw "Unsupported severity: $($Properties.severity)"
        }

        if ($Properties.enabled -ne $true) {
            throw "JSON definition has a disabled rule: $($ApprovedRule.name)"
        }

        if ([int]$Properties.triggerThreshold -lt 0) {
            throw "Trigger threshold cannot be negative: $($ApprovedRule.name)"
        }

        # Inject separately maintained KQL into REST properties.
        $Properties | Add-Member `
            -MemberType NoteProperty `
            -Name "query" `
            -Value $Query `
            -Force

        # Convert the complete definition into the common REST body.
        $RuleBody = @{
            kind = [string]$Definition.kind
            properties = $Properties
        }

        $PlainRuleBody = ConvertTo-PlainData -Value $RuleBody

        $RuleId = [string]$Definition.ruleId
        $RuleName = [string]$Properties.displayName

        Write-ValidationPass "JSON definition validated: $RuleName"
        Write-ValidationPass "Separate KQL loaded and injected: $RuleName"
    }

    # ========================================================
    # ADAPTER 2: YAML METADATA + KQL PACKAGE
    # Standalone
    # ========================================================

    else {

        $RulePath = [string]$ApprovedRule.path

        if ([string]::IsNullOrWhiteSpace($RulePath)) {
            throw "Standalone rule package path is missing: $($ApprovedRule.name)"
        }

        $MetadataPath = Resolve-RepositoryFile `
            -RelativePath (Join-Path $RulePath "analytic-rule.yaml")

        $QueryPath = Resolve-RepositoryFile `
            -RelativePath (Join-Path $RulePath "query.kql")

        $Metadata = Get-Content -LiteralPath $MetadataPath -Raw |
            ConvertFrom-Yaml

        $Query = [System.IO.File]::ReadAllText($QueryPath)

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

        if ([string]$Metadata.severity -notin @(
            "Informational", "Low", "Medium", "High"
        )) {
            throw "Unsupported severity: $($Metadata.severity)"
        }

        if ([string]::IsNullOrWhiteSpace([string]$Metadata.name)) {
            throw "Analytics rule name is required: $MetadataPath"
        }

        if ([string]::IsNullOrWhiteSpace([string]$Metadata.description)) {
            throw "Analytics rule description is required: $MetadataPath"
        }

        $EventAggregation = "AlertPerResult"

        if ($null -ne $Metadata.eventGroupingSettings -and
            -not [string]::IsNullOrWhiteSpace(
                [string]$Metadata.eventGroupingSettings.aggregationKind
            )) {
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

        $PlainRuleBody = ConvertTo-PlainData -Value $RuleBody

        $RuleId = [string]$Metadata.id
        $RuleName = [string]$Metadata.name

        Write-ValidationPass "YAML metadata validated: $RuleName"
    }

    # ========================================================
    # COMMON PAYLOAD REGISTRATION
    # Both adapters produce the same structure.
    # ========================================================

    if ([string]::IsNullOrWhiteSpace($RuleId) -or
        [string]::IsNullOrWhiteSpace($RuleName)) {
        throw "Rule ID or display name missing from normalized payload."
    }

    $DeploymentPayloads += [PSCustomObject]@{
        RuleId   = $RuleId
        RuleName = $RuleName
        RulePath = $SelectedScopeName
        Body     = $PlainRuleBody
    }

    Write-ValidationPass "Unified Sentinel payload constructed: $RuleName"
}

if ($DeploymentPayloads.Count -eq 0) {
    throw "No enabled analytics rules were prepared for deployment."
}

$PreparedIds = @(
    $DeploymentPayloads | ForEach-Object { $_.RuleId.ToLowerInvariant() }
)

if (($PreparedIds | Select-Object -Unique).Count -ne $PreparedIds.Count) {
    throw "Duplicate rule IDs found in generated deployment payloads."
}

Write-ValidationPass "All selected rules converted to unified REST payloads."
Write-Host "Payloads prepared: $($DeploymentPayloads.Count)"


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
