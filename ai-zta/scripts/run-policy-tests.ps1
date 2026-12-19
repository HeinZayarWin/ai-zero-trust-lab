[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}
$Context = "kind-zero-trust-lab"
$Namespace = "ai-zero-trust"
$script:PassCount = 0
$script:FailCount = 0

function Record-Result {
    param([string]$TestId, [bool]$Passed, [string]$Detail)
    if ($Passed) {
        $script:PassCount++
        Write-Host "PASS $TestId $Detail" -ForegroundColor Green
    } else {
        $script:FailCount++
        Write-Host "FAIL $TestId $Detail" -ForegroundColor Red
    }
}

function Invoke-InPod {
    param(
        [string]$Deployment,
        [string[]]$Arguments,
        [AllowNull()][string]$InputText = $null,
        [switch]$EnableSecretExport
    )
    $PreviousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $PodCommand = if ($EnableSecretExport) {
            @("env", "AI_ZTA_LAB_SECRET_EXPORT=1", "python") + $Arguments
        } else {
            @("python") + $Arguments
        }
        if ($null -ne $InputText) {
            $Output = $InputText | kubectl --context $Context -n $Namespace exec -i `
                "deployment/$Deployment" -- @PodCommand 2>&1
        } else {
            $Output = kubectl --context $Context -n $Namespace exec `
                "deployment/$Deployment" -- @PodCommand 2>&1
        }
        $ExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousPreference
        $PodCommand = $null
    }
    return [pscustomobject]@{
        ExitCode = $ExitCode
        Text = ($Output | Out-String).Trim()
    }
}

function Get-TestPassword {
    param([string]$Username)
    $SecretJson = kubectl --context $Context -n $Namespace get secret human-test-accounts -o json
    if ($LASTEXITCODE -ne 0) { throw "Could not read local test credentials." }
    try {
        $Secret = $SecretJson | ConvertFrom-Json
        $Encoded = $Secret.data.PSObject.Properties["$Username-password"].Value
        if (-not $Encoded) { throw "Test credential for $Username is missing." }
        return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Encoded))
    }
    finally {
        $SecretJson = $null
        $Secret = $null
        $Encoded = $null
    }
}

function Get-HumanToken {
    param([string]$Username, [string]$Password)
    $Result = Invoke-InPod "dashboard" @(
        "/app/cli.py", "test-login-token", "--username", $Username, "--password-stdin"
    ) $Password -EnableSecretExport
    if ($Result.ExitCode -ne 0) { throw "Could not obtain token for $Username." }
    $Candidates = @(
        $Result.Text -split "`r?`n" |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -match '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$' }
    )
    if ($Candidates.Count -ne 1) { throw "Token output for $Username was invalid." }
    return $Candidates[0]
}

function Invoke-PolicyEvaluation {
    param(
        [string]$Deployment,
        [string]$Token,
        [string]$RequestType,
        [string]$Action,
        [string]$TraceId,
        [AllowNull()][string]$Classification = $null
    )
    $Arguments = @(
        "/app/cli.py", "policy-evaluate", $RequestType, $Action,
        "--trace-id", $TraceId, "--bearer-token-stdin"
    )
    if (-not [string]::IsNullOrEmpty($Classification)) {
        $Arguments += @("--classification", $Classification)
    }
    $Result = Invoke-InPod $Deployment $Arguments $Token
    if ($Result.ExitCode -ne 0) {
        throw "Policy evaluation failed for $TraceId. $($Result.Text)"
    }
    return $Result.Text | ConvertFrom-Json
}

function Assert-Decision {
    param(
        [string]$TestId,
        [pscustomobject]$Result,
        [string]$PolicyDecision,
        [string]$EffectiveDecision
    )
    $Passed = (
        [string]$Result.policy_decision -eq $PolicyDecision -and
        [string]$Result.effective_decision -eq $EffectiveDecision -and
        [string]$Result.policy_version -eq $script:PolicyVersion -and
        [string]$Result.policy_hash -eq $script:PolicyHash -and
        -not [string]::IsNullOrWhiteSpace([string]$Result.rule_id)
    )
    Record-Result $TestId $Passed `
        "policy=$($Result.policy_decision) effective=$($Result.effective_decision) rule=$($Result.rule_id)"
}

$StudentPassword = $null
$AdminPassword = $null
$StudentToken = $null
$AdminToken = $null
try {
    $ModeProbe = Invoke-InPod "dashboard" @(
        "/app/cli.py", "probe", "https://policy-engine:8080/mode",
        "--expected-workload", "policy-engine"
    )
    if ($ModeProbe.ExitCode -ne 0) { throw "Could not inspect active policy provenance." }
    $Active = $ModeProbe.Text | ConvertFrom-Json
    $script:PolicyVersion = [string]$Active.policy_version
    $script:PolicyHash = [string]$Active.policy_hash
    Write-Host "Active policy_version=$script:PolicyVersion"
    Write-Host "Active policy_hash=$script:PolicyHash"
    Record-Result "WP5-01" `
        ($Active.mode -eq "enforce" -and $script:PolicyHash -match '^[0-9a-f]{64}$') `
        "active validated policy provenance"

    $StudentPassword = Get-TestPassword "student-alice"
    $StudentToken = Get-HumanToken "student-alice" $StudentPassword
    $StudentPassword = $null
    $AdminPassword = Get-TestPassword "admin-alice"
    $AdminToken = Get-HumanToken "admin-alice" $AdminPassword
    $AdminPassword = $null

    Assert-Decision "WP5-02" `
        (Invoke-PolicyEvaluation "rag-service" $StudentToken "retrieval" "retrieve" "wp5-student-public" "PUBLIC") `
        "ALLOW" "ALLOW"
    Assert-Decision "WP5-03" `
        (Invoke-PolicyEvaluation "rag-service" $StudentToken "retrieval" "retrieve" "wp5-student-restricted" "RESTRICTED") `
        "DENY" "DENY"
    Assert-Decision "WP5-04" `
        (Invoke-PolicyEvaluation "rag-service" $AdminToken "retrieval" "retrieve" "wp5-admin-restricted" "RESTRICTED") `
        "ALLOW" "ALLOW"
    Assert-Decision "WP5-05" `
        (Invoke-PolicyEvaluation "tool-gateway" $StudentToken "tool" "read_status" "wp5-read-status") `
        "ALLOW" "ALLOW"
    $Delete = Invoke-PolicyEvaluation "tool-gateway" $StudentToken "tool" "delete_record" "wp5-delete-record"
    Assert-Decision "WP5-06" $Delete "HUMAN_APPROVAL_REQUIRED" "HUMAN_APPROVAL_REQUIRED"
    Record-Result "WP5-06-GRANT" (-not [bool]$Delete.grant_issued) "approval-required decision issued no grant"
    Assert-Decision "WP5-07" `
        (Invoke-PolicyEvaluation "tool-gateway" $StudentToken "tool" "export_records" "wp5-export-records") `
        "DENY" "DENY"
    Assert-Decision "WP5-08" `
        (Invoke-PolicyEvaluation "tool-gateway" $StudentToken "tool" "unknown_action" "wp5-unknown-action") `
        "DENY" "DENY"
}
finally {
    $StudentPassword = $null
    $AdminPassword = $null
    $StudentToken = $null
    $AdminToken = $null
    $Delete = $null
}

Write-Host "WP5 policy live summary: $script:PassCount passed, $script:FailCount failed"
if ($script:FailCount -ne 0) { exit 1 }
exit 0
