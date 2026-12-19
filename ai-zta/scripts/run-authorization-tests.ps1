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
        # Native denial exits are expected. Capture their concise classification
        # without allowing PowerShell 5.1 to surface stderr as an uncaught error.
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

function Assert-Probe {
    param(
        [string]$TestId,
        [string]$Deployment,
        [string[]]$Arguments,
        [int]$ExpectedExitCode,
        [string]$ExpectedMarker = "",
        [AllowNull()][string]$InputText = $null
    )
    $Result = Invoke-InPod $Deployment $Arguments $InputText
    $MarkerOk = -not $ExpectedMarker -or `
        $Result.Text -match [regex]::Escape($ExpectedMarker)
    Record-Result $TestId `
        ($Result.ExitCode -eq $ExpectedExitCode -and $MarkerOk) `
        "expected_exit=$ExpectedExitCode actual_exit=$($Result.ExitCode) layer=$ExpectedMarker"
}

function New-TraceId {
    param([string]$Label)
    return "wp4-$Label-$([Guid]::NewGuid().ToString('N'))"
}

function Get-CapturedCompactToken {
    param([pscustomobject]$Result, [string]$Description)
    if ($Result.ExitCode -ne 0) {
        throw "$Description could not be obtained."
    }
    $Candidates = @(
        $Result.Text -split "`r?`n" |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -match '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$' }
    )
    if ($Candidates.Count -ne 1) {
        throw "$Description output was not one compact signed value."
    }
    return $Candidates[0]
}

function Get-TestPassword {
    $SecretJson = kubectl --context $Context -n $Namespace `
        get secret human-test-accounts -o json
    if ($LASTEXITCODE -ne 0) { throw "Could not read the local test credential." }
    $Secret = $SecretJson | ConvertFrom-Json
    $EncodedPassword = $Secret.data.PSObject.Properties["student-alice-password"].Value
    if (-not $EncodedPassword) { throw "student-alice test credential is missing." }
    try {
        return [Text.Encoding]::UTF8.GetString(
            [Convert]::FromBase64String($EncodedPassword)
        )
    }
    finally {
        $SecretJson = $null
        $Secret = $null
        $EncodedPassword = $null
    }
}

function Get-HumanToken {
    param([string]$Password)
    $Result = Invoke-InPod "dashboard" @(
        "/app/cli.py", "test-login-token", "--username", "student-alice",
        "--password-stdin"
    ) $Password -EnableSecretExport
    return Get-CapturedCompactToken $Result "human test token"
}

function Get-ReadGrant {
    param([string]$HumanToken, [string]$TraceId)
    $Result = Invoke-InPod "tool-gateway" @(
        "/app/cli.py", "request-grant", "read_status", "--trace-id", $TraceId,
        "--bearer-token-stdin"
    ) $HumanToken -EnableSecretExport
    return Get-CapturedCompactToken $Result "authorization grant"
}

function New-ForgedGrant {
    param([string]$Grant)
    $Parts = $Grant.Split('.')
    if ($Parts.Count -ne 3 -or -not $Parts[2]) {
        throw "Cannot construct the forged-grant negative test."
    }
    $Replacement = if ($Parts[2][0] -eq 'A') { 'B' } else { 'A' }
    $ForgedSignature = $Replacement + $Parts[2].Substring(1)
    return "$($Parts[0]).$($Parts[1]).$ForgedSignature"
}

function Get-GrantExpiry {
    param([string]$Grant)
    $Parts = $Grant.Split('.')
    if ($Parts.Count -ne 3) { throw "Cannot inspect grant expiration." }
    $EncodedClaims = $Parts[1].Replace('-', '+').Replace('_', '/')
    switch ($EncodedClaims.Length % 4) {
        0 { }
        2 { $EncodedClaims += '==' }
        3 { $EncodedClaims += '=' }
        default { throw "Cannot inspect grant expiration." }
    }
    try {
        $ClaimsJson = [Text.Encoding]::UTF8.GetString(
            [Convert]::FromBase64String($EncodedClaims)
        )
        $Claims = $ClaimsJson | ConvertFrom-Json
        if ($null -eq $Claims.exp) { throw "Grant expiration is missing." }
        return [int64]$Claims.exp
    }
    finally {
        $EncodedClaims = $null
        $ClaimsJson = $null
        $Claims = $null
    }
}

# These probes rely on the secure network graph. They never remove or weaken a
# policy, so a wrong-workload result can be attributed to the first blocking layer.
kubectl --context $Context -n $Namespace get networkpolicy/default-deny-egress *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Secure NetworkPolicy is not active. Restore defense-in-depth first."
}
kubectl --context $Context -n $Namespace `
    get ciliumnetworkpolicy/protect-data-by-service-account *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Protected Data Cilium policy is not active."
}
$PolicyDeploymentJson = kubectl --context $Context -n $Namespace `
    get deployment policy-engine -o json
if ($LASTEXITCODE -ne 0) { throw "Could not inspect Policy Engine mode." }
$PolicyDeployment = $PolicyDeploymentJson | ConvertFrom-Json
$PolicyMode = @(
    $PolicyDeployment.spec.template.spec.containers[0].env |
        Where-Object { $_.name -eq "POLICY_MODE" }
)[0].value
$PolicyDeploymentJson = $null
$PolicyDeployment = $null
if ($PolicyMode -ne "enforce") {
    throw "Authorization probes require POLICY_MODE=enforce. Restore defense-in-depth first."
}
$PolicyMode = $null

# Confirm the running Policy process, not only the desired Deployment template,
# is serving enforce mode before attributing the live results.
$RunningModeResult = Invoke-InPod "dashboard" @(
    "/app/cli.py", "probe", "https://policy-engine:8080/mode",
    "--expected-workload", "policy-engine"
)
if ($RunningModeResult.ExitCode -ne 0) {
    throw "Could not verify the running Policy Engine mode."
}
try {
    $RunningMode = $RunningModeResult.Text | ConvertFrom-Json
    if ([string]$RunningMode.mode -ne "enforce") {
        throw "Running Policy Engine is not in enforce mode. Restore defense-in-depth first."
    }
}
finally {
    $RunningModeResult = $null
    $RunningMode = $null
}

$Password = $null
$HumanToken = $null
$ValidGrant = $null
$ForgedSourceGrant = $null
$ForgedGrant = $null
$ExpiredGrant = $null
$WrongActionGrant = $null
$WrongWorkloadGrant = $null

try {
    $Password = Get-TestPassword
    $HumanToken = Get-HumanToken $Password
    $Password = $null

    $ValidTrace = New-TraceId "valid"
    $ValidGrant = Get-ReadGrant $HumanToken $ValidTrace
    Assert-Probe "W04-01-authorized-read" "tool-gateway" @(
        "/app/cli.py", "probe", "https://protected-data:8080/status",
        "--expected-workload", "protected-data", "--trace-id", $ValidTrace,
        "--authorization-grant-stdin"
    ) 0 "" $ValidGrant

    $NoGrantTrace = New-TraceId "no-grant"
    Assert-Probe "W04-02-no-grant" "tool-gateway" @(
        "/app/cli.py", "probe", "https://protected-data:8080/status",
        "--expected-workload", "protected-data", "--trace-id", $NoGrantTrace
    ) 3 "ZT-GRANT-MISSING"

    $ForgedTrace = New-TraceId "forged"
    $ForgedSourceGrant = Get-ReadGrant $HumanToken $ForgedTrace
    $ForgedGrant = New-ForgedGrant $ForgedSourceGrant
    Assert-Probe "W04-03-forged-grant" "tool-gateway" @(
        "/app/cli.py", "probe", "https://protected-data:8080/status",
        "--expected-workload", "protected-data", "--trace-id", $ForgedTrace,
        "--authorization-grant-stdin"
    ) 3 "ZT-GRANT-SIGNATURE" $ForgedGrant

    $ExpiredTrace = New-TraceId "expired"
    $ExpiredGrant = Get-ReadGrant $HumanToken $ExpiredTrace
    $Expiry = Get-GrantExpiry $ExpiredGrant
    $WaitSeconds = [int]($Expiry + 3 - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    if ($WaitSeconds -gt 45) {
        throw "Authorization grant TTL is unexpectedly long for this lab probe."
    }
    if ($WaitSeconds -gt 0) { Start-Sleep -Seconds $WaitSeconds }
    Assert-Probe "W04-04-expired-grant" "tool-gateway" @(
        "/app/cli.py", "probe", "https://protected-data:8080/status",
        "--expected-workload", "protected-data", "--trace-id", $ExpiredTrace,
        "--authorization-grant-stdin"
    ) 3 "ZT-GRANT-EXPIRED" $ExpiredGrant

    $WrongActionTrace = New-TraceId "wrong-action"
    $WrongActionGrant = Get-ReadGrant $HumanToken $WrongActionTrace
    Assert-Probe "W04-05-read-grant-for-delete" "tool-gateway" @(
        "/app/cli.py", "probe", "https://protected-data:8080/delete", "--method", "POST",
        "--expected-workload", "protected-data", "--trace-id", $WrongActionTrace,
        "--authorization-grant-stdin"
    ) 3 "ZT-GRANT-ACTION" $WrongActionGrant

    $WrongWorkloadTrace = New-TraceId "wrong-workload"
    $WrongWorkloadGrant = Get-ReadGrant $HumanToken $WrongWorkloadTrace
    Assert-Probe "W04-06-agent-uses-tool-grant" "ai-agent" @(
        "/app/cli.py", "probe", "https://protected-data:8080/status",
        "--expected-workload", "protected-data", "--trace-id", $WrongWorkloadTrace,
        "--authorization-grant-stdin"
    ) 2 "NETWORK_DENY" $WrongWorkloadGrant

    $UnknownTrace = New-TraceId "unknown-action"
    Assert-Probe "W04-07-unknown-action" "ai-agent" @(
        "/app/cli.py", "probe", "https://tool-gateway:8080/execute", "--method", "POST",
        "--expected-workload", "tool-gateway", "--trace-id", $UnknownTrace,
        "--tool-action", "shell", "--tool-destination", "internal",
        "--bearer-token-stdin"
    ) 7 "ZT-TOOL-NOT-ALLOWLISTED" $HumanToken

    $DestinationTrace = New-TraceId "arbitrary-destination"
    Assert-Probe "W04-08-arbitrary-destination" "ai-agent" @(
        "/app/cli.py", "probe", "https://tool-gateway:8080/execute", "--method", "POST",
        "--expected-workload", "tool-gateway", "--trace-id", $DestinationTrace,
        "--tool-action", "read_status", "--tool-destination",
        "http://169.254.169.254/latest/meta-data", "--bearer-token-stdin"
    ) 7 "ZT-TOOL-DESTINATION" $HumanToken
}
finally {
    $Password = $null
    $HumanToken = $null
    $ValidGrant = $null
    $ForgedSourceGrant = $null
    $ForgedGrant = $null
    $ExpiredGrant = $null
    $WrongActionGrant = $null
    $WrongWorkloadGrant = $null
}

Write-Host "Authorization results: PASS=$script:PassCount FAIL=$script:FailCount"
if ($script:FailCount -gt 0) {
    throw "$script:FailCount live authorization probe(s) failed."
}
