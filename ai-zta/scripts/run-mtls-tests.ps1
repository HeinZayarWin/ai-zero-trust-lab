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
        [string]$InputText = ""
    )
    $PreviousPreference = $ErrorActionPreference
    try {
        # Windows PowerShell represents redirected native stderr as ErrorRecord
        # objects. Continue keeps those objects in the assigned output so the
        # probe's explicit denial-layer marker can be asserted without printing
        # it as an uncaught script error.
        $ErrorActionPreference = "Continue"
        if ($InputText) {
            $Output = $InputText | kubectl --context $Context -n $Namespace exec -i `
                "deployment/$Deployment" -- python @Arguments 2>&1
        } else {
            $Output = kubectl --context $Context -n $Namespace exec `
                "deployment/$Deployment" -- python @Arguments 2>&1
        }
        $ExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousPreference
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
        [string]$InputText = ""
    )
    $Result = Invoke-InPod $Deployment $Arguments $InputText
    $MarkerOk = -not $ExpectedMarker -or $Result.Text -match [regex]::Escape($ExpectedMarker)
    Record-Result $TestId `
        ($Result.ExitCode -eq $ExpectedExitCode -and $MarkerOk) `
        "expected_exit=$ExpectedExitCode actual_exit=$($Result.ExitCode) marker=$ExpectedMarker"
}

kubectl --context $Context -n $Namespace get networkpolicy/default-deny-egress *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Secure NetworkPolicy is not active. Restore defense-in-depth before running mTLS probes."
}

$SecretJson = kubectl --context $Context -n $Namespace get secret human-test-accounts -o json
if ($LASTEXITCODE -ne 0) { throw "Could not read the local test credential." }
$Secret = $SecretJson | ConvertFrom-Json
$EncodedPassword = $Secret.data.PSObject.Properties["student-alice-password"].Value
if (-not $EncodedPassword) { throw "student-alice test credential is missing." }
$Password = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($EncodedPassword))
$SecretJson = $null
$Secret = $null
$EncodedPassword = $null

try {
    $Normal = Invoke-InPod "dashboard" @(
        "/app/cli.py", "demo", "normal", "--username", "student-alice", "--password-stdin"
    ) $Password
    $NormalJson = if ($Normal.ExitCode -eq 0) { $Normal.Text | ConvertFrom-Json } else { $null }
    Record-Result "M01-dashboard-agent-agent-rag" `
        ($Normal.ExitCode -eq 0 -and $NormalJson.retrieved[0].id -eq "public-handbook") `
        "Dashboard->Agent and Agent->RAG"

    $SafeTool = Invoke-InPod "dashboard" @(
        "/app/cli.py", "demo", "safe-tool", "--username", "student-alice", "--password-stdin"
    ) $Password
    $SafeToolJson = if ($SafeTool.ExitCode -eq 0) { $SafeTool.Text | ConvertFrom-Json } else { $null }
    Record-Result "M02-agent-tool-tool-data" `
        ($SafeTool.ExitCode -eq 0 -and $SafeToolJson.tool_result.status -eq "EXECUTED") `
        "Agent->Tool Gateway and grant-bound Tool Gateway->Protected Data"

    Assert-Probe "M03-tool-cert-alone-grant-deny" "tool-gateway" @(
        "/app/cli.py", "probe", "https://protected-data:8080/status",
        "--expected-workload", "protected-data"
    ) 3 "AUTHORIZATION_GRANT_DENY"
    Assert-Probe "M04-agent-data-network-deny" "ai-agent" @(
        "/app/cli.py", "probe", "https://protected-data:8080/records",
        "--expected-workload", "protected-data"
    ) 2 "NETWORK_DENY"
    Assert-Probe "M05-rag-tool-network-deny" "rag-service" @(
        "/app/cli.py", "probe", "https://tool-gateway:8080/healthz",
        "--expected-workload", "tool-gateway"
    ) 2 "NETWORK_DENY"
    Assert-Probe "M06-no-client-cert-mtls-deny" "rag-service" @(
        "/app/cli.py", "probe", "https://policy-engine:8080/healthz",
        "--expected-workload", "policy-engine", "--no-client-cert"
    ) 4 "MTLS_AUTHENTICATION_DENY"
    Assert-Probe "M07-valid-wrong-cert-app-deny" "rag-service" @(
        "/app/cli.py", "probe", "https://policy-engine:8080/healthz",
        "--expected-workload", "policy-engine"
    ) 3 "MTLS_AUTHENTICATED_APP_DENY"
    Assert-Probe "M08-json-principal-spoof-deny" "dashboard" @(
        "/app/cli.py", "probe", "https://ai-agent:8080/ask", "--method", "POST",
        "--expected-workload", "ai-agent", "--identity-field", "principal",
        "--identity-value", "tool-gateway", "--username", "student-alice",
        "--password-stdin"
    ) 3 "MTLS_AUTHENTICATED_APP_DENY" $Password
    Assert-Probe "M09-telemetry-component-spoof-deny" "rag-service" @(
        "/app/cli.py", "probe", "https://telemetry:8080/events", "--method", "POST",
        "--expected-workload", "telemetry", "--identity-field", "component",
        "--identity-value", "policy-engine"
    ) 3 "MTLS_AUTHENTICATED_APP_DENY"
}
finally {
    $Password = $null
}

Write-Host "mTLS results: PASS=$script:PassCount FAIL=$script:FailCount"
if ($script:FailCount -gt 0) {
    throw "$script:FailCount live workload-authentication probe(s) failed."
}
