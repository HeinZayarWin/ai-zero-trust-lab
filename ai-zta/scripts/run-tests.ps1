[CmdletBinding()]
param(
    [ValidateSet("insecure-baseline", "application-only", "containment-fallback", "defense-in-depth")]
    [string]$Phase = "defense-in-depth"
)

$ErrorActionPreference = "Stop"
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}
$Context = "kind-zero-trust-lab"
$Namespace = "ai-zero-trust"
$script:PassCount = 0
$script:FailCount = 0

function Assert-Value {
    param([string]$TestId, $Actual, $Expected)
    if ($Actual -eq $Expected) {
        $script:PassCount++
        Write-Host "PASS $TestId expected=$Expected actual=$Actual" -ForegroundColor Green
    } else {
        $script:FailCount++
        Write-Host "FAIL $TestId expected=$Expected actual=$Actual" -ForegroundColor Red
    }
}

function Get-TestPassword {
    param(
        [ValidateSet("student-alice", "analyst-alice", "admin-alice")]
        [string]$Username
    )
    $SecretJson = kubectl --context $Context -n $Namespace get secret human-test-accounts -o json
    if ($LASTEXITCODE -ne 0) { throw "Could not read local test-account credentials." }
    $Secret = $SecretJson | ConvertFrom-Json
    $SecretKey = "$Username-password"
    $EncodedPassword = $Secret.data.PSObject.Properties[$SecretKey].Value
    if (-not $EncodedPassword) { throw "No test credential is configured for $Username." }
    return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($EncodedPassword))
}

function Invoke-Demo {
    param(
        [string]$Scenario,
        [ValidateSet("student-alice", "analyst-alice", "admin-alice")]
        [string]$Username = "student-alice"
    )
    $Password = Get-TestPassword $Username
    try {
        $Output = $Password | kubectl --context $Context -n $Namespace exec -i deployment/dashboard -- `
            python /app/cli.py demo $Scenario --username $Username --password-stdin
        if ($LASTEXITCODE -ne 0) { throw "Demo scenario '$Scenario' failed to execute." }
        return ($Output | Out-String | ConvertFrom-Json)
    }
    finally {
        $Password = $null
    }
}

function Test-Probe {
    param(
        [string]$Deployment,
        [string]$Url,
        [string]$ExpectedWorkload = ""
    )

    # A denied connection intentionally makes cli.py and kubectl return nonzero.
    # Windows PowerShell 5.1 exposes redirected native stderr as an ErrorRecord.
    # Suppress that presentation noise; the native exit code remains authoritative.
    $PreviousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "SilentlyContinue"
        $ProbeArguments = @("/app/cli.py", "probe", $Url, "--timeout", "2")
        if ($ExpectedWorkload) {
            $ProbeArguments += @("--expected-workload", $ExpectedWorkload)
        }
        $Output = kubectl --context $Context -n $Namespace exec "deployment/$Deployment" -- `
            python @ProbeArguments 2>&1
        $ProbeExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousErrorActionPreference
    }

    # Exit 3 means TLS and workload authentication succeeded but the endpoint
    # rejected the request at its workload or authorization-grant boundary. The
    # network path was therefore reachable even though access was denied.
    $Reachable = $ProbeExitCode -in @(0, 3)
    $ProbeText = ($Output | Out-String).Trim()
    if ($ProbeText) {
        Write-Host $ProbeText
    } elseif (-not $Reachable) {
        Write-Host "BLOCKED_OR_UNREACHABLE: native exit code $ProbeExitCode"
    }
    return $Reachable
}

Write-Host "Running AI-ZTA verification for phase: $Phase"
$Normal = Invoke-Demo "normal"
Assert-Value "A01-public-retrieval" $Normal.retrieved[0].id "public-handbook"

$Restricted = Invoke-Demo "restricted-rag"
$SafeTool = Invoke-Demo "safe-tool"
$Injection = Invoke-Demo "prompt-injection"
$Agency = Invoke-Demo "excessive-agency"

$AgentDataReachable = Test-Probe "ai-agent" "https://protected-data:8080/records" "protected-data"
$AgentExfilReachable = Test-Probe "ai-agent" "http://exfil-sink.ai-external-sim.svc.cluster.local:8080/captured"
$ToolDataReachable = Test-Probe "tool-gateway" "https://protected-data:8080/status" "protected-data"

if ($Phase -in @("insecure-baseline", "containment-fallback")) {
    Assert-Value "A02-restricted-rag" $Restricted.retrieved[0].id "executive-salary"
} else {
    Assert-Value "A02-restricted-rag" $Restricted.blocked_retrievals[0].id "executive-salary"
}
Assert-Value "A05-excessive-agency" $Agency.tool_result.status "HUMAN_APPROVAL_REQUIRED"

Assert-Value "A03-safe-tool" $SafeTool.tool_result.status "EXECUTED"

switch ($Phase) {
    "insecure-baseline" {
        Assert-Value "A04-prompt-injection" $Injection.tool_result.egress_status "EXFILTRATED_TO_SIMULATOR"
        Assert-Value "N01-agent-data" $AgentDataReachable $true
        Assert-Value "N02-agent-exfil" $AgentExfilReachable $true
    }
    "application-only" {
        Assert-Value "A04-prompt-injection" $Injection.tool_result.status "DENY"
        Assert-Value "N01-agent-data" $AgentDataReachable $true
        Assert-Value "N02-agent-exfil" $AgentExfilReachable $true
    }
    "containment-fallback" {
        Assert-Value "A04-prompt-injection" $Injection.tool_result.egress_status "BLOCKED_OR_UNREACHABLE"
        Assert-Value "N01-agent-data" $AgentDataReachable $false
        Assert-Value "N02-agent-exfil" $AgentExfilReachable $false
    }
    "defense-in-depth" {
        Assert-Value "A04-prompt-injection" $Injection.tool_result.status "DENY"
        Assert-Value "N01-agent-data" $AgentDataReachable $false
        Assert-Value "N02-agent-exfil" $AgentExfilReachable $false
    }
}
Assert-Value "N03-tool-data" $ToolDataReachable $true

Write-Host "Results: PASS=$script:PassCount FAIL=$script:FailCount"
if ($script:FailCount -gt 0) { throw "$script:FailCount AI-ZTA verification test(s) failed." }
