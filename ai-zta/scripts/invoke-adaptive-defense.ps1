[CmdletBinding()]
param(
    [ValidatePattern("^[1-9][0-9]*[smh]$")]
    [string]$Lookback = "5m",
    [switch]$ApplyQuarantine,
    [string]$RuntimeDirectory = ""
)

$ErrorActionPreference = "Stop"
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}
$OperatorContext = "kind-zero-trust-lab"
$Namespace = "ai-zero-trust"
$ControllerIdentity = "adaptive-controller"
$TargetWorkload = "ai-agent"
$ExpectedKubernetesSubject = "system:serviceaccount:${Namespace}:${ControllerIdentity}"
$QuarantineName = "adaptive-quarantine-ai-agent"
if (-not $RuntimeDirectory) {
    $RuntimeDirectory = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\runtime"))
}
$ControllerKubeconfig = Join-Path $RuntimeDirectory "adaptive-controller.kubeconfig"
$ControllerCertificate = Join-Path $RuntimeDirectory "adaptive-controller.crt"
$ControllerPrivateKey = Join-Path $RuntimeDirectory "adaptive-controller.key"
$WorkloadCaCertificate = Join-Path $RuntimeDirectory "workload-ca.crt"
$ActivePatch = (Resolve-Path (Join-Path $PSScriptRoot "..\k8s\21-adaptive-quarantine-active-patch.json")).Path
$CliPath = (Resolve-Path (Join-Path $PSScriptRoot "..\cli.py")).Path
$RiskPort = 18081
$PolicyPort = 18082

foreach ($RequiredFile in @(
    $ControllerKubeconfig,
    $ControllerCertificate,
    $ControllerPrivateKey,
    $WorkloadCaCertificate
)) {
    if (-not (Test-Path -LiteralPath $RequiredFile -PathType Leaf)) {
        throw "Adaptive controller runtime material is unavailable. Run bootstrap-adaptive-controller.ps1."
    }
}

function Wait-LocalPort {
    param([int]$Port, [Diagnostics.Process]$Process)
    $Deadline = (Get-Date).AddSeconds(15)
    do {
        if ($Process.HasExited) {
            throw "A controlled Kubernetes port-forward exited before becoming ready."
        }
        $Client = New-Object Net.Sockets.TcpClient
        try {
            $Pending = $Client.BeginConnect("127.0.0.1", $Port, $null, $null)
            if ($Pending.AsyncWaitHandle.WaitOne(250) -and $Client.Connected) {
                $Client.EndConnect($Pending)
                return
            }
        }
        catch { }
        finally { $Client.Dispose() }
        Start-Sleep -Milliseconds 200
    } while ((Get-Date) -lt $Deadline)
    throw "Controlled Kubernetes port-forward did not become ready on localhost:$Port."
}

function Get-ExactQuarantineState {
    param([ValidateSet("active", "inactive")][string]$ExpectedState)
    $PolicyJson = kubectl --kubeconfig $ControllerKubeconfig -n $Namespace get `
        "ciliumnetworkpolicy/$QuarantineName" -o json
    if ($LASTEXITCODE -ne 0 -or -not $PolicyJson) {
        throw "Restricted controller could not read the pre-provisioned quarantine object."
    }
    $PolicyObject = $PolicyJson | ConvertFrom-Json
    $State = [string]$PolicyObject.metadata.labels.PSObject.Properties[
        "lab.openai.local/quarantine-state"
    ].Value
    if ($State -ne $ExpectedState) {
        throw "Quarantine state mismatch: expected $ExpectedState, observed $State."
    }
    $SelectorProperties = @($PolicyObject.spec.endpointSelector.matchLabels.PSObject.Properties)
    $AppLabel = $PolicyObject.spec.endpointSelector.matchLabels.PSObject.Properties["app"]
    if (-not $AppLabel -or [string]$AppLabel.Value -ne $TargetWorkload) {
        throw "Quarantine selector is not bound to the reviewed ai-agent target."
    }
    $ExpectedSelectorCount = if ($ExpectedState -eq "active") { 1 } else { 2 }
    if ($SelectorProperties.Count -ne $ExpectedSelectorCount) {
        throw "Quarantine selector contains an unexpected field."
    }
    $InactiveLabel = $PolicyObject.spec.endpointSelector.matchLabels.PSObject.Properties[
        "lab.openai.local/adaptive-quarantine-active"
    ]
    if ($ExpectedState -eq "active" -and $InactiveLabel) {
        throw "Active quarantine retained the inactive selector."
    }
    if ($ExpectedState -eq "inactive" -and
        (-not $InactiveLabel -or [string]$InactiveLabel.Value -ne "true")) {
        throw "Inactive quarantine does not contain its no-match selector."
    }
    $EgressDeny = @($PolicyObject.spec.egressDeny)
    if ($EgressDeny.Count -ne 1 -or
        @($EgressDeny[0].toEntities).Count -ne 1 -or
        [string]$EgressDeny[0].toEntities[0] -ne "all") {
        throw "Quarantine egress deny is not the exact reviewed deny-all rule."
    }
    return $PolicyObject
}

kubectl --context $OperatorContext -n $Namespace get `
    deployment/ai-agent deployment/risk-engine deployment/policy-engine *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Adaptive AI-ZTA workloads are not ready. Run deploy.ps1 first."
}

$WhoAmIJson = kubectl --kubeconfig $ControllerKubeconfig auth whoami -o json
if ($LASTEXITCODE -ne 0 -or -not $WhoAmIJson) {
    throw "The dedicated controller Kubernetes credential is unavailable or expired."
}
$WhoAmI = $WhoAmIJson | ConvertFrom-Json
$KubernetesSubject = [string]$WhoAmI.status.userInfo.username
if ($KubernetesSubject -ne $ExpectedKubernetesSubject) {
    throw "The controller kubeconfig authenticated an unexpected Kubernetes subject."
}

$PreviousPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = "Continue"
    $Observed = hubble observe -P --kube-context $OperatorContext --since $Lookback `
        --namespace $Namespace --verdict DROPPED --last 200 --color never 2>&1
    $ObserveExitCode = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $PreviousPreference
}
if ($ObserveExitCode -ne 0) {
    throw "Hubble observation failed: $($Observed | Out-String)"
}

$DropLines = @($Observed | ForEach-Object { $_.ToString() } |
    Where-Object { $_ -match "Policy denied DROPPED" })
$DirectDataDrops = @($DropLines | Where-Object {
    $_ -match "ai-agent" -and $_ -match "protected-data"
}).Count
$ExternalEgressDrops = @($DropLines | Where-Object {
    $_ -match "ai-agent" -and $_ -match "exfil-sink"
}).Count
$OtherPolicyDrops = [Math]::Max(0, $DropLines.Count - $DirectDataDrops - $ExternalEgressDrops)
$TraceId = [guid]::NewGuid().ToString()

$RiskOutput = Join-Path $RuntimeDirectory "risk-port-forward.out.log"
$RiskError = Join-Path $RuntimeDirectory "risk-port-forward.err.log"
$PolicyOutput = Join-Path $RuntimeDirectory "policy-port-forward.out.log"
$PolicyError = Join-Path $RuntimeDirectory "policy-port-forward.err.log"
$KubectlPath = (Get-Command kubectl -ErrorAction Stop).Source
$RiskForward = $null
$PolicyForward = $null
$EnvironmentNames = @(
    "WORKLOAD_IDENTITY", "MTLS_CERT_FILE", "MTLS_KEY_FILE", "MTLS_CA_FILE",
    "RISK_URL", "POLICY_URL"
)
$PreviousEnvironment = @{}
foreach ($Name in $EnvironmentNames) {
    $PreviousEnvironment[$Name] = [Environment]::GetEnvironmentVariable($Name, "Process")
}

try {
    $RiskForward = Start-Process -FilePath $KubectlPath -ArgumentList @(
        "--context", $OperatorContext, "-n", $Namespace, "port-forward",
        "service/risk-engine", "--address=127.0.0.1", "${RiskPort}:8080"
    ) -WindowStyle Hidden -PassThru -RedirectStandardOutput $RiskOutput -RedirectStandardError $RiskError
    $PolicyForward = Start-Process -FilePath $KubectlPath -ArgumentList @(
        "--context", $OperatorContext, "-n", $Namespace, "port-forward",
        "service/policy-engine", "--address=127.0.0.1", "${PolicyPort}:8080"
    ) -WindowStyle Hidden -PassThru -RedirectStandardOutput $PolicyOutput -RedirectStandardError $PolicyError
    Wait-LocalPort -Port $RiskPort -Process $RiskForward
    Wait-LocalPort -Port $PolicyPort -Process $PolicyForward

    $env:WORKLOAD_IDENTITY = $ControllerIdentity
    $env:MTLS_CERT_FILE = $ControllerCertificate
    $env:MTLS_KEY_FILE = $ControllerPrivateKey
    $env:MTLS_CA_FILE = $WorkloadCaCertificate
    $env:RISK_URL = "https://127.0.0.1:$RiskPort"
    $env:POLICY_URL = "https://127.0.0.1:$PolicyPort"

    $EvaluationOutput = python $CliPath adaptive `
        --direct-data-drops $DirectDataDrops `
        --external-egress-drops $ExternalEgressDrops `
        --other-policy-drops $OtherPolicyDrops `
        --window $Lookback `
        --trace-id $TraceId
    if ($LASTEXITCODE -ne 0 -or -not $EvaluationOutput) {
        throw "Adaptive evaluation failed closed."
    }
    $Evaluation = ($EvaluationOutput | Out-String | ConvertFrom-Json)
}
finally {
    foreach ($Name in $EnvironmentNames) {
        if ($null -eq $PreviousEnvironment[$Name]) {
            Remove-Item "Env:$Name" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($Name, $PreviousEnvironment[$Name], "Process")
        }
    }
    foreach ($Forward in @($RiskForward, $PolicyForward)) {
        if ($null -ne $Forward -and -not $Forward.HasExited) {
            Stop-Process -Id $Forward.Id -Force
            $Forward.WaitForExit()
        }
    }
}

$Now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
if ($Evaluation.controller_identity -ne $ControllerIdentity -or
    $Evaluation.target_workload -ne $TargetWorkload -or
    $Evaluation.trace_id -ne $TraceId -or
    -not $Evaluation.risk_transport_authenticated -or
    -not $Evaluation.policy_transport_authenticated -or
    $Evaluation.assessment.controller_identity -ne $ControllerIdentity -or
    $Evaluation.assessment.target_workload -ne $TargetWorkload -or
    $Evaluation.assessment.trace_id -ne $TraceId -or
    $Evaluation.response.controller_identity -ne $ControllerIdentity -or
    $Evaluation.response.target_workload -ne $TargetWorkload -or
    $Evaluation.response.trace_id -ne $TraceId -or
    $null -eq $Evaluation.response.decision_issued_at -or
    $null -eq $Evaluation.response.decision_valid_for_seconds -or
    $Now -gt ([int64]$Evaluation.response.decision_issued_at + [int64]$Evaluation.response.decision_valid_for_seconds)) {
    throw "Adaptive response identity, target, trace, transport, or freshness verification failed."
}

$EnforcementResult = "NOT_REQUESTED"
if ($ApplyQuarantine) {
    if ($Evaluation.response.policy_decision -ne "QUARANTINE" -or
        -not $Evaluation.response.policy_apply_allowed) {
        throw "The deterministic PDP did not authorize quarantine. No policy was changed."
    }
    kubectl --kubeconfig $ControllerKubeconfig -n $Namespace patch `
        "ciliumnetworkpolicy/$QuarantineName" --type=json --patch-file $ActivePatch | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "Restricted Kubernetes enforcement failed; no broader credential will be used."
    }

    $PolicyValid = $false
    $ValidationDeadline = (Get-Date).AddSeconds(30)
    do {
        $PolicyObject = Get-ExactQuarantineState -ExpectedState active
        $ValidCondition = @($PolicyObject.status.conditions | Where-Object {
            $_.type -eq "Valid"
        }) | Select-Object -First 1
        $PolicyValid = ($null -ne $ValidCondition -and [string]$ValidCondition.status -eq "True")
        if (-not $PolicyValid) { Start-Sleep -Seconds 1 }
    } while (-not $PolicyValid -and (Get-Date) -lt $ValidationDeadline)
    if (-not $PolicyValid) {
        throw "The exact quarantine exists but Cilium did not report Valid=True."
    }
    $EnforcementResult = "ACTIVE_AND_VALID"
}

$Summary = [pscustomobject]@{
    ControllerIdentity = $ControllerIdentity
    TargetWorkload = $TargetWorkload
    KubernetesIdentity = $KubernetesSubject
    DirectDataDrops = $DirectDataDrops
    ExternalEgressDrops = $ExternalEgressDrops
    OtherPolicyDrops = $OtherPolicyDrops
    RiskScore = $Evaluation.assessment.risk_score
    RiskLevel = $Evaluation.assessment.risk_level
    PolicyDecision = $Evaluation.response.policy_decision
    PolicyApplyAllowed = $Evaluation.response.policy_apply_allowed
    EnforcementResult = $EnforcementResult
    TraceId = $TraceId
}
$Summary | Format-List | Out-Host
Write-Output ($Evaluation | ConvertTo-Json -Depth 8)
if (-not $ApplyQuarantine) {
    Write-Host "Assessment only. Add -ApplyQuarantine to enforce an authorized QUARANTINE decision."
}
