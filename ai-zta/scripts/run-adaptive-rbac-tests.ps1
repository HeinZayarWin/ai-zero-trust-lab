[CmdletBinding()]
param(
    [string]$RuntimeDirectory = ""
)

$ErrorActionPreference = "Stop"
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}
$Namespace = "ai-zero-trust"
$OtherNamespace = "ai-external-sim"
$ExpectedSubject = "system:serviceaccount:${Namespace}:adaptive-controller"
if (-not $RuntimeDirectory) {
    $RuntimeDirectory = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\runtime"))
}
$ControllerKubeconfig = Join-Path $RuntimeDirectory "adaptive-controller.kubeconfig"
$InactivePatch = (Resolve-Path (Join-Path $PSScriptRoot "..\k8s\22-adaptive-quarantine-inactive-patch.json")).Path
$script:PassCount = 0
$script:FailCount = 0

if (-not (Test-Path -LiteralPath $ControllerKubeconfig -PathType Leaf)) {
    throw "Dedicated adaptive controller kubeconfig is missing. Run bootstrap-adaptive-controller.ps1."
}

function Assert-CanI {
    param(
        [string]$TestId,
        [string]$Verb,
        [string]$Resource,
        [bool]$Expected,
        [string]$NamespaceName = $Namespace,
        [switch]$AllNamespaces
    )
    $Arguments = @("--kubeconfig", $ControllerKubeconfig, "auth", "can-i", $Verb, $Resource)
    if ($AllNamespaces) {
        $Arguments += "--all-namespaces"
    } elseif ($NamespaceName) {
        $Arguments += @("-n", $NamespaceName)
    }
    $Answer = (& kubectl @Arguments | Out-String).Trim().ToLowerInvariant()
    if ($Answer -notin @("yes", "no")) {
        throw "kubectl auth can-i returned an unexpected result for $TestId."
    }
    $Actual = $Answer -eq "yes"
    if ($Actual -eq $Expected) {
        $script:PassCount++
        Write-Host "PASS $TestId expected=$Expected actual=$Actual" -ForegroundColor Green
    } else {
        $script:FailCount++
        Write-Host "FAIL $TestId expected=$Expected actual=$Actual" -ForegroundColor Red
    }
}

$WhoAmIJson = kubectl --kubeconfig $ControllerKubeconfig auth whoami -o json
if ($LASTEXITCODE -ne 0 -or -not $WhoAmIJson) { throw "Controller credential is unavailable or expired." }
$Subject = [string](($WhoAmIJson | ConvertFrom-Json).status.userInfo.username)
if ($Subject -ne $ExpectedSubject) { throw "Unexpected controller subject: $Subject" }
Write-Host "Kubernetes controller subject: $Subject"

Assert-CanI "P01-get-exact-cnp" get "ciliumnetworkpolicies.cilium.io/adaptive-quarantine-ai-agent" $true
Assert-CanI "P02-patch-exact-cnp" patch "ciliumnetworkpolicies.cilium.io/adaptive-quarantine-ai-agent" $true

$DeniedChecks = @(
    @("N01-get-secrets", "get", "secrets", $Namespace),
    @("N02-list-secrets", "list", "secrets", $Namespace),
    @("N03-create-secrets", "create", "secrets", $Namespace),
    @("N04-create-pods", "create", "pods", $Namespace),
    @("N05-delete-pods", "delete", "pods", $Namespace),
    @("N06-patch-pods", "patch", "pods", $Namespace),
    @("N07-exec-pods", "create", "pods/exec", $Namespace),
    @("N08-create-deployments", "create", "deployments.apps", $Namespace),
    @("N09-patch-deployments", "patch", "deployments.apps", $Namespace),
    @("N10-create-roles", "create", "roles.rbac.authorization.k8s.io", $Namespace),
    @("N11-update-roles", "update", "roles.rbac.authorization.k8s.io", $Namespace),
    @("N12-create-rolebindings", "create", "rolebindings.rbac.authorization.k8s.io", $Namespace),
    @("N13-create-clusterroles", "create", "clusterroles.rbac.authorization.k8s.io", ""),
    @("N14-create-clusterrolebindings", "create", "clusterrolebindings.rbac.authorization.k8s.io", ""),
    @("N15-create-serviceaccounts", "create", "serviceaccounts", $Namespace),
    @("N16-create-serviceaccount-tokens", "create", "serviceaccounts/token", $Namespace),
    @("N17-patch-namespaces", "patch", "namespaces", ""),
    @("N18-create-networkpolicies", "create", "networkpolicies.networking.k8s.io", $Namespace),
    @("N19-patch-networkpolicies", "patch", "networkpolicies.networking.k8s.io", $Namespace),
    @("N20-create-cnp", "create", "ciliumnetworkpolicies.cilium.io", $Namespace),
    @("N21-delete-exact-cnp", "delete", "ciliumnetworkpolicies.cilium.io/adaptive-quarantine-ai-agent", $Namespace),
    @("N22-list-cnp", "list", "ciliumnetworkpolicies.cilium.io", $Namespace),
    @("N23-patch-unrelated-cnp", "patch", "ciliumnetworkpolicies.cilium.io/protect-data-by-service-account", $Namespace),
    @("N24-patch-clusterwide-cnp", "patch", "ciliumclusterwidenetworkpolicies.cilium.io", ""),
    @("N25-get-other-namespace", "get", "ciliumnetworkpolicies.cilium.io/adaptive-quarantine-ai-agent", $OtherNamespace),
    @("N26-patch-other-namespace", "patch", "ciliumnetworkpolicies.cilium.io/adaptive-quarantine-ai-agent", $OtherNamespace)
)
foreach ($Check in $DeniedChecks) {
    Assert-CanI $Check[0] $Check[1] $Check[2] $false $Check[3]
}
Assert-CanI "N27-wildcard-cluster-access" "*" "*" $false "" -AllNamespaces

# Exercise the allowed patch as a no-op restoration of the reviewed inactive state.
kubectl --kubeconfig $ControllerKubeconfig -n $Namespace patch `
    ciliumnetworkpolicy/adaptive-quarantine-ai-agent --type=json --patch-file $InactivePatch *> $null
if ($LASTEXITCODE -eq 0) {
    $script:PassCount++
    Write-Host "PASS P03-live-exact-patch expected=True actual=True" -ForegroundColor Green
} else {
    $script:FailCount++
    Write-Host "FAIL P03-live-exact-patch expected=True actual=False" -ForegroundColor Red
}

# A server-side dry run still performs authorization but cannot persist an object.
$UnrelatedManifest = [ordered]@{
    apiVersion = "cilium.io/v2"
    kind = "CiliumNetworkPolicy"
    metadata = [ordered]@{ name = "some-unrelated-cilium-policy"; namespace = $Namespace }
    spec = [ordered]@{
        endpointSelector = [ordered]@{ matchLabels = [ordered]@{ app = "never-matches" } }
    }
} | ConvertTo-Json -Depth 8 -Compress
$PreviousPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = "SilentlyContinue"
    $UnrelatedManifest | kubectl --kubeconfig $ControllerKubeconfig create `
        --dry-run=server -f - *> $null
    $CreateExitCode = $LASTEXITCODE
}
finally { $ErrorActionPreference = $PreviousPreference }
if ($CreateExitCode -ne 0) {
    $script:PassCount++
    Write-Host "PASS N28-live-unrelated-create-denied expected=False actual=False" -ForegroundColor Green
} else {
    $script:FailCount++
    Write-Host "FAIL N28-live-unrelated-create-denied expected=False actual=True" -ForegroundColor Red
}

Write-Host "Adaptive RBAC results: PASS=$script:PassCount FAIL=$script:FailCount"
if ($script:FailCount -gt 0) { throw "$script:FailCount adaptive RBAC test(s) failed." }
