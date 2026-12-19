[CmdletBinding()]
param(
    [string]$RuntimeDirectory = ""
)

$ErrorActionPreference = "Stop"
$OperatorContext = "kind-zero-trust-lab"
$Namespace = "ai-zero-trust"
$QuarantineName = "adaptive-quarantine-ai-agent"
$ExpectedSubject = "system:serviceaccount:${Namespace}:adaptive-controller"
if (-not $RuntimeDirectory) {
    $RuntimeDirectory = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\runtime"))
}
$ControllerKubeconfig = Join-Path $RuntimeDirectory "adaptive-controller.kubeconfig"
$InactivePatch = (Resolve-Path (Join-Path $PSScriptRoot "..\k8s\22-adaptive-quarantine-inactive-patch.json")).Path
if (-not (Test-Path -LiteralPath $ControllerKubeconfig -PathType Leaf)) {
    throw "Dedicated adaptive controller kubeconfig is unavailable. Run bootstrap-adaptive-controller.ps1."
}

$WhoAmIJson = kubectl --kubeconfig $ControllerKubeconfig auth whoami -o json
if ($LASTEXITCODE -ne 0 -or -not $WhoAmIJson) {
    throw "The dedicated adaptive controller credential is unavailable or expired."
}
$WhoAmI = $WhoAmIJson | ConvertFrom-Json
if ([string]$WhoAmI.status.userInfo.username -ne $ExpectedSubject) {
    throw "The controller kubeconfig authenticated an unexpected Kubernetes subject."
}

kubectl --kubeconfig $ControllerKubeconfig -n $Namespace patch `
    "ciliumnetworkpolicy/$QuarantineName" --type=json --patch-file $InactivePatch | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "Restricted quarantine restoration failed; no broader credential will be used."
}

$PolicyJson = kubectl --kubeconfig $ControllerKubeconfig -n $Namespace get `
    "ciliumnetworkpolicy/$QuarantineName" -o json
if ($LASTEXITCODE -ne 0 -or -not $PolicyJson) {
    throw "Could not verify the restored quarantine object."
}
$PolicyObject = $PolicyJson | ConvertFrom-Json
$State = [string]$PolicyObject.metadata.labels.PSObject.Properties[
    "lab.openai.local/quarantine-state"
].Value
$Selector = $PolicyObject.spec.endpointSelector.matchLabels
$InactiveLabel = $Selector.PSObject.Properties[
    "lab.openai.local/adaptive-quarantine-active"
]
if ($State -ne "inactive" -or
    [string]$Selector.app -ne "ai-agent" -or
    -not $InactiveLabel -or
    [string]$InactiveLabel.Value -ne "true" -or
    @($Selector.PSObject.Properties).Count -ne 2) {
    throw "The quarantine object was not restored to the exact reviewed inactive state."
}
Start-Sleep -Seconds 2

# These are read-only operator checks. All Cilium mutation above used only the
# dedicated controller kubeconfig, and this script never falls back for writes.
kubectl --context $OperatorContext -n $Namespace get networkpolicy/default-deny-ingress `
    networkpolicy/default-deny-egress `
    ciliumnetworkpolicy/protect-data-by-service-account *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Base defense-in-depth policies are incomplete. Re-run set-phase.ps1 -Phase defense-in-depth."
}
Write-Host "Adaptive quarantine restored to inactive with $ExpectedSubject. Base defense-in-depth policies remain active."
