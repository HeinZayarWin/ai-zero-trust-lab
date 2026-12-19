[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("insecure-baseline", "application-only", "containment-fallback", "defense-in-depth")]
    [string]$Phase,
    [switch]$ConfirmPolicyRemoval
)

$ErrorActionPreference = "Stop"
$Context = "kind-zero-trust-lab"
$Namespace = "ai-zero-trust"
$PolicyFile = (Resolve-Path (Join-Path $PSScriptRoot "..\k8s\10-network-policies.yaml")).Path

$NeedsPolicyRemoval = $Phase -in @("insecure-baseline", "application-only")
if ($NeedsPolicyRemoval -and -not $ConfirmPolicyRemoval) {
    throw "This phase temporarily removes only AI-ZTA policy objects. Re-run with -ConfirmPolicyRemoval."
}

switch ($Phase) {
    "insecure-baseline" {
        $Mode = "audit"
        kubectl --context $Context delete -f $PolicyFile --ignore-not-found
    }
    "application-only" {
        $Mode = "enforce"
        kubectl --context $Context delete -f $PolicyFile --ignore-not-found
    }
    "containment-fallback" {
        $Mode = "audit"
        kubectl --context $Context apply -f $PolicyFile
    }
    "defense-in-depth" {
        $Mode = "enforce"
        kubectl --context $Context apply -f $PolicyFile
    }
}
if ($LASTEXITCODE -ne 0) { throw "Network policy phase change failed." }

kubectl --context $Context -n $Namespace set env deployment/policy-engine "POLICY_MODE=$Mode"
if ($LASTEXITCODE -ne 0) { throw "Policy-engine mode change failed." }
kubectl --context $Context -n $Namespace rollout status deployment/policy-engine --timeout=120s
if ($LASTEXITCODE -ne 0) { throw "Policy engine did not become ready." }

Write-Host "AI-ZTA phase is now '$Phase' (policy mode: $Mode)."
if ($Phase -ne "defense-in-depth") {
    Write-Warning "This is an experiment phase. Restore the secure final state with: .\ai-zta\scripts\set-phase.ps1 -Phase defense-in-depth"
}
