[CmdletBinding()]
param(
    [ValidatePattern("^[1-9][0-9]*[smh]$")]
    [string]$TokenDuration = "1h",
    [string]$RuntimeDirectory = ""
)

$ErrorActionPreference = "Stop"
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) {
    $PSNativeCommandUseErrorActionPreference = $false
}
$OperatorContext = "kind-zero-trust-lab"
$Namespace = "ai-zero-trust"
$ServiceAccount = "adaptive-controller"
$ExpectedSubject = "system:serviceaccount:${Namespace}:${ServiceAccount}"
$CertificateSecret = "adaptive-controller-mtls"
if (-not $RuntimeDirectory) {
    $RuntimeDirectory = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\runtime"))
}
$KubeconfigPath = Join-Path $RuntimeDirectory "adaptive-controller.kubeconfig"
$CertificatePath = Join-Path $RuntimeDirectory "adaptive-controller.crt"
$PrivateKeyPath = Join-Path $RuntimeDirectory "adaptive-controller.key"
$WorkloadCaPath = Join-Path $RuntimeDirectory "workload-ca.crt"

New-Item -ItemType Directory -Path $RuntimeDirectory -Force | Out-Null
if ($env:OS -eq "Windows_NT") {
    $CurrentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $RuntimeDirectory /inheritance:r /grant:r "${CurrentIdentity}:(OI)(CI)F" *> $null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict the adaptive runtime directory ACL." }
}

$SecretJson = $null
$Secret = $null
$ControllerToken = $null
$Kubeconfig = $null
$KubeconfigJson = $null
$ClusterViewJson = $null
$ClusterView = $null
$TemporaryPaths = @()
try {
    kubectl --context $OperatorContext -n $Namespace get `
        serviceaccount/$ServiceAccount `
        role/adaptive-quarantine-enforcer `
        rolebinding/adaptive-quarantine-enforcer *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "Adaptive controller ServiceAccount/RBAC is unavailable. Run deploy.ps1 first."
    }

    $SecretJson = kubectl --context $OperatorContext -n $Namespace get secret $CertificateSecret -o json
    if ($LASTEXITCODE -ne 0 -or -not $SecretJson) {
        throw "Adaptive controller mTLS material is unavailable. Run deploy.ps1 first."
    }
    $Secret = $SecretJson | ConvertFrom-Json
    $ActualKeys = @($Secret.data.PSObject.Properties.Name | Sort-Object)
    if (@(Compare-Object -ReferenceObject @("ca.crt", "tls.crt", "tls.key") -DifferenceObject $ActualKeys).Count -ne 0) {
        throw "Adaptive controller mTLS Secret has an unexpected schema."
    }

    $ClusterViewJson = kubectl config view --context $OperatorContext --minify --flatten -o json
    if ($LASTEXITCODE -ne 0 -or -not $ClusterViewJson) {
        throw "Could not resolve the operator context's cluster endpoint."
    }
    $ClusterView = $ClusterViewJson | ConvertFrom-Json
    $ClusterEntry = @($ClusterView.clusters)[0]
    if (-not $ClusterEntry.cluster.server -or -not $ClusterEntry.cluster."certificate-authority-data") {
        throw "The Kubernetes cluster endpoint or CA data is unavailable."
    }

    $ControllerToken = (kubectl --context $OperatorContext -n $Namespace create token `
        $ServiceAccount --duration=$TokenDuration | Select-Object -Last 1).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($ControllerToken)) {
        throw "Could not request the short-lived adaptive controller token."
    }

    $Kubeconfig = [ordered]@{
        apiVersion = "v1"
        kind = "Config"
        preferences = [ordered]@{}
        clusters = @([ordered]@{
            name = "ai-zta-adaptive-cluster"
            cluster = [ordered]@{
                server = [string]$ClusterEntry.cluster.server
                "certificate-authority-data" = [string]$ClusterEntry.cluster."certificate-authority-data"
            }
        })
        contexts = @([ordered]@{
            name = "adaptive-controller"
            context = [ordered]@{
                cluster = "ai-zta-adaptive-cluster"
                namespace = $Namespace
                user = $ExpectedSubject
            }
        })
        "current-context" = "adaptive-controller"
        users = @([ordered]@{
            name = $ExpectedSubject
            user = [ordered]@{ token = $ControllerToken }
        })
    }
    $KubeconfigJson = $Kubeconfig | ConvertTo-Json -Depth 8

    $RuntimeFiles = [ordered]@{}
    $RuntimeFiles[$KubeconfigPath] = [Text.Encoding]::UTF8.GetBytes($KubeconfigJson)
    $RuntimeFiles[$CertificatePath] = [Convert]::FromBase64String([string]$Secret.data.PSObject.Properties["tls.crt"].Value)
    $RuntimeFiles[$PrivateKeyPath] = [Convert]::FromBase64String([string]$Secret.data.PSObject.Properties["tls.key"].Value)
    $RuntimeFiles[$WorkloadCaPath] = [Convert]::FromBase64String([string]$Secret.data.PSObject.Properties["ca.crt"].Value)
    foreach ($Destination in $RuntimeFiles.Keys) {
        $TemporaryPath = "$Destination.tmp"
        $TemporaryPaths += $TemporaryPath
        [IO.File]::WriteAllBytes($TemporaryPath, $RuntimeFiles[$Destination])
        Move-Item -LiteralPath $TemporaryPath -Destination $Destination -Force
    }

    $WhoAmIJson = kubectl --kubeconfig $KubeconfigPath auth whoami -o json
    if ($LASTEXITCODE -ne 0 -or -not $WhoAmIJson) {
        throw "The generated adaptive controller kubeconfig did not authenticate."
    }
    $WhoAmI = $WhoAmIJson | ConvertFrom-Json
    if ([string]$WhoAmI.status.userInfo.username -ne $ExpectedSubject) {
        throw "The generated kubeconfig authenticated an unexpected Kubernetes subject."
    }
}
finally {
    foreach ($TemporaryPath in $TemporaryPaths) {
        if (Test-Path -LiteralPath $TemporaryPath) {
            Remove-Item -LiteralPath $TemporaryPath -Force
        }
    }
    $SecretJson = $null
    $Secret = $null
    $ControllerToken = $null
    $Kubeconfig = $null
    $KubeconfigJson = $null
    $ClusterViewJson = $null
    $ClusterView = $null
    $ClusterEntry = $null
    $RuntimeFiles = $null
    $WhoAmIJson = $null
    $WhoAmI = $null
}

Write-Host "Adaptive controller runtime material refreshed (token duration requested: $TokenDuration)."
Write-Host "Kubernetes subject: $ExpectedSubject"
Write-Host "Runtime directory: $RuntimeDirectory"
