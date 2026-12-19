[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$Context = "kind-zero-trust-lab"
$ClusterName = "zero-trust-lab"
$Image = "ai-zta-demo:0.7.0"
$AiRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker Desktop is not available. Start Docker Desktop and retry."
}

$Contexts = kubectl config get-contexts -o name
if ($Contexts -notcontains $Context) {
    throw "Required kubectl context '$Context' was not found."
}

$Clusters = kind get clusters
if ($Clusters -notcontains $ClusterName) {
    throw "Required kind cluster '$ClusterName' was not found."
}

Write-Host "Building local image $Image"
docker build --pull=false --tag $Image $AiRoot
if ($LASTEXITCODE -ne 0) { throw "Docker build failed." }

Write-Host "Loading $Image into the existing kind cluster"
kind load docker-image $Image --name $ClusterName
if ($LASTEXITCODE -ne 0) { throw "kind image load failed." }

Write-Host "Image build and kind load completed. No cluster resources were changed."
