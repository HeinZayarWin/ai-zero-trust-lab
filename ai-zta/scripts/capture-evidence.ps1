[CmdletBinding()]
param(
    [ValidateSet("insecure-baseline", "application-only", "containment-fallback", "defense-in-depth")]
    [string]$Phase = "defense-in-depth"
)

$ErrorActionPreference = "Stop"
$Context = "kind-zero-trust-lab"
$Image = "ai-zta-demo:0.7.0"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$EvidenceDir = Join-Path $RepoRoot "evidence\ai\$Timestamp-$Phase"
New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null

kubectl --context $Context get nodes -o wide |
    Tee-Object -FilePath (Join-Path $EvidenceDir "nodes.txt")
kubectl --context $Context -n ai-zero-trust get pods,svc,networkpolicy,ciliumnetworkpolicy -o wide |
    Tee-Object -FilePath (Join-Path $EvidenceDir "ai-resources.txt")
kubectl --context $Context -n ai-external-sim get pods,svc -o wide |
    Tee-Object -FilePath (Join-Path $EvidenceDir "external-simulator-resources.txt")
cilium status --context $Context |
    Tee-Object -FilePath (Join-Path $EvidenceDir "cilium-status.txt")
docker image inspect $Image --format "Image={{.RepoTags}} Id={{.Id}} Created={{.Created}}" |
    Tee-Object -FilePath (Join-Path $EvidenceDir "image-identity.txt")

& (Join-Path $PSScriptRoot "run-tests.ps1") -Phase $Phase *>&1 |
    Tee-Object -FilePath (Join-Path $EvidenceDir "test-results.txt")

hubble observe -P --kube-context $Context --since 5m --namespace ai-zero-trust --last 200 --color never |
    Tee-Object -FilePath (Join-Path $EvidenceDir "hubble-all.txt")
hubble observe -P --kube-context $Context --since 5m --namespace ai-zero-trust --verdict DROPPED --last 100 --color never |
    Tee-Object -FilePath (Join-Path $EvidenceDir "hubble-dropped.txt")
hubble observe -P --kube-context $Context --since 5m `
    --from-pod ai-zero-trust/tool-gateway `
    --to-pod ai-zero-trust/protected-data --last 40 --color never |
    Tee-Object -FilePath (Join-Path $EvidenceDir "hubble-required-tool-data.txt")

kubectl --context $Context -n ai-zero-trust exec deployment/dashboard -- python /app/cli.py events |
    Tee-Object -FilePath (Join-Path $EvidenceDir "causal-events.json")

Write-Host "Evidence saved without overwriting prior runs: $EvidenceDir"
