[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$Context = "kind-zero-trust-lab"
$Namespace = "ai-zero-trust"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$EvidenceDir = Join-Path $RepoRoot "evidence\ai\$Timestamp-adaptive-quarantine"
New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null

$CredentialSecretJson = kubectl --context $Context -n $Namespace get secret human-test-accounts -o json
if ($LASTEXITCODE -ne 0) { throw "Could not read local test-account credentials." }
$CredentialSecret = $CredentialSecretJson | ConvertFrom-Json
$EncodedPassword = $CredentialSecret.data.PSObject.Properties["student-alice-password"].Value
if (-not $EncodedPassword) { throw "No test credential is configured for student-alice." }
$StudentPassword = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($EncodedPassword))
$CredentialSecretJson = $null
$CredentialSecret = $null
$EncodedPassword = $null

& (Join-Path $PSScriptRoot "restore-adaptive-defense.ps1") | Out-Host
try {
    $StudentPassword | kubectl --context $Context -n $Namespace exec -i deployment/dashboard -- `
        python /app/cli.py demo adaptive-risk-burst --username student-alice --password-stdin |
        Tee-Object -FilePath (Join-Path $EvidenceDir "risk-burst.json") | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Risk-burst generation failed." }

    & (Join-Path $PSScriptRoot "invoke-adaptive-defense.ps1") -Lookback 5m -ApplyQuarantine *>&1 |
        Tee-Object -FilePath (Join-Path $EvidenceDir "adaptive-decision.txt") | Out-Host

    kubectl --context $Context -n $Namespace get `
        ciliumnetworkpolicy/adaptive-quarantine-ai-agent -o yaml |
        Tee-Object -FilePath (Join-Path $EvidenceDir "quarantine-policy.yaml") | Out-Host

    $PreviousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $Probe = kubectl --context $Context -n $Namespace exec deployment/ai-agent -- `
            python /app/cli.py probe https://rag-service:8080/healthz `
            --expected-workload rag-service --timeout 2 2>&1
        $ProbeExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousPreference
    }
    $Probe | Tee-Object -FilePath (Join-Path $EvidenceDir "quarantine-probe.txt") | Out-Host
    if ($ProbeExitCode -ne 2) {
        throw "Quarantine verification failed: expected a network denial (exit 2), observed exit $ProbeExitCode."
    }
    "PASS Q01-agent-rag-network-deny expected=2 actual=$ProbeExitCode" |
        Tee-Object -FilePath (Join-Path $EvidenceDir "quarantine-result.txt") | Out-Host

    hubble observe -P --kube-context $Context --since 5m --namespace $Namespace `
        --verdict DROPPED --last 200 --color never |
        Tee-Object -FilePath (Join-Path $EvidenceDir "hubble-adaptive-dropped.txt") | Out-Host
    kubectl --context $Context -n $Namespace exec deployment/dashboard -- `
        python /app/cli.py events |
        Tee-Object -FilePath (Join-Path $EvidenceDir "adaptive-events.json") | Out-Host
}
finally {
    $StudentPassword = $null
    & (Join-Path $PSScriptRoot "restore-adaptive-defense.ps1") | Out-Host
}

& (Join-Path $PSScriptRoot "run-tests.ps1") -Phase defense-in-depth *>&1 |
    Tee-Object -FilePath (Join-Path $EvidenceDir "post-restore-tests.txt") | Out-Host
Write-Host "Adaptive experiment passed, secure service restored, evidence saved: $EvidenceDir"
