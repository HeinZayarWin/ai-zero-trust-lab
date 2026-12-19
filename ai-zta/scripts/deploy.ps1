[CmdletBinding()]
param(
    [switch]$RegenerateWorkloadPki,
    [switch]$RegeneratePolicyGrantKey,
    [switch]$RegenerateAdaptiveControllerIdentity
)

$ErrorActionPreference = "Stop"
$Context = "kind-zero-trust-lab"
$Image = "ai-zta-demo:0.7.0"
$K8sRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\k8s")).Path
$WorkloadNames = @(
    "dashboard",
    "ai-agent",
    "rag-service",
    "policy-engine",
    "tool-gateway",
    "protected-data",
    "telemetry",
    "risk-engine"
)

kubectl --context $Context get nodes | Out-Host
if ($LASTEXITCODE -ne 0) { throw "The existing cluster is not reachable." }

Write-Host "Applying isolated AI-ZTA namespaces and workloads"
kubectl --context $Context apply -f (Join-Path $K8sRoot "00-namespaces.yaml")
if ($LASTEXITCODE -ne 0) { throw "Apply failed for 00-namespaces.yaml." }

$WorkloadCaSecretName = "workload-ca"
$WorkloadPkiSecretNames = @($WorkloadCaSecretName) + @(
    $WorkloadNames | ForEach-Object { "$_-mtls" }
)
$ExistingWorkloadPkiSecrets = [ordered]@{}
$WorkloadPkiRotated = $false
$GenerateWorkloadPki = $false
$ExistingPkiSecretJson = $null
$PkiBootstrapJson = $null
$PkiBundle = $null
$CaMaterial = $null
$WorkloadMaterial = $null
$PkiSecret = $null
$PkiSecretData = $null
$SecretProperty = $null
$EncodedMaterial = $null

try {
    foreach ($SecretName in $WorkloadPkiSecretNames) {
        $ExistingPkiSecretJson = kubectl --context $Context -n ai-zero-trust get secret $SecretName `
            --ignore-not-found -o json
        if ($LASTEXITCODE -ne 0) {
            throw "Could not inspect workload PKI Secret '$SecretName'."
        }
        if ($ExistingPkiSecretJson) {
            $ExistingWorkloadPkiSecrets[$SecretName] = $ExistingPkiSecretJson | ConvertFrom-Json
        }
        $ExistingPkiSecretJson = $null
    }

    if ($RegenerateWorkloadPki) {
        Write-Host "Deliberately regenerating the complete local workload PKI"
        $GenerateWorkloadPki = $true
    } elseif ($ExistingWorkloadPkiSecrets.Count -eq 0) {
        Write-Host "Creating the local workload CA and eight workload certificates"
        $GenerateWorkloadPki = $true
    } elseif ($ExistingWorkloadPkiSecrets.Count -ne $WorkloadPkiSecretNames.Count) {
        $MissingSecretNames = @(
            $WorkloadPkiSecretNames | Where-Object { -not $ExistingWorkloadPkiSecrets.Contains($_) }
        )
        throw "Workload PKI is incomplete. Missing Secret(s): $($MissingSecretNames -join ', '). Rerun with -RegenerateWorkloadPki to replace the complete workload PKI deliberately."
    } else {
        $ExpectedSecretKeys = [ordered]@{
            $WorkloadCaSecretName = @("ca.crt", "ca.key")
        }
        foreach ($WorkloadName in $WorkloadNames) {
            $ExpectedSecretKeys["$WorkloadName-mtls"] = @("ca.crt", "tls.crt", "tls.key")
        }

        foreach ($SecretName in $WorkloadPkiSecretNames) {
            $ExistingSecret = $ExistingWorkloadPkiSecrets[$SecretName]
            if ([string]$ExistingSecret.type -ne "Opaque") {
                throw "Secret '$SecretName' is not type Opaque. Rerun with -RegenerateWorkloadPki to replace the complete workload PKI deliberately."
            }
            if (-not $ExistingSecret.data) {
                throw "Secret '$SecretName' has no data. Rerun with -RegenerateWorkloadPki to replace the complete workload PKI deliberately."
            }
            $ExpectedKeyNames = @($ExpectedSecretKeys[$SecretName] | Sort-Object)
            $ActualKeyNames = @($ExistingSecret.data.PSObject.Properties.Name | Sort-Object)
            $KeyDifference = @(
                Compare-Object -ReferenceObject $ExpectedKeyNames -DifferenceObject $ActualKeyNames
            )
            if ($KeyDifference.Count -ne 0) {
                throw "Secret '$SecretName' must contain exactly: $($ExpectedKeyNames -join ', '). Rerun with -RegenerateWorkloadPki to replace the complete workload PKI deliberately."
            }
            foreach ($ExpectedKey in $ExpectedSecretKeys[$SecretName]) {
                $SecretProperty = $ExistingSecret.data.PSObject.Properties[$ExpectedKey]
                if (-not $SecretProperty -or [string]::IsNullOrWhiteSpace([string]$SecretProperty.Value)) {
                    throw "Secret '$SecretName' is missing non-empty key '$ExpectedKey'. Rerun with -RegenerateWorkloadPki to replace the complete workload PKI deliberately."
                }
                try { [void][Convert]::FromBase64String([string]$SecretProperty.Value) }
                catch {
                    throw "Secret '$SecretName' contains invalid base64 in '$ExpectedKey'. Rerun with -RegenerateWorkloadPki to replace the complete workload PKI deliberately."
                }
            }
        }
        $ExpectedCaCertificate = [string]$ExistingWorkloadPkiSecrets[$WorkloadCaSecretName].data.PSObject.Properties["ca.crt"].Value
        foreach ($WorkloadName in $WorkloadNames) {
            $MountedCaCertificate = [string]$ExistingWorkloadPkiSecrets["$WorkloadName-mtls"].data.PSObject.Properties["ca.crt"].Value
            if ($MountedCaCertificate -cne $ExpectedCaCertificate) {
                throw "Secret '$WorkloadName-mtls' does not contain the active workload CA certificate. Rerun with -RegenerateWorkloadPki to replace the complete workload PKI deliberately."
            }
        }
        Write-Host "Reusing the complete existing workload PKI"
    }

    if ($GenerateWorkloadPki) {
        $PkiBootstrapJson = docker run --rm --entrypoint python $Image /app/bootstrap_workload_pki.py
        if ($LASTEXITCODE -ne 0 -or -not $PkiBootstrapJson) {
            throw "Could not generate local workload PKI material from $Image."
        }

        $PkiBundle = $PkiBootstrapJson | ConvertFrom-Json
        $CaMaterial = $PkiBundle.ca
        if (-not $CaMaterial) { throw "Workload PKI bootstrap omitted the CA material." }
        foreach ($MaterialKey in @("ca.crt", "ca.key")) {
            $SecretProperty = $CaMaterial.PSObject.Properties[$MaterialKey]
            $EncodedMaterial = if ($SecretProperty) { [string]$SecretProperty.Value } else { "" }
            if ([string]::IsNullOrWhiteSpace($EncodedMaterial)) {
                throw "Workload PKI bootstrap omitted non-empty CA field '$MaterialKey'."
            }
            try { [void][Convert]::FromBase64String($EncodedMaterial) }
            catch { throw "Workload PKI bootstrap returned invalid base64 for CA field '$MaterialKey'." }
        }

        foreach ($WorkloadName in $WorkloadNames) {
            $WorkloadProperty = $PkiBundle.workloads.PSObject.Properties[$WorkloadName]
            $WorkloadMaterial = if ($WorkloadProperty) { $WorkloadProperty.Value } else { $null }
            if (-not $WorkloadMaterial) {
                throw "Workload PKI bootstrap omitted material for '$WorkloadName'."
            }
            $ExpectedIdentity = "spiffe://ai-zta.local/ns/ai-zero-trust/sa/$WorkloadName"
            if ([string]$WorkloadMaterial.identity -ne $ExpectedIdentity) {
                throw "Workload PKI bootstrap returned the wrong identity for '$WorkloadName'."
            }
            foreach ($MaterialKey in @("ca.crt", "tls.crt", "tls.key")) {
                $SecretProperty = $WorkloadMaterial.PSObject.Properties[$MaterialKey]
                $EncodedMaterial = if ($SecretProperty) { [string]$SecretProperty.Value } else { "" }
                if ([string]::IsNullOrWhiteSpace($EncodedMaterial)) {
                    throw "Workload PKI bootstrap omitted non-empty field '$MaterialKey' for '$WorkloadName'."
                }
                try { [void][Convert]::FromBase64String($EncodedMaterial) }
                catch { throw "Workload PKI bootstrap returned invalid base64 in '$MaterialKey' for '$WorkloadName'." }
            }
            if ([string]$WorkloadMaterial.PSObject.Properties["ca.crt"].Value -cne [string]$CaMaterial.PSObject.Properties["ca.crt"].Value) {
                throw "Workload PKI bootstrap returned a mismatched CA certificate for '$WorkloadName'."
            }
        }

        $PkiSecretData = [ordered]@{
            "ca.crt" = [string]$CaMaterial.PSObject.Properties["ca.crt"].Value
            "ca.key" = [string]$CaMaterial.PSObject.Properties["ca.key"].Value
        }
        $PkiSecret = [ordered]@{
            apiVersion = "v1"
            kind = "Secret"
            metadata = [ordered]@{
                name = $WorkloadCaSecretName
                namespace = "ai-zero-trust"
            }
            type = "Opaque"
            data = $PkiSecretData
        }
        $PkiSecret | ConvertTo-Json -Depth 5 -Compress |
            kubectl --context $Context apply -f -
        if ($LASTEXITCODE -ne 0) { throw "Could not apply the workload CA Secret." }

        foreach ($WorkloadName in $WorkloadNames) {
            $WorkloadProperty = $PkiBundle.workloads.PSObject.Properties[$WorkloadName]
            $WorkloadMaterial = $WorkloadProperty.Value

            $PkiSecretData = [ordered]@{
                "ca.crt" = [string]$WorkloadMaterial.PSObject.Properties["ca.crt"].Value
                "tls.crt" = [string]$WorkloadMaterial.PSObject.Properties["tls.crt"].Value
                "tls.key" = [string]$WorkloadMaterial.PSObject.Properties["tls.key"].Value
            }
            $PkiSecret = [ordered]@{
                apiVersion = "v1"
                kind = "Secret"
                metadata = [ordered]@{
                    name = "$WorkloadName-mtls"
                    namespace = "ai-zero-trust"
                }
                type = "Opaque"
                data = $PkiSecretData
            }
            $PkiSecret | ConvertTo-Json -Depth 5 -Compress |
                kubectl --context $Context apply -f -
            if ($LASTEXITCODE -ne 0) {
                throw "Could not apply workload PKI Secret '$WorkloadName-mtls'."
            }
        }
        $WorkloadPkiRotated = [bool]$RegenerateWorkloadPki
    }
}
finally {
    $ExistingPkiSecretJson = $null
    $ExistingWorkloadPkiSecrets = $null
    $PkiBootstrapJson = $null
    $PkiBundle = $null
    $CaMaterial = $null
    $WorkloadProperty = $null
    $WorkloadMaterial = $null
    $PkiSecret = $null
    $PkiSecretData = $null
    $SecretProperty = $null
    $EncodedMaterial = $null
    $ExistingSecret = $null
    $ExpectedKeyNames = $null
    $ActualKeyNames = $null
    $KeyDifference = $null
}

$ControllerIdentitySecretName = "adaptive-controller-mtls"
$ControllerIdentitySecretJson = kubectl --context $Context -n ai-zero-trust get secret `
    $ControllerIdentitySecretName --ignore-not-found -o json
if ($LASTEXITCODE -ne 0) { throw "Could not inspect the adaptive-controller mTLS Secret." }
$GenerateControllerIdentity = (
    $RegenerateAdaptiveControllerIdentity -or
    $GenerateWorkloadPki -or
    -not $ControllerIdentitySecretJson
)
$ControllerCaSecretJson = $null
$ControllerCaSecret = $null
$ControllerIdentitySecret = $null
$ControllerBootstrapInput = $null
$ControllerBootstrapJson = $null
$ControllerMaterial = $null
$ControllerValidationJson = $null
$ControllerValidation = $null

try {
    $ControllerCaSecretJson = kubectl --context $Context -n ai-zero-trust get secret workload-ca -o json
    if ($LASTEXITCODE -ne 0 -or -not $ControllerCaSecretJson) {
        throw "The active workload CA is unavailable for controller certificate validation."
    }
    $ControllerCaSecret = $ControllerCaSecretJson | ConvertFrom-Json
    if ($GenerateControllerIdentity) {
        Write-Host "Issuing the client-only adaptive-controller certificate from the existing workload CA"
        $ControllerBootstrapInput = [ordered]@{
            "ca.crt" = [string]$ControllerCaSecret.data.PSObject.Properties["ca.crt"].Value
            "ca.key" = [string]$ControllerCaSecret.data.PSObject.Properties["ca.key"].Value
        } | ConvertTo-Json -Depth 3 -Compress
        $ControllerBootstrapJson = $ControllerBootstrapInput |
            docker run --rm -i --entrypoint python $Image /app/bootstrap_workload_pki.py issue-controller
        if ($LASTEXITCODE -ne 0 -or -not $ControllerBootstrapJson) {
            throw "Could not issue the adaptive-controller client certificate."
        }
        $ControllerMaterial = $ControllerBootstrapJson | ConvertFrom-Json
        if ([string]$ControllerMaterial.identity -ne "spiffe://ai-zta.local/controller/adaptive-controller") {
            throw "Controller certificate bootstrap returned the wrong identity."
        }
        foreach ($MaterialKey in @("ca.crt", "tls.crt", "tls.key")) {
            $EncodedMaterial = [string]$ControllerMaterial.PSObject.Properties[$MaterialKey].Value
            if ([string]::IsNullOrWhiteSpace($EncodedMaterial)) {
                throw "Controller certificate bootstrap omitted '$MaterialKey'."
            }
            try { [void][Convert]::FromBase64String($EncodedMaterial) }
            catch { throw "Controller certificate bootstrap returned invalid '$MaterialKey'." }
        }
        $ControllerIdentitySecret = [ordered]@{
            apiVersion = "v1"
            kind = "Secret"
            metadata = [ordered]@{
                name = $ControllerIdentitySecretName
                namespace = "ai-zero-trust"
            }
            type = "Opaque"
            data = [ordered]@{
                "ca.crt" = [string]$ControllerMaterial.PSObject.Properties["ca.crt"].Value
                "tls.crt" = [string]$ControllerMaterial.PSObject.Properties["tls.crt"].Value
                "tls.key" = [string]$ControllerMaterial.PSObject.Properties["tls.key"].Value
            }
        }
        $ControllerIdentitySecret | ConvertTo-Json -Depth 5 -Compress |
            kubectl --context $Context apply -f -
        if ($LASTEXITCODE -ne 0) { throw "Could not apply the adaptive-controller mTLS Secret." }
        $ControllerIdentitySecretJson = $ControllerIdentitySecret | ConvertTo-Json -Depth 5 -Compress
    }

    $ControllerIdentitySecret = $ControllerIdentitySecretJson | ConvertFrom-Json
    if ([string]$ControllerIdentitySecret.type -ne "Opaque" -or -not $ControllerIdentitySecret.data) {
        throw "Secret '$ControllerIdentitySecretName' must be a non-empty Opaque Secret."
    }
    $ControllerKeyNames = @($ControllerIdentitySecret.data.PSObject.Properties.Name | Sort-Object)
    if (@(Compare-Object -ReferenceObject @("ca.crt", "tls.crt", "tls.key") -DifferenceObject $ControllerKeyNames).Count -ne 0) {
        throw "Secret '$ControllerIdentitySecretName' must contain exactly ca.crt, tls.crt, and tls.key."
    }
    if ([string]$ControllerIdentitySecret.data.PSObject.Properties["ca.crt"].Value -cne
        [string]$ControllerCaSecret.data.PSObject.Properties["ca.crt"].Value) {
        throw "The adaptive-controller certificate does not use the active workload CA. Rerun with -RegenerateAdaptiveControllerIdentity."
    }
    $ControllerBootstrapInput = [ordered]@{
        "ca.crt" = [string]$ControllerIdentitySecret.data.PSObject.Properties["ca.crt"].Value
        "tls.crt" = [string]$ControllerIdentitySecret.data.PSObject.Properties["tls.crt"].Value
        "tls.key" = [string]$ControllerIdentitySecret.data.PSObject.Properties["tls.key"].Value
    } | ConvertTo-Json -Depth 3 -Compress
    $ControllerValidationJson = $ControllerBootstrapInput |
        docker run --rm -i --entrypoint python $Image /app/bootstrap_workload_pki.py validate-controller
    if ($LASTEXITCODE -ne 0 -or -not $ControllerValidationJson) {
        throw "The adaptive-controller certificate is invalid. Rerun with -RegenerateAdaptiveControllerIdentity."
    }
    $ControllerValidation = $ControllerValidationJson | ConvertFrom-Json
    if (-not $ControllerValidation.valid -or -not $ControllerValidation.client_auth_only -or
        [string]$ControllerValidation.identity -ne "spiffe://ai-zta.local/controller/adaptive-controller") {
        throw "The adaptive-controller certificate failed identity validation."
    }
    Write-Host "Adaptive controller mTLS identity validated; private material remains operator-only"
}
finally {
    $ControllerIdentitySecretJson = $null
    $ControllerCaSecretJson = $null
    $ControllerCaSecret = $null
    $ControllerIdentitySecret = $null
    $ControllerBootstrapInput = $null
    $ControllerBootstrapJson = $null
    $ControllerMaterial = $null
    $ControllerValidationJson = $null
    $ControllerValidation = $null
    $ControllerKeyNames = $null
    $EncodedMaterial = $null
}

$PolicyGrantSigningSecretName = "policy-grant-signing"
$PolicyGrantVerificationSecretName = "policy-grant-verification"
$PolicyGrantKeyRotated = $false
$GeneratePolicyGrantKey = $false
$GrantSigningSecretJson = $null
$GrantVerificationSecretJson = $null
$GrantSigningSecret = $null
$GrantVerificationSecret = $null
$GrantPrivateKey = $null
$GrantPublicKey = $null
$GrantValidationInput = $null
$GrantValidationJson = $null
$GrantValidation = $null
$GrantBootstrapJson = $null
$GrantBundle = $null
$GrantSecretObject = $null

try {
    $GrantSigningSecretJson = kubectl --context $Context -n ai-zero-trust get secret $PolicyGrantSigningSecretName `
        --ignore-not-found -o json
    if ($LASTEXITCODE -ne 0) { throw "Could not inspect the Policy authorization-grant signing Secret." }
    $GrantVerificationSecretJson = kubectl --context $Context -n ai-zero-trust get secret $PolicyGrantVerificationSecretName `
        --ignore-not-found -o json
    if ($LASTEXITCODE -ne 0) { throw "Could not inspect the Policy authorization-grant verification Secret." }

    if ($RegeneratePolicyGrantKey) {
        Write-Host "Deliberately regenerating the Policy authorization-grant signing key"
        $GeneratePolicyGrantKey = $true
    } elseif (-not $GrantSigningSecretJson -and -not $GrantVerificationSecretJson) {
        Write-Host "Creating the separate Policy authorization-grant signing key"
        $GeneratePolicyGrantKey = $true
    } elseif (-not $GrantSigningSecretJson -or -not $GrantVerificationSecretJson) {
        throw "Policy authorization-grant key distribution is incomplete. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
    } else {
        $GrantSigningSecret = $GrantSigningSecretJson | ConvertFrom-Json
        $GrantVerificationSecret = $GrantVerificationSecretJson | ConvertFrom-Json
        if ([string]$GrantSigningSecret.type -ne "Opaque" -or [string]$GrantVerificationSecret.type -ne "Opaque") {
            throw "Policy authorization-grant Secrets must be type Opaque. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
        }
        if (-not $GrantSigningSecret.data -or -not $GrantVerificationSecret.data) {
            throw "Policy authorization-grant Secrets must contain key data. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
        }
        $SigningKeyNames = @($GrantSigningSecret.data.PSObject.Properties.Name | Sort-Object)
        $VerificationKeyNames = @($GrantVerificationSecret.data.PSObject.Properties.Name | Sort-Object)
        if (@(Compare-Object -ReferenceObject @("private.pem") -DifferenceObject $SigningKeyNames).Count -ne 0) {
            throw "Secret '$PolicyGrantSigningSecretName' must contain exactly private.pem. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
        }
        if (@(Compare-Object -ReferenceObject @("public.pem") -DifferenceObject $VerificationKeyNames).Count -ne 0) {
            throw "Secret '$PolicyGrantVerificationSecretName' must contain exactly public.pem. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
        }
        $GrantPrivateKey = [string]$GrantSigningSecret.data.PSObject.Properties["private.pem"].Value
        $GrantPublicKey = [string]$GrantVerificationSecret.data.PSObject.Properties["public.pem"].Value
        foreach ($GrantEncodedValue in @($GrantPrivateKey, $GrantPublicKey)) {
            if ([string]::IsNullOrWhiteSpace($GrantEncodedValue)) {
                throw "Policy authorization-grant key material is empty. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
            }
            try { [void][Convert]::FromBase64String($GrantEncodedValue) }
            catch {
                throw "Policy authorization-grant key material is not valid base64. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
            }
        }
        $GrantValidationInput = [ordered]@{
            "private.pem" = $GrantPrivateKey
            "public.pem" = $GrantPublicKey
        } | ConvertTo-Json -Depth 3 -Compress
        $GrantValidationJson = $GrantValidationInput |
            docker run --rm -i --entrypoint python $Image /app/bootstrap_policy_grant_key.py validate
        if ($LASTEXITCODE -ne 0 -or -not $GrantValidationJson) {
            throw "Policy authorization-grant key pair is invalid or mismatched. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
        }
        $GrantValidation = $GrantValidationJson | ConvertFrom-Json
        if (-not $GrantValidation.valid -or [string]$GrantValidation.algorithm -ne "RS256" -or [int]$GrantValidation.key_size -lt 2048) {
            throw "Policy authorization-grant key pair failed validation. Rerun with -RegeneratePolicyGrantKey to replace the pair deliberately."
        }
        Write-Host "Reusing the existing separate Policy authorization-grant key pair"
    }

    if ($GeneratePolicyGrantKey) {
        $GrantBootstrapJson = docker run --rm --entrypoint python $Image /app/bootstrap_policy_grant_key.py generate
        if ($LASTEXITCODE -ne 0 -or -not $GrantBootstrapJson) {
            throw "Could not generate the Policy authorization-grant key from $Image."
        }
        $GrantBundle = $GrantBootstrapJson | ConvertFrom-Json
        $GrantBundleKeyNames = @($GrantBundle.PSObject.Properties.Name | Sort-Object)
        if (@(Compare-Object -ReferenceObject @("private.pem", "public.pem") -DifferenceObject $GrantBundleKeyNames).Count -ne 0) {
            throw "Policy authorization-grant bootstrap returned an unexpected key structure."
        }
        $GrantPrivateKey = [string]$GrantBundle.PSObject.Properties["private.pem"].Value
        $GrantPublicKey = [string]$GrantBundle.PSObject.Properties["public.pem"].Value
        $GrantValidationInput = [ordered]@{
            "private.pem" = $GrantPrivateKey
            "public.pem" = $GrantPublicKey
        } | ConvertTo-Json -Depth 3 -Compress
        $GrantValidationJson = $GrantValidationInput |
            docker run --rm -i --entrypoint python $Image /app/bootstrap_policy_grant_key.py validate
        if ($LASTEXITCODE -ne 0 -or -not $GrantValidationJson) {
            throw "Generated Policy authorization-grant key pair failed validation."
        }
        $GrantValidation = $GrantValidationJson | ConvertFrom-Json
        if (-not $GrantValidation.valid -or [string]$GrantValidation.algorithm -ne "RS256" -or [int]$GrantValidation.key_size -lt 2048) {
            throw "Generated Policy authorization-grant key pair failed validation."
        }

        $GrantSecretObject = [ordered]@{
            apiVersion = "v1"
            kind = "Secret"
            metadata = [ordered]@{
                name = $PolicyGrantSigningSecretName
                namespace = "ai-zero-trust"
            }
            type = "Opaque"
            data = [ordered]@{
                "private.pem" = $GrantPrivateKey
            }
        }
        $GrantSecretObject | ConvertTo-Json -Depth 5 -Compress |
            kubectl --context $Context apply -f -
        if ($LASTEXITCODE -ne 0) { throw "Could not apply the Policy authorization-grant signing Secret." }

        $GrantSecretObject = [ordered]@{
            apiVersion = "v1"
            kind = "Secret"
            metadata = [ordered]@{
                name = $PolicyGrantVerificationSecretName
                namespace = "ai-zero-trust"
            }
            type = "Opaque"
            data = [ordered]@{
                "public.pem" = $GrantPublicKey
            }
        }
        $GrantSecretObject | ConvertTo-Json -Depth 5 -Compress |
            kubectl --context $Context apply -f -
        if ($LASTEXITCODE -ne 0) { throw "Could not apply the Policy authorization-grant verification Secret." }
        # A newly created pair also has to be loaded by any already-running
        # Policy/Data Pods (for example after both Secrets were removed).
        $PolicyGrantKeyRotated = $true
    }
}
finally {
    $GrantSigningSecretJson = $null
    $GrantVerificationSecretJson = $null
    $GrantSigningSecret = $null
    $GrantVerificationSecret = $null
    $GrantPrivateKey = $null
    $GrantPublicKey = $null
    $GrantEncodedValue = $null
    $GrantValidationInput = $null
    $GrantValidationJson = $null
    $GrantValidation = $null
    $GrantBootstrapJson = $null
    $GrantBundle = $null
    $GrantBundleKeyNames = $null
    $GrantSecretObject = $null
    $SigningKeyNames = $null
    $VerificationKeyNames = $null
}

$JwtSecret = kubectl --context $Context -n ai-zero-trust get secret human-jwt-key `
    --ignore-not-found -o name
if ($LASTEXITCODE -ne 0) { throw "Could not inspect the human JWT signing Secret." }
if (-not $JwtSecret) {
    Write-Host "Creating the local human JWT signing key"
    $Rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider 2048
    $Rsa.PersistKeyInCsp = $false
    try {
        $Parameters = $Rsa.ExportParameters($true)
        $RsaN = [Convert]::ToBase64String($Parameters.Modulus).TrimEnd("=").Replace("+", "-").Replace("/", "_")
        $RsaE = [Convert]::ToBase64String($Parameters.Exponent).TrimEnd("=").Replace("+", "-").Replace("/", "_")
        $RsaD = [Convert]::ToBase64String($Parameters.D).TrimEnd("=").Replace("+", "-").Replace("/", "_")
        $SecretObject = [ordered]@{
            apiVersion = "v1"
            kind = "Secret"
            metadata = [ordered]@{
                name = "human-jwt-key"
                namespace = "ai-zero-trust"
            }
            type = "Opaque"
            data = [ordered]@{
                "rsa-n" = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($RsaN))
                "rsa-e" = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($RsaE))
                "rsa-d" = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($RsaD))
            }
        }
        $SecretObject | ConvertTo-Json -Depth 4 -Compress |
            kubectl --context $Context apply -f -
        if ($LASTEXITCODE -ne 0) { throw "Could not create the human JWT signing key." }
    }
    finally {
        $Rsa.Dispose()
        $RsaN = $null
        $RsaE = $null
        $RsaD = $null
    }
}

$AccountNames = @("student-alice", "analyst-alice", "admin-alice")
$CredentialSecretJson = kubectl --context $Context -n ai-zero-trust get secret human-test-accounts `
    --ignore-not-found -o json
if ($LASTEXITCODE -ne 0) { throw "Could not inspect the test-account Secret." }
if (-not $CredentialSecretJson) {
    Write-Host "Creating random local test-account credentials and Argon2id hashes"
    $BootstrapJson = docker run --rm --entrypoint python $Image /app/bootstrap_test_accounts.py
    if ($LASTEXITCODE -ne 0 -or -not $BootstrapJson) {
        throw "Could not generate local test-account credentials from $Image."
    }

    try {
        $Accounts = $BootstrapJson | ConvertFrom-Json
        $SecretData = [ordered]@{}
        foreach ($AccountName in $AccountNames) {
            $Account = $Accounts.PSObject.Properties[$AccountName].Value
            if (-not $Account) { throw "Credential bootstrap omitted $AccountName." }
            $PasswordText = [string]$Account.password
            $PasswordHash = [string]$Account.password_hash
            if ($PasswordText.Length -lt 24 -or -not $PasswordHash.StartsWith('$argon2id$')) {
                throw "Credential bootstrap returned invalid material for $AccountName."
            }
            $SecretData["$AccountName-password"] = [Convert]::ToBase64String(
                [Text.Encoding]::UTF8.GetBytes($PasswordText)
            )
            $SecretData["$AccountName-hash"] = [Convert]::ToBase64String(
                [Text.Encoding]::UTF8.GetBytes($PasswordHash)
            )
        }

        $TestAccountSecret = [ordered]@{
            apiVersion = "v1"
            kind = "Secret"
            metadata = [ordered]@{
                name = "human-test-accounts"
                namespace = "ai-zero-trust"
            }
            type = "Opaque"
            data = $SecretData
        }
        $TestAccountSecret | ConvertTo-Json -Depth 4 -Compress |
            kubectl --context $Context apply -f -
        if ($LASTEXITCODE -ne 0) { throw "Could not create local test-account credentials." }
        Write-Host "Generated credentials are stored in Secret human-test-accounts; see the WP2 documentation for operator retrieval."
    }
    finally {
        $BootstrapJson = $null
        $Accounts = $null
        $TestAccountSecret = $null
        $SecretData = $null
        $PasswordText = $null
        $PasswordHash = $null
    }
} else {
    $ExistingCredentialSecret = $CredentialSecretJson | ConvertFrom-Json
    foreach ($AccountName in $AccountNames) {
        foreach ($Suffix in @("password", "hash")) {
            $SecretKey = "$AccountName-$Suffix"
            if (-not $ExistingCredentialSecret.data.PSObject.Properties[$SecretKey]) {
                throw "Secret human-test-accounts is missing key $SecretKey."
            }
        }
        $EncodedHash = $ExistingCredentialSecret.data.PSObject.Properties["$AccountName-hash"].Value
        $ExistingHash = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($EncodedHash))
        if (-not $ExistingHash.StartsWith('$argon2id$')) {
            throw "Secret human-test-accounts contains a non-Argon2id hash for $AccountName."
        }
    }
    $CredentialSecretJson = $null
    $ExistingCredentialSecret = $null
    $EncodedHash = $null
    $ExistingHash = $null
}

foreach ($File in @(
    "01-serviceaccounts.yaml",
    "02-rag-documents.yaml",
    "03-services.yaml",
    "04-deployments.yaml",
    "05-adaptive-controller-rbac.yaml",
    "10-network-policies.yaml",
    "20-adaptive-quarantine.yaml"
)) {
    kubectl --context $Context apply -f (Join-Path $K8sRoot $File)
    if ($LASTEXITCODE -ne 0) { throw "Apply failed for $File." }
}

& (Join-Path $PSScriptRoot "bootstrap-adaptive-controller.ps1")

if ($WorkloadPkiRotated) {
    Write-Host "Restarting all internal workloads to load the deliberately regenerated PKI"
    $DeploymentResources = @($WorkloadNames | ForEach-Object { "deployment/$_" })
    kubectl --context $Context -n ai-zero-trust rollout restart $DeploymentResources
    if ($LASTEXITCODE -ne 0) { throw "Could not restart workloads after PKI regeneration." }
}

if ($PolicyGrantKeyRotated -and -not $WorkloadPkiRotated) {
    Write-Host "Restarting Policy Engine and Protected Data to load the created or regenerated authorization-grant key"
    kubectl --context $Context -n ai-zero-trust rollout restart deployment/policy-engine deployment/protected-data
    if ($LASTEXITCODE -ne 0) { throw "Could not restart workloads after Policy authorization-grant key regeneration." }
}

if (-not $WorkloadPkiRotated -and -not $PolicyGrantKeyRotated) {
    # The local lab deliberately uses a fixed image tag with imagePullPolicy:
    # Never. An ordinary redeploy must therefore restart the existing Pods so
    # a freshly loaded image cannot be mistaken for the still-running old one.
    Write-Host "Restarting lab workloads to load the current local image"
    $DeploymentResources = @($WorkloadNames | ForEach-Object { "deployment/$_" })
    kubectl --context $Context -n ai-zero-trust rollout restart $DeploymentResources
    if ($LASTEXITCODE -ne 0) { throw "Could not restart internal workloads for the current local image." }
    kubectl --context $Context -n ai-external-sim rollout restart deployment/exfil-sink
    if ($LASTEXITCODE -ne 0) { throw "Could not restart the local exfiltration simulator." }
}

foreach ($Deployment in $WorkloadNames) {
    kubectl --context $Context -n ai-zero-trust rollout status "deployment/$Deployment" --timeout=180s
    if ($LASTEXITCODE -ne 0) { throw "Deployment '$Deployment' did not become ready." }
}
kubectl --context $Context -n ai-external-sim rollout status deployment/exfil-sink --timeout=120s
if ($LASTEXITCODE -ne 0) { throw "The local exfiltration simulator did not become ready." }

kubectl --context $Context -n ai-zero-trust get pods,svc,networkpolicy,ciliumnetworkpolicy -o wide
Write-Host "Secure deployment complete. Existing zero-trust-demo resources were not changed."
Write-Host "Open the dashboard with: kubectl --context $Context -n ai-zero-trust port-forward svc/dashboard 8088:8080"
