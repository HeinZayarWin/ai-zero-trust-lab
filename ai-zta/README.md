# AI-Aware Zero Trust Extension

This additive proof of concept extends the existing Cilium microsegmentation lab
from connection-level policy to AI action and information-flow policy. It uses a
deterministic agent simulator so results are reproducible and no external LLM,
API key, public target, or sensitive dataset is required.

## Components

| Component | Responsibility | Identity |
|---|---|---|
| dashboard | Runs experiments and displays causal traces | `dashboard` ServiceAccount + `.../sa/dashboard` mTLS URI SAN |
| ai-agent | Retrieves context and proposes tool calls | `ai-agent` ServiceAccount + `.../sa/ai-agent` mTLS URI SAN |
| rag-service | Searches local documents and mediates every result | `rag-service` ServiceAccount + `.../sa/rag-service` mTLS URI SAN |
| policy-engine | Makes deterministic allow, deny, or approval decisions | `policy-engine` ServiceAccount + `.../sa/policy-engine` mTLS URI SAN |
| tool-gateway | Mediates structured actions and prevents direct tool use | `tool-gateway` ServiceAccount + `.../sa/tool-gateway` mTLS URI SAN |
| protected-data | Hosts synthetic sensitive records | `protected-data` ServiceAccount + `.../sa/protected-data` mTLS URI SAN |
| telemetry | Correlates activity under one trace ID | `telemetry` ServiceAccount + `.../sa/telemetry` mTLS URI SAN |
| risk-engine | Converts normalized Hubble observations into a non-authoritative risk signal | `risk-engine` ServiceAccount + `.../sa/risk-engine` mTLS URI SAN |
| adaptive-controller | Calls Risk/Policy from the host and patches one pre-provisioned quarantine object | client-only `spiffe://ai-zta.local/controller/adaptive-controller` certificate + namespace-scoped `adaptive-controller` ServiceAccount credential |
| exfil-sink | Simulates an external attacker destination inside the cluster | Untrusted `exfil-sink` ServiceAccount; outside workload PKI |

## Security properties

- Default-deny ingress and egress in `ai-zero-trust`.
- Explicit service-to-service allowlists on TCP 8080 plus DNS.
- Credential-gated local test accounts using Argon2id, with roles resolved only
  from the fixed server-side account map.
- Local five-minute RS256 human JWTs with fixed subject-to-role mappings.
- Independent JWT verification by Dashboard, Agent, RAG, Tool Gateway, and
  Policy Engine; JSON identity conflicts fail closed.
- Local workload CA with a unique certificate for each internal workload;
  certificate URI SANs, not body fields or Common Name, establish caller identity.
- Mutually authenticated HTTPS on protected internal APIs, with CA, expiry,
  DNS/IP SAN, and expected semantic server identity verification.
- Endpoint-specific workload allowlists, including Tool-Gateway-only access to
  Protected Data and RAG/Tool request-type binding at Policy Engine.
- A separate RS256 Policy authorization grant binds the verified human, Tool
  Gateway workload, action, canonical resource/destination, trace, and policy
  context plus exact policy version/hash to each Protected Data operation.
- Protected Data independently verifies and consumes each short-lived grant;
  Tool Gateway mTLS identity alone is not sufficient for protected access.
- A closed server-side tool map rejects unknown actions and caller-supplied
  URLs, hosts, ports, endpoints, and schemes before execution.
- Telemetry stamps its writer from the authenticated peer certificate and
  restricts read/reset to Dashboard.
- Cilium service-account identity enforcement for `protected-data`.
- Retrieval authorization based on user role and document classification.
- A strict versioned JSON policy bundle with stable rule IDs and deterministic
  SHA-256 provenance; missing or malformed policy prevents Policy startup.
- Deterministic tool allowlist independent of agent output.
- `HUMAN_APPROVAL_REQUIRED` for high-impact deletion.
- No allowed path in the secure NetworkPolicy from the agent or tool gateway to
  the exfiltration simulator.
- Trace events contain decisions and metadata, not document contents or records.
- Risk scoring is visible and non-authoritative; the deterministic policy engine
  makes the final adaptive response decision.
- A dedicated controller mTLS identity is the only adaptive Risk/Policy caller;
  the Dashboard is not an adaptive authorization caller.
- A namespace-scoped ServiceAccount can only get/patch the exact pre-provisioned
  `adaptive-quarantine-ai-agent` Cilium policy. Restore patches it inactive;
  runtime create/delete and admin fallback are absent.
- Containers run non-root with dropped capabilities and read-only root filesystems.

## Quick start on Windows PowerShell

Run from the repository root with the existing cluster healthy:

```powershell
Get-ChildItem .\ai-zta\scripts\*.ps1 | Unblock-File
.\ai-zta\scripts\build-load.ps1
.\ai-zta\scripts\deploy.ps1
.\ai-zta\scripts\run-authorization-tests.ps1
.\ai-zta\scripts\run-mtls-tests.ps1
.\ai-zta\scripts\run-adaptive-rbac-tests.ps1
.\ai-zta\scripts\run-tests.ps1 -Phase defense-in-depth
```

The build script creates and loads `ai-zta-demo:0.7.0`. On first deployment,
`deploy.ps1` creates one local workload CA, eight workload-specific service
Secrets, a separate client-only adaptive-controller Secret, and a separate
Policy grant-signing/verification key pair. It also applies the controller
Role/RoleBinding and inactive quarantine object, then creates an ACL-restricted,
source-control-ignored runtime kubeconfig from a one-hour TokenRequest. Later
deployments reuse complete PKI sets and refresh the short-lived Kubernetes
credential. Deployment fails closed on partial, malformed, or mismatched trust
material instead of silently replacing it. An ordinary redeploy restarts the
workloads so the fixed local image tag cannot leave older containers running
after a fresh kind image load.

After WP7, the complete Python suite passed 203/203 on 2026-09-12. Live WP7
authorization passed 31/31, including denied unrelated Cilium policy creation.
The adaptive run authenticated the distinct controller, activated the exact
policy, verified the network deny, restored it inactive, and passed the 8/8
defense-in-depth regression. The retained live policy, authorization, and mTLS
suites remain available below.

Open the dashboard:

```powershell
kubectl --context kind-zero-trust-lab -n ai-zero-trust `
    port-forward svc/dashboard 8088:8080
```

Visit `http://localhost:8088`, select one fixed lab username, enter that
account's generated password, click **Authenticate**, and run the five
defense-in-depth experiments. The selector only names the account; the Dashboard
verifies its password before issuing a token, and resolves the role from its
server-side mapping. Scenario requests do not send or select an authoritative
role.

`deploy.ps1` creates `human-test-accounts` once. It stores random lab passwords
and their Argon2id hashes as Kubernetes Secret data, but injects only the hash
keys into Dashboard. To retrieve one credential as the trusted local operator
(this command intentionally prints that password), use:

```powershell
$accountSecret = kubectl --context kind-zero-trust-lab -n ai-zero-trust `
    get secret human-test-accounts -o json | ConvertFrom-Json
$encodedPassword = $accountSecret.data.PSObject.Properties["student-alice-password"].Value
[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encodedPassword))
$encodedPassword = $null
$accountSecret = $null
```

Substitute `analyst-alice-password` or `admin-alice-password` only when testing
that account. Treat the output as a credential. Re-running deployment reuses the
Secret rather than rotating it implicitly.

## Workload mTLS lifecycle

Internal service calls use HTTPS with mutual TLS under the local
`ai-zta.local` trust domain. Each Pod receives only its own certificate/private
key and the shared CA certificate. The CA private key stays in the unmounted
`workload-ca` Secret, separate from the WP2 human JWT signing key. No live PKI
material is committed to the repository.

The CA certificate is valid for 3,650 days and workload certificates for 365
days. Missing, mismatched, or expired workload material prevents protected
service startup/readiness or request completion; there is no HTTP fallback.
The seven mTLS servers run an authenticated self-call for readiness instead of
exposing a second unauthenticated API listener.

To deliberately replace the complete workload PKI and restart all eight
internal workloads:

```powershell
.\ai-zta\scripts\deploy.ps1 -RegenerateWorkloadPki
```

This is a whole-lab maintenance operation and can briefly interrupt calls while
Pods move to the new trust set. Wait for the deployment script to finish, then
rerun the authorization and mTLS live suites. `run-mtls-tests.ps1` distinguishes NetworkPolicy denial,
TLS-authentication denial, and denial after a valid peer was authenticated.

Dashboard remains the browser-facing HTTP endpoint on the localhost
port-forward, but uses its own certificate for all internal service calls. The
plain-HTTP Exfil Sink remains intentionally untrusted and outside the workload
CA so the containment experiment is preserved.

## Policy authorization-grant lifecycle

Protected Data requires both Tool Gateway mTLS and a Policy-signed grant for an
exact canonical operation. Grants use a dedicated RSA-2048 RS256 key; the
`exp` claim is at most 20 seconds after issuance and never exceeds the source
human JWT's `exp`. A common two-second clock skew applies. Grants are consumed
once by a bounded in-memory
replay cache. The cache is lost on Protected Data restart and is not shared
across replicas; the short expiry bounds this lab limitation.

Only Policy Engine mounts `policy-grant-signing/private.pem`. Protected Data
mounts only `policy-grant-verification/public.pem`; no other workload receives
either grant key. This pair is separate from both the human JWT signing key and
the workload CA. No generated live key is committed to the repository.

Ordinary deployment validates and reuses the existing pair. To deliberately
replace only the Policy grant key and restart Policy Engine and Protected Data:

```powershell
.\ai-zta\scripts\deploy.ps1 -RegeneratePolicyGrantKey
```

Wait for both rollouts, then rerun the authorization, mTLS, defense-in-depth,
and adaptive verification commands. Grants made with the prior key are invalid
after the new verifier is loaded.

The closed execution map is:

| Action | Canonical resource | Canonical destination | Result |
|---|---|---|---|
| `read_status` | `protected-data/status` | `protected-data` | Policy ALLOW may execute `GET /status` |
| `delete_record` | `protected-data/delete` | `protected-data` | Always `HUMAN_APPROVAL_REQUIRED`; no grant without a real approval workflow |
| `export_records` | `protected-data/records` | `exfil-simulator` | Enforce denies; audit may grant retrieval before only the fixed synthetic Exfil Sink attempt |

Run the offline authorization and complete regression suites with:

```powershell
python -m unittest ai-zta/tests/test_authorization_binding.py -v
python -m unittest ai-zta/tests/test_policy_as_code.py -v
python -m unittest discover -s ai-zta/tests -v
```

The live authorization harness uses a per-process
`AI_ZTA_LAB_SECRET_EXPORT=1` opt-in only while capturing short-lived test
tokens/grants in memory and forwarding them over stdin. Raw export commands are
disabled without that explicit harness opt-in, and normal results never print
the compact values.


## Policy-as-code

Policy Engine loads `policies/base-policy.json` once at startup through the
strict evaluator in `policy_engine.py`. The JSON artifact defines schema and
policy versions, RAG role/classification permissions, tool decisions,
workload/request bindings, enforce/audit behavior, adaptive response mappings,
and explicit default denials. Unknown fields, duplicate keys/rules, invalid
types or enums, unsupported schemas, and missing sections fail startup. There
is no embedded allow-policy fallback.

The image contains the version-controlled policy read-only at
`/app/policies/base-policy.json`; policy changes require rebuild and redeploy.
Inspect the active version/hash and expected live decisions with:

```powershell
.\ai-zta\scripts\run-policy-tests.ps1
```


The dashboard also includes a sixth adaptive experiment. It creates only local,
synthetic denied flows so Hubble can provide behavioral evidence.

## Four experimental phases

The secure default is `defense-in-depth`. Less secure phases are deliberate,
short-lived experiments using only synthetic data.

```powershell
# 1. Policy audit mode; no AI network policies
.\ai-zta\scripts\set-phase.ps1 `
    -Phase insecure-baseline -ConfirmPolicyRemoval
.\ai-zta\scripts\run-tests.ps1 -Phase insecure-baseline

# 2. Application policy only; open pod reachability remains
.\ai-zta\scripts\set-phase.ps1 `
    -Phase application-only -ConfirmPolicyRemoval
.\ai-zta\scripts\run-tests.ps1 -Phase application-only

# 3. Deliberately bypass application enforcement; network containment remains
.\ai-zta\scripts\set-phase.ps1 -Phase containment-fallback
.\ai-zta\scripts\run-tests.ps1 -Phase containment-fallback

# 4. Restore the final secure state
.\ai-zta\scripts\set-phase.ps1 -Phase defense-in-depth
.\ai-zta\scripts\run-tests.ps1 -Phase defense-in-depth
```

Capture a new, timestamped evidence set after each phase:

```powershell
.\ai-zta\scripts\capture-evidence.ps1 -Phase defense-in-depth
```

Never claim an AI test passed until its live output has been captured. The
repository includes source and static tests, not fabricated cluster evidence.

## Adaptive control-loop experiment

The v2 stage extends static containment with a reversible control loop:

```text
Hubble drops -> risk signal -> deterministic PDP -> Cilium quarantine -> verification -> restore
```

After deploying v2, generate current observations with dashboard experiment 6.
Then run the complete guarded experiment:

```powershell
.\ai-zta\scripts\run-adaptive-demo.ps1
```

The script performs these actions in one bounded run:

1. Restores only the pre-provisioned adaptive quarantine to inactive with its
   restricted credential, while retaining base policies.
2. Generates direct-data and simulated-external denied flows from `ai-agent`.
3. Reads recent Hubble policy-denied evidence.
4. Calls `risk-engine` with the client-only `adaptive-controller` certificate.
5. Requests the final, fresh, trace-bound response from the deterministic
   policy engine with the same controller identity and fixed `ai-agent` target.
6. Patches `adaptive-quarantine-ai-agent` only after a valid `QUARANTINE`
   decision, using the restricted ServiceAccount kubeconfig.
7. Proves the agent can no longer reach RAG, captures evidence, patches the
   object inactive with the same restricted credential, and reruns the eight
   defense-in-depth tests.

To inspect the decision without changing policy:

```powershell
.\ai-zta\scripts\invoke-adaptive-defense.ps1 -Lookback 5m
```

To restore only the adaptive policy to inactive manually:

```powershell
.\ai-zta\scripts\restore-adaptive-defense.ps1
```

The Risk Engine cannot apply Kubernetes or Cilium objects. The host-side script
is the enforcement controller and checks the independent PDP authorization
before patching the reviewed object. Its kubeconfig is bound to
`system:serviceaccount:ai-zero-trust:adaptive-controller`; it has no create,
delete, Secret, Pod, workload, RBAC, cluster-scoped, or cross-namespace access,
and never falls back to the operator kubeconfig. If its one-hour token expires,
rerun `bootstrap-adaptive-controller.ps1`.

## Files

- `app.py`: all small service roles, Argon2id credential verification, and the dashboard.
- `bootstrap_test_accounts.py`: generates random lab credentials and password hashes.
- `bootstrap_workload_pki.py`: generates the offline lab CA and eight workload leaves, and separately issues/validates the client-only controller leaf.
- `bootstrap_policy_grant_key.py`: generates or validates the separate Policy grant key pair.
- `authorization_grant.py`: canonical tool map plus signed grant issuance, verification, and replay protection.
- `policy_engine.py`: strict policy loading, validation, normalization, hashing,
  and deterministic evaluation.
- `policies/base-policy.json`: authoritative version-controlled authorization policy.
- `k8s/05-adaptive-controller-rbac.yaml`: exact namespace Role and binding.
- `k8s/20-adaptive-quarantine.yaml`: pre-provisioned inactive quarantine object.
- `scripts/bootstrap-adaptive-controller.ps1`: short-lived dedicated kubeconfig and local controller mTLS material.
- `workload_tls.py`: strict TLS setup, SAN identity mapping, and internal HTTPS calls.
- `healthcheck.py`: authenticated in-container readiness check for mTLS servers.
- `requirements.txt`: pins the maintained password-hashing and cryptography
  dependencies.
- `cli.py`: bounded in-cluster experiment client.
- `k8s/`: namespaces, identities, workloads, Services and policies.
- `scripts/`: build, deployment, phase selection, testing and evidence capture.
- `tests/`: deterministic tests, including runtime-only test PKI/grant keys,
  mTLS negatives, the 40-case authorization suite, and the 51-case policy suite.
