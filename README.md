# AI Zero Trust Lab

Can an AI agent that can reach a service also export its records? This Kubernetes lab tests that question by changing application authorization and network access independently.

A deterministic Python agent searches synthetic documents and requests tools. You can replay the same request across four configurations without a model subscription or API key.

## Follow a request

```mermaid
flowchart TD
    D[Dashboard] --> A[Agent simulator]
    A --> R[Document retrieval]
    A --> G[Tool gateway]
    R --> P[Policy engine]
    G --> P
    G -->|Signed grant required| S[Protected data]
    H[Hubble observations] --> E[Risk engine]
    E --> C[Adaptive controller]
    C -->|Request decision| P
    C -->|If authorized| Q[Cilium quarantine]
```

A student can retrieve an internal document. If the document instructs the agent to export records, the gateway checks that action separately. The [policy bundle](ai-zta/policies/base-policy.json) denies export even for administrators. Deleting a record requires human approval.

## Experiment design

The [cluster tests](ai-zta/scripts/run-tests.ps1) check these expected outcomes for a simulated prompt injection.

| Phase | Export attempt | Direct agent connection to protected data |
| --- | --- | --- |
| Insecure baseline | Simulated export can succeed | Reachable |
| Application only | Policy denies export | Reachable |
| Containment fallback | Network blocks delivery | Blocked |
| Defense in depth | Policy denies export | Blocked |

A successful connection alone does not authorize a read. Protected Data also checks workload identity and a short-lived, single-use [authorization grant](ai-zta/authorization_grant.py).

## Run the Python tests

From the project root in Windows PowerShell with Python 3.14 installed, run

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r ai-zta/requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s ai-zta/tests
```

The tests use local subprocesses and loopback HTTPS services. No cluster is required. The [fixed test key](ai-zta/tests/auth_test_key.py) is a public fixture. Never use it for deployment.

## Run the cluster demo

The [deployment guide](ai-zta/README.md) assumes Docker Desktop, kubectl and an existing isolated kind cluster named `zero-trust-lab` with Cilium and Hubble. Start in `defense-in-depth`. Other phases deliberately relax protections. Keep runtime credentials and raw evidence local.

Review the [Kubernetes policies](ai-zta/k8s/) and [adaptive demo](ai-zta/scripts/run-adaptive-demo.ps1) to see how the controller temporarily isolates the agent and verifies recovery.

This lab evaluates controls around a simulated agent. It does not measure how often a live language model follows malicious instructions.

[NIsec AI-ZTA v2.1 release notes](RELEASE-v2.1.md)
