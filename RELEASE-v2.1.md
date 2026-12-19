# NIsec AI-ZTA v2.1

## Compatibility correction

Version 2.1 fixes the adaptive quarantine validation on Windows PowerShell 5.1.
The former native `kubectl jsonpath` argument contained nested quotes that
PowerShell removed before invoking `kubectl`, so Kubernetes received `Valid` as
an unquoted identifier.

The controller now retrieves the complete CiliumNetworkPolicy as JSON, parses it
with `ConvertFrom-Json`, selects the condition whose type is `Valid`, and waits
up to 30 seconds for `status=True`. No security threshold, risk weight, workload,
network rule, or recovery behavior changed.

The failed v2.0 run safely removed the temporary quarantine in its `finally`
block. After extracting v2.1, no image rebuild or Kubernetes redeployment is
needed if v2.0 was already deployed successfully:

```powershell
Get-ChildItem .\ai-zta\scripts\*.ps1 | Unblock-File
.\ai-zta\scripts\run-adaptive-demo.ps1
```

Expected final markers remain:

```text
RiskLevel       : CRITICAL
PolicyDecision  : QUARANTINE
Applied         : True
PASS Q01-agent-rag expected=False actual=False
Results: PASS=8 FAIL=0
```
