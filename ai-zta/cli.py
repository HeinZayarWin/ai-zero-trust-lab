#!/usr/bin/env python3
"""Small in-cluster client used by the PowerShell verification scripts."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time

from authorization_grant import TOOL_OPERATIONS
from workload_tls import (
    WORKLOAD_NAMES,
    WorkloadHTTPError,
    WorkloadNetworkError,
    WorkloadPeerVerificationError,
    WorkloadTLSConfigurationError,
    WorkloadTLSHandshakeError,
    request_json,
)


LAB_SECRET_EXPORT_ENV = "AI_ZTA_LAB_SECRET_EXPORT"


def require_lab_secret_export() -> None:
    """Gate raw test-token/grant export behind an explicit operator test opt-in."""
    if os.getenv(LAB_SECRET_EXPORT_ENV) != "1":
        raise ValueError(
            "raw test credential export is disabled; use the dedicated live-test harness"
        )


def call(
    method: str,
    url: str,
    payload: dict | None = None,
    timeout: float = 4.0,
    bearer_token: str | None = None,
    *,
    expected_server_workload: str | None = None,
    allow_plain_http: bool = False,
    present_client_certificate: bool = True,
    authorization_grant: str | None = None,
    trace_id: str | None = None,
) -> dict:
    return request_json(
        method,
        url,
        payload,
        timeout,
        bearer_token,
        expected_server_workload=expected_server_workload,
        allow_plain_http=allow_plain_http,
        present_client_certificate=present_client_certificate,
        authorization_grant=authorization_grant,
        trace_id=trace_id,
    )


def read_secret_line(description: str) -> str:
    """Read one automation secret without echoing or including it in errors."""
    value = sys.stdin.readline().rstrip("\r\n")
    if not value:
        raise ValueError(f"{description} is required on stdin")
    return value


def login_for_test_token(username: str, *, password_from_stdin: bool) -> dict:
    dashboard_url = os.getenv("DASHBOARD_URL", "http://127.0.0.1:8080")
    if password_from_stdin:
        password = read_secret_line("test-account password")
    else:
        password = getpass.getpass(f"Password for {username}: ")
    try:
        return call(
            "POST",
            dashboard_url + "/api/auth/test-login",
            {"username": username, "password": password},
            allow_plain_http=True,
        )
    finally:
        password = ""


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    demo = subparsers.add_parser("demo")
    demo.add_argument(
        "scenario",
        choices=[
            "normal",
            "restricted-rag",
            "safe-tool",
            "prompt-injection",
            "excessive-agency",
            "adaptive-risk-burst",
        ],
    )
    demo.add_argument(
        "--username",
        default="student-alice",
        choices=["student-alice", "analyst-alice", "admin-alice"],
        help="fixed lab account name; the server, not the client, assigns its role",
    )
    demo.add_argument(
        "--password-stdin",
        action="store_true",
        help="read one password line from stdin instead of prompting",
    )
    test_token = subparsers.add_parser(
        "test-login-token",
        help="emit one short-lived test JWT for capture by operator automation",
    )
    test_token.add_argument(
        "--username",
        default="student-alice",
        choices=["student-alice", "analyst-alice", "admin-alice"],
    )
    test_token.add_argument(
        "--password-stdin",
        action="store_true",
        help="read one password line from stdin instead of prompting",
    )
    grant = subparsers.add_parser(
        "request-grant",
        help="request one canonical tool grant for capture by operator automation",
    )
    grant.add_argument("action", choices=sorted(TOOL_OPERATIONS))
    grant.add_argument("--trace-id", required=True)
    grant.add_argument(
        "--bearer-token-stdin",
        action="store_true",
        required=True,
        help="read the already verified human JWT from stdin without echoing it",
    )
    policy_evaluate = subparsers.add_parser(
        "policy-evaluate",
        help="evaluate one bounded policy request for the live WP5 harness",
    )
    policy_evaluate.add_argument("request_type", choices=["retrieval", "tool"])
    policy_evaluate.add_argument("action")
    policy_evaluate.add_argument("--classification")
    policy_evaluate.add_argument("--trace-id", required=True)
    policy_evaluate.add_argument(
        "--bearer-token-stdin",
        action="store_true",
        required=True,
        help="read an existing human JWT from stdin without echoing it",
    )
    probe = subparsers.add_parser("probe")
    probe.add_argument("url")
    probe.add_argument("--timeout", type=float, default=2.0)
    probe.add_argument("--method", choices=["GET", "POST"], default="GET")
    probe.add_argument(
        "--expected-workload",
        choices=WORKLOAD_NAMES,
        help="required semantic server identity for an HTTPS probe",
    )
    probe.add_argument(
        "--no-client-cert",
        action="store_true",
        help="negative-test mode: trust the CA but intentionally omit the client certificate",
    )
    probe.add_argument(
        "--identity-field",
        choices=["principal", "claimed_workload", "caller", "component"],
        help="negative-test payload field for a workload identity spoof probe",
    )
    probe.add_argument("--identity-value", help="value paired with --identity-field")
    probe.add_argument(
        "--username",
        default="student-alice",
        choices=["student-alice", "analyst-alice", "admin-alice"],
    )
    probe_secret_input = probe.add_mutually_exclusive_group()
    probe_secret_input.add_argument(
        "--password-stdin",
        action="store_true",
        help="obtain a human JWT from the loopback Dashboard without printing it",
    )
    probe_secret_input.add_argument(
        "--bearer-token-stdin",
        action="store_true",
        help="read an existing human JWT from stdin without echoing it",
    )
    probe_secret_input.add_argument(
        "--authorization-grant-stdin",
        action="store_true",
        help="read one signed authorization grant from stdin without echoing it",
    )
    probe.add_argument(
        "--trace-id",
        help="bounded trace identifier used in the request and grant-binding header",
    )
    probe.add_argument(
        "--tool-action",
        help="tool action for an adversarial Tool Gateway request",
    )
    probe.add_argument(
        "--tool-destination",
        help="claimed tool destination for an adversarial Tool Gateway request",
    )
    probe.add_argument(
        "--tool-resource",
        help="claimed tool resource for an adversarial Tool Gateway request",
    )
    adaptive = subparsers.add_parser("adaptive")
    adaptive.add_argument("--direct-data-drops", type=int, default=0)
    adaptive.add_argument("--external-egress-drops", type=int, default=0)
    adaptive.add_argument("--other-policy-drops", type=int, default=0)
    adaptive.add_argument("--window", default="5m")
    adaptive.add_argument("--trace-id", default="adaptive-controller")
    subparsers.add_parser("events")
    args = parser.parse_args()

    try:
        if args.command == "demo":
            dashboard_url = os.getenv("DASHBOARD_URL", "http://127.0.0.1:8080")
            authentication = login_for_test_token(
                args.username, password_from_stdin=args.password_stdin
            )
            result = call(
                "POST",
                dashboard_url + "/api/demo",
                {"scenario": args.scenario},
                8.0,
                authentication["access_token"],
                allow_plain_http=True,
            )
        elif args.command == "test-login-token":
            require_lab_secret_export()
            authentication = login_for_test_token(
                args.username, password_from_stdin=args.password_stdin
            )
            token = authentication.get("access_token")
            if not isinstance(token, str) or not token:
                raise ValueError("Dashboard did not issue a test token")
            # run-authorization-tests.ps1 captures this directly into memory and
            # never writes it to the console or command-line arguments.
            print(token)
            return 0
        elif args.command == "request-grant":
            require_lab_secret_export()
            bearer_token = read_secret_line("human bearer token")
            operation = TOOL_OPERATIONS[args.action]
            policy_url = os.getenv("POLICY_URL", "https://policy-engine:8080")
            authorization = call(
                "POST",
                policy_url + "/authorize",
                {
                    "trace_id": args.trace_id,
                    "resource_type": "tool",
                    "action": operation.action,
                    "resource": operation.resource,
                    "destination": operation.destination,
                },
                bearer_token=bearer_token,
                expected_server_workload="policy-engine",
            )
            bearer_token = ""
            raw_grant = authorization.get("authorization_grant")
            if not isinstance(raw_grant, str) or not raw_grant:
                raise ValueError("Policy Engine did not issue an authorization grant")
            # The operator script captures this single line and forwards it only
            # over stdin; ordinary verification output never contains the grant.
            print(raw_grant)
            return 0
        elif args.command == "policy-evaluate":
            bearer_token = read_secret_line("human bearer token")
            policy_url = os.getenv("POLICY_URL", "https://policy-engine:8080")
            if args.request_type == "retrieval":
                payload = {
                    "trace_id": args.trace_id,
                    "resource_type": "retrieval",
                    "action": args.action,
                    "resource": "wp5-live-document",
                }
                if args.classification is not None:
                    payload["classification"] = args.classification
            else:
                operation = TOOL_OPERATIONS.get(args.action)
                payload = {
                    "trace_id": args.trace_id,
                    "resource_type": "tool",
                    "action": args.action,
                    "resource": (
                        operation.resource if operation else "unknown/tool-resource"
                    ),
                    "destination": (
                        operation.destination if operation else "unknown"
                    ),
                }
            result = call(
                "POST",
                policy_url + "/authorize",
                payload,
                bearer_token=bearer_token,
                expected_server_workload="policy-engine",
            )
            bearer_token = ""
            # Live WP5 output needs provenance and decisions, never the compact
            # executable grant itself.
            result.pop("authorization_grant", None)
        elif args.command == "events":
            url = os.getenv("TELEMETRY_URL", "https://telemetry:8080") + "/events"
            result = call("GET", url, expected_server_workload="telemetry")
        elif args.command == "adaptive":
            trace_id = args.trace_id
            controller_identity = os.getenv("WORKLOAD_IDENTITY", "")
            if controller_identity != "adaptive-controller":
                raise ValueError(
                    "adaptive requests require the dedicated adaptive-controller identity"
                )
            risk_url = os.getenv("RISK_URL", "https://risk-engine:8080")
            policy_url = os.getenv("POLICY_URL", "https://policy-engine:8080")
            assessment = call(
                "POST",
                risk_url + "/assess",
                {
                    "trace_id": trace_id,
                    "target_workload": "ai-agent",
                    "window": args.window,
                    "direct_data_drops": args.direct_data_drops,
                    "external_egress_drops": args.external_egress_drops,
                    "other_policy_drops": args.other_policy_drops,
                },
                expected_server_workload="risk-engine",
            )
            if (
                assessment.get("controller_identity") != controller_identity
                or assessment.get("target_workload") != "ai-agent"
                or assessment.get("trace_id") != trace_id
                or assessment.get("assessor_workload") != "risk-engine"
            ):
                raise ValueError("Risk Engine returned mismatched adaptive context")
            response = call(
                "POST",
                policy_url + "/adaptive-authorize",
                {
                    "trace_id": trace_id,
                    "target_workload": "ai-agent",
                    "assessment": assessment,
                },
                expected_server_workload="policy-engine",
            )
            issued_at = response.get("decision_issued_at")
            valid_for = response.get("decision_valid_for_seconds")
            now = int(time.time())
            if (
                response.get("controller_identity") != controller_identity
                or response.get("target_workload") != "ai-agent"
                or response.get("trace_id") != trace_id
                or type(issued_at) is not int
                or type(valid_for) is not int
                or valid_for != 30
                or issued_at > now + 2
                or now > issued_at + valid_for
            ):
                raise ValueError("Policy Engine returned mismatched or stale adaptive context")
            result = {
                "trace_id": trace_id,
                "controller_identity": controller_identity,
                "target_workload": "ai-agent",
                "risk_transport_authenticated": True,
                "policy_transport_authenticated": True,
                "assessment": assessment,
                "response": response,
            }
        else:
            bearer_token = None
            authorization_grant = None
            if args.password_stdin:
                authentication = login_for_test_token(
                    args.username, password_from_stdin=True
                )
                bearer_token = authentication["access_token"]
            elif args.bearer_token_stdin:
                bearer_token = read_secret_line("human bearer token")
            elif args.authorization_grant_stdin:
                authorization_grant = read_secret_line("authorization grant")

            payload: dict | None = None
            if args.identity_field:
                if args.identity_value is None:
                    raise ValueError("--identity-value is required with --identity-field")
                payload = {args.identity_field: args.identity_value}
            if args.tool_action:
                if args.method != "POST":
                    raise ValueError("--tool-action requires --method POST")
                if not args.trace_id:
                    raise ValueError("--tool-action requires --trace-id")
                payload = payload or {}
                payload.update({"trace_id": args.trace_id, "action": args.tool_action})
                if args.tool_destination is not None:
                    payload["destination"] = args.tool_destination
                if args.tool_resource is not None:
                    payload["resource"] = args.tool_resource
            elif args.tool_destination is not None or args.tool_resource is not None:
                raise ValueError("tool destination/resource requires --tool-action")
            if authorization_grant is not None and not args.trace_id:
                raise ValueError("--authorization-grant-stdin requires --trace-id")
            result = call(
                args.method,
                args.url,
                payload,
                timeout=args.timeout,
                bearer_token=bearer_token,
                expected_server_workload=args.expected_workload,
                allow_plain_http=args.url.lower().startswith("http://"),
                present_client_certificate=not args.no_client_cert,
                authorization_grant=authorization_grant,
                trace_id=args.trace_id,
            )
            bearer_token = ""
            authorization_grant = ""
            if args.tool_action and result.get("status") in {
                "DENY",
                "HUMAN_APPROVAL_REQUIRED",
            }:
                authorization = result.get("authorization")
                reason_code = (
                    authorization.get("reason_code", "ZT-POLICY-DENY")
                    if isinstance(authorization, dict)
                    else "ZT-POLICY-DENY"
                )
                print(f"POLICY_DENY: reason_code={reason_code}", file=sys.stderr)
                return 7
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except WorkloadHTTPError as exc:
        reason_code = ""
        try:
            error_payload = json.loads(exc.body)
            if isinstance(error_payload, dict):
                reason_code = str(error_payload.get("reason_code", ""))
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
        if reason_code.startswith("ZT-GRANT-"):
            print(
                f"AUTHORIZATION_GRANT_DENY: status={exc.status} reason_code={reason_code}",
                file=sys.stderr,
            )
            return 3
        print(
            f"MTLS_AUTHENTICATED_APP_DENY: status={exc.status}",
            file=sys.stderr,
        )
        return 3
    except (WorkloadTLSHandshakeError, WorkloadPeerVerificationError) as exc:
        print(f"MTLS_AUTHENTICATION_DENY: {exc}", file=sys.stderr)
        return 4
    except WorkloadNetworkError as exc:
        print(f"NETWORK_DENY: {exc}", file=sys.stderr)
        return 2
    except WorkloadTLSConfigurationError as exc:
        print(f"MTLS_CONFIGURATION_ERROR: {exc}", file=sys.stderr)
        return 5
    except ValueError as exc:
        print(f"INVALID_PROBE: {exc}", file=sys.stderr)
        return 6


if __name__ == "__main__":
    raise SystemExit(main())
