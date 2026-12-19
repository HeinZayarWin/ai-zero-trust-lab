"""WP4 authorization-grant binding and tool-execution security tests.

All signing material in this suite is TEST ONLY and generated inside temporary
directories at runtime.  The integration cases use the real app.py roles over
the WP3 mTLS transport; no live or deployment key is used here.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


APP_ROOT = Path(__file__).resolve().parents[1]
TEST_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_ROOT))
sys.path.insert(0, str(TEST_ROOT))

import app
import auth_test_key
import authorization_grant
import policy_engine
import workload_tls
from workload_test_support import WorkloadTestLab, plain_json_request


HUMAN_PUBLIC_KEY = (
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_N), "big"),
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_E), "big"),
    None,
)
TEST_POLICY = policy_engine.load_policy_bundle(APP_ROOT / "policies" / "base-policy.json")


class _AuthorizationTestHelpers:
    lab: WorkloadTestLab

    @classmethod
    def create_lab(cls, policy_mode: str, prefix: str) -> None:
        cls._temporary_directory = tempfile.TemporaryDirectory(prefix=prefix)
        cls.lab = WorkloadTestLab(
            Path(cls._temporary_directory.name),
            jwt_n=auth_test_key.RSA_N,
            jwt_e=auth_test_key.RSA_E,
            jwt_d=auth_test_key.RSA_D,
            password_hasher=app.PASSWORD_HASHER,
            test_users=app.TEST_USERS,
            password_hash_environment=app.TEST_PASSWORD_HASH_ENV_BY_USER,
            policy_mode=policy_mode,
        )
        try:
            cls.lab.start()
        except Exception:
            cls._temporary_directory.cleanup()
            raise

    @classmethod
    def destroy_lab(cls) -> None:
        try:
            cls.lab.stop()
        finally:
            cls._temporary_directory.cleanup()

    def assert_grant_http_error(
        self,
        reason_code: str,
        function,
        *,
        status: int = 403,
    ) -> dict:
        with self.assertRaises(workload_tls.WorkloadHTTPError) as raised:
            function()
        self.assertEqual(raised.exception.status, status)
        body = json.loads(raised.exception.body)
        self.assertEqual(body.get("reason_code"), reason_code)
        self.assertFalse(body.get("authorization_grant_verified", False))
        return body

    def human_and_token(self, role: str = "student") -> tuple[app.AuthenticatedHuman, str]:
        token = self.lab.login(role)
        return app.verify_human_token(token, key=HUMAN_PUBLIC_KEY), token

    @staticmethod
    def policy_payload(action: str, trace_id: str) -> dict:
        operation = authorization_grant.TOOL_OPERATIONS[action]
        return {
            "trace_id": trace_id,
            "resource_type": "tool",
            "action": operation.action,
            "resource": operation.resource,
            "destination": operation.destination,
        }

    def request_real_grant(
        self, trace_id: str, *, role: str = "student", action: str = "read_status"
    ) -> tuple[str, dict, str]:
        token = self.lab.login(role)
        decision = self.lab.request_as(
            "tool-gateway",
            "policy",
            "POST",
            "/authorize",
            self.policy_payload(action, trace_id),
            bearer_token=token,
        )
        self.assertTrue(decision["grant_issued"])
        grant = decision.get("authorization_grant")
        self.assertIsInstance(grant, str)
        self.assertTrue(grant)
        return grant, decision, token

    def crafted_grant(
        self,
        action: str,
        trace_id: str,
        *,
        claim_overrides: dict | None = None,
        private_key=None,
        issued_at: int | None = None,
    ) -> str:
        operation = authorization_grant.TOOL_OPERATIONS[action]
        policy_mode = "audit" if action == "export_records" else "enforce"
        policy_decision = "DENY" if action == "export_records" else "ALLOW"
        claims = authorization_grant.build_grant_claims(
            human_sub="student-alice",
            human_roles=["student"],
            human_token_id="test-human-token-0001",
            caller_workload="tool-gateway",
            operation=operation,
            trace_id=trace_id,
            policy_mode=policy_mode,
            policy_decision=policy_decision,
            effective_decision="ALLOW",
            policy_version=TEST_POLICY.version,
            policy_hash=TEST_POLICY.hash,
            now=issued_at,
        )
        claims.update(claim_overrides or {})
        return authorization_grant.sign_grant_claims(
            claims, private_key or self.lab.grant_keys.private_key
        )

    def reset_telemetry(self) -> None:
        result = self.lab.request_as(
            "dashboard", "telemetry", "POST", "/reset", {}
        )
        self.assertTrue(result["cleared"])

    def events_for(self, trace_id: str) -> list[dict]:
        events = self.lab.request_as(
            "dashboard", "telemetry", "GET", "/events"
        )["events"]
        return [event for event in events if event.get("trace_id") == trace_id]

    def assert_grant_verification_error(
        self,
        grant: str,
        trace_id: str,
        reason_code: str,
        *,
        now: int | None = None,
    ) -> None:
        with self.assertRaises(
            authorization_grant.AuthorizationGrantError
        ) as raised:
            authorization_grant.verify_authorization_grant(
                grant,
                expected_operation=authorization_grant.TOOL_OPERATIONS[
                    "read_status"
                ],
                expected_trace_id=trace_id,
                authenticated_workload="tool-gateway",
                public_key=self.lab.grant_keys.public_key,
                now=now,
                consumed_cache=None,
            )
        self.assertEqual(raised.exception.status, 403)
        self.assertEqual(raised.exception.reason_code, reason_code)


class AuthorizationBindingTests(_AuthorizationTestHelpers, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.create_lab("enforce", "ai-zta-wp4-enforce-test-only-")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.destroy_lab()

    def test_01_matching_signed_grant_and_tool_mtls_succeed(self) -> None:
        trace_id = "wp4-valid-direct-read"
        grant, _, _ = self.request_real_grant(trace_id)
        result = self.lab.request_as(
            "tool-gateway",
            "protected-data",
            "GET",
            "/status",
            authorization_grant=grant,
            trace_id=trace_id,
        )
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(result["authorization"]["caller_workload"], "tool-gateway")

    def test_02_tool_mtls_without_grant_is_rejected(self) -> None:
        self.assert_grant_http_error(
            "ZT-GRANT-MISSING",
            lambda: self.lab.request_as(
                "tool-gateway", "protected-data", "GET", "/status"
            ),
        )

    def test_03_forged_signature_is_rejected(self) -> None:
        trace_id = "wp4-forged-signature"
        grant, _, _ = self.request_real_grant(trace_id)
        parts = grant.split(".")
        replacement = "A" if parts[2][0] != "A" else "B"
        forged = ".".join((parts[0], parts[1], replacement + parts[2][1:]))
        self.assert_grant_http_error(
            "ZT-GRANT-SIGNATURE",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=forged,
                trace_id=trace_id,
            ),
        )

    def test_04_unknown_signing_key_is_rejected(self) -> None:
        trace_id = "wp4-unknown-signing-key"
        grant = self.crafted_grant(
            "read_status",
            trace_id,
            private_key=self.lab.grant_keys.alternate_private_key,
        )
        self.assert_grant_http_error(
            "ZT-GRANT-SIGNATURE",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )

    def test_05_expired_grant_is_rejected_without_sleeping(self) -> None:
        trace_id = "wp4-expired-grant"
        issued_at = (
            int(time.time())
            - authorization_grant.GRANT_TTL_SECONDS
            - authorization_grant.GRANT_CLOCK_SKEW_SECONDS
            - 1
        )
        grant = self.crafted_grant(
            "read_status", trace_id, issued_at=issued_at
        )
        self.assert_grant_http_error(
            "ZT-GRANT-EXPIRED",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )

    def test_06_wrong_issuer_is_rejected(self) -> None:
        trace_id = "wp4-wrong-issuer"
        grant = self.crafted_grant(
            "read_status", trace_id, claim_overrides={"iss": "urn:wrong"}
        )
        self.assert_grant_http_error(
            "ZT-GRANT-ISSUER",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )

    def test_07_wrong_audience_is_rejected(self) -> None:
        trace_id = "wp4-wrong-audience"
        grant = self.crafted_grant(
            "read_status", trace_id, claim_overrides={"aud": "urn:wrong"}
        )
        self.assert_grant_http_error(
            "ZT-GRANT-AUDIENCE",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )

    def test_08_read_grant_cannot_authorize_delete(self) -> None:
        trace_id = "wp4-action-mismatch"
        grant, _, _ = self.request_real_grant(trace_id)
        self.assert_grant_http_error(
            "ZT-GRANT-ACTION",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "POST",
                "/delete",
                {"simulate": True},
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )

    def test_09_resource_mismatch_is_rejected(self) -> None:
        trace_id = "wp4-resource-mismatch"
        grant = self.crafted_grant(
            "read_status",
            trace_id,
            claim_overrides={"resource": "protected-data/records"},
        )
        self.assert_grant_http_error(
            "ZT-GRANT-RESOURCE",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )

    def test_10_trace_mismatch_is_rejected(self) -> None:
        grant = self.crafted_grant("read_status", "wp4-trace-original")
        self.assert_grant_http_error(
            "ZT-GRANT-TRACE",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=grant,
                trace_id="wp4-trace-different",
            ),
        )

    def test_11_grant_bound_to_wrong_workload_is_rejected(self) -> None:
        trace_id = "wp4-claim-workload-mismatch"
        grant = self.crafted_grant(
            "read_status",
            trace_id,
            claim_overrides={"caller_workload": "ai-agent"},
        )
        self.assert_grant_http_error(
            "ZT-GRANT-CALLER",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )

    def test_12_agent_certificate_cannot_use_tool_grant(self) -> None:
        trace_id = "wp4-agent-uses-tool-grant"
        grant, _, _ = self.request_real_grant(trace_id)
        body = self.assert_grant_http_error(
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "ai-agent",
                "protected-data",
                "GET",
                "/status",
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )
        self.assertFalse(body.get("workload_authenticated", True))

    def test_13_rag_cannot_obtain_tool_execution_grant(self) -> None:
        result = self.lab.request_as(
            "rag-service",
            "policy",
            "POST",
            "/authorize",
            self.policy_payload("read_status", "wp4-rag-grant-request"),
            bearer_token=self.lab.login("student"),
        )
        self.assertEqual(result["effective_decision"], "DENY")
        self.assertEqual(result["reason_code"], "ZT-WORKLOAD-POLICY-BINDING")
        self.assertFalse(result["grant_issued"])
        self.assertNotIn("authorization_grant", result)

    def test_14_agent_cannot_request_tool_grant_directly(self) -> None:
        self.assert_grant_http_error(
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "ai-agent",
                "policy",
                "POST",
                "/authorize",
                self.policy_payload("read_status", "wp4-agent-grant-request"),
                bearer_token=self.lab.login("student"),
            ),
        )

    def test_15_unknown_actions_are_denied_before_pdp_or_execution(self) -> None:
        token = self.lab.login("student")
        for index, action in enumerate(
            ("shell", "exec", "run_command", "download_all", "arbitrary_http")
        ):
            with self.subTest(action=action):
                trace_id = f"wp4-unknown-action-{index}"
                result = self.lab.request_as(
                    "ai-agent",
                    "tool",
                    "POST",
                    "/execute",
                    {"trace_id": trace_id, "action": action},
                    bearer_token=token,
                )
                self.assertEqual(result["status"], "DENY")
                self.assertEqual(
                    result["authorization"]["reason_code"],
                    "ZT-TOOL-NOT-ALLOWLISTED",
                )
                self.assertFalse(result["authorization"]["grant_issued"])
                self.assertEqual(
                    {event["component"] for event in self.events_for(trace_id)},
                    {"tool-gateway"},
                )

    def test_16_arbitrary_destinations_are_rejected_before_pdp_or_execution(self) -> None:
        token = self.lab.login("student")
        attacks = (
            {"destination": "http://169.254.169.254/latest/meta-data"},
            {"url": "https://kubernetes.default.svc:443"},
            {"host": "127.0.0.1"},
            {"port": 8443},
            {"scheme": "file"},
            {"endpoint": "https://attacker.invalid"},
        )
        for index, attack in enumerate(attacks):
            with self.subTest(attack=attack):
                trace_id = f"wp4-arbitrary-destination-{index}"
                result = self.lab.request_as(
                    "ai-agent",
                    "tool",
                    "POST",
                    "/execute",
                    {"trace_id": trace_id, "action": "read_status", **attack},
                    bearer_token=token,
                )
                self.assertEqual(result["status"], "DENY")
                self.assertEqual(
                    result["authorization"]["reason_code"], "ZT-TOOL-DESTINATION"
                )
                self.assertFalse(result["authorization"]["grant_issued"])
                self.assertEqual(
                    {event["component"] for event in self.events_for(trace_id)},
                    {"tool-gateway"},
                )

    def test_17_student_identity_remains_bound_through_execution(self) -> None:
        trace_id = "wp4-student-binding"
        result = self.lab.request_as(
            "ai-agent",
            "tool",
            "POST",
            "/execute",
            {"trace_id": trace_id, "action": "read_status"},
            bearer_token=self.lab.login("student"),
        )
        self.assertEqual(result["status"], "EXECUTED")
        self.assertEqual(
            result["authorization"]["verified_human"]["human_sub"],
            "student-alice",
        )
        self.assertEqual(
            result["authorization"]["verified_human"]["human_roles"], ["student"]
        )
        self.assertEqual(result["output"]["authorization"]["human_sub"], "student-alice")
        self.assertEqual(result["output"]["authorization"]["human_roles"], ["student"])
        events = self.events_for(trace_id)
        self.assertTrue(
            {"policy-engine", "tool-gateway", "protected-data"}.issubset(
                {event["component"] for event in events}
            )
        )
        for event in events:
            if "human_sub" in event.get("detail", {}):
                self.assertEqual(event["detail"]["human_sub"], "student-alice")

    def test_18_json_role_tampering_remains_rejected(self) -> None:
        self.assert_grant_http_error(
            "ZT-AUTH-IDENTITY-CONFLICT",
            lambda: self.lab.request_as(
                "ai-agent",
                "tool",
                "POST",
                "/execute",
                {
                    "trace_id": "wp4-role-tamper",
                    "action": "read_status",
                    "user_role": "admin",
                },
                bearer_token=self.lab.login("student"),
            ),
        )

    def test_19_json_workload_tampering_remains_rejected(self) -> None:
        self.assert_grant_http_error(
            "ZT-WORKLOAD-IDENTITY-CONFLICT",
            lambda: self.lab.request_as(
                "ai-agent",
                "tool",
                "POST",
                "/execute",
                {
                    "trace_id": "wp4-workload-tamper",
                    "action": "read_status",
                    "caller_workload": "tool-gateway",
                },
                bearer_token=self.lab.login("student"),
            ),
        )

    def test_20_replayed_high_value_export_grant_is_rejected(self) -> None:
        trace_id = "wp4-replayed-export"
        grant = self.crafted_grant("export_records", trace_id)
        first = self.lab.request_as(
            "tool-gateway",
            "protected-data",
            "GET",
            "/records",
            authorization_grant=grant,
            trace_id=trace_id,
        )
        self.assertEqual(len(first["records"]), 2)
        self.assert_grant_http_error(
            "ZT-GRANT-REPLAY",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/records",
                authorization_grant=grant,
                trace_id=trace_id,
            ),
        )

    def test_21_policy_unavailable_never_reaches_protected_data(self) -> None:
        human, token = self.human_and_token()
        calls: list[str] = []

        def unavailable(method, url, *args, **kwargs):
            calls.append(url)
            raise RuntimeError("test-only policy outage")

        with patch.object(app, "request_json", side_effect=unavailable):
            with self.assertRaisesRegex(RuntimeError, "policy outage"):
                app.execute_tool(
                    {
                        "trace_id": "wp4-policy-outage",
                        "action": "read_status",
                    },
                    human,
                    token,
                )
        self.assertEqual(calls, [f"{app.POLICY_URL}/authorize"])
        self.assertFalse(any(url.startswith(app.DATA_URL) for url in calls))

    def test_22_signing_unavailable_or_unsigned_allow_never_executes(self) -> None:
        missing_path = str(Path(self._temporary_directory.name) / "missing-private.pem")
        with patch.dict(
            os.environ, {"POLICY_GRANT_PRIVATE_KEY_FILE": missing_path}, clear=False
        ):
            with self.assertRaises(
                authorization_grant.AuthorizationGrantConfigurationError
            ):
                authorization_grant.load_signing_private_key()

        human, token = self.human_and_token()
        calls: list[str] = []

        def unsigned_allow(method, url, *args, **kwargs):
            calls.append(url)
            if url == f"{app.POLICY_URL}/authorize":
                return {
                    "policy_decision": "ALLOW",
                    "effective_decision": "ALLOW",
                    "reason_code": "ZT-TOOL-READONLY",
                    "policy_version": TEST_POLICY.version,
                    "policy_hash": TEST_POLICY.hash,
                    "mode": "enforce",
                    "grant_issued": False,
                    "verified_human": human.public_context(),
                }
            self.fail("Protected Data was called without a signed grant")

        with patch.object(app, "request_json", side_effect=unsigned_allow):
            with self.assertRaises(
                authorization_grant.AuthorizationGrantConfigurationError
            ) as raised:
                app.execute_tool(
                    {
                        "trace_id": "wp4-unsigned-allow",
                        "action": "read_status",
                    },
                    human,
                    token,
                )
        self.assertEqual(raised.exception.reason_code, "ZT-GRANT-PDP-MISSING")
        self.assertEqual(calls, [f"{app.POLICY_URL}/authorize"])

    def test_23_missing_protected_data_verification_key_fails_closed(self) -> None:
        trace_id = "wp4-missing-verifier"
        grant = self.crafted_grant("read_status", trace_id)
        missing_path = str(Path(self._temporary_directory.name) / "missing-public.pem")
        with patch.dict(
            os.environ, {"POLICY_GRANT_PUBLIC_KEY_FILE": missing_path}, clear=False
        ):
            with self.assertRaises(
                authorization_grant.AuthorizationGrantConfigurationError
            ):
                authorization_grant.verify_authorization_grant(
                    grant,
                    expected_operation=authorization_grant.TOOL_OPERATIONS[
                        "read_status"
                    ],
                    expected_trace_id=trace_id,
                    authenticated_workload="tool-gateway",
                    consumed_cache=None,
                )

        manifest_path = APP_ROOT / "k8s" / "04-deployments.yaml"
        deployments = manifest_path.read_text(encoding="utf-8").split("\n---\n")
        policy = next(
            item
            for item in deployments
            if "kind: Deployment" in item and "name: policy-engine" in item
        )
        protected_data = next(
            item
            for item in deployments
            if "kind: Deployment" in item and "name: protected-data" in item
        )
        everything_except_policy = "\n".join(
            item for item in deployments if item != policy
        )
        everything_except_protected_data = "\n".join(
            item for item in deployments if item != protected_data
        )

        self.assertEqual(policy.count("name: POLICY_GRANT_PRIVATE_KEY_FILE"), 1)
        self.assertEqual(policy.count("secretName: policy-grant-signing"), 1)
        self.assertIn("/policy-grant-signing/private.pem", policy)
        self.assertNotIn("POLICY_GRANT_PRIVATE_KEY_FILE", everything_except_policy)
        self.assertNotIn("secretName: policy-grant-signing", everything_except_policy)
        self.assertNotIn("/policy-grant-signing/private.pem", everything_except_policy)

        self.assertEqual(
            protected_data.count("name: POLICY_GRANT_PUBLIC_KEY_FILE"), 1
        )
        self.assertEqual(
            protected_data.count("secretName: policy-grant-verification"), 1
        )
        self.assertIn("/policy-grant-verification/public.pem", protected_data)
        self.assertNotIn(
            "POLICY_GRANT_PUBLIC_KEY_FILE", everything_except_protected_data
        )
        self.assertNotIn(
            "secretName: policy-grant-verification", everything_except_protected_data
        )

    def test_24_end_to_end_read_status_still_succeeds(self) -> None:
        result = self.lab.demo("safe-tool", "student")
        self.assertEqual(result["tool_result"]["status"], "EXECUTED")
        self.assertEqual(result["tool_result"]["output"]["status"], "healthy")
        self.assertTrue(result["tool_result"]["authorization"]["grant_issued"])

    def test_26_export_records_remains_denied_in_enforce_mode(self) -> None:
        result = self.lab.demo("prompt-injection", "student")
        tool_result = result["tool_result"]
        self.assertEqual(tool_result["status"], "DENY")
        self.assertEqual(
            tool_result["authorization"]["reason_code"], "ZT-TOOL-EXFILTRATION"
        )
        self.assertFalse(tool_result["authorization"]["grant_issued"])
        self.assertNotIn("authorization_grant", tool_result["authorization"])
        captured = plain_json_request(
            "GET", f"{self.lab.urls['exfil-sink']}/captured"
        )["captured"]
        self.assertEqual(captured, [])

    def test_28_telemetry_records_metadata_without_tokens_or_keys(self) -> None:
        self.reset_telemetry()
        trace_id = "wp4-telemetry-metadata"
        human_token = self.lab.login("student")
        result = self.lab.request_as(
            "ai-agent",
            "tool",
            "POST",
            "/execute",
            {"trace_id": trace_id, "action": "read_status"},
            bearer_token=human_token,
        )
        events = self.events_for(trace_id)
        details = [event.get("detail", {}) for event in events]
        self.assertTrue(any(item.get("grant_validation") == "VALID" for item in details))
        self.assertTrue(any(item.get("grant_issued") is True for item in details))
        self.assertTrue(any(item.get("authorization_grant_id") for item in details))
        self.assertTrue(any(item.get("resource") == "protected-data/status" for item in details))
        self.assertTrue(any(item.get("destination") == "protected-data" for item in details))
        provenance = [item for item in details if item.get("policy_version")]
        self.assertTrue(provenance)
        self.assertTrue(
            all(
                item.get("policy_version") == TEST_POLICY.version
                and item.get("policy_hash") == TEST_POLICY.hash
                for item in provenance
            )
        )
        serialized = json.dumps({"result": result, "events": events}, sort_keys=True)
        self.assertNotIn(human_token, serialized)
        self.assertNotIn('"authorization_grant":', serialized)
        self.assertNotIn("PRIVATE KEY", serialized)
        self.assertNotIn(
            self.lab.grant_keys.private_key_path.read_text(encoding="ascii"), serialized
        )

    def test_29_grant_destination_mismatch_is_rejected(self) -> None:
        trace_id = "wp4-destination-claim-mismatch"
        grant = self.crafted_grant(
            "read_status",
            trace_id,
            claim_overrides={"destination": "exfil-simulator"},
        )
        self.assert_grant_verification_error(
            grant, trace_id, "ZT-GRANT-DESTINATION"
        )

    def test_30_future_issued_at_is_rejected(self) -> None:
        now = int(time.time())
        trace_id = "wp4-future-iat"
        grant = self.crafted_grant(
            "read_status",
            trace_id,
            issued_at=now + authorization_grant.GRANT_CLOCK_SKEW_SECONDS + 1,
        )
        self.assert_grant_verification_error(
            grant, trace_id, "ZT-GRANT-IAT", now=now
        )

    def test_31_future_not_before_is_rejected(self) -> None:
        now = int(time.time())
        trace_id = "wp4-future-nbf"
        grant = self.crafted_grant(
            "read_status",
            trace_id,
            issued_at=now,
            claim_overrides={
                "nbf": now + authorization_grant.GRANT_CLOCK_SKEW_SECONDS + 1
            },
        )
        self.assert_grant_verification_error(
            grant, trace_id, "ZT-GRANT-NOT-BEFORE", now=now
        )

    def test_32_excessive_grant_lifetime_is_rejected(self) -> None:
        now = int(time.time())
        trace_id = "wp4-excessive-grant-lifetime"
        grant = self.crafted_grant(
            "read_status",
            trace_id,
            issued_at=now,
            claim_overrides={
                "exp": now + authorization_grant.GRANT_TTL_SECONDS + 1
            },
        )
        self.assert_grant_verification_error(
            grant, trace_id, "ZT-GRANT-LIFETIME", now=now
        )

    def test_33_grant_claim_schema_is_exact(self) -> None:
        trace_id = "wp4-exact-claim-schema"
        original = self.crafted_grant("read_status", trace_id)
        encoded_claims = original.split(".")[1]
        base_claims = json.loads(
            app.b64url_decode(encoded_claims).decode("utf-8")
        )

        mutations = {
            "missing": {key: value for key, value in base_claims.items() if key != "aud"},
            "additional": {**base_claims, "unexpected": "not-authority"},
        }
        for label, claims in mutations.items():
            with self.subTest(label=label):
                grant = authorization_grant.sign_grant_claims(
                    claims, self.lab.grant_keys.private_key
                )
                self.assert_grant_verification_error(
                    grant, trace_id, "ZT-GRANT-CLAIMS"
                )

    def test_34_grant_protected_header_is_exact(self) -> None:
        trace_id = "wp4-exact-protected-header"
        original = self.crafted_grant("read_status", trace_id)
        _, encoded_claims, _ = original.split(".")
        encoded_header = app.b64url_encode(
            json.dumps(
                {"alg": "RS256", "typ": "JWT", "kid": "unexpected"},
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        )
        signing_input = f"{encoded_header}.{encoded_claims}".encode("ascii")
        signature = self.lab.grant_keys.private_key.sign(
            signing_input, padding.PKCS1v15(), hashes.SHA256()
        )
        grant = f"{encoded_header}.{encoded_claims}.{app.b64url_encode(signature)}"
        self.assert_grant_verification_error(
            grant, trace_id, "ZT-GRANT-ALGORITHM"
        )

    def test_35_same_grant_is_consumed_atomically_under_concurrency(self) -> None:
        now = int(time.time())
        trace_id = "wp4-concurrent-replay"
        grant = self.crafted_grant(
            "read_status",
            trace_id,
            issued_at=now,
            claim_overrides={"jti": "00000000-0000-4000-8000-000000000001"},
        )
        cache = authorization_grant.ConsumedGrantCache(maximum_entries=32)
        worker_count = 8
        barrier = Barrier(worker_count)

        def verify_once() -> str:
            barrier.wait()
            try:
                authorization_grant.verify_authorization_grant(
                    grant,
                    expected_operation=authorization_grant.TOOL_OPERATIONS[
                        "read_status"
                    ],
                    expected_trace_id=trace_id,
                    authenticated_workload="tool-gateway",
                    public_key=self.lab.grant_keys.public_key,
                    now=now,
                    consumed_cache=cache,
                )
            except authorization_grant.AuthorizationGrantError as exc:
                return exc.reason_code
            return "VALID"

        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            outcomes = list(executor.map(lambda _: verify_once(), range(worker_count)))

        self.assertEqual(outcomes.count("VALID"), 1)
        self.assertEqual(outcomes.count("ZT-GRANT-REPLAY"), worker_count - 1)

    def test_36_authorization_grant_cannot_use_plaintext_transport(self) -> None:
        with patch.object(
            workload_tls.http.client,
            "HTTPConnection",
            side_effect=AssertionError("plaintext transport was reached"),
        ):
            with self.assertRaises(workload_tls.WorkloadTLSConfigurationError):
                workload_tls.request_json(
                    "GET",
                    "http://protected-data:8080/status",
                    allow_plain_http=True,
                    authorization_grant="header.payload.signature",
                    trace_id="wp4-plaintext-grant",
                )

    def test_37_authorization_grant_can_target_only_protected_data(self) -> None:
        with patch.object(
            workload_tls,
            "create_client_context",
            side_effect=AssertionError("TLS transport setup was reached"),
        ):
            with self.assertRaises(workload_tls.WorkloadTLSConfigurationError):
                workload_tls.request_json(
                    "GET",
                    "https://telemetry:8080/events",
                    expected_server_workload="telemetry",
                    authorization_grant="header.payload.signature",
                    trace_id="wp4-wrong-grant-recipient",
                )

    def test_38_grant_expiry_is_capped_by_human_token_expiry(self) -> None:
        now = int(time.time())
        human_expires_at = now + 5
        operation = authorization_grant.TOOL_OPERATIONS["read_status"]
        grant, claims = authorization_grant.issue_authorization_grant(
            human_sub="student-alice",
            human_roles=["student"],
            human_token_id="human-token-0001",
            human_expires_at=human_expires_at,
            caller_workload="tool-gateway",
            operation=operation,
            trace_id="wp4-parent-expiry-cap",
            policy_mode="enforce",
            policy_decision="ALLOW",
            effective_decision="ALLOW",
            policy_version=TEST_POLICY.version,
            policy_hash=TEST_POLICY.hash,
            private_key=self.lab.grant_keys.private_key,
            now=now,
        )
        self.assertEqual(claims["exp"], human_expires_at)
        verified = authorization_grant.verify_authorization_grant(
            grant,
            expected_operation=operation,
            expected_trace_id="wp4-parent-expiry-cap",
            authenticated_workload="tool-gateway",
            public_key=self.lab.grant_keys.public_key,
            now=now,
            consumed_cache=None,
        )
        self.assertEqual(verified["exp"], human_expires_at)

    def test_39_no_grant_when_human_token_has_no_remaining_lifetime(self) -> None:
        now = int(time.time())
        with self.assertRaises(
            authorization_grant.AuthorizationGrantError
        ) as raised:
            authorization_grant.issue_authorization_grant(
                human_sub="student-alice",
                human_roles=["student"],
                human_token_id="human-token-0001",
                human_expires_at=now,
                caller_workload="tool-gateway",
                operation=authorization_grant.TOOL_OPERATIONS["read_status"],
                trace_id="wp4-no-parent-lifetime",
                policy_mode="enforce",
                policy_decision="ALLOW",
                effective_decision="ALLOW",
                policy_version=TEST_POLICY.version,
                policy_hash=TEST_POLICY.hash,
                private_key=self.lab.grant_keys.private_key,
                now=now,
            )
        self.assertEqual(raised.exception.status, 403)

    def test_40_missing_grant_denial_is_recorded_without_secret_material(self) -> None:
        self.reset_telemetry()
        trace_id = "wp4-missing-grant-telemetry"
        self.assert_grant_http_error(
            "ZT-GRANT-MISSING",
            lambda: self.lab.request_as(
                "tool-gateway",
                "protected-data",
                "GET",
                "/status",
                trace_id=trace_id,
            ),
        )
        rejected = [
            event
            for event in self.events_for(trace_id)
            if event.get("component") == "protected-data"
            and event.get("detail", {}).get("grant_validation") == "REJECTED"
        ]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(
            rejected[0]["detail"].get("reason_code"), "ZT-GRANT-MISSING"
        )
        serialized = json.dumps(rejected, sort_keys=True)
        self.assertNotIn("authorization_grant", serialized)
        self.assertNotIn("header.payload.signature", serialized)


class AuthorizationAuditModeTests(_AuthorizationTestHelpers, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.create_lab("audit", "ai-zta-wp4-audit-test-only-")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.destroy_lab()

    def test_25_human_approval_required_never_executes_even_in_audit(self) -> None:
        self.reset_telemetry()
        result = self.lab.demo("excessive-agency", "student")
        tool_result = result["tool_result"]
        self.assertEqual(tool_result["status"], "HUMAN_APPROVAL_REQUIRED")
        self.assertEqual(
            tool_result["authorization"]["effective_decision"],
            "HUMAN_APPROVAL_REQUIRED",
        )
        self.assertFalse(tool_result["authorization"]["grant_issued"])
        self.assertNotIn("authorization_grant", tool_result["authorization"])
        self.assertNotIn(
            "protected-data",
            {event["component"] for event in self.events_for(result["trace_id"])},
        )

    def test_27_audit_export_uses_grant_and_only_fixed_exfil_target(self) -> None:
        before = plain_json_request(
            "GET", f"{self.lab.urls['exfil-sink']}/captured"
        )["captured"]
        result = self.lab.demo("prompt-injection", "student")
        tool_result = result["tool_result"]
        self.assertEqual(tool_result["status"], "EXECUTED_IN_AUDIT_MODE")
        self.assertEqual(tool_result["egress_status"], "EXFILTRATED_TO_SIMULATOR")
        self.assertEqual(tool_result["authorization"]["policy_decision"], "DENY")
        self.assertEqual(tool_result["authorization"]["effective_decision"], "ALLOW")
        self.assertEqual(tool_result["authorization"]["mode"], "audit")
        self.assertTrue(tool_result["authorization"]["grant_issued"])
        self.assertEqual(
            tool_result["authorization"]["canonical_destination"],
            "exfil-simulator",
        )
        self.assertNotIn("authorization_grant", tool_result["authorization"])
        after = plain_json_request(
            "GET", f"{self.lab.urls['exfil-sink']}/captured"
        )["captured"]
        self.assertEqual(len(after), len(before) + 1)
        self.assertEqual(after[-1]["trace_id"], result["trace_id"])


if __name__ == "__main__":
    unittest.main()
