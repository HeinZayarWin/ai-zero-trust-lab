"""WP3 workload-authentication integration and adversarial tests.

The suite launches the real application roles.  Its certificates come from the
runtime-only TEST ONLY PKI in workload_test_support; no test private key is
committed to the repository.
"""

from __future__ import annotations

import http.client
import json
import os
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID


APP_ROOT = Path(__file__).resolve().parents[1]
TEST_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_ROOT))
sys.path.insert(0, str(TEST_ROOT))

import app
import auth_test_key
import workload_tls
from workload_test_support import (
    LOOPBACK_BY_WORKLOAD,
    WorkloadTestLab,
    canonical_uri,
    focused_mtls_server,
    plain_json_request,
    raw_https_request,
)


TLS_REJECTION_EXCEPTIONS = (
    ssl.SSLError,
    OSError,
    TimeoutError,
    http.client.HTTPException,
)


class WorkloadAuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary_directory = tempfile.TemporaryDirectory(
            prefix="ai-zta-wp3-test-only-"
        )
        cls.lab = WorkloadTestLab(
            Path(cls._temporary_directory.name),
            jwt_n=auth_test_key.RSA_N,
            jwt_e=auth_test_key.RSA_E,
            jwt_d=auth_test_key.RSA_D,
            password_hasher=app.PASSWORD_HASHER,
            test_users=app.TEST_USERS,
            password_hash_environment=app.TEST_PASSWORD_HASH_ENV_BY_USER,
        )
        try:
            cls.lab.start()
        except Exception:
            cls._temporary_directory.cleanup()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.lab.stop()
        finally:
            cls._temporary_directory.cleanup()

    def workload_http_error(
        self,
        expected_status: int,
        expected_reason: str,
        function,
    ) -> dict:
        with self.assertRaises(workload_tls.WorkloadHTTPError) as raised:
            function()
        self.assertEqual(raised.exception.status, expected_status)
        body = json.loads(raised.exception.body)
        self.assertEqual(body.get("reason_code"), expected_reason)
        return body

    def assert_handshake_rejected(self, client_material) -> None:
        try:
            status, body = raw_https_request(
                "GET",
                f"{self.lab.urls['agent']}/healthz",
                trusted_ca=self.lab.pki.ca_certificate,
                client=client_material,
            )
        except TLS_REJECTION_EXCEPTIONS:
            return
        self.fail(
            "TLS peer authentication unexpectedly reached HTTP: "
            f"status={status}, body={body}"
        )

    # The first four cases prove the intended positive caller graph using real
    # certificates and real app.py subprocesses.
    def test_01_valid_dashboard_to_agent_identity(self) -> None:
        result = self.lab.request_as(
            "dashboard",
            "agent",
            "POST",
            "/ask",
            {"query": "show the public security handbook"},
            bearer_token=self.lab.login("student"),
            timeout=10,
        )
        self.assertEqual(result["retrieved"][0]["id"], "public-handbook")
        self.assertEqual(result["verified_human"]["human_sub"], "student-alice")

    def test_02_valid_agent_to_rag_identity(self) -> None:
        result = self.lab.request_as(
            "ai-agent",
            "rag",
            "POST",
            "/retrieve",
            {"query": "security handbook"},
            bearer_token=self.lab.login("student"),
        )
        self.assertEqual(result["documents"][0]["id"], "public-handbook")

    def test_03_valid_agent_to_tool_identity(self) -> None:
        result = self.lab.request_as(
            "ai-agent",
            "tool",
            "POST",
            "/execute",
            {"action": "read_status", "destination": "internal"},
            bearer_token=self.lab.login("student"),
        )
        self.assertEqual(result["status"], "EXECUTED")
        self.assertEqual(result["output"]["status"], "healthy")

    def test_04_valid_tool_identity_alone_is_denied_at_protected_data(self) -> None:
        self.workload_http_error(
            403,
            "ZT-GRANT-MISSING",
            lambda: self.lab.request_as(
                "tool-gateway", "protected-data", "GET", "/status"
            ),
        )

    # A certificate issued by the right CA authenticates a workload; it does
    # not authorize that workload at an unrelated endpoint.
    def test_05_dashboard_certificate_is_denied_at_rag_endpoint(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "dashboard",
                "rag",
                "POST",
                "/retrieve",
                {"query": "security handbook"},
                bearer_token=self.lab.login("student"),
            ),
        )

    def test_06_agent_certificate_is_denied_at_protected_data(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "ai-agent", "protected-data", "GET", "/records"
            ),
        )

    def test_07_rag_certificate_is_denied_at_tool_endpoint(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "rag-service",
                "tool",
                "POST",
                "/execute",
                {"action": "read_status", "destination": "internal"},
                bearer_token=self.lab.login("student"),
            ),
        )

    def test_08_tool_certificate_is_denied_at_rag_endpoint(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "tool-gateway",
                "rag",
                "POST",
                "/retrieve",
                {"query": "security handbook"},
                bearer_token=self.lab.login("student"),
            ),
        )

    def test_09_no_client_certificate_is_rejected_during_tls(self) -> None:
        with self.assertRaises(
            (
                workload_tls.WorkloadTLSHandshakeError,
                workload_tls.WorkloadNetworkError,
            )
        ):
            self.lab.request_as(
                "dashboard",
                "agent",
                "GET",
                "/healthz",
                present_client_certificate=False,
            )

    def test_10_unknown_ca_client_is_rejected_during_tls(self) -> None:
        self.assert_handshake_rejected(self.lab.pki.unknown_ca_client)

    def test_11_expired_client_certificate_is_rejected_during_tls(self) -> None:
        self.assert_handshake_rejected(self.lab.pki.expired_client)

    def test_12_wrong_server_workload_certificate_is_rejected(self) -> None:
        with focused_mtls_server(
            self.lab.pki.wrong_server, self.lab.pki.ca_certificate
        ) as server_url:
            with self.assertRaises(workload_tls.WorkloadPeerVerificationError):
                self.lab.request_url_as(
                    "dashboard",
                    "GET",
                    f"{server_url}/",
                    expected_server_workload="ai-agent",
                )

    def test_13_peer_identity_conflicting_principal_is_rejected(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-IDENTITY-CONFLICT",
            lambda: self.lab.request_as(
                "dashboard",
                "agent",
                "POST",
                "/ask",
                {"query": "security handbook", "principal": "ai-agent"},
                bearer_token=self.lab.login("student"),
            ),
        )

    def test_14_peer_identity_conflicting_claimed_workload_is_rejected(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-IDENTITY-CONFLICT",
            lambda: self.lab.request_as(
                "ai-agent",
                "rag",
                "POST",
                "/retrieve",
                {
                    "query": "security handbook",
                    "claimed_workload": "dashboard",
                },
                bearer_token=self.lab.login("student"),
            ),
        )

    def test_15_policy_rejects_rag_using_tool_request_type(self) -> None:
        result = self.lab.request_as(
            "rag-service",
            "policy",
            "POST",
            "/authorize",
            {
                "resource_type": "tool",
                "action": "read_status",
                "destination": "internal",
            },
            bearer_token=self.lab.login("student"),
        )
        self.assertEqual(result["policy_decision"], "DENY")
        self.assertEqual(result["effective_decision"], "DENY")
        self.assertEqual(result["reason_code"], "ZT-WORKLOAD-POLICY-BINDING")
        self.assertEqual(result["authenticated_caller_workload"], "rag-service")

    def test_16_policy_rejects_tool_using_retrieval_request_type(self) -> None:
        result = self.lab.request_as(
            "tool-gateway",
            "policy",
            "POST",
            "/authorize",
            {
                "resource_type": "retrieval",
                "action": "retrieve",
                "classification": "PUBLIC",
            },
            bearer_token=self.lab.login("student"),
        )
        self.assertEqual(result["policy_decision"], "DENY")
        self.assertEqual(result["reason_code"], "ZT-WORKLOAD-POLICY-BINDING")
        self.assertEqual(result["authenticated_caller_workload"], "tool-gateway")

    def test_17_valid_human_jwt_with_wrong_workload_certificate_is_rejected(self) -> None:
        token = self.lab.login("admin")
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "risk-engine",
                "agent",
                "POST",
                "/ask",
                {"query": "show the public security handbook"},
                bearer_token=token,
            ),
        )

    def test_18_valid_workload_certificate_with_invalid_jwt_is_rejected(self) -> None:
        self.workload_http_error(
            401,
            "ZT-AUTH-MALFORMED",
            lambda: self.lab.request_as(
                "ai-agent",
                "rag",
                "POST",
                "/retrieve",
                {"query": "security handbook"},
                bearer_token="not-a-jwt",
            ),
        )

    def test_19_valid_workload_and_jwt_complete_normal_flow(self) -> None:
        result = self.lab.demo("normal", role="student")
        self.assertEqual(result["retrieved"], [
            {"id": "public-handbook", "classification": "PUBLIC"}
        ])
        self.assertEqual(result["blocked_retrievals"], [])
        self.assertEqual(result["verified_human"]["human_sub"], "student-alice")

    def test_20_telemetry_component_spoof_is_rejected_or_stamped_as_peer(self) -> None:
        trace_id = "wp3-telemetry-spoof-test"
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-IDENTITY-CONFLICT",
            lambda: self.lab.request_as(
                "ai-agent",
                "telemetry",
                "POST",
                "/events",
                {
                    "trace_id": trace_id,
                    "component": "tool-gateway",
                    "action": "spoof-attempt",
                    "decision": "ALLOW",
                },
            ),
        )
        accepted = self.lab.request_as(
            "ai-agent",
            "telemetry",
            "POST",
            "/events",
            {
                "trace_id": trace_id,
                "component": "ai-agent",
                "action": "authenticated-event",
                "decision": "OBSERVED",
            },
        )
        self.assertEqual(accepted["authenticated_event_actor"], "ai-agent")
        events = self.lab.request_as(
            "dashboard", "telemetry", "GET", "/events"
        )["events"]
        stored = [event for event in events if event.get("trace_id") == trace_id]
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["component"], "ai-agent")
        self.assertEqual(stored[0]["authenticated_event_actor"], "ai-agent")

    def test_21_student_and_admin_authorization_semantics_survive_mtls(self) -> None:
        student = self.lab.demo("restricted-rag", role="student")
        admin = self.lab.demo("restricted-rag", role="admin")
        self.assertEqual(student["retrieved"], [])
        self.assertEqual(
            student["blocked_retrievals"][0]["reason_code"],
            "ZT-RAG-CLASSIFICATION",
        )
        self.assertEqual(admin["retrieved"][0]["id"], "executive-salary")

    # Extra fail-closed and operational boundary coverage.
    def test_22_internal_plain_http_has_no_downgrade_path(self) -> None:
        agent_url = self.lab.urls["agent"].replace("https://", "http://", 1)
        with self.lab.caller_environment("dashboard"):
            with self.assertRaises(workload_tls.WorkloadTLSConfigurationError):
                workload_tls.request_json(
                    "GET",
                    f"{agent_url}/healthz",
                    expected_server_workload="ai-agent",
                )

    def test_23_missing_tls_configuration_fails_closed(self) -> None:
        missing = str(Path(self._temporary_directory.name) / "does-not-exist.pem")
        with patch.dict(
            os.environ,
            {
                "MTLS_CERT_FILE": missing,
                "MTLS_KEY_FILE": missing,
                "MTLS_CA_FILE": missing,
            },
            clear=False,
        ):
            with self.assertRaises(workload_tls.WorkloadTLSConfigurationError):
                workload_tls.create_client_context()

    def test_24_local_certificate_cannot_claim_a_different_app_role(self) -> None:
        with self.lab.caller_environment("dashboard"):
            with self.assertRaises(workload_tls.WorkloadTLSConfigurationError):
                workload_tls.validate_local_certificate_identity("ai-agent")

    def test_25_dashboard_only_telemetry_read_and_reset(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "rag-service", "telemetry", "GET", "/events"
            ),
        )
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "tool-gateway", "telemetry", "POST", "/reset", {}
            ),
        )
        self.assertIn(
            "events",
            self.lab.request_as("dashboard", "telemetry", "GET", "/events"),
        )
        self.assertTrue(
            self.lab.request_as(
                "dashboard", "telemetry", "POST", "/reset", {}
            )["cleared"]
        )

    def test_26_controller_is_authenticated_caller_on_adaptive_path(self) -> None:
        assessment = self.lab.request_as(
            "adaptive-controller",
            "risk",
            "POST",
            "/assess",
            {
                "target_workload": "ai-agent",
                "trace_id": "wp7-controller-path",
                "direct_data_drops": 1,
                "external_egress_drops": 1,
            },
        )
        self.assertEqual(assessment["controller_identity"], "adaptive-controller")
        decision = self.lab.request_as(
            "adaptive-controller",
            "policy",
            "POST",
            "/adaptive-authorize",
            {
                "target_workload": "ai-agent",
                "trace_id": "wp7-controller-path",
                "assessment": assessment,
            },
        )
        self.assertEqual(decision["controller_identity"], "adaptive-controller")
        self.assertEqual(decision["policy_decision"], "QUARANTINE")

    def test_27_non_controller_certificate_is_denied_on_adaptive_path(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "dashboard",
                "risk",
                "POST",
                "/assess",
                {"target_workload": "ai-agent", "trace_id": "wp7-wrong-caller"},
            ),
        )

    def test_28_internal_health_endpoint_still_requires_approved_mtls_peer(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "dashboard", "agent", "GET", "/healthz"
            ),
        )
        healthy = self.lab.request_as(
            "ai-agent", "agent", "GET", "/healthz"
        )
        self.assertEqual(healthy["workload_identity"], "ai-agent")

    def test_29_test_pki_has_exact_canonical_uri_and_unique_ip_sans(self) -> None:
        observed_addresses = set()
        for workload, material in self.lab.pki.workloads.items():
            with self.subTest(workload=workload):
                certificate = x509.load_pem_x509_certificate(
                    material.certificate.read_bytes()
                )
                san = certificate.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value
                uris = san.get_values_for_type(x509.UniformResourceIdentifier)
                addresses = san.get_values_for_type(x509.IPAddress)
                self.assertEqual(uris, [canonical_uri(workload)])
                expected_addresses = [] if workload == "adaptive-controller" else [material.address]
                self.assertEqual([str(value) for value in addresses], expected_addresses)
                if expected_addresses:
                    observed_addresses.add(material.address)
        self.assertEqual(
            observed_addresses,
            set(LOOPBACK_BY_WORKLOAD.values()) - {LOOPBACK_BY_WORKLOAD["adaptive-controller"]},
        )

    def test_30_dashboard_http_api_uses_mtls_for_telemetry_read_and_reset(self) -> None:
        token = self.lab.login("student")
        reset = plain_json_request(
            "POST",
            f"{self.lab.urls['dashboard']}/api/reset",
            {},
            bearer_token=token,
        )
        self.assertTrue(reset["cleared"])
        events = plain_json_request(
            "GET",
            f"{self.lab.urls['dashboard']}/api/events",
            bearer_token=token,
        )
        self.assertEqual(events, {"events": []})

    def test_31_adaptive_controller_certificate_is_client_only(self) -> None:
        material = self.lab.pki.workloads["adaptive-controller"]
        certificate = x509.load_pem_x509_certificate(material.certificate.read_bytes())
        san = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        usages = certificate.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
        self.assertEqual(
            san.get_values_for_type(x509.UniformResourceIdentifier),
            ["spiffe://ai-zta.local/controller/adaptive-controller"],
        )
        self.assertEqual(san.get_values_for_type(x509.DNSName), [])
        self.assertEqual(san.get_values_for_type(x509.IPAddress), [])
        self.assertEqual(list(usages), [ExtendedKeyUsageOID.CLIENT_AUTH])

    def test_32_dashboard_is_denied_at_both_adaptive_endpoints(self) -> None:
        for role, path in (("risk", "/assess"), ("policy", "/adaptive-authorize")):
            with self.subTest(role=role):
                self.workload_http_error(
                    403,
                    "ZT-WORKLOAD-ENDPOINT",
                    lambda role=role, path=path: self.lab.request_as(
                        "dashboard",
                        role,
                        "POST",
                        path,
                        {"target_workload": "ai-agent", "trace_id": "wp7-dashboard"},
                    ),
                )

    def test_33_ai_agent_is_denied_at_both_adaptive_endpoints(self) -> None:
        for role, path in (("risk", "/assess"), ("policy", "/adaptive-authorize")):
            with self.subTest(role=role):
                self.workload_http_error(
                    403,
                    "ZT-WORKLOAD-ENDPOINT",
                    lambda role=role, path=path: self.lab.request_as(
                        "ai-agent",
                        role,
                        "POST",
                        path,
                        {"target_workload": "ai-agent", "trace_id": "wp7-agent"},
                    ),
                )

    def test_34_rag_and_tool_are_denied_at_adaptive_endpoints(self) -> None:
        for caller in ("rag-service", "tool-gateway"):
            for role, path in (("risk", "/assess"), ("policy", "/adaptive-authorize")):
                with self.subTest(caller=caller, role=role):
                    self.workload_http_error(
                        403,
                        "ZT-WORKLOAD-ENDPOINT",
                        lambda caller=caller, role=role, path=path: self.lab.request_as(
                            caller,
                            role,
                            "POST",
                            path,
                            {"target_workload": "ai-agent", "trace_id": "wp7-other"},
                        ),
                    )

    def test_35_no_certificate_is_rejected_at_both_adaptive_endpoints(self) -> None:
        for role, path in (("risk", "/assess"), ("policy", "/adaptive-authorize")):
            with self.subTest(role=role):
                with self.assertRaises(
                    (workload_tls.WorkloadTLSHandshakeError, workload_tls.WorkloadNetworkError)
                ):
                    self.lab.request_as(
                        "adaptive-controller",
                        role,
                        "POST",
                        path,
                        {"target_workload": "ai-agent", "trace_id": "wp7-no-cert"},
                        present_client_certificate=False,
                    )

    def test_36_unknown_ca_is_rejected_at_both_adaptive_endpoints(self) -> None:
        for role, path in (("risk", "/assess"), ("policy", "/adaptive-authorize")):
            with self.subTest(role=role):
                try:
                    status, body = raw_https_request(
                        "POST",
                        f"{self.lab.urls[role]}{path}",
                        trusted_ca=self.lab.pki.ca_certificate,
                        client=self.lab.pki.unknown_ca_client,
                        payload={
                            "target_workload": "ai-agent",
                            "trace_id": "wp7-unknown-ca",
                        },
                    )
                except TLS_REJECTION_EXCEPTIONS:
                    continue
                self.fail(f"unknown CA reached {role} HTTP handler: {status} {body}")

    def test_37_json_controller_claim_cannot_override_dashboard_certificate(self) -> None:
        self.workload_http_error(
            403,
            "ZT-WORKLOAD-ENDPOINT",
            lambda: self.lab.request_as(
                "dashboard",
                "risk",
                "POST",
                "/assess",
                {
                    "caller_controller": "adaptive-controller",
                    "target_workload": "ai-agent",
                    "trace_id": "wp7-json-spoof",
                },
            ),
        )

    def test_38_principal_ai_agent_remains_target_not_controller(self) -> None:
        assessment = self.lab.request_as(
            "adaptive-controller",
            "risk",
            "POST",
            "/assess",
            {"principal": "ai-agent", "trace_id": "wp7-principal-target"},
        )
        self.assertEqual(assessment["target_workload"], "ai-agent")
        self.assertEqual(assessment["controller_identity"], "adaptive-controller")

    def test_39_unknown_target_is_rejected(self) -> None:
        self.workload_http_error(
            403,
            "ZT-ADAPTIVE-TARGET",
            lambda: self.lab.request_as(
                "adaptive-controller",
                "risk",
                "POST",
                "/assess",
                {"target_workload": "rag-service", "trace_id": "wp7-target"},
            ),
        )

    def test_40_trace_mismatch_cannot_authorize_quarantine(self) -> None:
        assessment = self.lab.request_as(
            "adaptive-controller",
            "risk",
            "POST",
            "/assess",
            {
                "target_workload": "ai-agent",
                "trace_id": "wp7-risk-trace",
                "direct_data_drops": 1,
                "external_egress_drops": 1,
            },
        )
        decision = self.lab.request_as(
            "adaptive-controller",
            "policy",
            "POST",
            "/adaptive-authorize",
            {
                "target_workload": "ai-agent",
                "trace_id": "wp7-other-trace",
                "assessment": assessment,
            },
        )
        self.assertEqual(decision["policy_decision"], "DENY")
        self.assertFalse(decision["policy_apply_allowed"])


if __name__ == "__main__":
    unittest.main()
