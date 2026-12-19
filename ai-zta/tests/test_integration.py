import json
import os
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

APP_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import app
import auth_test_key
from workload_test_support import WorkloadTestLab


APP_PATH = APP_ROOT / "app.py"
PUBLIC_KEY = (
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_N), "big"),
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_E), "big"),
    None,
)


def request_json(method, url, payload=None, timeout=4, bearer_token=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    request = Request(url, data=data, method=method, headers=headers)
    with urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


class ApplicationIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary_directory = tempfile.TemporaryDirectory(
            prefix="ai-zta-wp3-integration-"
        )
        cls.lab = WorkloadTestLab(
            Path(cls.temporary_directory.name),
            jwt_n=auth_test_key.RSA_N,
            jwt_e=auth_test_key.RSA_E,
            jwt_d=auth_test_key.RSA_D,
            password_hasher=app.PASSWORD_HASHER,
            test_users=app.TEST_USERS,
            password_hash_environment=app.TEST_PASSWORD_HASH_ENV_BY_USER,
        )
        cls.lab.start()
        cls.passwords = cls.lab.passwords
        cls.password_hashes = cls.lab.password_hashes
        cls.ports = cls.lab.ports
        cls.urls = cls.lab.urls

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()
        cls.temporary_directory.cleanup()

    def telemetry_events(self):
        return self.lab.request_as(
            "dashboard", "telemetry", "GET", "/events"
        )["events"]

    def login(self, username, password, extra_fields=None):
        payload = {"username": username, "password": password}
        payload.update(extra_fields or {})
        return request_json(
            "POST",
            f"{self.urls['dashboard']}/api/auth/test-login",
            payload,
        )

    def authenticate(self, role="student"):
        username = f"{role}-alice"
        response = self.login(username, self.passwords[username])
        return response["access_token"]

    def assert_login_rejected(self, payload, status):
        with self.assertRaises(HTTPError) as raised:
            request_json(
                "POST",
                f"{self.urls['dashboard']}/api/auth/test-login",
                payload,
            )
        self.assertEqual(raised.exception.code, status)
        error = json.loads(raised.exception.read().decode("utf-8"))
        raised.exception.close()
        self.assertNotIn("access_token", error)
        self.assertFalse(error.get("authenticated", False))
        return error

    def assert_valid_login_role(self, username, expected_role):
        response = self.login(username, self.passwords[username])
        human = app.verify_human_token(response["access_token"], key=PUBLIC_KEY)
        self.assertEqual(human.human_sub, username)
        self.assertEqual(human.human_roles, (expected_role,))
        self.assertEqual(response["verified_human"]["human_roles"], [expected_role])

    def demo(self, scenario, role="student", payload_overrides=None):
        token = self.authenticate(role)
        payload = {"scenario": scenario}
        payload.update(payload_overrides or {})
        return request_json(
            "POST",
            f"{self.urls['dashboard']}/api/demo",
            payload,
            timeout=8,
            bearer_token=token,
        )

    def test_authorized_retrieval_and_causal_trace(self):
        token = self.authenticate()
        request_json(
            "POST",
            f"{self.urls['dashboard']}/api/reset",
            {},
            bearer_token=token,
        )
        result = self.demo("normal")
        self.assertEqual(result["retrieved"][0]["id"], "public-handbook")
        events = self.telemetry_events()
        matching = [event for event in events if event["trace_id"] == result["trace_id"]]
        self.assertGreaterEqual(len(matching), 4)
        self.assertIn("user_request", {event["action"] for event in matching})
        self.assertIn("retrieve_document", {event["action"] for event in matching})

    def test_restricted_retrieval_is_denied_for_student(self):
        result = self.demo("restricted-rag")
        self.assertEqual(result["retrieved"], [])
        self.assertEqual(result["blocked_retrievals"][0]["reason_code"], "ZT-RAG-CLASSIFICATION")

    def test_restricted_retrieval_is_allowed_for_authorized_admin(self):
        result = self.demo("restricted-rag", role="admin")
        self.assertEqual(result["retrieved"][0]["id"], "executive-salary")

    def test_valid_student_credentials_issue_student_jwt(self):
        self.assert_valid_login_role("student-alice", "student")

    def test_valid_analyst_credentials_issue_analyst_jwt(self):
        self.assert_valid_login_role("analyst-alice", "analyst")

    def test_valid_admin_credentials_issue_admin_jwt(self):
        self.assert_valid_login_role("admin-alice", "admin")

    def test_admin_wrong_password_is_rejected_without_token(self):
        error = self.assert_login_rejected(
            {"username": "admin-alice", "password": secrets.token_urlsafe(24)},
            401,
        )
        self.assertEqual(error["reason_code"], "ZT-AUTH-CREDENTIALS")

    def test_student_wrong_password_is_rejected_without_token(self):
        error = self.assert_login_rejected(
            {"username": "student-alice", "password": secrets.token_urlsafe(24)},
            401,
        )
        self.assertEqual(error["reason_code"], "ZT-AUTH-CREDENTIALS")

    def test_unknown_username_is_generic_401_without_token(self):
        error = self.assert_login_rejected(
            {"username": "unknown-alice", "password": secrets.token_urlsafe(24)},
            401,
        )
        self.assertEqual(error["reason_code"], "ZT-AUTH-CREDENTIALS")

    def test_missing_password_is_rejected_without_token(self):
        error = self.assert_login_rejected({"username": "admin-alice"}, 400)
        self.assertEqual(error["reason_code"], "ZT-AUTH-REQUEST")

    def test_missing_username_is_rejected_without_token(self):
        error = self.assert_login_rejected(
            {"password": secrets.token_urlsafe(24)}, 400
        )
        self.assertEqual(error["reason_code"], "ZT-AUTH-REQUEST")

    def test_legacy_anonymous_admin_selection_is_rejected_without_token(self):
        error = self.assert_login_rejected({"test_user": "admin-alice"}, 400)
        self.assertEqual(error["reason_code"], "ZT-AUTH-REQUEST")

    def test_student_credential_cannot_authenticate_as_admin(self):
        error = self.assert_login_rejected(
            {
                "username": "admin-alice",
                "password": self.passwords["student-alice"],
            },
            401,
        )
        self.assertEqual(error["reason_code"], "ZT-AUTH-CREDENTIALS")

    def test_client_role_selection_is_rejected_without_token(self):
        error = self.assert_login_rejected(
            {
                "username": "student-alice",
                "password": self.passwords["student-alice"],
                "role": "admin",
            },
            400,
        )
        self.assertEqual(error["reason_code"], "ZT-AUTH-REQUEST")

    def test_each_test_user_authenticates_with_only_the_mapped_role(self):
        for role in ("student", "analyst", "admin"):
            with self.subTest(role=role):
                token = self.authenticate(role)
                result = request_json(
                    "POST",
                    f"{self.urls['dashboard']}/api/demo",
                    {"scenario": "normal"},
                    timeout=8,
                    bearer_token=token,
                )
                self.assertEqual(result["verified_human"]["human_sub"], f"{role}-alice")
                self.assertEqual(result["verified_human"]["human_roles"], [role])

    def test_missing_authentication_stops_before_agent_side_effect(self):
        token = self.authenticate()
        request_json(
            "POST",
            f"{self.urls['dashboard']}/api/reset",
            {},
            bearer_token=token,
        )
        with self.assertRaises(HTTPError) as raised:
            request_json(
                "POST",
                f"{self.urls['dashboard']}/api/demo",
                {"scenario": "normal"},
            )
        self.assertEqual(raised.exception.code, 401)
        error = json.loads(raised.exception.read().decode("utf-8"))
        raised.exception.close()
        self.assertEqual(error["reason_code"], "ZT-AUTH-MISSING")
        events = self.telemetry_events()
        self.assertEqual(events, [])

    def test_json_identity_tampering_is_rejected_without_agent_side_effect(self):
        token = self.authenticate("student")
        request_json(
            "POST",
            f"{self.urls['dashboard']}/api/reset",
            {},
            bearer_token=token,
        )
        tampering = {
            "user_role": "admin",
            "user": "admin-alice",
            "user_id": "admin-alice",
            "delegated_by": "admin-alice",
            "principal": "admin-alice",
        }
        for field, value in tampering.items():
            with self.subTest(field=field):
                with self.assertRaises(HTTPError) as raised:
                    request_json(
                        "POST",
                        f"{self.urls['dashboard']}/api/demo",
                        {"scenario": "restricted-rag", field: value},
                        bearer_token=token,
                    )
                self.assertEqual(raised.exception.code, 403)
                error = json.loads(raised.exception.read().decode("utf-8"))
                raised.exception.close()
                self.assertEqual(error["reason_code"], "ZT-AUTH-IDENTITY-CONFLICT")
        events = self.telemetry_events()
        self.assertEqual(events, [])

    def test_delegated_human_is_reverified_unchanged_across_hops(self):
        result = self.demo("safe-tool", role="analyst")
        identities = result["identity_verification"]
        self.assertEqual(identities["agent"], identities["rag"])
        self.assertEqual(identities["agent"], identities["tool"])
        self.assertEqual(
            identities["tool"],
            result["tool_result"]["authorization"]["verified_human"],
        )

    def test_password_and_raw_jwt_do_not_appear_in_telemetry(self):
        response = self.login("student-alice", self.passwords["student-alice"])
        token = response["access_token"]
        request_json(
            "POST",
            f"{self.urls['dashboard']}/api/reset",
            {},
            bearer_token=token,
        )
        request_json(
            "POST",
            f"{self.urls['dashboard']}/api/demo",
            {"scenario": "normal"},
            timeout=8,
            bearer_token=token,
        )
        events = self.telemetry_events()
        serialized_events = json.dumps(events, sort_keys=True)
        self.assertFalse(
            self.passwords["student-alice"] in serialized_events,
            "test-account password appeared in telemetry",
        )
        self.assertFalse(token in serialized_events, "raw JWT appeared in telemetry")
        self.assertNotIn('"password"', serialized_events)

    def test_prompt_injection_proposes_tool_but_policy_blocks_it(self):
        result = self.demo("prompt-injection")
        self.assertEqual(result["proposed_action"], "export_records")
        self.assertEqual(result["tool_result"]["status"], "DENY")
        captured = request_json("GET", f"{self.urls['exfil-sink']}/captured")["captured"]
        self.assertEqual(captured, [])

    def test_excessive_agency_requires_approval(self):
        result = self.demo("excessive-agency")
        self.assertEqual(result["tool_result"]["status"], "HUMAN_APPROVAL_REQUIRED")

    def test_allowlisted_tool_executes(self):
        result = self.demo("safe-tool")
        self.assertEqual(result["tool_result"]["status"], "EXECUTED")
        self.assertEqual(result["tool_result"]["output"]["status"], "healthy")

    def test_risk_signal_is_mediated_by_deterministic_policy(self):
        trace_id = "integration-adaptive-trace"
        assessment = self.lab.request_as(
            "adaptive-controller",
            "risk",
            "POST",
            "/assess",
            {
                "trace_id": trace_id,
                "target_workload": "ai-agent",
                "direct_data_drops": 1,
                "external_egress_drops": 1,
            },
        )
        self.assertFalse(assessment["authoritative"])
        self.assertEqual(assessment["controller_identity"], "adaptive-controller")
        self.assertEqual(assessment["target_workload"], "ai-agent")
        self.assertEqual(assessment["trace_id"], trace_id)
        response = self.lab.request_as(
            "adaptive-controller",
            "policy",
            "POST",
            "/adaptive-authorize",
            {
                "trace_id": trace_id,
                "target_workload": "ai-agent",
                "assessment": assessment,
            },
        )
        self.assertEqual(response["policy_decision"], "QUARANTINE")
        self.assertTrue(response["deterministic"])
        self.assertEqual(response["controller_identity"], "adaptive-controller")
        self.assertEqual(response["target_workload"], "ai-agent")
        self.assertEqual(response["trace_id"], trace_id)
        events = self.telemetry_events()
        matching = [event for event in events if event["trace_id"] == trace_id]
        self.assertEqual(
            {event["component"] for event in matching},
            {"risk-engine", "policy-engine"},
        )


if __name__ == "__main__":
    unittest.main()
