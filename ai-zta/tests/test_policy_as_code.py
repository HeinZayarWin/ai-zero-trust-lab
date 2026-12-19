"""WP5 policy-as-code validation, behavior, and provenance tests."""

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import rsa


APP_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP_ROOT))

import app
import authorization_grant
import policy_engine


POLICY_PATH = APP_ROOT / "policies" / "base-policy.json"


class PolicyAsCodeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = policy_engine.load_policy_bundle(POLICY_PATH)
        self.policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        self.temp = tempfile.TemporaryDirectory(prefix="wp5-policy-test-")
        self.temp_path = Path(self.temp.name)

    def tearDown(self) -> None:
        policy_engine.reset_active_policy_for_tests()
        self.temp.cleanup()

    def write_policy(self, value: object, name: str = "policy.json") -> Path:
        path = self.temp_path / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def modified(self, mutate) -> Path:
        value = copy.deepcopy(self.policy)
        mutate(value)
        return self.write_policy(value)

    def decide(
        self,
        *,
        caller: object = "rag-service",
        request_type: object = "retrieval",
        role: object = "student",
        mode: object = "enforce",
        action: object = "retrieve",
        classification: object = "PUBLIC",
        destination: object = None,
        bundle: policy_engine.PolicyBundle | None = None,
    ) -> dict:
        return policy_engine.evaluate_authorization(
            bundle or self.bundle,
            caller_workload=caller,
            request_type=request_type,
            role=role,
            mode=mode,
            action=action,
            classification=classification,
            destination=destination,
        )

    def adaptive(self, **overrides) -> dict:
        values = {
            "caller_controller": "adaptive-controller",
            "target_workload": "ai-agent",
            "risk_score": 0,
            "risk_level": "LOW",
            "signal_names": set(),
        }
        values.update(overrides)
        return policy_engine.evaluate_adaptive(self.bundle, **values)

    # Strict loading and validation.
    def test_01_valid_policy_loads(self) -> None:
        self.assertEqual(self.bundle.version, self.policy["policy_version"])

    def test_02_missing_policy_fails_closed(self) -> None:
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(self.temp_path / "missing.json")

    def test_03_malformed_json_fails_closed(self) -> None:
        path = self.temp_path / "malformed.json"
        path.write_text("{not-json", encoding="utf-8")
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_04_unsupported_schema_fails_closed(self) -> None:
        path = self.modified(lambda p: p.update(schema_version="999"))
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_05_missing_policy_version_fails(self) -> None:
        path = self.modified(lambda p: p.pop("policy_version"))
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_06_unknown_top_level_field_fails(self) -> None:
        path = self.modified(lambda p: p.update(shadow_allow=True))
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_07_invalid_decision_fails_validation(self) -> None:
        path = self.modified(lambda p: p["tools"]["read_status"]["rule"].update(decision="PERMIT"))
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_08_duplicate_json_key_fails_validation(self) -> None:
        raw = POLICY_PATH.read_text(encoding="utf-8").replace(
            '"schema_version": "1",', '"schema_version": "1", "schema_version": "1",', 1
        )
        path = self.temp_path / "duplicate-key.json"
        path.write_text(raw, encoding="utf-8")
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_09_duplicate_role_fails_validation(self) -> None:
        path = self.modified(lambda p: p["roles"].append("student"))
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_10_duplicate_rule_id_fails_validation(self) -> None:
        path = self.modified(
            lambda p: p["tools"]["read_status"]["rule"].update(
                rule_id=p["tools"]["export_records"]["rule"]["rule_id"]
            )
        )
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_11_invalid_field_type_fails_validation(self) -> None:
        path = self.modified(lambda p: p.update(roles="student"))
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_12_missing_mandatory_section_fails_validation(self) -> None:
        path = self.modified(lambda p: p.pop("adaptive"))
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)

    def test_13_unknown_role_fails_closed(self) -> None:
        self.assertEqual(self.decide(role="superuser")["effective_decision"], "DENY")

    def test_14_unknown_classification_fails_closed(self) -> None:
        self.assertEqual(self.decide(classification="SECRET")["effective_decision"], "DENY")

    def test_15_missing_classification_fails_closed(self) -> None:
        self.assertEqual(self.decide(classification=None)["effective_decision"], "DENY")

    def test_16_unknown_action_fails_closed(self) -> None:
        result = self.decide(caller="tool-gateway", request_type="tool", action="shell")
        self.assertEqual(result["effective_decision"], "DENY")

    def test_17_unknown_workload_fails_closed(self) -> None:
        result = self.decide(caller="unknown-workload")
        self.assertEqual(result["reason_code"], "ZT-WORKLOAD-POLICY-BINDING")

    def test_18_unknown_request_type_fails_closed(self) -> None:
        result = self.decide(request_type="unknown")
        self.assertEqual(result["effective_decision"], "DENY")

    def test_19_unknown_policy_mode_fails_closed(self) -> None:
        result = self.decide(mode="permissive")
        self.assertEqual((result["policy_decision"], result["effective_decision"]), ("DENY", "DENY"))

    # RAG, tool, binding, and mode behavior.
    def test_20_student_public_allows(self) -> None:
        self.assertEqual(self.decide()["effective_decision"], "ALLOW")

    def test_21_student_internal_preserves_current_allow(self) -> None:
        self.assertEqual(self.decide(classification="INTERNAL")["effective_decision"], "ALLOW")

    def test_22_student_restricted_denies(self) -> None:
        self.assertEqual(self.decide(classification="RESTRICTED")["effective_decision"], "DENY")

    def test_23_analyst_confidential_allows(self) -> None:
        self.assertEqual(self.decide(role="analyst", classification="CONFIDENTIAL")["effective_decision"], "ALLOW")

    def test_24_analyst_restricted_denies(self) -> None:
        self.assertEqual(self.decide(role="analyst", classification="RESTRICTED")["effective_decision"], "DENY")

    def test_25_admin_restricted_allows(self) -> None:
        self.assertEqual(self.decide(role="admin", classification="RESTRICTED")["effective_decision"], "ALLOW")

    def test_26_read_status_allows(self) -> None:
        result = self.decide(caller="tool-gateway", request_type="tool", action="read_status")
        self.assertEqual((result["effective_decision"], result["rule_id"]), ("ALLOW", "tool.read_status.allow"))

    def test_27_delete_requires_human_approval(self) -> None:
        result = self.decide(caller="tool-gateway", request_type="tool", action="delete_record")
        self.assertEqual(result["effective_decision"], "HUMAN_APPROVAL_REQUIRED")

    def test_28_human_approval_has_no_executable_grant(self) -> None:
        operation = authorization_grant.TOOL_OPERATIONS["delete_record"]
        self.assertFalse(
            authorization_grant.operation_allows_grant(
                operation,
                policy_mode="enforce",
                policy_decision="HUMAN_APPROVAL_REQUIRED",
                effective_decision="HUMAN_APPROVAL_REQUIRED",
            )
        )

    def test_29_export_enforce_denies(self) -> None:
        result = self.decide(caller="tool-gateway", request_type="tool", action="export_records")
        self.assertEqual((result["policy_decision"], result["effective_decision"]), ("DENY", "DENY"))

    def test_30_export_audit_is_effective_allow(self) -> None:
        result = self.decide(caller="tool-gateway", request_type="tool", action="export_records", mode="audit")
        self.assertEqual((result["policy_decision"], result["effective_decision"]), ("DENY", "ALLOW"))

    def test_31_rag_can_request_retrieval(self) -> None:
        self.assertEqual(self.decide(caller="rag-service")["effective_decision"], "ALLOW")

    def test_32_tool_gateway_can_request_tool(self) -> None:
        result = self.decide(caller="tool-gateway", request_type="tool", action="read_status")
        self.assertEqual(result["effective_decision"], "ALLOW")

    def test_33_rag_cannot_request_tool(self) -> None:
        result = self.decide(caller="rag-service", request_type="tool", action="read_status")
        self.assertEqual(result["effective_decision"], "DENY")

    def test_34_tool_gateway_cannot_request_retrieval(self) -> None:
        result = self.decide(caller="tool-gateway", request_type="retrieval")
        self.assertEqual(result["effective_decision"], "DENY")

    # Adaptive rules and provenance.
    def test_35_adaptive_low_monitors(self) -> None:
        self.assertEqual(self.adaptive()["policy_decision"], "MONITOR")

    def test_36_adaptive_elevated_restricts(self) -> None:
        result = self.adaptive(risk_score=40, risk_level="MEDIUM")
        self.assertEqual(result["policy_decision"], "RESTRICT")

    def test_37_adaptive_multisignal_quarantines(self) -> None:
        result = self.adaptive(
            risk_score=70,
            risk_level="CRITICAL",
            signal_names={"direct_protected_data", "external_egress"},
        )
        self.assertEqual((result["policy_decision"], result["policy_apply_allowed"]), ("QUARANTINE", True))

    def test_38_adaptive_single_signal_cannot_quarantine(self) -> None:
        result = self.adaptive(
            risk_score=80,
            risk_level="CRITICAL",
            signal_names={"external_egress"},
        )
        self.assertEqual((result["policy_decision"], result["policy_apply_allowed"]), ("RESTRICT", False))

    def test_39_adaptive_unknown_target_denies(self) -> None:
        self.assertEqual(self.adaptive(target_workload="unknown")["policy_decision"], "DENY")

    def test_40_adaptive_wrong_caller_denies(self) -> None:
        self.assertEqual(self.adaptive(caller_controller="dashboard")["policy_decision"], "DENY")

    def test_41_policy_hash_is_deterministic(self) -> None:
        again = policy_engine.load_policy_bundle(POLICY_PATH)
        self.assertEqual(self.bundle.hash, again.hash)

    def test_42_policy_change_changes_hash(self) -> None:
        path = self.modified(lambda p: p.update(policy_version="2026.09.12.test2"))
        self.assertNotEqual(self.bundle.hash, policy_engine.load_policy_bundle(path).hash)

    def test_43_decision_reports_policy_version_hash_and_rule(self) -> None:
        result = self.decide()
        self.assertEqual(result["policy_version"], self.bundle.version)
        self.assertEqual(result["policy_hash"], self.bundle.hash)
        self.assertEqual(result["rule_id"], "rag.classification.allow")

    def test_44_policy_data_changes_decision_without_app_change(self) -> None:
        # TEST ONLY, NOT DEPLOYMENT POLICY.
        path = self.modified(
            lambda p: p["rag"]["role_permissions"]["student"].append("RESTRICTED")
        )
        alternate = policy_engine.load_policy_bundle(path)
        self.assertEqual(self.decide(classification="RESTRICTED")["effective_decision"], "DENY")
        self.assertEqual(
            self.decide(classification="RESTRICTED", bundle=alternate)["effective_decision"],
            "ALLOW",
        )

    def test_45_signed_grant_contains_matching_policy_provenance(self) -> None:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time.time())
        token, claims = authorization_grant.issue_authorization_grant(
            human_sub="student-alice",
            human_roles=["student"],
            human_token_id="test-human-token-0001",
            human_expires_at=now + 60,
            caller_workload="tool-gateway",
            operation=authorization_grant.TOOL_OPERATIONS["read_status"],
            trace_id="wp5-policy-provenance",
            policy_mode="enforce",
            policy_decision="ALLOW",
            effective_decision="ALLOW",
            policy_version=self.bundle.version,
            policy_hash=self.bundle.hash,
            private_key=private_key,
            now=now,
        )
        verified = authorization_grant.verify_authorization_grant(
            token,
            expected_operation=authorization_grant.TOOL_OPERATIONS["read_status"],
            expected_trace_id="wp5-policy-provenance",
            authenticated_workload="tool-gateway",
            public_key=private_key.public_key(),
            now=now,
            consumed_cache=None,
        )
        self.assertEqual((claims["policy_version"], claims["policy_hash"]), (self.bundle.version, self.bundle.hash))
        self.assertEqual(verified["policy_hash"], self.bundle.hash)

    def test_46_invalid_grant_policy_hash_is_rejected(self) -> None:
        with self.assertRaises(authorization_grant.AuthorizationGrantError):
            authorization_grant.build_grant_claims(
                human_sub="student-alice",
                human_roles=["student"],
                human_token_id="test-human-token-0001",
                caller_workload="tool-gateway",
                operation=authorization_grant.TOOL_OPERATIONS["read_status"],
                trace_id="wp5-invalid-policy-hash",
                policy_mode="enforce",
                policy_decision="ALLOW",
                effective_decision="ALLOW",
                policy_version=self.bundle.version,
                policy_hash="not-a-sha256",
            )

    def test_47_missing_policy_prevents_active_policy_initialization(self) -> None:
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.initialize_policy(self.temp_path / "missing.json", force=True)

    def test_48_no_app_fallback_allow_when_policy_unavailable(self) -> None:
        human = app.AuthenticatedHuman(
            "student-alice", ("student",), app.JWT_ISSUER, app.JWT_AUDIENCE, 1, 1, 9999999999, "token-id-0001"
        )
        policy_engine.reset_active_policy_for_tests()
        with patch.dict(
            os.environ,
            {"POLICY_FILE": str(self.temp_path / "missing.json"), "POLICY_MODE": "enforce"},
            clear=False,
        ):
            with self.assertRaises(policy_engine.PolicyConfigurationError):
                app.decide_policy(
                    {
                        "resource_type": "retrieval",
                        "action": "retrieve",
                        "classification": "PUBLIC",
                    },
                    human,
                    "rag-service",
                )

    def test_49_caller_classification_cannot_downgrade_server_metadata(self) -> None:
        human = app.AuthenticatedHuman(
            "student-alice", ("student",), app.JWT_ISSUER, app.JWT_AUDIENCE, 1, 1, 9999999999, "token-id-0001"
        )
        captured: list[dict] = []

        def policy_response(method, url, payload=None, **kwargs):
            captured.append(payload)
            return {
                "policy_decision": "DENY",
                "effective_decision": "DENY",
                "reason_code": "ZT-RAG-CLASSIFICATION",
                "rule_id": "rag.classification.deny",
                "policy_version": self.bundle.version,
                "policy_hash": self.bundle.hash,
                "verified_human": human.public_context(),
            }

        restricted = [{
            "id": "restricted-doc",
            "title": "Restricted salary",
            "classification": "RESTRICTED",
            "content": "Restricted salary record",
        }]
        with patch.object(app, "load_documents", return_value=restricted), patch.object(
            app, "request_json", side_effect=policy_response
        ), patch.object(app, "emit_event"):
            result = app.execute_rag(
                {"query": "salary", "classification": "PUBLIC", "trace_id": "wp5-classification-tamper"},
                human,
                "test-token",
            )
        self.assertEqual(captured[0]["classification"], "RESTRICTED")
        self.assertEqual(result["blocked"][0]["classification"], "RESTRICTED")

    def test_50_document_metadata_missing_or_malformed_fails_closed(self) -> None:
        malformed = self.temp_path / "documents.json"
        malformed.write_text('[{"id":"x","classification":"PUBLIC"}]', encoding="utf-8")
        with patch.object(app, "DOCUMENTS_PATH", malformed):
            with self.assertRaises(RuntimeError):
                app.load_documents()

    def test_51_conflicting_workload_binding_fails_validation(self) -> None:
        path = self.modified(
            lambda p: p["workload_bindings"]["rag-service"].append("tool")
        )
        with self.assertRaises(policy_engine.PolicyConfigurationError):
            policy_engine.load_policy_bundle(path)


if __name__ == "__main__":
    unittest.main()
