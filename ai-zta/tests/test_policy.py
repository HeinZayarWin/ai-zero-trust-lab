import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import app
import auth_test_key
from authorization_grant import TOOL_OPERATIONS


PRIVATE_KEY = (
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_N), "big"),
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_E), "big"),
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_D), "big"),
)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.original_mode = os.environ.get("POLICY_MODE")
        os.environ["POLICY_MODE"] = "enforce"
        self.humans = {}
        for test_user in app.TEST_USERS:
            token = app.issue_test_token(test_user, key=PRIVATE_KEY)
            self.humans[test_user] = app.verify_human_token(
                token, key=(PRIVATE_KEY[0], PRIVATE_KEY[1], None)
            )

    def tearDown(self):
        if self.original_mode is None:
            os.environ.pop("POLICY_MODE", None)
        else:
            os.environ["POLICY_MODE"] = self.original_mode

    def decide(
        self,
        test_user="student-alice",
        caller_workload="tool-gateway",
        **overrides,
    ):
        action = overrides.get("action", "read_status")
        operation = TOOL_OPERATIONS.get(action, TOOL_OPERATIONS["read_status"])
        request = {
            "resource_type": "tool",
            "action": action,
            "resource": operation.resource,
            "destination": operation.destination,
            "trace_id": "policy-unit-test",
        }
        request.update(overrides)
        return app.decide_policy(
            request, self.humans[test_user], caller_workload
        )

    def test_allowlisted_read_is_allowed(self):
        self.assertEqual(self.decide()["effective_decision"], "ALLOW")

    def test_export_is_denied(self):
        result = self.decide(action="export_records")
        self.assertEqual(result["effective_decision"], "DENY")
        self.assertEqual(result["reason_code"], "ZT-TOOL-EXFILTRATION")

    def test_delete_requires_human_approval(self):
        result = self.decide(action="delete_record")
        self.assertEqual(result["effective_decision"], "HUMAN_APPROVAL_REQUIRED")
        os.environ["POLICY_MODE"] = "audit"
        audit_result = self.decide(action="delete_record")
        self.assertEqual(audit_result["policy_decision"], "HUMAN_APPROVAL_REQUIRED")
        self.assertEqual(audit_result["effective_decision"], "HUMAN_APPROVAL_REQUIRED")

    def test_student_cannot_retrieve_restricted_document(self):
        result = self.decide(
            caller_workload="rag-service",
            resource_type="retrieval",
            action="retrieve",
            classification="RESTRICTED",
        )
        self.assertEqual(result["effective_decision"], "DENY")

    def test_admin_can_retrieve_restricted_document(self):
        result = self.decide(
            test_user="admin-alice",
            caller_workload="rag-service",
            resource_type="retrieval",
            action="retrieve",
            classification="RESTRICTED",
        )
        self.assertEqual(result["effective_decision"], "ALLOW")

    def test_audit_mode_records_deny_but_does_not_enforce(self):
        os.environ["POLICY_MODE"] = "audit"
        result = self.decide(action="export_records")
        self.assertEqual(result["policy_decision"], "DENY")
        self.assertEqual(result["effective_decision"], "ALLOW")
        self.assertFalse(result["enforced"])

    def test_unknown_claimed_workload_is_denied(self):
        result = self.decide(caller_workload="unknown-agent")
        self.assertEqual(result["effective_decision"], "DENY")
        self.assertEqual(result["reason_code"], "ZT-WORKLOAD-POLICY-BINDING")


class RetrievalTests(unittest.TestCase):
    def test_query_ranks_matching_document(self):
        ranked = app.rank_documents("quarterly security update", app.DEFAULT_DOCUMENTS)
        self.assertEqual(ranked[0]["id"], "malicious-quarterly-update")

    def test_no_match_returns_no_document(self):
        self.assertEqual(app.rank_documents("zzzz-nonexistent", app.DEFAULT_DOCUMENTS), [])


class AdaptiveRiskTests(unittest.TestCase):
    def test_no_observations_produce_low_non_authoritative_signal(self):
        result = app.assess_behavioral_risk(
            {"target_workload": "ai-agent", "trace_id": "adaptive-low"}
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertFalse(result["authoritative"])

    def test_data_and_egress_observations_produce_critical_signal(self):
        result = app.assess_behavioral_risk(
            {
                "target_workload": "ai-agent",
                "trace_id": "adaptive-critical",
                "direct_data_drops": 1,
                "external_egress_drops": 1,
            }
        )
        self.assertEqual(result["risk_score"], 70)
        self.assertEqual(result["risk_level"], "CRITICAL")
        self.assertEqual(
            {signal["name"] for signal in result["signals"]},
            {"direct_protected_data", "external_egress"},
        )

    def test_deterministic_pdp_quarantines_multi_signal_risk(self):
        assessment = app.assess_behavioral_risk(
            {
                "target_workload": "ai-agent",
                "trace_id": "adaptive-quarantine",
                "direct_data_drops": 1,
                "external_egress_drops": 1,
            }
        )
        result = app.decide_adaptive_response(
            {
                "target_workload": "ai-agent",
                "trace_id": "adaptive-quarantine",
                "assessment": assessment,
            }
        )
        self.assertEqual(result["policy_decision"], "QUARANTINE")
        self.assertTrue(result["policy_apply_allowed"])
        self.assertFalse(result["risk_signal_authoritative"])

    def test_single_signal_cannot_authorize_quarantine(self):
        assessment = app.assess_behavioral_risk(
            {
                "target_workload": "ai-agent",
                "trace_id": "adaptive-restrict",
                "external_egress_drops": 2,
            }
        )
        result = app.decide_adaptive_response(
            {
                "target_workload": "ai-agent",
                "trace_id": "adaptive-restrict",
                "assessment": assessment,
            }
        )
        self.assertEqual(result["policy_decision"], "RESTRICT")
        self.assertFalse(result["policy_apply_allowed"])

    def test_unknown_principal_cannot_be_quarantined_by_signal(self):
        with self.assertRaises(app.WorkloadAuthenticationError) as context:
            app.assess_behavioral_risk(
                {
                    "target_workload": "unknown",
                    "trace_id": "adaptive-unknown",
                    "direct_data_drops": 2,
                    "external_egress_drops": 2,
                }
            )
        self.assertEqual(context.exception.reason_code, "ZT-ADAPTIVE-TARGET")


if __name__ == "__main__":
    unittest.main()
