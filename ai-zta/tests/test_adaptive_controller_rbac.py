"""WP7 static, lifecycle, and credential-boundary regression tests."""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path


APP_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = APP_ROOT.parent
sys.path.insert(0, str(APP_ROOT))

import bootstrap_workload_pki
import policy_engine
import workload_tls


class AdaptiveControllerRbacTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rbac = (APP_ROOT / "k8s" / "05-adaptive-controller-rbac.yaml").read_text(
            encoding="utf-8"
        )
        self.deploy = (APP_ROOT / "scripts" / "deploy.ps1").read_text(encoding="utf-8")
        self.invoke = (APP_ROOT / "scripts" / "invoke-adaptive-defense.ps1").read_text(
            encoding="utf-8"
        )
        self.restore = (APP_ROOT / "scripts" / "restore-adaptive-defense.ps1").read_text(
            encoding="utf-8"
        )

    def test_01_controller_uri_is_distinct_from_service_account_uri(self) -> None:
        self.assertEqual(
            workload_tls.canonical_workload_uri("adaptive-controller"),
            "spiffe://ai-zta.local/controller/adaptive-controller",
        )

    def test_02_controller_certificate_is_client_only_and_validated(self) -> None:
        bundle = bootstrap_workload_pki.generate_bundle()
        material = bootstrap_workload_pki.issue_controller_client(bundle["ca"])
        result = bootstrap_workload_pki.validate_controller_client(material)
        self.assertTrue(result["valid"])
        self.assertTrue(result["client_auth_only"])
        self.assertEqual(result["identity"], bootstrap_workload_pki.CONTROLLER_IDENTITY)

    def test_03_policy_binds_adaptive_only_to_controller(self) -> None:
        bundle = policy_engine.load_policy_bundle(APP_ROOT / "policies" / "base-policy.json")
        self.assertEqual(bundle.data["workload_bindings"]["adaptive-controller"], ["adaptive"])
        self.assertNotIn("adaptive", bundle.data["workload_bindings"].get("dashboard", []))

    def test_04_rbac_uses_namespaced_role_and_rolebinding(self) -> None:
        self.assertIn("kind: Role\n", self.rbac)
        self.assertIn("kind: RoleBinding\n", self.rbac)
        self.assertNotIn("kind: ClusterRole", self.rbac)
        self.assertNotIn("kind: ClusterRoleBinding", self.rbac)
        self.assertGreaterEqual(self.rbac.count("namespace: ai-zero-trust"), 3)

    def test_05_rbac_is_exact_resource_name_get_and_patch_only(self) -> None:
        compact = re.sub(r"\s+", " ", self.rbac)
        self.assertIn('apiGroups: ["cilium.io"]', compact)
        self.assertIn('resources: ["ciliumnetworkpolicies"]', compact)
        self.assertIn('resourceNames: ["adaptive-quarantine-ai-agent"]', compact)
        self.assertIn('verbs: ["get", "patch"]', compact)
        for forbidden in ('"create"', '"delete"', '"list"', '"watch"', '"update"', '"*"'):
            self.assertNotIn(forbidden, self.rbac)

    def test_06_rbac_contains_no_secret_workload_or_rbac_resource(self) -> None:
        for forbidden in (
            "secrets",
            "pods",
            "deployments",
            "roles",
            "rolebindings",
            "clusterroles",
            "serviceaccounts/token",
            "networkpolicies.networking.k8s.io",
        ):
            self.assertNotIn(forbidden, self.rbac.lower())

    def test_07_runtime_service_account_disables_token_automount(self) -> None:
        self.assertRegex(
            self.rbac,
            r"(?s)kind: ServiceAccount.*?name: adaptive-controller.*?automountServiceAccountToken: false",
        )

    def test_08_existing_workload_token_automount_posture_is_preserved(self) -> None:
        deployments = (APP_ROOT / "k8s" / "04-deployments.yaml").read_text(encoding="utf-8")
        self.assertEqual(deployments.count("automountServiceAccountToken: false"), 9)
        self.assertNotIn("adaptive-controller-mtls", deployments)

    def test_09_quarantine_is_preprovisioned_inactive(self) -> None:
        manifest = (APP_ROOT / "k8s" / "20-adaptive-quarantine.yaml").read_text(
            encoding="utf-8"
        )
        self.assertIn("name: adaptive-quarantine-ai-agent", manifest)
        self.assertIn("quarantine-state: inactive", manifest)
        self.assertIn('adaptive-quarantine-active: "true"', manifest)
        self.assertIn("app: ai-agent", manifest)

    def test_10_active_and_inactive_patches_replace_only_reviewed_object_state(self) -> None:
        active = json.loads(
            (APP_ROOT / "k8s" / "21-adaptive-quarantine-active-patch.json").read_text()
        )
        inactive = json.loads(
            (APP_ROOT / "k8s" / "22-adaptive-quarantine-inactive-patch.json").read_text()
        )
        self.assertEqual(active[1]["value"]["endpointSelector"]["matchLabels"], {"app": "ai-agent"})
        self.assertEqual(active[1]["value"]["egressDeny"], [{"toEntities": ["all"]}])
        self.assertEqual(
            inactive[1]["value"]["endpointSelector"]["matchLabels"],
            {"app": "ai-agent", "lab.openai.local/adaptive-quarantine-active": "true"},
        )

    def test_11_deployment_preprovisions_rbac_and_inactive_object(self) -> None:
        self.assertIn('"05-adaptive-controller-rbac.yaml"', self.deploy)
        self.assertIn('"20-adaptive-quarantine.yaml"', self.deploy)
        self.assertIn('"bootstrap-adaptive-controller.ps1"', self.deploy)

    def test_12_enforcement_and_restore_use_only_controller_kubeconfig_for_patch(self) -> None:
        for script in (self.invoke, self.restore):
            patch_lines = [line for line in script.splitlines() if " patch `" in line]
            self.assertEqual(len(patch_lines), 1)
            self.assertIn("--kubeconfig $ControllerKubeconfig", patch_lines[0])
            self.assertNotRegex(script, r"kubectl --context \$OperatorContext[^\n]*(apply|delete|patch)")

    def test_13_runtime_scripts_have_no_admin_fallback(self) -> None:
        combined = self.invoke + self.restore
        self.assertNotIn("cluster-admin", combined)
        self.assertNotRegex(combined, r"(?i)(fallback|retry).*--context")
        self.assertIn("no broader credential will be used", combined)

    def test_14_runtime_credentials_are_source_control_ignored(self) -> None:
        ignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("ai-zta/runtime/", ignore)

    def test_15_controller_bootstrap_does_not_echo_secrets(self) -> None:
        bootstrap = (APP_ROOT / "scripts" / "bootstrap-adaptive-controller.ps1").read_text(
            encoding="utf-8"
        )
        self.assertNotRegex(bootstrap, r"Write-(Host|Output).*ControllerToken")
        self.assertNotRegex(bootstrap, r"Write-(Host|Output).*PrivateKey")
        self.assertIn("create token", bootstrap)
        self.assertIn("adaptive-controller.kubeconfig", bootstrap)


if __name__ == "__main__":
    unittest.main()
