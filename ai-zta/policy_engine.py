#!/usr/bin/env python3
"""Strict, deterministic policy-as-code loader and evaluator.

The module understands a deliberately small JSON schema.  It is not a general
rule language: loading, validation, normalization, hashing, and evaluation are
all explicit and auditable.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any


SUPPORTED_SCHEMA_VERSION = "1"
DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "policies" / "base-policy.json"
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
POLICY_HASH = re.compile(r"[0-9a-f]{64}")
AUTHORIZATION_DECISIONS = {"ALLOW", "DENY", "HUMAN_APPROVAL_REQUIRED"}
ADAPTIVE_DECISIONS = {"MONITOR", "RESTRICT", "QUARANTINE"}
REQUIRED_TOOL_ACTIONS = {"read_status", "delete_record", "export_records"}
REQUIRED_REQUEST_TYPES = {"retrieval", "tool", "egress", "adaptive"}


class PolicyConfigurationError(RuntimeError):
    """The policy artifact is missing, malformed, or unsupported."""


@dataclass(frozen=True)
class PolicyBundle:
    data: dict[str, Any]
    version: str
    hash: str
    source: Path


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyConfigurationError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _fail(path: str, message: str) -> None:
    raise PolicyConfigurationError(f"policy {path}: {message}")


def _exact_fields(value: Any, expected: set[str], path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(path, "must be an object")
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        unknown = sorted(actual - expected)
        _fail(path, f"fields differ (missing={missing}, unknown={unknown})")
    return value


def _string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        _fail(path, "must be a non-empty safe identifier")
    return value


def _unique_strings(value: Any, path: str, *, nonempty: bool = True) -> list[str]:
    if not isinstance(value, list) or (nonempty and not value):
        _fail(path, "must be a non-empty array")
    result = [_string(item, f"{path}[]") for item in value]
    if len(result) != len(set(result)):
        _fail(path, "contains duplicate entries")
    return result


def _boolean(value: Any, path: str) -> bool:
    if type(value) is not bool:
        _fail(path, "must be boolean")
    return value


def _rule(
    value: Any,
    path: str,
    *,
    decisions: set[str] = AUTHORIZATION_DECISIONS,
) -> dict[str, Any]:
    rule = _exact_fields(
        value,
        {"rule_id", "decision", "reason_code", "audit_overridable"},
        path,
    )
    _string(rule["rule_id"], f"{path}.rule_id")
    decision = _string(rule["decision"], f"{path}.decision")
    if decision not in decisions:
        _fail(f"{path}.decision", f"unsupported value {decision!r}")
    _string(rule["reason_code"], f"{path}.reason_code")
    _boolean(rule["audit_overridable"], f"{path}.audit_overridable")
    if decision != "DENY" and rule["audit_overridable"]:
        _fail(path, "only DENY rules may be audit-overridable")
    return rule


def _validate_policy(policy: Any) -> dict[str, Any]:
    top = _exact_fields(
        policy,
        {
            "schema_version",
            "policy_version",
            "roles",
            "classifications",
            "workload_bindings",
            "rag",
            "tools",
            "egress",
            "modes",
            "adaptive",
            "defaults",
        },
        "root",
    )
    if top["schema_version"] != SUPPORTED_SCHEMA_VERSION:
        _fail("schema_version", "unsupported schema version")
    _string(top["policy_version"], "policy_version")
    roles = _unique_strings(top["roles"], "roles")
    classifications = _unique_strings(top["classifications"], "classifications")
    if any(item != item.upper() for item in classifications):
        _fail("classifications", "values must be uppercase")

    bindings = top["workload_bindings"]
    if not isinstance(bindings, dict) or not bindings:
        _fail("workload_bindings", "must be a non-empty object")
    bound_types: set[str] = set()
    binding_count = 0
    for workload, request_types in bindings.items():
        _string(workload, "workload_bindings key")
        values = _unique_strings(request_types, f"workload_bindings.{workload}")
        bound_types.update(values)
        binding_count += len(values)
    if bound_types != REQUIRED_REQUEST_TYPES or binding_count != len(REQUIRED_REQUEST_TYPES):
        _fail("workload_bindings", "must bind each supported request type exactly")

    rag = _exact_fields(top["rag"], {"action", "role_permissions", "allow", "deny"}, "rag")
    _string(rag["action"], "rag.action")
    permissions = rag["role_permissions"]
    if not isinstance(permissions, dict) or set(permissions) != set(roles):
        _fail("rag.role_permissions", "keys must exactly match roles")
    for role, allowed in permissions.items():
        values = _unique_strings(allowed, f"rag.role_permissions.{role}", nonempty=False)
        if not set(values) <= set(classifications):
            _fail(f"rag.role_permissions.{role}", "contains unknown classification")
    if _rule(rag["allow"], "rag.allow")["decision"] != "ALLOW":
        _fail("rag.allow", "must be an ALLOW rule")
    if _rule(rag["deny"], "rag.deny")["decision"] != "DENY":
        _fail("rag.deny", "must be a DENY rule")

    tools = top["tools"]
    if not isinstance(tools, dict) or set(tools) != REQUIRED_TOOL_ACTIONS:
        _fail("tools", f"actions must exactly match {sorted(REQUIRED_TOOL_ACTIONS)}")
    for action, entry in tools.items():
        item = _exact_fields(entry, {"roles", "rule"}, f"tools.{action}")
        allowed_roles = _unique_strings(item["roles"], f"tools.{action}.roles", nonempty=False)
        if not set(allowed_roles) <= set(roles):
            _fail(f"tools.{action}.roles", "contains unknown role")
        _rule(item["rule"], f"tools.{action}.rule")

    egress = top["egress"]
    if not isinstance(egress, dict) or set(egress) != {"internal", "external"}:
        _fail("egress", "must define exactly internal and external")
    for destination, rule in egress.items():
        _rule(rule, f"egress.{destination}")

    modes = top["modes"]
    if not isinstance(modes, dict) or set(modes) != {"audit", "enforce"}:
        _fail("modes", "must define exactly audit and enforce")
    for mode, entry in modes.items():
        item = _exact_fields(entry, {"override_audit_denials"}, f"modes.{mode}")
        _boolean(item["override_audit_denials"], f"modes.{mode}.override_audit_denials")
    if modes["enforce"]["override_audit_denials"] or not modes["audit"]["override_audit_denials"]:
        _fail("modes", "enforce must not override denials and audit must override marked denials")

    adaptive = _exact_fields(
        top["adaptive"], {"risk_levels", "target_workloads", "rules"}, "adaptive"
    )
    risk_levels = _unique_strings(adaptive["risk_levels"], "adaptive.risk_levels")
    _unique_strings(adaptive["target_workloads"], "adaptive.target_workloads")
    rules = adaptive["rules"]
    if not isinstance(rules, list) or not rules:
        _fail("adaptive.rules", "must be a non-empty array")
    minimum_scores: list[int] = []
    for index, raw_rule in enumerate(rules):
        path = f"adaptive.rules[{index}]"
        rule = _exact_fields(
            raw_rule,
            {
                "rule_id",
                "risk_levels",
                "minimum_score",
                "required_signals",
                "decision",
                "reason_code",
                "policy_apply_allowed",
            },
            path,
        )
        _string(rule["rule_id"], f"{path}.rule_id")
        levels = _unique_strings(rule["risk_levels"], f"{path}.risk_levels")
        if not set(levels) <= set(risk_levels):
            _fail(f"{path}.risk_levels", "contains unknown risk level")
        score = rule["minimum_score"]
        if type(score) is not int or not 0 <= score <= 100:
            _fail(f"{path}.minimum_score", "must be an integer from 0 through 100")
        minimum_scores.append(score)
        _unique_strings(rule["required_signals"], f"{path}.required_signals", nonempty=False)
        decision = _string(rule["decision"], f"{path}.decision")
        if decision not in ADAPTIVE_DECISIONS:
            _fail(f"{path}.decision", f"unsupported value {decision!r}")
        _string(rule["reason_code"], f"{path}.reason_code")
        apply_allowed = _boolean(rule["policy_apply_allowed"], f"{path}.policy_apply_allowed")
        if apply_allowed != (decision == "QUARANTINE"):
            _fail(path, "only QUARANTINE may authorize policy application")
    if minimum_scores != sorted(minimum_scores, reverse=True) or len(minimum_scores) != len(set(minimum_scores)):
        _fail("adaptive.rules", "minimum scores must be unique and descending")
    if minimum_scores[-1] != 0:
        _fail("adaptive.rules", "must end with an explicit zero-score rule")

    defaults = _exact_fields(
        top["defaults"],
        {"deny", "workload_binding_deny", "adaptive_target_deny", "adaptive_input_deny"},
        "defaults",
    )
    for name, rule in defaults.items():
        if _rule(rule, f"defaults.{name}")["decision"] != "DENY":
            _fail(f"defaults.{name}", "must be a DENY rule")

    rule_ids: list[str] = []
    rule_ids.extend([rag["allow"]["rule_id"], rag["deny"]["rule_id"]])
    rule_ids.extend(item["rule"]["rule_id"] for item in tools.values())
    rule_ids.extend(item["rule_id"] for item in egress.values())
    rule_ids.extend(item["rule_id"] for item in rules)
    rule_ids.extend(item["rule_id"] for item in defaults.values())
    if len(rule_ids) != len(set(rule_ids)):
        _fail("rules", "rule_id values must be globally unique")
    return top


def load_policy_bundle(path: str | Path) -> PolicyBundle:
    source = Path(path)
    try:
        raw = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyConfigurationError(f"policy file unavailable: {source}") from exc
    try:
        parsed = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except PolicyConfigurationError:
        raise
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PolicyConfigurationError(f"policy JSON is malformed: {source}") from exc
    validated = _validate_policy(parsed)
    normalized = json.dumps(
        validated, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    digest = hashlib.sha256(normalized).hexdigest()
    if not POLICY_HASH.fullmatch(digest):
        raise PolicyConfigurationError("policy hash calculation failed")
    return PolicyBundle(validated, validated["policy_version"], digest, source.resolve())


_ACTIVE_POLICY: PolicyBundle | None = None
_ACTIVE_POLICY_LOCK = threading.Lock()


def initialize_policy(path: str | Path | None = None, *, force: bool = False) -> PolicyBundle:
    """Load exactly one active startup policy; never fall back to embedded rules."""
    global _ACTIVE_POLICY
    with _ACTIVE_POLICY_LOCK:
        if _ACTIVE_POLICY is None or force:
            selected = path or os.getenv("POLICY_FILE") or DEFAULT_POLICY_PATH
            _ACTIVE_POLICY = load_policy_bundle(selected)
        return _ACTIVE_POLICY


def active_policy() -> PolicyBundle:
    return initialize_policy()


def reset_active_policy_for_tests() -> None:
    global _ACTIVE_POLICY
    with _ACTIVE_POLICY_LOCK:
        _ACTIVE_POLICY = None


def _decision(bundle: PolicyBundle, rule: dict[str, Any], mode: str) -> dict[str, Any]:
    decision = rule["decision"]
    effective = decision
    mode_entry = bundle.data["modes"].get(mode)
    if mode_entry is None:
        rule = bundle.data["defaults"]["deny"]
        decision = effective = "DENY"
    elif decision == "DENY" and rule["audit_overridable"] and mode_entry["override_audit_denials"]:
        effective = "ALLOW"
    return {
        "policy_decision": decision,
        "effective_decision": effective,
        "reason_code": rule["reason_code"],
        "rule_id": rule["rule_id"],
        "policy_version": bundle.version,
        "policy_hash": bundle.hash,
        "mode": mode if mode_entry is not None else "invalid",
        "enforced": mode == "enforce" and mode_entry is not None,
    }


def evaluate_authorization(
    bundle: PolicyBundle,
    *,
    caller_workload: Any,
    request_type: Any,
    role: Any,
    mode: Any,
    action: Any = None,
    classification: Any = None,
    destination: Any = None,
) -> dict[str, Any]:
    """Evaluate trusted/canonical authorization context against policy data."""
    data = bundle.data
    if not isinstance(mode, str) or mode not in data["modes"]:
        return _decision(bundle, data["defaults"]["deny"], str(mode))
    if (
        not isinstance(caller_workload, str)
        or not isinstance(request_type, str)
        or request_type not in data["workload_bindings"].get(caller_workload, [])
    ):
        return _decision(bundle, data["defaults"]["workload_binding_deny"], mode)
    if not isinstance(role, str) or role not in data["roles"]:
        return _decision(bundle, data["defaults"]["deny"], mode)

    rule = data["defaults"]["deny"]
    if request_type == "retrieval":
        if action != data["rag"]["action"]:
            rule = data["defaults"]["deny"]
        elif not isinstance(classification, str) or classification not in data["classifications"]:
            rule = data["defaults"]["deny"]
        elif classification in data["rag"]["role_permissions"][role]:
            rule = data["rag"]["allow"]
        else:
            rule = data["rag"]["deny"]
    elif request_type == "tool":
        entry = data["tools"].get(action) if isinstance(action, str) else None
        if entry is not None and role in entry["roles"]:
            rule = entry["rule"]
    elif request_type == "egress":
        if isinstance(destination, str):
            rule = data["egress"].get(destination, rule)
    return _decision(bundle, rule, mode)


def evaluate_adaptive(
    bundle: PolicyBundle,
    *,
    caller_controller: Any,
    target_workload: Any,
    risk_score: Any,
    risk_level: Any,
    signal_names: Any,
) -> dict[str, Any]:
    """Map validated risk context to a deterministic adaptive policy decision."""
    data = bundle.data
    common = {
        "policy_version": bundle.version,
        "policy_hash": bundle.hash,
        "deterministic": True,
    }

    def adaptive_result(rule: dict[str, Any], *, apply_allowed: bool = False) -> dict[str, Any]:
        return {
            **common,
            "policy_decision": rule["decision"],
            "effective_decision": rule["decision"],
            "reason_code": rule["reason_code"],
            "rule_id": rule["rule_id"],
            "policy_apply_allowed": apply_allowed,
        }

    if "adaptive" not in data["workload_bindings"].get(caller_controller, []):
        return adaptive_result(data["defaults"]["workload_binding_deny"])
    if target_workload not in data["adaptive"]["target_workloads"]:
        return adaptive_result(data["defaults"]["adaptive_target_deny"])
    if (
        type(risk_score) is not int
        or not 0 <= risk_score <= 100
        or risk_level not in data["adaptive"]["risk_levels"]
        or not isinstance(signal_names, set)
        or any(not isinstance(item, str) for item in signal_names)
    ):
        return adaptive_result(data["defaults"]["adaptive_input_deny"])
    for rule in data["adaptive"]["rules"]:
        if (
            risk_score >= rule["minimum_score"]
            and risk_level in rule["risk_levels"]
            and set(rule["required_signals"]) <= signal_names
        ):
            return adaptive_result(rule, apply_allowed=rule["policy_apply_allowed"])
    return adaptive_result(data["defaults"]["adaptive_input_deny"])
