#!/usr/bin/env python3
"""Signed, request-bound authorization grants for protected tool operations.

The grant is a compact JWS using RSASSA-PKCS1-v1_5 with SHA-256 (RS256).
Human JWTs, workload certificates, and authorization grants deliberately use
separate keys and validation paths.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


GRANT_ALGORITHM = "RS256"
GRANT_TYPE = "JWT"
GRANT_ISSUER = "urn:nisec:ai-zta:policy-engine"
GRANT_AUDIENCE = "urn:nisec:ai-zta:protected-data"
GRANT_TTL_SECONDS = 20
GRANT_CLOCK_SKEW_SECONDS = 2
GRANT_MAX_BYTES = 8_192
DEFAULT_PRIVATE_KEY_FILE = "/var/run/ai-zta/policy-grant-signing/private.pem"
DEFAULT_PUBLIC_KEY_FILE = "/var/run/ai-zta/policy-grant-verification/public.pem"
AUTHORIZATION_GRANT_HEADER = "X-AI-ZTA-Authorization-Grant"
TRACE_ID_HEADER = "X-AI-ZTA-Trace-ID"

TRACE_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
TOKEN_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{8,128}")
POLICY_VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
POLICY_HASH_PATTERN = re.compile(r"[0-9a-f]{64}")
APPROVED_HUMAN_ROLES = frozenset({"student", "analyst", "admin"})
FORBIDDEN_TOOL_TARGET_FIELDS = frozenset(
    {"url", "uri", "endpoint", "host", "hostname", "port", "scheme"}
)


class ToolRequestError(Exception):
    """A proposed tool operation is outside the closed execution model."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.status = 403
        self.reason_code = reason_code
        self.message = message


class AuthorizationGrantError(Exception):
    """A grant is absent, invalid, mismatched, or already consumed."""

    def __init__(self, status: int, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.reason_code = reason_code
        self.message = message


class AuthorizationGrantConfigurationError(RuntimeError):
    """Required signing or verification material is unavailable or invalid."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.status = 503
        self.reason_code = reason_code
        self.message = message


@dataclass(frozen=True)
class ToolOperation:
    action: str
    resource: str
    destination: str
    requested_destination: str
    method: str
    path: str


TOOL_OPERATIONS: Mapping[str, ToolOperation] = MappingProxyType(
    {
        "read_status": ToolOperation(
            action="read_status",
            resource="protected-data/status",
            destination="protected-data",
            requested_destination="internal",
            method="GET",
            path="/status",
        ),
        "delete_record": ToolOperation(
            action="delete_record",
            resource="protected-data/delete",
            destination="protected-data",
            requested_destination="internal",
            method="POST",
            path="/delete",
        ),
        "export_records": ToolOperation(
            action="export_records",
            resource="protected-data/records",
            destination="exfil-simulator",
            requested_destination="external",
            method="GET",
            path="/records",
        ),
    }
)
HTTP_OPERATION_INDEX: Mapping[tuple[str, str], ToolOperation] = MappingProxyType(
    {(operation.method, operation.path): operation for operation in TOOL_OPERATIONS.values()}
)


def validate_trace_id(value: Any) -> str:
    if not isinstance(value, str) or not TRACE_ID_PATTERN.fullmatch(value):
        raise ToolRequestError(
            "ZT-TOOL-TRACE",
            "trace_id must be a non-empty bounded identifier",
        )
    return value


def canonicalize_tool_request(payload: dict[str, Any]) -> ToolOperation:
    """Resolve untrusted intent without accepting a caller-supplied endpoint."""
    forbidden = FORBIDDEN_TOOL_TARGET_FIELDS.intersection(payload)
    if forbidden:
        raise ToolRequestError(
            "ZT-TOOL-DESTINATION",
            "network locations are not accepted in tool requests",
        )
    action = payload.get("action")
    if not isinstance(action, str) or action not in TOOL_OPERATIONS:
        raise ToolRequestError(
            "ZT-TOOL-NOT-ALLOWLISTED",
            "tool action is not in the closed allowlist",
        )
    operation = TOOL_OPERATIONS[action]
    requested_destination = payload.get("destination")
    if (
        requested_destination is not None
        and requested_destination != operation.requested_destination
    ):
        raise ToolRequestError(
            "ZT-TOOL-DESTINATION",
            "tool destination does not match the server-controlled action mapping",
        )
    requested_resource = payload.get("resource")
    if requested_resource is not None and requested_resource != operation.resource:
        raise ToolRequestError(
            "ZT-TOOL-RESOURCE",
            "tool resource does not match the server-controlled action mapping",
        )
    return operation


def canonical_policy_operation(payload: dict[str, Any]) -> ToolOperation:
    """Require the Tool Gateway's PDP request to contain the exact canonical tuple."""
    action = payload.get("action")
    if not isinstance(action, str) or action not in TOOL_OPERATIONS:
        raise ToolRequestError(
            "ZT-TOOL-NOT-ALLOWLISTED",
            "tool action is not in the closed allowlist",
        )
    operation = TOOL_OPERATIONS[action]
    if payload.get("resource") != operation.resource:
        raise ToolRequestError(
            "ZT-TOOL-RESOURCE",
            "PDP resource does not match the canonical tool mapping",
        )
    if payload.get("destination") != operation.destination:
        raise ToolRequestError(
            "ZT-TOOL-DESTINATION",
            "PDP destination does not match the canonical tool mapping",
        )
    validate_trace_id(payload.get("trace_id"))
    return operation


def operation_for_http_request(method: str, path: str) -> ToolOperation:
    operation = HTTP_OPERATION_INDEX.get((method.upper(), path))
    if operation is None:
        raise AuthorizationGrantError(
            403,
            "ZT-GRANT-OPERATION",
            "authorization grant cannot be used for this HTTP operation",
        )
    return operation


def operation_allows_grant(
    operation: ToolOperation,
    *,
    policy_mode: str,
    policy_decision: str,
    effective_decision: str,
) -> bool:
    """Allow only the two intentionally executable policy tuples."""
    if operation.action == "read_status":
        return (
            policy_mode in {"audit", "enforce"}
            and policy_decision == "ALLOW"
            and effective_decision == "ALLOW"
        )
    if operation.action == "export_records":
        return (
            policy_mode == "audit"
            and policy_decision == "DENY"
            and effective_decision == "ALLOW"
        )
    # No completed approval workflow exists for delete_record.
    return False


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    if not value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("invalid base64url")
    try:
        return base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64url") from exc


def _json_object(value: bytes) -> dict[str, Any]:
    def no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("duplicate JSON member")
            result[key] = item
        return result

    decoded = json.loads(value.decode("utf-8"), object_pairs_hook=no_duplicate_pairs)
    if not isinstance(decoded, dict):
        raise ValueError("JSON object required")
    return decoded


def _read_required_file(environment_name: str, default_path: str) -> bytes:
    configured = os.getenv(environment_name, default_path)
    if not configured:
        raise AuthorizationGrantConfigurationError(
            "ZT-GRANT-CONFIG", "authorization grant key path is missing"
        )
    try:
        return Path(configured).read_bytes()
    except OSError as exc:
        raise AuthorizationGrantConfigurationError(
            "ZT-GRANT-CONFIG", "authorization grant key file is unavailable"
        ) from exc


def load_signing_private_key(
    pem: bytes | None = None,
) -> rsa.RSAPrivateKey:
    material = (
        _read_required_file("POLICY_GRANT_PRIVATE_KEY_FILE", DEFAULT_PRIVATE_KEY_FILE)
        if pem is None
        else pem
    )
    try:
        key = serialization.load_pem_private_key(material, password=None)
    except (TypeError, ValueError) as exc:
        raise AuthorizationGrantConfigurationError(
            "ZT-GRANT-SIGNING-CONFIG",
            "Policy Engine authorization signing key is invalid",
        ) from exc
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise AuthorizationGrantConfigurationError(
            "ZT-GRANT-SIGNING-CONFIG",
            "Policy Engine authorization signing key must be RSA-2048 or stronger",
        )
    return key


def load_verification_public_key(
    pem: bytes | None = None,
) -> rsa.RSAPublicKey:
    material = (
        _read_required_file("POLICY_GRANT_PUBLIC_KEY_FILE", DEFAULT_PUBLIC_KEY_FILE)
        if pem is None
        else pem
    )
    try:
        key = serialization.load_pem_public_key(material)
    except (TypeError, ValueError) as exc:
        raise AuthorizationGrantConfigurationError(
            "ZT-GRANT-VERIFICATION-CONFIG",
            "Protected Data authorization verification key is invalid",
        ) from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise AuthorizationGrantConfigurationError(
            "ZT-GRANT-VERIFICATION-CONFIG",
            "Protected Data authorization verification key must be RSA-2048 or stronger",
        )
    return key


def sign_grant_claims(
    claims: dict[str, Any], private_key: rsa.RSAPrivateKey
) -> str:
    header = {"alg": GRANT_ALGORITHM, "typ": GRANT_TYPE}
    encoded_header = _b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    encoded_claims = _b64url_encode(
        json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{encoded_header}.{encoded_claims}".encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{encoded_header}.{encoded_claims}.{_b64url_encode(signature)}"


def build_grant_claims(
    *,
    human_sub: str,
    human_roles: list[str] | tuple[str, ...],
    human_token_id: str,
    caller_workload: str,
    operation: ToolOperation,
    trace_id: str,
    policy_mode: str,
    policy_decision: str,
    effective_decision: str,
    policy_version: str,
    policy_hash: str,
    human_expires_at: int | None = None,
    now: int | None = None,
    jti: str | None = None,
) -> dict[str, Any]:
    if (
        not isinstance(policy_version, str)
        or not POLICY_VERSION_PATTERN.fullmatch(policy_version)
        or not isinstance(policy_hash, str)
        or not POLICY_HASH_PATTERN.fullmatch(policy_hash)
    ):
        raise AuthorizationGrantError(
            403,
            "ZT-GRANT-POLICY",
            "authorization grant policy provenance is invalid",
        )
    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + GRANT_TTL_SECONDS
    if human_expires_at is not None:
        expires_at = min(expires_at, human_expires_at)
    return {
        "iss": GRANT_ISSUER,
        "aud": GRANT_AUDIENCE,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": expires_at,
        "jti": jti or str(uuid.uuid4()),
        "human_sub": human_sub,
        "human_roles": list(human_roles),
        "human_token_id": human_token_id,
        "caller_workload": caller_workload,
        "action": operation.action,
        "resource": operation.resource,
        "destination": operation.destination,
        "trace_id": validate_trace_id(trace_id),
        "policy_version": policy_version,
        "policy_hash": policy_hash,
        "policy_mode": policy_mode,
        "policy_decision": policy_decision,
        "effective_decision": effective_decision,
    }


def issue_authorization_grant(
    *,
    human_sub: str,
    human_roles: list[str] | tuple[str, ...],
    human_token_id: str,
    human_expires_at: int,
    caller_workload: str,
    operation: ToolOperation,
    trace_id: str,
    policy_mode: str,
    policy_decision: str,
    effective_decision: str,
    policy_version: str,
    policy_hash: str,
    private_key: rsa.RSAPrivateKey | None = None,
    now: int | None = None,
) -> tuple[str, dict[str, Any]]:
    if caller_workload != "tool-gateway" or not operation_allows_grant(
        operation,
        policy_mode=policy_mode,
        policy_decision=policy_decision,
        effective_decision=effective_decision,
    ):
        raise AuthorizationGrantError(
            403,
            "ZT-GRANT-NONEXECUTABLE",
            "authorization grants are issued only for executable Tool Gateway decisions",
        )
    issued_at = int(time.time()) if now is None else now
    if type(human_expires_at) is not int or human_expires_at <= issued_at:
        raise AuthorizationGrantError(
            403,
            "ZT-GRANT-HUMAN-EXPIRED",
            "authorization grant cannot outlive an expired human authorization",
        )
    claims = build_grant_claims(
        human_sub=human_sub,
        human_roles=human_roles,
        human_token_id=human_token_id,
        human_expires_at=human_expires_at,
        caller_workload=caller_workload,
        operation=operation,
        trace_id=trace_id,
        policy_mode=policy_mode,
        policy_decision=policy_decision,
        effective_decision=effective_decision,
        policy_version=policy_version,
        policy_hash=policy_hash,
        now=issued_at,
    )
    signing_key = private_key or load_signing_private_key()
    return sign_grant_claims(claims, signing_key), claims


REQUIRED_GRANT_CLAIMS = frozenset(
    {
        "iss",
        "aud",
        "iat",
        "nbf",
        "exp",
        "jti",
        "human_sub",
        "human_roles",
        "human_token_id",
        "caller_workload",
        "action",
        "resource",
        "destination",
        "trace_id",
        "policy_version",
        "policy_hash",
        "policy_mode",
        "policy_decision",
        "effective_decision",
    }
)


class ConsumedGrantCache:
    """Atomic, bounded one-time-use state for a single Protected Data process."""

    def __init__(self, maximum_entries: int = 10_000) -> None:
        self.maximum_entries = maximum_entries
        self._lock = threading.Lock()
        self._consumed: dict[str, int] = {}

    def consume(self, grant_id: str, expires_at: int, *, now: int) -> None:
        with self._lock:
            stale = [
                item
                for item, expiry in self._consumed.items()
                if expiry <= now - GRANT_CLOCK_SKEW_SECONDS
            ]
            for item in stale:
                del self._consumed[item]
            if grant_id in self._consumed:
                raise AuthorizationGrantError(
                    403,
                    "ZT-GRANT-REPLAY",
                    "authorization grant has already been consumed",
                )
            if len(self._consumed) >= self.maximum_entries:
                raise AuthorizationGrantError(
                    503,
                    "ZT-GRANT-REPLAY-CACHE",
                    "authorization replay protection is unavailable",
                )
            self._consumed[grant_id] = expires_at

    def clear(self) -> None:
        with self._lock:
            self._consumed.clear()


CONSUMED_GRANTS = ConsumedGrantCache()


def verify_authorization_grant(
    token: str | None,
    *,
    expected_operation: ToolOperation,
    expected_trace_id: str | None,
    authenticated_workload: str,
    public_key: rsa.RSAPublicKey | None = None,
    now: int | None = None,
    consumed_cache: ConsumedGrantCache | None = CONSUMED_GRANTS,
) -> dict[str, Any]:
    if not token:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-MISSING", "a signed authorization grant is required"
        )
    if not isinstance(token, str) or len(token.encode("utf-8")) > GRANT_MAX_BYTES:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-MALFORMED", "authorization grant is malformed"
        )
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-MALFORMED", "authorization grant is malformed"
        )
    try:
        header = _json_object(_b64url_decode(parts[0]))
        claims = _json_object(_b64url_decode(parts[1]))
        signature = _b64url_decode(parts[2])
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-MALFORMED", "authorization grant is malformed"
        ) from exc
    if header != {"alg": GRANT_ALGORITHM, "typ": GRANT_TYPE}:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-ALGORITHM", "authorization grant algorithm or type is invalid"
        )
    verification_key = public_key or load_verification_public_key()
    try:
        verification_key.verify(
            signature,
            f"{parts[0]}.{parts[1]}".encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-SIGNATURE", "authorization grant signature is invalid"
        ) from exc

    if set(claims) != REQUIRED_GRANT_CLAIMS:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-CLAIMS", "authorization grant claim set is invalid"
        )
    if claims["iss"] != GRANT_ISSUER:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-ISSUER", "authorization grant issuer is invalid"
        )
    if claims["aud"] != GRANT_AUDIENCE:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-AUDIENCE", "authorization grant audience is invalid"
        )

    numeric: dict[str, int] = {}
    for name in ("iat", "nbf", "exp"):
        value = claims[name]
        if type(value) is not int:
            raise AuthorizationGrantError(
                403, "ZT-GRANT-CLAIMS", f"authorization grant {name} is invalid"
            )
        numeric[name] = value
    current_time = int(time.time()) if now is None else now
    if numeric["iat"] > current_time + GRANT_CLOCK_SKEW_SECONDS:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-IAT", "authorization grant issued-at time is invalid"
        )
    if numeric["nbf"] > current_time + GRANT_CLOCK_SKEW_SECONDS:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-NOT-BEFORE", "authorization grant is not yet valid"
        )
    if numeric["exp"] <= current_time - GRANT_CLOCK_SKEW_SECONDS:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-EXPIRED", "authorization grant is expired"
        )
    if (
        numeric["exp"] <= numeric["iat"]
        or numeric["exp"] - numeric["iat"] > GRANT_TTL_SECONDS
        or numeric["nbf"] < numeric["iat"] - GRANT_CLOCK_SKEW_SECONDS
        or numeric["nbf"] > numeric["iat"] + GRANT_CLOCK_SKEW_SECONDS
    ):
        raise AuthorizationGrantError(
            403, "ZT-GRANT-LIFETIME", "authorization grant lifetime is invalid"
        )

    grant_id = claims["jti"]
    try:
        parsed_grant_id = uuid.UUID(grant_id, version=4)
    except (AttributeError, TypeError, ValueError) as exc:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-JTI", "authorization grant identifier is invalid"
        ) from exc
    if str(parsed_grant_id) != grant_id:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-JTI", "authorization grant identifier is invalid"
        )
    human_sub = claims["human_sub"]
    roles = claims["human_roles"]
    if (
        not isinstance(human_sub, str)
        or not TOKEN_ID_PATTERN.fullmatch(human_sub)
        or not isinstance(roles, list)
        or len(roles) != 1
        or not isinstance(roles[0], str)
        or roles[0] not in APPROVED_HUMAN_ROLES
        or not isinstance(claims["human_token_id"], str)
        or not TOKEN_ID_PATTERN.fullmatch(claims["human_token_id"])
    ):
        raise AuthorizationGrantError(
            403, "ZT-GRANT-HUMAN", "authorization grant human context is invalid"
        )
    if claims["caller_workload"] != authenticated_workload:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-CALLER", "authorization grant workload binding is invalid"
        )
    if authenticated_workload != "tool-gateway":
        raise AuthorizationGrantError(
            403, "ZT-GRANT-CALLER", "authorization grant requires Tool Gateway"
        )
    if claims["action"] != expected_operation.action:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-ACTION", "authorization grant action does not match the request"
        )
    if claims["resource"] != expected_operation.resource:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-RESOURCE", "authorization grant resource does not match the request"
        )
    if claims["destination"] != expected_operation.destination:
        raise AuthorizationGrantError(
            403,
            "ZT-GRANT-DESTINATION",
            "authorization grant destination does not match the request",
        )
    try:
        trace_id = validate_trace_id(expected_trace_id)
    except ToolRequestError as exc:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-TRACE", "request trace binding is missing or invalid"
        ) from exc
    if claims["trace_id"] != trace_id:
        raise AuthorizationGrantError(
            403, "ZT-GRANT-TRACE", "authorization grant trace does not match the request"
        )
    if (
        not isinstance(claims["policy_version"], str)
        or not POLICY_VERSION_PATTERN.fullmatch(claims["policy_version"])
        or not isinstance(claims["policy_hash"], str)
        or not POLICY_HASH_PATTERN.fullmatch(claims["policy_hash"])
    ):
        raise AuthorizationGrantError(
            403, "ZT-GRANT-POLICY", "authorization grant policy provenance is invalid"
        )
    for name in ("policy_mode", "policy_decision", "effective_decision"):
        if not isinstance(claims[name], str):
            raise AuthorizationGrantError(
                403, "ZT-GRANT-CLAIMS", "authorization grant decision context is invalid"
            )
    if not operation_allows_grant(
        expected_operation,
        policy_mode=claims["policy_mode"],
        policy_decision=claims["policy_decision"],
        effective_decision=claims["effective_decision"],
    ):
        raise AuthorizationGrantError(
            403,
            "ZT-GRANT-DECISION",
            "authorization grant does not represent an executable policy decision",
        )
    if consumed_cache is not None:
        consumed_cache.consume(grant_id, numeric["exp"], now=current_time)
    return claims
