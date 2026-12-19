#!/usr/bin/env python3
"""Strict workload mTLS helpers for the local AI-ZTA lab.

The certificate URI SAN is the authoritative application workload identity.
DNS/IP SAN validation remains enabled independently for server authentication.
"""

from __future__ import annotations

import http.client
import json
import os
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlsplit, urlunsplit

from cryptography import x509
from cryptography.x509.oid import ExtensionOID


WORKLOAD_NAMESPACE = "ai-zero-trust"
WORKLOAD_TRUST_DOMAIN = "ai-zta.local"
WORKLOAD_NAMES = (
    "dashboard",
    "ai-agent",
    "rag-service",
    "policy-engine",
    "tool-gateway",
    "protected-data",
    "telemetry",
    "risk-engine",
    "adaptive-controller",
)
APP_ROLE_TO_WORKLOAD = {
    "dashboard": "dashboard",
    "agent": "ai-agent",
    "rag": "rag-service",
    "policy": "policy-engine",
    "tool": "tool-gateway",
    "protected-data": "protected-data",
    "telemetry": "telemetry",
    "risk": "risk-engine",
}
DEFAULT_CERT_FILE = "/var/run/ai-zta/mtls/tls.crt"
DEFAULT_KEY_FILE = "/var/run/ai-zta/mtls/tls.key"
DEFAULT_CA_FILE = "/var/run/ai-zta/mtls/ca.crt"


class WorkloadAuthenticationError(Exception):
    """Stable application response for an authenticated-transport identity error."""

    def __init__(self, status: int, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.reason_code = reason_code
        self.message = message


class WorkloadTLSConfigurationError(RuntimeError):
    """Raised when a required workload TLS configuration cannot be used."""


class WorkloadPeerVerificationError(RuntimeError):
    """Raised when a trusted server certificate has the wrong workload URI SAN."""


class WorkloadTLSHandshakeError(RuntimeError):
    """Raised when TLS authentication or negotiation fails."""


class WorkloadNetworkError(RuntimeError):
    """Raised when the destination is not reachable at the network layer."""


class WorkloadHTTPError(RuntimeError):
    """HTTP failure returned after successful transport authentication."""

    def __init__(self, status: int, url: str, body: str) -> None:
        super().__init__(f"HTTP {status} from {url}: {body}")
        self.status = status
        self.url = url
        self.body = body


def canonical_workload_uri(workload: str) -> str:
    if workload not in WORKLOAD_NAMES:
        raise ValueError(f"unknown internal workload: {workload}")
    if workload == "adaptive-controller":
        return f"spiffe://{WORKLOAD_TRUST_DOMAIN}/controller/adaptive-controller"
    return (
        f"spiffe://{WORKLOAD_TRUST_DOMAIN}/ns/{WORKLOAD_NAMESPACE}/sa/{workload}"
    )


URI_TO_WORKLOAD = {canonical_workload_uri(name): name for name in WORKLOAD_NAMES}


def configured_workload_identity(app_role: str | None = None) -> str:
    role = app_role or os.getenv("APP_ROLE", "")
    expected = APP_ROLE_TO_WORKLOAD.get(role)
    configured = os.getenv("WORKLOAD_IDENTITY", "")
    if expected is None or configured not in WORKLOAD_NAMES or configured != expected:
        raise WorkloadTLSConfigurationError(
            "WORKLOAD_IDENTITY is missing, unknown, or inconsistent with APP_ROLE"
        )
    return configured


def _configured_path(environment_name: str, default: str) -> str:
    value = os.getenv(environment_name, default)
    if not value or not Path(value).is_file():
        raise WorkloadTLSConfigurationError(
            f"required workload TLS file is unavailable: {environment_name}"
        )
    return value


def configured_tls_paths() -> tuple[str, str, str]:
    return (
        _configured_path("MTLS_CERT_FILE", DEFAULT_CERT_FILE),
        _configured_path("MTLS_KEY_FILE", DEFAULT_KEY_FILE),
        _configured_path("MTLS_CA_FILE", DEFAULT_CA_FILE),
    )


def workload_from_certificate(certificate: dict[str, Any] | None) -> str:
    """Map exactly one approved URI SAN to a workload; Common Name is ignored."""
    if not certificate:
        raise WorkloadAuthenticationError(
            401,
            "ZT-WORKLOAD-CERT-MISSING",
            "a verified workload client certificate is required",
        )
    uri_sans = [
        value
        for kind, value in certificate.get("subjectAltName", ())
        if kind == "URI" and isinstance(value, str)
    ]
    mapped = [URI_TO_WORKLOAD[value] for value in uri_sans if value in URI_TO_WORKLOAD]
    if len(uri_sans) != 1 or len(mapped) != 1:
        raise WorkloadAuthenticationError(
            403,
            "ZT-WORKLOAD-CERT-IDENTITY",
            "client certificate does not contain exactly one approved workload URI SAN",
        )
    return mapped[0]


def peer_workload(connection: Any) -> str:
    if not isinstance(connection, ssl.SSLSocket):
        raise WorkloadAuthenticationError(
            401,
            "ZT-WORKLOAD-MTLS-REQUIRED",
            "mutually authenticated TLS is required",
        )
    return workload_from_certificate(connection.getpeercert())


def reject_workload_identity_conflicts(
    payload: dict[str, Any],
    authenticated_workload: str,
    *,
    include_principal: bool = True,
    include_component: bool = False,
) -> None:
    fields = [
        "claimed_workload",
        "caller",
        "caller_workload",
        "caller_controller",
        "workload_id",
    ]
    if include_principal:
        fields.append("principal")
    if include_component:
        fields.append("component")
    for field in fields:
        if field in payload and payload[field] != authenticated_workload:
            raise WorkloadAuthenticationError(
                403,
                "ZT-WORKLOAD-IDENTITY-CONFLICT",
                f"request field {field} conflicts with authenticated workload identity",
            )


def create_client_context(*, present_client_certificate: bool = True) -> ssl.SSLContext:
    certificate_file, key_file, ca_file = configured_tls_paths()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.hostname_checks_common_name = False
    try:
        context.load_verify_locations(cafile=ca_file)
        if present_client_certificate:
            context.load_cert_chain(certfile=certificate_file, keyfile=key_file)
    except (OSError, ssl.SSLError) as exc:
        raise WorkloadTLSConfigurationError(
            "workload TLS client material is missing or invalid"
        ) from exc
    return context


def create_server_context() -> ssl.SSLContext:
    certificate_file, key_file, ca_file = configured_tls_paths()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    try:
        context.load_cert_chain(certfile=certificate_file, keyfile=key_file)
        context.load_verify_locations(cafile=ca_file)
    except (OSError, ssl.SSLError) as exc:
        raise WorkloadTLSConfigurationError(
            "workload TLS server material is missing or invalid"
        ) from exc
    return context


def validate_local_certificate_identity(expected_workload: str) -> None:
    certificate_file, _, _ = configured_tls_paths()
    try:
        certificate = x509.load_pem_x509_certificate(Path(certificate_file).read_bytes())
        san = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        uri_sans = san.get_values_for_type(x509.UniformResourceIdentifier)
    except (OSError, ValueError, x509.ExtensionNotFound) as exc:
        raise WorkloadTLSConfigurationError(
            "local workload certificate cannot be parsed"
        ) from exc
    expected_uri = canonical_workload_uri(expected_workload)
    if uri_sans != [expected_uri]:
        raise WorkloadTLSConfigurationError(
            "local workload certificate URI SAN does not match WORKLOAD_IDENTITY"
        )
    now = datetime.now(timezone.utc)
    if not (certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc):
        raise WorkloadTLSConfigurationError(
            "local workload certificate is not currently valid"
        )


class VerifiedWorkloadHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that verifies DNS/IP and the semantic workload URI SAN."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        context: ssl.SSLContext,
        timeout: float,
        expected_workload: str,
    ) -> None:
        super().__init__(host, port=port, context=context, timeout=timeout)
        self.expected_workload = expected_workload

    def connect(self) -> None:
        super().connect()
        try:
            actual_workload = workload_from_certificate(self.sock.getpeercert())
        except WorkloadAuthenticationError as exc:
            self.close()
            raise WorkloadPeerVerificationError(exc.message) from exc
        if actual_workload != self.expected_workload:
            self.close()
            raise WorkloadPeerVerificationError(
                "authenticated server workload identity does not match the expected service"
            )


def _request_target(parsed: SplitResult) -> str:
    return urlunsplit(("", "", parsed.path or "/", parsed.query, ""))


def request_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 3.0,
    bearer_token: str | None = None,
    *,
    expected_server_workload: str | None = None,
    allow_plain_http: bool = False,
    present_client_certificate: bool = True,
    authorization_grant: str | None = None,
    trace_id: str | None = None,
) -> dict[str, Any]:
    """Make one JSON request with no protocol downgrade or trust fallback."""
    parsed = urlsplit(url)
    if parsed.username or parsed.password or not parsed.hostname:
        raise WorkloadTLSConfigurationError("service URL is invalid")
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "ai-zta-lab/0.4"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    if authorization_grant is not None:
        if parsed.scheme != "https":
            raise WorkloadTLSConfigurationError(
                "authorization grants require verified HTTPS transport"
            )
        if expected_server_workload != "protected-data":
            raise WorkloadTLSConfigurationError(
                "authorization grants may be sent only to Protected Data"
            )
        if trace_id is None:
            raise WorkloadTLSConfigurationError(
                "authorization grants require an explicit trace binding"
            )
        if (
            not isinstance(authorization_grant, str)
            or not authorization_grant
            or len(authorization_grant.encode("utf-8")) > 8_192
            or "\r" in authorization_grant
            or "\n" in authorization_grant
        ):
            raise WorkloadTLSConfigurationError(
                "authorization grant header is invalid"
            )
        headers["X-AI-ZTA-Authorization-Grant"] = authorization_grant
    if trace_id is not None:
        if (
            not isinstance(trace_id, str)
            or not trace_id
            or len(trace_id) > 128
            or "\r" in trace_id
            or "\n" in trace_id
        ):
            raise WorkloadTLSConfigurationError("trace header is invalid")
        headers["X-AI-ZTA-Trace-ID"] = trace_id

    if parsed.scheme == "https":
        if expected_server_workload not in WORKLOAD_NAMES:
            raise WorkloadTLSConfigurationError(
                "an approved expected workload identity is required for HTTPS"
            )
        context = create_client_context(
            present_client_certificate=present_client_certificate
        )
        connection: http.client.HTTPConnection = VerifiedWorkloadHTTPSConnection(
            parsed.hostname,
            parsed.port or 443,
            context=context,
            timeout=timeout,
            expected_workload=expected_server_workload,
        )
    elif parsed.scheme == "http" and allow_plain_http:
        connection = http.client.HTTPConnection(
            parsed.hostname, parsed.port or 80, timeout=timeout
        )
    else:
        raise WorkloadTLSConfigurationError(
            "plaintext HTTP is not allowed for this service request"
        )

    try:
        connection.request(method, _request_target(parsed), body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read().decode("utf-8", errors="replace")
        if response.status >= 400:
            raise WorkloadHTTPError(response.status, url, raw)
        if not raw:
            return {}
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise RuntimeError(f"non-object JSON response from {url}")
        return value
    except ssl.SSLError as exc:
        raise WorkloadTLSHandshakeError(
            f"TLS authentication to {url} failed: {exc}"
        ) from exc
    except http.client.HTTPException as exc:
        if parsed.scheme == "https":
            raise WorkloadTLSHandshakeError(
                f"TLS-authenticated request to {url} failed before an HTTP response: {exc}"
            ) from exc
        raise WorkloadNetworkError(f"request to {url} failed: {exc}") from exc
    except (OSError, TimeoutError) as exc:
        raise WorkloadNetworkError(f"request to {url} failed: {exc}") from exc
    finally:
        connection.close()
