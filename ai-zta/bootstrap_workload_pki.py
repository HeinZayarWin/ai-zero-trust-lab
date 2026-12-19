#!/usr/bin/env python3
"""Generate an offline workload PKI bundle for the local AI-ZTA lab.

The compact JSON written to stdout is intended to be consumed directly by the
deployment tooling. PEM values are base64 encoded so private-key material is
never written to an intermediate manifest by this program.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import sys
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


TRUST_DOMAIN = "ai-zta.local"
NAMESPACE = "ai-zero-trust"
WORKLOADS = (
    "dashboard",
    "ai-agent",
    "rag-service",
    "policy-engine",
    "tool-gateway",
    "protected-data",
    "telemetry",
    "risk-engine",
)
CONTROLLER_NAME = "adaptive-controller"
CONTROLLER_IDENTITY = f"spiffe://{TRUST_DOMAIN}/controller/{CONTROLLER_NAME}"

CA_LIFETIME = timedelta(days=3650)
WORKLOAD_LIFETIME = timedelta(days=365)
CLOCK_SKEW_ALLOWANCE = timedelta(minutes=5)


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _private_key_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _certificate_pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def _identity_uri(name: str, *, client_only: bool) -> str:
    if client_only:
        if name != CONTROLLER_NAME:
            raise ValueError("only the approved adaptive controller may be client-only")
        return CONTROLLER_IDENTITY
    if name not in WORKLOADS:
        raise ValueError(f"unknown workload identity: {name}")
    return f"spiffe://{TRUST_DOMAIN}/ns/{NAMESPACE}/sa/{name}"


def _generate_ca(now: datetime) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "AI-ZTA local workload CA")]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW_ALLOWANCE)
        .not_valid_after(now + CA_LIFETIME)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return key, certificate


def _generate_workload_certificate(
    workload: str,
    now: datetime,
    ca_key: rsa.RSAPrivateKey,
    ca_certificate: x509.Certificate,
    *,
    client_only: bool = False,
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, workload)])
    uri = _identity_uri(workload, client_only=client_only)
    subject_alternative_names: list[x509.GeneralName] = [
        x509.UniformResourceIdentifier(uri)
    ]
    if not client_only:
        dns_names = (
            workload,
            f"{workload}.{NAMESPACE}",
            f"{workload}.{NAMESPACE}.svc",
            f"{workload}.{NAMESPACE}.svc.cluster.local",
        )
        subject_alternative_names.extend(x509.DNSName(name) for name in dns_names)
        subject_alternative_names.append(
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
        )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - CLOCK_SKEW_ALLOWANCE)
        .not_valid_after(now + WORKLOAD_LIFETIME)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH]
                if client_only
                else [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(subject_alternative_names),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return key, certificate


def _material(
    name: str,
    ca_certificate: x509.Certificate,
    key: rsa.RSAPrivateKey,
    certificate: x509.Certificate,
    *,
    client_only: bool,
) -> dict[str, str]:
    return {
        "identity": _identity_uri(name, client_only=client_only),
        "ca.crt": _b64(_certificate_pem(ca_certificate)),
        "tls.crt": _b64(_certificate_pem(certificate)),
        "tls.key": _b64(_private_key_pem(key)),
    }


def generate_bundle() -> dict[str, object]:
    now = datetime.now(timezone.utc)
    ca_key, ca_certificate = _generate_ca(now)
    ca_certificate_pem = _certificate_pem(ca_certificate)

    workloads: dict[str, dict[str, str]] = {}
    for workload in WORKLOADS:
        key, certificate = _generate_workload_certificate(
            workload, now, ca_key, ca_certificate
        )
        workloads[workload] = _material(
            workload, ca_certificate, key, certificate, client_only=False
        )

    return {
        "ca": {
            "ca.crt": _b64(ca_certificate_pem),
            "ca.key": _b64(_private_key_pem(ca_key)),
        },
        "workloads": workloads,
    }


def _decode_material(value: object, field: str) -> bytes:
    if not isinstance(value, dict) or field not in value:
        raise ValueError(f"missing {field}")
    encoded = value[field]
    if not isinstance(encoded, str) or not encoded:
        raise ValueError(f"invalid {field}")
    try:
        return base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"invalid base64 in {field}") from exc


def _load_ca(value: object) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = serialization.load_pem_private_key(_decode_material(value, "ca.key"), None)
    certificate = x509.load_pem_x509_certificate(_decode_material(value, "ca.crt"))
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ValueError("workload CA private key must be RSA-2048 or stronger")
    if key.public_key().public_numbers() != certificate.public_key().public_numbers():
        raise ValueError("workload CA key and certificate do not match")
    constraints = certificate.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value
    if not constraints.ca:
        raise ValueError("workload CA certificate is not a CA")
    return key, certificate


def issue_controller_client(value: object) -> dict[str, str]:
    ca_key, ca_certificate = _load_ca(value)
    key, certificate = _generate_workload_certificate(
        CONTROLLER_NAME,
        datetime.now(timezone.utc),
        ca_key,
        ca_certificate,
        client_only=True,
    )
    return _material(
        CONTROLLER_NAME, ca_certificate, key, certificate, client_only=True
    )


def validate_controller_client(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("controller material must be a JSON object")
    ca_certificate = x509.load_pem_x509_certificate(_decode_material(value, "ca.crt"))
    certificate = x509.load_pem_x509_certificate(_decode_material(value, "tls.crt"))
    key = serialization.load_pem_private_key(_decode_material(value, "tls.key"), None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ValueError("controller private key must be RSA-2048 or stronger")
    if key.public_key().public_numbers() != certificate.public_key().public_numbers():
        raise ValueError("controller certificate and private key do not match")
    if certificate.issuer != ca_certificate.subject:
        raise ValueError("controller certificate issuer does not match the workload CA")
    ca_public_key = ca_certificate.public_key()
    if not isinstance(ca_public_key, rsa.RSAPublicKey):
        raise ValueError("workload CA public key must be RSA")
    ca_public_key.verify(
        certificate.signature,
        certificate.tbs_certificate_bytes,
        padding.PKCS1v15(),
        certificate.signature_hash_algorithm,
    )
    san = certificate.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value
    uri_sans = san.get_values_for_type(x509.UniformResourceIdentifier)
    dns_sans = san.get_values_for_type(x509.DNSName)
    ip_sans = san.get_values_for_type(x509.IPAddress)
    if uri_sans != [CONTROLLER_IDENTITY] or dns_sans or ip_sans:
        raise ValueError("controller certificate must contain only its approved URI SAN")
    usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if list(usages) != [ExtendedKeyUsageOID.CLIENT_AUTH]:
        raise ValueError("controller certificate must be client-auth only")
    now = datetime.now(timezone.utc)
    if not (certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc):
        raise ValueError("controller certificate is not currently valid")
    return {
        "valid": True,
        "identity": CONTROLLER_IDENTITY,
        "client_auth_only": True,
        "expires_at": certificate.not_valid_after_utc.isoformat(),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command",
        nargs="?",
        default="generate",
        choices=("generate", "issue-controller", "validate-controller"),
    )
    args = parser.parse_args()
    if args.command == "generate":
        result: dict[str, object] = generate_bundle()
    else:
        input_value = json.load(sys.stdin)
        result = (
            issue_controller_client(input_value)
            if args.command == "issue-controller"
            else validate_controller_client(input_value)
        )
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
