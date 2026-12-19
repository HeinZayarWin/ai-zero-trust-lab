#!/usr/bin/env python3
"""Generate or validate the separate Policy authorization-grant RSA key pair.

``generate`` is intentionally machine-consumed by ``deploy.ps1`` and emits one
compact JSON object containing base64-encoded PEM material. ``validate`` reads
that same shape from standard input and emits only non-secret validation
metadata. No command writes key material to disk.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537
KEY_FIELDS = {"private.pem", "public.pem"}
MAX_VALIDATION_INPUT_BYTES = 64 * 1024


def _encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def generate_bundle() -> dict[str, str]:
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=KEY_SIZE,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {"private.pem": _encode(private_pem), "public.pem": _encode(public_pem)}


def _decode_field(bundle: dict[str, Any], name: str) -> bytes:
    value = bundle.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"validation input requires a non-empty {name} field")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"validation input contains invalid base64 for {name}") from exc
    if not decoded or len(decoded) > 16 * 1024:
        raise ValueError(f"validation input contains invalid {name} material")
    return decoded


def validate_bundle(bundle: Any) -> dict[str, Any]:
    if not isinstance(bundle, dict) or set(bundle) != KEY_FIELDS:
        raise ValueError("validation input must contain exactly private.pem and public.pem")

    private_pem = _decode_field(bundle, "private.pem")
    public_pem = _decode_field(bundle, "public.pem")
    try:
        private_key = serialization.load_pem_private_key(private_pem, password=None)
        public_key = serialization.load_pem_public_key(public_pem)
    except (TypeError, ValueError) as exc:
        raise ValueError("authorization-grant RSA key material is invalid") from exc

    if not isinstance(private_key, rsa.RSAPrivateKey) or not isinstance(
        public_key, rsa.RSAPublicKey
    ):
        raise ValueError("authorization-grant key material must be RSA")
    if private_key.key_size < KEY_SIZE or public_key.key_size < KEY_SIZE:
        raise ValueError("authorization-grant RSA keys must be at least 2048 bits")
    if (
        private_key.public_key().public_numbers() != public_key.public_numbers()
        or public_key.public_numbers().e != PUBLIC_EXPONENT
    ):
        raise ValueError("authorization-grant private and public keys do not match")

    return {
        "valid": True,
        "algorithm": "RS256",
        "key_size": public_key.key_size,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("generate", "validate"))
    args = parser.parse_args()

    try:
        if args.mode == "generate":
            output: dict[str, Any] = generate_bundle()
        else:
            raw = sys.stdin.buffer.read(MAX_VALIDATION_INPUT_BYTES + 1)
            if len(raw) > MAX_VALIDATION_INPUT_BYTES:
                raise ValueError("validation input is too large")
            try:
                bundle = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("validation input must be one JSON object") from exc
            output = validate_bundle(bundle)
    except ValueError as exc:
        print(f"policy grant key error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(output, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
