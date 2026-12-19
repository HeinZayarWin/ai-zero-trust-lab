#!/usr/bin/env python3
"""Authenticated loopback readiness probe for internal mTLS services."""

from __future__ import annotations

import os
import sys

from workload_tls import configured_workload_identity, request_json


def main() -> int:
    workload = configured_workload_identity()
    port = int(os.getenv("PORT", "8080"))
    response = request_json(
        "GET",
        f"https://127.0.0.1:{port}/healthz",
        timeout=2.0,
        expected_server_workload=workload,
    )
    return 0 if response.get("status") == "ok" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # readiness failure is intentionally fail closed
        print(f"workload mTLS health check failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
