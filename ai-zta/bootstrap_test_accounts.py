#!/usr/bin/env python3
"""Generate local lab credentials for deploy.ps1 without persisting a manifest."""

from __future__ import annotations

import json
import secrets

from app import PASSWORD_HASHER, TEST_USERS


def main() -> None:
    accounts = {}
    for username in TEST_USERS:
        password = secrets.token_urlsafe(24)
        accounts[username] = {
            "password": password,
            "password_hash": PASSWORD_HASHER.hash(password),
        }
    print(json.dumps(accounts, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
