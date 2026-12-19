import json
import os
import secrets
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

APP_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import app
import auth_test_key


PRIVATE_KEY = (
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_N), "big"),
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_E), "big"),
    int.from_bytes(app.b64url_decode(auth_test_key.RSA_D), "big"),
)
PUBLIC_KEY = (PRIVATE_KEY[0], PRIVATE_KEY[1], None)
NOW = 2_000_000_000


class JwtAuthenticationTests(unittest.TestCase):
    def assert_auth_error(self, reason_code, function):
        with self.assertRaises(app.AuthenticationError) as raised:
            function()
        self.assertEqual(raised.exception.reason_code, reason_code)

    def token(self, user="student-alice", **overrides):
        return app.issue_test_token(
            user,
            now=NOW,
            token_id="test-jti-0001",
            claim_overrides=overrides,
            key=PRIVATE_KEY,
        )

    def test_valid_fixed_accepted_identities_have_fixed_roles(self):
        for subject, role in app.TEST_USERS.items():
            with self.subTest(subject=subject):
                human = app.verify_human_token(
                    self.token(subject), now=NOW, key=PUBLIC_KEY
                )
                self.assertEqual(human.human_sub, subject)
                self.assertEqual(human.human_roles, (role,))

    def test_missing_token_is_rejected(self):
        self.assert_auth_error(
            "ZT-AUTH-MISSING",
            lambda: app.verify_human_token("", now=NOW, key=PUBLIC_KEY),
        )

    def test_malformed_token_is_rejected(self):
        self.assert_auth_error(
            "ZT-AUTH-MALFORMED",
            lambda: app.verify_human_token("not-a-jwt", now=NOW, key=PUBLIC_KEY),
        )

    def test_invalid_signature_is_rejected(self):
        parts = self.token().split(".")
        signature = bytearray(app.b64url_decode(parts[2]))
        signature[0] ^= 1
        forged = ".".join((parts[0], parts[1], app.b64url_encode(bytes(signature))))
        self.assert_auth_error(
            "ZT-AUTH-SIGNATURE",
            lambda: app.verify_human_token(forged, now=NOW, key=PUBLIC_KEY),
        )

    def test_alg_none_is_rejected_before_signature_verification(self):
        parts = self.token().split(".")
        header = app.b64url_encode(
            json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode()
        )
        forged = ".".join((header, parts[1], parts[2]))
        self.assert_auth_error(
            "ZT-AUTH-ALGORITHM",
            lambda: app.verify_human_token(forged, now=NOW, key=PUBLIC_KEY),
        )

    def test_expired_token_is_rejected(self):
        token = app.issue_test_token(
            "student-alice",
            now=NOW - app.JWT_LIFETIME_SECONDS - app.JWT_CLOCK_SKEW_SECONDS - 1,
            token_id="test-jti-0001",
            key=PRIVATE_KEY,
        )
        self.assert_auth_error(
            "ZT-AUTH-EXPIRED",
            lambda: app.verify_human_token(token, now=NOW, key=PUBLIC_KEY),
        )

    def test_wrong_issuer_is_rejected(self):
        self.assert_auth_error(
            "ZT-AUTH-ISSUER",
            lambda: app.verify_human_token(
                self.token(iss="urn:wrong"), now=NOW, key=PUBLIC_KEY
            ),
        )

    def test_wrong_audience_is_rejected(self):
        self.assert_auth_error(
            "ZT-AUTH-AUDIENCE",
            lambda: app.verify_human_token(
                self.token(aud="wrong-audience"), now=NOW, key=PUBLIC_KEY
            ),
        )

    def test_missing_subject_is_rejected(self):
        self.assert_auth_error(
            "ZT-AUTH-CLAIMS",
            lambda: app.verify_human_token(
                self.token(sub=None), now=NOW, key=PUBLIC_KEY
            ),
        )

    def test_missing_role_is_rejected(self):
        self.assert_auth_error(
            "ZT-AUTH-CLAIMS",
            lambda: app.verify_human_token(
                self.token(human_roles=None), now=NOW, key=PUBLIC_KEY
            ),
        )

    def test_unauthorized_or_promoted_role_is_rejected(self):
        self.assert_auth_error(
            "ZT-AUTH-ROLE",
            lambda: app.verify_human_token(
                self.token(human_roles=["admin"]), now=NOW, key=PUBLIC_KEY
            ),
        )
        self.assert_auth_error(
            "ZT-AUTH-ROLE",
            lambda: app.verify_human_token(
                self.token(human_roles=["superuser"]), now=NOW, key=PUBLIC_KEY
            ),
        )

    def test_future_iat_and_nbf_are_rejected(self):
        future = NOW + app.JWT_CLOCK_SKEW_SECONDS + 1
        self.assert_auth_error(
            "ZT-AUTH-IAT",
            lambda: app.verify_human_token(
                self.token(iat=future, nbf=future), now=NOW, key=PUBLIC_KEY
            ),
        )
        self.assert_auth_error(
            "ZT-AUTH-NOT-BEFORE",
            lambda: app.verify_human_token(
                self.token(nbf=future), now=NOW, key=PUBLIC_KEY
            ),
        )

    def test_missing_jti_is_rejected(self):
        self.assert_auth_error(
            "ZT-AUTH-CLAIMS",
            lambda: app.verify_human_token(
                self.token(jti=None), now=NOW, key=PUBLIC_KEY
            ),
        )

    def test_authentication_key_failure_is_fail_closed(self):
        self.assert_auth_error(
            "ZT-AUTH-CONFIG",
            lambda: app.issue_test_token(
                "student-alice",
                now=NOW,
                token_id="test-jti-0001",
                key=PUBLIC_KEY,
            ),
        )

    def test_conflicting_json_identity_is_rejected(self):
        human = app.verify_human_token(self.token(), now=NOW, key=PUBLIC_KEY)
        for field, value in {
            "user_role": "admin",
            "user": "admin-alice",
            "user_id": "admin-alice",
            "delegated_by": "admin-alice",
            "principal": "admin-alice",
        }.items():
            with self.subTest(field=field):
                self.assert_auth_error(
                    "ZT-AUTH-IDENTITY-CONFLICT",
                    lambda field=field, value=value: app.reject_identity_conflicts(
                        {field: value}, human
                    ),
                )

    def test_password_verification_precedes_server_side_role_mapping(self):
        passwords = {
            username: secrets.token_urlsafe(24) for username in app.TEST_USERS
        }
        password_hashes = {
            username: app.PASSWORD_HASHER.hash(password)
            for username, password in passwords.items()
        }
        self.assertEqual(
            app.authenticate_test_account(
                "student-alice",
                passwords["student-alice"],
                password_hashes=password_hashes,
            ),
            "student-alice",
        )
        with self.assertRaises(app.AuthenticationError) as raised:
            app.authenticate_test_account(
                "admin-alice",
                passwords["student-alice"],
                password_hashes=password_hashes,
            )
        self.assertEqual(raised.exception.status, 401)
        self.assertEqual(raised.exception.reason_code, "ZT-AUTH-CREDENTIALS")

    def test_missing_password_hash_configuration_fails_closed(self):
        clean_environment = {
            name: os.environ.get(name)
            for name in app.TEST_PASSWORD_HASH_ENV_BY_USER.values()
        }
        for name in clean_environment:
            os.environ.pop(name, None)
        try:
            self.assert_auth_error(
                "ZT-AUTH-CONFIG",
                lambda: app.authenticate_test_account(
                    "student-alice", secrets.token_urlsafe(24)
                ),
            )
        finally:
            for name, value in clean_environment.items():
                if value is not None:
                    os.environ[name] = value

    def test_incomplete_injected_password_hash_configuration_fails_closed(self):
        self.assert_auth_error(
            "ZT-AUTH-CONFIG",
            lambda: app.authenticate_test_account(
                "student-alice",
                secrets.token_urlsafe(24),
                password_hashes={},
            ),
        )

    def test_malformed_password_hash_configuration_fails_closed(self):
        environment = {
            environment_name: app.PASSWORD_HASHER.hash(secrets.token_urlsafe(24))
            for environment_name in app.TEST_PASSWORD_HASH_ENV_BY_USER.values()
        }
        environment[app.TEST_PASSWORD_HASH_ENV_BY_USER["student-alice"]] = "invalid"
        with patch.dict(os.environ, environment, clear=False):
            self.assert_auth_error(
                "ZT-AUTH-CONFIG",
                lambda: app.authenticate_test_account(
                    "student-alice", secrets.token_urlsafe(24)
                ),
            )


class DeploymentCredentialBoundaryTests(unittest.TestCase):
    def test_hashes_and_private_signing_key_are_dashboard_only(self):
        manifest_path = APP_ROOT / "k8s" / "04-deployments.yaml"
        documents = manifest_path.read_text(encoding="utf-8").split("\n---\n")
        dashboard = next(
            document
            for document in documents
            if "name: dashboard" in document and "kind: Deployment" in document
        )
        validators = "\n".join(document for document in documents if document != dashboard)

        self.assertEqual(dashboard.count("name: TEST_PASSWORD_HASH_"), 3)
        self.assertEqual(dashboard.count("name: human-test-accounts"), 3)
        self.assertEqual(dashboard.count("name: JWT_RSA_D"), 1)
        self.assertNotIn("TEST_PASSWORD_HASH_", validators)
        self.assertNotIn("human-test-accounts", validators)
        self.assertNotIn("JWT_RSA_D", validators)


if __name__ == "__main__":
    unittest.main()
