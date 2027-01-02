"""The signing key is parsed when the service starts, not on every request."""
from __future__ import annotations

import time
import unittest
import uuid
from unittest import mock

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from platform_identity.keys import SigningKey
from platform_identity.tenancy import own_claims

ISSUER = "https://identity.test.invalid"


def private_text() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


class ParsedOnce(unittest.TestCase):
    def test_signing_and_checking_own_tokens_never_parse_the_private_key_again(self) -> None:
        signing = SigningKey(private_text())
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": "tasks-api", "sub": str(uuid.uuid4()), "ws": str(uuid.uuid4()),
                  "iat": now, "exp": now + 60, "jti": str(uuid.uuid4())}
        parsed_again = AssertionError("the private key was parsed again")
        # Every way in: our own imports of the loader and the one PyJWT uses for a key given as text.
        with mock.patch("jwt.algorithms.load_pem_private_key", side_effect=parsed_again), \
                mock.patch("platform_identity.keys.load_pem_private_key", side_effect=parsed_again):
            issued = signing.sign(claims)
            self.assertEqual(own_claims(issued, signing, ISSUER), claims)
        self.assertEqual(jwt.get_unverified_header(issued)["kid"], signing.kid)
        self.assertEqual(jwt.decode(issued, signing.public_pem, algorithms=["RS256"], audience="tasks-api"), claims)


if __name__ == "__main__":
    unittest.main()
