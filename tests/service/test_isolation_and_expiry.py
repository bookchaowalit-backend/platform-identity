"""Cutover gate (owner decision 2026-12-18): tenant isolation and token expiry on every token path.

Each path this service verifies is checked for expired, not-yet-valid, wrong audience or issuer,
missing claims and unsigned (``alg: none``) tokens, and each workspace-scoped path is checked to
run in the workspace the verified token or registration names, never one the request adds.
Row-level security on ``app.workspace_id`` and the ``identity_api`` role (NOBYPASSRLS) are tested
against a real database in platform-empire (``tests/test_tenant_isolation.py``,
``tests/test_role_cannot_bypass_rls.py``, ``tests/test_identity_shadow.py``).
"""

from __future__ import annotations

import base64
import json
import time
import unittest
import uuid
from typing import Any

try:
    import jwt
    from fastapi.testclient import TestClient

    from platform_identity.app import create_app
    from platform_identity.auth import TokenVerifier
    from platform_identity.google import LEEWAY_SECONDS, GoogleVerifier
    from platform_identity.keys import SigningKey, StaticKey
    from platform_identity.service_clients import (
        ASSERTION_LEEWAY_SECONDS,
        ASSERTION_TYPE,
        CLIENT_CREDENTIALS,
        parse_service_clients,
    )
    from platform_identity.tenancy import (
        IDENTITY_AUDIENCE,
        OWN_TOKEN_LEEWAY_SECONDS,
        TenancyConfig,
    )
except ImportError:  # pragma: no cover - dependencies absent
    TestClient = None  # type: ignore[assignment,misc]

from service.test_app import (
    GOOGLE_CLIENT,
    ISSUER,
    PLATFORM_ISSUER,
    FakeConnection,
    FakeDatabase,
    key_pair,
)

TOKEN_URL = f"{ISSUER}/v1/token"
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
INVITE_SECRET = bytes(range(32))  # test-only invite HMAC material; tenancy needs 32 bytes


def unsigned(claims: dict[str, Any]) -> str:
    """An ``alg: none`` token: a header and claims with an empty signature."""
    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
    return f"{part({'alg': 'none', 'typ': 'JWT'})}.{part(claims)}."


class TenancyConnection(FakeConnection):
    """Records each tenancy function call and the arguments it ran with."""

    def execute(self, query: Any, params: tuple = ()) -> TenancyConnection:
        if not isinstance(query, str):  # psycopg sql.Composed: SELECT platform.<fn>(...)
            self.db.tenancy_calls.append((repr(query), params))  # type: ignore[attr-defined]
            self._row = {"result": []}
            return self
        super().execute(query, params)
        if "platform.tenancy_active" in query:  # every identity in these tests is an active human member
            self._row = {"kind": "human"}
        return self


class TenancyDatabase(FakeDatabase):
    def __init__(self) -> None:
        super().__init__()
        self.tenancy_calls: list[tuple[str, tuple]] = []

    def connect(self) -> TenancyConnection:
        return TenancyConnection(self)


@unittest.skipIf(TestClient is None, "service dependencies are not installed")
class TokenExpiryAndIsolationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.platform_private, cls.platform_public = key_pair()
        cls.google_private, cls.google_public = key_pair()
        cls.signing_private, cls.signing_public = key_pair()
        cls.client_private, cls.client_public = key_pair()
        cls.other_private, _ = key_pair()

    def setUp(self) -> None:
        self.actor, self.ws, self.other_ws = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        self.service_subject = uuid.uuid4()
        self.db = TenancyDatabase()
        registry = {"ai-gateway": {
            "subject": str(self.service_subject), "workspace": str(self.ws), "audiences": ["data-api"],
            "scopes": ["data.quota:read"], "public_key_pem": self.client_public,
        }}
        self.client = TestClient(create_app(
            connect=self.db.connect,
            platform_verifier=TokenVerifier(StaticKey(self.platform_public), PLATFORM_ISSUER),
            signing_key=SigningKey(self.signing_private),
            issuer=ISSUER,
            google=GoogleVerifier(StaticKey(self.google_public), frozenset({GOOGLE_CLIENT})),
            token_audiences=frozenset({"tasks-api", "data-api", IDENTITY_AUDIENCE}),
            service_clients=parse_service_clients(json.dumps(registry)),
            tenancy=TenancyConfig(invite_key=INVITE_SECRET),
        ))

    # --- helpers --------------------------------------------------------------------------------

    def claims(self, issuer: str, audience: Any, **extra: Any) -> dict[str, Any]:
        now = int(time.time())
        body = {"iss": issuer, "aud": audience, "sub": str(self.actor), "ws": str(self.ws),
                "iat": now, "exp": now + 300, "jti": str(uuid.uuid4()), **extra}
        return {k: v for k, v in body.items() if v is not None}

    @staticmethod
    def bearer(token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def decide(self, headers: dict[str, str], **body: Any):
        payload = {"action": "decisions.decision:read", "resource_type": "decision", "resource_id": "d-1", **body}
        return self.client.post("/v1/authz/decide", headers=headers, json=payload)

    def timing_cases(self, key: str, issuer: str, audience: Any, *, leeway: int = 0) -> dict[str, str]:
        """Tokens every path must refuse; all signed with the right key unless the name says otherwise."""
        now = int(time.time())
        late = leeway + 60

        def signed(**extra: Any) -> str:
            return jwt.encode(self.claims(issuer, audience, **extra), key, algorithm="RS256")

        return {
            "expired": signed(iat=now - 600, exp=now - late),
            "not yet valid (nbf)": signed(nbf=now + late),
            "issued in the future (iat)": signed(iat=now + late, exp=now + late + 300),
            "missing exp": signed(exp=None),
            "missing iat": signed(iat=None),
            "wrong audience": signed(aud="someone-else"),
            "wrong issuer": signed(iss="https://evil.example"),
            "wrong key": jwt.encode(self.claims(issuer, audience), self.other_private, algorithm="RS256"),
            "alg none": unsigned(self.claims(issuer, audience)),
        }

    # --- access tokens at /v1/authz/decide ------------------------------------------------------

    def test_decide_refuses_expired_and_not_yet_valid_platform_tokens(self) -> None:
        cases = self.timing_cases(self.platform_private, PLATFORM_ISSUER, "platform-api")
        now = int(time.time())
        for name, extra in {"missing jti": {"jti": None}, "missing sub": {"sub": None},
                            "expired one second ago": {"iat": now - 300, "exp": now - 1}}.items():
            cases[name] = jwt.encode(self.claims(PLATFORM_ISSUER, "platform-api", **extra), self.platform_private,
                                     algorithm="RS256")
        for name, token in cases.items():
            with self.subTest(name):
                response = self.decide(self.bearer(token))
                self.assertEqual(response.status_code, 401, response.text)
                self.assertEqual(response.json()["detail"]["reason"], "invalid token")
        self.assertEqual(self.db.authorize_args, [], "no refused token reaches platform.authorize")

    def test_decide_refuses_expired_and_not_yet_valid_identity_tokens(self) -> None:
        cases = self.timing_cases(self.signing_private, ISSUER, ["tasks-api", "platform-api"])
        for name, token in cases.items():
            with self.subTest(name):
                self.assertEqual(self.decide(self.bearer(token)).status_code, 401)
        self.assertEqual(self.db.authorize_args, [])

    def test_decide_runs_in_the_token_workspace_only(self) -> None:
        token = jwt.encode(self.claims(PLATFORM_ISSUER, "platform-api"), self.platform_private, algorithm="RS256")
        response = self.decide(self.bearer(token), workspace_id=str(self.other_ws), ws=str(self.other_ws))
        self.assertEqual(response.status_code, 200, response.text)
        args = self.db.authorize_args[0]
        self.assertEqual((args[1], args[5]), (self.ws, self.ws), "the body cannot name another workspace")
        self.assertTrue(any("set_config('app.workspace_id'" in q for q in self.db.queries))

    def test_a_token_of_one_workspace_never_decides_in_another(self) -> None:
        for ws in (self.ws, self.other_ws):
            token = jwt.encode(self.claims(PLATFORM_ISSUER, "platform-api", ws=str(ws)), self.platform_private,
                               algorithm="RS256")
            self.assertEqual(self.decide(self.bearer(token)).status_code, 200)
        self.assertEqual([args[1] for args in self.db.authorize_args], [self.ws, self.other_ws])

    # --- Google id_token at /v1/token (token exchange) -------------------------------------------

    def exchange(self, subject_token: str, workspace: uuid.UUID | None = None):
        return self.client.post("/v1/token", data={
            "grant_type": TOKEN_EXCHANGE, "subject_token": subject_token, "subject_token_type": ID_TOKEN_TYPE,
            "audience": "tasks-api", "workspace": str(workspace or self.ws)})

    def google_claims(self, **extra: Any) -> dict[str, Any]:
        now = int(time.time())
        body = {"iss": "https://accounts.google.com", "aud": GOOGLE_CLIENT, "sub": "1234567890",
                "iat": now, "exp": now + 300, **extra}
        return {k: v for k, v in body.items() if v is not None}

    def google_token(self, **extra: Any) -> str:
        return jwt.encode(self.google_claims(**extra), self.google_private, algorithm="RS256")

    def test_exchange_refuses_expired_and_not_yet_valid_id_tokens(self) -> None:
        self.db.members[(str(self.ws), "google:1234567890")] = uuid.uuid4()
        now = int(time.time())
        late = LEEWAY_SECONDS + 60
        cases = {
            "expired": self.google_token(iat=now - 600, exp=now - late),
            "not yet valid (nbf)": self.google_token(nbf=now + late),
            "issued in the future (iat)": self.google_token(iat=now + late, exp=now + late + 300),
            "missing exp": self.google_token(exp=None),
            "missing iat": self.google_token(iat=None),
            "alg none": unsigned(self.google_claims()),
            "non-numeric subject": self.google_token(sub="google:1234567890"),
        }
        for name, token in cases.items():
            with self.subTest(name):
                response = self.exchange(token)
                self.assertEqual(response.status_code, 400, response.text)
                self.assertEqual(response.json()["error"], "invalid_grant")

    def test_exchange_allows_only_the_documented_clock_leeway(self) -> None:
        self.db.members[(str(self.ws), "google:1234567890")] = uuid.uuid4()
        now = int(time.time())
        response = self.exchange(self.google_token(iat=now - 600, exp=now - LEEWAY_SECONDS // 2))
        self.assertEqual(response.status_code, 200, "a token just past exp is accepted within the leeway")

    def test_exchange_issues_tokens_for_the_requested_workspace_only(self) -> None:
        here, there = uuid.uuid4(), uuid.uuid4()
        self.db.members[(str(self.ws), "google:1234567890")] = here
        self.db.members[(str(self.other_ws), "google:1234567890")] = there
        for workspace, identity in ((self.ws, here), (self.other_ws, there)):
            response = self.exchange(self.google_token(), workspace)
            self.assertEqual(response.status_code, 200, response.text)
            claims = jwt.decode(response.json()["access_token"], self.signing_public, algorithms=["RS256"],
                                audience="tasks-api", issuer=ISSUER)
            self.assertEqual((claims["ws"], claims["sub"]), (str(workspace), str(identity)))
        del self.db.members[(str(self.other_ws), "google:1234567890")]
        self.assertEqual(self.exchange(self.google_token(), self.other_ws).json()["error"], "invalid_grant")

    # --- private_key_jwt client assertions -------------------------------------------------------

    def client_token(self, assertion: str, **form: Any):
        data = {"grant_type": CLIENT_CREDENTIALS, "client_assertion_type": ASSERTION_TYPE,
                "client_assertion": assertion, "audience": "data-api", **form}
        return self.client.post("/v1/token", data=data)

    def assertion_claims(self, **extra: Any) -> dict[str, Any]:
        now = int(time.time())
        body = {"iss": "ai-gateway", "sub": "ai-gateway", "aud": TOKEN_URL, "iat": now, "exp": now + 60,
                "jti": str(uuid.uuid4()), **extra}
        return {k: v for k, v in body.items() if v is not None}

    def test_client_assertions_that_are_not_yet_valid_or_unsigned_are_refused(self) -> None:
        now = int(time.time())
        late = ASSERTION_LEEWAY_SECONDS + 60
        cases = {
            "not yet valid (nbf)": self.assertion_claims(nbf=now + late),
            "issued in the future (iat)": self.assertion_claims(iat=now + late, exp=now + late + 60),
            "expired past the leeway": self.assertion_claims(iat=now - 120, exp=now - late),
        }
        tokens = {name: jwt.encode(claims, self.client_private, algorithm="RS256") for name, claims in cases.items()}
        tokens["alg none"] = unsigned(self.assertion_claims())
        for name, token in tokens.items():
            with self.subTest(name):
                response = self.client_token(token)
                self.assertEqual(response.status_code, 401, response.text)
                self.assertEqual(response.json()["error"], "invalid_client")

    def test_client_assertions_get_only_the_documented_clock_leeway(self) -> None:
        now = int(time.time())
        claims = self.assertion_claims(iat=now - 60, exp=now - ASSERTION_LEEWAY_SECONDS // 2)
        response = self.client_token(jwt.encode(claims, self.client_private, algorithm="RS256"))
        self.assertEqual(response.status_code, 200, "just past exp is accepted within the leeway")

    def test_a_fixed_workspace_client_cannot_ask_for_another_workspace(self) -> None:
        token = jwt.encode(self.assertion_claims(), self.client_private, algorithm="RS256")
        response = self.client_token(token, workspace=str(self.other_ws))
        self.assertEqual(response.status_code, 400, response.text)
        self.assertEqual(response.json()["error"], "invalid_request")
        response = self.client_token(token, workspace=str(self.ws))
        self.assertEqual(response.status_code, 200, "the refusal did not burn the assertion")
        claims = jwt.decode(response.json()["access_token"], self.signing_public, algorithms=["RS256"],
                            audience="data-api", issuer=ISSUER)
        self.assertEqual((claims["ws"], claims["sub"]), (str(self.ws), str(self.service_subject)))

    # --- identity-api tokens on the member APIs --------------------------------------------------

    def test_member_apis_refuse_expired_and_foreign_tokens(self) -> None:
        cases = self.timing_cases(self.signing_private, ISSUER, IDENTITY_AUDIENCE, leeway=OWN_TOKEN_LEEWAY_SECONDS)
        cases["missing ws"] = jwt.encode(self.claims(ISSUER, IDENTITY_AUDIENCE, ws=None), self.signing_private,
                                         algorithm="RS256")
        cases["platform-signed"] = jwt.encode(self.claims(PLATFORM_ISSUER, IDENTITY_AUDIENCE),
                                              self.platform_private, algorithm="RS256")
        for name, token in cases.items():
            with self.subTest(name):
                response = self.client.get("/v1/members", headers=self.bearer(token))
                self.assertEqual(response.status_code, 401, response.text)
        self.assertEqual(self.db.tenancy_calls, [], "no refused token reaches the database")

    def test_member_apis_act_in_the_token_workspace_only(self) -> None:
        token = jwt.encode(self.claims(ISSUER, IDENTITY_AUDIENCE), self.signing_private, algorithm="RS256")
        response = self.client.get(f"/v1/members?workspace={self.other_ws}&ws={self.other_ws}",
                                   headers=self.bearer(token))
        self.assertEqual(response.status_code, 200, response.text)
        ((query, params),) = self.db.tenancy_calls
        self.assertIn("tenancy_list_members", query)
        self.assertEqual(params, (self.actor, self.ws))


if __name__ == "__main__":
    unittest.main()
