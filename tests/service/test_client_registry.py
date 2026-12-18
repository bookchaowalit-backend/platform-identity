"""Service clients read from platform.identity_service_clients (client_registry)."""

from __future__ import annotations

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
    from platform_identity.client_registry import (
        MAX_DB_CLIENTS,
        ClientRegistry,
        parse_db_client,
        pool_loader,
    )
    from platform_identity.config import Config, ConfigError, service_client_check
    from platform_identity.google import GoogleVerifier
    from platform_identity.keys import SigningKey, StaticKey
    from platform_identity.service_clients import (
        ASSERTION_TYPE,
        CLIENT_CREDENTIALS,
        parse_service_clients,
    )
except ImportError:  # pragma: no cover - dependencies absent
    TestClient = None  # type: ignore[assignment,misc]

from service.test_app import (
    GOOGLE_CLIENT,
    ISSUER,
    PLATFORM_ISSUER,
    FakeDatabase,
    key_pair,
)

TOKEN_URL = f"{ISSUER}/v1/token"
AUDIENCES = frozenset({"tasks-api", "data-api"})
# More than the environment registry allows (32): the owner-mcp style client.
WIDE_SCOPES = [f"tasks.item{i}:read" for i in range(180)]
HALF = " ".join(WIDE_SCOPES[:128])


@unittest.skipIf(TestClient is None, "service dependencies are not installed")
class ClientRegistryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.platform_private, cls.platform_public = key_pair()
        cls.google_private, cls.google_public = key_pair()
        cls.signing_private, cls.signing_public = key_pair()
        cls.static_private, cls.static_public = key_pair()
        cls.db_private, cls.db_public = key_pair()

    def setUp(self) -> None:
        self.ws = uuid.uuid4()
        self.static = parse_service_clients(json.dumps({"ai-gateway": self.entry(self.static_public)}))
        self.rows: list[tuple[str, Any]] = [("owner-mcp", self.entry(self.db_public, scopes=WIDE_SCOPES,
                                                                      audiences=["tasks-api"]))]
        self.fail = False
        self.registry = ClientRegistry(self.static, self.load, service_client_check(AUDIENCES, {}))

    def entry(self, public: str, **overrides: Any) -> dict[str, Any]:
        return {"subject": str(uuid.uuid4()), "workspace": str(self.ws), "audiences": ["data-api"],
                "scopes": ["data.quota:read"], "public_key_pem": public, **overrides}

    def load(self) -> list[tuple[str, Any]]:
        if self.fail:
            raise OSError("database down")
        return list(self.rows)

    def app(self) -> TestClient:
        return TestClient(create_app(
            connect=FakeDatabase().connect,
            platform_verifier=TokenVerifier(StaticKey(self.platform_public), PLATFORM_ISSUER),
            signing_key=SigningKey(self.signing_private), issuer=ISSUER,
            google=GoogleVerifier(StaticKey(self.google_public), frozenset({GOOGLE_CLIENT})),
            token_audiences=AUDIENCES, service_clients=self.registry))

    def token(self, client: TestClient, client_id: str, private: str, audience: str, scope: str | None = None) -> Any:
        now = int(time.time())
        assertion = jwt.encode({"iss": client_id, "sub": client_id, "aud": TOKEN_URL, "iat": now,
                                "exp": now + 60, "jti": str(uuid.uuid4())}, private, algorithm="RS256")
        return client.post("/v1/token", data={"grant_type": CLIENT_CREDENTIALS, "client_assertion_type": ASSERTION_TYPE,
                                              "client_assertion": assertion, "audience": audience,
                                              **({"scope": scope} if scope else {})})

    # --- what the token endpoint sees -------------------------------------------------------------

    def test_a_database_client_gets_a_token_after_a_refresh_and_loses_it_when_disabled(self) -> None:
        client = self.app()
        self.assertEqual(self.token(client, "owner-mcp", self.db_private, "tasks-api").status_code, 401)
        self.assertTrue(self.registry.refresh())
        # 180 registered, but one token carries at most 128: the default (all) is refused with a hint.
        too_many = self.token(client, "owner-mcp", self.db_private, "tasks-api")
        self.assertEqual(too_many.status_code, 400)
        self.assertIn("at most 128", too_many.text)
        response = self.token(client, "owner-mcp", self.db_private, "tasks-api", HALF)
        self.assertEqual(response.status_code, 200, response.text)
        claims = jwt.decode(response.json()["access_token"], self.signing_public, algorithms=["RS256"],
                            audience="tasks-api", issuer=ISSUER)
        self.assertEqual(len(claims["scope"].split()), 128)
        self.assertEqual(claims["ws"], str(self.ws))
        # The environment client keeps working next to it.
        self.assertEqual(self.token(client, "ai-gateway", self.static_private, "data-api").status_code, 200)
        self.rows = []  # the owner disabled the row
        self.registry.refresh()
        self.assertEqual(self.token(client, "owner-mcp", self.db_private, "tasks-api", HALF).status_code, 401)

    def test_database_clients_are_dropped_after_a_long_outage(self) -> None:
        now = [0.0]
        registry = ClientRegistry(self.static, self.load, lambda c: None, max_stale=600, clock=lambda: now[0])
        registry.refresh()
        self.fail = True
        now[0] = 300.0
        with self.assertLogs("platform_identity.client_registry", "WARNING"):
            registry.refresh()
        self.assertIn("owner-mcp", registry)
        now[0] = 601.0
        with self.assertLogs("platform_identity.client_registry", "WARNING"):
            registry.refresh()
        self.assertEqual(set(registry), {"ai-gateway"})
        self.fail = False
        registry.refresh()
        self.assertIn("owner-mcp", registry)

    def test_a_key_that_cannot_be_loaded_skips_only_its_row(self) -> None:
        from cryptography.exceptions import UnsupportedAlgorithm

        def boom(client: Any) -> None:
            if client.client_id == "boom-client":
                raise UnsupportedAlgorithm("x")

        self.rows.append(("boom-client", self.entry(self.db_public)))
        registry = ClientRegistry(self.static, self.load, boom)
        with self.assertLogs("platform_identity.client_registry", "WARNING"):
            self.assertTrue(registry.refresh())
        self.assertEqual(set(registry), {"ai-gateway", "owner-mcp"})

    def test_discovery_advertises_the_grant_with_database_clients_only(self) -> None:
        self.registry = ClientRegistry({}, self.load, service_client_check(AUDIENCES, {}))
        client = self.app()
        self.assertNotIn(CLIENT_CREDENTIALS, client.get("/.well-known/openid-configuration").json()
                         ["grant_types_supported"])
        self.registry.refresh()
        self.assertIn(CLIENT_CREDENTIALS, client.get("/.well-known/openid-configuration").json()
                      ["grant_types_supported"])

    # --- refresh rules ----------------------------------------------------------------------------

    def test_a_failed_read_keeps_the_last_good_clients(self) -> None:
        self.registry.refresh()
        self.fail = True
        with self.assertLogs("platform_identity.client_registry", "WARNING"):
            self.assertFalse(self.registry.refresh())
        self.assertIn("owner-mcp", self.registry)
        self.assertFalse(ClientRegistry(self.static, self.load, lambda c: None).loaded)

    def test_rows_that_do_not_validate_are_skipped_by_client_id(self) -> None:
        taken_subject = self.static["ai-gateway"].subject
        bad = {
            "any-workspace": self.entry(self.db_public, workspace="*"),
            "delegating": self.entry(self.db_public, workspace="*", delegate_from="tasks-api",
                                     delegable_scopes=["data.quota:read"]),
            "installable": self.entry(self.db_public, products=["finance"]),
            "other-audience": self.entry(self.db_public, audiences=["crm-api"]),
            "odd-scope": self.entry(self.db_public, scopes=["not-a-permission:x"]),
            "too-many-scopes": self.entry(self.db_public, scopes=[f"tasks.i{i}:read" for i in range(257)]),
            "not-an-object": "[]",
            "Bad_Id": self.entry(self.db_public),
            "ai-gateway": self.entry(self.db_public),  # already in the environment
            "same-subject": self.entry(self.db_public, subject=str(taken_subject)),
        }
        self.rows += list(bad.items())
        with self.assertLogs("platform_identity.client_registry", "WARNING") as logs:
            self.assertTrue(self.registry.refresh())
        self.assertEqual(set(self.registry), {"ai-gateway", "owner-mcp"})
        self.assertNotIn(self.db_public.splitlines()[1], "\n".join(logs.output))
        # The environment client was not replaced by the row with its name.
        self.assertEqual(self.registry["ai-gateway"].subject, taken_subject)

    def test_at_most_max_db_clients_are_read(self) -> None:
        self.rows = [(f"client-{i:03d}", self.entry(self.db_public)) for i in range(MAX_DB_CLIENTS + 2)]
        with self.assertLogs("platform_identity.client_registry", "WARNING"):
            self.registry.refresh()
        self.assertEqual(len(self.registry), MAX_DB_CLIENTS + 1)

    def test_parse_db_client_refuses_installable_clients(self) -> None:
        with self.assertRaises(ValueError):
            parse_db_client("x-client", self.entry(self.db_public, workspace="*"))
        self.assertEqual(len(parse_db_client("x-client", self.entry(self.db_public, scopes=WIDE_SCOPES)).scopes), 180)

    def test_pool_loader_reads_enabled_rows(self) -> None:
        queries: list[str] = []

        class Conn:
            def execute(self, query: str) -> Any:
                queries.append(query)
                return self

            def fetchall(self) -> list[Any]:
                return [("owner-mcp", {"a": 1}), {"client_id": "b-client", "entry": {"b": 2}}]

            def rollback(self) -> None:
                queries.append("rollback")

        class Pool:
            def connection(self) -> Any:
                class Ctx:
                    def __enter__(self) -> Conn:
                        return Conn()

                    def __exit__(self, *exc: Any) -> None:
                        return None

                return Ctx()

        self.assertEqual(pool_loader(Pool())(), [("owner-mcp", {"a": 1}), ("b-client", {"b": 2})])
        self.assertIn("WHERE enabled", queries[0])
        self.assertEqual(queries[-1], "rollback")

    def test_config_reads_the_database_switch(self) -> None:
        env = {"IDENTITY_DATABASE_URL": "postgresql://x", "IDENTITY_SIGNING_KEY_PEM": key_pair()[0],
               "IDENTITY_ISSUER": ISSUER, "IDENTITY_PLATFORM_ISSUER": PLATFORM_ISSUER,
               "IDENTITY_PLATFORM_PUBLIC_KEY_PEM": self.platform_public, "IDENTITY_TOKEN_AUDIENCES": "tasks-api"}
        self.assertFalse(Config.from_env(env).service_clients_db)
        env["IDENTITY_SERVICE_CLIENTS_DB"] = "on"
        self.assertTrue(Config.from_env(env).service_clients_db)
        env["IDENTITY_SERVICE_CLIENTS_DB"] = "yes"
        with self.assertRaises(ConfigError):
            Config.from_env(env)
