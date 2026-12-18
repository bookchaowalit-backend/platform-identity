"""The prepared thai-business-api service client (docs/THAI-BUSINESS-API-CLIENT.md) is valid as written.

The entry in docs/service-clients/thai-business-api.json holds two placeholders (the system workspace id and
the public half of the key, both filled in by the owner); everything else is checked here exactly.
"""

from __future__ import annotations

import json
import unittest
import uuid
from pathlib import Path

try:
    from platform_identity.config import Config, ConfigError
    from platform_identity.service_clients import MAX_CLIENTS, parse_service_clients
except ImportError:  # pragma: no cover - dependencies absent
    Config = None  # type: ignore[assignment,misc]

from service.test_app import ISSUER, PLATFORM_ISSUER, key_pair

ENTRY = Path(__file__).resolve().parents[2] / "docs" / "service-clients" / "thai-business-api.json"
SHARED = {"audit:write": "security.audit:write", "credits:usage-write": "credits.usage:write"}


@unittest.skipIf(Config is None, "service dependencies are not installed")
class ThaiBusinessApiClientTest(unittest.TestCase):
    def filled(self) -> tuple[dict, uuid.UUID]:
        workspace = uuid.uuid4()
        raw = json.loads(ENTRY.read_text())
        raw["thai-business-api"]["workspace"] = str(workspace)
        raw["thai-business-api"]["public_key_pem"] = key_pair()[1]
        return raw, workspace

    def test_entry_has_least_privilege_and_parses(self) -> None:
        raw = json.loads(ENTRY.read_text())
        entry = raw["thai-business-api"]
        self.assertEqual(set(raw), {"thai-business-api"})
        self.assertEqual(entry["scopes"], ["credits:usage-write", "audit:write"])
        self.assertEqual(entry["audiences"], ["credits-api", "security-api"])
        self.assertNotIn("delegate_from", entry)
        self.assertTrue(entry["workspace"].startswith("<") and entry["public_key_pem"].startswith("<"))
        filled, workspace = self.filled()
        client = parse_service_clients(json.dumps(filled))["thai-business-api"]
        self.assertEqual(client.subject, uuid.UUID("4fc1e120-11d1-430c-8687-5ea3b9c32563"))
        self.assertEqual(client.workspace, workspace)
        self.assertEqual(client.scopes, frozenset({"credits:usage-write", "audit:write"}))
        with self.assertRaises(ValueError):  # placeholders left in: identity refuses to start, never half-works
            parse_service_clients(ENTRY.read_text())

    def test_identity_starts_only_with_the_scope_mapped_and_the_audiences_listed(self) -> None:
        filled, _ = self.filled()
        env = {"IDENTITY_DATABASE_URL": "postgresql://x", "IDENTITY_SIGNING_KEY_PEM": key_pair()[0],
               "IDENTITY_ISSUER": ISSUER, "IDENTITY_PLATFORM_ISSUER": PLATFORM_ISSUER,
               "IDENTITY_PLATFORM_PUBLIC_KEY_PEM": key_pair()[1],
               "IDENTITY_TOKEN_AUDIENCES": "tasks-api,security-api,credits-api",
               "IDENTITY_SHARED_SCOPE_PERMISSIONS_JSON": json.dumps(SHARED),
               "IDENTITY_SERVICE_CLIENTS_JSON": json.dumps(filled)}
        self.assertIn("thai-business-api", Config.from_env(env).service_clients)
        no_map = env | {"IDENTITY_SHARED_SCOPE_PERMISSIONS_JSON": json.dumps({"audit:write": "security.audit:write"})}
        no_audience = env | {"IDENTITY_TOKEN_AUDIENCES": "tasks-api,security-api"}
        for name, bad in {"scope not mapped": no_map, "audience missing": no_audience}.items():
            with self.subTest(name), self.assertRaises(ConfigError):
                Config.from_env(bad)

    def test_room_for_the_entry(self) -> None:
        self.assertGreaterEqual(MAX_CLIENTS, 2)  # posture-monitor + thai-business-api today


if __name__ == "__main__":
    unittest.main()
