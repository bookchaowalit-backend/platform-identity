"""Golden test for ``Config.from_env``: the settings, their defaults and the order and text of its errors.

``from_env`` reads about 45 environment variables and stops at the first bad one, so the order in
which it looks is part of its behaviour: the operator sees one message per start. This test builds
a few thousand made-up environments from two valid ones (one minimal, one with every feature on):
every variable deleted and set to each of about 40 odd values, plus seeded combinations of two to
four faults. It records, for each, either the error (type and text) or a digest of every field of
the resulting ``Config``. ``config_golden.json`` was recorded from the code before ``from_env`` was
split into groups of settings; the test fails on any difference.

Only made-up values are used (no real key, address or password) and no environment is read: every
call passes its own mapping.

    GOLDEN_WRITE=1 python -m unittest tests.service.test_config_golden    record the file again
                                                                          (only for a change meant
                                                                          to alter behaviour)
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import unittest
import uuid
from collections.abc import Mapping
from dataclasses import fields, is_dataclass
from pathlib import Path

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from platform_identity.config import Config
except ImportError:  # pragma: no cover - dependencies absent
    Config = None  # type: ignore[assignment,misc]

GOLDEN = Path(__file__).with_name("config_golden.json")
P = "IDENTITY_"
SUBJECT_A, SUBJECT_B, WORKSPACE_A = (str(uuid.UUID(int=n)) for n in (101, 102, 201))


def public_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def clients(pem: str) -> dict[str, dict[str, object]]:
    text = pem.replace("\n", "\\n")
    return {
        "svc-fixed": {"subject": SUBJECT_A, "workspace": WORKSPACE_A, "audiences": ["transactions-api"],
                      "scopes": ["shared:thing", "finance.invoice:read"], "public_key_pem": text},
        "svc-any": {"subject": SUBJECT_B, "workspace": "*", "audiences": ["finance-api"],
                    "scopes": ["finance.invoice:read"], "public_key_pem": text, "products": ["finance"],
                    "delegate_from": "finance-api", "delegable_scopes": ["finance.invoice:read"]},
    }


def base_a() -> dict[str, str]:
    return {
        P + "DATABASE_URL": "postgresql://made-up/db",
        P + "SIGNING_KEY_PEM": "made-up-signing-key\\nline-two",
        P + "ISSUER": "https://identity.example.test/",
        P + "PLATFORM_ISSUER": "https://platform.example.test",
        P + "PLATFORM_PUBLIC_KEY_PEM": "made-up-public-key\\nline-two",
        P + "TOKEN_AUDIENCES": "finance-api,transactions-api,tax-api,identity-api",
    }


def base_b(pem: str) -> dict[str, str]:
    env = base_a()
    env.update({
        P + "PLATFORM_JWKS_URL": "https://platform.example.test/jwks",
        P + "PLATFORM_MAX_LIFETIME": "900",
        P + "GOOGLE_CLIENT_IDS": "made-up-1.apps.example.test, made-up-2.apps.example.test",
        P + "CELL_AUDIENCES": "transactions-api,tax-api",
        P + "AUDIENCE_BUNDLES_JSON": json.dumps({"finance-api": ["transactions-api", "tax-api", "platform-api"]}),
        P + "BUNDLE_TOKEN_TTL_SECONDS": "120",
        P + "DECIDE_MODE": "record",
        P + "SHADOW_MIRROR_KEY": "made-up-mirror-key-0123456789abcdef-xyz",
        P + "ENTITLEMENT_MODE": "enforce",
        P + "ENTITLEMENT_URL": "https://finance.example.test/v1/finance-api",
        P + "ENTITLEMENT_SUBJECT": str(uuid.UUID(int=301)),
        P + "ENTITLEMENT_CEILINGS_JSON": json.dumps({"finance-api": ["finance.invoice:read", "finance.invoice:delete"]}),
        P + "RATE_LIMIT_MODE": "postgres",
        P + "RATE_LIMIT_DATABASE_URL": "postgresql://made-up/limiter",
        P + "RATE_LIMIT_PER_KEY": "40",
        P + "RATE_LIMIT_GLOBAL": "400",
        P + "RATE_LIMIT_POOL_MAX": "5",
        P + "TRUSTED_PROXIES": "10.0.0.0/8, 192.168.0.0/16",
        P + "DB_POOL_MAX": "9",
        P + "DB_TIMEOUT_SECONDS": "7.5",
        P + "DB_STATEMENT_TIMEOUT_MS": "6000",
        P + "MAX_CONCURRENCY": "65",
        P + "SHARED_SCOPE_PERMISSIONS_JSON": json.dumps({"shared:thing": "finance.invoice:read"}),
        P + "SERVICE_CLIENTS_JSON": json.dumps(clients(pem)),
        P + "SERVICE_CLIENTS_DB": "on",
        P + "TENANCY_MODE": "on",
        P + "INVITE_KEY": "made-up-invite-key-0123456789abcdef-xyz",
        P + "INVITE_KEY_PREVIOUS": "made-up-previous-key-0123456789abcdef",
        P + "SIGNUP_PRODUCTS": "finance",
        P + "SIGNUP_MODE": "invite_code",
        P + "SIGNUP_CODES_SHA256": "a" * 64 + "," + "B" * 64,
        P + "SIGNUP_PER_HOUR": "25",
        P + "MAX_OWNED_WORKSPACES": "4",
        P + "ROLE_TEMPLATES_JSON": json.dumps({"finance": {"owner": ["finance.invoice:read"],
                                                           "viewer": ["finance.invoice:read"]}}),
        P + "DEFAULT_INSTALLS": json.dumps({"finance": ["svc-any"]}),
        "HOST": "127.0.0.1",
        "PORT": "9090",
    })
    return env


GENERIC = [
    "", " ", "x", "0", "1", "-1", "99999999999", "abc", "1.5", ".05", "31", "on", "off", "yes", "record", "shadow",
    "enforce", "local", "postgres", "{}", "[]", "null", '{"a": 1}', '{"a":1,"a":2}', "https://x.test", "http://x.test",
    "http://localhost:9", "a,b", " a , b ", "A_B", "x" * 40, "x" * 9000, "10.0.0.0/8", "0.0.0.0/0", "not-a-cidr",
    "nan", "inf", "k" * 32, "k" * 31, "k bad " + "k" * 32,
]  # fmt: skip


def specific() -> dict[str, list[str]]:
    j = json.dumps
    return {
        P + "TOKEN_AUDIENCES": ["finance-api", "finance-api,tax-api,transactions-api,identity-api,platform-api",
                                "Finance-API", "f", "a,,b,identity-api", "x" * 70],
        P + "CELL_AUDIENCES": ["transactions-api", "platform-api", "tax-api,unknown-api", "identity-api",
                               "transactions-api,platform-api"],
        P + "AUDIENCE_BUNDLES_JSON": [
            j({"finance-api": ["transactions-api"]}), j({"finance-api": ["tax-api", "platform-api"], "tax-api": []}),
            j({"transactions-api": ["tax-api"]}), j({"finance-api": ["finance-api"]}), j({"platform-api": ["tax-api"]}),
            j({"finance-api": ["tax-api"], "tax-api": ["transactions-api"]}), j({"identity-api": ["tax-api"]}),
            j({"finance-api": ["Bad Member"]}), j({"finance-api": list("abcdefghijklmnopq")}), "[1]",
            '{"finance-api": ["tax-api"], "finance-api": ["tax-api"]}', "{" * 5000, "[" * 5000,
        ],  # fmt: skip
        P + "ENTITLEMENT_CEILINGS_JSON": [
            j({"finance-api": ["finance.invoice:read"]}), j({"tax-api": ["tax.item:read"]}),
            j({"finance-api": ["finance.invoice:write"]}), j({"finance-api": []}), j({"finance-api": "x"}),
            j({"finance-api": ["Bad"]}), j({"finance-api": ["a.b:read"] * 129}), "", "[]", "{}", "[" * 5000,
        ],
        P + "ENTITLEMENT_URL": ["https://x.test", "https://x.test/v1/y", "https://x.test/v1/../y", "https://u:p@x.test",
                                "https://x.test?q=1", "https://x.test#f", "ftp://x.test", "https:///v1"],
        P + "ENTITLEMENT_SUBJECT": [str(uuid.UUID(int=7)), "nope", "", "{" + str(uuid.UUID(int=8)) + "}"],
        P + "ENTITLEMENT_MODE": ["off", "shadow", "enforce", "ON", " enforce ", ""],
        P + "SHARED_SCOPE_PERMISSIONS_JSON": [
            j({"shared:thing": "finance.invoice:read"}), j({"finance.invoice:read": "finance.invoice:read"}),
            j({"shared:thing": "nope"}), j({"Shared:Thing": "finance.invoice:read"}), j({"s" * 129 + ":x": "a.b:read"}),
            j({f"s{i}:x": "a.b:read" for i in range(65)}), "[]", '{"a:b": "c.d:read", "a:b": "c.d:read"}',
            "{" * 3000, "x" * 17000,
        ],
        P + "SERVICE_CLIENTS_JSON": [
            "", " ", "{}", "[]", "not json", "{" * 5000,
        ],  # more are added by service_client_variants()
        P + "SERVICE_CLIENTS_DB": ["off", "on", "ON", " on ", ""],
        P + "TENANCY_MODE": ["off", "on", "ON", " on ", "maybe", ""],
        P + "SIGNUP_MODE": ["closed", "invite_code", "open", "other", ""],
        P + "SIGNUP_CODES_SHA256": ["a" * 64, "g" * 64, "a" * 63, "A" * 64 + ",", "a" * 64 + "," + "a" * 64],
        P + "ROLE_TEMPLATES_JSON": [
            j({"finance": {"owner": ["finance.invoice:read"]}}), j({"finance": {"viewer": ["finance.invoice:read"]}}),
            j({"Finance": {"owner": ["finance.invoice:read"]}}), j({"finance": {"owner": []}}),
            j({"finance": {"owner": ["bad"]}}), j({"finance": {"Owner": ["a.b:read"]}}), j({"finance": []}), "[]",
            j({"finance": {"owner": ["a.b:read"] * 257}}),
        ],
        P + "DEFAULT_INSTALLS": [
            j({"finance": ["svc-any"]}), j({"finance": ["svc-fixed"]}), j({"finance": ["nope"]}), j({"other": ["svc-any"]}),
            j({"finance": "svc-any"}), "[]", j({"finance": []}),
        ],
        P + "SIGNUP_PRODUCTS": ["finance", "finance,other", "other", ""],
        P + "INVITE_KEY": ["k" * 32, "k" * 31, "", "k" * 100],
        P + "INVITE_KEY_PREVIOUS": ["k" * 32, "k" * 31, ""],
        P + "TRUSTED_PROXIES": [",".join(f"10.0.{i}.0/24" for i in range(33)), "10.0.0.1", "::/0", "fd00::/8", "10.0.0.0/33"],
        P + "RATE_LIMIT_MODE": ["local", "postgres", "redis", "", " postgres "],
        P + "DB_TIMEOUT_SECONDS": ["0.1", "30", "30.1", "0.09", "1e1", "-1", "nan", "inf", "5"],
        P + "PLATFORM_MAX_LIFETIME": ["1", "3600", "86400", "999999", "0", "-5", "x"],
        P + "ISSUER": ["http://localhost:8080", "http://127.0.0.1", "https://identity.example.test", "ftp://x.test",
                       "https://platform.example.test", "https://platform.example.test/"],
        P + "PLATFORM_ISSUER": ["https://identity.example.test", "https://identity.example.test/", "other"],
        "PORT": ["80", "0", "-1", "abc", "", " 80 ", "99999999999999999999"],
        "HOST": ["", "::", "localhost"],
    }  # fmt: skip


def service_client_variants(pem: str) -> list[str]:
    j = json.dumps

    def make(**changes: object) -> str:
        data = clients(pem)
        for name, change in changes.items():
            key, _, field_name = name.partition("__")
            if change is None:
                data[key].pop(field_name, None)
            else:
                data[key][field_name] = change
        return j(data)

    other = clients(pem)
    other["svc-any"]["subject"] = SUBJECT_A
    twice = clients(pem)
    twice["svc-fixed"]["delegate_from"] = "finance-api"
    twice["svc-fixed"]["delegable_scopes"] = ["shared:thing"]
    twice["svc-fixed"]["workspace"] = "*"
    return [
        make(**{"svc-fixed__audiences": ["unknown-api"]}),
        make(**{"svc-fixed__scopes": ["unmapped:scope"]}),
        make(**{"svc-any__delegate_from": "unknown-api"}),
        make(**{"svc-any__delegate_from": None, "svc-any__delegable_scopes": None}),
        make(**{"svc-any__workspace": WORKSPACE_A, "svc-any__delegate_from": None, "svc-any__delegable_scopes": None,
                "svc-any__products": None}),
        make(**{"svc-fixed__public_key_pem": "not a key"}),
        make(**{"svc-fixed__subject": "nope"}),
        make(**{"svc-fixed__products": ["finance"]}),
        j(other), j(twice),
        j({"svc-only": clients(pem)["svc-fixed"]}),
        j({"Bad Id": clients(pem)["svc-fixed"]}),
        j({f"svc-{i:02d}": {**clients(pem)["svc-fixed"], "subject": str(uuid.UUID(int=900 + i))} for i in range(33)}),
    ]


def norm(value: object) -> object:
    if isinstance(value, Mapping):
        return {"@": type(value).__name__, "v": {str(k): norm(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}}
    if isinstance(value, frozenset | set):
        return {"@": "set", "v": sorted(norm(v) for v in value)}  # type: ignore[type-var]
    if isinstance(value, tuple | list):
        return {"@": type(value).__name__, "v": [norm(v) for v in value]}
    if isinstance(value, uuid.UUID):
        return f"uuid:{value}"
    if isinstance(value, bytes):
        return f"bytes:{value.decode()}"
    if is_dataclass(value) and not isinstance(value, type):
        out = {}
        for f in fields(value):
            attr = getattr(value, f.name)
            out[f.name] = f"rsa:{attr.key_size}" if f.name == "public_key" else norm(attr)
        return {"@": type(value).__name__, "v": out}
    return value


def outcome(env: Mapping[str, str]) -> list[str]:
    try:
        config = Config.from_env(env)
    except SystemExit as exc:  # ConfigError
        # TenancyConfig names the first product without an owner role in set order, which changes with
        # PYTHONHASHSEED; which one it names is not part of the contract
        return [type(exc).__name__, re.sub(r"product .* needs role templates", "product <one> needs role templates", str(exc.code))]
    except Exception as exc:  # noqa: BLE001 - recorded: a bad PORT raises ValueError, not ConfigError
        return [type(exc).__name__, str(exc)]
    text = json.dumps(norm(config), sort_keys=True, default=repr)
    return ["ok", hashlib.sha256(text.encode()).hexdigest()[:20]]


def interplay(pem: str) -> list[tuple[str, dict[str, str]]]:
    """Settings that are checked against each other: two changes that are only wrong together."""
    j = json.dumps
    every = P + "TOKEN_AUDIENCES"
    aud = "finance-api,transactions-api,tax-api,identity-api"
    return [
        ("B", {every: aud + ",platform-api", P + "CELL_AUDIENCES": "transactions-api,platform-api"}),
        ("B", {every: aud + ",platform-api", P + "AUDIENCE_BUNDLES_JSON": j({"platform-api": ["tax-api"]})}),
        ("B", {every: aud + ",platform-api", P + "AUDIENCE_BUNDLES_JSON": j({"finance-api": ["platform-api"]})}),
        ("B", {P + "AUDIENCE_BUNDLES_JSON": j({"tax-api": ["finance-api"]})}),
        ("B", {P + "AUDIENCE_BUNDLES_JSON": j({"finance-api": ["unissuable-api"]})}),
        ("B", {P + "AUDIENCE_BUNDLES_JSON": j({"finance-api": ["tax-api"], "transactions-api": ["finance-api"]})}),
        ("B", {P + "CELL_AUDIENCES": "finance-api"}),
        ("B", {P + "TENANCY_MODE": "off"}),
        ("B", {P + "TENANCY_MODE": "off", P + "SERVICE_CLIENTS_JSON": j({k: v for k, v in clients(pem).items() if k == "svc-fixed"})}),
        ("B", {every: "finance-api,transactions-api,tax-api"}),
        ("B", {P + "CELL_AUDIENCES": "transactions-api,identity-api"}),
        ("B", {P + "AUDIENCE_BUNDLES_JSON": j({"identity-api": ["tax-api"]})}),
        ("B", {P + "AUDIENCE_BUNDLES_JSON": j({"finance-api": ["identity-api"]})}),
        ("B", {P + "DECIDE_MODE": "shadow", P + "SHADOW_MIRROR_KEY": "short"}),
        ("B", {P + "DECIDE_MODE": "record", P + "SHADOW_MIRROR_KEY": ""}),
        ("B", {P + "ISSUER": "https://platform.example.test", P + "PLATFORM_JWKS_URL": ""}),
        ("B", {P + "PLATFORM_JWKS_URL": "", P + "PLATFORM_PUBLIC_KEY_PEM": ""}),
        ("B", {P + "PLATFORM_JWKS_URL": "", P + "PLATFORM_PUBLIC_KEY_PEM": "", P + "DATABASE_URL": ""}),
        ("B", {P + "ENTITLEMENT_MODE": "shadow", P + "ENTITLEMENT_CEILINGS_JSON": j({"tax-api": ["tax.item:read"]})}),
        ("B", {P + "ENTITLEMENT_MODE": "off", P + "ENTITLEMENT_URL": "nonsense", P + "ENTITLEMENT_SUBJECT": "nonsense"}),
        ("B", {P + "RATE_LIMIT_MODE": "postgres", P + "RATE_LIMIT_DATABASE_URL": "", P + "RATE_LIMIT_PER_KEY": "x"}),
        ("B", {P + "TRUSTED_PROXIES": "0.0.0.0/0", P + "DB_TIMEOUT_SECONDS": "x"}),
        ("B", {P + "DB_TIMEOUT_SECONDS": "x", P + "SHARED_SCOPE_PERMISSIONS_JSON": "x"}),
        ("B", {P + "SHARED_SCOPE_PERMISSIONS_JSON": "{}"}),
        ("B", {P + "SERVICE_CLIENTS_DB": "x", P + "RATE_LIMIT_PER_KEY": "x"}),
        ("B", {P + "RATE_LIMIT_PER_KEY": "x", P + "DB_POOL_MAX": "x", P + "DATABASE_URL": ""}),
        ("B", {P + "DB_POOL_MAX": "99", P + "RATE_LIMIT_GLOBAL": "x"}),
        ("B", {P + "MAX_CONCURRENCY": "x", P + "DATABASE_URL": "", P + "SIGNING_KEY_PEM": ""}),
        ("B", {P + "DATABASE_URL": "", P + "SIGNING_KEY_PEM": "", "PORT": "x"}),
        ("B", {P + "SIGNING_KEY_PEM": "", "PORT": "x"}),
        ("B", {"PORT": "x", P + "SIGNUP_PER_HOUR": "x"}),
        ("B", {P + "SIGNUP_MODE": "x", P + "SIGNUP_PER_HOUR": "x"}),
        ("B", {P + "SIGNUP_PER_HOUR": "0", P + "MAX_OWNED_WORKSPACES": "x"}),
        ("B", {P + "SIGNUP_PRODUCTS": "finance,other", P + "ROLE_TEMPLATES_JSON": j({"finance": {"owner": ["a.b:read"]}})}),
        ("B", {P + "DEFAULT_INSTALLS": j({"finance": ["svc-any"]}), P + "SIGNUP_PRODUCTS": "other"}),
        ("A", {P + "TENANCY_MODE": "on"}),
        ("A", {P + "TENANCY_MODE": "on", P + "INVITE_KEY": "k" * 32}),
        ("A", {P + "TENANCY_MODE": "on", P + "INVITE_KEY": "k" * 32, P + "SIGNUP_PRODUCTS": "finance"}),
        ("A", {P + "TENANCY_MODE": "on", P + "INVITE_KEY": "k" * 32, P + "SIGNUP_MODE": "open"}),
        ("A", {P + "TOKEN_AUDIENCES": "", P + "CELL_AUDIENCES": ""}),
        ("A", {P + "TOKEN_AUDIENCES": "", P + "SERVICE_CLIENTS_JSON": j(clients(pem))}),
        ("A", {P + "SERVICE_CLIENTS_JSON": j(clients(pem))}),
        ("A", {P + "SERVICE_CLIENTS_JSON": j({"svc-fixed": clients(pem)["svc-fixed"]})}),
        ("A", {P + "SERVICE_CLIENTS_JSON": j({"svc-fixed": clients(pem)["svc-fixed"]}),
               P + "SHARED_SCOPE_PERMISSIONS_JSON": j({"shared:thing": "finance.invoice:read"})}),
    ]


def environments(pem: str) -> dict[str, dict[str, str]]:
    bases = {"A": base_a(), "B": base_b(pem)}
    bank = specific()
    bank[P + "SERVICE_CLIENTS_JSON"] = bank[P + "SERVICE_CLIENTS_JSON"] + service_client_variants(pem)
    names = sorted({*base_b(pem), *bank, P + "ENTITLEMENT_MODE", P + "RATE_LIMIT_MODE"})
    out: dict[str, dict[str, str]] = {"A|valid": dict(bases["A"]), "B|valid": dict(bases["B"]), "empty": {}}
    for tag, base in bases.items():
        for name in names:
            env = dict(base)
            env.pop(name, None)
            out[f"{tag}|{name}|del"] = env
            for i, value in enumerate([*GENERIC, *bank.get(name, [])]):
                out[f"{tag}|{name}|{i}"] = {**base, name: value}
    # entitlement on the minimal base, where its settings are not yet there
    for mode in ("shadow", "enforce"):
        out[f"A|entitlement-{mode}"] = {**bases["A"], P + "ENTITLEMENT_MODE": mode}
    for i, (tag, delta) in enumerate(interplay(pem)):
        out[f"{tag}|interplay{i:02d}"] = {**(bases[tag]), **delta}
    rng = random.Random(20261228)
    pool = [(n, v) for n in names for v in [*GENERIC[::3], *bank.get(n, []), *bank.get(n, [])]]
    for n in range(3000):
        env = dict(bases["B" if rng.random() < 0.8 else "A"])
        for _ in range(rng.randint(2, 4)):
            name, value = rng.choice(pool)
            if rng.random() < 0.15:
                env.pop(name, None)
            else:
                env[name] = value
        out[f"combo{n:04d}"] = env
    return out


@unittest.skipIf(Config is None, "service dependencies are not installed")
class ConfigGoldenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cases = environments(public_pem())

    def test_there_are_enough_environments(self) -> None:
        self.assertGreater(len(self.cases), 1000)

    def test_the_valid_environments_load(self) -> None:
        for tag in ("A|valid", "B|valid"):
            self.assertEqual(outcome(self.cases[tag])[0], "ok", tag)
        config = Config.from_env(self.cases["B|valid"])
        self.assertEqual((config.issuer, config.port, config.decide_mode), ("https://identity.example.test", 9090, "record"))
        self.assertEqual(config.tenancy.signup_per_hour, 25)  # type: ignore[union-attr]
        self.assertEqual(sorted(config.service_clients), ["svc-any", "svc-fixed"])

    def test_every_outcome_matches_the_recorded_one(self) -> None:
        results = {key: outcome(env) for key, env in sorted(self.cases.items())}
        if os.environ.get("GOLDEN_WRITE") == "1":
            rows = ",\n".join(f"{json.dumps(k)}: {json.dumps(v)}" for k, v in results.items())
            GOLDEN.write_text("{\n" + rows + "\n}\n", encoding="utf-8")
            self.skipTest(f"recorded {len(results)} environments")
        recorded = json.loads(GOLDEN.read_text(encoding="utf-8"))
        self.assertEqual(sorted(recorded), sorted(results))
        for key in sorted(results):
            with self.subTest(key):
                self.assertEqual(recorded[key], results[key])

    def test_the_environments_reach_the_main_outcomes(self) -> None:
        results = [outcome(env) for env in self.cases.values()]
        kinds = {r[0] for r in results}
        self.assertEqual(kinds, {"ok", "ConfigError", "ValueError"})
        self.assertGreater(sum(r[0] == "ok" for r in results), 200)
        self.assertGreater(len({r[1] for r in results if r[0] == "ConfigError"}), 40)  # many different messages


if __name__ == "__main__":
    unittest.main()
