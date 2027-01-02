"""Rules of token verification, token issue and admission, held for generated inputs (no database needed)."""

from __future__ import annotations

import time
import uuid
from functools import lru_cache

import jwt
import pytest
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st
from service.test_app import (
    GOOGLE_CLIENT,
    ISSUER,
    PLATFORM_ISSUER,
    FakeConnection,
    FakeDatabase,
    key_pair,
)
from starlette.requests import Request

from platform_identity.app import (
    ACCESS_TOKEN_TYPE,
    ID_TOKEN_TYPE,
    TOKEN_EXCHANGE,
    RateLimiter,
    client_address,
    create_app,
)
from platform_identity.auth import (
    HARD_MAX_LIFETIME_SECONDS,
    MAX_LIFETIME_SECONDS,
    TokenVerifier,
    Unauthenticated,
)
from platform_identity.entitlement import Entitlement
from platform_identity.google import GoogleVerifier
from platform_identity.keys import SigningKey, StaticKey
from platform_identity.service_clients import (
    ASSERTION_TYPE,
    CLIENT_CREDENTIALS,
    ReplayCache,
    parse_client_entry,
)
from platform_identity.tenancy import TenancyConfig

FEW = settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
MANY = settings(max_examples=500, deadline=None)

NAMES = ["tasks.task:read", "tasks.task:write", "tasks.task:delete", "tax.tax-item:read", "tax.tax-item:write"]
SHARED = {f"quota{i}:service": name for i, name in enumerate(NAMES)}
SUBSETS = st.sets(st.sampled_from(NAMES))


@lru_cache(maxsize=None)
def pairs() -> dict[str, tuple[str, str]]:
    return {name: key_pair() for name in ("platform", "google", "identity", "client", "stranger")}


def public(name: str) -> str:
    return pairs()[name][1]


def signed(name: str, claims: dict) -> str:
    return jwt.encode({**claims}, pairs()[name][0], algorithm="RS256")


class Grants(FakeDatabase):
    """authorize() answers from a set of held permissions per identity, as the platform does."""

    def __init__(self, held: set[str], per_identity: dict | None = None) -> None:
        super().__init__()
        self.held = held
        self.per_identity = per_identity or {}
        self.kinds: dict[uuid.UUID, str] = {}

    def connect(self) -> FakeConnection:
        database = self

        class Connection(FakeConnection):
            def execute(self, query: str, params: tuple = ()):
                if "platform.tenancy_active" in query:
                    kind = database.kinds.get(params[0])
                    self._row = {"kind": kind} if kind else None
                    return self
                super().execute(query, params)
                if "platform.authorize" in query:
                    held = database.per_identity.get(params[0], database.held)
                    self._row = {"decision": "allow" if params[2] in held else "deny",
                                 "reason": "x", "decision_id": uuid.uuid4()}
                return self

        return Connection(self)


def application(database: FakeDatabase, **extra) -> TestClient:
    options = {"token_audiences": frozenset({"tasks-api", "identity-api"}), "shared_scope_permissions": SHARED,
               "rate_limiter": RateLimiter(10**9), **extra}
    return TestClient(create_app(
        connect=database.connect, platform_verifier=TokenVerifier(StaticKey(public("platform")), PLATFORM_ISSUER),
        signing_key=SigningKey(pairs()["identity"][0]), issuer=ISSUER,
        google=GoogleVerifier(StaticKey(public("google")), frozenset({GOOGLE_CLIENT})), **options))


def claims_of(response) -> dict:
    return jwt.decode(response.json()["access_token"], public("identity"), algorithms=["RS256"],
                      options={"verify_aud": False})


def google_proof() -> str:
    now = int(time.time())
    return signed("google", {"iss": "https://accounts.google.com", "aud": GOOGLE_CLIENT, "sub": "42",
                             "iat": now, "exp": now + 300})


# --- what a bearer may do -------------------------------------------------------


@MANY
@given(lifetime=st.integers(3, HARD_MAX_LIFETIME_SECONDS * 2), limit=st.integers(1, HARD_MAX_LIFETIME_SECONDS),
       delegated=st.booleans())
def test_a_platform_token_lives_only_as_long_as_its_kind_allows(lifetime, limit, delegated):
    now = int(time.time())
    # A live one: ends at least a few seconds from now whatever its lifetime.
    start = min(now, now + 60 - lifetime)
    if start + lifetime <= now + 2:
        start = now
    claims = {"iss": PLATFORM_ISSUER, "aud": "platform-api", "sub": str(uuid.uuid4()), "ws": str(uuid.uuid4()),
              "iat": start, "exp": start + lifetime, "jti": "j"}
    if delegated:
        claims.update({"del": str(uuid.uuid4()), "obo": str(uuid.uuid4())})
    verifier = TokenVerifier(StaticKey(public("platform")), PLATFORM_ISSUER, max_lifetime=limit)
    header = "Bearer " + signed("platform", claims)
    if lifetime <= (limit if delegated else min(limit, MAX_LIFETIME_SECONDS)):
        principal = verifier.verify(header, None)
        assert str(principal.actor) == claims["sub"] and str(principal.workspace) == claims["ws"]
    else:
        with pytest.raises(Unauthenticated):
            verifier.verify(header, None)


@MANY
@given(lifetime=st.integers(3, HARD_MAX_LIFETIME_SECONDS), expired=st.integers(0, 10**6))
def test_an_expired_token_is_never_accepted(lifetime, expired):
    assume(expired > 0)
    end = int(time.time()) - expired
    claims = {"iss": PLATFORM_ISSUER, "aud": "platform-api", "sub": str(uuid.uuid4()), "ws": str(uuid.uuid4()),
              "iat": end - lifetime, "exp": end, "jti": "j"}
    with pytest.raises(Unauthenticated):
        TokenVerifier(StaticKey(public("platform")), PLATFORM_ISSUER).verify("Bearer " + signed("platform", claims),
                                                                              None)


@FEW
@given(extra=st.sets(st.sampled_from(["del", "obo", "act"])), lifetime=st.integers(5, 3 * MAX_LIFETIME_SECONDS),
       signer=st.sampled_from(["identity", "stranger"]))
def test_only_a_short_undelegated_token_of_our_own_key_passes_as_identity_issued(extra, lifetime, signer):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": "platform-api", "sub": str(uuid.uuid4()), "ws": str(uuid.uuid4()),
              "iat": now, "exp": now + lifetime, "jti": "j"}
    for name in extra:
        claims[name] = {"sub": str(uuid.uuid4())} if name == "act" else str(uuid.uuid4())
    verifier = TokenVerifier(StaticKey(public("platform")), PLATFORM_ISSUER,
                             identity_issuer=ISSUER, identity_keys=StaticKey(public("identity")))
    header = "Bearer " + signed(signer, claims)
    if signer == "identity" and not extra and lifetime <= MAX_LIFETIME_SECONDS:
        assert verifier.verify(header, None).delegation is None
    else:
        with pytest.raises(Unauthenticated):
            verifier.verify(header, None)


@FEW
@given(held=SUBSETS, asked=SUBSETS.filter(bool), action=st.sampled_from(NAMES))
def test_a_scoped_bearer_can_never_decide_outside_its_scope(held, asked, action):
    client = application(Grants(held))
    now = int(time.time())
    bearer = signed("platform", {"iss": PLATFORM_ISSUER, "aud": "platform-api", "sub": str(uuid.uuid4()),
                                 "ws": str(uuid.uuid4()), "iat": now, "exp": now + 300, "jti": "j",
                                 "scope": " ".join(asked)})
    response = client.post("/v1/authz/decide", headers={"Authorization": "Bearer " + bearer},
                           json={"action": action, "resource_type": "t", "resource_id": "1"})
    if action not in asked:
        assert response.status_code == 403
    else:
        assert response.json()["decision"] == ("allow" if action in held else "deny")


# --- what may be issued ---------------------------------------------------------


@FEW
@given(held=SUBSETS, asked=st.sets(st.sampled_from(sorted(SHARED))), member=st.booleans())
def test_an_exchange_grants_only_authorized_scopes(held, asked, member):
    database = Grants(held)
    workspace = uuid.uuid4()
    if member:
        database.members[(str(workspace), "google:42")] = uuid.uuid4()
    response = application(database).post("/v1/token", data={
        "grant_type": TOKEN_EXCHANGE, "subject_token_type": ID_TOKEN_TYPE, "subject_token": google_proof(),
        "audience": "tasks-api", "workspace": str(workspace), "scope": " ".join(asked)})
    if not member:
        assert response.status_code == 400 and "access_token" not in response.json()
    elif not {SHARED[s] for s in asked} <= held:
        assert response.status_code == 403 and "access_token" not in response.json()
    else:
        claims = claims_of(response)
        assert set(claims.get("scope", "").split()) == asked
        assert claims["ws"] == str(workspace) and claims["exp"] - claims["iat"] <= MAX_LIFETIME_SECONDS
    assert database.commits == 0


def registered(scopes: set[str], **entry) -> dict:
    fields = {"subject": str(uuid.uuid4()), "workspace": str(uuid.uuid4()), "audiences": ["tasks-api"],
              "scopes": sorted(scopes), "public_key_pem": public("client"), **entry}
    return {"worker-client": parse_client_entry("worker-client", fields)}


def assertion() -> str:
    now = int(time.time())
    return signed("client", {"iss": "worker-client", "sub": "worker-client", "aud": f"{ISSUER}/v1/token",
                             "iat": now, "exp": now + 60, "jti": str(uuid.uuid4())})


@FEW
@given(owned=SUBSETS.filter(bool), asked=SUBSETS)
def test_a_service_client_never_gets_more_than_it_registered_and_uses_an_assertion_once(owned, asked):
    client = application(Grants(set()), service_clients=registered(owned))
    form = {"grant_type": CLIENT_CREDENTIALS, "audience": "tasks-api", "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion(), "scope": " ".join(asked)}
    first = client.post("/v1/token", data=form)
    expected = asked or owned
    if not asked <= owned:
        assert first.status_code == 400
        # A refusal does not spend the assertion.
        form = {**form, "scope": " ".join(owned)}
        first = client.post("/v1/token", data=form)
        expected = owned
    assert set(claims_of(first)["scope"].split()) == expected
    assert client.post("/v1/token", data=form).status_code == 401


@FEW
@given(held=SUBSETS, delegable=SUBSETS.filter(bool), asked=SUBSETS, person=SUBSETS, service=SUBSETS,
       hops=st.integers(0, 4))
def test_delegation_only_narrows(held, delegable, asked, person, service, hops):
    subject_id, service_id, workspace = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    database = Grants(set(), {subject_id: person, service_id: service})
    database.kinds = {subject_id: "human", service_id: "service_account"}
    clients = registered(delegable, subject=str(service_id), workspace="*", delegate_from="tasks-api",
                         delegable_scopes=sorted(delegable), audiences=["reports-api"])
    client = application(database, service_clients=clients,
                         token_audiences=frozenset({"tasks-api", "identity-api", "reports-api"}),
                         tenancy=TenancyConfig(invite_key=b"k" * 32))
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": "tasks-api", "sub": str(subject_id), "ws": str(workspace), "iat": now,
              "exp": now + 120, "jti": "s", "scope": " ".join(held)}
    via = [f"hop-{i}" for i in range(hops)]
    if via:
        claims.update({"via": via, "act": {"sub": str(subject_id)}})
    response = client.post("/v1/token", data={
        "grant_type": TOKEN_EXCHANGE, "subject_token_type": ACCESS_TOKEN_TYPE,
        "subject_token": signed("identity", claims), "audience": "reports-api", "scope": " ".join(asked),
        "client_assertion_type": ASSERTION_TYPE, "client_assertion": assertion()})
    narrower = bool(asked) and asked <= held and asked <= delegable
    if hops >= 3 or not narrower:
        assert response.status_code == 400 and "access_token" not in response.json()
    elif not asked <= person & service:
        assert response.status_code == 403
    else:
        issued = claims_of(response)
        assert set(issued["scope"].split()) == asked
        assert issued["via"] == [*via, "worker-client"] and issued["act"] == {"sub": str(subject_id)}
        assert issued["exp"] <= claims["exp"]  # a hop never outlives the one it came from


@FEW
@given(asked=SUBSETS, mode=st.sampled_from(["enforce", "shadow"]), paid=st.booleans())
def test_without_a_pass_a_paid_audience_stays_inside_the_ceiling(asked, mode, paid):
    ceiling = frozenset({"tasks.task:read", "tasks.task:delete", "tax.tax-item:read"})
    database = Grants(set(NAMES))
    workspace = uuid.uuid4()
    database.members[(str(workspace), "google:42")] = uuid.uuid4()
    client = application(database, token_audiences=frozenset({"tasks-api", "finance-api"}),
                         audience_bundles={"finance-api": frozenset({"tasks-api"})},
                         entitlement=Entitlement(mode, {"finance-api": ceiling}, lambda _: paid))
    for audience in ("finance-api", "tasks-api"):  # the bundle, and its member asked for on its own
        response = client.post("/v1/token", data={
            "grant_type": TOKEN_EXCHANGE, "subject_token_type": ID_TOKEN_TYPE, "subject_token": google_proof(),
            "audience": audience, "workspace": str(workspace), "scope": " ".join(asked)})
        if paid or mode == "shadow":
            assert set(claims_of(response).get("scope", "").split()) == asked
        elif asked and not asked & ceiling:
            assert response.status_code == 400
        else:
            assert set(claims_of(response)["scope"].split()) == (asked & ceiling if asked else ceiling)


# --- admission ------------------------------------------------------------------


@MANY
@given(limit=st.integers(1, 5),
       events=st.lists(st.tuples(st.sampled_from("abc"), st.floats(0, 40)), max_size=60))
def test_a_key_is_admitted_at_most_limit_times_a_minute(limit, events):
    now = [0.0]
    limiter = RateLimiter(limit, clock=lambda: now[0])
    admitted: dict[tuple[str, int], int] = {}
    asked: dict[tuple[str, int], int] = {}
    for key, step in events:
        now[0] += step
        window = (key, int(now[0] // 60))
        asked[window] = asked.get(window, 0) + 1
        admitted[window] = admitted.get(window, 0) + limiter.allow(key)
    assert admitted == {window: min(count, limit) for window, count in asked.items()}


@MANY
@given(capacity=st.integers(1, 4),
       events=st.lists(st.tuples(st.sampled_from("ab"), st.sampled_from("123456"), st.integers(0, 5),
                                 st.integers(0, 20)), max_size=60))
def test_an_assertion_id_is_never_accepted_twice_while_it_lives(capacity, events):
    now = [0]
    cache = ReplayCache(clock=lambda: now[0], max_entries_per_client=capacity)
    live: dict[tuple[str, str], int] = {}
    for client, jti, step, lifetime in events:
        now[0] += step
        live = {k: v for k, v in live.items() if v >= now[0]}
        held = sum(1 for k in live if k[0] == client)
        expected = (client, jti) not in live and held < capacity
        assert cache.use(client, jti, expires_at=now[0] + lifetime) == expected
        if expected:
            live[(client, jti)] = now[0] + lifetime


ADDRESS = st.ip_addresses(v=4).map(str)


@MANY
@given(forged=st.lists(ADDRESS, max_size=5), caller=st.ip_addresses(v=4, network="203.0.113.0/24").map(str))
def test_a_forged_forwarding_header_cannot_change_who_is_limited(forged, caller):
    header = ", ".join([*forged, caller, "10.0.0.7"])  # our two proxies appended the last two entries
    request = Request({"type": "http", "client": ("10.0.0.2", 1), "headers": [(b"x-forwarded-for", header.encode())]})
    assert client_address(request, trusted_proxies=("10.0.0.0/8",)) == caller
