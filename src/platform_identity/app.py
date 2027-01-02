"""platform-identity HTTP service (migration step 3: shadow).

- ``GET /.well-known/jwks.json`` and ``/.well-known/openid-configuration``:
  this service's own verification key. No cell trusts it yet, so tokens it
  issues cannot reach any data until the cutover in step 6.
- ``POST /v1/authz/decide``: the same body, rules (``platform.authorize``) and
  answers as the platform endpoint. In ``shadow`` mode the decision is made in
  a transaction that is rolled back, so nothing is recorded twice; the
  platform mirrors its own answered requests here and logs any difference.
  In ``record`` mode a mirrored request (``x-identity-shadow-key`` equal to
  ``IDENTITY_SHADOW_MIRROR_KEY``) is still answered but rolled back, because
  the platform recorded it already (CANARY-AND-ROLLBACK P2).
- ``POST /v1/token``: RFC 8693 token exchange of a Google id_token for an
  access token bound to one audience and one workspace, or the
  ``client_credentials`` grant for a registered service client
  (``private_key_jwt``, docs/SERVICE-CLIENTS.md).
"""

from __future__ import annotations

import hmac
import ipaddress
import logging
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from dataclasses import replace
from typing import Annotated, Any, Literal, cast

import jwt
import psycopg
from fastapi import FastAPI, Form, Header, HTTPException, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.rows import DictRow, dict_row, tuple_row
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from platform_identity.auth import Principal, TokenVerifier, Unauthenticated
from platform_identity.client_registry import MAX_TOKEN_SCOPES, ClientRegistry
from platform_identity.config import (
    validate_audience_bundles,
    validate_shared_scope_permissions,
)
from platform_identity.entitlement import Entitlement, finance_lookup
from platform_identity.failure_event import FailureEvents, hash_key_from
from platform_identity.google import InvalidIdToken
from platform_identity.keys import SigningKey, StaticKey
from platform_identity.rate_limit import RateLimitUnavailable
from platform_identity.service_clients import (
    ASSERTION_LEEWAY_SECONDS,
    ASSERTION_TYPE,
    CLIENT_CREDENTIALS,
    InvalidClient,
    ReplayCache,
    ServiceClient,
    verify_assertion,
)
from platform_identity.tenancy import (
    FUNCTION_ARGUMENT_TYPES,
    IDENTITY_AUDIENCE,
    TenancyConfig,
    own_claims,
)
from platform_identity.tenancy import register as register_tenancy

log = logging.getLogger("platform_identity")

PERMISSION = re.compile(r"^[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*:(read|write|delete|approve|admin)$")
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
ACCESS_TOKEN_TTL_SECONDS = 600
# A bundle token opens every member service, so it lives shorter (security review 2026-11-11, option C).
BUNDLE_TOKEN_TTL_SECONDS = 300
BUNDLE_TOKEN_TTL_RANGE = (60, ACCESS_TOKEN_TTL_SECONDS)
TOKEN_REQUESTS_PER_MINUTE = 30
REACTIVATION_SCOPE = "identity.workspace:admin"
MAX_DELEGATION_HOPS = 3  # SPEC-006 AC-18: at most 3 client ids in ``via``
Auth = Annotated[str | None, Header()]
Channel = Annotated[str | None, Header(alias="x-empire-channel")]


class Decide(BaseModel):
    action: str = Field(pattern=PERMISSION.pattern)
    resource_type: str = Field(min_length=1, max_length=64)
    resource_id: str = Field(min_length=1, max_length=200)
    approval_id: uuid.UUID | None = None


class Decision(BaseModel):
    decision: Literal["allow", "deny", "require_approval"]
    reason: str
    decision_id: uuid.UUID | None


class RateLimiter:
    """Fixed one-minute windows per key; in memory, so per instance."""

    def __init__(self, limit: int, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit = limit
        self._clock = clock
        self._windows: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        window = int(self._clock() // 60)
        with self._lock:
            if len(self._windows) > 10_000:
                self._windows = {k: v for k, v in self._windows.items() if v[0] == window}
                if len(self._windows) > 10_000:  # still full within one minute: start the window over
                    self._windows.clear()
            start, count = self._windows.get(key, (window, 0))
            if start != window:
                start, count = window, 0
            if count >= self.limit:
                return False
            self._windows[key] = (start, count + 1)
            return True


def client_address(request: Request, *, trusted_proxies: tuple[str, ...] | None = None) -> str:
    """Explicit staged proxy trust; None preserves the legacy local profile."""
    forwarded = request.headers.get("x-forwarded-for", "")
    peer = request.client.host if request.client else "unknown"
    if trusted_proxies is None:
        hops = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
        return hops[-1][:64] if hops else peer
    networks = tuple(ipaddress.ip_network(network) for network in trusted_proxies)
    try:
        address = ipaddress.ip_address(peer)
        if not any(address in network for network in networks) or len(forwarded) > 2048:
            return peer
        hops = [hop.strip() for hop in forwarded.split(',')]
        if not forwarded or len(hops) > 32:
            return peer
        addresses = [ipaddress.ip_address(hop) for hop in hops]
        for address in reversed(addresses):
            if not any(address in network for network in networks):
                return str(address)
        return str(addresses[0])
    except ValueError:
        return peer


PLATFORM_AUDIENCE = "platform-api"
MEMBERSHIP_LOOKUP = (
    "SELECT i.id FROM platform.identities i"
    " JOIN platform.memberships m ON m.identity_id = i.id AND m.workspace_id = %s"
    " WHERE i.external_subject = %s AND i.status = 'active' AND m.status = 'active'"
)
MEMBERSHIP_PROBE = MEMBERSHIP_LOOKUP + " LIMIT 0"


def _token_error(status: int, error: str, description: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"error": error, "error_description": description},
                         headers={"Cache-Control": "no-store"})


def create_app(*, connect: Callable[[], psycopg.Connection] | None = None, platform_verifier: TokenVerifier, signing_key: SigningKey,
               issuer: str, google: Any, token_audiences: frozenset[str], decide_mode: str = "shadow",
               clock: Callable[[], float] = time.time, rate_limiter: Any = None,
               trusted_proxies: tuple[str, ...] | None = None, connection_pool: Any = None,
               shared_scope_permissions: Mapping[str,str] | None = None,
               service_clients: Mapping[str, ServiceClient] | None = None,
               cell_audiences: frozenset[str] = frozenset(),
               audience_bundles: Mapping[str, frozenset[str]] | None = None,
               bundle_token_ttl: int = BUNDLE_TOKEN_TTL_SECONDS,
               entitlement: Entitlement | None = None, failure_hash_key: bytes | None = None,
               tenancy: TenancyConfig | None = None, shadow_mirror_key: str | None = None,
               also_known_as: tuple[str, ...] = ()) -> FastAPI:
    if decide_mode not in ("shadow", "record"):
        raise ValueError("decide_mode must be shadow or record")
    if shadow_mirror_key is not None and len(shadow_mirror_key) < 32:
        raise ValueError("shadow_mirror_key must be at least 32 characters")
    mirror_key = shadow_mirror_key.encode() if shadow_mirror_key else None
    # Cell and bundle tokens this service issues carry platform-api, and platform-empire accepts them, so decide
    # must too, or the shadow comparison answers 401 for every finance request (identity_shadow, 2026-11-29).
    if platform_verifier.identity_issuer is None:
        platform_verifier = replace(platform_verifier, identity_issuer=issuer,
                                    identity_keys=StaticKey(signing_key.public_pem))
    if connect is None and connection_pool is None:
        raise ValueError('a database connection source is required')
    if trusted_proxies is not None:
        if len(trusted_proxies) > 32 or any(ipaddress.ip_network(p).prefixlen == 0 for p in trusted_proxies):
            raise ValueError('explicit non-wildcard trusted proxy networks required')
    scope_permissions = validate_shared_scope_permissions(shared_scope_permissions if shared_scope_permissions is not None else {})
    limiter = rate_limiter if rate_limiter is not None else RateLimiter(TOKEN_REQUESTS_PER_MINUTE)
    # A ClientRegistry (IDENTITY_SERVICE_CLIENTS_DB=on) changes between requests; a plain mapping is fixed.
    clients: Mapping[str, ServiceClient] = (service_clients if isinstance(service_clients, ClientRegistry)
                                            else dict(service_clients or {}))
    if any(not c.audiences <= token_audiences for c in clients.values()):
        raise ValueError('service clients may only be registered for available token audiences')
    # Cell APIs forward the caller token to the platform PDP (audience platform-api), so a token exchanged for a
    # registered cell audience carries both; nothing else gains the platform audience (Finance suite option A).
    if not cell_audiences <= token_audiences or PLATFORM_AUDIENCE in cell_audiences:
        raise ValueError('cell audiences must be available token audiences other than platform-api')
    # An entry point that forwards one caller token to several services (finance-api → the finance cells) asks for
    # its own audience and gets every member too; members asked for on their own keep their usual shape.
    bundles = validate_audience_bundles(
        {k: sorted(v) for k, v in (audience_bundles or {}).items()}, token_audiences, cell_audiences)
    low, high = BUNDLE_TOKEN_TTL_RANGE
    if not low <= bundle_token_ttl <= high:
        raise ValueError(f"bundle_token_ttl must be {low}..{high} seconds")
    # SPEC-005: a paid audience must be a bundle audience (the one token that reaches the cells).
    if entitlement is not None and not set(entitlement.ceilings) <= set(bundles):
        raise ValueError('entitlement ceilings must name audience bundles')
    # A paid bundle's members are paid too: asking for a cell audience on its own must not skip the ceiling.
    paid_ceiling: dict[str, frozenset[str]] = {}
    for key, ceiling in (entitlement.ceilings.items() if entitlement is not None else ()):
        for name in (key, *bundles[key]):
            if name != PLATFORM_AUDIENCE:
                paid_ceiling[name] = paid_ceiling.get(name, frozenset()) | ceiling
    # Another bundle that carries a paid member would reach it around the ceiling: refuse that configuration.
    for key, members in bundles.items():
        if key not in paid_ceiling and any(m in paid_ceiling for m in members):
            raise ValueError(f'bundle {key} carries a paid audience but has no entitlement ceiling')
    replays = ReplayCache(clock=clock)
    failures = FailureEvents(failure_hash_key, clients)  # SPEC-007
    # A client signs for the address it calls; every address is this one service, so a jti still counts once.
    assertion_audiences = [a for origin in (issuer, *also_known_as) for a in (f"{origin}/v1/token", origin)]
    required_functions = [
        "platform.current_workspace()",
        "platform.authorize(uuid,uuid,text,text,text,uuid,uuid,uuid,uuid,text,boolean)",
    ]
    if tenancy is not None:
        required_functions.append("platform.tenancy_active(uuid,uuid,boolean)")
        required_functions.extend(f"platform.{name}({types})" for name, types in FUNCTION_ARGUMENT_TYPES.items())

    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            if hasattr(limiter,'close'):
                limiter.close()
            if connection_pool is not None:
                connection_pool.close()

    app = FastAPI(title="platform-identity", version="0.1.0", docs_url=None, redoc_url=None, lifespan=lifespan)

    @contextmanager
    def connection():
        if connection_pool is not None:
            with connection_pool.connection() as conn:
                yield conn
        else:
            conn = connect()
            try:
                yield conn
            finally:
                conn.close()
    jwk_set = {"keys": [signing_key.jwk]}

    def caller(authorization: str | None, channel: str | None) -> Principal:
        try:
            return platform_verifier.verify(authorization, channel)
        except Unauthenticated as exc:
            raise HTTPException(status_code=401, detail={"error": "unauthenticated", "reason": str(exc)}) from exc

    @contextmanager
    def bound(workspace: uuid.UUID) -> Iterator[psycopg.Connection[DictRow]]:
        try:
            with connection() as raw:
                conn = cast("psycopg.Connection[DictRow]", raw)
                conn.row_factory = dict_row
                try:
                    conn.execute("SELECT set_config('app.workspace_id', %s, true)", (str(workspace),))
                    yield conn
                finally:
                    conn.rollback()
        except psycopg.Error:
            raise HTTPException(status_code=503, detail={"error": "unavailable"}) from None

    def active(conn: psycopg.Connection[DictRow], identity: Any, workspace: uuid.UUID, *,
               owner_reactivation: bool) -> str | None:
        """The identity's kind when it may act in the workspace now (platform.tenancy_active), else None."""
        state = conn.execute("SELECT platform.tenancy_active(%s, %s, %s) AS kind",
                             (identity, workspace, owner_reactivation)).fetchone()
        return state["kind"] if state else None

    def authorized(conn: psycopg.Connection[DictRow], actor: uuid.UUID, workspace: uuid.UUID, scope: str) -> bool:
        permission = scope_permissions.get(scope, scope)
        decision = conn.execute(
            "SELECT decision, reason, decision_id FROM platform.authorize("
            "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (actor, workspace, permission, 'shared-infra', scope, workspace, None, None, None, 'api', False),
        ).fetchone()
        return decision is not None and decision['decision'] == 'allow'

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> JSONResponse:
        ready = False
        try:
            with connection() as conn, conn.transaction(), conn.cursor(row_factory=tuple_row) as probe:
                probe.execute("SET TRANSACTION READ ONLY")
                # Parse and check the exact token lookup with the runtime's column grants.
                # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query -- MEMBERSHIP_PROBE is a module constant; every value is a bound %s parameter
                probe.execute(MEMBERSHIP_PROBE, (None, None))
                # Authorization writes a decision even in shadow mode, which rolls it back.
                # Check the session default because this probe explicitly runs read-only.
                result = probe.execute(
                    "SELECT NOT pg_is_in_recovery()"
                    " AND NOT current_setting('default_transaction_read_only')::boolean"
                    " AND bool_and(coalesce(has_function_privilege(to_regprocedure(signature)::oid, 'EXECUTE'), false))"
                    " FROM unnest(%s::text[]) AS required(signature)",
                    (required_functions,),
                ).fetchone()
            ready = result == (True,) and (not hasattr(limiter, "ready") or limiter.ready() is True)
        except Exception:
            # Dependency details are kept out of the public health response.
            pass
        return JSONResponse({"status": "ready" if ready else "unavailable"}, status_code=200 if ready else 503)

    @app.get("/health", include_in_schema=False)
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "platform-identity", "decide_mode": decide_mode}

    @app.get("/.well-known/jwks.json", include_in_schema=False)
    def jwks() -> JSONResponse:
        return JSONResponse(jwk_set, headers={"Cache-Control": "public, max-age=300"})

    @app.get("/.well-known/openid-configuration", include_in_schema=False)
    def openid_configuration() -> JSONResponse:
        return JSONResponse({
            "issuer": issuer,
            "jwks_uri": f"{issuer}/.well-known/jwks.json",
            "token_endpoint": f"{issuer}/v1/token",
            "grant_types_supported": [TOKEN_EXCHANGE] + ([CLIENT_CREDENTIALS] if clients else []),
            "token_endpoint_auth_methods_supported": ["none"] + (["private_key_jwt"] if clients else []),
            **({"token_endpoint_auth_signing_alg_values_supported": ["RS256"]} if clients else {}),
            "id_token_signing_alg_values_supported": ["RS256"],
        }, headers={"Cache-Control": "public, max-age=300"})

    @app.post("/v1/authz/decide", response_model=Decision, tags=["authz"])
    def decide(body: Decide, response: Response, authorization: Auth = None,
               x_empire_channel: Channel = None,
               x_identity_shadow_key: Annotated[str | None, Header(alias="x-identity-shadow-key", include_in_schema=False)] = None) -> Decision:
        principal = caller(authorization, x_empire_channel)
        # A request the platform mirrored was recorded there; only a caller holding the shared key can say so.
        mirrored = (mirror_key is not None and x_identity_shadow_key is not None
                    and hmac.compare_digest(x_identity_shadow_key.encode(), mirror_key))
        if x_identity_shadow_key is not None and not mirrored and decide_mode == "record":
            # A mirror whose key is wrong or unset here: refuse rather than record a decision twice. The mirror
            # counts the refusal as an identity error, so the cutover gate sees it.
            log.warning("decide: x-identity-shadow-key did not match; mirrored decide refused")
            raise HTTPException(status_code=403, detail={"error": "deny", "reason": "mirror_key_mismatch"})
        mode = "shadow" if mirrored else decide_mode
        if principal.scopes is not None and body.action not in principal.scopes:
            raise HTTPException(status_code=403, detail={"error": "deny", "reason": "scope_insufficient"})
        delegation = principal.delegation
        with bound(principal.workspace) as conn:
            row = conn.execute(
                "SELECT decision, reason, decision_id FROM platform.authorize("
                "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (principal.actor, principal.workspace, body.action, body.resource_type, body.resource_id,
                 principal.workspace, delegation, principal.on_behalf_of if delegation else None, body.approval_id,
                 principal.channel, False),
            ).fetchone()
            if mode == "record":
                conn.commit()
        if row is None:
            # platform.authorize always returns one row; fail closed instead of crashing if it does not.
            raise HTTPException(status_code=503, detail={"error": "unavailable"})
        response.headers["x-identity-decide-mode"] = mode
        return Decision(decision=row["decision"], reason=row["reason"],
                        decision_id=row["decision_id"] if mode == "record" else None)

    @app.post("/v1/token", tags=["token"])
    def token(
        request: Request,
        grant_type: Annotated[str, Form()],
        audience: Annotated[str, Form(max_length=64)],
        subject_token: Annotated[str | None, Form(max_length=8192)] = None,
        subject_token_type: Annotated[str | None, Form()] = None,
        workspace: Annotated[uuid.UUID | None, Form()] = None,
        # Up to MAX_TOKEN_SCOPES scopes of up to 129 characters (SCOPE), space separated.
        scope: Annotated[str | None, Form(max_length=MAX_TOKEN_SCOPES * 130)] = None,
        client_assertion_type: Annotated[str | None, Form(max_length=200)] = None,
        client_assertion: Annotated[str | None, Form(max_length=8192)] = None,
        client_id: Annotated[str | None, Form(max_length=64)] = None,
    ) -> JSONResponse:
        # SPEC-007: what the refusal handler may log; never the tokens themselves.
        request.state.token_failure = (grant_type, client_id, client_assertion)
        try:
            allowed = limiter.allow(client_address(request,trusted_proxies=trusted_proxies))
        except RateLimitUnavailable:
            raise _token_error(503, 'temporarily_unavailable', 'token admission is unavailable') from None
        if not allowed:
            raise _token_error(429, "slow_down", "too many token requests")
        if grant_type == CLIENT_CREDENTIALS and clients:
            return service_token(audience, scope, client_assertion_type, client_assertion, client_id, workspace)
        if grant_type == TOKEN_EXCHANGE and subject_token_type == ACCESS_TOKEN_TYPE and clients:
            if subject_token is None:
                raise _token_error(400, "invalid_request", "missing or malformed parameter")
            return delegated_token(audience, scope, subject_token, client_assertion_type, client_assertion,
                                   client_id)
        if grant_type != TOKEN_EXCHANGE:
            raise _token_error(400, "unsupported_grant_type", "only token exchange and client credentials are supported")
        if subject_token is None or workspace is None:
            raise _token_error(400, "invalid_request", "missing or malformed parameter")
        if subject_token_type != ID_TOKEN_TYPE:
            raise _token_error(400, "invalid_request", "subject_token_type must be an id_token")
        if audience not in token_audiences:
            raise _token_error(400, "invalid_target", "audience is not available")
        scopes = scope.split() if scope else []
        if len(scopes) > 32 or any(not PERMISSION.match(s) and s not in scope_permissions for s in scopes):
            raise _token_error(400, "invalid_scope", "scope must list permissions")
        # A shared scope is authorized for the requested audience only; a bundle token would carry it to every
        # member unchecked, so bundle audiences take canonical permissions only (each member still decides).
        if audience in bundles and any(s in scope_permissions for s in scopes):
            raise _token_error(400, "invalid_scope", "a bundle audience takes no shared scopes")
        try:
            external_subject = google.external_subject(subject_token)
        except InvalidIdToken as exc:
            raise _token_error(400, "invalid_grant", "the subject token is not valid") from exc
        # SPEC-006 AC-12: the owner of a suspended workspace may get identity.workspace:admin alone, to reactivate it.
        reactivation = set(scopes) == {REACTIVATION_SCOPE} and audience == IDENTITY_AUDIENCE
        with bound(workspace) as conn:
            row = conn.execute(MEMBERSHIP_LOOKUP, (workspace, external_subject)).fetchone()
            # Without tenancy (migration 0009 not deployed) only shared scopes are checked, as before SPEC-006.
            checked = sorted(set(scopes) & scope_permissions.keys())
            if row is not None and tenancy is not None:
                # AC-13: an active identity in an active workspace only; AC-15: every requested scope is checked.
                checked = sorted(set(scopes))
                if not active(conn, row["id"], workspace, owner_reactivation=False):
                    if reactivation and active(conn, row["id"], workspace, owner_reactivation=True):
                        checked = []  # platform.authorize refuses everything in a suspended workspace
                    else:
                        row = None
            if row is not None:
                for requested in checked:
                    if not authorized(conn, row["id"], workspace, requested):
                        raise _token_error(403,'invalid_scope','requested scope is not authorized')
        if row is None:
            # Same answer for an unknown person and a non-member, so membership does not leak.
            raise _token_error(400, "invalid_grant", "no active membership for this subject")
        granted = cap_scopes(workspace, audience, sorted(set(scopes)))
        now = int(clock())
        ttl = bundle_token_ttl if audience in bundles else ACCESS_TOKEN_TTL_SECONDS
        claims: dict[str, Any] = {
            "iss": issuer,
            "aud": audience_claim(audience),
            "sub": str(row["id"]), "ws": str(workspace),
            "iat": now, "exp": now + ttl, "jti": str(uuid.uuid4()),
        }
        if granted:
            claims["scope"] = " ".join(granted)
        log.info("token issued audience=%s", audience)
        return JSONResponse({
            "access_token": signing_key.sign(claims),
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": ttl,
        }, headers={"Cache-Control": "no-store"})

    def authenticate(assertion_type: str | None, assertion: str | None,
                     client_id: str | None) -> tuple[ServiceClient, dict[str, Any]]:
        if assertion_type != ASSERTION_TYPE or not assertion:
            raise _token_error(400, "invalid_request", "a jwt-bearer client assertion is required")
        try:
            client, assertion_claims = verify_assertion(assertion, clients, assertion_audiences)
            if client_id is not None and client_id != client.client_id:
                raise InvalidClient()
        except InvalidClient:
            raise _token_error(401, "invalid_client", "client authentication failed") from None
        return client, assertion_claims

    def consume(client: ServiceClient, assertion_claims: dict[str, Any]) -> None:
        # Consume the jti last, so a request refused earlier does not burn a valid assertion.
        if not replays.use(client.client_id, assertion_claims["jti"],
                           expires_at=assertion_claims["exp"] + ASSERTION_LEEWAY_SECONDS):
            raise _token_error(401, "invalid_client", "client authentication failed")

    def audience_claim(audience: str) -> str | list[str]:
        return ([audience, *sorted(bundles[audience])] if audience in bundles
                else [audience, PLATFORM_AUDIENCE] if audience in cell_audiences else audience)

    def cap_scopes(workspace: uuid.UUID, audience: str, scopes: list[str]) -> list[str]:
        """SPEC-005: without a current pass a paid audience keeps only its ceiling (enforce mode)."""
        if entitlement is None or entitlement.mode == "off" or audience not in paid_ceiling:
            return scopes
        paid = entitlement.active(workspace)
        if paid is None:
            log.warning("entitlement unknown audience=%s; token issued (fail open)", audience)
            return scopes
        if paid:
            return scopes
        log.info("pass missing audience=%s mode=%s", audience, entitlement.mode)
        if entitlement.mode != "enforce":
            return scopes
        kept = sorted(set(scopes) & paid_ceiling[audience]) if scopes else sorted(paid_ceiling[audience])
        if not kept:
            raise _token_error(400, "invalid_scope", "pass_required")
        return kept

    def delegated_token(audience: str, scope: str | None, subject_token: str, assertion_type: str | None,
                        assertion: str | None, client_id: str | None) -> JSONResponse:
        """SPEC-006 AC-16..AC-18: an installed client exchanges a person-origin token it received."""
        client, assertion_claims = authenticate(assertion_type, assertion, client_id)
        if client.delegate_from is None or tenancy is None:
            raise _token_error(400, "unauthorized_client", "this client may not delegate")
        if (audience not in client.audiences or audience == IDENTITY_AUDIENCE or audience in bundles
                or audience not in token_audiences):
            raise _token_error(400, "invalid_target", "audience is not available")
        try:
            subject = own_claims(subject_token, signing_key, issuer)
            workspace = uuid.UUID(subject["ws"])
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise _token_error(400, "invalid_grant", "the subject token is not valid") from None
        subject_aud = subject["aud"] if isinstance(subject["aud"], list) else [subject["aud"]]
        via = subject.get("via", [])
        act = subject.get("act")
        if (client.delegate_from not in subject_aud or "client_id" in subject or "del" in subject
                or not isinstance(via, list) or (act is None) != (not via)
                or (act is not None and not isinstance(act, dict))):
            raise _token_error(400, "invalid_grant", "the subject token cannot be delegated")
        if len(via) + 1 > MAX_DELEGATION_HOPS:
            raise _token_error(400, "invalid_grant", "the delegation chain is too long")
        try:
            initiator = uuid.UUID(act["sub"] if act is not None else subject["sub"])
        except (ValueError, TypeError, KeyError):
            raise _token_error(400, "invalid_grant", "the subject token cannot be delegated") from None
        requested = sorted(set(scope.split())) if scope else []
        held = set(str(subject.get("scope", "")).split())
        if (not requested or len(requested) > 32 or not held or not set(requested) <= held
                or not set(requested) <= client.delegable_scopes):
            raise _token_error(400, "invalid_scope", "delegation can only narrow the subject token's scope")
        with bound(workspace) as conn:
            if (active(conn, initiator, workspace, owner_reactivation=False) != "human"
                    or active(conn, client.subject, workspace, owner_reactivation=False) != "service_account"):
                raise _token_error(400, "invalid_grant", "no active installation or initiator in this workspace")
            for requested_scope in requested:
                if not (authorized(conn, initiator, workspace, requested_scope)
                        and authorized(conn, client.subject, workspace, requested_scope)):
                    raise _token_error(403, "invalid_scope", "requested scope is not authorized")
        granted = cap_scopes(workspace, audience, requested)
        now = int(clock())
        # The verifier allows clock leeway; a hop token must still have time left, checked before the assertion is spent.
        if int(subject["exp"]) <= now:
            raise _token_error(400, "invalid_grant", "the subject token has expired")
        consume(client, assertion_claims)
        expires = min(now + ACCESS_TOKEN_TTL_SECONDS, int(subject["exp"]))
        claims: dict[str, Any] = {
            "iss": issuer, "aud": audience_claim(audience), "sub": str(client.subject), "ws": str(workspace),
            "act": {"sub": str(initiator)}, "via": [*via, client.client_id], "scope": " ".join(granted),
            "iat": now, "exp": expires, "jti": str(uuid.uuid4()),
        }
        log.info("delegation issued client=%s audience=%s hops=%d", client.client_id, audience, len(via) + 1)
        return JSONResponse({
            "access_token": signing_key.sign(claims),
            "issued_token_type": ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": max(expires - now, 0),
        }, headers={"Cache-Control": "no-store"})

    def service_token(audience: str, scope: str | None, assertion_type: str | None, assertion: str | None,
                      client_id: str | None, workspace: uuid.UUID | None = None) -> JSONResponse:
        client, assertion_claims = authenticate(assertion_type, assertion, client_id)
        if audience not in client.audiences:
            raise _token_error(400, "invalid_target", "audience is not available")
        scopes = set(scope.split()) if scope else set(client.scopes)
        # A client never gets more than it registered; database clients register up to MAX_DB_SCOPES.
        if not scopes or not scopes <= client.scopes:
            raise _token_error(400, "invalid_scope", "scope is not registered for this client")
        if len(scopes) > MAX_TOKEN_SCOPES:
            raise _token_error(400, "invalid_scope",
                               f"ask for at most {MAX_TOKEN_SCOPES} scopes in one token")
        if client.workspace is not None:
            # A fixed-workspace client may repeat its own workspace; another one is an error (SPEC-006 AC-22).
            if workspace is not None and workspace != client.workspace:
                raise _token_error(400, "invalid_request", "this client acts in its registered workspace only")
            token_workspace = client.workspace
        else:
            # AC-20: a "*" client names the workspace, which must have installed it.
            if workspace is None:
                raise _token_error(400, "invalid_request", "workspace is required for this client")
            if tenancy is None:
                raise _token_error(400, "invalid_grant", "no installation in this workspace")
            with bound(workspace) as conn:
                if active(conn, client.subject, workspace, owner_reactivation=False) != "service_account":
                    raise _token_error(400, "invalid_grant", "no installation in this workspace")
                for requested_scope in sorted(scopes):
                    if not authorized(conn, client.subject, workspace, requested_scope):
                        raise _token_error(403, "invalid_scope", "requested scope is not authorized")
            token_workspace = workspace
            # A "*" client acts for one customer workspace, so SPEC-005's paid-audience ceiling applies as for
            # person and delegated tokens (fixed-workspace clients act in our own workspace and keep today's rule).
            scopes = set(cap_scopes(workspace, audience, sorted(scopes)))
        consume(client, assertion_claims)
        now = int(clock())
        claims: dict[str, Any] = {
            "iss": issuer, "aud": audience, "sub": str(client.subject), "ws": str(token_workspace),
            "iat": now, "exp": now + ACCESS_TOKEN_TTL_SECONDS, "jti": str(uuid.uuid4()),
            "scope": " ".join(sorted(scopes)), "client_id": client.client_id,
        }
        log.info("service client admitted client=%s audience=%s", client.client_id, audience)
        return JSONResponse({
            "access_token": signing_key.sign(claims),
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECONDS,
        }, headers={"Cache-Control": "no-store"})

    if tenancy is not None:
        if IDENTITY_AUDIENCE not in token_audiences or IDENTITY_AUDIENCE in cell_audiences or IDENTITY_AUDIENCE in bundles:
            raise ValueError('tenancy needs identity-api as a plain token audience')
        register_tenancy(app, config=tenancy, connection=connection, google=google, signing_key=signing_key,
                         issuer=issuer, clients=clients, scope_permissions=scope_permissions, limiter=limiter,
                         address=lambda request: client_address(request, trusted_proxies=trusted_proxies),
                         replays=replays, assertion_audiences=assertion_audiences, clock=clock)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        # The token endpoint answers in the OAuth shape and never echoes the submitted subject token.
        if request.url.path == "/v1/token":
            failures.emit(status=400, error="invalid_request", grant_type=None)
        if request.url.path == "/v1/token" or request.url.path.startswith(("/v1/signup", "/v1/me/", "/v1/invitations",
                                                                          "/v1/members", "/v1/workspace",
                                                                          "/v1/installations", "/v1/service/")):
            return JSONResponse({"error": "invalid_request", "error_description": "missing or malformed parameter"},
                                status_code=400, headers={"Cache-Control": "no-store"})
        return await request_validation_exception_handler(request, exc)

    # Starlette's base class, so errors raised before the route runs (a form that cannot be parsed) come here too.
    @app.exception_handler(StarletteHTTPException)
    def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        # Token endpoint errors use the OAuth shape; everything else keeps the platform's {"detail": ...}.
        detail = exc.detail
        if isinstance(detail, dict) and "error_description" in detail:
            context = getattr(request.state, "token_failure", None)
            if request.url.path == "/v1/token" and context is not None:
                grant, claimed, assertion = context
                failures.emit(status=exc.status_code, error=str(detail.get("error")), grant_type=grant,
                              client_id=claimed, assertion=assertion)
            return JSONResponse(detail, status_code=exc.status_code, headers=exc.headers)
        if request.url.path == "/v1/token":  # refused before the route ran: the form itself was unreadable
            failures.emit(status=exc.status_code, error="invalid_request", grant_type=None)
        return JSONResponse({"detail": detail}, status_code=exc.status_code, headers=exc.headers)

    return app


def main() -> None:
    import uvicorn

    from platform_identity.config import Config, ConfigError
    from platform_identity.google import GOOGLE_JWKS_URL, GoogleVerifier
    from platform_identity.keys import RemoteJwks, StaticKey

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    config = Config.from_env()
    platform_keys = (RemoteJwks(config.platform_jwks_url) if config.platform_jwks_url
                     else StaticKey(config.platform_public_key_pem or ""))
    from platform_identity.rate_limit import PostgresRateLimiter, bounded_pool

    primary_pool = bounded_pool(config.database_url,max_size=config.db_pool_max,
                                timeout=config.db_timeout_seconds,statement_timeout_ms=config.db_statement_timeout_ms)
    limiter = None
    if config.rate_limit_mode == 'postgres':
        if config.rate_limit_database_url is None:  # Config.from_env already rejects this; keep it explicit.
            raise ConfigError('postgres mode requires IDENTITY_RATE_LIMIT_DATABASE_URL')
        limiter = PostgresRateLimiter(config.rate_limit_database_url,per_key=config.rate_limit_per_key,
                                      global_limit=config.rate_limit_global,pool_max=config.rate_limit_pool_max,
                                      timeout=config.db_timeout_seconds,statement_timeout_ms=config.db_statement_timeout_ms)
    service_clients: Mapping[str, ServiceClient] = config.service_clients
    if config.service_clients_db:
        from platform_identity.client_registry import pool_loader
        from platform_identity.config import service_client_check

        registry = ClientRegistry(config.service_clients, pool_loader(primary_pool),
                                  service_client_check(config.token_audiences, config.shared_scope_permissions))
        registry.refresh()  # a failure is logged; the environment clients still work and the thread retries
        registry.start()
        service_clients = registry
    app = create_app(
        connection_pool=primary_pool,
        rate_limiter=limiter,
        shared_scope_permissions=config.shared_scope_permissions,
        service_clients=service_clients,
        trusted_proxies=config.trusted_proxies if config.rate_limit_mode == 'postgres' else None,
        platform_verifier=TokenVerifier(platform_keys, config.platform_issuer,
                                        max_lifetime=config.platform_max_lifetime),
        signing_key=SigningKey(config.signing_key_pem),
        issuer=config.issuer,
        google=GoogleVerifier(RemoteJwks(GOOGLE_JWKS_URL), config.google_client_ids),
        token_audiences=config.token_audiences,
        cell_audiences=config.cell_audiences,
        audience_bundles=config.audience_bundles,
        bundle_token_ttl=config.bundle_token_ttl,
        decide_mode=config.decide_mode,
        tenancy=config.tenancy,
        shadow_mirror_key=config.shadow_mirror_key,
        also_known_as=config.also_known_as,
        entitlement=None if config.entitlement_mode == "off" else Entitlement(
            config.entitlement_mode, config.entitlement_ceilings,
            finance_lookup(str(config.entitlement_url), cast(uuid.UUID, config.entitlement_subject),
                           SigningKey(config.signing_key_pem), config.issuer)),
        failure_hash_key=hash_key_from(config.signing_key_pem),
    )
    # Preserve the socket peer; staged mode alone applies explicit proxy trust.
    uvicorn.run(app, host=config.host, port=config.port, proxy_headers=False,
                limit_concurrency=config.max_concurrency,timeout_keep_alive=5)
