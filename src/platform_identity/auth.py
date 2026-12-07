"""Verify platform-issued bearer tokens exactly as platform-empire does today.

The decision endpoint must accept and refuse the same tokens as the endpoint
it replaces (``tasks_api.auth.TokenVerifier`` with audience ``platform-api``),
otherwise the shadow comparison would measure token handling instead of
authorization. Claims:

- ``sub``: identity performing the request; ``ws``: its workspace
- ``del`` / ``obo``: delegation and the identity it acts for (both or neither)
- ``act.sub``: initiating identity when it differs from ``sub``
- ``scope``: narrows the permissions on exchanged tokens, never widens them

platform-empire also trusts tokens issued by this service (customer sign-in; cell and
bundle audiences carry ``platform-api``). ``identity_issuer`` accepts them here under the
same rules as ``tasks_api.auth.TokenVerifier._verify_identity``: ``ws`` required, at most
one hour, and no delegation (``del``/``obo``/``act``).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Protocol

import jwt

from platform_identity.keys import KeyUnavailable, decode_with_any

PLATFORM_AUDIENCE = "platform-api"
MAX_LIFETIME_SECONDS = 3600  # tokens without a delegation have no revocation record
HARD_MAX_LIFETIME_SECONDS = 30 * 86400
CHANNELS = frozenset({"api", "mcp", "workflow", "cli", "event"})
REQUIRED_CLAIMS = ["exp", "iat", "sub", "jti"]


class Unauthenticated(Exception):
    pass


class _NotIdentityToken(Exception):
    """The token is not signed by this service; it is then checked as a platform token."""


class KeySource(Protocol):
    def keys(self, kid: str | None) -> list[object]: ...


@dataclass(frozen=True)
class Principal:
    actor: uuid.UUID
    workspace: uuid.UUID
    initiated_by: uuid.UUID
    on_behalf_of: uuid.UUID
    delegation: uuid.UUID | None
    channel: str
    scopes: frozenset[str] | None = None


@dataclass(frozen=True)
class TokenVerifier:
    keys: KeySource
    issuer: str
    audience: str = PLATFORM_AUDIENCE
    max_lifetime: int = MAX_LIFETIME_SECONDS  # delegated tokens only
    # This service's own tokens (both or neither); create_app sets them from its signing key.
    identity_issuer: str | None = None
    identity_keys: KeySource | None = None

    def __post_init__(self) -> None:
        if not 0 < self.max_lifetime <= HARD_MAX_LIFETIME_SECONDS:
            raise ValueError(f"max_lifetime must be between 1 and {HARD_MAX_LIFETIME_SECONDS} seconds")
        if (self.identity_issuer is None) != (self.identity_keys is None):
            raise ValueError("identity_issuer and identity_keys must be given together")
        if self.identity_issuer is not None and self.identity_issuer == self.issuer:
            raise ValueError("the identity issuer must differ from the platform issuer")

    def verify(self, authorization: str | None, channel: str | None) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            raise Unauthenticated("missing bearer token")
        token = authorization.removeprefix("Bearer ")
        if self.identity_keys is not None:
            try:
                return self._verify_identity(token, channel)
            except _NotIdentityToken:
                pass  # not signed by this service: verify it as a platform token
        try:
            claims = decode_with_any(token, self.keys, algorithms=["RS256"], audience=self.audience,
                                     issuer=self.issuer, options={"require": REQUIRED_CLAIMS})
            lifetime = claims["exp"] - claims["iat"]
            limit = self.max_lifetime if claims.get("del") else min(self.max_lifetime, MAX_LIFETIME_SECONDS)
            if lifetime > limit:
                raise Unauthenticated("token lifetime too long")
            actor = uuid.UUID(claims["sub"])
            workspace = uuid.UUID(claims["ws"])
            delegation = uuid.UUID(claims["del"]) if claims.get("del") else None
            on_behalf_of = uuid.UUID(claims["obo"]) if claims.get("obo") else None
            initiated_by = uuid.UUID(claims["act"]["sub"]) if claims.get("act") else actor
        except Unauthenticated:
            raise
        except (jwt.PyJWTError, KeyUnavailable, KeyError, ValueError, TypeError) as exc:
            raise Unauthenticated("invalid token") from exc
        if (delegation is None) != (on_behalf_of is None):
            raise Unauthenticated("delegation and obo must be given together")
        channel = channel or "api"
        if channel not in CHANNELS:
            raise Unauthenticated("unknown channel")
        scopes = frozenset(str(claims["scope"]).split()) if claims.get("scope") else None
        return Principal(actor=actor, workspace=workspace, initiated_by=initiated_by,
                         on_behalf_of=on_behalf_of or actor, delegation=delegation, channel=channel, scopes=scopes)

    def _verify_identity(self, token: str, channel: str | None) -> Principal:
        assert self.identity_keys is not None  # __post_init__ requires both or neither
        try:
            # The signature selects the path: only this service holds the key, so a token it verifies is ours and
            # every later check is final. Nothing is read from a token before its signature is checked.
            try:
                claims = decode_with_any(token, self.identity_keys, algorithms=["RS256"], audience=self.audience,
                                         issuer=self.identity_issuer, options={"require": [*REQUIRED_CLAIMS, "ws"]})
            except (jwt.InvalidSignatureError, jwt.DecodeError) as exc:
                raise _NotIdentityToken from exc
            if claims["exp"] - claims["iat"] > MAX_LIFETIME_SECONDS:
                raise Unauthenticated("token lifetime too long")
            if any(name in claims for name in ("del", "obo", "act")):
                raise Unauthenticated("identity tokens carry no delegation")
            actor = uuid.UUID(claims["sub"])
            workspace = uuid.UUID(claims["ws"])
        except (Unauthenticated, _NotIdentityToken):
            raise
        except (jwt.PyJWTError, KeyUnavailable, KeyError, ValueError, TypeError) as exc:
            raise Unauthenticated("invalid token") from exc
        channel = channel or "api"
        if channel not in CHANNELS:
            raise Unauthenticated("unknown channel")
        scopes = frozenset(str(claims["scope"]).split()) if claims.get("scope") else None
        return Principal(actor=actor, workspace=workspace, initiated_by=actor, on_behalf_of=actor,
                         delegation=None, channel=channel, scopes=scopes)
