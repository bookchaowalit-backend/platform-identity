"""Load test of the identity API on this machine, with a throwaway database.

    python scripts/load_identity.py [--seconds 60] [--callers 16]

PLATFORM_TEST_DSN names a disposable local fixture-admin PostgreSQL. Real
uvicorn, real RS256 signing and verification (keys made for this run), the real
PostgreSQL admission limiter and the deployed pool size; nothing leaves the
machine. The platform tables and ``platform.authorize`` are a small stand-in, so
this measures this service, not the platform's rules. Callers ask for decisions
(record mode), exchange an id_token, ask for service tokens and read the key set.
Exits 1 when any request fails, when p95 is over the limit, or when the recorded
decisions do not match what the callers were told. Not part of CI.

Token admission holds at most 20 requests at once (4 connections and 16 waiting,
rate_limit.bounded_pool); more are refused with 503 by design. The default of 16
callers stays below that: --callers 40 shows the refusals.
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import random
import socket
import statistics
import threading
import time
import uuid

import httpx
import jwt
import psycopg
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from platform_backend_core.testing import temporary_database

from platform_identity.app import ID_TOKEN_TYPE, TOKEN_EXCHANGE, create_app
from platform_identity.auth import TokenVerifier
from platform_identity.google import GoogleVerifier
from platform_identity.keys import SigningKey, StaticKey
from platform_identity.rate_limit import (
    PostgresRateLimiter,
    apply_migration,
    bounded_pool,
)
from platform_identity.service_clients import (
    ASSERTION_TYPE,
    CLIENT_CREDENTIALS,
    parse_client_entry,
)

ISSUER, PLATFORM_ISSUER = "https://identity.load.invalid", "platform-load"
CLIENT_APP = "load-client.apps.example.invalid"
# Each client remembers at most 1,000 live assertion ids, so the load is spread over many.
SERVICE_CLIENTS = 32

SCHEMA = """
CREATE SCHEMA platform;
CREATE TABLE platform.identities (id uuid PRIMARY KEY, external_subject text UNIQUE, status text NOT NULL);
CREATE TABLE platform.memberships (identity_id uuid, workspace_id uuid, status text NOT NULL,
  PRIMARY KEY (identity_id, workspace_id));
CREATE TABLE platform.decisions (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), resource_id text NOT NULL);
CREATE FUNCTION platform.current_workspace() RETURNS uuid LANGUAGE sql STABLE AS
  $$ SELECT nullif(current_setting('app.workspace_id', true), '')::uuid $$;
CREATE FUNCTION platform.authorize(uuid,uuid,text,text,text,uuid,uuid,uuid,uuid,text,boolean)
  RETURNS TABLE(decision text, reason text, decision_id uuid) LANGUAGE sql SECURITY DEFINER AS
  $$ INSERT INTO platform.decisions (resource_id) VALUES ($5) RETURNING 'allow', 'allowed', id $$;
"""


def key_pair() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return private, public


class Tally:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.times: list[float] = []
        self.errors: list[str] = []
        self.kinds: dict[str, list[float]] = {}
        self.recorded: set[str] = set()

    def call(self, client, kind: str, method: str, url: str, **kwargs):
        started = time.perf_counter()
        try:
            answer = client.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            with self.lock:
                self.errors.append(f"{kind}: {type(exc).__name__}")
            return None
        with self.lock:
            took = time.perf_counter() - started
            self.times.append(took)
            self.kinds.setdefault(kind, []).append(took)
            if answer.status_code != 200:
                self.errors.append(f"{kind}: {answer.status_code} {answer.text[:120]}")
                return None
        return answer.json()


def caller(tally: Tally, base: str, until: float, work: dict) -> None:
    now = int(time.time())
    with httpx.Client(base_url=base, timeout=30) as client:
        while time.monotonic() < until:
            roll = random.random()
            if roll < 0.45:
                answer = tally.call(client, "decide", "POST", "/v1/authz/decide", headers=work["decide"],
                                    json={"action": "tasks.task:read", "resource_type": "task",
                                          "resource_id": uuid.uuid4().hex})
                if answer is not None:
                    with tally.lock:
                        tally.recorded.add(answer["decision_id"])
            elif roll < 0.70:
                tally.call(client, "exchange", "POST", "/v1/token", data={
                    "grant_type": TOKEN_EXCHANGE, "subject_token_type": ID_TOKEN_TYPE,
                    "subject_token": work["person"], "audience": "tasks-api", "workspace": work["workspace"]})
            elif roll < 0.95:
                name, private = random.choice(work["clients"])
                now = int(time.time())
                proof = jwt.encode({"iss": name, "sub": name, "aud": f"{ISSUER}/v1/token", "iat": now,
                                    "exp": now + 10, "jti": str(uuid.uuid4())}, private, algorithm="RS256")
                tally.call(client, "service", "POST", "/v1/token", data={
                    "grant_type": CLIENT_CREDENTIALS, "audience": "tasks-api",
                    "client_assertion_type": ASSERTION_TYPE, "client_assertion": proof})
            else:
                tally.call(client, "jwks", "GET", "/.well-known/jwks.json")


def serve(dsn: str, port: int, settings: dict) -> None:
    """The API in its own process, as deployed: the callers do not share its interpreter."""
    app = create_app(
        connection_pool=bounded_pool(dsn, max_size=8),  # the deployed default
        rate_limiter=PostgresRateLimiter(dsn, per_key=1_000_000, global_limit=1_000_000, pool_max=4),
        decide_mode="record", issuer=ISSUER, token_audiences=frozenset({"tasks-api"}),
        platform_verifier=TokenVerifier(StaticKey(settings["platform"]), PLATFORM_ISSUER),
        signing_key=SigningKey(settings["signing"]),
        google=GoogleVerifier(StaticKey(settings["google"]), frozenset({CLIENT_APP})),
        service_clients={name: parse_client_entry(name, entry) for name, entry in settings["clients"].items()},
        shadow_mirror_key=uuid.uuid4().hex)
    uvicorn.run(app, host="127.0.0.1", port=port, access_log=False, log_level="error")


def wait_until_listening(server, port):
    """Any HTTP answer means the server is up."""
    until = time.monotonic() + 60
    while time.monotonic() < until and server.is_alive():
        try:
            httpx.get(f"http://127.0.0.1:{port}/", timeout=2)
            return
        except httpx.HTTPError:
            time.sleep(0.1)
    raise RuntimeError("the API did not start")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--callers", type=int, default=16)
    parser.add_argument("--p95-ms", type=float, default=500)
    args = parser.parse_args()
    admin = os.environ.get("PLATFORM_TEST_DSN")
    if not admin:
        parser.error("PLATFORM_TEST_DSN: a disposable local fixture-admin database is required")

    platform_keys, google_keys, own_keys = key_pair(), key_pair(), key_pair()
    workspace, person = uuid.uuid4(), uuid.uuid4()
    now = int(time.time())
    work: dict = {"workspace": str(workspace), "clients": []}
    work["decide"] = {"Authorization": "Bearer " + jwt.encode(
        {"iss": PLATFORM_ISSUER, "aud": "platform-api", "sub": str(person), "ws": str(workspace), "iat": now,
         "exp": now + 3600, "jti": str(uuid.uuid4())}, platform_keys[0], algorithm="RS256")}
    work["person"] = jwt.encode({"iss": "https://accounts.google.com", "aud": CLIENT_APP, "sub": "4242",
                                 "iat": now, "exp": now + 3600}, google_keys[0], algorithm="RS256")
    registry = {}
    for index in range(SERVICE_CLIENTS):
        name = f"load-worker-{index}"
        private, public = key_pair()
        registry[name] = {"subject": str(uuid.uuid4()), "workspace": str(workspace), "audiences": ["tasks-api"],
                          "scopes": ["tasks.task:read"], "public_key_pem": public}
        # Loaded once: parsing a private key per proof would slow the callers, not the service.
        loaded = serialization.load_pem_private_key(private.encode(), None)
        work["clients"].append((name, loaded))

    with temporary_database(admin, prefix="load_identity_") as isolated:
        apply_migration(isolated.admin_dsn, runtime_role=isolated.runtime_role)
        with psycopg.connect(isolated.admin_dsn) as conn:
            conn.execute(SCHEMA)
            conn.execute("INSERT INTO platform.identities VALUES (%s,'google:4242','active')", (person,))
            conn.execute("INSERT INTO platform.memberships VALUES (%s,%s,'active')", (person, workspace))
            role = psycopg.sql.Identifier(isolated.runtime_role)
            grants = [psycopg.sql.SQL(text).format(role) for text in (
                "GRANT USAGE ON SCHEMA platform TO {}",
                "GRANT SELECT ON platform.identities, platform.memberships TO {}")]
            for statement in grants:
                conn.execute(statement)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        settings = {"platform": platform_keys[1], "google": google_keys[1], "signing": own_keys[0],
                    "clients": registry}
        server = multiprocessing.get_context("spawn").Process(
            target=serve, args=(isolated.runtime_dsn, port, settings), daemon=True)
        server.start()
        wait_until_listening(server, port)

        tally = Tally()
        base = f"http://127.0.0.1:{port}"
        ready = httpx.get(base + "/readyz", timeout=30).status_code
        started = time.monotonic()
        workers = [threading.Thread(target=caller, args=(tally, base, started + args.seconds, work))
                   for _ in range(args.callers)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        elapsed = time.monotonic() - started
        with psycopg.connect(isolated.admin_dsn) as conn:
            stored = {str(row[0]) for row in conn.execute("SELECT id FROM platform.decisions").fetchall()}
        server.terminate()  # uvicorn shuts down cleanly and the app closes its pool and limiter
        server.join(20)

    count = len(tally.times)
    p95 = statistics.quantiles(tally.times, n=20)[-1] * 1000 if count > 1 else float("inf")
    lost = len(tally.recorded - stored)
    print(f"requests={count} errors={len(tally.errors)} seconds={elapsed:.1f} rps={count / elapsed:.0f}")
    print(f"p95={p95:.0f}ms (limit {args.p95_ms:.0f}ms) callers={args.callers} readyz={ready}")
    for kind, times in sorted(tally.kinds.items()):
        ordered = sorted(times)
        print(f"{kind}: n={len(ordered)} p50={ordered[len(ordered) // 2] * 1000:.0f}ms "
              f"p95={ordered[int(len(ordered) * 0.95)] * 1000:.0f}ms")
    print(f"decisions told={len(tally.recorded)} "
          f"stored={len(stored)} lost={lost}")
    for line in sorted(set(tally.errors))[:10]:
        print("error:", line)
    wrong = lost or len(stored) != len(tally.recorded) or ready != 200
    failed = bool(tally.errors) or wrong or not tally.recorded or p95 > args.p95_ms
    print("FAIL" if failed else "PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
