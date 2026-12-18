"""Service clients kept in the database as well as in ``IDENTITY_SERVICE_CLIENTS_JSON``.

The environment registry holds at most 32 clients of at most 32 scopes and needs a
redeploy for every change. The 51 automations of the identity cutover do not fit
(docs/CUTOVER-PLAN-2026-12-17.md step 4). With ``IDENTITY_SERVICE_CLIENTS_DB=on``
identity also reads ``platform.identity_service_clients`` (platform-empire migration
0014) and refreshes it every ``REFRESH_SECONDS``:

- a database client is a fixed-workspace client: no ``"*"`` workspace, delegation
  or products (those stay in the environment, where tenancy checks them at start);
- up to ``MAX_DB_CLIENTS`` clients of up to ``MAX_DB_SCOPES`` scopes each;
- the environment wins: a database row with a client id or subject that is already
  taken is skipped, as is a row that does not validate (logged by client id only);
- a failed read keeps the last good set for up to ``MAX_STALE_SECONDS``, then drops the
  database clients (fail closed: a row disabled for a leaked key must stop working);
- one token carries at most ``MAX_TOKEN_SCOPES`` scopes (platform-backend-core refuses
  more), so a client that registered more asks for the subset it needs.

Rows are written by the owner as ``empire_migrator``; ``scripts/service_client_sql.py``
validates an entry and prints the statement. Disabling a row removes the client at
the next refresh.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from types import MappingProxyType
from typing import Any

from platform_identity.service_clients import ServiceClient, parse_client_entry

log = logging.getLogger("platform_identity.client_registry")

REFRESH_SECONDS = 60.0
MAX_DB_CLIENTS = 256
MAX_DB_SCOPES = 256
# One token carries at most this many: platform-backend-core refuses a token with more. A client that
# registered more asks for the subset each call needs.
MAX_TOKEN_SCOPES = 128
# Without a successful read for this long, the database clients are dropped (fail closed): a row the owner
# disabled, for a leaked key, must stop working even while identity cannot read the table.
MAX_STALE_SECONDS = 600.0
SELECT_CLIENTS = (
    "SELECT client_id, entry FROM platform.identity_service_clients WHERE enabled ORDER BY client_id"
)

Rows = Iterable[tuple[str, Any]]


def parse_db_client(client_id: str, entry: Any) -> ServiceClient:
    """One database row as a fixed-workspace client; ValueError without echoing the entry."""
    if not isinstance(entry, dict) or set(entry) & {"delegate_from", "delegable_scopes", "products"}:
        raise ValueError("database clients cannot delegate or be installed per product")
    client = parse_client_entry(client_id, entry, scope_limit=MAX_DB_SCOPES)
    if client.workspace is None:
        raise ValueError('database clients need a fixed workspace, not "*"')
    return client


class ClientRegistry(Mapping[str, ServiceClient]):
    """The environment clients plus the enabled database rows, swapped in whole at each refresh."""

    def __init__(self, static: Mapping[str, ServiceClient], load: Callable[[], Rows],
                 check: Callable[[ServiceClient], None], *, interval: float = REFRESH_SECONDS,
                 max_stale: float = MAX_STALE_SECONDS, clock: Callable[[], float] = time.monotonic) -> None:
        self._static = dict(static)
        self._load = load
        self._check = check
        self._interval = interval
        self._clock = clock
        self._max_stale = max_stale
        self._last_good = clock()
        self._current: Mapping[str, ServiceClient] = MappingProxyType(dict(self._static))
        self._loaded = False
        self._failing = False
        self._stop = threading.Event()

    # --- Mapping ---------------------------------------------------------------------------------
    def __getitem__(self, client_id: str) -> ServiceClient:
        return self._current[client_id]

    def __iter__(self) -> Iterator[str]:
        return iter(self._current)

    def __len__(self) -> int:
        return len(self._current)

    @property
    def static(self) -> Mapping[str, ServiceClient]:
        return MappingProxyType(self._static)

    @property
    def loaded(self) -> bool:
        """Whether the database has been read successfully at least once."""
        return self._loaded

    # --- refresh ---------------------------------------------------------------------------------
    def refresh(self) -> bool:
        """Read the database; on failure keep the clients from the last good read."""
        try:
            rows = list(self._load())
        except Exception as exc:  # noqa: BLE001 - a failed read must never stop the token endpoint
            if not self._failing:
                log.warning("service client registry: database read failed (%s); keeping %d clients",
                            type(exc).__name__, len(self._current))
            self._failing = True
            if self._clock() - self._last_good > self._max_stale and len(self._current) > len(self._static):
                log.warning("service client registry: no good read for %d s; database clients dropped",
                            int(self._max_stale))
                self._current = MappingProxyType(dict(self._static))
            return False
        merged = dict(self._static)
        subjects = {c.subject for c in merged.values()}
        added = 0
        for client_id, entry in rows:
            if added >= MAX_DB_CLIENTS:
                log.warning("service client registry: more than %d database clients; the rest are skipped",
                            MAX_DB_CLIENTS)
                break
            if client_id in merged:
                log.warning("service client registry: %s is already registered; database row skipped",
                            client_id)
                continue
            try:
                client = parse_db_client(client_id, entry)
                self._check(client)
            except ValueError as exc:
                log.warning("service client registry: %s skipped: %s", client_id, exc)
                continue
            except Exception as exc:  # noqa: BLE001 - one bad row must not stop the others
                log.warning("service client registry: %s skipped (%s)", client_id, type(exc).__name__)
                continue
            if client.subject in subjects:
                log.warning("service client registry: %s reuses a subject; database row skipped", client_id)
                continue
            merged[client_id] = client
            subjects.add(client.subject)
            added += 1
        if set(merged) != set(self._current):
            log.info("service client registry: %d clients (%d from the database)", len(merged), added)
        self._current = MappingProxyType(merged)
        self._loaded = True
        self._last_good = self._clock()
        if self._failing:
            log.warning("service client registry: database read recovered")
        self._failing = False
        return True

    def start(self) -> None:
        """Refresh every ``interval`` seconds on a daemon thread (the first refresh is the caller's)."""
        def run() -> None:
            while not self._stop.wait(self._interval):
                try:
                    self.refresh()
                except Exception as exc:  # noqa: BLE001 - keep refreshing (and expiring) whatever happens
                    log.warning("service client registry: refresh failed (%s)", type(exc).__name__)

        threading.Thread(target=run, name="service-client-registry", daemon=True).start()

    def close(self) -> None:
        self._stop.set()


def pool_loader(pool: Any) -> Callable[[], Rows]:
    """Rows from ``platform.identity_service_clients`` over the identity_api pool."""
    def load() -> Rows:
        with pool.connection() as conn:
            rows = conn.execute(SELECT_CLIENTS).fetchall()
            conn.rollback()
        return [(row[0], row[1]) if not isinstance(row, dict) else (row["client_id"], row["entry"])
                for row in rows]

    return load
