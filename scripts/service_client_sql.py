#!/usr/bin/env python3
"""Check one service client entry and print the SQL that registers it in the database.

    python3 scripts/service_client_sql.py <client-id> <entry.json> [--audiences a,b] [--disable]

The entry has the shape of one value of ``IDENTITY_SERVICE_CLIENTS_JSON`` (public key only,
never a private key): subject, workspace (a UUID, not "*"), audiences, scopes (up to 256)
and public_key_pem. ``--audiences`` also checks them against ``IDENTITY_TOKEN_AUDIENCES`` (with ``--shared-scopes``,
the value of ``IDENTITY_SHARED_SCOPE_PERMISSIONS_JSON``, for shared scopes).
Run the printed statement as ``empire_migrator`` on the platform database; identity picks
the client up within a minute when ``IDENTITY_SERVICE_CLIENTS_DB=on``. ``--disable`` prints
the statement that turns the client off instead.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from platform_identity.client_registry import parse_db_client  # noqa: E402
from platform_identity.config import (  # noqa: E402
    service_client_check,
    validate_shared_scope_permissions,
)


def literal(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("client_id")
    parser.add_argument("entry", nargs="?", type=Path)
    parser.add_argument("--audiences", default="", help="IDENTITY_TOKEN_AUDIENCES, comma separated")
    parser.add_argument("--shared-scopes", default="{}",
                        help="IDENTITY_SHARED_SCOPE_PERMISSIONS_JSON, so mapped shared scopes are accepted")
    parser.add_argument("--disable", action="store_true")
    args = parser.parse_args(argv)
    if args.disable:
        print("UPDATE platform.identity_service_clients SET enabled = false, updated_at = now() "
              f"WHERE client_id = {literal(args.client_id)};")
        return 0
    if args.entry is None:
        parser.error("entry is required unless --disable")
    try:
        entry = json.loads(args.entry.read_text())
        client = parse_db_client(args.client_id, entry)
        if args.audiences:
            audiences = frozenset(a.strip() for a in args.audiences.split(",") if a.strip())
            service_client_check(audiences, validate_shared_scope_permissions(json.loads(args.shared_scopes)))(client)
    except (OSError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    if "PRIVATE KEY" in json.dumps(entry):
        print("refused: the entry holds a private key; register the public key only", file=sys.stderr)
        return 1
    body = json.dumps(entry, sort_keys=True)
    print("INSERT INTO platform.identity_service_clients (client_id, entry) "
          f"VALUES ({literal(args.client_id)}, {literal(body)}::jsonb)\n"
          "ON CONFLICT (client_id) DO UPDATE SET entry = EXCLUDED.entry, enabled = true, updated_at = now();")
    print(f"-- {args.client_id}: {len(client.scopes)} scopes, audiences {', '.join(sorted(client.audiences))}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
