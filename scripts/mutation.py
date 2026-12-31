"""Mutation testing of the permission code; not part of the normal test run.

    python3 scripts/mutation.py [auth] [service_clients] [entitlement] [app]

Needs the locked environment (.venv) and PLATFORM_TEST_DSN, a disposable local
fixture-admin PostgreSQL. cosmic-ray (run through ``uvx``) changes each file in
place and puts it back, so run it on a clean checkout with nothing else using it.
Which mutants survived:
``uvx --from cosmic-ray==8.10.0 cr-report .runtime/mutation-<name>.sqlite --surviving-only``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = "cosmic-ray==8.10.0"
NAMES = ["auth", "service_clients", "entitlement", "app"]


def main(names: list[str]) -> None:
    if not os.environ.get("PLATFORM_TEST_DSN"):
        # Without it the database tests skip and every mutant would look like it survived.
        sys.exit("PLATFORM_TEST_DSN: a disposable local fixture-admin database is required")
    uvx = shutil.which("uvx") or str(Path.home() / ".local/bin/uvx")
    ray = [uvx, "--from", TOOL]
    (ROOT / ".runtime").mkdir(exist_ok=True)

    def run(*command: str) -> None:
        subprocess.run([*ray, *command], cwd=ROOT, check=True)

    for name in names or NAMES:
        config = f"mutation/{name}.toml"
        session = f".runtime/mutation-{name}.sqlite"
        run("cosmic-ray", "baseline", config)
        run("cosmic-ray", "init", "--force", config, session)
        run("cr-filter-operators", session, config)
        run("cosmic-ray", "exec", config, session)
        print(f"== {name}", flush=True)
        run("cr-rate", session)


if __name__ == "__main__":
    main(sys.argv[1:])
