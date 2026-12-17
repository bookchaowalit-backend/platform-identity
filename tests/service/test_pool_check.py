"""The database pool tests each connection before use (Neon closes them when its compute suspends)."""

from __future__ import annotations

import unittest
from unittest import mock

try:
    from psycopg_pool import ConnectionPool

    from platform_identity import rate_limit
except ImportError:  # pragma: no cover - dependencies absent
    rate_limit = None  # type: ignore[assignment]


@unittest.skipIf(rate_limit is None, "service dependencies not installed")
class BoundedPoolTest(unittest.TestCase):
    def test_pool_checks_connections_before_use(self) -> None:
        with mock.patch.object(rate_limit, "ConnectionPool") as pool:
            pool.check_connection = ConnectionPool.check_connection
            rate_limit.bounded_pool("postgresql://example/db")
        self.assertIs(pool.call_args.kwargs["check"], ConnectionPool.check_connection)


if __name__ == "__main__":
    unittest.main()
