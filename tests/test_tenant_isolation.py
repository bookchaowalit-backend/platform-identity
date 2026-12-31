"""Offline evidence for the "tenant isolation" migration gate: the policy in tenant_policy.py, for every role."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, relative: str):
    """Load the module by path, so these tests also run (not skip) without the service dependencies."""
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up while it loads
    spec.loader.exec_module(module)
    return module


policy = _load("platform_tenant_policy", "src/platform_identity/tenant_policy.py")
FIXTURE = json.loads((ROOT / "tests/fixtures/rbac-matrix.v1.json").read_text(encoding="utf-8"))
MATRIX = policy.parse_matrix(FIXTURE)
RESOURCE_TYPES = sorted({p.partition(":")[0] for permissions in MATRIX.values() for p in permissions})
TENANT_A = uuid.UUID("00000000-0000-4000-8000-00000000000a")
TENANT_B = uuid.UUID("00000000-0000-4000-8000-00000000000b")


def subject(*roles: str, tenant: uuid.UUID = TENANT_A):
    return policy.Subject(uuid.UUID("00000000-0000-4000-8000-000000000001"), tenant, frozenset(roles))


class TenantIsolationTests(unittest.TestCase):
    def assert_denied(self, reason: str, call, *args) -> None:
        with self.assertRaises(policy.TenantAccessDenied) as caught:
            call(*args)
        self.assertEqual(caught.exception.reason, reason)

    def test_matrix_covers_the_spec_roles_and_every_operation(self) -> None:
        self.assertLessEqual({"owner", "admin", "member"}, set(MATRIX))
        self.assertTrue(any(role.startswith("installation:") for role in MATRIX))
        granted = {p.partition(":")[2] for permissions in MATRIX.values() for p in permissions}
        self.assertEqual(granted, set(policy.OPERATIONS.values()), "each action is granted to some role")

    def test_no_role_reads_lists_or_mutates_another_tenant(self) -> None:
        for home, target in ((TENANT_A, TENANT_B), (TENANT_B, TENANT_A)):
            for roles in [(role,) for role in MATRIX] + [tuple(MATRIX)]:  # each role, then all of them together
                for resource_type in RESOURCE_TYPES:
                    for operation in policy.OPERATIONS:
                        with self.subTest(home=home, roles=roles, resource=resource_type, operation=operation):
                            self.assert_denied("cross_tenant", policy.authorize, subject(*roles, tenant=home),
                                               operation, resource_type, target, MATRIX)

    def test_listing_another_tenant_raises_even_when_it_is_empty(self) -> None:
        for role in MATRIX:
            for resource_type in RESOURCE_TYPES:
                for rows in ([], [policy.Resource(resource_type, "b-1", TENANT_B)]):
                    with self.subTest(role=role, resource=resource_type, rows=len(rows)):
                        self.assert_denied("cross_tenant", policy.list_resources, subject(role), resource_type,
                                           TENANT_B, rows, MATRIX)

    def test_a_foreign_row_refuses_the_whole_list(self) -> None:
        kind = "transactions.transaction"
        rows = [policy.Resource(kind, "a-1", TENANT_A), policy.Resource(kind, "b-1", TENANT_B)]
        self.assert_denied("cross_tenant", policy.list_resources, subject("owner"), kind, TENANT_A, rows, MATRIX)

    def test_own_tenant_access_is_exactly_the_matrix(self) -> None:
        """The control: denials above come from the tenant, not from a policy that refuses everything."""
        for role, permissions in FIXTURE["roles"].items():
            for resource_type in RESOURCE_TYPES:
                for operation, action in policy.OPERATIONS.items():
                    args = (subject(role), operation, resource_type, TENANT_A, MATRIX)
                    with self.subTest(role=role, resource=resource_type, operation=operation):
                        if f"{resource_type}:{action}" in permissions:
                            policy.authorize(*args)
                        else:
                            self.assert_denied("permission_missing", policy.authorize, *args)

    def test_own_tenant_list_tells_empty_from_denied(self) -> None:
        kind = "transactions.transaction"
        row = policy.Resource(kind, "a-1", TENANT_A)
        self.assertEqual(policy.list_resources(subject("member"), kind, TENANT_A, [row], MATRIX), (row,))
        self.assertEqual(policy.list_resources(subject("member"), kind, TENANT_A, [], MATRIX), ())
        self.assert_denied("permission_missing", policy.list_resources, subject("member"), "identity.member",
                           TENANT_A, [], MATRIX)

    def test_missing_tenant_role_or_operation_fails_closed(self) -> None:
        kind = "transactions.transaction"
        cases = {
            "no tenant on either side": ("tenant_missing", subject("owner", tenant=None), "read", None),
            "no target tenant": ("tenant_missing", subject("owner"), "read", None),
            "no role": ("unknown_role", subject(), "read", TENANT_A),
            "a role outside the matrix": ("unknown_role", subject("owner", "root"), "read", TENANT_A),
            "unknown operation": ("unknown_operation", subject("owner"), "export", TENANT_A),
        }
        for name, (reason, who, operation, tenant) in cases.items():
            with self.subTest(name):
                self.assert_denied(reason, policy.authorize, who, operation, kind, tenant, MATRIX)

    def test_invalid_matrix_is_refused(self) -> None:
        version = policy.MATRIX_VERSION
        for document in ({}, {"schema_version": "rbac-matrix.v2", "roles": {"owner": []}},
                         {"schema_version": version, "roles": {}},
                         {"schema_version": version, "roles": {"owner": ["*"]}},
                         {"schema_version": version, "roles": {"owner": ["transactions.*:read"]}},
                         {"schema_version": version, "roles": {"owner": "transactions.transaction:read"}}):
            with self.subTest(document=document), self.assertRaises(ValueError):
                policy.parse_matrix(document)


if __name__ == "__main__":
    unittest.main()
