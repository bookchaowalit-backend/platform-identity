"""Tenant isolation policy as pure functions: no database, network, clock or environment.

This module states the rule the "tenant isolation" migration gate asks for, so it can be proven offline. The
running service does not call it: live decisions come from ``platform.authorize`` and row-level security in the
platform database.

A refusal always raises ``TenantAccessDenied`` with a reason. It is never an empty list or a false-like value,
so a caller cannot mistake "not allowed" for "nothing there".
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

MATRIX_VERSION = "rbac-matrix.v1"
# Operation → the action part of the canonical permission it needs. Listing needs the same grant as reading.
OPERATIONS: Mapping[str, str] = {"read": "read", "list": "read", "write": "write", "delete": "delete", "admin": "admin"}
_PERMISSION = re.compile(r"[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*:(read|write|delete|admin)")

Matrix = Mapping[str, frozenset[str]]  # role → canonical permissions


class TenantAccessDenied(Exception):
    """The operation is refused; ``reason`` is a stable code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Subject:
    identity: uuid.UUID
    tenant: uuid.UUID
    roles: frozenset[str]


@dataclass(frozen=True)
class Resource:
    type: str  # "<domain>.<resource>", as in a canonical permission
    id: str
    tenant: uuid.UUID


def parse_matrix(document: Mapping[str, Any]) -> Matrix:
    """Validate a role matrix; wildcards and unknown actions are errors, not grants."""
    if document.get("schema_version") != MATRIX_VERSION:
        raise ValueError(f"schema_version must be {MATRIX_VERSION}")
    roles = document.get("roles")
    if not isinstance(roles, dict) or not roles:
        raise ValueError("roles must be a non-empty object")
    for role, permissions in roles.items():
        if not isinstance(permissions, list) or not all(
                isinstance(p, str) and _PERMISSION.fullmatch(p) for p in permissions):
            raise ValueError(f"role {role} must list canonical permissions")
    return {role: frozenset(permissions) for role, permissions in roles.items()}


def authorize(subject: Subject, operation: str, resource_type: str, tenant: uuid.UUID, matrix: Matrix) -> None:
    """Return only when ``subject`` may run ``operation`` on ``resource_type`` in ``tenant``; otherwise raise.

    The tenant is compared before any role is read, so no grant can reach another tenant.
    """
    if not isinstance(subject.tenant, uuid.UUID) or not isinstance(tenant, uuid.UUID):
        raise TenantAccessDenied("tenant_missing")
    if subject.tenant != tenant:
        raise TenantAccessDenied("cross_tenant")
    if operation not in OPERATIONS:
        raise TenantAccessDenied("unknown_operation")
    if not subject.roles or any(role not in matrix for role in subject.roles):
        raise TenantAccessDenied("unknown_role")
    needed = f"{resource_type}:{OPERATIONS[operation]}"
    if not any(needed in matrix[role] for role in subject.roles):
        raise TenantAccessDenied("permission_missing")


def list_resources(subject: Subject, resource_type: str, tenant: uuid.UUID, rows: Iterable[Resource],
                   matrix: Matrix) -> tuple[Resource, ...]:
    """The rows of ``resource_type`` in ``tenant``. An empty result means the caller may list and there are none.

    ``rows`` must already be scoped to ``tenant``: a row of another tenant means the query was not, and the whole
    list is refused instead of filtered.
    """
    authorize(subject, "list", resource_type, tenant, matrix)
    found = tuple(rows)
    if any(row.tenant != tenant for row in found):
        raise TenantAccessDenied("cross_tenant")
    return tuple(row for row in found if row.type == resource_type)
