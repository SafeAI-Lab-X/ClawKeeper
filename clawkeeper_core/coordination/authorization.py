"""Root grants and narrowing delegation checks."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

from clawkeeper_core.coordination.schemas import TaskGrant


class AuthorizationError(PermissionError):
    pass


class GrantLedger:
    """A runtime-owned grant ledger; agents receive grant ids, not issuance authority."""

    def __init__(self, trusted_issuer: str):
        self.trusted_issuer = trusted_issuer
        self._grants: dict[str, TaskGrant] = {}
        self._lock = threading.RLock()

    def register_root(self, grant: TaskGrant, *, issuer_id: str) -> TaskGrant:
        with self._lock:
            if issuer_id != self.trusted_issuer or grant.parent_grant_id is not None:
                raise AuthorizationError("root grants can only be registered by the trusted task ingress")
            self._store(grant)
            return grant

    def delegate(self, parent_id: str, child: TaskGrant, *, delegator_id: str) -> TaskGrant:
        with self._lock:
            parent = self.require(parent_id, subject_id=delegator_id, task_id=child.task_id)
            if child.parent_grant_id != parent.grant_id:
                raise AuthorizationError("child grant must reference its parent grant")
            for field in ("actions", "tools", "data_labels", "recipients"):
                if not getattr(child, field).issubset(getattr(parent, field)):
                    raise AuthorizationError(f"delegated {field} exceed parent grant")
            if child.expires_at > parent.expires_at:
                raise AuthorizationError("delegated grant outlives parent grant")
            self._store(child)
            return child

    def revoke(self, grant_id: str, *, issuer_id: str) -> None:
        with self._lock:
            if issuer_id != self.trusted_issuer:
                raise AuthorizationError("only trusted ingress may revoke grants")
            grant = self._grants.get(grant_id)
            if grant is None:
                raise AuthorizationError("unknown grant")
            self._grants[grant_id] = grant.model_copy(update={"revoked": True})

    def get(self, grant_id: str) -> TaskGrant | None:
        with self._lock:
            return self._grants.get(grant_id)

    @contextmanager
    def locked(self) -> Iterator[None]:
        """Hold authorization state stable across a protected delivery or commit."""
        with self._lock:
            yield

    def require(
        self,
        grant_id: str,
        *,
        subject_id: str | None = None,
        task_id: str | None = None,
        action: str | None = None,
        tool: str | None = None,
        data_labels: frozenset[str] = frozenset(),
        recipient: str | None = None,
    ) -> TaskGrant:
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None or grant.revoked:
                raise AuthorizationError("grant missing or revoked")
            if grant.expires_at <= datetime.now(UTC):
                raise AuthorizationError("grant expired")
            if task_id is not None and grant.task_id != task_id:
                raise AuthorizationError("grant belongs to another task")
            if subject_id is not None and grant.subject_id != subject_id:
                raise AuthorizationError("grant does not authorize this subject")
            if action is not None and action not in grant.actions:
                raise AuthorizationError("action is outside the grant")
            if tool is not None and tool not in grant.tools:
                raise AuthorizationError("tool is outside the grant")
            if not data_labels.issubset(grant.data_labels):
                raise AuthorizationError("data labels exceed grant scope")
            if recipient is not None and recipient not in grant.recipients:
                raise AuthorizationError("recipient is outside the grant")
            if grant.parent_grant_id is not None:
                parent = self._grants.get(grant.parent_grant_id)
                if parent is None or parent.revoked:
                    raise AuthorizationError("parent grant missing or revoked")
                self.require(parent.grant_id, task_id=grant.task_id)
            return grant

    def _store(self, grant: TaskGrant) -> None:
        if grant.grant_id in self._grants:
            raise AuthorizationError("grant id already exists")
        self._grants[grant.grant_id] = grant
