"""單次工具呼叫的安全範圍：攔截器建立，handler 讀取。

handler 不應該相信參數裡的 ``actor_id`` / ``role``（那只是「聲稱」）；
已驗證的身分、這次的 request_id 與有效權限一律從 ``current_scope()`` 取得。
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass

from ..schemas.common import Permission, ToolName
from .identity import Identity


@dataclass(frozen=True, slots=True)
class RequestScope:
    request_id: str
    tool: ToolName
    identity: Identity
    permissions: frozenset[Permission]
    started_at: float  # time.perf_counter()

    def elapsed_ms(self) -> int:
        return max(0, int((time.perf_counter() - self.started_at) * 1000))

    def has(self, permission: Permission) -> bool:
        return permission in self.permissions


_CURRENT_SCOPE: ContextVar[RequestScope | None] = ContextVar("emcp_request_scope", default=None)


def current_scope() -> RequestScope:
    scope = _CURRENT_SCOPE.get()
    if scope is None:
        raise RuntimeError("tool handler invoked outside SecureMCPServer.call_tool")
    return scope


@contextmanager
def bind_scope(scope: RequestScope) -> Iterator[RequestScope]:
    token = _CURRENT_SCOPE.set(scope)
    try:
        yield scope
    finally:
        _CURRENT_SCOPE.reset(token)
