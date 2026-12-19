"""工具 handler 共用的參數型別與回應輔助。

handler 只做三件事：參數 → 呼叫 Adapter / service → 組回應。授權、稽核、逾時、未預期例外
都由攔截器（security/interceptor.py）處理；handler 只把 ``AdapterError`` 轉成失敗回應。

注意：已驗證的身分、request_id 與有效權限一律從 ``current_scope()`` 取得，
參數裡的 ``actor_id`` / ``role`` 只是給攔截器驗證用的「聲稱」。
"""

from typing import Annotated, Any, TypeVar

from mcp.server.mcpserver import Context
from pydantic import Field

from ..container import AppContainer
from ..schemas.common import Role, ToolError, ToolResponseBase, ToolStatus
from ..security.scope import RequestScope

R = TypeVar("R", bound=ToolResponseBase)

ActorIdParam = Annotated[
    str,
    Field(
        max_length=128,
        description="Caller's actor id as registered in the actor directory, e.g. u-operator-01.",
    ),
]
RoleParam = Annotated[
    Role,
    Field(
        description=(
            "Role to act as. Must not exceed the role granted to the actor "
            "(an admin may act as operator or viewer)."
        )
    ),
]


def app_from(ctx: Context[Any, Any]) -> AppContainer:
    container = ctx.request_context.lifespan_context
    if not isinstance(container, AppContainer):
        raise RuntimeError("server lifespan did not provide an AppContainer")
    return container


def ok_fields(scope: RequestScope) -> dict[str, Any]:
    return {
        "request_id": scope.request_id,
        "tool_name": scope.tool,
        "status": ToolStatus.OK,
        "elapsed_ms": scope.elapsed_ms(),
    }


def failure(model: type[R], scope: RequestScope, error: ToolError) -> R:
    return model.failure(
        request_id=scope.request_id,
        tool_name=scope.tool,
        error=error,
        elapsed_ms=scope.elapsed_ms(),
    )
