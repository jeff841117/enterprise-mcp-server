"""RBAC 與稽核的唯一執行點：覆寫 ``MCPServer.call_tool``。

SDK 的 ``_handle_call_tool`` 每次 tools/call 都呼叫 ``self.call_tool``，而參數驗證發生在
``super().call_tool`` 裡面，所以這裡的檢查一定先於參數驗證：亂填的 role、未知的 actor
也會被攔下並寫入稽核。

回傳一律是 mcp 2.4.0 的 ``CallToolResult``：
- 成功：SDK 產生的結果原樣（只校正 request_id）。
- 失敗（拒絕、逾時、參數錯誤、handler 例外）：``is_error=True``，``structured_content`` 是該工具
  output schema 的失敗形狀（``ToolResponseBase.failure``），``content`` 是同一份 JSON 文字。
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from functools import partial
from typing import Any
from uuid import uuid4

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError as SdkToolError
from mcp.server.mcpserver.exceptions import UnexpectedToolError as SdkUnexpectedToolError
from mcp.shared.exceptions import MCPError
from mcp.types import CallToolResult, InputRequiredResult, TextContent
from pydantic import ValidationError

from ..schemas.audit import AuditOutcome, AuditTarget
from ..schemas.common import (
    DenialReason,
    ErrorCode,
    Permission,
    PermissionDeniedDetail,
    ToolError,
    ToolName,
    ToolStatus,
)
from .audit import AuditEvent, AuditLogger, AuditUnavailableError
from .identity import ActorDirectory, IdentityError
from .rbac import (
    ROLE_PERMISSIONS,
    TOOL_POLICIES,
    AuditMode,
    ToolKind,
    ToolPolicy,
    missing_permissions,
)
from .sanitizer import clean_text
from .scope import RequestScope, bind_scope

logger = logging.getLogger(__name__)

ToolResult = CallToolResult | InputRequiredResult


@dataclass(frozen=True, slots=True)
class SecurityServices:
    actors: ActorDirectory
    audit: AuditLogger
    write_timeout_sec: float


class PolicyCoverageError(RuntimeError):
    """註冊的工具與 TOOL_POLICIES 不一致；伺服器拒絕啟動。"""


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.perf_counter() - started) * 1000))


def _claimed(value: object, limit: int) -> str:
    """把呼叫端聲稱的 actor_id / role 轉成可以寫進稽核的字串（原樣、截斷）。"""
    if value is None:
        return "<missing>"
    return clean_text(value if isinstance(value, str) else str(value))[:limit]


def _json_text(data: Mapping[str, Any]) -> TextContent:
    return TextContent(type="text", text=json.dumps(data, ensure_ascii=False))


def _describe_validation(error: ValidationError) -> str:
    # 只回欄位與錯誤類型，不回呼叫端傳的值
    parts = [
        f"{'.'.join(str(p) for p in item['loc']) or '<root>'} ({item['type']})"
        for item in error.errors()
    ]
    return f"invalid arguments: {', '.join(parts)}"[:500]


def _error_code_of(data: Mapping[str, Any]) -> ErrorCode:
    error = data.get("error")
    code = error.get("code") if isinstance(error, Mapping) else None
    try:
        return ErrorCode(code)
    except ValueError:
        return ErrorCode.INTERNAL_ERROR


class CallGuard:
    """一次工具呼叫的授權、執行與稽核。與 MCP 傳輸無關，方便單獨測試。"""

    def __init__(self, services: SecurityServices, policies: Mapping[ToolName, ToolPolicy]) -> None:
        self._actors = services.actors
        self._audit = services.audit
        self._write_timeout = services.write_timeout_sec
        self._policies = policies

    async def handle(
        self,
        name: str,
        arguments: Mapping[str, Any],
        invoke: Callable[[], Awaitable[ToolResult]],
    ) -> ToolResult:
        started = time.perf_counter()
        request_id = f"req_{uuid4().hex}"
        actor_text = _claimed(arguments.get("actor_id"), 128)
        role_text = _claimed(arguments.get("role"), 32)

        policy = self._policies.get(name)  # type: ignore[call-overload]
        if policy is None:
            return await self._deny_unknown_tool(
                name, arguments, request_id, actor_text, role_text, started
            )

        required = policy.required_permissions(arguments)

        # 1. 身分：actor 是否在名冊、聲稱的 role 是否合法且不高於上限
        try:
            identity = self._actors.resolve(arguments.get("actor_id"), arguments.get("role"))
        except IdentityError as denied:
            return await self._deny(
                policy,
                arguments,
                request_id,
                actor_text,
                role_text,
                started,
                reason=denied.reason,
                message=denied.message,
                required=required,
                missing=required,
            )

        # 2. 權限：這個 role 有沒有這支工具（與這次參數）需要的全部權限
        missing = missing_permissions(identity.role, required)
        if missing:
            return await self._deny(
                policy,
                arguments,
                request_id,
                actor_text,
                role_text,
                started,
                reason=DenialReason.INSUFFICIENT_PERMISSIONS,
                message=f"role '{identity.role.value}' lacks: {', '.join(sorted(missing))}",
                required=required,
                missing=missing,
            )

        # 3. 必須留痕的工具：稽核庫寫不進去就不執行（fail-closed）
        if policy.audit is AuditMode.ALWAYS:
            try:
                await self._audit.ping()
            except AuditUnavailableError:
                logger.critical("audit store unavailable; rejecting %s (fail-closed)", name)
                result = self._failure(
                    policy,
                    request_id,
                    started,
                    ToolError(
                        code=ErrorCode.AUDIT_UNAVAILABLE,
                        message=(
                            "audit store is unavailable; the call was rejected "
                            "and nothing was executed"
                        ),
                        retryable=True,
                    ),
                )
                await self._record(
                    policy.tool.value,
                    policy.target,
                    arguments,
                    request_id,
                    actor_text,
                    role_text,
                    started,
                    AuditOutcome.FAILED,
                    ErrorCode.AUDIT_UNAVAILABLE,
                )
                return result

        # 4. 執行（SDK 在這裡才驗證參數）
        scope = RequestScope(
            request_id=request_id,
            tool=policy.tool,
            identity=identity,
            permissions=ROLE_PERMISSIONS[identity.role],
            started_at=started,
        )
        try:
            with bind_scope(scope):
                result = await self._execute(policy, request_id, started, invoke)
        except MCPError:
            # 協定層錯誤原樣往外丟，但先留痕
            if policy.audit is AuditMode.ALWAYS:
                await self._record(
                    policy.tool.value,
                    policy.target,
                    arguments,
                    request_id,
                    actor_text,
                    role_text,
                    started,
                    AuditOutcome.FAILED,
                    ErrorCode.INTERNAL_ERROR,
                )
            raise

        result, outcome, error_code = self._finalize(result, request_id)

        # 5. 稽核
        if policy.audit is AuditMode.ALWAYS:
            await self._record(
                policy.tool.value,
                policy.target,
                arguments,
                request_id,
                actor_text,
                role_text,
                started,
                outcome,
                error_code,
            )
        return result

    async def _execute(
        self,
        policy: ToolPolicy,
        request_id: str,
        started: float,
        invoke: Callable[[], Awaitable[ToolResult]],
    ) -> ToolResult:
        try:
            if policy.kind is ToolKind.WRITE:
                return await asyncio.wait_for(invoke(), timeout=self._write_timeout)
            return await invoke()
        except TimeoutError:
            return self._failure(
                policy,
                request_id,
                started,
                ToolError(
                    code=ErrorCode.TIMEOUT,
                    message=(
                        f"write did not finish within {self._write_timeout:g}s; the outcome is "
                        "unknown, query the current state before retrying"
                    ),
                    retryable=False,
                ),
            )
        except SdkUnexpectedToolError:
            # 原始例外可能帶有敏感資訊：只進 log，不進回應與稽核
            logger.exception("tool %s crashed (request_id=%s)", policy.tool.value, request_id)
            return self._failure(
                policy,
                request_id,
                started,
                ToolError(code=ErrorCode.INTERNAL_ERROR, message="internal error"),
            )
        except SdkToolError as exc:
            if isinstance(exc.__cause__, ValidationError):
                return self._failure(
                    policy,
                    request_id,
                    started,
                    ToolError(
                        code=ErrorCode.INVALID_ARGUMENT, message=_describe_validation(exc.__cause__)
                    ),
                )
            return self._failure(
                policy,
                request_id,
                started,
                ToolError(code=ErrorCode.INTERNAL_ERROR, message=clean_text(str(exc))[:500]),
            )

    def _finalize(
        self, result: ToolResult, request_id: str
    ) -> tuple[ToolResult, AuditOutcome, ErrorCode | None]:
        """校正 request_id、讓 is_error 與 status 一致，並算出稽核的 outcome。"""
        if not isinstance(result, CallToolResult):
            return result, AuditOutcome.SUCCESS, None
        data = result.structured_content
        if not isinstance(data, Mapping):
            if result.is_error:
                return result, AuditOutcome.FAILED, ErrorCode.INTERNAL_ERROR
            return result, AuditOutcome.SUCCESS, None

        failed = result.is_error or data.get("status") == ToolStatus.FAILED.value
        if data.get("request_id") != request_id or failed != result.is_error:
            if "request_id" in data and data.get("request_id") != request_id:
                logger.warning("handler returned a foreign request_id; overriding")
            fixed = {**data, "request_id": request_id}
            result = result.model_copy(
                update={
                    "structured_content": fixed,
                    "content": [_json_text(fixed)],
                    "is_error": failed,
                }
            )
            data = fixed
        if failed:
            return result, AuditOutcome.FAILED, _error_code_of(data)
        return result, AuditOutcome.SUCCESS, None

    @staticmethod
    def _failure(
        policy: ToolPolicy, request_id: str, started: float, error: ToolError
    ) -> CallToolResult:
        body = policy.response_model.failure(
            request_id=request_id,
            tool_name=policy.tool,
            error=error,
            elapsed_ms=_elapsed_ms(started),
        )
        data = body.model_dump(mode="json")
        return CallToolResult(content=[_json_text(data)], structured_content=data, is_error=True)

    async def _deny(
        self,
        policy: ToolPolicy,
        arguments: Mapping[str, Any],
        request_id: str,
        actor_text: str,
        role_text: str,
        started: float,
        *,
        reason: DenialReason,
        message: str,
        required: frozenset[Permission],
        missing: frozenset[Permission],
    ) -> CallToolResult:
        result = self._failure(
            policy,
            request_id,
            started,
            ToolError(
                code=ErrorCode.PERMISSION_DENIED,
                message=message,
                permission=PermissionDeniedDetail(
                    tool_name=policy.tool.value,
                    role=role_text,
                    reason=reason,
                    required_permissions=sorted(required),
                    missing_permissions=sorted(missing),
                ),
            ),
        )
        # 所有越權嘗試都留痕，不論工具是讀還是寫
        await self._record(
            policy.tool.value,
            policy.target,
            arguments,
            request_id,
            actor_text,
            role_text,
            started,
            AuditOutcome.DENIED,
            ErrorCode.PERMISSION_DENIED,
        )
        return result

    async def _deny_unknown_tool(
        self,
        name: str,
        arguments: Mapping[str, Any],
        request_id: str,
        actor_text: str,
        role_text: str,
        started: float,
    ) -> CallToolResult:
        # 沒有政策就沒有 output schema 可對齊：回純文字錯誤（不帶 structured_content）
        body = {
            "request_id": request_id,
            "status": ToolStatus.FAILED.value,
            "error": {
                "code": ErrorCode.PERMISSION_DENIED.value,
                "message": "tool has no access policy; denied by default",
                "reason": DenialReason.NO_POLICY.value,
            },
        }
        await self._record(
            clean_text(name)[:64],
            AuditTarget.UNKNOWN,
            arguments,
            request_id,
            actor_text,
            role_text,
            started,
            AuditOutcome.DENIED,
            ErrorCode.PERMISSION_DENIED,
        )
        return CallToolResult(content=[_json_text(body)], is_error=True)

    async def _record(
        self,
        tool_name: str,
        target: AuditTarget,
        arguments: Mapping[str, Any],
        request_id: str,
        actor_text: str,
        role_text: str,
        started: float,
        outcome: AuditOutcome,
        error_code: ErrorCode | None,
    ) -> None:
        await self._audit.append_or_spool(
            AuditEvent(
                request_id=request_id,
                actor_id=actor_text,
                role=role_text,
                tool_name=tool_name,
                target_source=target,
                payload=arguments,
                outcome=outcome,
                error_code=error_code,
                latency_ms=_elapsed_ms(started),
            )
        )


class SecureMCPServer(MCPServer[Any]):
    """所有工具呼叫都先過 CallGuard 的 MCPServer。

    ``open_container`` 在每次伺服器啟動時建立依賴（稽核庫、名冊…），它 yield 的物件必須有
    ``security: SecurityServices``。啟動時會檢查註冊的工具與政策表完全一致，否則拒絕啟動。
    """

    def __init__(
        self,
        name: str,
        *,
        open_container: Callable[[], AbstractAsyncContextManager[Any]],
        policies: Mapping[ToolName, ToolPolicy] = TOOL_POLICIES,
        **kwargs: Any,
    ) -> None:
        self._emcp_policies = policies

        @asynccontextmanager
        async def lifespan(_server: MCPServer[Any]) -> Any:
            await self.verify_tool_policies()
            async with open_container() as container:
                if not isinstance(getattr(container, "security", None), SecurityServices):
                    raise TypeError(
                        "open_container must yield an object with 'security: SecurityServices'"
                    )
                yield container

        super().__init__(name, lifespan=lifespan, **kwargs)

    async def verify_tool_policies(self) -> None:
        tools = {tool.name: tool for tool in await self.list_tools()}
        policies = {str(name): policy for name, policy in self._emcp_policies.items()}
        unguarded = sorted(set(tools) - set(policies))
        orphaned = sorted(set(policies) - set(tools))
        mismatched = sorted(
            name
            for name in set(tools) & set(policies)
            if (tools[name].output_schema or {}).get("title")
            != policies[name].response_model.__name__
        )
        if unguarded or orphaned or mismatched:
            raise PolicyCoverageError(
                f"tools without policy: {unguarded}; policies without tool: {orphaned}; "
                f"output schema differs from policy.response_model: {mismatched}"
            )

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Context[Any, Any] | None = None,
    ) -> ToolResult:
        services = self._security_services(context)
        if services is None:
            logger.critical("security services unavailable; rejecting tool call %r", name)
            return CallToolResult(
                content=[
                    TextContent(type="text", text="security services unavailable; call rejected")
                ],
                is_error=True,
            )
        guard = CallGuard(services, self._emcp_policies)
        return await guard.handle(
            name, arguments, partial(super().call_tool, name, arguments, context)
        )

    @staticmethod
    def _security_services(context: Context[Any, Any] | None) -> SecurityServices | None:
        if context is None:
            return None
        try:
            lifespan_context = context.request_context.lifespan_context
        except (ValueError, AttributeError):
            return None
        services = getattr(lifespan_context, "security", None)
        return services if isinstance(services, SecurityServices) else None
