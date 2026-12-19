"""跨工具共用的詞彙（Enum）與回應外殼。

設計原則：
- 封閉集合一律用 Enum / Literal，不用裸字串。
- 所有對外 model 都 ``extra="forbid"``、``frozen=True``。
- 不開 pydantic ``strict=True``：MCP 參數是 JSON，日期與 Decimal 必須能從字串解析。
- 回應外殼的不變式由 validator 強制：``status == "failed"`` 若且唯若 ``error`` 有值。
"""

from __future__ import annotations

from enum import StrEnum
from typing import ClassVar, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    """所有對外 schema 的基底：禁止多餘欄位、建立後不可變。"""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class Role(StrEnum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"


class SourceName(StrEnum):
    ISSUE_TRACKER = "issue_tracker"
    KNOWLEDGE_BASE = "knowledge_base"
    OPERATIONAL_DB = "operational_db"


class ToolName(StrEnum):
    SEARCH_ENTERPRISE_CONTEXT = "search_enterprise_context"
    CREATE_ISSUE = "create_issue"
    UPDATE_KB_PAGE = "update_kb_page"
    QUERY_OPERATIONAL_DB = "query_operational_db"
    UPDATE_ORDER_STATUS = "update_order_status"
    GET_AUDIT_LOGS = "get_audit_logs"


class Permission(StrEnum):
    ISSUES_READ = "issues:read"
    ISSUES_WRITE = "issues:write"
    KB_READ = "kb:read"
    KB_WRITE = "kb:write"
    OPS_READ = "ops:read"
    OPS_READ_PII = "ops:read_pii"  # 欄位層級：沒有它的人看到遮罩後的 email
    OPS_WRITE = "ops:write"
    AUDIT_READ = "audit:read"


class ErrorCode(StrEnum):
    PERMISSION_DENIED = "PERMISSION_DENIED"
    INVALID_ARGUMENT = "INVALID_ARGUMENT"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"  # 樂觀鎖版本不符、訂單狀態轉換不合法
    RATE_LIMITED = "RATE_LIMITED"
    TIMEOUT = "TIMEOUT"
    UNAVAILABLE = "UNAVAILABLE"
    AUDIT_UNAVAILABLE = "AUDIT_UNAVAILABLE"  # 稽核庫不可用 → 寫入 fail-closed
    INTERNAL_ERROR = "INTERNAL_ERROR"


# 單一資料源在聚合查詢中可能的失敗類型
SourceErrorCode = Literal[
    ErrorCode.RATE_LIMITED,
    ErrorCode.TIMEOUT,
    ErrorCode.UNAVAILABLE,
    ErrorCode.INTERNAL_ERROR,
]


class ToolStatus(StrEnum):
    OK = "ok"
    PARTIAL_DEGRADED = "partial_degraded"
    FAILED = "failed"


class DenialReason(StrEnum):
    INSUFFICIENT_PERMISSIONS = "INSUFFICIENT_PERMISSIONS"  # role 的權限不夠
    ROLE_NOT_GRANTED = "ROLE_NOT_GRANTED"  # actor 沒有被授予它聲稱的 role
    UNKNOWN_ACTOR = "UNKNOWN_ACTOR"  # actor_id 不在名冊
    INVALID_ROLE = "INVALID_ROLE"  # role 不是 viewer/operator/admin
    NO_POLICY = "NO_POLICY"  # 工具沒有登記權限規則 → fail-closed


class PermissionDeniedDetail(StrictModel):
    tool_name: str
    role: str = Field(description="呼叫者聲稱的 role 原字串（可能不合法）")
    reason: DenialReason
    required_permissions: list[Permission]
    missing_permissions: list[Permission]


class ToolError(StrictModel):
    code: ErrorCode
    message: str = Field(max_length=500)
    retryable: bool = False
    retry_after_sec: float | None = Field(default=None, ge=0)
    permission: PermissionDeniedDetail | None = None

    @model_validator(mode="after")
    def _permission_detail_only_for_denied(self) -> Self:
        if (self.code is ErrorCode.PERMISSION_DENIED) != (self.permission is not None):
            raise ValueError(
                "'permission' detail is required for PERMISSION_DENIED and forbidden otherwise"
            )
        return self


class ToolResponseBase(StrictModel):
    """每支 MCP 工具回應的共同外殼。子類別的資料欄位都必須有預設值，才能用 ``failure()`` 建立。"""

    allows_partial_degraded: ClassVar[bool] = False

    request_id: str
    tool_name: ToolName
    status: ToolStatus
    error: ToolError | None = None
    elapsed_ms: int = Field(ge=0)

    @model_validator(mode="after")
    def _error_iff_failed(self) -> Self:
        if (self.status is ToolStatus.FAILED) != (self.error is not None):
            raise ValueError("'error' must be set if and only if status == 'failed'")
        if self.status is ToolStatus.PARTIAL_DEGRADED and not self.allows_partial_degraded:
            raise ValueError(f"{type(self).__name__} cannot be 'partial_degraded'")
        return self

    @classmethod
    def failure(
        cls, *, request_id: str, tool_name: ToolName, error: ToolError, elapsed_ms: int
    ) -> Self:
        """攔截器（RBAC 拒絕、逾時、未預期例外）用來產生符合該工具 output schema 的失敗回應。"""
        return cls(
            request_id=request_id,
            tool_name=tool_name,
            status=ToolStatus.FAILED,
            error=error,
            elapsed_ms=elapsed_ms,
        )


def require_payload_iff_ok(status: ToolStatus, present: bool, field_name: str) -> None:
    """單一來源工具：``status == ok`` 若且唯若資料欄位有值。"""
    if (status is ToolStatus.OK) != present:
        raise ValueError(f"'{field_name}' must be set if and only if status == 'ok'")
