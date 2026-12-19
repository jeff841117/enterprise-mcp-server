"""角色權限矩陣與工具政策：整個系統唯一的授權事實來源。

執行點在 Stage 2 的 ``SecureMCPServer.call_tool``（覆寫 SDK 的公開方法），
它在 SDK 驗證參數「之前」查這張表，所以：
- 亂填的 role、不在名冊的 actor 也會被攔下並寫入稽核。
- 沒有登記在 ``TOOL_POLICIES`` 的工具一律拒絕（fail-closed）。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..schemas.audit import AuditTarget, GetAuditLogsResponse
from ..schemas.common import Permission, Role, SourceName, ToolName, ToolResponseBase
from ..schemas.context import SearchEnterpriseContextResponse
from ..schemas.issues import CreateIssueResponse
from ..schemas.knowledge import UpdateKbPageResponse
from ..schemas.operations import QueryOperationalDbResponse, UpdateOrderStatusResponse


class ToolKind(StrEnum):
    READ = "read"
    WRITE = "write"


class AuditMode(StrEnum):
    ALWAYS = "always"  # 每次呼叫都寫：SUCCESS / FAILED / DENIED
    ON_DENIED = "on_denied"  # 只在被拒絕時寫（一般讀取工具）


SOURCE_READ_PERMISSION: Mapping[SourceName, Permission] = MappingProxyType(
    {
        SourceName.ISSUE_TRACKER: Permission.ISSUES_READ,
        SourceName.KNOWLEDGE_BASE: Permission.KB_READ,
        SourceName.OPERATIONAL_DB: Permission.OPS_READ,
    }
)

_SOURCE_READS = frozenset(SOURCE_READ_PERMISSION.values())

ROLE_PERMISSIONS: Mapping[Role, frozenset[Permission]] = MappingProxyType(
    {
        Role.VIEWER: _SOURCE_READS,
        Role.OPERATOR: _SOURCE_READS | {Permission.ISSUES_WRITE, Permission.KB_WRITE},
        Role.ADMIN: frozenset(Permission),
    }
)

# 用於「聲稱的 role 不得高於被授予的 role」：admin 可以降權以 viewer 身分呼叫
ROLE_RANK: Mapping[Role, int] = MappingProxyType({Role.VIEWER: 0, Role.OPERATOR: 1, Role.ADMIN: 2})


def requested_sources(arguments: Mapping[str, Any]) -> frozenset[SourceName]:
    """從原始參數推導要查的來源。無法解析時從嚴：視為要查全部來源（需要全部讀取權限）。

    未知的來源名稱在這裡略過，稍後由 SDK 參數驗證回 INVALID_ARGUMENT。
    """
    raw = arguments.get("sources")
    if not isinstance(raw, list | tuple) or not raw:
        return frozenset(SourceName)
    parsed: set[SourceName] = set()
    for item in raw:
        try:
            parsed.add(SourceName(item))
        except ValueError:
            continue
    return frozenset(parsed) or frozenset(SourceName)


@dataclass(frozen=True, slots=True)
class ToolPolicy:
    tool: ToolName
    kind: ToolKind
    audit: AuditMode
    target: AuditTarget
    response_model: type[ToolResponseBase]
    static_permissions: frozenset[Permission] = frozenset()
    source_scoped: bool = False  # True：依 arguments["sources"] 推導每個來源的讀取權限

    def required_permissions(self, arguments: Mapping[str, Any]) -> frozenset[Permission]:
        required = set(self.static_permissions)
        if self.source_scoped:
            required |= {SOURCE_READ_PERMISSION[s] for s in requested_sources(arguments)}
        return frozenset(required)


def missing_permissions(role: Role, required: frozenset[Permission]) -> frozenset[Permission]:
    return required - ROLE_PERMISSIONS[role]


TOOL_POLICIES: Mapping[ToolName, ToolPolicy] = MappingProxyType(
    {
        ToolName.SEARCH_ENTERPRISE_CONTEXT: ToolPolicy(
            tool=ToolName.SEARCH_ENTERPRISE_CONTEXT,
            kind=ToolKind.READ,
            audit=AuditMode.ON_DENIED,
            target=AuditTarget.MULTI,
            response_model=SearchEnterpriseContextResponse,
            source_scoped=True,
        ),
        ToolName.QUERY_OPERATIONAL_DB: ToolPolicy(
            tool=ToolName.QUERY_OPERATIONAL_DB,
            kind=ToolKind.READ,
            audit=AuditMode.ON_DENIED,
            target=AuditTarget.OPERATIONAL_DB,
            response_model=QueryOperationalDbResponse,
            static_permissions=frozenset({Permission.OPS_READ}),
        ),
        ToolName.CREATE_ISSUE: ToolPolicy(
            tool=ToolName.CREATE_ISSUE,
            kind=ToolKind.WRITE,
            audit=AuditMode.ALWAYS,
            target=AuditTarget.ISSUE_TRACKER,
            response_model=CreateIssueResponse,
            static_permissions=frozenset({Permission.ISSUES_WRITE}),
        ),
        ToolName.UPDATE_KB_PAGE: ToolPolicy(
            tool=ToolName.UPDATE_KB_PAGE,
            kind=ToolKind.WRITE,
            audit=AuditMode.ALWAYS,
            target=AuditTarget.KNOWLEDGE_BASE,
            response_model=UpdateKbPageResponse,
            static_permissions=frozenset({Permission.KB_WRITE}),
        ),
        ToolName.UPDATE_ORDER_STATUS: ToolPolicy(
            tool=ToolName.UPDATE_ORDER_STATUS,
            kind=ToolKind.WRITE,
            audit=AuditMode.ALWAYS,
            target=AuditTarget.OPERATIONAL_DB,
            response_model=UpdateOrderStatusResponse,
            static_permissions=frozenset({Permission.OPS_WRITE}),
        ),
        # 讀取工具，但只限 admin；誰看過稽核紀錄本身也要留痕，所以 ALWAYS
        ToolName.GET_AUDIT_LOGS: ToolPolicy(
            tool=ToolName.GET_AUDIT_LOGS,
            kind=ToolKind.READ,
            audit=AuditMode.ALWAYS,
            target=AuditTarget.AUDIT_LOG,
            response_model=GetAuditLogsResponse,
            static_permissions=frozenset({Permission.AUDIT_READ}),
        ),
    }
)
