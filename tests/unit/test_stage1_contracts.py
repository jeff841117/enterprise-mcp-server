"""Stage 1 契約測試：權限矩陣、schema 不變式、audit_logs 只能新增。

這些測試鎖住的是「規格」，不是實作細節；之後各階段改程式都不應讓它們變紅。
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, insert, text
from sqlalchemy.exc import DatabaseError

from enterprise_mcp.persistence.ddl import append_only_ddl
from enterprise_mcp.persistence.tables import audit_logs, audit_metadata, ops_metadata
from enterprise_mcp.schemas import (
    ContextItem,
    DegradedSource,
    DenialReason,
    ErrorCode,
    Permission,
    PermissionDeniedDetail,
    Role,
    SearchEnterpriseContextResponse,
    SourceName,
    ToolError,
    ToolName,
    ToolStatus,
)
from enterprise_mcp.schemas.audit import GENESIS_HASH, AuditOutcome, AuditTarget
from enterprise_mcp.schemas.operations import (
    ALLOWED_ORDER_TRANSITIONS,
    OrderStatus,
    is_allowed_transition,
)
from enterprise_mcp.security.rbac import (
    ROLE_PERMISSIONS,
    TOOL_POLICIES,
    AuditMode,
    ToolKind,
    missing_permissions,
)

READ_TOOLS = {ToolName.SEARCH_ENTERPRISE_CONTEXT, ToolName.QUERY_OPERATIONAL_DB}


def _allowed_tools(role: Role) -> set[ToolName]:
    return {
        name
        for name, policy in TOOL_POLICIES.items()
        if not missing_permissions(role, policy.required_permissions({}))
    }


# ---------- RBAC 矩陣 ----------


def test_every_tool_has_exactly_one_policy() -> None:
    assert set(TOOL_POLICIES) == set(ToolName)
    assert all(policy.tool is name for name, policy in TOOL_POLICIES.items())


def test_role_matrix_matches_spec() -> None:
    assert _allowed_tools(Role.VIEWER) == READ_TOOLS
    assert _allowed_tools(Role.OPERATOR) == READ_TOOLS | {
        ToolName.CREATE_ISSUE,
        ToolName.UPDATE_KB_PAGE,
    }
    assert _allowed_tools(Role.ADMIN) == set(ToolName)


def test_get_audit_logs_is_admin_only() -> None:
    policy = TOOL_POLICIES[ToolName.GET_AUDIT_LOGS]
    for role in (Role.VIEWER, Role.OPERATOR):
        assert missing_permissions(role, policy.required_permissions({})) == {Permission.AUDIT_READ}


def test_write_tools_are_always_audited() -> None:
    writes = [p for p in TOOL_POLICIES.values() if p.kind is ToolKind.WRITE]
    assert {p.tool for p in writes} == {
        ToolName.CREATE_ISSUE,
        ToolName.UPDATE_KB_PAGE,
        ToolName.UPDATE_ORDER_STATUS,
    }
    assert all(p.audit is AuditMode.ALWAYS for p in writes)


def test_search_permissions_follow_requested_sources() -> None:
    policy = TOOL_POLICIES[ToolName.SEARCH_ENTERPRISE_CONTEXT]
    assert policy.required_permissions({"sources": ["knowledge_base"]}) == {Permission.KB_READ}
    everything = {Permission.ISSUES_READ, Permission.KB_READ, Permission.OPS_READ}
    assert policy.required_permissions({}) == everything
    # 解析不了時從嚴：要求全部讀取權限
    assert policy.required_permissions({"sources": "not-a-list"}) == everything
    assert policy.required_permissions({"sources": ["bogus"]}) == everything


def test_only_admin_reads_pii() -> None:
    assert [r for r in Role if Permission.OPS_READ_PII in ROLE_PERMISSIONS[r]] == [Role.ADMIN]


# ---------- 回應 schema 不變式 ----------


@pytest.mark.parametrize("policy", list(TOOL_POLICIES.values()), ids=lambda p: p.tool.value)
def test_each_response_model_has_schema_and_failure_shape(policy) -> None:
    schema = policy.response_model.model_json_schema()
    assert {"request_id", "tool_name", "status", "error", "elapsed_ms"} <= set(schema["properties"])

    denied = policy.response_model.failure(
        request_id="req-1",
        tool_name=policy.tool,
        elapsed_ms=3,
        error=ToolError(
            code=ErrorCode.PERMISSION_DENIED,
            message="role 'viewer' lacks required permissions",
            permission=PermissionDeniedDetail(
                tool_name=policy.tool.value,
                role="viewer",
                reason=DenialReason.INSUFFICIENT_PERMISSIONS,
                required_permissions=sorted(policy.required_permissions({})),
                missing_permissions=sorted(policy.required_permissions({})),
            ),
        ),
    )
    dumped = denied.model_dump(mode="json")
    assert dumped["status"] == "failed"
    assert dumped["error"]["code"] == "PERMISSION_DENIED"


def test_error_must_be_present_iff_failed() -> None:
    with pytest.raises(ValidationError):
        SearchEnterpriseContextResponse(
            request_id="r",
            tool_name=ToolName.SEARCH_ENTERPRISE_CONTEXT,
            status=ToolStatus.FAILED,
            elapsed_ms=0,
        )


def test_permission_detail_required_for_denied() -> None:
    with pytest.raises(ValidationError):
        ToolError(code=ErrorCode.PERMISSION_DENIED, message="no detail")


def _issue_item() -> ContextItem:
    return ContextItem.model_validate(
        {
            "source": "issue_tracker",
            "source_ref": "OPS-1024",
            "title": "Refund webhook failing",
            "snippet": "...",
            "score": 0.9,
            "updated_at": datetime(2026, 12, 1, tzinfo=UTC),
            "attributes": {
                "kind": "issue",
                "issue_key": "OPS-1024",
                "status": "In Progress",
                "priority": "high",
            },
        }
    )


def _degraded(source: SourceName) -> DegradedSource:
    return DegradedSource(
        source=source,
        error_code=ErrorCode.RATE_LIMITED,
        retry_after_sec=30,
        message="upstream returned 429",
        elapsed_ms=12,
    )


def test_partial_degraded_response_is_valid() -> None:
    resp = SearchEnterpriseContextResponse(
        request_id="r",
        tool_name=ToolName.SEARCH_ENTERPRISE_CONTEXT,
        status=ToolStatus.PARTIAL_DEGRADED,
        elapsed_ms=40,
        query="refund",
        sources_requested=list(SourceName),
        results=[_issue_item()],
        degraded_sources=[_degraded(SourceName.KNOWLEDGE_BASE)],
    )
    assert resp.model_dump(mode="json")["degraded_sources"][0]["error_code"] == "RATE_LIMITED"


@pytest.mark.parametrize(
    ("status", "degraded", "results"),
    [
        (ToolStatus.OK, [SourceName.KNOWLEDGE_BASE], []),  # 有來源失敗卻說 ok
        (ToolStatus.PARTIAL_DEGRADED, [], []),  # 沒有來源失敗卻說 partial
        (ToolStatus.PARTIAL_DEGRADED, [SourceName.ISSUE_TRACKER], ["issue"]),  # 結果來自失敗的來源
    ],
)
def test_inconsistent_search_status_is_rejected(status, degraded, results) -> None:
    with pytest.raises(ValidationError):
        SearchEnterpriseContextResponse(
            request_id="r",
            tool_name=ToolName.SEARCH_ENTERPRISE_CONTEXT,
            status=status,
            elapsed_ms=1,
            query="refund",
            sources_requested=list(SourceName),
            results=[_issue_item()] if results else [],
            degraded_sources=[_degraded(s) for s in degraded],
        )


def test_single_source_tool_cannot_be_partial_degraded() -> None:
    from enterprise_mcp.schemas import CreateIssueResponse

    with pytest.raises(ValidationError):
        CreateIssueResponse(
            request_id="r",
            tool_name=ToolName.CREATE_ISSUE,
            status=ToolStatus.PARTIAL_DEGRADED,
            elapsed_ms=1,
        )


def test_kind_must_match_source() -> None:
    raw = _issue_item().model_dump()
    raw["source"] = "knowledge_base"
    with pytest.raises(ValidationError):
        ContextItem.model_validate(raw)


# ---------- 訂單狀態機 ----------


def test_order_state_machine() -> None:
    assert set(ALLOWED_ORDER_TRANSITIONS) == set(OrderStatus)
    assert is_allowed_transition(OrderStatus.PENDING, OrderStatus.PAID)
    assert not is_allowed_transition(OrderStatus.PENDING, OrderStatus.SHIPPED)
    assert not ALLOWED_ORDER_TRANSITIONS[OrderStatus.CANCELLED]
    assert not ALLOWED_ORDER_TRANSITIONS[OrderStatus.REFUNDED]


# ---------- audit_logs 只能新增（SQLite） ----------


def test_audit_logs_is_append_only_on_sqlite(tmp_path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'audit.db'}")
    audit_metadata.create_all(engine)
    ops_metadata.create_all(engine)
    with engine.begin() as conn:
        for statement in append_only_ddl(engine.dialect.name):
            conn.execute(text(statement))
        conn.execute(
            insert(audit_logs).values(
                audit_id=uuid4(),
                timestamp_utc=datetime.now(UTC),
                request_id="req-1",
                actor_id="u-viewer-01",
                role="viewer",
                tool_name="create_issue",
                target_source=AuditTarget.ISSUE_TRACKER.value,
                sanitized_payload={"title": "x"},
                outcome=AuditOutcome.DENIED.value,
                error_code=ErrorCode.PERMISSION_DENIED.value,
                latency_ms=2,
                prev_hash=GENESIS_HASH,
                row_hash="a" * 64,
            )
        )

    for mutation in ("UPDATE audit_logs SET outcome = 'SUCCESS'", "DELETE FROM audit_logs"):
        with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
            conn.execute(text(mutation))

    with engine.connect() as conn:
        rows = conn.execute(text("SELECT seq, outcome FROM audit_logs")).all()
    assert rows == [(1, "DENIED")]

    with pytest.raises(DatabaseError), engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO audit_logs (audit_id, timestamp_utc, request_id, actor_id, role,"
                " tool_name, target_source, sanitized_payload, outcome, latency_ms, prev_hash,"
                " row_hash) VALUES ('x', '2026-12-19', 'r', 'a', 'viewer', 't', 'issue_tracker',"
                " '{}', 'MAYBE', 1, 'p', 'h')"
            )
        )  # outcome 不在 SUCCESS/DENIED/FAILED → CHECK 擋下
