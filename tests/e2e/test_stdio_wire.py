"""真正的 stdio 子程序跑 ``python -m enterprise_mcp``：所有回應都經過 JSON 編碼 / 解碼。"""

from __future__ import annotations

import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from support import sqlite_url

from enterprise_mcp.persistence.db import create_engine
from enterprise_mcp.schemas.audit import AuditOutcome
from enterprise_mcp.security.audit import AuditLogger


async def test_the_real_server_over_a_real_json_wire(tmp_path: Path) -> None:
    audit_url = sqlite_url(tmp_path / "audit.db")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "enterprise_mcp", "--transport", "stdio"],
        cwd=str(tmp_path),
        env={
            "EMCP_AUDIT_DATABASE_URL": audit_url,
            "EMCP_OPS_DATABASE_URL": sqlite_url(tmp_path / "ops.db"),
            "EMCP_AUDIT_SPOOL_PATH": str(tmp_path / "spool.jsonl"),
            "EMCP_FAULT_KNOWLEDGE_BASE": "rate_limit:retry_after=9",
        },
    )
    async with Client(params) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        search = await client.call_tool(
            "search_enterprise_context",
            {"query": "ORD-1001", "actor_id": "u-viewer-01", "role": "viewer"},
        )
        denied = await client.call_tool(
            "create_issue", {"title": "Wire probe", "actor_id": "u-viewer-01", "role": "viewer"}
        )
        allowed = await client.call_tool(
            "create_issue", {"title": "Wire probe", "actor_id": "u-operator-01", "role": "operator"}
        )

    assert len(tools) == 6
    assert tools["search_enterprise_context"].annotations.read_only_hint is True

    # 故障注入由環境變數設定：KB 回 429，其餘來源照常
    assert search.is_error is False
    assert search.structured_content["status"] == "partial_degraded"
    [kb] = search.structured_content["degraded_sources"]
    assert (kb["source"], kb["error_code"], kb["retry_after_sec"]) == (
        "knowledge_base",
        "RATE_LIMITED",
        9.0,
    )

    assert denied.is_error is True
    assert denied.structured_content["error"]["permission"]["missing_permissions"] == [
        "issues:write"
    ]
    Draft202012Validator(tools["create_issue"].output_schema).validate(denied.structured_content)
    assert allowed.is_error is False

    audit = AuditLogger(engine=create_engine(audit_url, sqlite_begin="IMMEDIATE"))
    try:
        records = (await audit.query()).records
        assert [r.outcome for r in records] == [AuditOutcome.DENIED, AuditOutcome.SUCCESS]
        assert (await audit.verify_chain()).verified
    finally:
        await audit.engine.dispose()
