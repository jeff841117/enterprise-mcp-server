"""透過完整 MCP 協定（``mcp.Client(server)``）驅動正式伺服器的測試輔助。"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from mcp import Client
from mcp.types import CallToolResult

from enterprise_mcp.adapters.faults import FaultInjector
from enterprise_mcp.config import Settings
from enterprise_mcp.container import AppContainer
from enterprise_mcp.schemas import OpsEntity, Role
from enterprise_mcp.security.audit import AuditLogger
from enterprise_mcp.security.rbac import ROLE_PERMISSIONS
from enterprise_mcp.server import EnterpriseServer, build_server

VIEWER = {"actor_id": "u-viewer-01", "role": "viewer"}
OPERATOR = {"actor_id": "u-operator-01", "role": "operator"}
ADMIN = {"actor_id": "u-admin-01", "role": "admin"}

RUNBOOK = "8a3e7b10-4d2f-4b6a-8c11-5e9f0a7d2002"  # 版本 5
POSTMORTEM = "5f1c2a9e-0c8d-4f43-9a51-2b7d6e3c1001"
PROBE_TITLE = "Audit probe ticket"


@dataclass
class Harness:
    client: Client
    server: EnterpriseServer

    @property
    def app(self) -> AppContainer:
        assert self.server.app_container is not None, "server lifespan has not started"
        return self.server.app_container

    @property
    def audit(self) -> AuditLogger:
        return self.app.security.audit

    @property
    def faults(self) -> FaultInjector:
        return self.app.faults

    async def call(self, tool: str, **arguments: Any) -> CallToolResult:
        return await self.client.call_tool(tool, arguments)

    async def output_schemas(self) -> dict[str, dict[str, Any]]:
        return {tool.name: tool.output_schema for tool in (await self.client.list_tools()).tools}

    async def business_state(self) -> dict[str, Any]:
        """三個來源裡會被寫入工具改到的資料；比對前後證明「被拒絕的呼叫沒有改到任何東西」。"""
        admin = ROLE_PERMISSIONS[Role.ADMIN]
        adapters = self.app.adapters
        issues = await adapters.issue_tracker.search(PROBE_TITLE, limit=20, permissions=admin)
        pages = await adapters.knowledge_base.search("runbook", limit=10, permissions=admin)
        order = await adapters.operational_db.query(
            entity=OpsEntity.ORDER, order_id="ORD-1010", permissions=admin
        )
        return {
            "probe_issues": sorted(i.source_ref for i in issues if PROBE_TITLE in i.title),
            "runbook_version": next(p.attributes.version for p in pages if p.source_ref == RUNBOOK),
            "ord_1010": order.orders[0].status,
        }


@asynccontextmanager
async def running_server(settings: Settings) -> AsyncIterator[Harness]:
    """不做成 pytest fixture：anyio 的 cancel scope 必須在同一個 task 進出。"""
    server = build_server(settings)
    async with Client(server, raise_exceptions=True) as client:
        yield Harness(client=client, server=server)


def body(result: CallToolResult) -> dict[str, Any]:
    """回傳 structured_content，並確認 content 文字與它是同一份資料。"""
    assert isinstance(result.structured_content, dict)
    assert json.loads(result.content[0].text) == result.structured_content
    return result.structured_content
