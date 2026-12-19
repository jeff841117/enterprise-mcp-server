"""六支 MCP 工具的註冊。權限規則在 security/rbac.py 的 TOOL_POLICIES，啟動時會比對兩邊是否一致。"""

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from .context import search_enterprise_context
from .reads import get_audit_logs, query_operational_db
from .writes import create_issue, update_kb_page, update_order_status

_READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False)


def register_tools(server: MCPServer) -> None:
    server.tool(title="Search enterprise context", annotations=_READ_ONLY)(
        search_enterprise_context
    )
    server.tool(title="Query operational DB", annotations=_READ_ONLY)(query_operational_db)
    server.tool(title="Read audit log", annotations=_READ_ONLY)(get_audit_logs)
    server.tool(
        title="Create issue",
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=False, idempotentHint=False
        ),
    )(create_issue)
    server.tool(
        title="Update knowledge-base page",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False),
    )(update_kb_page)
    server.tool(
        title="Update order status",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False),
    )(update_order_status)
