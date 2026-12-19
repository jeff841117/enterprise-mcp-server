"""組裝 MCP 伺服器：SecureMCPServer（RBAC + 稽核攔截器）+ 依賴 container + 六支工具。"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from . import __version__
from .config import Settings
from .container import AppContainer, open_container
from .security.interceptor import SecureMCPServer
from .tools import register_tools

SERVER_INSTRUCTIONS = """\
Enterprise context server for support and operations work.

- search_enterprise_context searches the issue tracker, the knowledge base and the operational
  DB at once. A slow or failing source is reported in degraded_sources instead of failing the
  whole call; honour retry_after_sec before asking that source again.
- Every tool needs actor_id and role. Write tools are limited by role (viewer: read only;
  operator: + create_issue, update_kb_page; admin: everything) and every write attempt,
  allowed or not, is recorded in an append-only audit log.
"""


class EnterpriseServer(SecureMCPServer):
    def __init__(self, settings: Settings) -> None:
        self.app_settings = settings
        self.app_container: AppContainer | None = None  # 伺服器執行期間才有；方便測試與除錯

        @asynccontextmanager
        async def _open() -> AsyncIterator[AppContainer]:
            async with open_container(settings) as container:
                self.app_container = container
                try:
                    yield container
                finally:
                    self.app_container = None

        super().__init__(
            "enterprise-mcp",
            open_container=_open,
            instructions=SERVER_INSTRUCTIONS,
            version=__version__,
        )
        register_tools(self)


def build_server(settings: Settings | None = None) -> EnterpriseServer:
    return EnterpriseServer(settings or Settings())
