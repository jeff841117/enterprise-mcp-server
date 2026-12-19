"""命令列入口。

    python -m enterprise_mcp                      # stdio（Claude Desktop、MCP Inspector）
    python -m enterprise_mcp --transport streamable-http --port 8000
    python -m enterprise_mcp migrate              # 用 EMCP_*_MIGRATION_URL 建表

log 一律寫 stderr：stdio 模式下 stdout 是 MCP 協定通道。
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from .config import Settings
from .persistence.db import migrate
from .server import build_server

logger = logging.getLogger("enterprise_mcp")


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="enterprise-mcp",
        # 英文：Windows 主控台的編碼不一定是 UTF-8，中文說明可能變亂碼
        description="Enterprise multi-source MCP server (RBAC, audit log, graceful degradation).",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=("serve", "migrate"),
        default="serve",
        help="serve (default) runs the server; migrate applies the database schema",
    )
    parser.add_argument("--transport", choices=("stdio", "streamable-http"), default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    return parser.parse_args(argv)


async def _migrate(settings: Settings) -> None:
    await migrate(settings.ops_migration_url or settings.ops_database_url, ops=True)
    await migrate(settings.audit_migration_url or settings.audit_database_url, audit=True)


def main(argv: list[str] | None = None) -> None:
    args = _parse(argv)
    settings = Settings()
    logging.basicConfig(
        level=settings.log_level.upper(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.command == "migrate":
        asyncio.run(_migrate(settings))
        logger.info("schema applied")
        return

    server = build_server(settings)
    if args.transport == "stdio":
        server.run("stdio")
        return
    logger.warning(
        "streamable-http has no transport authentication in this build; identity comes from "
        "tool arguments checked against the actor directory. Do not expose it beyond localhost."
    )
    server.run("streamable-http", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
