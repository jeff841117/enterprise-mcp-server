"""真正的 streamable-http 子程序：攔截器與工具在 HTTP 傳輸下一樣運作。"""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
from pathlib import Path

from mcp import Client
from support import sqlite_url


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _wait_until_listening(port: int, process: subprocess.Popen[bytes]) -> None:
    for _ in range(150):
        if process.poll() is not None:
            raise RuntimeError(f"server exited early with code {process.returncode}")
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.1)
            continue
        writer.close()
        await writer.wait_closed()
        return
    raise TimeoutError("server did not start listening")


async def test_streamable_http_transport(tmp_path: Path) -> None:
    port = _free_port()
    env = {
        **{k: v for k, v in os.environ.items() if not k.upper().startswith("EMCP_")},
        "EMCP_AUDIT_DATABASE_URL": sqlite_url(tmp_path / "audit.db"),
        "EMCP_OPS_DATABASE_URL": sqlite_url(tmp_path / "ops.db"),
        "EMCP_AUDIT_SPOOL_PATH": str(tmp_path / "spool.jsonl"),
        "EMCP_FAULT_ISSUE_TRACKER": "none",
        "EMCP_FAULT_KNOWLEDGE_BASE": "none",
        "EMCP_FAULT_OPERATIONAL_DB": "none",
    }
    process = subprocess.Popen(  # noqa: ASYNC220 - 子程序在背景跑，測試結束時一定終止
        [
            sys.executable,
            "-m",
            "enterprise_mcp",
            "--transport",
            "streamable-http",
            "--port",
            str(port),
        ],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        await _wait_until_listening(port, process)
        async with Client(f"http://127.0.0.1:{port}/mcp") as client:
            search = await client.call_tool(
                "search_enterprise_context",
                {"query": "Northwind Logistics", "actor_id": "u-viewer-01", "role": "viewer"},
            )
            denied = await client.call_tool(
                "update_order_status",
                {
                    "order_id": "ORD-1010",
                    "new_status": "shipped",
                    "reason": "pickup",
                    "actor_id": "u-operator-01",
                    "role": "operator",
                },
            )
            audit = await client.call_tool(
                "get_audit_logs", {"actor_id": "u-admin-01", "role": "admin"}
            )
    finally:
        process.terminate()
        process.wait(timeout=10)

    assert search.is_error is False and search.structured_content["status"] == "ok"
    assert denied.is_error is True
    assert denied.structured_content["error"]["permission"]["missing_permissions"] == ["ops:write"]
    assert [r["outcome"] for r in audit.structured_content["records"]] == ["DENIED"]
