"""示範：啟動真正的伺服器（stdio 子程序），注入故障，呼叫 search_enterprise_context。

    python scripts/demo_search.py "Northwind Logistics"
    python scripts/demo_search.py "Northwind Logistics" --fault knowledge_base=timeout:delay=10
    python scripts/demo_search.py ORD-1001 --fault issue_tracker=rate_limit:retry_after=30

故障以 EMCP_FAULT_* 環境變數傳給伺服器，資料放在暫存資料夾，結束後刪除。
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

from mcp import Client
from mcp.client.stdio import StdioServerParameters

ACTORS = {"viewer": "u-viewer-01", "operator": "u-operator-01", "admin": "u-admin-01"}
SOURCES = ("issue_tracker", "knowledge_base", "operational_db")


def _parse() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Call search_enterprise_context on a real server.")
    parser.add_argument("query")
    parser.add_argument("--role", choices=sorted(ACTORS), default="viewer")
    parser.add_argument("--limit-per-source", type=int, default=3)
    parser.add_argument(
        "--fault",
        action="append",
        default=[],
        metavar="SOURCE=SPEC",
        help="e.g. knowledge_base=timeout:delay=10 (repeatable)",
    )
    return parser.parse_args()


async def _run(args: argparse.Namespace, workdir: Path) -> None:
    env = {"EMCP_AUDIT_SPOOL_PATH": str(workdir / "spool.jsonl")}
    for name in ("audit", "ops"):
        env[f"EMCP_{name.upper()}_DATABASE_URL"] = (
            f"sqlite+aiosqlite:///{(workdir / f'{name}.db').as_posix()}"
        )
    for fault in args.fault:
        source, _, spec = fault.partition("=")
        if source not in SOURCES or not spec:
            raise SystemExit(f"--fault must look like SOURCE=SPEC with SOURCE in {SOURCES}")
        env[f"EMCP_FAULT_{source.upper()}"] = spec

    params = StdioServerParameters(
        command=sys.executable, args=["-m", "enterprise_mcp"], cwd=str(workdir), env=env
    )
    async with Client(params) as client:
        started = time.perf_counter()
        result = await client.call_tool(
            "search_enterprise_context",
            {
                "query": args.query,
                "actor_id": ACTORS[args.role],
                "role": args.role,
                "limit_per_source": args.limit_per_source,
            },
        )
        elapsed = time.perf_counter() - started

    print(f"# elapsed {elapsed:.2f}s  is_error={result.is_error}", file=sys.stderr)
    print(json.dumps(result.structured_content, indent=2, ensure_ascii=False))


def main() -> None:
    args = _parse()
    with tempfile.TemporaryDirectory(prefix="emcp-demo-") as tmp:
        asyncio.run(_run(args, Path(tmp)))


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    main()
