"""async engine 工廠與建表。

SQLite 的交易由我們自己發 BEGIN（pysqlite / aiosqlite 預設的隱式交易處理有已知問題）：
- 稽核庫用 ``BEGIN IMMEDIATE``：交易一開始就拿寫鎖，「讀最後一筆雜湊 → 算新雜湊 → 寫入」
  在不同程序之間也是串行的，雜湊鏈不會因並發而分岔。
- 單一連線可以用 execution option ``emcp_sqlite_begin="DEFERRED"`` 改成唯讀友善的模式。
"""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import event
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from .ddl import append_only_ddl
from .tables import audit_metadata, ops_metadata

SqliteBegin = Literal["DEFERRED", "IMMEDIATE"]
SQLITE_BEGIN_OPTION = "emcp_sqlite_begin"
_ALLOWED_BEGIN_MODES = frozenset({"DEFERRED", "IMMEDIATE"})


def create_engine(
    url: str,
    *,
    sqlite_begin: SqliteBegin = "DEFERRED",
    sqlite_busy_timeout_sec: float = 5.0,
) -> AsyncEngine:
    parsed = make_url(url)
    if parsed.get_backend_name() != "sqlite":
        return create_async_engine(url, pool_pre_ping=True)

    database = parsed.database
    if not database or database == ":memory:":
        raise ValueError(
            "SQLite must be file-based: an in-memory database is private to one connection"
        )
    # 建不了資料夾就讓之後的連線失敗，由呼叫端決定要不要 fail-closed
    with contextlib.suppress(OSError):
        Path(database).parent.mkdir(parents=True, exist_ok=True)

    engine = create_async_engine(url, connect_args={"timeout": sqlite_busy_timeout_sec})

    @event.listens_for(engine.sync_engine, "connect")
    def _on_connect(dbapi_connection: Any, _record: Any) -> None:
        dbapi_connection.isolation_level = None  # 交易改由下面的 begin 事件發出
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
        finally:
            cursor.close()

    @event.listens_for(engine.sync_engine, "begin")
    def _on_begin(conn: Any) -> None:
        mode = conn.get_execution_options().get(SQLITE_BEGIN_OPTION, sqlite_begin)
        if mode not in _ALLOWED_BEGIN_MODES:
            raise ValueError(f"unsupported SQLite BEGIN mode: {mode!r}")
        conn.exec_driver_sql(f"BEGIN {mode}")

    return engine


async def init_audit_schema(engine: AsyncEngine) -> None:
    """建立 audit_logs 並套用只能新增的觸發器（可重複執行）。"""
    async with engine.begin() as conn:
        await conn.run_sync(audit_metadata.create_all)
        for statement in append_only_ddl(engine.dialect.name):
            await conn.exec_driver_sql(statement)


async def init_ops_schema(engine: AsyncEngine) -> None:
    """建立 customers / orders（可重複執行）。"""
    async with engine.begin() as conn:
        await conn.run_sync(ops_metadata.create_all)


async def migrate(url: str, *, ops: bool = False, audit: bool = False) -> None:
    """用有建表權限的帳號（PostgreSQL 的 emcp_owner）套用 schema。伺服器帳號沒有這個權限。"""
    engine = create_engine(url, sqlite_begin="IMMEDIATE")
    try:
        if ops:
            await init_ops_schema(engine)
        if audit:
            await init_audit_schema(engine)
    finally:
        await engine.dispose()
