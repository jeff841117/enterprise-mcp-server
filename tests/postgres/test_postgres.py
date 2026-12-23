"""真實 PostgreSQL 上的驗證：防竄改觸發器、最小權限、advisory lock、端到端。

需要 docker compose 起好的資料庫::

    docker compose up -d postgres
    $env:EMCP_TEST_POSTGRES = "localhost:55432"   # PowerShell
    pytest -m postgres

沒有設定 EMCP_TEST_POSTGRES 時整個檔案跳過。
"""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine
from support.harness import ADMIN, OPERATOR, PROBE_TITLE, VIEWER, body, running_server

from enterprise_mcp.config import Settings
from enterprise_mcp.persistence.db import create_engine, migrate
from enterprise_mcp.schemas import ErrorCode, OrderStatus, Role
from enterprise_mcp.schemas.audit import AuditOutcome, AuditTarget
from enterprise_mcp.security.audit import AuditEvent, AuditLogger, AuditUnavailableError
from enterprise_mcp.security.rbac import ROLE_PERMISSIONS

PG = os.environ.get("EMCP_TEST_POSTGRES")
pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(
        not PG, reason="set EMCP_TEST_POSTGRES=host:port (docker compose up -d postgres)"
    ),
]


def pg_url(user: str, database: str) -> str:
    return f"postgresql+asyncpg://{user}:{user}@{PG}/{database}"


AUDIT_OWNER = pg_url("emcp_owner", "emcp_audit")
AUDIT_APP = pg_url("emcp_app", "emcp_audit")
OPS_OWNER = pg_url("emcp_owner", "emcp_ops")
OPS_APP = pg_url("emcp_app", "emcp_ops")


def _event(i: int) -> AuditEvent:
    return AuditEvent(
        request_id=f"req-{i}",
        actor_id="u-operator-01",
        role="operator",
        tool_name="create_issue",
        target_source=AuditTarget.ISSUE_TRACKER,
        payload={"title": f"issue {i}", "price": 12.5},
        outcome=AuditOutcome.SUCCESS,
        error_code=None,
        latency_ms=i,
    )


async def _reset(owner_url: str, *tables: str) -> None:
    engine = create_engine(owner_url)
    try:
        async with engine.begin() as conn:
            for table in tables:
                # DROP 不受列層級觸發器限制；只有 owner 能做，伺服器帳號不是 owner
                await conn.exec_driver_sql(f"DROP TABLE IF EXISTS {table} CASCADE")
    finally:
        await engine.dispose()


@pytest.fixture
async def audit_schema():
    await _reset(AUDIT_OWNER, "audit_logs")
    await migrate(AUDIT_OWNER, audit=True)
    owner = create_engine(AUDIT_OWNER)
    yield owner
    await owner.dispose()


def _app_logger() -> AuditLogger:
    return AuditLogger(engine=create_engine(AUDIT_APP), manage_schema=False)


async def test_trigger_blocks_even_the_owner(audit_schema) -> None:
    logger = _app_logger()
    try:
        await logger.append(_event(1))
    finally:
        await logger.engine.dispose()

    for statement in (
        "UPDATE audit_logs SET outcome = 'DENIED'",
        "DELETE FROM audit_logs",
        "TRUNCATE audit_logs",
    ):
        with pytest.raises(DBAPIError, match="append-only"):
            async with audit_schema.begin() as conn:
                await conn.execute(text(statement))


async def test_app_role_cannot_mutate_or_remove_the_triggers(audit_schema) -> None:
    logger = _app_logger()
    try:
        await logger.append(_event(1))
        for statement, message in (
            ("UPDATE audit_logs SET outcome = 'DENIED'", "permission denied"),
            ("DELETE FROM audit_logs", "permission denied"),
            ("DROP TRIGGER audit_logs_no_mutation ON audit_logs", "must be owner"),
        ):
            with pytest.raises(DBAPIError, match=message):
                async with logger.engine.begin() as conn:
                    await conn.execute(text(statement))
    finally:
        await logger.engine.dispose()


async def test_advisory_lock_keeps_the_chain_across_two_processes(audit_schema) -> None:
    a, b = _app_logger(), _app_logger()  # 各自的 asyncio.Lock 與連線池，只能靠 advisory lock
    try:
        records = await asyncio.gather(*((a if i % 2 else b).append(_event(i)) for i in range(40)))
        assert len({r.seq for r in records}) == 40
        status = await a.verify_chain()
        assert (status.verified, status.checked_rows) == (True, 40)
    finally:
        await a.engine.dispose()
        await b.engine.dispose()


async def test_tampering_with_triggers_disabled_is_detected(audit_schema) -> None:
    logger = _app_logger()
    try:
        for i in range(5):
            await logger.append(_event(i))
        async with audit_schema.begin() as conn:
            await conn.exec_driver_sql(
                "ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_mutation"
            )
            await conn.exec_driver_sql("UPDATE audit_logs SET outcome = 'DENIED' WHERE seq = 3")
            await conn.exec_driver_sql(
                "ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_mutation"
            )
        status = await logger.verify_chain()
        assert (status.verified, status.first_broken_seq) == (False, 3)
    finally:
        await logger.engine.dispose()


async def test_end_to_end_on_postgres_with_least_privilege(settings: Settings) -> None:
    await _reset(AUDIT_OWNER, "audit_logs")
    await _reset(OPS_OWNER, "orders", "customers")
    pg_settings = settings.model_copy(
        update={
            "audit_database_url": AUDIT_APP,
            "audit_migration_url": AUDIT_OWNER,
            "ops_database_url": OPS_APP,
            "ops_migration_url": OPS_OWNER,
        }
    )
    async with running_server(pg_settings) as h:
        denied = await h.call("create_issue", title="PG probe", **VIEWER)
        allowed = await h.call("create_issue", title="PG probe", **OPERATOR)
        assert body(denied)["error"]["code"] == "PERMISSION_DENIED"
        assert allowed.is_error is False

        records = (await h.audit.query()).records
        assert [(r.outcome, r.error_code) for r in records] == [
            (AuditOutcome.DENIED, ErrorCode.PERMISSION_DENIED),
            (AuditOutcome.SUCCESS, None),
        ]
        assert all(r.timestamp_utc.tzinfo is not None for r in records)
        searched = body(await h.call("search_enterprise_context", query="Northwind", **ADMIN))
        assert searched["status"] == "ok"
        [customer] = [r for r in searched["results"] if r["source_ref"] == "CUST-1001"]
        assert customer["attributes"]["email_masked"] is False
        assert (await h.audit.verify_chain()).verified  # TIMESTAMPTZ / UUID / JSONB 來回一致

        db = h.app.adapters.operational_db
        found = await db.search("northwind", limit=5, permissions=ROLE_PERMISSIONS[Role.VIEWER])
        assert found[0].source_ref == "CUST-1001"  # PostgreSQL 的 LIKE 分大小寫，靠 lower() 對齊
        order, previous = await db.update_order_status(
            order_id="ORD-1002", new_status=OrderStatus.DELIVERED
        )
        assert (order.status, previous) == (OrderStatus.DELIVERED, OrderStatus.SHIPPED)
        assert order.updated_at <= datetime.now(UTC)


# ---------- ping()：讀得到不代表寫得進去 ----------


@pytest.mark.parametrize(
    ("revoke", "grant"),
    [
        ("REVOKE INSERT ON audit_logs FROM emcp_app", "GRANT INSERT ON audit_logs TO emcp_app"),
        (
            "REVOKE USAGE ON SEQUENCE audit_logs_seq_seq FROM emcp_app",
            "GRANT USAGE ON SEQUENCE audit_logs_seq_seq TO emcp_app",
        ),
    ],
    ids=["no-insert", "no-sequence-usage"],
)
async def test_ping_detects_missing_write_privileges(audit_schema, revoke: str, grant: str) -> None:
    logger = _app_logger()
    try:
        await logger.ping()
        async with audit_schema.begin() as conn:
            await conn.exec_driver_sql(revoke)
        assert (await logger.query()).records == []  # 讀取照常
        with pytest.raises(AuditUnavailableError):
            await logger.append(_event(1))  # 確認這個情境真的寫不進去
        with pytest.raises(AuditUnavailableError):
            await logger.ping()

        async with audit_schema.begin() as conn:
            await conn.exec_driver_sql(grant)
        await logger.ping()
    finally:
        async with audit_schema.begin() as conn:  # 中途失敗也要還原，不影響之後使用這個資料庫的人
            await conn.exec_driver_sql(grant)
        await logger.engine.dispose()


async def test_ping_detects_a_read_only_database(audit_schema) -> None:
    engine = create_async_engine(
        AUDIT_APP, connect_args={"server_settings": {"default_transaction_read_only": "on"}}
    )
    logger = AuditLogger(engine=engine, manage_schema=False)
    try:
        assert (await logger.query()).records == []
        with pytest.raises(AuditUnavailableError):
            await logger.ping()
    finally:
        await engine.dispose()


async def test_ping_leaves_no_row_and_no_sequence_gap(audit_schema) -> None:
    logger = _app_logger()
    try:
        await asyncio.gather(*(logger.ping() for _ in range(10)))
        record = await logger.append(_event(1))
        assert record.seq == 1  # 序列不隨交易回復，試寫不能消耗它
        async with audit_schema.connect() as conn:
            assert await conn.scalar(text("SELECT count(*) FROM audit_logs")) == 1
    finally:
        await logger.engine.dispose()


async def test_write_tool_is_rejected_when_the_app_role_cannot_insert(settings: Settings) -> None:
    await _reset(AUDIT_OWNER, "audit_logs")
    await _reset(OPS_OWNER, "orders", "customers")
    pg_settings = settings.model_copy(
        update={
            "audit_database_url": AUDIT_APP,
            "audit_migration_url": AUDIT_OWNER,
            "ops_database_url": OPS_APP,
            "ops_migration_url": OPS_OWNER,
        }
    )
    owner = create_engine(AUDIT_OWNER)
    try:
        async with running_server(pg_settings) as h:
            before = await h.business_state()
            async with owner.begin() as conn:
                await conn.exec_driver_sql("REVOKE INSERT ON audit_logs FROM emcp_app")
            result = await h.call("create_issue", title=PROBE_TITLE, **OPERATOR)
            assert body(result)["error"]["code"] == "AUDIT_UNAVAILABLE"
            assert await h.business_state() == before  # 沒有留痕的能力，就什麼都不能執行
    finally:
        async with owner.begin() as conn:  # 還原，不影響之後使用這個資料庫的人
            await conn.exec_driver_sql("GRANT INSERT ON audit_logs TO emcp_app")
        await owner.dispose()
