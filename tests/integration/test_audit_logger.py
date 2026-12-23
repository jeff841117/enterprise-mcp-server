"""AuditLogger：雜湊鏈、併發、竄改偵測、只能新增、不可用時的行為。"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError
from support import sqlite_url

from enterprise_mcp.persistence.db import create_engine
from enterprise_mcp.schemas import ErrorCode
from enterprise_mcp.schemas.audit import GENESIS_HASH, HASHED_FIELDS, AuditOutcome, AuditTarget
from enterprise_mcp.security.audit import (
    AuditEvent,
    AuditLogger,
    AuditUnavailableError,
    canonical_fields,
)


def _event(i: int = 0, **overrides) -> AuditEvent:
    fields = {
        "request_id": f"req-{i}",
        "actor_id": "u-operator-01",
        "role": "operator",
        "tool_name": "create_issue",
        "target_source": AuditTarget.ISSUE_TRACKER,
        "payload": {"title": f"issue {i}", "api_key": "redaction-probe-value"},
        "outcome": AuditOutcome.SUCCESS,
        "error_code": None,
        "latency_ms": i,
    }
    return AuditEvent(**{**fields, **overrides})


def _logger(db: Path, *, busy_timeout: float = 5.0, spool: Path | None = None) -> AuditLogger:
    engine = create_engine(
        sqlite_url(db), sqlite_begin="IMMEDIATE", sqlite_busy_timeout_sec=busy_timeout
    )
    return AuditLogger(engine=engine, spool_path=spool)


@pytest.fixture
async def audit(tmp_path: Path):
    logger = _logger(tmp_path / "audit.db")
    await logger.initialize()
    yield logger
    await logger.engine.dispose()


@contextmanager
def _raw(db: Path) -> Iterator[sqlite3.Connection]:
    """模擬「有人繞過應用程式直接連資料庫」。"""
    conn = sqlite3.connect(db, isolation_level=None)
    try:
        yield conn
    finally:
        conn.close()


async def test_append_builds_a_linked_chain_and_sanitizes(audit: AuditLogger) -> None:
    first = await audit.append(_event(1))
    second = await audit.append(
        _event(2, outcome=AuditOutcome.DENIED, error_code=ErrorCode.PERMISSION_DENIED)
    )

    assert (first.seq, second.seq) == (1, 2)
    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.row_hash
    assert first.sanitized_payload == {"title": "issue 1", "api_key": "[REDACTED]"}

    page = await audit.query()
    assert [r.row_hash for r in page.records] == [first.row_hash, second.row_hash]
    assert page.records[1].error_code is ErrorCode.PERMISSION_DENIED
    assert (await audit.verify_chain()).verified


def test_canonical_fields_cover_exactly_the_hashed_fields() -> None:
    from datetime import UTC, datetime
    from uuid import uuid4

    row = {name: "x" for name in HASHED_FIELDS} | {
        "audit_id": uuid4(),
        "timestamp_utc": datetime.now(UTC),
        "latency_ms": 1,
        "error_code": None,
    }
    assert set(canonical_fields(row)) == set(HASHED_FIELDS)


async def test_concurrent_appends_in_one_process_keep_the_chain(audit: AuditLogger) -> None:
    records = await asyncio.gather(*(audit.append(_event(i)) for i in range(25)))

    assert sorted(r.seq for r in records) == list(range(1, 26))
    by_seq = sorted(records, key=lambda r: r.seq)
    assert by_seq[0].prev_hash == GENESIS_HASH
    assert all(b.prev_hash == a.row_hash for a, b in zip(by_seq, by_seq[1:], strict=False))
    status = await audit.verify_chain()
    assert (status.verified, status.checked_rows) == (True, 25)


async def test_two_processes_sharing_one_audit_db_keep_the_chain(tmp_path: Path) -> None:
    """兩個 AuditLogger 各有自己的 asyncio.Lock 與連線池，模擬兩個伺服器程序。

    此時 asyncio.Lock 幫不上忙，只能靠 BEGIN IMMEDIATE 在資料庫層串行。
    """
    db = tmp_path / "shared.db"
    a, b = _logger(db), _logger(db)
    try:
        await a.initialize()
        await b.initialize()
        await asyncio.gather(*((a if i % 2 else b).append(_event(i)) for i in range(30)))
        status = await a.verify_chain()
        assert (status.verified, status.checked_rows) == (True, 30)
    finally:
        await a.engine.dispose()
        await b.engine.dispose()


async def test_append_only_triggers_block_update_and_delete(audit: AuditLogger) -> None:
    await audit.append(_event(1))
    for statement in ("UPDATE audit_logs SET outcome = 'SUCCESS'", "DELETE FROM audit_logs"):
        with pytest.raises(DatabaseError, match="append-only"):
            async with audit.engine.begin() as conn:
                await conn.execute(text(statement))
    assert len((await audit.query()).records) == 1


async def test_tampering_after_dropping_triggers_is_detected(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    audit = _logger(db)
    try:
        for i in range(5):
            await audit.append(_event(i))
        with _raw(db) as raw:
            raw.execute("DROP TRIGGER audit_logs_no_update")
            raw.execute("UPDATE audit_logs SET outcome = 'DENIED' WHERE seq = 3")
        status = await audit.verify_chain()
        assert (status.verified, status.first_broken_seq, status.checked_rows) == (False, 3, 2)
    finally:
        await audit.engine.dispose()


async def test_deleting_a_middle_row_is_detected(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    audit = _logger(db)
    try:
        for i in range(5):
            await audit.append(_event(i))
        with _raw(db) as raw:
            raw.execute("DROP TRIGGER audit_logs_no_delete")
            raw.execute("DELETE FROM audit_logs WHERE seq = 2")
        status = await audit.verify_chain()
        assert (status.verified, status.first_broken_seq) == (False, 3)  # 第 3 筆接不上第 1 筆
    finally:
        await audit.engine.dispose()


async def test_query_filters_and_paginates(audit: AuditLogger) -> None:
    for i in range(5):
        await audit.append(_event(i, actor_id="u-viewer-01" if i % 2 else "u-operator-01"))

    page = await audit.query(actor_id="u-operator-01", limit=2)
    assert [r.seq for r in page.records] == [1, 3]
    assert page.next_cursor == 3
    rest = await audit.query(actor_id="u-operator-01", after_seq=page.next_cursor, limit=2)
    assert ([r.seq for r in rest.records], rest.next_cursor) == ([5], None)


async def test_unopenable_store_raises_and_spools(tmp_path: Path) -> None:
    # 資料庫路徑是一個資料夾：真實的「打不開」錯誤，不靠 mock
    spool = tmp_path / "spool.jsonl"
    broken = _logger(tmp_path, spool=spool)
    try:
        with pytest.raises(AuditUnavailableError):
            await broken.ping()
        assert await broken.append_or_spool(_event(7)) is None
        lines = spool.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        spooled = json.loads(lines[0])
        assert spooled["request_id"] == "req-7"
        assert spooled["sanitized_payload"]["api_key"] == "[REDACTED]"
        assert "redaction-probe-value" not in lines[0]
    finally:
        await broken.engine.dispose()


async def test_locked_store_is_reported_unavailable(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    audit = _logger(db, busy_timeout=0.2)
    try:
        await audit.initialize()
        with _raw(db) as raw:
            raw.execute("BEGIN IMMEDIATE")  # 另一個程序握住寫鎖不放
            with pytest.raises(AuditUnavailableError):
                await audit.ping()
            with pytest.raises(AuditUnavailableError):
                await audit.append(_event(1))
            raw.execute("ROLLBACK")
        await audit.ping()  # 鎖釋放後恢復
    finally:
        await audit.engine.dispose()


async def test_ping_detects_a_store_that_can_be_read_but_not_written(audit: AuditLogger) -> None:
    """查得到資料不代表寫得進去：用觸發器擋下 INSERT，SELECT 與寫鎖都還正常。"""
    async with audit.engine.begin() as conn:
        await conn.exec_driver_sql(
            "CREATE TRIGGER reject_insert BEFORE INSERT ON audit_logs "
            "BEGIN SELECT RAISE(ABORT, 'rejected'); END"
        )
    with pytest.raises(AuditUnavailableError):
        await audit.ping()

    async with audit.engine.begin() as conn:
        await conn.exec_driver_sql("DROP TRIGGER reject_insert")
    await audit.ping()


async def test_ping_leaves_no_trace(audit: AuditLogger) -> None:
    await audit.append(_event(1))
    for _ in range(3):
        await audit.ping()
    second = await audit.append(_event(2))

    assert second.seq == 2  # 試寫不佔用流水號，稽核紀錄不會出現像被刪過的缺號
    assert [r.request_id for r in (await audit.query()).records] == ["req-1", "req-2"]
    status = await audit.verify_chain()
    assert (status.verified, status.checked_rows) == (True, 2)


async def test_pings_interleaved_with_appends_keep_the_chain(audit: AuditLogger) -> None:
    await asyncio.gather(*(audit.append(_event(i)) if i % 2 else audit.ping() for i in range(20)))
    status = await audit.verify_chain()
    assert (status.verified, status.checked_rows) == (True, 10)
