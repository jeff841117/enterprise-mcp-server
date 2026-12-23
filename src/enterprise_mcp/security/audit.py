"""持久化稽核紀錄：只能新增、雜湊鏈、可驗證、壞掉時不吞紀錄。

雜湊鏈的併發安全（「讀最後一筆 row_hash → 算新雜湊 → INSERT」必須是原子的）：
1. 同一程序：``asyncio.Lock`` 讓 append 一次只跑一個。
2. 跨程序：同一個資料庫交易內完成三步，而且交易一開始就拿寫鎖——
   SQLite 用 ``BEGIN IMMEDIATE``（見 persistence/db.py），PostgreSQL 用 ``pg_advisory_xact_lock``。
   第二層讓多個伺服器程序共用同一個稽核庫時也不會分岔。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from secrets import randbelow
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import insert, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from ..persistence.db import SQLITE_BEGIN_OPTION, init_audit_schema
from ..persistence.tables import audit_logs
from ..schemas.audit import (
    GENESIS_HASH,
    HASHED_FIELDS,
    AuditChainStatus,
    AuditOutcome,
    AuditRecord,
    AuditTarget,
)
from ..schemas.common import ErrorCode
from .sanitizer import sanitize_payload

logger = logging.getLogger(__name__)

# pg_advisory_xact_lock 的鍵："EMCP" 的 ASCII
POSTGRES_CHAIN_LOCK_KEY = 0x454D4350

_STORE_ERRORS = (SQLAlchemyError, OSError)


class AuditUnavailableError(RuntimeError):
    """稽核庫無法寫入。寫入工具遇到它必須 fail-closed。"""


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """攔截器交給 AuditLogger 的內容；payload 是原始參數，遮罩在 AuditLogger 內做。"""

    request_id: str
    actor_id: str
    role: str
    tool_name: str
    target_source: AuditTarget
    payload: Mapping[str, Any]
    outcome: AuditOutcome
    error_code: ErrorCode | None
    latency_ms: int


@dataclass(frozen=True, slots=True)
class AuditPage:
    records: list[AuditRecord]
    next_cursor: int | None


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _as_utc(value: datetime) -> datetime:
    # SQLite 的 DATETIME 不存時區，讀回來是 naive；寫入時一律是 UTC
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _iso_utc(value: datetime) -> str:
    return _as_utc(value).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical_fields(row: Mapping[str, Any]) -> dict[str, Any]:
    """把一筆紀錄（寫入前的值或從資料庫讀回的 row）正規化成雜湊用的欄位。"""
    error_code = row["error_code"]
    return {
        "audit_id": str(row["audit_id"]),
        "timestamp_utc": _iso_utc(row["timestamp_utc"]),
        "request_id": str(row["request_id"]),
        "actor_id": str(row["actor_id"]),
        "role": str(row["role"]),
        "tool_name": str(row["tool_name"]),
        "target_source": str(row["target_source"]),
        "sanitized_payload": row["sanitized_payload"],
        "outcome": str(row["outcome"]),
        "error_code": None if error_code is None else str(error_code),
        "latency_ms": int(row["latency_ms"]),
    }


def compute_row_hash(prev_hash: str, canonical: Mapping[str, Any]) -> str:
    if set(canonical) != set(HASHED_FIELDS):
        raise ValueError("canonical fields do not match HASHED_FIELDS")
    body = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256((prev_hash + body).encode("utf-8")).hexdigest()


def _probe_row() -> dict[str, Any]:
    """``ping()`` 試寫用的一列，一定會被回復。

    ``seq`` 自己給負數、不向資料庫取號：PostgreSQL 的序列不隨交易回復，每次試寫都取號
    會讓稽核紀錄出現缺號，看起來像被刪過。隨機值讓同時進行的試寫不會在唯一索引上互等。
    """
    probe_id = uuid4()
    return {
        "seq": -1 - randbelow(2**62),
        "audit_id": probe_id,
        "timestamp_utc": _utc_now(),
        "request_id": "ping",
        "actor_id": "ping",
        "role": "ping",
        "tool_name": "ping",
        "target_source": AuditTarget.AUDIT_LOG.value,
        "sanitized_payload": {},
        "outcome": AuditOutcome.SUCCESS.value,
        "error_code": None,
        "latency_ms": 0,
        "prev_hash": GENESIS_HASH,
        "row_hash": hashlib.sha256(probe_id.bytes).hexdigest(),
    }


def _row_to_record(row: Mapping[str, Any]) -> AuditRecord:
    return AuditRecord(
        seq=row["seq"],
        audit_id=UUID(str(row["audit_id"])),  # asyncpg 有自己的 UUID 型別
        timestamp_utc=_as_utc(row["timestamp_utc"]),
        request_id=row["request_id"],
        actor_id=row["actor_id"],
        role=row["role"],
        tool_name=row["tool_name"],
        target_source=AuditTarget(row["target_source"]),
        sanitized_payload=row["sanitized_payload"],
        outcome=AuditOutcome(row["outcome"]),
        error_code=None if row["error_code"] is None else ErrorCode(row["error_code"]),
        latency_ms=row["latency_ms"],
        prev_hash=row["prev_hash"],
        row_hash=row["row_hash"],
    )


@dataclass
class AuditLogger:
    """應用層只提供 append / query / verify_chain，沒有任何修改或刪除的方法。"""

    engine: AsyncEngine
    spool_path: Path | None = None
    clock: Callable[[], datetime] = _utc_now
    # False：schema 由 owner 帳號另外建立（PostgreSQL），這裡只確認資料表存在
    manage_schema: bool = True
    _append_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _init_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    _schema_ready: bool = field(default=False, init=False, repr=False)

    # ---------- 生命週期與健康檢查 ----------

    async def initialize(self) -> None:
        """建表與觸發器（可重複執行）。失敗時丟 AuditUnavailableError。"""
        if self._schema_ready:
            return
        async with self._init_lock:
            if self._schema_ready:
                return
            try:
                if self.manage_schema:
                    await init_audit_schema(self.engine)
                else:
                    conn = await self._read_connection()
                    try:
                        await conn.execute(select(audit_logs.c.seq).limit(1))
                    finally:
                        await conn.close()
            except _STORE_ERRORS as exc:
                raise AuditUnavailableError(
                    f"audit store cannot be initialised ({type(exc).__name__})"
                ) from exc
            self._schema_ready = True

    async def ping(self) -> None:
        """確認稽核庫此刻「寫得進去」：真的 INSERT 一列再回復，不留下資料也不消耗流水號。

        只查詢是不夠的：唯讀的資料庫、沒有 INSERT 權限的帳號，SELECT 都會成功。
        SQLite 的交易以 BEGIN IMMEDIATE 開始，所以也確認了拿得到寫鎖。
        """
        await self.initialize()
        try:
            async with self.engine.connect() as conn:  # 沒有 commit：離開時一定回復
                if conn.dialect.name == "postgresql":
                    await self._require_sequence_privilege(conn)
                await conn.execute(insert(audit_logs).values(**_probe_row()))
                await conn.rollback()
        except _STORE_ERRORS as exc:
            raise AuditUnavailableError(
                f"audit store is not writable ({type(exc).__name__})"
            ) from exc

    @staticmethod
    async def _require_sequence_privilege(conn: AsyncConnection) -> None:
        """試寫自己給 ``seq``，測不到「能不能取號」，所以另外確認序列的權限。"""
        allowed = await conn.scalar(
            text(
                "SELECT has_sequence_privilege("
                "pg_get_serial_sequence('audit_logs', 'seq'), 'USAGE, UPDATE')"
            )
        )
        if not allowed:
            raise AuditUnavailableError("audit store is not writable (no sequence privilege)")

    # ---------- 寫入 ----------

    async def append(self, event: AuditEvent) -> AuditRecord:
        await self.initialize()
        values: dict[str, Any] = {
            "audit_id": uuid4(),
            "timestamp_utc": _as_utc(self.clock()),
            "request_id": event.request_id[:64],
            "actor_id": event.actor_id[:128],
            "role": event.role[:32],
            "tool_name": event.tool_name[:64],
            "target_source": event.target_source.value,
            "sanitized_payload": sanitize_payload(event.payload),
            "outcome": event.outcome.value,
            "error_code": None if event.error_code is None else event.error_code.value,
            "latency_ms": max(0, int(event.latency_ms)),
        }
        canonical = canonical_fields(values)

        async with self._append_lock:
            try:
                async with self.engine.begin() as conn:
                    await self._lock_chain(conn)
                    prev_hash = await conn.scalar(
                        select(audit_logs.c.row_hash).order_by(audit_logs.c.seq.desc()).limit(1)
                    )
                    prev_hash = prev_hash or GENESIS_HASH
                    row_hash = compute_row_hash(prev_hash, canonical)
                    seq = await conn.scalar(
                        insert(audit_logs)
                        .values(**values, prev_hash=prev_hash, row_hash=row_hash)
                        .returning(audit_logs.c.seq)
                    )
            except _STORE_ERRORS as exc:
                raise AuditUnavailableError(
                    f"audit store write failed ({type(exc).__name__})"
                ) from exc

        return _row_to_record({**values, "seq": seq, "prev_hash": prev_hash, "row_hash": row_hash})

    async def append_or_spool(self, event: AuditEvent) -> AuditRecord | None:
        """寫入稽核；失敗時寫到本地 spool 檔並發 CRITICAL log。永遠不丟例外。"""
        try:
            return await self.append(event)
        except Exception as exc:  # 稽核失敗不能讓工具呼叫崩潰，但一定要留下痕跡
            await self._spool(event, exc)
            return None

    @staticmethod
    async def _lock_chain(conn: AsyncConnection) -> None:
        if conn.dialect.name == "postgresql":
            await conn.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": POSTGRES_CHAIN_LOCK_KEY}
            )
        # SQLite：engine 以 BEGIN IMMEDIATE 開交易，此時已持有寫鎖

    async def _spool(self, event: AuditEvent, exc: BaseException) -> None:
        line = json.dumps(
            {
                "spooled_at": _iso_utc(_utc_now()),
                "store_error": type(exc).__name__,
                "request_id": event.request_id,
                "actor_id": event.actor_id[:128],
                "role": event.role[:32],
                "tool_name": event.tool_name[:64],
                "target_source": event.target_source.value,
                "sanitized_payload": sanitize_payload(event.payload),
                "outcome": event.outcome.value,
                "error_code": None if event.error_code is None else event.error_code.value,
                "latency_ms": event.latency_ms,
            },
            ensure_ascii=True,
        )
        logger.critical(
            "audit store unavailable; record spooled (request_id=%s, tool=%s, outcome=%s)",
            event.request_id,
            event.tool_name,
            event.outcome.value,
        )
        if self.spool_path is None:
            logger.critical("no audit spool configured; record: %s", line)
            return
        try:
            await asyncio.to_thread(_append_line, self.spool_path, line)
        except OSError:
            logger.critical("audit spool write failed; record: %s", line)

    # ---------- 讀取 ----------

    async def _read_connection(self) -> Any:
        conn = await self.engine.connect()
        return await conn.execution_options(**{SQLITE_BEGIN_OPTION: "DEFERRED"})

    async def query(
        self,
        *,
        actor_id: str | None = None,
        tool_name: str | None = None,
        outcome: AuditOutcome | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        after_seq: int | None = None,
        limit: int = 50,
    ) -> AuditPage:
        await self.initialize()
        stmt = select(audit_logs)
        if actor_id is not None:
            stmt = stmt.where(audit_logs.c.actor_id == actor_id)
        if tool_name is not None:
            stmt = stmt.where(audit_logs.c.tool_name == tool_name)
        if outcome is not None:
            stmt = stmt.where(audit_logs.c.outcome == outcome.value)
        if since is not None:
            stmt = stmt.where(audit_logs.c.timestamp_utc >= _as_utc(since))
        if until is not None:
            stmt = stmt.where(audit_logs.c.timestamp_utc < _as_utc(until))
        if after_seq is not None:
            stmt = stmt.where(audit_logs.c.seq > after_seq)
        stmt = stmt.order_by(audit_logs.c.seq).limit(limit + 1)

        try:
            conn = await self._read_connection()
            try:
                rows = (await conn.execute(stmt)).mappings().all()
            finally:
                await conn.close()
        except _STORE_ERRORS as exc:
            raise AuditUnavailableError(f"audit store read failed ({type(exc).__name__})") from exc

        records = [_row_to_record(row) for row in rows[:limit]]
        next_cursor = records[-1].seq if len(rows) > limit and records else None
        return AuditPage(records=records, next_cursor=next_cursor)

    async def verify_chain(self, *, batch_size: int = 500) -> AuditChainStatus:
        """從第一筆走到最後一筆，檢查每筆的 prev_hash 銜接與 row_hash 重算結果。"""
        await self.initialize()
        expected_prev = GENESIS_HASH
        checked = 0
        last_seq = 0
        try:
            conn = await self._read_connection()
            try:
                while True:
                    rows = (
                        (
                            await conn.execute(
                                select(audit_logs)
                                .where(audit_logs.c.seq > last_seq)
                                .order_by(audit_logs.c.seq)
                                .limit(batch_size)
                            )
                        )
                        .mappings()
                        .all()
                    )
                    if not rows:
                        break
                    for row in rows:
                        recomputed = compute_row_hash(row["prev_hash"], canonical_fields(row))
                        if row["prev_hash"] != expected_prev or recomputed != row["row_hash"]:
                            return AuditChainStatus(
                                verified=False, checked_rows=checked, first_broken_seq=row["seq"]
                            )
                        expected_prev = row["row_hash"]
                        checked += 1
                        last_seq = row["seq"]
            finally:
                await conn.close()
        except _STORE_ERRORS as exc:
            raise AuditUnavailableError(f"audit store read failed ({type(exc).__name__})") from exc
        return AuditChainStatus(verified=True, checked_rows=checked, first_broken_seq=None)


def _append_line(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
