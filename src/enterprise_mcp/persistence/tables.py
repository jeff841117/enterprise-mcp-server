"""資料表定義（SQLAlchemy Core），SQLite 與 PostgreSQL 共用。

營運資料與稽核資料分屬兩個 MetaData、兩個連線字串（EMCP_OPS_DATABASE_URL /
EMCP_AUDIT_DATABASE_URL）：營運庫出事或被誤改，不會波及稽核庫。
CHECK 條件由 Enum 產生，避免 schema 與程式碼漂移。
"""

from __future__ import annotations

from enum import StrEnum

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    Numeric,
    String,
    Table,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB

from ..schemas.audit import AuditOutcome, AuditTarget
from ..schemas.operations import CustomerTier, OrderStatus


def _in(column: str, enum: type[StrEnum]) -> str:
    values = ", ".join(f"'{member.value}'" for member in enum)
    return f"{column} IN ({values})"


ops_metadata = MetaData()
audit_metadata = MetaData()

customers = Table(
    "customers",
    ops_metadata,
    Column("customer_id", String(16), primary_key=True),
    Column("name", String(200), nullable=False),
    Column("email", String(320), nullable=False, unique=True),
    Column("tier", String(16), nullable=False),
    Column("region", String(32), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint(_in("tier", CustomerTier), name="ck_customers_tier"),
)

orders = Table(
    "orders",
    ops_metadata,
    Column("order_id", String(16), primary_key=True),
    Column("customer_id", String(16), ForeignKey("customers.customer_id"), nullable=False),
    Column("status", String(16), nullable=False),
    Column("total_amount", Numeric(12, 2), nullable=False),
    Column("currency", String(3), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    CheckConstraint(_in("status", OrderStatus), name="ck_orders_status"),
    CheckConstraint("total_amount >= 0", name="ck_orders_amount_non_negative"),
    Index("ix_orders_customer_id", "customer_id"),
    Index("ix_orders_status", "status"),
)

audit_logs = Table(
    "audit_logs",
    audit_metadata,
    # SQLite 只有 INTEGER PRIMARY KEY 才會成為自動遞增的 rowid
    Column(
        "seq",
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    ),
    Column("audit_id", Uuid(as_uuid=True), nullable=False, unique=True),
    Column("timestamp_utc", DateTime(timezone=True), nullable=False),
    Column("request_id", String(64), nullable=False),
    Column("actor_id", String(128), nullable=False),
    Column("role", String(32), nullable=False),  # 聲稱的 role 原字串，可能不合法，所以不加 CHECK
    Column("tool_name", String(64), nullable=False),
    Column("target_source", String(32), nullable=False),
    Column("sanitized_payload", JSON().with_variant(JSONB(), "postgresql"), nullable=False),
    Column("outcome", String(8), nullable=False),
    Column("error_code", String(32), nullable=True),
    Column("latency_ms", Integer, nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("row_hash", String(64), nullable=False, unique=True),
    CheckConstraint(_in("outcome", AuditOutcome), name="ck_audit_outcome"),
    CheckConstraint(_in("target_source", AuditTarget), name="ck_audit_target_source"),
    CheckConstraint("latency_ms >= 0", name="ck_audit_latency_non_negative"),
    Index("ix_audit_actor_ts", "actor_id", "timestamp_utc"),
    Index("ix_audit_tool_ts", "tool_name", "timestamp_utc"),
    Index("ix_audit_outcome_ts", "outcome", "timestamp_utc"),
    sqlite_autoincrement=True,  # seq 永不重用
)
