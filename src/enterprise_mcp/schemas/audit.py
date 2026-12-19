"""稽核紀錄的 schema 與雜湊鏈契約。"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import AwareDatetime, Field, JsonValue

from .common import ErrorCode, StrictModel, ToolResponseBase


class AuditOutcome(StrEnum):
    SUCCESS = "SUCCESS"
    DENIED = "DENIED"
    FAILED = "FAILED"


class AuditTarget(StrEnum):
    ISSUE_TRACKER = "issue_tracker"
    KNOWLEDGE_BASE = "knowledge_base"
    OPERATIONAL_DB = "operational_db"
    AUDIT_LOG = "audit_log"
    MULTI = "multi"  # search_enterprise_context 一次碰多個來源
    UNKNOWN = "unknown"  # 呼叫了沒有登記政策的工具


Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]

GENESIS_HASH = "0" * 64

# row_hash = sha256(prev_hash + canonical_json({欄位: 值 for 欄位 in HASHED_FIELDS}))
# canonical_json = json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)
# timestamp_utc 一律正規化成 "YYYY-MM-DDTHH:MM:SS.ffffffZ"（SQLite 讀回來是 naive，視為 UTC）。
# seq 由資料庫產生，不納入雜湊；鏈的順序以 seq 遞增為準。
HASHED_FIELDS: tuple[str, ...] = (
    "audit_id",
    "timestamp_utc",
    "request_id",
    "actor_id",
    "role",
    "tool_name",
    "target_source",
    "sanitized_payload",
    "outcome",
    "error_code",
    "latency_ms",
)


class AuditRecord(StrictModel):
    seq: int = Field(ge=1)
    audit_id: UUID
    timestamp_utc: AwareDatetime
    request_id: str
    actor_id: str = Field(max_length=128, description="原樣記錄（截斷），包含不在名冊的 actor")
    role: str = Field(max_length=32, description="呼叫者聲稱的 role 原字串，包含不合法的值")
    tool_name: str = Field(max_length=64)
    target_source: AuditTarget
    sanitized_payload: dict[str, JsonValue]
    outcome: AuditOutcome
    error_code: ErrorCode | None = None
    latency_ms: int = Field(ge=0)
    prev_hash: Sha256Hex
    row_hash: Sha256Hex


class AuditChainStatus(StrictModel):
    verified: bool
    checked_rows: int = Field(ge=0)
    first_broken_seq: int | None = None


class GetAuditLogsResponse(ToolResponseBase):
    records: list[AuditRecord] = Field(default_factory=list)
    next_cursor: int | None = Field(default=None, description="下一頁從這個 seq 之後開始")
    chain: AuditChainStatus | None = Field(default=None, description="verify_chain=true 時才有")
