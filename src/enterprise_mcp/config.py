"""執行設定：全部來自環境變數（前綴 EMCP_）或 .env，測試直接傳參數。"""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .adapters.faults import FaultSpec
from .schemas.common import SourceName


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="EMCP_", env_file=".env", extra="ignore")

    # 伺服器執行時用的連線（PostgreSQL 上是只有最小權限的 emcp_app）
    ops_database_url: str = "sqlite+aiosqlite:///./data/ops.db"
    audit_database_url: str = "sqlite+aiosqlite:///./data/audit.db"
    # 有建表權限的連線（PostgreSQL 的 emcp_owner）。設定了就由它建表，執行時的連線不碰 schema
    ops_migration_url: str | None = None
    audit_migration_url: str | None = None
    seed_on_startup: bool = True

    # SQLite 拿寫鎖最多等多久；稽核庫被鎖住超過這個時間就視為不可用（寫入 fail-closed）
    audit_busy_timeout_sec: float = Field(default=5.0, gt=0, le=60)
    audit_spool_path: Path = Path("./data/audit_spool.jsonl")
    # search_enterprise_context 對每個來源各自的時限；整體回應時間 ≈ 這個值，不會等慢的來源
    source_timeout_sec: float = Field(default=2.0, gt=0, le=30)
    write_timeout_sec: float = Field(default=5.0, gt=0, le=120)
    actors_file: Path | None = Field(default=None, description="None → 內建 seed/actors.json")

    # 故障注入，格式見 adapters/faults.py，例如 "rate_limit:retry_after=30"、"timeout:delay=10"
    fault_issue_tracker: str = "none"
    fault_knowledge_base: str = "none"
    fault_operational_db: str = "none"

    log_level: str = "INFO"

    @field_validator("fault_issue_tracker", "fault_knowledge_base", "fault_operational_db")
    @classmethod
    def _valid_fault(cls, value: str) -> str:
        FaultSpec.parse(value)  # 格式錯就讓啟動失敗，而不是默默不注入
        return value

    def fault_specs(self) -> dict[SourceName, str]:
        return {
            SourceName.ISSUE_TRACKER: self.fault_issue_tracker,
            SourceName.KNOWLEDGE_BASE: self.fault_knowledge_base,
            SourceName.OPERATIONAL_DB: self.fault_operational_db,
        }
