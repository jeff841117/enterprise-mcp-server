from __future__ import annotations

from pathlib import Path

import pytest
from support import sqlite_url

from enterprise_mcp.config import Settings


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        ops_database_url=sqlite_url(tmp_path / "ops.db"),
        audit_database_url=sqlite_url(tmp_path / "audit.db"),
        audit_spool_path=tmp_path / "audit_spool.jsonl",
        audit_busy_timeout_sec=1.0,
        write_timeout_sec=1.0,
        source_timeout_sec=2.0,  # 正式預設值；需要快一點的測試自己 model_copy
        actors_file=None,
        ops_migration_url=None,
        audit_migration_url=None,
        seed_on_startup=True,
        # 明確設定，避免開發者 shell 裡的 EMCP_FAULT_* 滲進測試
        fault_issue_tracker="none",
        fault_knowledge_base="none",
        fault_operational_db="none",
    )
