"""依賴組裝：每次伺服器啟動建立一次，關閉時釋放。

降級原則：任何一個資料庫在啟動時連不上，都不讓伺服器起不來。
- 稽核庫壞掉：讀取照常，寫入工具 fail-closed（AUDIT_UNAVAILABLE）。
- 營運庫壞掉：Operational DB 這個來源回 UNAVAILABLE，另外兩個來源照常；之後每次呼叫會重試初始化。
名冊或故障注入設定寫錯則是設定錯誤，直接讓啟動失敗。
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

from .adapters.base import AdapterError, SourceAdapter
from .adapters.faults import FaultInjector
from .adapters.issue_tracker import FakeIssueTrackerClient, IssueTrackerAdapter
from .adapters.knowledge_base import FakeKnowledgeBaseClient, KnowledgeBaseAdapter
from .adapters.operational_db import OperationalDbAdapter
from .config import Settings
from .persistence.db import create_engine, migrate
from .schemas.common import SourceName
from .security.audit import AuditLogger, AuditUnavailableError
from .security.identity import ActorDirectory
from .security.interceptor import SecurityServices
from .seed import load_seed

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class SourceAdapters:
    issue_tracker: IssueTrackerAdapter
    knowledge_base: KnowledgeBaseAdapter
    operational_db: OperationalDbAdapter

    def by_name(self) -> dict[SourceName, SourceAdapter]:
        return {
            SourceName.ISSUE_TRACKER: self.issue_tracker,
            SourceName.KNOWLEDGE_BASE: self.knowledge_base,
            SourceName.OPERATIONAL_DB: self.operational_db,
        }


@dataclass(frozen=True, slots=True)
class AppContainer:
    settings: Settings
    security: SecurityServices
    faults: FaultInjector
    adapters: SourceAdapters


async def _migrate_if_configured(settings: Settings) -> None:
    for url, kind in ((settings.ops_migration_url, "ops"), (settings.audit_migration_url, "audit")):
        if url is None:
            continue
        try:
            await migrate(url, ops=kind == "ops", audit=kind == "audit")
        except Exception:
            logger.critical("schema migration for the %s database failed", kind, exc_info=True)


@asynccontextmanager
async def open_container(settings: Settings) -> AsyncIterator[AppContainer]:
    actors = ActorDirectory.load(settings.actors_file)
    faults = FaultInjector.from_strings(settings.fault_specs())
    await _migrate_if_configured(settings)

    audit_engine = create_engine(
        settings.audit_database_url,
        sqlite_begin="IMMEDIATE",
        sqlite_busy_timeout_sec=settings.audit_busy_timeout_sec,
    )
    ops_engine = create_engine(settings.ops_database_url)
    try:
        audit = AuditLogger(
            engine=audit_engine,
            spool_path=settings.audit_spool_path,
            manage_schema=settings.audit_migration_url is None,
        )
        try:
            await audit.initialize()
        except AuditUnavailableError:
            logger.critical("audit store unavailable at startup; write tools will be rejected")

        issues = load_seed("issues")
        adapters = SourceAdapters(
            issue_tracker=IssueTrackerAdapter(
                FakeIssueTrackerClient(issues["issues"], projects=issues["projects"], faults=faults)
            ),
            knowledge_base=KnowledgeBaseAdapter(
                FakeKnowledgeBaseClient(load_seed("kb_pages")["pages"], faults=faults)
            ),
            operational_db=OperationalDbAdapter(
                ops_engine,
                faults=faults,
                manage_schema=settings.ops_migration_url is None,
                seed=load_seed("operational") if settings.seed_on_startup else None,
            ),
        )
        try:
            await adapters.operational_db.initialize()
        except AdapterError:
            logger.error("operational DB unavailable at startup; it will report UNAVAILABLE")

        yield AppContainer(
            settings=settings,
            security=SecurityServices(
                actors=actors, audit=audit, write_timeout_sec=settings.write_timeout_sec
            ),
            faults=faults,
            adapters=adapters,
        )
    finally:
        await ops_engine.dispose()
        await audit_engine.dispose()
