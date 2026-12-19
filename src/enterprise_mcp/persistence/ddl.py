"""audit_logs 的「只能新增」保護：資料庫層的觸發器，依方言產生。

三層防護（後兩層在 Stage 2 實作）：
1. 資料庫觸發器：UPDATE / DELETE（PostgreSQL 另含 TRUNCATE）一律中止。
2. 應用層：AuditLogger 只有 append / query，沒有修改或刪除的 API。
3. 雜湊鏈：繞過觸發器（例如 DROP TRIGGER 後改資料）也會被 verify_chain 抓到。
PostgreSQL 另外在 docker/postgres/init.sql 對應用程式帳號 REVOKE UPDATE, DELETE, TRUNCATE。
"""

from __future__ import annotations

SQLITE_APPEND_ONLY: tuple[str, ...] = (
    """
    CREATE TRIGGER IF NOT EXISTS audit_logs_no_update
    BEFORE UPDATE ON audit_logs
    BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete
    BEFORE DELETE ON audit_logs
    BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only');
    END
    """,
)

POSTGRES_APPEND_ONLY: tuple[str, ...] = (
    """
    CREATE OR REPLACE FUNCTION audit_logs_block_mutation() RETURNS trigger
    LANGUAGE plpgsql AS $$
    BEGIN
        -- 不用 % 佔位符：避免被驅動程式的參數格式誤判
        RAISE EXCEPTION USING
            MESSAGE = 'audit_logs is append-only (' || TG_OP || ' blocked)',
            ERRCODE = 'insufficient_privilege';
    END;
    $$
    """,
    """
    CREATE OR REPLACE TRIGGER audit_logs_no_mutation
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_block_mutation()
    """,
    """
    CREATE OR REPLACE TRIGGER audit_logs_no_truncate
    BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_block_mutation()
    """,
)


def append_only_ddl(dialect_name: str) -> tuple[str, ...]:
    if dialect_name == "sqlite":
        return SQLITE_APPEND_ONLY
    if dialect_name == "postgresql":
        return POSTGRES_APPEND_ONLY
    raise ValueError(f"unsupported dialect for audit_logs: {dialect_name!r}")
