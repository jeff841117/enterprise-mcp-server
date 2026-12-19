"""突變清單：每一筆都是「故意弄壞一個關鍵機制」，對應的測試必須因此失敗。

patches 是 (模組, 正規表示式, 取代字串)；只在測試子程序的記憶體裡改，不會動到檔案。
"""

from __future__ import annotations

from dataclasses import dataclass

_ADMIN_PERMISSIONS = (
    "__import__('enterprise_mcp.security.rbac', fromlist=['_']).ROLE_PERMISSIONS["
    "__import__('enterprise_mcp.schemas', fromlist=['_']).Role.ADMIN]"
)
_PER_SOURCE_WAIT_FOR = (
    r"return await asyncio\.wait_for\(\s*"
    r"(adapters\[source\]\.search\(.*?\)),\s*timeout=timeout_sec,\s*\)"
)


@dataclass(frozen=True)
class Mutant:
    name: str
    stage: str
    description: str
    patches: tuple[tuple[str, str, str], ...]
    pytest_args: tuple[str, ...]
    needs_postgres: bool = False


MUTANTS: dict[str, Mutant] = {
    m.name: m
    for m in (
        Mutant(
            "audit-chain-unlocked",
            "Stage 2",
            "稽核雜湊鏈拿掉 asyncio.Lock，SQLite 改用 BEGIN DEFERRED",
            (
                ("enterprise_mcp.security.audit", r"async with self\._append_lock:", "if True:"),
                (
                    "enterprise_mcp.persistence.db",
                    r"mode = conn\.get_execution_options\(\)"
                    r"\.get\(SQLITE_BEGIN_OPTION, sqlite_begin\)",
                    'mode = "DEFERRED"',
                ),
            ),
            ("tests/integration/test_audit_logger.py", "-k", "concurrent or two_processes"),
        ),
        Mutant(
            "fail-open-writes",
            "Stage 2",
            "寫入前不檢查稽核庫（拿掉 fail-closed）",
            (("enterprise_mcp.security.interceptor", r"await self\._audit\.ping\(\)", "pass"),),
            ("tests/integration/test_interceptor.py", "-k", "fail_closed"),
        ),
        Mutant(
            "shared-fault-state",
            "Stage 3",
            "故障注入器改成全域共用狀態",
            (
                (
                    "enterprise_mcp.adapters.faults",
                    r"self\._specs: dict\[SourceName, FaultSpec\] = \{\}",
                    'self._specs = globals().setdefault("_SHARED_SPECS", {})',
                ),
                (
                    "enterprise_mcp.adapters.faults",
                    r"self\._rngs: dict\[SourceName, random\.Random\] = \{\}",
                    'self._rngs = globals().setdefault("_SHARED_RNGS", {})',
                ),
            ),
            ("tests/unit/test_faults.py", "tests/integration/test_adapters.py"),
        ),
        Mutant(
            "order-cas-blind",
            "Stage 3",
            "訂單 compare-and-set 不檢查目前狀態",
            (
                (
                    "enterprise_mcp.adapters.operational_db.repository",
                    r"\.where\(orders\.c\.order_id == order_id, "
                    r"orders\.c\.status == expected\.value\)",
                    ".where(orders.c.order_id == order_id)",
                ),
            ),
            ("tests/integration/test_adapters.py", "-k", "concurrent"),
        ),
        Mutant(
            "no-per-source-timeout",
            "Stage 4",
            "拿掉每個來源各自的 asyncio.wait_for",
            (("enterprise_mcp.services.context_search", _PER_SOURCE_WAIT_FOR, r"return await \1"),),
            ("tests/integration/test_search_tool.py", "-k", "default_2s or rate_limit_and_timeout"),
        ),
        Mutant(
            "gather-raises",
            "Stage 4",
            "asyncio.gather 改成 return_exceptions=False",
            (
                (
                    "enterprise_mcp.services.context_search",
                    r"return_exceptions=True",
                    "return_exceptions=False",
                ),
            ),
            ("tests/integration/test_search_tool.py", "-k", "one_failing_source or rate_limit_and"),
        ),
        Mutant(
            "global-timeout-only",
            "Stage 4",
            "只對整個 gather 套一個總時限（不是每個來源各自計時）",
            (
                (
                    "enterprise_mcp.services.context_search",
                    _PER_SOURCE_WAIT_FOR,
                    r"return await \1",
                ),
                (
                    "enterprise_mcp.services.context_search",
                    r"outcomes = await (asyncio\.gather\(.*?return_exceptions=True\))",
                    r"outcomes = await asyncio.wait_for(\1, timeout=timeout_sec)",
                ),
            ),
            (
                "tests/integration/test_search_tool.py",
                "-k",
                "default_2s or one_failing_source or rate_limit_and_timeout",
            ),
        ),
        Mutant(
            "pii-unmasked",
            "Stage 4",
            "遮罩時一律使用 admin 權限",
            (
                (
                    "enterprise_mcp.tools.context",
                    r"permissions=scope\.permissions",
                    f"permissions={_ADMIN_PERMISSIONS}",
                ),
                (
                    "enterprise_mcp.tools.reads",
                    r"permissions=scope\.permissions",
                    f"permissions={_ADMIN_PERMISSIONS}",
                ),
            ),
            ("tests/integration/test_tools.py", "-k", "masking"),
        ),
        Mutant(
            "pg-advisory-lock-removed",
            "Stage 5",
            "PostgreSQL 拿掉 pg_advisory_xact_lock",
            (
                (
                    "enterprise_mcp.security.audit",
                    r'if conn\.dialect\.name == "postgresql":',
                    "if False:",
                ),
            ),
            ("tests/postgres/test_postgres.py", "-k", "advisory"),
            needs_postgres=True,
        ),
    )
}
