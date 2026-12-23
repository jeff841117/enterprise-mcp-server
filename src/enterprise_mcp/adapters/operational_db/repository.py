"""營運庫的 SQL（SQLAlchemy Core，SQLite / PostgreSQL 共用）。

不接受任意 SQL：只有白名單欄位的結構化篩選，一律參數綁定。
LIKE 一律包 lower()：SQLite 的 LIKE 對 ASCII 不分大小寫，PostgreSQL 的 LIKE 分大小寫，
這樣兩邊行為一致。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import ColumnElement, func, insert, or_, select, update
from sqlalchemy.engine import RowMapping
from sqlalchemy.ext.asyncio import AsyncEngine

from ...persistence.db import SQLITE_BEGIN_OPTION
from ...persistence.tables import customers, orders
from ...schemas.operations import OrderStatus


def _contains(column: Any, token: str) -> ColumnElement[bool]:
    escaped = token.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return func.lower(column).like(f"%{escaped}%", escape="\\")


def _matches_any(columns: Sequence[Any], tokens: Sequence[str]) -> ColumnElement[bool]:
    """任何一個詞出現在任何一欄。

    欄位先用空白接起來再比對（詞裡不會有空白，不會跨欄誤中），每個詞只產生一個條件：
    500 字的中文查詢會有 499 個詞，每欄各一個 OR 會超過 SQLite 的運算式深度上限 1000。
    """
    haystack = columns[0]
    for column in columns[1:]:
        haystack = haystack + " " + column
    return or_(*(_contains(haystack, token) for token in tokens))


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(UTC)


class OperationalDbRepository:
    def __init__(self, engine: AsyncEngine) -> None:
        self.engine = engine

    async def _fetch(self, stmt: Any) -> list[RowMapping]:
        async with self.engine.connect() as conn:
            return list((await conn.execute(stmt)).mappings().all())

    async def count_customers(self) -> int:
        async with self.engine.connect() as conn:
            return int(await conn.scalar(select(func.count()).select_from(customers)) or 0)

    async def seed(self, data: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
        customer_rows = [
            {**row, "created_at": _parse_ts(row["created_at"])} for row in data["customers"]
        ]
        order_rows = [
            {
                **row,
                "total_amount": Decimal(row["total_amount"]),
                "created_at": _parse_ts(row["created_at"]),
                "updated_at": _parse_ts(row["updated_at"]),
            }
            for row in data["orders"]
        ]
        async with self.engine.begin() as conn:
            await conn.execute(insert(customers), customer_rows)
            await conn.execute(insert(orders), order_rows)

    async def search_customers(self, tokens: Sequence[str], limit: int) -> list[RowMapping]:
        condition = _matches_any([customers.c.name, customers.c.customer_id], tokens)
        stmt = select(customers).where(condition).order_by(customers.c.customer_id).limit(limit)
        return await self._fetch(stmt)

    async def search_orders(self, tokens: Sequence[str], limit: int) -> list[RowMapping]:
        condition = _matches_any(
            [orders.c.order_id, orders.c.customer_id, customers.c.name], tokens
        )
        stmt = (
            select(orders, customers.c.name.label("customer_name"))
            .join(customers, customers.c.customer_id == orders.c.customer_id)
            .where(condition)
            .order_by(orders.c.updated_at.desc())
            .limit(limit)
        )
        return await self._fetch(stmt)

    async def find_customers(
        self, *, customer_id: str | None, name_contains: str | None, limit: int
    ) -> list[RowMapping]:
        stmt = select(customers)
        if customer_id is not None:
            stmt = stmt.where(customers.c.customer_id == customer_id)
        if name_contains is not None:
            stmt = stmt.where(_contains(customers.c.name, name_contains))
        return await self._fetch(stmt.order_by(customers.c.customer_id).limit(limit))

    async def find_orders(
        self,
        *,
        customer_id: str | None,
        order_id: str | None,
        status: OrderStatus | None,
        limit: int,
    ) -> list[RowMapping]:
        stmt = select(orders)
        if customer_id is not None:
            stmt = stmt.where(orders.c.customer_id == customer_id)
        if order_id is not None:
            stmt = stmt.where(orders.c.order_id == order_id)
        if status is not None:
            stmt = stmt.where(orders.c.status == status.value)
        return await self._fetch(stmt.order_by(orders.c.order_id).limit(limit))

    async def get_order(self, order_id: str) -> RowMapping | None:
        rows = await self._fetch(select(orders).where(orders.c.order_id == order_id))
        return rows[0] if rows else None

    async def compare_and_set_status(
        self, order_id: str, *, expected: OrderStatus, new: OrderStatus, now: datetime
    ) -> bool:
        """只有在狀態仍是 ``expected`` 時才更新；回傳是否真的更新了。並發時只有一個會成功。"""
        async with self.engine.connect() as conn:
            await conn.execution_options(**{SQLITE_BEGIN_OPTION: "IMMEDIATE"})
            async with conn.begin():
                result = await conn.execute(
                    update(orders)
                    .where(orders.c.order_id == order_id, orders.c.status == expected.value)
                    .values(status=new.value, updated_at=now)
                )
        return result.rowcount == 1
