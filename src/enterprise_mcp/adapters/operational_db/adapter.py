"""Operational DB Adapter：SQL rows → ``ContextItem`` / ``Customer`` / ``Order``。

資料庫例外一律翻譯成 ``AdapterError``。

故障注入在「連線層」：注入的故障被做成和真的驅動程式一樣的例外（SQLSTATE 53300 too many
connections、08006 連線中斷），再交給同一個 ``translate_db_error``；真的 PostgreSQL / SQLite
錯誤也走這條路。
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, TypeVar

from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, OperationalError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from ...persistence.db import init_ops_schema
from ...persistence.tables import customers
from ...schemas.common import Permission, SourceName
from ...schemas.context import ContextItem, CustomerAttributes, OrderAttributes
from ...schemas.operations import (
    ALLOWED_ORDER_TRANSITIONS,
    Customer,
    CustomerTier,
    OpsEntity,
    Order,
    OrderStatus,
    is_allowed_transition,
)
from ...security.sanitizer import mask_email
from ..base import (
    AdapterError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    RateLimitedError,
    UnavailableError,
    UpstreamTimeoutError,
)
from ..faults import FaultInjector, InjectedFault, Operation
from ..matching import score, snippet, tokenize
from .repository import OperationalDbRepository

T = TypeVar("T")

_RATE_LIMIT_SQLSTATES = frozenset({"53300", "53400"})  # too_many_connections, configuration_limit
_QUERY_CANCELED = "57014"


class SimulatedDriverError(Exception):
    """模擬 DB 驅動程式的例外（帶 SQLSTATE），讓注入的故障走和真實錯誤一樣的翻譯路徑。"""

    def __init__(self, message: str, sqlstate: str, retry_after_sec: float | None = None) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.retry_after_sec = retry_after_sec


def simulated_db_error(fault: InjectedFault) -> OperationalError:
    if fault.is_rate_limit:
        orig = SimulatedDriverError(
            "sorry, too many clients already", "53300", fault.retry_after_sec
        )
        return OperationalError("<connect>", None, orig)
    orig = SimulatedDriverError("connection refused", "08006")
    return OperationalError("<connect>", None, orig, connection_invalidated=True)


def translate_db_error(source: SourceName, exc: BaseException) -> AdapterError:
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None) or ""
    if sqlstate in _RATE_LIMIT_SQLSTATES:
        return RateLimitedError(
            source,
            "database connection limit reached",
            retry_after_sec=getattr(orig, "retry_after_sec", None),
        )
    if sqlstate == _QUERY_CANCELED:
        return UpstreamTimeoutError(source, "database statement timed out")
    if (
        isinstance(exc, OSError)
        or (isinstance(exc, DBAPIError) and exc.connection_invalidated)
        or sqlstate.startswith("08")
    ):
        return UnavailableError(source, "database connection failed")
    if isinstance(exc, OperationalError):
        return UnavailableError(source, "database is not available")
    return AdapterError(source, "unexpected database error")


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class OpsQueryResult:
    customers: list[Customer] = field(default_factory=list)
    orders: list[Order] = field(default_factory=list)
    truncated: bool = False


class OperationalDbAdapter:
    name = SourceName.OPERATIONAL_DB

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        faults: FaultInjector,
        manage_schema: bool = True,
        seed: Mapping[str, Any] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._repo = OperationalDbRepository(engine)
        self._faults = faults
        self._manage_schema = manage_schema
        self._seed = seed
        self._clock = clock
        self._ready = False
        self._init_lock = asyncio.Lock()

    @property
    def engine(self) -> AsyncEngine:
        return self._repo.engine

    async def initialize(self) -> None:
        """建表（或確認表存在）並在空資料庫灌入假資料。可重複呼叫；失敗丟 UnavailableError。"""
        if self._ready:
            return
        async with self._init_lock:
            if self._ready:
                return
            try:
                if self._manage_schema:
                    await init_ops_schema(self.engine)
                else:
                    async with self.engine.connect() as conn:
                        await conn.execute(select(customers.c.customer_id).limit(1))
                if self._seed is not None and await self._repo.count_customers() == 0:
                    await self._repo.seed(self._seed)
            except (SQLAlchemyError, OSError) as exc:
                raise translate_db_error(self.name, exc) from exc
            self._ready = True

    async def _run(self, operation: Operation, work: Callable[[], Awaitable[T]]) -> T:
        try:
            await self._faults.before_call(self.name, operation)
        except InjectedFault as fault:
            native = simulated_db_error(fault)  # 先變成驅動程式的原生例外，再走同一條翻譯路徑
            native.__cause__ = fault
            raise translate_db_error(self.name, native) from native
        await self.initialize()
        try:
            return await work()
        except (SQLAlchemyError, OSError) as exc:
            raise translate_db_error(self.name, exc) from exc

    # ---------- 轉換 ----------

    @staticmethod
    def _to_customer(row: Mapping[str, Any], *, reveal_pii: bool) -> Customer:
        return Customer(
            customer_id=row["customer_id"],
            name=row["name"],
            email=row["email"] if reveal_pii else mask_email(row["email"]),
            email_masked=not reveal_pii,
            tier=CustomerTier(row["tier"]),
            region=row["region"],
            created_at=_utc(row["created_at"]),
        )

    @staticmethod
    def _to_order(row: Mapping[str, Any]) -> Order:
        return Order(
            order_id=row["order_id"],
            customer_id=row["customer_id"],
            status=OrderStatus(row["status"]),
            total_amount=row["total_amount"],
            currency=row["currency"],
            created_at=_utc(row["created_at"]),
            updated_at=_utc(row["updated_at"]),
        )

    # ---------- 搜尋 ----------

    async def search(
        self, query: str, *, limit: int, permissions: frozenset[Permission]
    ) -> list[ContextItem]:
        tokens = tokenize(query)
        if not tokens:
            return []

        async def work() -> tuple[list[Any], list[Any]]:
            fetch = max(limit * 3, limit)
            found_customers = await self._repo.search_customers(tokens, fetch)
            found_orders = await self._repo.search_orders(tokens, fetch)
            return found_customers, found_orders

        customer_rows, order_rows = await self._run("read", work)
        reveal_pii = Permission.OPS_READ_PII in permissions
        items = [self._customer_item(r, tokens, reveal_pii) for r in customer_rows]
        items += [self._order_item(r, tokens) for r in order_rows]
        items = [item for item in items if item.score > 0]
        items.sort(key=lambda item: (item.score, item.updated_at), reverse=True)
        return items[:limit]

    def _customer_item(
        self, row: Mapping[str, Any], tokens: list[str], reveal_pii: bool
    ) -> ContextItem:
        customer = self._to_customer(row, reveal_pii=reveal_pii)
        text = f"{customer.tier.value} customer in {customer.region}; contact {customer.email}"
        return ContextItem(
            source=self.name,
            source_ref=customer.customer_id,
            title=f"{customer.name} ({customer.customer_id})",
            snippet=snippet(text, tokens),
            url=f"https://ops.example.test/customers/{customer.customer_id}",
            score=score(tokens, [(customer.name, 1.0), (customer.customer_id, 1.0)]),
            updated_at=customer.created_at,
            attributes=CustomerAttributes(
                customer_id=customer.customer_id,
                tier=customer.tier,
                region=customer.region,
                email=customer.email,
                email_masked=customer.email_masked,
            ),
        )

    def _order_item(self, row: Mapping[str, Any], tokens: list[str]) -> ContextItem:
        order = self._to_order(row)
        customer_name = row["customer_name"]
        text = (
            f"{order.status.value}, {order.total_amount} {order.currency}, "
            f"customer {customer_name} ({order.customer_id})"
        )
        return ContextItem(
            source=self.name,
            source_ref=order.order_id,
            title=f"Order {order.order_id} - {customer_name}",  # 純 ASCII：避免主控台編碼問題
            snippet=snippet(text, tokens),
            url=f"https://ops.example.test/orders/{order.order_id}",
            score=score(
                tokens,
                [(order.order_id, 1.0), (customer_name, 0.8), (order.customer_id, 0.8)],
            ),
            updated_at=order.updated_at,
            attributes=OrderAttributes(
                order_id=order.order_id,
                customer_id=order.customer_id,
                status=order.status,
                total_amount=order.total_amount,
                currency=order.currency,
            ),
        )

    # ---------- 結構化查詢 ----------

    async def query(
        self,
        *,
        entity: OpsEntity,
        customer_id: str | None = None,
        order_id: str | None = None,
        status: OrderStatus | None = None,
        name_contains: str | None = None,
        limit: int = 20,
        permissions: frozenset[Permission],
    ) -> OpsQueryResult:
        if entity is OpsEntity.CUSTOMER and (order_id is not None or status is not None):
            raise InvalidRequestError(
                self.name, "order_id and status filters apply to entity 'order'"
            )
        if entity is OpsEntity.ORDER and name_contains is not None:
            raise InvalidRequestError(self.name, "name_contains applies to entity 'customer'")

        if entity is OpsEntity.CUSTOMER:
            rows = await self._run(
                "read",
                lambda: self._repo.find_customers(
                    customer_id=customer_id, name_contains=name_contains, limit=limit + 1
                ),
            )
            reveal_pii = Permission.OPS_READ_PII in permissions
            return OpsQueryResult(
                customers=[self._to_customer(r, reveal_pii=reveal_pii) for r in rows[:limit]],
                truncated=len(rows) > limit,
            )

        rows = await self._run(
            "read",
            lambda: self._repo.find_orders(
                customer_id=customer_id, order_id=order_id, status=status, limit=limit + 1
            ),
        )
        return OpsQueryResult(
            orders=[self._to_order(r) for r in rows[:limit]], truncated=len(rows) > limit
        )

    # ---------- 寫入 ----------

    async def update_order_status(
        self,
        *,
        order_id: str,
        new_status: OrderStatus,
        expected_current_status: OrderStatus | None = None,
    ) -> tuple[Order, OrderStatus]:
        async def work() -> tuple[Order, OrderStatus]:
            row = await self._repo.get_order(order_id)
            if row is None:
                raise NotFoundError(self.name, f"order {order_id} does not exist")
            current = OrderStatus(row["status"])
            if expected_current_status is not None and current is not expected_current_status:
                raise ConflictError(
                    self.name,
                    f"order {order_id} is '{current.value}', "
                    f"expected '{expected_current_status.value}'",
                )
            if not is_allowed_transition(current, new_status):
                allowed = ", ".join(sorted(s.value for s in ALLOWED_ORDER_TRANSITIONS[current]))
                raise ConflictError(
                    self.name,
                    f"cannot move order {order_id} from '{current.value}' to "
                    f"'{new_status.value}' (allowed: {allowed or 'none'})",
                )
            now = self._clock()
            if not await self._repo.compare_and_set_status(
                order_id, expected=current, new=new_status, now=now
            ):
                raise ConflictError(
                    self.name, f"order {order_id} was changed concurrently; re-read and retry"
                )
            # 用已知的值組回結果，不再回讀：避免「寫入成功、回讀失敗」的半套狀態
            updated = self._to_order({**row, "status": new_status.value, "updated_at": now})
            return updated, current

        return await self._run("write", work)
