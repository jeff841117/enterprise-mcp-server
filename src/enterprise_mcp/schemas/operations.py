"""Operational DB（客戶 / 訂單）的標準化 schema 與訂單狀態機。"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Self

from pydantic import AwareDatetime, Field, model_validator

from .common import StrictModel, ToolResponseBase, ToolStatus, require_payload_iff_ok


class OrderStatus(StrEnum):
    PENDING = "pending"
    PAID = "paid"
    SHIPPED = "shipped"
    DELIVERED = "delivered"
    CANCELLED = "cancelled"
    REFUNDED = "refunded"


# 合法的訂單狀態轉換；不在表上的轉換一律回 CONFLICT，不會寫入
ALLOWED_ORDER_TRANSITIONS: Mapping[OrderStatus, frozenset[OrderStatus]] = MappingProxyType(
    {
        OrderStatus.PENDING: frozenset({OrderStatus.PAID, OrderStatus.CANCELLED}),
        OrderStatus.PAID: frozenset(
            {OrderStatus.SHIPPED, OrderStatus.CANCELLED, OrderStatus.REFUNDED}
        ),
        OrderStatus.SHIPPED: frozenset({OrderStatus.DELIVERED}),
        OrderStatus.DELIVERED: frozenset({OrderStatus.REFUNDED}),
        OrderStatus.CANCELLED: frozenset(),
        OrderStatus.REFUNDED: frozenset(),
    }
)


def is_allowed_transition(current: OrderStatus, target: OrderStatus) -> bool:
    return target in ALLOWED_ORDER_TRANSITIONS[current]


class CustomerTier(StrEnum):
    STANDARD = "standard"
    GOLD = "gold"
    ENTERPRISE = "enterprise"


class OpsEntity(StrEnum):
    CUSTOMER = "customer"
    ORDER = "order"


Money = Annotated[Decimal, Field(max_digits=12, decimal_places=2, ge=0)]
CurrencyCode = Annotated[str, Field(pattern=r"^[A-Z]{3}$")]
CustomerId = Annotated[str, Field(pattern=r"^CUST-\d{4,}$", examples=["CUST-1001"])]
OrderId = Annotated[str, Field(pattern=r"^ORD-\d{4,}$", examples=["ORD-1001"])]


class Customer(StrictModel):
    customer_id: CustomerId
    name: str
    email: str
    email_masked: bool = Field(description="呼叫者沒有 ops:read_pii 時為 true")
    tier: CustomerTier
    region: str
    created_at: AwareDatetime


class Order(StrictModel):
    order_id: OrderId
    customer_id: CustomerId
    status: OrderStatus
    total_amount: Money
    currency: CurrencyCode
    created_at: AwareDatetime
    updated_at: AwareDatetime


class QueryOperationalDbResponse(ToolResponseBase):
    entity: OpsEntity | None = None
    customers: list[Customer] = Field(default_factory=list)
    orders: list[Order] = Field(default_factory=list)
    truncated: bool = Field(default=False, description="結果超過 limit 被截斷")

    @model_validator(mode="after")
    def _entity_iff_ok(self) -> Self:
        require_payload_iff_ok(self.status, self.entity is not None, "entity")
        if self.status is ToolStatus.FAILED and (self.customers or self.orders):
            raise ValueError("a failed query must not carry rows")
        return self


class UpdateOrderStatusResponse(ToolResponseBase):
    order: Order | None = None
    previous_status: OrderStatus | None = None

    @model_validator(mode="after")
    def _order_iff_ok(self) -> Self:
        require_payload_iff_ok(self.status, self.order is not None, "order")
        require_payload_iff_ok(self.status, self.previous_status is not None, "previous_status")
        return self
