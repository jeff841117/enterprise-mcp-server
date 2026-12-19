"""跨源聚合查詢（search_enterprise_context）的標準化 schema。

三個來源原本的資料形狀完全不同（Jira 的 fields.summary、Notion 的 rich_text blocks、SQL rows），
Adapter 負責把它們轉成同一種 ``ContextItem``；來源特有的欄位放在以 ``kind`` 區分的 ``attributes``。
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from .common import SourceErrorCode, SourceName, StrictModel, ToolResponseBase, ToolStatus
from .issues import IssuePriority
from .operations import CurrencyCode, CustomerId, CustomerTier, Money, OrderId, OrderStatus


class IssueAttributes(StrictModel):
    kind: Literal["issue"] = "issue"
    issue_key: str
    status: str
    priority: IssuePriority
    assignee: str | None = None
    labels: list[str] = Field(default_factory=list)


class KbPageAttributes(StrictModel):
    kind: Literal["kb_page"] = "kb_page"
    page_id: str
    space: str
    version: int = Field(ge=1)
    last_edited_by: str


class CustomerAttributes(StrictModel):
    kind: Literal["customer"] = "customer"
    customer_id: CustomerId
    tier: CustomerTier
    region: str
    email: str
    email_masked: bool


class OrderAttributes(StrictModel):
    kind: Literal["order"] = "order"
    order_id: OrderId
    customer_id: CustomerId
    status: OrderStatus
    total_amount: Money
    currency: CurrencyCode


ContextAttributes = Annotated[
    IssueAttributes | KbPageAttributes | CustomerAttributes | OrderAttributes,
    Field(discriminator="kind"),
]

_KIND_TO_SOURCE: Mapping[str, SourceName] = MappingProxyType(
    {
        "issue": SourceName.ISSUE_TRACKER,
        "kb_page": SourceName.KNOWLEDGE_BASE,
        "customer": SourceName.OPERATIONAL_DB,
        "order": SourceName.OPERATIONAL_DB,
    }
)


class ContextItem(StrictModel):
    source: SourceName
    source_ref: str = Field(description="來源內的唯一 ID，例如 OPS-1024、Notion page id、ORD-1001")
    title: str = Field(max_length=300)
    snippet: str = Field(max_length=500)
    url: str | None = None
    score: float = Field(ge=0.0, le=1.0, description="來源內相關度，已正規化到 0..1")
    updated_at: AwareDatetime
    attributes: ContextAttributes

    @model_validator(mode="after")
    def _kind_matches_source(self) -> Self:
        expected = _KIND_TO_SOURCE[self.attributes.kind]
        if self.source is not expected:
            raise ValueError(f"kind '{self.attributes.kind}' must come from '{expected}'")
        return self


class DegradedSource(StrictModel):
    source: SourceName
    error_code: SourceErrorCode
    retry_after_sec: float | None = Field(default=None, ge=0)
    message: str = Field(max_length=500)
    elapsed_ms: int = Field(ge=0)


class SourceStat(StrictModel):
    """每個被查詢來源的結果摘要：成功與否、筆數、耗時（逾時的來源會停在 timeout 附近）。"""

    source: SourceName
    ok: bool
    item_count: int = Field(ge=0)
    elapsed_ms: int = Field(ge=0)


class SearchEnterpriseContextResponse(ToolResponseBase):
    """``status`` 由來源結果推導：全成功 ok、部分失敗 partial_degraded、全失敗 failed。

    ``status == failed`` 且 ``degraded_sources`` 為空，表示請求層級失敗（權限拒絕、參數錯誤），
    沒有任何來源被查詢。
    """

    allows_partial_degraded = True

    query: str | None = None
    sources_requested: list[SourceName] = Field(default_factory=list)
    results: list[ContextItem] = Field(default_factory=list)
    degraded_sources: list[DegradedSource] = Field(default_factory=list)
    source_stats: list[SourceStat] = Field(default_factory=list)

    @model_validator(mode="after")
    def _status_matches_sources(self) -> Self:
        requested = self.sources_requested
        degraded = [d.source for d in self.degraded_sources]
        if len(set(requested)) != len(requested):
            raise ValueError("sources_requested must not contain duplicates")
        if len(set(degraded)) != len(degraded):
            raise ValueError("degraded_sources must not contain duplicates")
        if not set(degraded) <= set(requested):
            raise ValueError("degraded_sources must be a subset of sources_requested")

        healthy = set(requested) - set(degraded)
        if self.source_stats:
            if sorted(s.source for s in self.source_stats) != sorted(requested):
                raise ValueError("source_stats must cover exactly sources_requested")
            if {s.source for s in self.source_stats if s.ok} != healthy:
                raise ValueError("source_stats.ok must match degraded_sources")
        if any(item.source not in healthy for item in self.results):
            raise ValueError("results may only come from sources that succeeded")

        if not degraded and self.status is ToolStatus.FAILED:
            if self.results:
                raise ValueError("a request-level failure must not carry results")
            return self
        if not requested:
            raise ValueError("sources_requested must not be empty unless the request failed")

        if not degraded:
            expected = ToolStatus.OK
        elif not healthy:
            expected = ToolStatus.FAILED
        else:
            expected = ToolStatus.PARTIAL_DEGRADED
        if self.status is not expected:
            raise ValueError(f"status must be '{expected}' for these source outcomes")
        return self
