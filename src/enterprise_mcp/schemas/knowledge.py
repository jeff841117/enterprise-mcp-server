"""Knowledge Base（模擬 Notion）的標準化 schema。"""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import AwareDatetime, Field, model_validator

from .common import StrictModel, ToolResponseBase, require_payload_iff_ok


class KbUpdateMode(StrEnum):
    REPLACE = "replace"
    APPEND = "append"


class KbPage(StrictModel):
    page_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=300)
    space: str
    content_preview: str = Field(max_length=1_000, description="前 1000 字；完整內容不回傳")
    version: int = Field(ge=1, description="樂觀鎖版本，update_kb_page 可帶 expected_version")
    last_edited_by: str
    last_edited_at: AwareDatetime
    url: str


class UpdateKbPageResponse(ToolResponseBase):
    page: KbPage | None = None

    @model_validator(mode="after")
    def _page_iff_ok(self) -> Self:
        require_payload_iff_ok(self.status, self.page is not None, "page")
        return self
