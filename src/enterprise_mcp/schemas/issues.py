"""Issue Tracker（模擬 GitHub / Jira）的標準化 schema。"""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import AwareDatetime, Field, model_validator

from .common import StrictModel, ToolResponseBase, require_payload_iff_ok


class IssuePriority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Issue(StrictModel):
    issue_key: str = Field(pattern=r"^[A-Z][A-Z0-9]+-\d+$", examples=["OPS-1024"])
    project_key: str = Field(pattern=r"^[A-Z][A-Z0-9]+$")
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(max_length=10_000)
    # 不同 Jira workflow 的狀態名稱不同（"To Do" / "In Review" / "Done"…），保留來源原字串
    status: str = Field(min_length=1, max_length=64)
    priority: IssuePriority
    labels: list[str] = Field(default_factory=list, max_length=20)
    reporter: str
    created_at: AwareDatetime
    url: str


class CreateIssueResponse(ToolResponseBase):
    issue: Issue | None = None

    @model_validator(mode="after")
    def _issue_iff_ok(self) -> Self:
        require_payload_iff_ok(self.status, self.issue is not None, "issue")
        return self
