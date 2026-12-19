"""Issue Tracker Adapter：Jira 方言 → ``ContextItem`` / ``Issue``，HTTP 錯誤 → ``AdapterError``。"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from ...schemas.common import Permission, SourceName
from ...schemas.context import ContextItem, IssueAttributes
from ...schemas.issues import Issue, IssuePriority
from ..base import UpstreamHTTPError, translate_http_error
from ..matching import score, snippet, tokenize
from .client import JIRA_DATETIME, FakeIssueTrackerClient

# Jira 有五級優先度，我們的 schema 有四級
_PRIORITY_FROM_JIRA: Mapping[str, IssuePriority] = {
    "highest": IssuePriority.CRITICAL,
    "blocker": IssuePriority.CRITICAL,
    "high": IssuePriority.HIGH,
    "medium": IssuePriority.MEDIUM,
    "low": IssuePriority.LOW,
    "lowest": IssuePriority.LOW,
}
_PRIORITY_TO_JIRA: Mapping[IssuePriority, str] = {
    IssuePriority.CRITICAL: "Highest",
    IssuePriority.HIGH: "High",
    IssuePriority.MEDIUM: "Medium",
    IssuePriority.LOW: "Low",
}


def parse_jira_datetime(value: str) -> datetime:
    """Jira 的時區寫成 +0000（沒有冒號），和 ISO 8601 / Notion 的 Z 不同。"""
    return datetime.strptime(value, JIRA_DATETIME).astimezone(UTC)


class IssueTrackerAdapter:
    name = SourceName.ISSUE_TRACKER

    def __init__(self, client: FakeIssueTrackerClient) -> None:
        self._client = client

    def _url(self, key: str) -> str:
        return f"{self._client.base_url}/browse/{key}"

    def _to_issue(self, raw: Mapping[str, Any]) -> Issue:
        fields = raw["fields"]
        priority_name = (fields.get("priority") or {}).get("name", "Medium")
        return Issue(
            issue_key=raw["key"],
            project_key=fields["project"]["key"],
            title=fields["summary"],
            description=fields.get("description") or "",
            status=fields["status"]["name"],
            priority=_PRIORITY_FROM_JIRA.get(priority_name.lower(), IssuePriority.MEDIUM),
            labels=list(fields.get("labels") or []),
            reporter=(fields.get("reporter") or {}).get("displayName", "unknown"),
            created_at=parse_jira_datetime(fields["created"]),
            url=self._url(raw["key"]),
        )

    def _to_context_item(self, raw: Mapping[str, Any], tokens: list[str]) -> ContextItem:
        fields = raw["fields"]
        issue = self._to_issue(raw)
        relevance = score(
            tokens,
            [
                (issue.title, 1.0),
                (raw["key"], 1.0),
                (" ".join(issue.labels), 0.8),
                (issue.description, 0.6),
            ],
        )
        return ContextItem(
            source=self.name,
            source_ref=issue.issue_key,
            title=f"{issue.issue_key}: {issue.title}"[:300],
            snippet=snippet(issue.description or issue.title, tokens),
            url=issue.url,
            score=relevance,
            updated_at=parse_jira_datetime(fields["updated"]),
            attributes=IssueAttributes(
                issue_key=issue.issue_key,
                status=issue.status,
                priority=issue.priority,
                assignee=(fields.get("assignee") or {}).get("displayName"),
                labels=issue.labels,
            ),
        )

    async def search(
        self, query: str, *, limit: int, permissions: frozenset[Permission]
    ) -> list[ContextItem]:
        try:
            raw = await self._client.search(query, max_results=max(limit * 3, limit))
        except UpstreamHTTPError as exc:
            raise translate_http_error(self.name, exc) from exc
        tokens = tokenize(query)
        items = [self._to_context_item(issue, tokens) for issue in raw["issues"]]
        items = [item for item in items if item.score > 0]
        items.sort(key=lambda item: (item.score, item.updated_at), reverse=True)
        return items[:limit]

    async def create_issue(
        self,
        *,
        project_key: str,
        title: str,
        description: str,
        priority: IssuePriority,
        labels: list[str],
        reporter: str,
    ) -> Issue:
        fields = {
            "project": {"key": project_key},
            "issuetype": {"name": "Task"},
            "summary": title,
            "description": description,
            "priority": {"name": _PRIORITY_TO_JIRA[priority]},
            "labels": labels,
            "reporter": {"displayName": reporter},
        }
        try:
            raw = await self._client.create_issue(fields)
        except UpstreamHTTPError as exc:
            raise translate_http_error(self.name, exc) from exc
        return self._to_issue(raw)
