"""假的 Issue Tracker：記憶體內的伺服器，對外說 Jira REST v2 的「方言」。

- 搜尋回 ``{"startAt", "maxResults", "total", "issues": [...]}``，欄位在 ``fields`` 底下
  （``summary``、``status.name``、``priority.name``、日期格式 ``2026-11-27T15:12:00.000+0000``）。
- 建立工單回傳完整的 issue（GitHub 風格），省去「建立成功但回讀失敗」的半套狀態。
- 失敗以 ``UpstreamHTTPError`` 表示，狀態碼與標頭和真的 HTTP API 一樣。

換成真的 Jira / GitHub 時，只要用 httpx 實作同樣三個方法，Adapter 不動。
"""

from __future__ import annotations

import asyncio
import copy
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from ...schemas.common import SourceName
from ..base import UpstreamHTTPError
from ..faults import FaultInjector, InjectedFault, Operation
from ..matching import tokenize

JIRA_DATETIME = "%Y-%m-%dT%H:%M:%S.000%z"


def _jira_now(clock: Callable[[], datetime]) -> str:
    return clock().astimezone(UTC).strftime(JIRA_DATETIME)


class FakeIssueTrackerClient:
    base_url = "https://issues.example.test"

    def __init__(
        self,
        issues: Iterable[dict[str, Any]],
        *,
        projects: Iterable[str],
        faults: FaultInjector,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._issues = {issue["key"]: copy.deepcopy(issue) for issue in issues}
        self._projects = frozenset(projects)
        self._faults = faults
        self._clock = clock
        self._write_lock = asyncio.Lock()

    async def _transport(self, operation: Operation) -> None:
        try:
            await self._faults.before_call(SourceName.ISSUE_TRACKER, operation)
        except InjectedFault as fault:
            if fault.is_rate_limit:
                raise UpstreamHTTPError(
                    429,
                    headers={"Retry-After": str(int(fault.retry_after_sec))},
                    body={"errorMessages": ["Rate limit exceeded."]},
                ) from fault
            raise UpstreamHTTPError(
                503, body={"errorMessages": ["Service temporarily unavailable."]}
            ) from fault

    @staticmethod
    def _haystack(issue: dict[str, Any]) -> str:
        fields = issue["fields"]
        return " ".join(
            [issue["key"], fields["summary"], fields.get("description") or "", *fields["labels"]]
        ).lower()

    async def search(self, text: str, *, max_results: int) -> dict[str, Any]:
        """POST /rest/api/2/search  {"jql": "text ~ \\"...\\"", "maxResults": n}"""
        await self._transport("read")
        tokens = tokenize(text)
        matches = [
            issue
            for issue in self._issues.values()
            if any(token in self._haystack(issue) for token in tokens)
        ]
        matches.sort(key=lambda issue: issue["fields"]["updated"], reverse=True)
        return {
            "startAt": 0,
            "maxResults": max_results,
            "total": len(matches),
            "issues": [copy.deepcopy(issue) for issue in matches[:max_results]],
        }

    async def create_issue(self, fields: dict[str, Any]) -> dict[str, Any]:
        """POST /rest/api/2/issue  {"fields": {...}}"""
        await self._transport("write")
        project = (fields.get("project") or {}).get("key")
        if project not in self._projects:
            raise UpstreamHTTPError(
                400, body={"errors": {"project": f"project '{project}' does not exist"}}
            )
        async with self._write_lock:
            number = 1 + max(
                (int(key.split("-")[1]) for key in self._issues if key.startswith(f"{project}-")),
                default=1000,
            )
            key = f"{project}-{number}"
            now = _jira_now(self._clock)
            issue = {
                "id": str(30000 + len(self._issues)),
                "key": key,
                "self": f"{self.base_url}/rest/api/2/issue/{key}",
                "fields": {
                    "project": {"key": project},
                    "issuetype": fields.get("issuetype") or {"name": "Task"},
                    "summary": fields["summary"],
                    "description": fields.get("description") or "",
                    "status": {"name": "To Do"},
                    "priority": fields.get("priority") or {"name": "Medium"},
                    "labels": list(fields.get("labels") or []),
                    "assignee": None,
                    "reporter": fields.get("reporter") or {"displayName": "api"},
                    "created": now,
                    "updated": now,
                },
            }
            self._issues[key] = issue
        return copy.deepcopy(issue)
