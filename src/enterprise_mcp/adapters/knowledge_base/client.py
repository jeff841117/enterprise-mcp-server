"""假的 Knowledge Base：記憶體內的伺服器，對外說 Notion API 的「方言」。

- page 的標題藏在 ``properties.title.title[*].plain_text``；空間是 ``select`` 屬性；
  版本是團隊自訂的 ``Version`` number 屬性；時間是 ``2026-12-02T03:15:00.000Z``。
- 內文不在 page 上，要另外 ``GET /blocks/{id}/children``，每個 block 的文字在 ``rich_text`` 陣列。
- 更新內文：真的 Notion 要刪 block 再 append 好幾次呼叫；這裡把它包成一個有版本檢查的操作
  （相當於我們放在 Notion 前面的 gateway），版本不符回 409，成功時一併回傳更新後的 blocks。
"""

from __future__ import annotations

import asyncio
import copy
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any, Literal

from ...schemas.common import SourceName
from ..base import UpstreamHTTPError
from ..faults import FaultInjector, InjectedFault, Operation
from ..matching import tokenize

BlockType = Literal["paragraph", "heading_2", "bulleted_list_item"]


def _notion_now(clock: Callable[[], datetime]) -> str:
    return clock().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def notion_block(block_type: str, text: str) -> dict[str, Any]:
    return {
        "object": "block",
        "type": block_type,
        block_type: {
            "rich_text": [{"type": "text", "plain_text": text, "text": {"content": text}}]
        },
    }


def block_text(block: dict[str, Any]) -> str:
    payload = block.get(block["type"]) or {}
    return "".join(part.get("plain_text", "") for part in payload.get("rich_text", []))


class FakeKnowledgeBaseClient:
    base_url = "https://kb.example.test"

    def __init__(
        self,
        pages: Iterable[dict[str, Any]],
        *,
        faults: FaultInjector,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._faults = faults
        self._clock = clock
        self._pages: dict[str, dict[str, Any]] = {}
        self._blocks: dict[str, list[dict[str, Any]]] = {}
        self._write_lock = asyncio.Lock()
        for seed in pages:
            self._pages[seed["id"]] = self._page_json(seed)
            self._blocks[seed["id"]] = [notion_block(b["type"], b["text"]) for b in seed["blocks"]]

    def _page_json(self, seed: dict[str, Any]) -> dict[str, Any]:
        return {
            "object": "page",
            "id": seed["id"],
            "url": f"{self.base_url}/{seed['id'].replace('-', '')}",
            "last_edited_time": seed["last_edited_time"],
            "last_edited_by": {"object": "user", "name": seed["last_edited_by"]},
            "properties": {
                "title": {
                    "type": "title",
                    "title": [{"type": "text", "plain_text": seed["title"]}],
                },
                "Space": {"type": "select", "select": {"name": seed["space"]}},
                "Version": {"type": "number", "number": seed["version"]},
            },
        }

    async def _transport(self, operation: Operation) -> None:
        try:
            await self._faults.before_call(SourceName.KNOWLEDGE_BASE, operation)
        except InjectedFault as fault:
            if fault.is_rate_limit:
                raise UpstreamHTTPError(
                    429,
                    headers={"Retry-After": str(int(fault.retry_after_sec))},
                    body={"object": "error", "code": "rate_limited", "message": "Rate limited."},
                ) from fault
            raise UpstreamHTTPError(
                503,
                body={"object": "error", "code": "service_unavailable", "message": "Unavailable."},
            ) from fault

    def _require(self, page_id: str) -> dict[str, Any]:
        page = self._pages.get(page_id)
        if page is None:
            raise UpstreamHTTPError(
                404,
                body={"object": "error", "code": "object_not_found", "message": "page not found"},
            )
        return page

    async def search(self, query: str, *, page_size: int) -> dict[str, Any]:
        """POST /v1/search  {"query": "...", "filter": {"value": "page", "property": "object"}}"""
        await self._transport("read")
        tokens = tokenize(query)
        results = []
        for page_id, page in self._pages.items():
            title = page["properties"]["title"]["title"][0]["plain_text"]
            haystack = " ".join([title, *map(block_text, self._blocks[page_id])]).lower()
            if any(token in haystack for token in tokens):
                results.append(copy.deepcopy(page))
        results.sort(key=lambda p: p["last_edited_time"], reverse=True)
        return {
            "object": "list",
            "results": results[:page_size],
            "has_more": len(results) > page_size,
        }

    async def list_block_children(self, page_id: str) -> dict[str, Any]:
        """GET /v1/blocks/{page_id}/children"""
        await self._transport("read")
        self._require(page_id)
        return {
            "object": "list",
            "results": copy.deepcopy(self._blocks[page_id]),
            "has_more": False,
        }

    async def update_page_content(
        self,
        page_id: str,
        *,
        blocks: list[dict[str, Any]],
        mode: Literal["replace", "append"],
        if_version: int | None,
        editor: str,
    ) -> dict[str, Any]:
        await self._transport("write")
        async with self._write_lock:
            page = self._require(page_id)
            current = page["properties"]["Version"]["number"]
            if if_version is not None and if_version != current:
                raise UpstreamHTTPError(
                    409,
                    body={
                        "object": "error",
                        "code": "conflict_error",
                        "message": f"page is at version {current}, not {if_version}",
                    },
                )
            new_blocks = copy.deepcopy(blocks)
            if mode == "replace":
                self._blocks[page_id] = new_blocks
            else:
                self._blocks[page_id].extend(new_blocks)
            page["properties"]["Version"]["number"] = current + 1
            page["last_edited_time"] = _notion_now(self._clock)
            page["last_edited_by"] = {"object": "user", "name": editor}
            # gateway 一次回傳更新後的 page 與內文，避免「寫入成功、回讀失敗」的半套狀態
            return {"page": copy.deepcopy(page), "results": copy.deepcopy(self._blocks[page_id])}
