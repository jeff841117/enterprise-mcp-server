"""Knowledge Base Adapter：Notion 方言（page + blocks）→ ``ContextItem`` / ``KbPage``。"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from ...schemas.common import Permission, SourceName
from ...schemas.context import ContextItem, KbPageAttributes
from ...schemas.knowledge import KbPage, KbUpdateMode
from ..base import InvalidRequestError, UpstreamHTTPError, translate_http_error
from ..matching import score, snippet, tokenize
from .client import FakeKnowledgeBaseClient, block_text, notion_block

_MARKDOWN_PREFIX = {"heading_2": "## ", "bulleted_list_item": "- ", "paragraph": ""}


def blocks_to_markdown(blocks: list[Mapping[str, Any]]) -> str:
    lines = []
    for block in blocks:
        prefix = _MARKDOWN_PREFIX.get(block["type"])
        if prefix is not None:  # 不認得的 block 類型（圖片、嵌入…）略過
            lines.append(prefix + block_text(dict(block)))
    return "\n".join(lines)


def markdown_to_blocks(markdown: str) -> list[dict[str, Any]]:
    blocks = []
    for line in (raw.strip() for raw in markdown.splitlines()):
        if not line:
            continue
        if line.startswith("## "):
            blocks.append(notion_block("heading_2", line[3:].strip()))
        elif line.startswith(("- ", "* ")):
            blocks.append(notion_block("bulleted_list_item", line[2:].strip()))
        else:
            blocks.append(notion_block("paragraph", line))
    return blocks


def parse_notion_datetime(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(UTC)


def _title(page: Mapping[str, Any]) -> str:
    return "".join(part["plain_text"] for part in page["properties"]["title"]["title"])


class KnowledgeBaseAdapter:
    name = SourceName.KNOWLEDGE_BASE

    def __init__(self, client: FakeKnowledgeBaseClient) -> None:
        self._client = client

    async def _call(self, coro: Any) -> Any:
        try:
            return await coro
        except UpstreamHTTPError as exc:
            raise translate_http_error(self.name, exc) from exc

    def _to_kb_page(self, page: Mapping[str, Any], markdown: str) -> KbPage:
        props = page["properties"]
        return KbPage(
            page_id=page["id"],
            title=_title(page),
            space=props["Space"]["select"]["name"],
            content_preview=markdown[:1000],
            version=props["Version"]["number"],
            last_edited_by=page["last_edited_by"].get("name", "unknown"),
            last_edited_at=parse_notion_datetime(page["last_edited_time"]),
            url=page["url"],
        )

    async def search(
        self, query: str, *, limit: int, permissions: frozenset[Permission]
    ) -> list[ContextItem]:
        raw = await self._call(self._client.search(query, page_size=max(limit * 2, limit)))
        tokens = tokenize(query)
        items = []
        for page in raw["results"]:
            children = await self._call(self._client.list_block_children(page["id"]))
            markdown = blocks_to_markdown(children["results"])
            kb_page = self._to_kb_page(page, markdown)
            relevance = score(tokens, [(kb_page.title, 1.0), (markdown, 0.6)])
            if relevance <= 0:
                continue
            items.append(
                ContextItem(
                    source=self.name,
                    source_ref=kb_page.page_id,
                    title=kb_page.title,
                    snippet=snippet(markdown, tokens),
                    url=kb_page.url,
                    score=relevance,
                    updated_at=kb_page.last_edited_at,
                    attributes=KbPageAttributes(
                        page_id=kb_page.page_id,
                        space=kb_page.space,
                        version=kb_page.version,
                        last_edited_by=kb_page.last_edited_by,
                    ),
                )
            )
        items.sort(key=lambda item: (item.score, item.updated_at), reverse=True)
        return items[:limit]

    async def update_page(
        self,
        *,
        page_id: str,
        content: str,
        mode: KbUpdateMode,
        expected_version: int | None,
        editor: str,
    ) -> KbPage:
        blocks = markdown_to_blocks(content)
        if not blocks:
            raise InvalidRequestError(self.name, "content has no text")
        updated = await self._call(
            self._client.update_page_content(
                page_id,
                blocks=blocks,
                mode=mode.value,
                if_version=expected_version,
                editor=editor,
            )
        )
        return self._to_kb_page(updated["page"], blocks_to_markdown(updated["results"]))
