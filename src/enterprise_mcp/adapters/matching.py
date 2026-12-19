"""三個來源共用的關鍵字比對與評分，讓不同來源的 ``score`` 可以放在一起排序。"""

from __future__ import annotations

import re
from collections.abc import Sequence

# 保留帶連字號的業務代碼（ORD-1001、OPS-1024、INC-2026-118）為單一詞
_TOKEN = re.compile(r"[0-9a-z]+(?:-[0-9a-z]+)*")
_STOPWORDS = frozenset(
    {"a", "an", "and", "are", "for", "in", "is", "of", "on", "or", "the", "to", "with"}
)


def tokenize(text: str) -> list[str]:
    """小寫、去停用字、去重（保留順序）。"""
    seen: dict[str, None] = {}
    for token in _TOKEN.findall(text.lower()):
        if token not in _STOPWORDS and (len(token) > 1 or token.isdigit()):
            seen.setdefault(token, None)
    return list(seen)


def score(tokens: Sequence[str], fields: Sequence[tuple[str, float]]) -> float:
    """每個查詢詞取它命中欄位的最高權重，再對詞數取平均。權重 ≤ 1，所以結果在 0..1。"""
    if not tokens:
        return 0.0
    lowered = [(text.lower(), weight) for text, weight in fields]
    total = sum(max((w for text, w in lowered if token in text), default=0.0) for token in tokens)
    return round(total / len(tokens), 4)


def snippet(text: str, tokens: Sequence[str], width: int = 180) -> str:
    """擷取第一個命中位置附近的文字；沒命中就取開頭。"""
    flat = " ".join(text.split())
    if len(flat) <= width:
        return flat
    lowered = flat.lower()
    hits = [i for i in (lowered.find(t) for t in tokens) if i >= 0]
    start = max(0, min(hits) - width // 3) if hits else 0
    end = min(len(flat), start + width)
    start = max(0, end - width)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(flat) else ""
    return f"{prefix}{flat[start:end].strip()}{suffix}"
