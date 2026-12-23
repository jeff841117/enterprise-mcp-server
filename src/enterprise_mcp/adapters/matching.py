"""三個來源共用的關鍵字比對與評分，讓不同來源的 ``score`` 可以放在一起排序。"""

from __future__ import annotations

import re
from collections.abc import Sequence

# 漢字（含擴充區、相容字）與「々」「〇」
_HAN = r"\u3005\u3007\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U0003ffff"
# 保留帶連字號的業務代碼（ORD-1001、OPS-1024、INC-2026-118）為單一詞；連續的漢字是另一種詞
_TOKEN = re.compile(rf"(?P<han>[{_HAN}]+)|[0-9a-z]+(?:-[0-9a-z]+)*")
_STOPWORDS = frozenset(
    {"a", "an", "and", "are", "for", "in", "is", "of", "on", "or", "the", "to", "with"}
)


def _bigrams(run: str) -> list[str]:
    """中文沒有空白可以斷詞：連續漢字切成相鄰二字詞（退款政策 → 退款、款政、政策）。"""
    return [run[i : i + 2] for i in range(len(run) - 1)] or [run]


def tokenize(text: str) -> list[str]:
    """小寫、去停用字、去重（保留順序）。漢字切成二字詞，只有一個字時保留單字。"""
    seen: dict[str, None] = {}
    for match in _TOKEN.finditer(text.lower()):
        token = match.group()
        if match["han"]:
            seen.update(dict.fromkeys(_bigrams(token)))
        elif token not in _STOPWORDS and (len(token) > 1 or token.isdigit()):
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
