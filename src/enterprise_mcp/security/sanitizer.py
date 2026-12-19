"""稽核 payload 遮罩：稽核要能證明「誰做了什麼」，但不能變成另一個外洩點。

規則：
- ``actor_id`` / ``role`` 有獨立欄位，不進 payload。
- 敏感鍵名 → ``[REDACTED]``（不分大小寫、camelCase / kebab-case 都認得）。
- 文字中的 email → ``j***@example.com``；13–19 位數字（可含空白或 -）→ ``****1234``。
- 長文字（> 256 字）→ 只留長度與 sha256：證明寫了什麼，但不把內容複製進稽核庫。
- 巢狀深度、list 長度有上限；非 JSON 型別轉成型別名稱。
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Mapping
from typing import Any

from pydantic import JsonValue

REDACTED = "[REDACTED]"
MAX_TEXT_LENGTH = 256
MAX_DEPTH = 5
MAX_ITEMS = 50
MAX_KEY_LENGTH = 64

EXCLUDED_TOP_LEVEL_KEYS = frozenset({"actor_id", "role"})

# 以「去掉分隔符的小寫鍵名」做子字串比對
_SENSITIVE_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "privatekey",
    "creditcard",
    "cardnumber",
)
# 太短、容易誤判的字只做「完整片段」比對（避免 business_name 裡的 ssn）
_SENSITIVE_WHOLE_TOKENS = frozenset({"ssn", "cvv", "cvc", "pin"})

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_KEY_SEPARATORS = re.compile(r"[_\-\s.]+")
_EMAIL = re.compile(
    r"(?<![\w.+-])([A-Za-z0-9])[A-Za-z0-9._%+-]*@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})"
)
_CARD_NUMBER = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def is_sensitive_key(key: str) -> bool:
    tokens = [t for t in _KEY_SEPARATORS.split(_CAMEL_BOUNDARY.sub("_", key).lower()) if t]
    compact = "".join(tokens)
    return any(part in compact for part in _SENSITIVE_SUBSTRINGS) or any(
        token in _SENSITIVE_WHOLE_TOKENS for token in tokens
    )


def mask_email(email: str) -> str:
    local, sep, domain = email.partition("@")
    if not sep or not local or not domain:
        return REDACTED
    return f"{local[0]}***@{domain}"


def clean_text(text: str) -> str:
    """孤立的 surrogate 無法編碼成 UTF-8，也不能進 JSONB；NUL 字元 PostgreSQL 不收。"""
    return text.encode("utf-8", "replace").decode("utf-8").replace("\x00", "")


def _mask_card(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    return f"****{digits[-4:]}"


def _sanitize_text(text: str) -> JsonValue:
    if len(text) > MAX_TEXT_LENGTH:
        digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        return {"redacted": "long_text", "length": len(text), "sha256": digest}
    text = _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", clean_text(text))
    return _CARD_NUMBER.sub(_mask_card, text)


def _clean_key(key: object) -> str:
    return clean_text(str(key))[:MAX_KEY_LENGTH]


def _sanitize_value(value: Any, *, key: str | None, depth: int) -> JsonValue:
    if key is not None and is_sensitive_key(key):
        return REDACTED
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return _sanitize_text(value)
    if depth >= MAX_DEPTH:
        return "[TRUNCATED_DEPTH]"
    if isinstance(value, Mapping):
        items = list(value.items())
        result: dict[str, JsonValue] = {
            _clean_key(k): _sanitize_value(v, key=str(k), depth=depth + 1)
            for k, v in items[:MAX_ITEMS]
        }
        if len(items) > MAX_ITEMS:
            result["_truncated_items"] = len(items) - MAX_ITEMS
        return result
    if isinstance(value, list | tuple | set | frozenset):
        elements = list(value)
        out: list[JsonValue] = [
            _sanitize_value(v, key=None, depth=depth + 1) for v in elements[:MAX_ITEMS]
        ]
        if len(elements) > MAX_ITEMS:
            out.append(f"[TRUNCATED {len(elements) - MAX_ITEMS} items]")
        return out
    return f"<{type(value).__name__}>"


def sanitize_payload(arguments: object) -> dict[str, JsonValue]:
    """把工具的原始參數轉成可以安全寫進稽核庫的 JSON 物件。"""
    if not isinstance(arguments, Mapping):
        return {"_raw": _sanitize_value(arguments, key=None, depth=1)}
    items = [(k, v) for k, v in arguments.items() if k not in EXCLUDED_TOP_LEVEL_KEYS]
    result: dict[str, JsonValue] = {
        _clean_key(k): _sanitize_value(v, key=str(k), depth=1) for k, v in items[:MAX_ITEMS]
    }
    if len(items) > MAX_ITEMS:
        result["_truncated_items"] = len(items) - MAX_ITEMS
    return result
