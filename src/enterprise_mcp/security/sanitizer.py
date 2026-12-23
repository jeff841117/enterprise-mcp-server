"""稽核 payload 遮罩：稽核要能證明「誰做了什麼」，但不能變成另一個外洩點。

規則：
- ``actor_id`` / ``role`` 有獨立欄位，不進 payload。
- 敏感鍵名 → ``[REDACTED]``（不分大小寫、camelCase / kebab-case 都認得）。
- 文字中的金鑰 → ``[REDACTED]``：PEM 私鑰、``Bearer …``、JWT、``sk-…``。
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
# 前面不設邊界：中文也算 \w，「信箱jane@…」「_jane@…」會因此整個不匹配。
# 網域只往前看、不吃掉：兩個 email 直接相連時，前一個的網域也是後一個的帳號開頭。
# \uff20 是全形的 @，中文輸入法很容易打出來。
_EMAIL = re.compile(
    r"([A-Za-z0-9])[A-Za-z0-9._%+-]*(?=[@\uff20][A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})"
)
_CARD_NUMBER = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

# 內嵌在文字裡的金鑰。寧可多遮：漏掉的代價是金鑰外洩，多遮只是少看到一個字。
# 邊界用 ASCII 字元判斷，不用 \b：中文也算 \w，「金鑰sk-…」中間沒有 \b。
_PEM_LABEL = r"(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
_SECRETS: tuple[tuple[re.Pattern[str], str], ...] = (
    # 沒有結尾標記（被截斷）時遮到文字結束
    (re.compile(rf"-----BEGIN {_PEM_LABEL}.*?(?:-----END {_PEM_LABEL}|\Z)", re.DOTALL), REDACTED),
    # 至少 8 個字，或含有數字：「bearer of」「bearer tokens」不是金鑰
    (
        re.compile(
            r"(?<![A-Za-z0-9])(Bearer)\s+"
            r"(?:[A-Za-z0-9._~+/=|:-]{8,}|(?=[A-Za-z._~+/=|:-]*[0-9])[A-Za-z0-9._~+/=|:-]+)",
            re.IGNORECASE,
        ),
        rf"\1 {REDACTED}",
    ),
    # JWT / JWE：標頭是 base64url 的 '{"'，也就是 eyJ；JWE 可能有空的一段（連續兩個點）
    (re.compile(r"eyJ[A-Za-z0-9_-]+(?:\.{1,2}[A-Za-z0-9_-]+){1,4}"), REDACTED),
    # 至少 16 個字，或 8 個字以上且含有數字：「sk-SK」「sk-learn」不是金鑰
    (
        re.compile(
            r"(?<![A-Za-z0-9])sk-"
            r"(?:[A-Za-z0-9_-]{16,}|(?=[A-Za-z_-]*[0-9])[A-Za-z0-9_-]{8,})"
        ),
        REDACTED,
    ),
)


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
    text = clean_text(text)
    for pattern, replacement in _SECRETS:  # 要在卡號之前：金鑰裡的長數字先被改掉就認不出來了
        text = pattern.sub(replacement, text)
    text = _EMAIL.sub(r"\1***", text)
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
