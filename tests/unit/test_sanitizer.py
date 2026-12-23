from __future__ import annotations

import base64
import hashlib
import json

import pytest

from enterprise_mcp.security.sanitizer import (
    MAX_ITEMS,
    MAX_TEXT_LENGTH,
    REDACTED,
    is_sensitive_key,
    mask_email,
    sanitize_payload,
)


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "Password",
        "api_key",
        "apiKey",
        "X-Api-Key",
        "accessToken",
        "client_secret",
        "Authorization",
        "session_cookie",
        "credit_card",
        "cardNumber",
        "ssn",
        "cvv",
        "privateKey",
    ],
)
def test_sensitive_keys_are_detected(key: str) -> None:
    assert is_sensitive_key(key)


@pytest.mark.parametrize("key", ["title", "description", "business_name", "classname", "order_id"])
def test_ordinary_keys_are_kept(key: str) -> None:
    assert not is_sensitive_key(key)


def test_identity_fields_are_not_duplicated_into_payload() -> None:
    assert sanitize_payload({"actor_id": "u-1", "role": "admin", "title": "t"}) == {"title": "t"}


def test_nested_secrets_are_redacted() -> None:
    payload = sanitize_payload(
        {
            "title": "t",
            "auth": {"apiKey": "sk-live-123", "headers": [{"Authorization": "Bearer x"}]},
        }
    )
    assert payload == {
        "title": "t",
        "auth": {"apiKey": REDACTED, "headers": [{"Authorization": REDACTED}]},
    }
    assert "sk-live-123" not in json.dumps(payload)


def test_emails_and_card_numbers_are_masked_inside_text() -> None:
    text = "contact jane.doe@example.com, card 4111 1111 1111 1111, order ORD-1001"
    assert sanitize_payload({"description": text})["description"] == (
        "contact j***@example.com, card ****1111, order ORD-1001"
    )
    assert mask_email("jane.doe@example.com") == "j***@example.com"
    assert mask_email("not-an-email") == REDACTED


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # 前面緊貼非 ASCII 文字：中文、假名也算 \w，不能拿來當邊界
        ("信箱jane.doe@example.com", "信箱j***@example.com"),
        ("請寄jane.doe@example.com給客戶", "請寄j***@example.com給客戶"),
        ("メールjane.doe@example.com", "メールj***@example.com"),
        ("信箱：jane.doe@example.com。", "信箱：j***@example.com。"),
        # 前面是 email 帳號可用的符號
        ("_jane@example.com", "_j***@example.com"),
        (".jane@example.com", ".j***@example.com"),
        ("+jane@example.com", "+j***@example.com"),
        ("-jane@example.com", "-j***@example.com"),
        ("信箱__jane.doe@example.com", "信箱__j***@example.com"),
        # 一段文字裡有兩個
        ("由amy@example.com轉給bob@example.org處理", "由a***@example.com轉給b***@example.org處理"),
        ("amy@example.com,bob@example.org", "a***@example.com,b***@example.org"),
        # 兩個直接相連：前一個的網域同時也是後一個的帳號開頭
        ("amy@example.com-bob@example.org", "a***@e***@example.org"),
        ("信箱amy@example.com.bob@example.org", "信箱a***@e***@example.org"),
    ],
)  # fmt: skip
def test_emails_are_masked_wherever_they_touch_other_text(text: str, expected: str) -> None:
    assert sanitize_payload({"description": text}) == {"description": expected}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("jane.doe\uff20example.com", "j***\uff20example.com"),
        ("信箱jane.doe\uff20example.com收不到信", "信箱j***\uff20example.com收不到信"),
        ("_jane\uff20example.com", "_j***\uff20example.com"),
        # 同一段文字裡半形與全形各一個
        ("amy@example.com轉給bob\uff20example.org", "a***@example.com轉給b***\uff20example.org"),
        # 直接相連且混用
        ("amy@example.com-bob\uff20example.org", "a***@e***\uff20example.org"),
        ("信箱amy\uff20example.com.bob@example.org", "信箱a***\uff20e***@example.org"),
    ],
)  # fmt: skip
def test_emails_typed_with_a_fullwidth_at_sign_are_masked(text: str, expected: str) -> None:
    """\uff20 是全形的 @，中文輸入法很容易打出來；輸出保留原本的符號。"""
    assert sanitize_payload({"description": text}) == {"description": expected}


@pytest.mark.parametrize(
    "text", ["\uff20example.com", "jane\uff20localhost", "提到\uff20jane的留言"]
)
def test_a_fullwidth_at_sign_outside_an_email_is_kept(text: str) -> None:
    assert sanitize_payload({"description": text}) == {"description": text}


@pytest.mark.parametrize("text", ["@example.com", "jane@localhost", "提到@jane的留言", "a @ b.com"])
def test_text_that_is_not_an_email_is_kept(text: str) -> None:
    assert sanitize_payload({"description": text}) == {"description": text}


def test_long_text_is_replaced_by_length_and_hash() -> None:
    content = "secret runbook line\n" * 50
    stored = sanitize_payload({"content": content})["content"]
    assert stored == {
        "redacted": "long_text",
        "length": len(content),
        "sha256": hashlib.sha256(content.encode()).hexdigest(),
    }


def test_depth_and_size_are_bounded() -> None:
    deep: dict = {"v": 1}
    for _ in range(10):
        deep = {"n": deep}
    stored = json.dumps(sanitize_payload({"deep": deep}))
    assert "[TRUNCATED_DEPTH]" in stored

    many = sanitize_payload({"labels": [str(i) for i in range(MAX_ITEMS + 5)]})["labels"]
    assert len(many) == MAX_ITEMS + 1
    assert many[-1] == "[TRUNCATED 5 items]"


def test_output_is_always_json_safe() -> None:
    payload = sanitize_payload(
        {"ratio": float("nan"), "blob": b"\x00\x01", "text": "a\x00b\ud800c", "ok": True, "n": None}
    )
    assert payload == {"ratio": "nan", "blob": "<bytes>", "text": "ab?c", "ok": True, "n": None}
    json.dumps(payload, ensure_ascii=False).encode("utf-8")  # 不可丟例外


# ---------- 內嵌在一般文字裡的金鑰 ----------
# 假金鑰一律在執行時組出來：原始碼裡沒有完整的樣式，提交時的金鑰掃描才不會誤判。


def _b64url(data: object) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _pem(kind: str, *, closed: bool = True) -> str:
    marker = f"{kind}PRIVATE" + " KEY-----"
    body = "\n".join(["Zm9v" * 10, "YmFy" * 2])
    return f"-----BEGIN {marker}\n{body}" + (f"\n-----END {marker}" if closed else "")


FAKE_BODY = "x7Qz" * 6
FAKE_SK = "-".join(("sk", FAKE_BODY))
FAKE_JWT = ".".join((_b64url({"alg": "HS256"}), _b64url({"sub": "u-1"}), "c2ln" * 6))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"rotate {FAKE_SK} today", "rotate [REDACTED] today"),
        (f"key={'-'.join(('sk', 'proj', FAKE_BODY))}", "key=[REDACTED]"),
        (f"key={'-'.join(('sk', 'ant', 'api03', FAKE_BODY))}.", "key=[REDACTED]."),
        (f"金鑰{FAKE_SK}已外洩", "金鑰[REDACTED]已外洩"),  # 中文緊貼著金鑰，沒有空白
        (f"session {FAKE_JWT} expired", "session [REDACTED] expired"),
        (f"權杖是{FAKE_JWT}。", "權杖是[REDACTED]。"),
        (f"Authorization: Bearer {FAKE_JWT}", "Authorization: Bearer [REDACTED]"),
        (f"-H 'authorization: bearer {FAKE_BODY}'", "-H 'authorization: bearer [REDACTED]'"),
        (f"請帶Bearer {FAKE_BODY}呼叫", "請帶Bearer [REDACTED]呼叫"),
        (f"Bearer 12|{FAKE_BODY}", "Bearer [REDACTED]"),
        (f"old key:\n{_pem('')}\nplease revoke", "old key:\n[REDACTED]\nplease revoke"),
        (f"{_pem('EC ')} and {_pem('OPENSSH ')}", "[REDACTED] and [REDACTED]"),
        (_pem("RSA ").replace("\n", "\\n"), "[REDACTED]"),  # 貼在 JSON 裡，換行被跳脫
        (f"log: {_pem('RSA ', closed=False)}", "log: [REDACTED]"),  # 被截斷，沒有結尾標記
    ],
)  # fmt: skip
def test_secrets_inside_text_are_redacted(text: str, expected: str) -> None:
    assert len(text) <= MAX_TEXT_LENGTH  # 超過就只存雜湊，測不到樣式比對
    assert sanitize_payload({"description": text}) == {"description": expected}


def test_a_secret_containing_a_card_like_number_is_fully_redacted() -> None:
    key = "-".join(("sk", "ab" + "4111" * 4 + "cdefgh"))
    assert sanitize_payload({"note": f"use {key}"}) == {"note": "use [REDACTED]"}


@pytest.mark.parametrize(
    "text",
    [
        "task-force-planning-document-2026",  # 字尾剛好是 sk-
        "locale sk-SK, package sk-learn",
        "the bearer of this note",
        "rotate bearer tokens weekly",
        "ORD-1001 / INC-2026-118 / CUST-1001",
        "-----BEGIN CERTIFICATE-----",
        "退款政策：三十天內可全額退款",
    ],
)
def test_ordinary_text_is_not_redacted(text: str) -> None:
    assert sanitize_payload({"description": text}) == {"description": text}
