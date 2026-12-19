from __future__ import annotations

import hashlib
import json

import pytest

from enterprise_mcp.security.sanitizer import (
    MAX_ITEMS,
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
