"""內建假資料。三個來源圍繞同一個事故（INC-2026-118）、客戶（Northwind Logistics / CUST-1001）
與訂單（ORD-1001）彼此關聯，讓跨源搜尋能同時命中三邊。"""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any


def load_seed(name: str) -> dict[str, Any]:
    raw = files("enterprise_mcp").joinpath(f"seed/{name}.json").read_text(encoding="utf-8")
    data: dict[str, Any] = json.loads(raw)
    return data
