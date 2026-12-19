"""故障注入：讓降級行為可以被穩定地重現與驗證。

注入點在每個來源的「傳輸層」——假 client 送出請求之前、DB adapter 執行 SQL 之前。
注入的故障會被轉成該來源原生的失敗（HTTP 429 / 503、資料庫的 too many connections /
connection refused），再走過 Adapter 真正的錯誤翻譯，所以測的是實際的程式路徑。

設定方式：
- 環境變數（每個來源一個）::

      EMCP_FAULT_ISSUE_TRACKER=rate_limit:retry_after=30
      EMCP_FAULT_KNOWLEDGE_BASE=timeout:delay=10
      EMCP_FAULT_OPERATIONAL_DB=flaky:p=0.3,seed=42,ops=read

- 測試：``container.faults.override(SourceName.KNOWLEDGE_BASE, FaultSpec.parse("timeout"))``。
  狀態屬於 ``FaultInjector`` 實例（每個 container 一個），沒有全域狀態，所以測試之間不會互相污染。
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from enum import StrEnum
from typing import Literal

from pydantic import Field

from ..schemas.common import SourceName, StrictModel

Operation = Literal["read", "write"]
_ALL_OPERATIONS: frozenset[Operation] = frozenset({"read", "write"})


class FaultMode(StrEnum):
    NONE = "none"
    RATE_LIMIT = "rate_limit"  # HTTP 429 / too many connections
    TIMEOUT = "timeout"  # 卡住 delay 秒（可被取消）
    UNAVAILABLE = "unavailable"  # HTTP 503 / connection refused
    FLAKY = "flaky"  # 以機率 p 回 503
    LATENCY = "latency"  # 延遲 ms 毫秒後正常回應


class FaultSpec(StrictModel):
    mode: FaultMode = FaultMode.NONE
    retry_after_sec: float = Field(default=30.0, ge=0)
    delay_sec: float = Field(default=30.0, gt=0)
    latency_ms: int = Field(default=0, ge=0)
    probability: float = Field(default=1.0, ge=0.0, le=1.0)
    seed: int | None = None
    operations: frozenset[Operation] = _ALL_OPERATIONS

    @classmethod
    def parse(cls, text: str) -> FaultSpec:
        """解析 ``mode[:key=value,...]``。未知的模式或參數直接報錯（啟動時就失敗）。"""
        raw = text.strip()
        if not raw:
            return cls()
        mode_text, _, params_text = raw.partition(":")
        try:
            mode = FaultMode(mode_text.strip().lower())
        except ValueError:
            allowed = ", ".join(m.value for m in FaultMode)
            raise ValueError(
                f"unknown fault mode {mode_text!r}; expected one of: {allowed}"
            ) from None

        values: dict[str, object] = {"mode": mode}
        if mode is FaultMode.FLAKY:
            values["probability"] = 0.5
        for pair in filter(None, (p.strip() for p in params_text.split(","))):
            key, sep, value = pair.partition("=")
            if not sep:
                raise ValueError(f"fault parameter {pair!r} must look like key=value")
            key = key.strip().lower()
            value = value.strip()
            if key == "retry_after":
                values["retry_after_sec"] = float(value)
            elif key == "delay":
                values["delay_sec"] = float(value)
            elif key == "ms":
                values["latency_ms"] = int(value)
            elif key == "p":
                values["probability"] = float(value)
            elif key == "seed":
                values["seed"] = int(value)
            elif key == "ops":
                ops = frozenset(o.strip() for o in value.split("|") if o.strip())
                if not ops or not ops <= _ALL_OPERATIONS:
                    raise ValueError("ops must be 'read', 'write' or 'read|write'")
                values["operations"] = ops
            else:
                raise ValueError(f"unknown fault parameter {key!r}")
        return cls.model_validate(values)


class InjectedFault(Exception):  # noqa: N818 - 不是錯誤，是「請模擬這個故障」的訊號
    """由 FaultInjector 丟出；各來源的傳輸層把它轉成自己原生的失敗。"""

    def __init__(self, source: SourceName, mode: FaultMode, retry_after_sec: float) -> None:
        super().__init__(f"injected {mode.value} for {source.value}")
        self.source = source
        self.mode = mode
        self.retry_after_sec = retry_after_sec

    @property
    def is_rate_limit(self) -> bool:
        return self.mode is FaultMode.RATE_LIMIT


class FaultInjector:
    def __init__(self, specs: Mapping[SourceName, FaultSpec] | None = None) -> None:
        self._specs: dict[SourceName, FaultSpec] = {}
        self._rngs: dict[SourceName, random.Random] = {}
        for source, spec in (specs or {}).items():
            self.set(source, spec)

    @classmethod
    def from_strings(cls, specs: Mapping[SourceName, str]) -> FaultInjector:
        return cls({source: FaultSpec.parse(text) for source, text in specs.items()})

    def spec_for(self, source: SourceName) -> FaultSpec:
        return self._specs.get(source, FaultSpec())

    def set(self, source: SourceName, spec: FaultSpec) -> None:
        if spec.mode is FaultMode.NONE:
            self._specs.pop(source, None)
            self._rngs.pop(source, None)
            return
        self._specs[source] = spec
        self._rngs[source] = random.Random(spec.seed)

    def clear(self, source: SourceName | None = None) -> None:
        if source is None:
            self._specs.clear()
            self._rngs.clear()
        else:
            self.set(source, FaultSpec())

    @contextmanager
    def override(self, source: SourceName, spec: FaultSpec) -> Iterator[FaultSpec]:
        """暫時替換單一來源的故障設定；離開時（包含例外）還原成原本的設定。"""
        previous = self._specs.get(source)
        self.set(source, spec)
        try:
            yield spec
        finally:
            self.set(source, previous or FaultSpec())

    async def before_call(self, source: SourceName, operation: Operation) -> None:
        spec = self._specs.get(source)
        if spec is None or operation not in spec.operations:
            return
        if spec.probability < 1.0 and self._rngs[source].random() >= spec.probability:
            return
        if spec.mode is FaultMode.LATENCY:
            await asyncio.sleep(spec.latency_ms / 1000)
        elif spec.mode is FaultMode.TIMEOUT:
            await asyncio.sleep(spec.delay_sec)  # 呼叫端的 wait_for 會在這裡把它取消
        elif spec.mode is FaultMode.RATE_LIMIT:
            raise InjectedFault(source, spec.mode, spec.retry_after_sec)
        else:  # UNAVAILABLE / FLAKY
            raise InjectedFault(source, FaultMode.UNAVAILABLE, spec.retry_after_sec)
