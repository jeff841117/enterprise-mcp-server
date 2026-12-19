"""故障注入器：DSL 解析、單一來源開關、還原、實例之間不共享狀態。"""

from __future__ import annotations

import asyncio
import time

import pytest
from pydantic import ValidationError

from enterprise_mcp.adapters.faults import FaultInjector, FaultMode, FaultSpec, InjectedFault
from enterprise_mcp.config import Settings
from enterprise_mcp.schemas import SourceName

IT, KB, DB = SourceName.ISSUE_TRACKER, SourceName.KNOWLEDGE_BASE, SourceName.OPERATIONAL_DB


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", {"mode": FaultMode.NONE}),
        ("none", {"mode": FaultMode.NONE}),
        ("rate_limit", {"mode": FaultMode.RATE_LIMIT, "retry_after_sec": 30.0}),
        ("rate_limit:retry_after=12", {"mode": FaultMode.RATE_LIMIT, "retry_after_sec": 12.0}),
        (" RATE_LIMIT : retry_after = 5 ", {"mode": FaultMode.RATE_LIMIT, "retry_after_sec": 5.0}),
        ("timeout:delay=0.5", {"mode": FaultMode.TIMEOUT, "delay_sec": 0.5}),
        ("unavailable", {"mode": FaultMode.UNAVAILABLE}),
        ("flaky", {"mode": FaultMode.FLAKY, "probability": 0.5}),
        ("flaky:p=0.3,seed=42", {"mode": FaultMode.FLAKY, "probability": 0.3, "seed": 42}),
        ("latency:ms=250", {"mode": FaultMode.LATENCY, "latency_ms": 250}),
        ("timeout:ops=read", {"mode": FaultMode.TIMEOUT, "operations": frozenset({"read"})}),
    ],
)
def test_parse(text: str, expected: dict) -> None:
    spec = FaultSpec.parse(text)
    for key, value in expected.items():
        assert getattr(spec, key) == value


@pytest.mark.parametrize(
    "text",
    [
        "explode",
        "rate_limit:retry_after",
        "rate_limit:foo=1",
        "flaky:p=2",
        "timeout:ops=delete",
        "timeout:delay=0",
    ],
)
def test_parse_rejects_bad_specs(text: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - ValidationError 也是 ValueError
        FaultSpec.parse(text)


def test_settings_refuse_to_start_with_a_bad_fault_spec() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, fault_issue_tracker="explode")


def test_environment_variable_configures_exactly_one_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("ISSUE_TRACKER", "KNOWLEDGE_BASE", "OPERATIONAL_DB"):
        monkeypatch.delenv(f"EMCP_FAULT_{name}", raising=False)
    monkeypatch.setenv("EMCP_FAULT_KNOWLEDGE_BASE", "timeout:delay=7")

    injector = FaultInjector.from_strings(Settings(_env_file=None).fault_specs())
    assert injector.spec_for(KB).mode is FaultMode.TIMEOUT
    assert injector.spec_for(KB).delay_sec == 7
    assert injector.spec_for(IT).mode is FaultMode.NONE
    assert injector.spec_for(DB).mode is FaultMode.NONE


async def test_rate_limit_carries_retry_after_and_unavailable_raises() -> None:
    injector = FaultInjector(
        {IT: FaultSpec.parse("rate_limit:retry_after=9"), DB: FaultSpec.parse("unavailable")}
    )
    with pytest.raises(InjectedFault) as caught:
        await injector.before_call(IT, "read")
    assert caught.value.is_rate_limit and caught.value.retry_after_sec == 9
    with pytest.raises(InjectedFault) as caught:
        await injector.before_call(DB, "write")
    assert caught.value.mode is FaultMode.UNAVAILABLE


async def test_faults_target_a_single_source() -> None:
    injector = FaultInjector({IT: FaultSpec.parse("rate_limit")})
    await injector.before_call(KB, "read")  # 其他來源不受影響
    await injector.before_call(DB, "write")
    with pytest.raises(InjectedFault):
        await injector.before_call(IT, "read")


async def test_override_restores_previous_spec_even_when_the_block_raises() -> None:
    base = FaultSpec.parse("latency:ms=1")
    injector = FaultInjector({KB: base})
    with pytest.raises(RuntimeError), injector.override(KB, FaultSpec.parse("unavailable")):
        assert injector.spec_for(KB).mode is FaultMode.UNAVAILABLE
        raise RuntimeError("test body failed")
    assert injector.spec_for(KB) == base

    with injector.override(IT, FaultSpec.parse("rate_limit")):
        pass
    assert injector.spec_for(IT).mode is FaultMode.NONE  # 原本沒設定 → 還原成沒設定


def test_injectors_do_not_share_state() -> None:
    a, b = FaultInjector(), FaultInjector()
    a.set(IT, FaultSpec.parse("rate_limit"))
    assert b.spec_for(IT).mode is FaultMode.NONE


async def test_flaky_is_reproducible_with_a_seed() -> None:
    async def pattern() -> list[bool]:
        injector = FaultInjector({DB: FaultSpec.parse("flaky:p=0.3,seed=42")})
        outcomes = []
        for _ in range(200):
            try:
                await injector.before_call(DB, "read")
                outcomes.append(True)
            except InjectedFault:
                outcomes.append(False)
        return outcomes

    first, second = await pattern(), await pattern()
    assert first == second
    assert 0.2 < first.count(False) / len(first) < 0.4


async def test_operation_scoping() -> None:
    injector = FaultInjector({KB: FaultSpec.parse("unavailable:ops=write")})
    await injector.before_call(KB, "read")
    with pytest.raises(InjectedFault):
        await injector.before_call(KB, "write")


async def test_timeout_mode_is_cancellable_by_the_caller() -> None:
    injector = FaultInjector({KB: FaultSpec.parse("timeout:delay=30")})
    started = time.perf_counter()
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(injector.before_call(KB, "read"), timeout=0.05)
    assert time.perf_counter() - started < 1.0


async def test_latency_mode_delays_then_succeeds() -> None:
    injector = FaultInjector({IT: FaultSpec.parse("latency:ms=120")})
    started = time.perf_counter()
    await injector.before_call(IT, "read")
    assert time.perf_counter() - started >= 0.1
