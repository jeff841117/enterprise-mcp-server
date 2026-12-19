"""突變測試：故意弄壞關鍵機制，確認對應的測試會失敗。

    python scripts/mutation_check.py              # 全部
    python scripts/mutation_check.py --only gather-raises

每個突變先跑一次「沒有突變」的基準（那些測試必須通過），再套上突變重跑（必須有測試失敗）。
需要 PostgreSQL 的突變只在設定了 EMCP_TEST_POSTGRES 時執行。
任何突變沒被抓到，結束碼為 1。
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

from mutants import MUTANTS, Mutant  # noqa: E402

_SUMMARY = re.compile(r"(\d+) (passed|failed|error|errors|skipped|deselected)")


def _pytest(mutant: Mutant, *, mutated: bool) -> tuple[int, dict[str, int], float]:
    env = {k: v for k, v in os.environ.items() if k != "EMCP_MUTANT"}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(SCRIPTS), env.get("PYTHONPATH")]))
    if mutated:
        env["EMCP_MUTANT"] = mutant.name
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        "-p",
        "mutation_plugin",
    ]
    started = time.perf_counter()
    proc = subprocess.run(  # noqa: S603 - 固定的指令
        [*command, *mutant.pytest_args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
    )
    counts: dict[str, int] = {}
    for number, kind in _SUMMARY.findall(proc.stdout.splitlines()[-1] if proc.stdout else ""):
        counts[kind.rstrip("s") if kind == "errors" else kind] = int(number)
    return proc.returncode, counts, time.perf_counter() - started


def main() -> int:
    parser = argparse.ArgumentParser(description="Run mutation checks.")
    parser.add_argument("--only", action="append", choices=sorted(MUTANTS))
    args = parser.parse_args()
    selected = [MUTANTS[name] for name in (args.only or MUTANTS)]
    has_postgres = bool(os.environ.get("EMCP_TEST_POSTGRES"))

    survived = 0
    print(f"{'mutant':<26} {'stage':<8} {'baseline':<10} {'mutated':<22} verdict")
    for mutant in selected:
        if mutant.needs_postgres and not has_postgres:
            skipped = "SKIPPED (no EMCP_TEST_POSTGRES)"
            print(f"{mutant.name:<26} {mutant.stage:<8} {'-':<10} {'-':<22} {skipped}")
            continue
        base_code, base, _ = _pytest(mutant, mutated=False)
        code, counts, took = _pytest(mutant, mutated=True)
        failed = counts.get("failed", 0) + counts.get("error", 0)
        if base_code != 0:
            verdict = "INVALID (baseline failed)"
            survived += 1
        elif code == 1 and failed > 0:
            verdict = "CAUGHT"
        else:
            verdict = f"SURVIVED (exit {code})"
            survived += 1
        mutated = f"{failed} failed / {counts.get('passed', 0)} passed"
        baseline = f"{base.get('passed', 0)} passed"
        print(
            f"{mutant.name:<26} {mutant.stage:<8} {baseline:<10} {mutated:<22} {verdict}"
            f"  [{took:.1f}s]"
        )
        print(f"{'':<26} {mutant.description}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
