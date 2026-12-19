"""pytest 外掛：依 EMCP_MUTANT 把突變套進 enterprise_mcp（只改記憶體，不動檔案）。

在外掛被載入時就套用，早於 conftest 與任何測試模組的 import。其他模組用
``from x import y`` 拿到的舊函式或類別，會被換成突變後的版本。
"""

from __future__ import annotations

import importlib
import inspect
import os
import re
import sys
from collections import defaultdict

from mutants import MUTANTS


def _apply(module_name: str, patches: list[tuple[str, str]]) -> None:
    module = importlib.import_module(module_name)
    source = inspect.getsource(module)
    for pattern, replacement in patches:
        source, count = re.subn(pattern, replacement, source, flags=re.S)
        if count == 0:
            raise RuntimeError(f"mutation pattern not found in {module_name}: {pattern!r}")

    defined_here = {
        name: obj
        for name, obj in vars(module).items()
        if (inspect.isfunction(obj) or inspect.isclass(obj)) and obj.__module__ == module_name
    }
    exec(compile(source, module.__file__, "exec"), module.__dict__)  # noqa: S102 - 突變測試

    swapped = {
        id(old): module.__dict__[name]
        for name, old in defined_here.items()
        if module.__dict__.get(name) is not old
    }
    for other_name, other in list(sys.modules.items()):
        if other is module or not other_name.startswith("enterprise_mcp"):
            continue
        for attr, value in list(vars(other).items()):
            replacement = swapped.get(id(value))
            if replacement is not None:
                setattr(other, attr, replacement)


def _apply_mutant(name: str) -> None:
    by_module: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for module_name, pattern, replacement in MUTANTS[name].patches:
        by_module[module_name].append((pattern, replacement))
    for module_name, patches in by_module.items():
        _apply(module_name, patches)


if os.environ.get("EMCP_MUTANT"):
    _apply_mutant(os.environ["EMCP_MUTANT"])
