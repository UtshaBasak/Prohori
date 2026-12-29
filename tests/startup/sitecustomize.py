# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Python reads this before a program that a test starts (tests/conftest.py puts it in the way): the
program does not find a Prohori service that is really installed on the PC. It costs nothing until
the client of the service is imported."""

import sys
from importlib.abc import Loader, MetaPathFinder
from importlib.machinery import ModuleSpec, PathFinder
from types import ModuleType
from typing import Any

CLIENTS = {"prohori.endpoint.service.pipe": "PRODUCTION_PIPE_BLOCKED"}
if sys.platform == "linux":  # on a Mac the same module refuses even to be asked
    CLIENTS = {"prohori.endpoint.service.linux": "REAL_SERVICE_BLOCKED"}


class Blocked(Loader):
    def __init__(self, loader: Loader, flag: str) -> None:
        self.loader = loader
        self.flag = flag

    def create_module(self, spec: ModuleSpec) -> ModuleType | None:
        return self.loader.create_module(spec)

    def exec_module(self, module: ModuleType) -> None:
        self.loader.exec_module(module)
        if not hasattr(module, self.flag):
            raise ImportError(f"{module.__name__} has no {self.flag} any more")
        setattr(module, self.flag, True)


class Finder(MetaPathFinder):
    def find_spec(self, name: str, path: Any, target: Any = None) -> ModuleSpec | None:
        flag = CLIENTS.get(name)
        spec = PathFinder.find_spec(name, path, target) if flag else None
        if spec is not None and spec.loader is not None and flag is not None:
            spec.loader = Blocked(spec.loader, flag)
        return spec


sys.meta_path.insert(0, Finder())
