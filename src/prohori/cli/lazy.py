# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Commands that are loaded when they are called.

``prohori`` has more than a hundred commands. Loading the code of all of them took over a second
before any of them began, ``--version`` included. The root group knows only their names and where
they are; ``prohori --help`` loads them all, since it shows what each one is for.
"""

from collections.abc import ItemsView, Iterator, Mapping, MutableMapping, ValuesView
from importlib import import_module
from typing import Any

import typer
from typer.core import TyperGroup
from typer.main import get_command, get_group

#: Where the commands are: their name, and ``module:attribute`` of a function or a Typer group.
Places = Mapping[str, str]


def load(name: str, place: str) -> Any:  # noqa: ANN401 - Typer's own command types are private
    """The command ``name`` as Typer builds it."""
    module, _, attribute = place.partition(":")
    found = getattr(import_module(module), attribute)
    if isinstance(found, typer.Typer):
        return get_group(found)
    alone = typer.Typer(add_completion=False)
    alone.command(name)(found)
    return get_command(alone)


class LazyCommands(MutableMapping[str, Any]):
    """The commands by name, each built when it is first asked for."""

    def __init__(self, ready: Mapping[str, Any], places: Places) -> None:
        self._ready = dict(ready)
        self._names = dict.fromkeys((*ready, *places))
        self._places = places

    def __getitem__(self, name: str) -> Any:  # noqa: ANN401
        if name not in self._ready:
            self._ready[name] = load(name, self._places[name])
        return self._ready[name]

    def __setitem__(self, name: str, command: Any) -> None:  # noqa: ANN401
        self._ready[name] = command
        self._names[name] = None

    def __delitem__(self, name: str) -> None:
        del self._names[name]
        self._ready.pop(name, None)

    def __contains__(self, name: object) -> bool:  # the inherited one would load it
        return name in self._names

    def __iter__(self) -> Iterator[str]:
        return iter(tuple(self._names))

    def __len__(self) -> int:
        return len(self._names)

    def items(self) -> ItemsView[str, Any]:
        return {name: self[name] for name in self}.items()

    def values(self) -> ValuesView[Any]:
        return {name: self[name] for name in self}.values()


def lazy_group(places: Places) -> type[TyperGroup]:
    """A group class whose commands are those of ``places`` and the ones registered as usual."""

    class LazyGroup(TyperGroup):
        def __init__(self, **settings: Any) -> None:  # noqa: ANN401 - what Typer passes on
            super().__init__(**settings)
            self.commands = LazyCommands(self.commands, places)

    return LazyGroup
