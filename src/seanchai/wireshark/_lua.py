"""Plain data as Lua, mechanically and byte for byte: what the rule set's
core reads (APPLICABILITY-2 3.4).

Nothing here knows a rule kind. A value is written by its type alone:
`IKey`, an integer the core compares, as its 9-octet key; `bytes` as octets,
every one outside printable ASCII a three-digit decimal escape, never
decoded; `str` as text (`lua_string`); `Wire` as `"vendor:code"`; `bool`,
`int`; a tuple or list as an array; a mapping as a table keyed in a total
order; a frozenset as a set, each member keyed to `true`; and a dataclass as
a table of its fields under their `lua` names (`_lower.lua`), its `LUA` tag
as `t`, a field left out where it is None or its default. No text is ever
edited after it is written.

`assigned` writes many values, each table that recurs among them often
enough once (`Shared`), named where it recurs: the core reads the same
values, some of them one table where they were copies, none of which it
writes into (docs/consumers.md, the rules)."""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping, Sequence
from typing import Any

from ..ruleset._lower import IKey, Wire
from ._rules import integer_key, lua_bytes, lua_string

# The integers every Lua reads exactly as a number: Lua 5.1's are doubles
# (REVIEW-C S5). A wider one is an `IKey`, written as its 9-octet key.
EXACT = 2**53


def _exact(value: int) -> int:
    if not -EXACT <= value <= EXACT:
        raise ValueError(f"{value} is beyond what every Lua reads exactly: an IKey")
    return value


def _key(key: Any) -> tuple[int, Any]:
    """A total order over table keys: integers, then text. A key is an
    integer, an `IKey`, text or a `Wire`; anything else is refused."""
    if isinstance(key, bool):
        raise TypeError(f"a table key is no boolean: {key!r}")
    if isinstance(key, IKey):
        return (1, integer_key(int(key)))
    if isinstance(key, int):
        return (0, _exact(key))
    if isinstance(key, str | Wire):
        return (1, str(key))
    raise TypeError(f"no Lua table key for {type(key).__name__}: {key!r}")


def _field(key: Any) -> str:
    if isinstance(key, IKey):
        return f"[{integer_key(int(key))}]"
    if isinstance(key, int) and not isinstance(key, bool):
        return f"[{_exact(key)}]"
    return f"[{lua_string(str(key))}]"


def _keyed(keys: Any) -> list[Any]:
    """`keys` in their total order, refusing two written as one key (a
    `Wire` and its text)."""
    found = sorted(keys, key=_key)
    written = [_key(each) for each in found]
    if len(set(written)) != len(written):
        raise ValueError(f"two keys write as one: {found!r}")
    return found


def write(value: Any) -> str:
    """`value` as a Lua expression."""
    return _Writer().write(value)[1]


class _Writer:
    """Writes values; with `counts`, counts each table's text; with
    `shared`, writes each table whose text it holds once, as a line of
    `lines`, and its name where it recurs."""

    def __init__(
        self,
        counts: dict[str, int] | None = None,
        shared: Shared | None = None,
    ) -> None:
        self.counts = counts
        self.shared = shared

    def write(self, value: Any) -> tuple[str, str]:
        """`value`'s text, and what is written for it (its text, or the
        name of a table written once)."""
        if value is None:
            return _same("nil")
        if isinstance(value, bool):
            return _same("true" if value else "false")
        if isinstance(value, IKey):
            return _same(integer_key(int(value)))
        if isinstance(value, int):
            return _same(str(_exact(value)))
        if isinstance(value, bytes):
            return _same(lua_bytes(value))
        if isinstance(value, str):
            return _same(lua_string(value))
        if isinstance(value, Wire):
            return _same(lua_string(str(value)))
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            parts = self._record(value)
        elif isinstance(value, Mapping):
            parts = [(f"{_field(k)}=", self.write(value[k])) for k in _keyed(value)]
        elif isinstance(value, frozenset | set):
            parts = [(f"{_field(k)}=", _same("true")) for k in _keyed(value)]
        elif isinstance(value, tuple | list):
            if any(each is None for each in value):
                raise ValueError("an array holds no nil")
            parts = [("", self.write(each)) for each in value]
        else:
            raise TypeError(f"no Lua for {type(value).__name__}: {value!r}")
        text = "{" + ",".join(key + text for key, (text, _) in parts) + "}"
        if self.counts is not None:
            self.counts[text] = self.counts.get(text, 0) + 1
        if self.shared is None:
            return _same(text)
        written = "{" + ",".join(key + said for key, (_, said) in parts) + "}"
        return text, self.shared.name(text, written)

    def _record(self, value: Any) -> list[tuple[str, tuple[str, str]]]:
        parts = []
        tag = getattr(type(value), "LUA", None)
        if tag is not None:
            parts.append(("t=", _same(lua_string(tag))))
        for each in dataclasses.fields(value):
            if each.name == "LUA":
                continue
            found = getattr(value, each.name)
            if found is None:
                continue
            if each.default is not dataclasses.MISSING and found == each.default:
                continue
            name = each.metadata.get("lua", each.name)
            parts.append((f"{name}=", self.write(found)))
        return parts


def _same(text: str) -> tuple[str, str]:
    return text, text


class Shared:
    """The tables written once, as `S[n]` lines before the first line naming
    them: a table recurring often enough to be shorter so."""

    def __init__(self, local: str, texts: set[str]) -> None:
        self.local = local
        self._texts = texts
        self._names: dict[str, str] = {}
        self.lines: list[str] = []

    def name(self, text: str, written: str) -> str:
        if text not in self._texts:
            return written
        name = self._names.get(text)
        if name is None:
            name = f"{self.local}[{len(self._names) + 1}]"
            self._names[text] = name
            self.lines.append(f"{name}={written}")
        return name


def assigned(assignments: Sequence[tuple[str, Any]], local: str = "S") -> list[str]:
    """Lines `target=value` for each of `assignments` in turn, each table
    recurring among their values written once, as a line `S[n]={...}` (`S`
    is `local`) before the first line naming it, and named where it recurs:
    a table whose copies are longer than its line and its names. The first
    line declares the local. The values read are those `write` writes, some
    tables one where they were copies; none is ever written into."""
    counts: dict[str, int] = {}
    counting = _Writer(counts=counts)
    for _, value in assignments:
        counting.write(value)
    # `S[1234]` is at most this long while there are fewer than 10^5.
    named = len(local) + 7
    texts = {
        text
        for text, count in counts.items()
        if count > 1 and count * (len(text) - named) > len(text) + named + 2
    }
    shared = Shared(local, texts)
    writing = _Writer(shared=shared)
    lines = [f"local {local} = {{}}"]
    for target, value in assignments:
        _, written = writing.write(value)
        lines.extend(shared.lines)
        shared.lines.clear()
        lines.append(f"{target}={written}")
    return lines
