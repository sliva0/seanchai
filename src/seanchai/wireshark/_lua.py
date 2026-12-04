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
edited after it is written."""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from typing import Any

from ..ruleset._lower import IKey, Wire
from ._rules import _octets as lua_bytes
from ._rules import integer_key, lua_string


def _key(key: Any) -> tuple[int, Any]:
    """A total order over table keys: integers, then text."""
    if isinstance(key, bool):
        raise TypeError(f"a table key is no boolean: {key!r}")
    if isinstance(key, int):
        return (0, key)
    return (1, str(key))


def _field(key: Any) -> str:
    if isinstance(key, int) and not isinstance(key, bool):
        return f"[{key}]"
    return f"[{lua_string(str(key))}]"


def write(value: Any) -> str:
    """`value` as a Lua expression."""
    if value is None:
        return "nil"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, IKey):
        return integer_key(int(value))
    if isinstance(value, int):
        return str(value)
    if isinstance(value, bytes):
        return lua_bytes(value)
    if isinstance(value, str):
        return lua_string(value)
    if isinstance(value, Wire):
        return lua_string(str(value))
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _record(value)
    if isinstance(value, Mapping):
        items = sorted(value.items(), key=lambda pair: _key(pair[0]))
        return "{" + ",".join(f"{_field(k)}={write(v)}" for k, v in items) + "}"
    if isinstance(value, frozenset | set):
        return (
            "{" + ",".join(f"{_field(k)}=true" for k in sorted(value, key=_key)) + "}"
        )
    if isinstance(value, tuple | list):
        if any(each is None for each in value):
            raise ValueError("an array holds no nil")
        return "{" + ",".join(write(each) for each in value) + "}"
    raise TypeError(f"no Lua for {type(value).__name__}: {value!r}")


def _record(value: Any) -> str:
    parts = []
    tag = getattr(type(value), "LUA", None)
    if tag is not None:
        parts.append(f"t={lua_string(tag)}")
    for each in dataclasses.fields(value):
        if each.name == "LUA":
            continue
        found = getattr(value, each.name)
        if found is None:
            continue
        if each.default is not dataclasses.MISSING and found == each.default:
            continue
        name = each.metadata.get("lua", each.name)
        parts.append(f"{name}={write(found)}")
    return "{" + ",".join(parts) + "}"
