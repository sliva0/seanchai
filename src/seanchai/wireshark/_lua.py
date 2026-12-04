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
    if value is None:
        return "nil"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, IKey):
        return integer_key(int(value))
    if isinstance(value, int):
        return str(_exact(value))
    if isinstance(value, bytes):
        return lua_bytes(value)
    if isinstance(value, str):
        return lua_string(value)
    if isinstance(value, Wire):
        return lua_string(str(value))
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _record(value)
    if isinstance(value, Mapping):
        return (
            "{"
            + ",".join(f"{_field(k)}={write(value[k])}" for k in _keyed(value))
            + "}"
        )
    if isinstance(value, frozenset | set):
        return "{" + ",".join(f"{_field(k)}=true" for k in _keyed(value)) + "}"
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
