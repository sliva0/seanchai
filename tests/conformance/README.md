# Conformance cases

Each file here is one message and what the Wireshark plugin's core must
report of it, written by a person from the text of the specifications,
never computed. `tests/test_conformance.py` runs every case under each Lua
on PATH, with the whole build and with the build of the case's
application; `tests/conformance_cases.py` encodes the messages, runs the
core and compares.

A directory is a family: `flags` (AVP flag rules), `applicability` (which
rules hold where), `unknown` (what cannot be known: a message held in part,
an AVP that does not frame, a type not known), `request` (rules reading an
answer's request), `format` (a grouped AVP's own format) and `forms` (which
body a message is held to).

## A case

```toml
# What the case is about, and the finding it was written for.
[case]
id = "b1-filter-id-wildcard-in-ro-ccr-m-clear"   # the file's name
quote = [                    # each clause the verdict rests on, quoted
  "TS 32.299 7.1.0: Those Diameter AVPs that are not used are marked ...",
]
corpus = "installed"         # or "documents", with [[document]] blocks
pin = "TS32.299"             # the document the message is held to, if any
xfail = "RECHECK-6 B1: ..."  # only while the core gets it wrong

[message]                    # or hex = "..." for raw octets
header = { code = 272, application = 4, flags = "RP" }
avps = [
  { name = "Session-Id", code = 263, utf8 = "client.example.com;1;1" },
  { name = "Filter-Id", code = 11, flags = "", utf8 = "local-filter" },
  { name = "Flows", code = 510, vendor = 10415, flags = "VP", avps = [
    { name = "Media-Component-Number", code = 518, vendor = 10415, u32 = 1 },
  ] },
]
cut = 0                      # octets a capture lacks at the end

[request]                    # optional: the request an answer is read with

[expect]
print = { document = "TS32.299", section = "6.4.2" }  # or form = "..."
findings = [
  { severity = "error", rule = "flag-must", path = "Filter-Id" },
]
notes = []                   # other notes that must be there
unchecked = { request = 0, untyped = 0 }  # 0 where not given
asked = false                # whether the request was read
```

An AVP is sent as written: `code`, `vendor` (0 if absent), `flags` (with
none given, M, and V for a vendor's AVP; a vendor's AVP whose flags lack V is
refused, its Vendor-ID not being written: `raw` sends one), one payload
(`u32`, `u64`, `i32`, `i64`, `utf8`, `hex`, `ip`, or `avps` for a grouped
AVP), and optionally `length` (the header's length field, for an AVP that
does not frame) or `raw` (the whole AVP's octets). `name` is for the
reader; a test checks it is the name the corpus gives that vendor and code.

A case keeps to 80 columns, as every TOML file does
(`tests/test_toml_files.py`): a longer string is a multi-line one, `"""\`,
each of its lines ending in a backslash, which TOML joins without the line
break or the next line's indentation.

`findings` lists every error and warning and every note of an interpreted
rule (`constraint-*`), compared exactly as (severity, rule, path); a finding
may add `request = true` (it says it read the request) or `says` (text its
message holds). Other notes are compared only where `notes` lists them, each
exactly as many times as it is listed. Rules left unchecked for want of the
request or of a type are compared too, 0 where `unchecked` does not say: a
core that stops checking fails. Every case runs under both engines, the
plugin's core and the rule set's engine (`seanchai.wireshark._engine`); the
engine's other reasons (`truncated`, `unframed`, `deep`, `failed`,
`unreadable`, `codec`, `request-incomplete`, `flag-scope`) are held to it
alone, 0 where `unchecked` does not say, and an `xfail` is the core's alone:
the engine must get every case right, and a reason of its that the harness
does not know fails it. A key the harness does not read, in any table, is
refused.

## Expected failures

A case the core gets wrong today carries `xfail`, saying why and naming the
review that found it. It runs as a strict expected failure: the day the core
gets it right the suite fails, and the commit that fixes the core removes the
`xfail`.
