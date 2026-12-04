-- Seanchaí Diameter validation: the checks, over one PDU's bytes.
--
-- Plain Lua that runs on 5.1 through 5.4, and nothing of Wireshark's: no
-- bitwise operators, no `string.unpack`, no `utf8` library, no `goto`, since
-- Wireshark 4.2 (Ubuntu 24.04) embeds Lua 5.2 and 4.4 onwards 5.4. The plugin
-- glue hands `validate` a PDU as a string and draws what comes back.
--
-- `rules` is the table `seanchai wireshark-plugin` writes from the corpus:
--   avps[id]        one reading: name, type, flags, members, values
--   commands[key]   candidates for "app:code:R", "*:code:R" for id-less ones
--   answers[id]     an `<answer-message>` body
--   result_codes[vendor][code], bits[identity][bit], values[identity][value]
--   docs[n]         a document: reference, label, explorer id, URL, link kind
--   cites[n]        a place in one: document number, clause, page or false,
--                   the table's label or false, and true for a clause the
--                   corpus places nothing in, which the explorer cannot show
--   applications[document]  the application ids of a document printing
--                   commands, as {[id]=true}; any other's AVPs, and RFC 6733's,
--                   are for any application to carry
--   contested[id]   an identity whose readings are of more than one data type,
--                   "Grouped" where that is one of them, else true
--   depth           how many grouped AVPs at most hold an AVP that is read
--                   (`seanchai.constraints.MAX_DEPTH`)
--   requests[key]   for a request's "app:code", the paths its answer's rules
--                   read, identities joined by "/" (`M.request_values`)
--   base[kind]      the RFC 6733 sections the header and format checks cite
--   explorer        the explorer site's address, or nil (`--rules-only`
--                   writes it; the plugin passes its preference instead)
-- A member is {id, name, presence, min, max}, max -1 for unbounded, and a
-- body carries `wildcard`, the `* [ AVP ]` line's {min, max}, where it has one.
-- An AVP is its identity, "vendor:code", wherever a rule is on one or reads
-- one; its name is only what a finding calls it, two AVPs sharing some.
-- A reading's `at`, a command's and an answer's `at`, and
-- `bits_at[identity]` and `values_at[identity]` are numbers into `cites`:
-- where the rule is written. A
-- reading's `flags_at` is one, where every flag rule a finding can report is
-- written at one place, or else one per letter, as {M=n, V=n}.

local M = {}

local ERROR, WARN, NOTE = "error", "warn", "note"
M.ERROR, M.WARN, M.NOTE = ERROR, WARN, NOTE

local RELAY = 4294967295
local FAILED_AVP = 279
local BASE_VENDOR = 0
-- Failed-AVP, Result-Code and Experimental-Result-Code, as identities.
local FAILED_IDENTITY, RESULT_CODE, EXPERIMENTAL_CODE = "0:279", "0:268", "0:298"

-- Reading big-endian numbers off a string, 1-based offsets.

local function u8(s, i)
  return string.byte(s, i)
end

local function u24(s, i)
  local a, b, c = string.byte(s, i, i + 2)
  return (a * 256 + b) * 256 + c
end

local function u32(s, i)
  local a, b, c, d = string.byte(s, i, i + 3)
  return ((a * 256 + b) * 256 + c) * 256 + d
end

-- Whether the bit of `value` that `mask`, a power of two, selects is set.
local function has(value, mask)
  return math.floor(value / mask) % 2 == 1
end

-- RFC 6733 section 4.1: V is 0x80, M 0x40, P 0x20; the rest are reserved.
local AVP_V, AVP_M, AVP_P = 128, 64, 32
-- Section 3: R 0x80, P 0x40, E 0x20, T 0x10; the rest are reserved.
local CMD_R, CMD_P, CMD_E, CMD_T = 128, 64, 32, 16

-- `message` says what is wrong, without naming what it is wrong of: `path`
-- does, the AVP the finding is about, or for one about what a body holds the
-- body, as "Subscription-Data > APN-Configuration-Profile", from the
-- message's top; "Header" for the message header, and nil for the
-- message's own run of AVPs, named once the command is known (`M.cited`).
-- `cite` is a number into `rules.cites`, the place the rule broken is
-- written, and `name` what the explorer looks for there. Returns the finding,
-- for `about`.
local function finding(list, severity, rule, message, offset, length, path, cite, name)
  local found = {
    severity = severity,
    rule = rule,
    message = message,
    offset = offset,
    length = length,
    path = path,
    cite = cite,
    cite_name = name,
  }
  list[#list + 1] = found
  return found
end

-- Marks a finding citing a general section of RFC 6733 as about one AVP:
-- `reading`, or the AVP whose identity is "vendor:code". The explorer link
-- goes to where that AVP is defined, since the cited section is no clause
-- the corpus places anything in (`M.cited`).
local function about(found, reading, identity)
  if reading then
    found.explore, found.explore_name = reading.at, reading.name
  end
  found.identity = identity
end

-- What the checks that read RFC 6733 alone cite, by rule: `rules.base`'s
-- sections 3 (the header), 4.1 (the AVP header), 4.3.1 (the derived data
-- formats), 7.1.3 (protocol errors), 7.1.4 (transient failures) and 7.2 (the
-- E bit).
local BASE_RULES = {
  ["header-truncated"] = "header", ["header-version"] = "header",
  ["header-length"] = "header", ["header-reserved-flags"] = "header",
  ["header-e-bit"] = "header", ["header-t-bit"] = "header",
  ["avp-truncated"] = "avp", ["avp-length"] = "avp",
  ["avp-reserved-flags"] = "avp", ["avp-padding"] = "avp", ["flag-p"] = "avp",
  ["unknown-mandatory"] = "avp",
  utf8 = "derived", ["diameter-identity"] = "derived",
  ["diameter-uri"] = "derived", ["ip-filter-rule"] = "derived",
  address = "derived",
  ["e-bit-missing"] = "protocol_errors", ["e-bit-unexpected"] = "error_bit",
  ["e-bit-transient"] = "transient_failures",
}

-- The rules about the message header or its E bit, whose explorer link goes to
-- the command's definition.
local HEADER_RULES = {
  ["header-truncated"] = true, ["header-version"] = true,
  ["header-length"] = true, ["header-reserved-flags"] = true,
  ["header-e-bit"] = true, ["header-t-bit"] = true,
  ["e-bit-missing"] = true, ["e-bit-unexpected"] = true,
  ["e-bit-transient"] = true,
}

-- Where `name` sits inside `path`.
local function join(path, name)
  if path then
    return path .. " > " .. name
  end
  return name
end

-- `name` as a path names the `index`th of `total` instances its parent, or
-- the message, holds: "APN-Configuration[3]" among several, the name alone
-- for the only one.
local function instance(name, index, total)
  if total and total > 1 then
    return string.format("%s[%d]", name, index)
  end
  return name
end

-- How many AVPs of each identity the run `avps` holds, and each AVP's
-- 1-based place among those of its identity, by the AVP.
local function instances(avps)
  local totals, indexes = {}, {}
  for _, avp in ipairs(avps) do
    local identity = avp.vendor .. ":" .. avp.code
    totals[identity] = (totals[identity] or 0) + 1
    indexes[avp] = totals[identity]
  end
  return totals, indexes
end

local HEADER = "Header"

-- References: a citation as text and links.

-- JavaScript's encodeURIComponent, which the explorer's routes decode.
local function uri_component(text)
  return (text:gsub("[^%w%-_%.!~%*'%(%)]", function(char)
    return string.format("%%%02X", string.byte(char))
  end))
end

-- A query value as URLSearchParams writes it: a space as "+".
local function form_value(text)
  return (text:gsub("[^%w%-_%.%* ]", function(char)
    return string.format("%%%02X", string.byte(char))
  end):gsub(" ", "+"))
end

-- What `cite` (a number into `rules.cites`) says, or nil:
--   document  the reference, as TS29.061
--   text      "TS 29.061 clause 16a.5, table 9a, page 129"
--   short     "TS 29.061 table 9a", for a flag rule's line
--   brief     "TS 29.061 16a.5", for any other finding's line
--   clause, page, table
--   url       the publisher's copy at the place: a PDF's `#page=N`, an RFC's
--             `#section-X.Y`; the document alone where neither reaches it
--   explorer  the explorer site at the clause, nil where `explorer`, the
--             site's address, is nil or the corpus places nothing there
--   place     "TS 29.061 clause 16a.5", label the document's, as "TS 29.061"
--   top       the explorer site at the document, nil without `explorer`
function M.reference(rules, cite, name, explorer)
  local at = cite and rules.cites and rules.cites[cite]
  if not at then
    return nil
  end
  local doc = rules.docs[at[1]]
  local label, id, url, kind = doc[2], doc[3], doc[4], doc[5]
  local clause, page, table_label = at[2], at[3] or nil, at[4] or nil
  local word = kind == "rfc" and "section" or "clause"
  local text = label .. " " .. word .. " " .. clause
  local short = text
  if table_label then
    text = text .. ", table " .. table_label
    short = label .. " table " .. table_label
  end
  if page then
    text = text .. (kind == "printed" and ", printed page " or ", page ") .. page
  end
  local link = url ~= "" and url or nil
  if link and kind == "rfc" then
    -- rfc-editor.org anchors an appendix as `#appendix-A.1`.
    link = link .. (clause:find("^%u") and "#appendix-" or "#section-") .. clause
  elseif link and kind == "pdf" and page then
    link = link .. "#page=" .. page
  end
  local site, top
  if explorer then
    top = explorer .. "#" .. uri_component(id)
  end
  if explorer and not at[5] then
    site = top .. "/" .. uri_component(clause)
    if name then
      site = site .. "?name=" .. form_value(name)
    end
  end
  return {
    document = doc[1], text = text, short = short, brief = label .. " " .. clause,
    clause = clause, page = page,
    table = table_label, url = link, explorer = site,
    place = label .. " " .. word .. " " .. clause, label = label, top = top,
  }
end

-- Splitting a run of AVPs. Offsets are 0-based into the PDU, as Wireshark's
-- ranges are; `first` and `last` bound the run, `last` exclusive.

-- `path` is what holds the run, nil for the message's own; `rules`, where
-- given, names each AVP its framing findings are about, numbered among the
-- run's AVPs of its identity (`instance`) once the run is read. A finding of
-- an AVP is on its octets, from its header to the end of its padding or of
-- what holds it.
local function parse_avps(pdu, first, last, findings, path, rules)
  local avps = {}
  local at = first
  -- Each identity's AVPs so far, and the findings to name once all are.
  local totals, named = {}, {}
  local name, identity, index
  local function framing(found)
    named[#named + 1] = { found = found, name = name, identity = identity,
      index = index }
    about(found, nil, identity)
  end
  while at < last do
    if last - at < 8 then
      finding(findings, ERROR, "avp-truncated",
        string.format("%d octets left over, too few for an AVP", last - at),
        at, last - at, path)
      break
    end
    local code = u32(pdu, at + 1)
    local flags = u8(pdu, at + 5)
    local length = u24(pdu, at + 6)
    local vendor = BASE_VENDOR
    local header = 8
    if has(flags, AVP_V) then
      header = 12
      if length >= 12 and at + 12 <= last then
        vendor = u32(pdu, at + 9)
      end
    end
    identity = vendor .. ":" .. code
    local known = rules and rules.avps[identity]
    name = known and known.name or ("AVP " .. code)
    totals[identity] = (totals[identity] or 0) + 1
    index = totals[identity]
    if length < header then
      framing(finding(findings, ERROR, "avp-length",
        string.format("length %d, under its %d-octet header", length, header),
        at, math.min(8, last - at), path))
      break
    end
    if at + length > last then
      framing(finding(findings, ERROR, "avp-length",
        string.format("length %d, past the end of what holds it", length),
        at, last - at, path))
      break
    end
    local padded = length + (4 - length % 4) % 4
    -- `span` is the AVP's octets with its padding, as far as what holds it
    -- goes, as Wireshark's own Diameter tree spans it: a finding's.
    local avp = {
      code = code,
      vendor = vendor,
      flags = flags,
      offset = at,
      length = length,
      span = math.min(padded, last - at),
      data = at + header,
      size = length - header,
    }
    avps[#avps + 1] = avp
    if flags % 32 ~= 0 then
      framing(finding(findings, WARN, "avp-reserved-flags",
        string.format("reserved flags set (0x%02x)", flags % 32),
        at, avp.span, path))
    end
    if at + padded > last then
      if padded ~= length then
        framing(finding(findings, ERROR, "avp-padding",
          "padding past the end of what holds it",
          at, avp.span, path))
      end
      break
    end
    for i = at + length, at + padded - 1 do
      if u8(pdu, i + 1) ~= 0 then
        framing(finding(findings, WARN, "avp-padding", "nonzero padding",
          at, avp.span, path))
        break
      end
    end
    at = at + padded
  end
  for _, each in ipairs(named) do
    each.found.path = join(path, instance(each.name, each.index,
      totals[each.identity]))
  end
  return avps
end

-- Data formats, RFC 6733 section 4.2 and 4.3.

local FIXED_SIZE = {
  Integer32 = 4, Unsigned32 = 4, Float32 = 4, Time = 4, Enumerated = 4,
  Integer64 = 8, Unsigned64 = 8, Float64 = 8,
}

-- RFC 3629 section 4, overlong forms and surrogates refused.
local function valid_utf8(s, first, last)
  local i = first
  while i <= last do
    local c = string.byte(s, i)
    local need, low, high = 0, 128, 191
    if c < 128 then
      need = 0
    elseif c >= 194 and c <= 223 then
      need = 1
    elseif c == 224 then
      need, low = 2, 160
    elseif (c >= 225 and c <= 236) or c == 238 or c == 239 then
      need = 2
    elseif c == 237 then
      need, high = 2, 159
    elseif c == 240 then
      need, low = 3, 144
    elseif c >= 241 and c <= 243 then
      need = 3
    elseif c == 244 then
      need, high = 3, 143
    else
      return false, i - first
    end
    if i + need > last then
      return false, i - first
    end
    for k = 1, need do
      local b = string.byte(s, i + k)
      if k == 1 then
        if b < low or b > high then
          return false, i - first
        end
      elseif b < 128 or b > 191 then
        return false, i - first
      end
    end
    i = i + need + 1
  end
  return true
end

-- RFC 6733 section 4.3.1: a DiameterIdentity is an FQDN or realm, in ASCII,
-- an IDN by its A-labels. The second value is true where the one problem is
-- a character no host name holds: the section says "FQDN" and never spells
-- out the characters, DNS itself takes any octet in a label (RFC 2181
-- section 11), and test tools name peers `cx_emulator`, so that alone is
-- weaker than the rest, which are checked first.
local function identity_problem(text)
  if text == "" then
    return "empty"
  end
  if #text > 255 then
    return "over 255 octets"
  end
  local body = text:gsub("%.$", "")
  for label in (body .. "."):gmatch("([^%.]*)%.") do
    if label == "" then
      return "an empty label"
    end
    if #label > 63 then
      return "a label over 63 octets"
    end
    if label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return "a label starting or ending in a hyphen"
    end
  end
  if text:find("[^%w%.%-]") then
    return "a character no host name holds", true
  end
  return nil
end

-- RFC 6733 section 4.3.1: "aaa://" or "aaas://" FQDN [ port ] [ transport ]
-- [ protocol ]. Its quoted strings are case-insensitive (RFC 5234 section
-- 2.3), so `AAA://` and `transport=TCP` are as good, as is any host name case.
local function uri_problem(text)
  local rest = text:lower():match("^aaas?://(.*)$")
  if rest == nil then
    return "not aaa:// or aaas://"
  end
  local host, tail = rest:match("^([^:;]*)(.*)$")
  local problem, weak = identity_problem(host)
  if problem and not weak then
    return "host: " .. problem
  end
  local port, after = tail:match("^:(%d+)(.*)$")
  if port then
    if tonumber(port) > 65535 then
      return "port above 65535"
    end
    tail = after
  end
  for key, value in tail:gmatch(";([^=;]*)=([^;]*)") do
    if key == "transport" then
      if value ~= "tcp" and value ~= "sctp" and value ~= "udp" then
        return "transport " .. value .. ", not tcp, sctp or udp"
      end
    elseif key == "protocol" then
      if value ~= "diameter" and value ~= "radius" and value ~= "tacacs+" then
        return "protocol " .. value .. ", not diameter, radius or tacacs+"
      end
    else
      return "parameter " .. key .. ", which the syntax lacks"
    end
  end
  if tail:gsub(";[^=;]*=[^;]*", "") ~= "" then
    return "text after the host the syntax does not allow"
  end
  if problem then
    -- The host's character alone, weaker (`identity_problem`).
    return "host: " .. problem, true
  end
  return nil
end

-- RFC 6733 section 4.3.1's IPFilterRule: action dir proto from src to dst.
local function filter_problem(text)
  local action, dir, proto, rest = text:match("^(%S+) +(%S+) +(%S+) +(.*)$")
  if action == nil then
    return "not 'action dir proto from ... to ...'"
  end
  if action ~= "permit" and action ~= "deny" then
    return "action " .. action .. ", not permit or deny"
  end
  if dir ~= "in" and dir ~= "out" then
    return "direction " .. dir .. ", not in or out"
  end
  if proto ~= "ip" and not proto:match("^%d+$") then
    return "protocol " .. proto .. ", not ip or a number"
  end
  if not rest:match("^from +.- +to +") then
    return "no 'from ... to ...'"
  end
  return nil
end

local function int32(value)
  if value >= 2147483648 then
    return value - 4294967296
  end
  return value
end

local function data_text(pdu, avp)
  return pdu:sub(avp.data + 1, avp.data + avp.size)
end

-- Whether name `a` orders before name `b`, octet by octet, a prefix first:
-- the order `_rules.py` writes names in, the same in every Lua (`<` on
-- strings reads the locale).
local function name_less(a, b)
  for i = 1, math.min(#a, #b) do
    local x, y = string.byte(a, i), string.byte(b, i)
    if x ~= y then
      return x < y
    end
  end
  return #a < #b
end

-- The readings of each identity, its own id's first, then by id, and each
-- reading's identity, by the reading.
local indexed = setmetatable({}, { __mode = "k" })
local function index_of(rules)
  local index = indexed[rules]
  if not index then
    index = { ids = {}, identities = {} }
    for id, reading in pairs(rules.avps) do
      local key = id:match("^[^@]+")
      index.ids[key] = index.ids[key] or {}
      index.ids[key][#index.ids[key] + 1] = id
      index.identities[reading] = key
    end
    for _, ids in pairs(index.ids) do
      table.sort(ids, name_less)
    end
    indexed[rules] = index
  end
  return index
end

local function readings_of(rules, identity)
  return index_of(rules).ids[identity] or {}
end

-- The reading of an AVP no body lists, which a `* [ AVP ]` admits, in a
-- message of `ctx.application` held to `ctx.document`'s command: the one its
-- document reads for that application elsewhere, else another the
-- application's commands reach, else the identity's own.
local function admitted_reading(ctx, identity)
  local other
  for _, id in ipairs(readings_of(ctx.rules, identity)) do
    local reading = ctx.rules.avps[id]
    if reading.apps and reading.apps[ctx.application] then
      if reading.read_through:match("^%S+") == ctx.document then
        return reading
      end
      other = other or reading
    end
  end
  return other or ctx.rules.avps[identity]
end

-- Whether what the document printing the message's command, `document`, says of
-- an AVP beyond its own value is asked of one a `* [ AVP ]` admits, or inside
-- such an AVP: that application's commands reach the reading (section 4.1: "the
-- application specification that introduces or reuses this AVP"). No other
-- document's is, RFC 6733's, one of no application and another of the
-- application id's among them: it neither makes a finding nor hides one, the
-- AVP being an optional one there (sections 1.3 and 2.3). With `any`, another of
-- the application's says it too.
local function command_says(ctx, reading, document, any)
  local held = (any or document == ctx.document) and ctx.rules.applications[document]
  return held and held[ctx.application] == true
    and reading.apps ~= nil and reading.apps[ctx.application] == true
end

-- The document an interpreted constraint is of, by the place it cites.
local function document_of(rules, cons)
  local cite = cons.at and rules.cites[cons.at]
  return cite and rules.docs[cite[1]][1]
end

-- `cons` with the rules `keep` says; nil for none.
local function kept_rules(cons, keep)
  local rules = {}
  for _, rule in ipairs(cons.rules) do
    if keep(rule) then
      rules[#rules + 1] = rule
    end
  end
  if #rules == #cons.rules then
    return cons
  elseif #rules == 0 then
    return nil
  end
  local kept = {}
  for key, value in pairs(cons) do
    kept[key] = value
  end
  kept.rules = rules
  return kept
end

-- What of `cons`, one of `reading`'s own constraints or of those it holds for
-- its members, holds of an AVP only a `* [ AVP ]` admits, or inside one
-- (`loose`), whichever other command lists the AVP: all of one read for the
-- message's application (`app`) and of one of the document printing its command
-- (`command_says`); of a document printing none all but its M flag rules (`o`);
-- and of the document defining the AVP the rules saying what its value is
-- wherever it goes (`g`). All of a listed AVP. nil for nothing.
local function held_cons(ctx, reading, cons, loose)
  if not loose or (cons.app ~= nil and cons.app == ctx.application) then
    return cons
  end
  local document = document_of(ctx.rules, cons)
  if command_says(ctx, reading, document) then
    return cons
  end
  local defines = document == reading.defined_in
  return kept_rules(cons, function(rule)
    return rule.k ~= "flag" and (cons.o == true or (rule.g == true and defines))
  end)
end

-- A reading's own constraints, as they hold of the AVP (`held_cons`): those
-- read for another application's messages (`app`) left out.
local function own_cons(ctx, reading, loose)
  local kept = {}
  for _, cons in ipairs(reading.cons or {}) do
    if cons.app == nil or cons.app == ctx.application then
      kept[#kept + 1] = held_cons(ctx, reading, cons, loose)
    end
  end
  return kept
end

-- The constraints a grouped reading holds for its members in the message:
-- those read for another application's messages (`app`, TS 29.273's
-- Feature-List-ID within Supported-Features for each of its applications) left
-- out, and as they hold there (`held_cons`).
local function member_cons(ctx, reading, loose)
  local all = reading.member_cons
  if not all then
    return nil
  end
  local scoped, found = {}, false
  for name, list in pairs(all) do
    local kept = {}
    for _, cons in ipairs(list) do
      if cons.app == nil or cons.app == ctx.application then
        kept[#kept + 1] = held_cons(ctx, reading, cons, loose)
      end
    end
    if #kept > 0 then
      scoped[name], found = kept, true
    end
  end
  return found and scoped or nil
end

-- Interpreted constraints (docs/consumers.md#interpreted-constraints): what a
-- person read in a clause's prose of an AVP's value or presence. A reading
-- carries `cons`, its own; a grouped reading `member_cons[name]`, its
-- members'; a command candidate `cons[name]`, its members'. Each is {at=n,
-- rules={...}}, a rule {k=kind, ...}: a length's `u`, `lo` and `hi`, a range's
-- `lo` and `hi`, exclude's `v`, an encoding's `codec` and an ip-filter's
-- restrictions `f` (`ip_filter_problem`), an element's `e`, its
-- entry's number in the rules' `elements` (`element_problem`), a bits rule's
-- relation `r` and bits `b`, a members rule's `r` and member identities `m`,
-- a members rule's conditions `c` where it holds under some, a unique
-- rule's member identity `i`, an occurs rule's `lo`, `hi` and,
-- where it has any, its conditions `c`, a predicate's `c`, conditions on
-- siblings {avp=identity, t=text, v=value or b=bit or r=another AVP, n=true
-- where negated}, alternatives of conditions `and` joins, and a
-- values rule's `v` and `c`, an equals rule's `r` and words `t`. A term has
-- `q=true` where it names an AVP of the request the answer answers, and so
-- does a rule reading one. An absent rule's AVP is never present, a present
-- rule's always is in its scope; a scoped constraint's `s` is its AVP's
-- identity, with `a` or `ar` the reading it was read for where the body admits
-- the AVP only through `* [ AVP ]`, and a grouped reading's `app` the
-- application whose messages it holds in, where it holds in one only. The `o`
-- of a reading's constraint and the `g` of its rules say what of it holds
-- where a `* [ AVP ]` admits the AVP (`held_cons`). On a contested identity a
-- constraint's `st`, and in a term or a unique rule `kt`, is the data type the
-- rules were written for, "?" for none, and an `untyped` rule is one that
-- compares nothing there (`value_of`). Every finding is a note marked `interpreted`, citing
-- its clause. Every integer a rule compares a value with (a range's `lo` and
-- `hi`, exclude's and a values rule's `v`, a condition's `v`, `vs` and `rs`,
-- an element's `integer` bounds) is its key (`ikey_less`); a length's, an
-- occurs rule's and a bits rule's numbers are plain numbers.

-- A TBCD-string's decimal digits (TS 29.002 clause 17.7.8: the first digit in
-- bits 1-4, "1111" filling the last octet's bits 5-8 after an odd count), or
-- nil for anything else.
local function tbcd_digits(s)
  local digits = {}
  for i = 1, #s do
    local octet = string.byte(s, i)
    local low, high = octet % 16, math.floor(octet / 16)
    if low > 9 then
      return nil
    end
    digits[#digits + 1] = string.char(48 + low)
    if not (high == 15 and i == #s) then
      if high > 9 then
        return nil
      end
      digits[#digits + 1] = string.char(48 + high)
    end
  end
  return table.concat(digits)
end

-- TS 29.272 table 7.3.9/1, after TS 24.008 clause 10.5.1.13: MCC digits 2
-- and 1, MNC digit 3 ("1111" for a 2-digit MNC) and MCC digit 3, MNC digits 2
-- and 1.
local function plmn_problem(s)
  if #s < 3 then
    return string.format("%d octets, a PLMN identity is 3", #s)
  end
  local a, b, c = string.byte(s, 1, 3)
  for _, digit in ipairs({ a % 16, math.floor(a / 16), b % 16, c % 16,
    math.floor(c / 16) }) do
    if digit > 9 then
      return "an MCC or MNC digit is no decimal digit"
    end
  end
  local mnc3 = math.floor(b / 16)
  if mnc3 > 9 and mnc3 ~= 15 then
    return "MNC digit 3 is neither a digit nor the '1111' filler"
  end
  return nil
end

-- Why `text` is no APN Network Identifier (TS 23.003 clauses 9.1, 9.1.1):
-- labels of letters, digits and hyphens, each beginning and ending with a
-- letter or digit, 63 octets at most encoded, not beginning with "rac",
-- "lac", "sgsn" or "rnc", not ending in ".gprs", in any case, never "*".
local function apn_ni_problem(text)
  if text == "*" then
    return "the wild card *, which a Network Identifier never is"
  end
  for label in (text .. "."):gmatch("(.-)%.") do
    if not (label:match("^%w$") or label:match("^%w[%w-]*%w$")) then
      return "not labels of letters, digits and hyphens, each beginning and"
        .. " ending with a letter or digit"
    end
  end
  if text == "" or text:sub(-1) == "." then
    return "not labels of letters, digits and hyphens, each beginning and"
      .. " ending with a letter or digit"
  end
  if #text > 62 then
    return string.format("%d octets encoded, not at most 63", #text + 1)
  end
  local folded = text:lower()
  for _, prefix in ipairs({ "rac", "lac", "sgsn", "rnc" }) do
    if folded:sub(1, #prefix) == prefix then
      return "begins with rac, lac, sgsn or rnc"
    end
  end
  if folded == "gprs" or folded:sub(-5) == ".gprs" then
    return "ends in .gprs"
  end
  return nil
end

-- One or more non-empty labels separated by dots.
local function labels_ok(text)
  return text ~= "" and text:sub(1, 1) ~= "." and text:sub(-1) ~= "."
    and not text:find("..", 1, true)
end

-- An IPv4 number in dotted-quad form.
local function ipv4_ok(text)
  local parts = { text:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$") }
  if #parts ~= 4 then
    return false
  end
  for _, part in ipairs(parts) do
    if #part > 3 or (#part > 1 and part:sub(1, 1) == "0") or tonumber(part) > 255 then
      return false
    end
  end
  return true
end

-- How many 16-bit groups a run of IPv6 groups holds, a dotted IPv4 number
-- ending it counting two; nil for no such run.
local function ipv6_groups(run, last)
  if run == "" then
    return 0
  end
  local count = 0
  local groups = {}
  for group in (run .. ":"):gmatch("([^:]*):") do
    groups[#groups + 1] = group
  end
  for index, group in ipairs(groups) do
    if last and index == #groups and group:find(".", 1, true) then
      if not ipv4_ok(group) then
        return nil
      end
      count = count + 2
    elseif group:match("^%x%x?%x?%x?$") then
      count = count + 1
    else
      return nil
    end
  end
  return count
end

-- An IPv6 number in canonical form: eight groups, or fewer around one "::".
local function ipv6_ok(text)
  local head, tail = text:match("^(.-)::(.*)$")
  if head then
    if tail:find("::", 1, true) then
      return false
    end
    local before, after = ipv6_groups(head, false), ipv6_groups(tail, true)
    return before ~= nil and after ~= nil and before + after <= 7
  end
  return ipv6_groups(text, true) == 8
end

-- Whether `keywords`, the keywords an `ip-filter` end may take joined by
-- spaces, nil for both, holds `word`.
local function ip_filter_keyword(keywords, word)
  return keywords == nil or (" " .. keywords .. " "):find(" " .. word .. " ", 1, true)
end

-- Why `token` is no IPFilterRule address: one of `keywords` ("any",
-- "assigned"), as `ip_filter_keyword` reads them, or an IPv4 or IPv6
-- number with an optional mask width valid for its version.
local function ip_filter_address(token, keywords)
  if token == "any" or token == "assigned" then
    if ip_filter_keyword(keywords, token) then
      return nil
    end
    return string.format("the keyword '%s' is used", token)
  end
  local number, bits = token:match("^([^/]*)/(.*)$")
  number = number or token
  local width
  if ipv4_ok(number) then
    width = 32
  elseif ipv6_ok(number) then
    width = 128
  else
    return string.format("'%s' is no address, 'any' or 'assigned'", token)
  end
  if bits and not (bits:match("^%d+$") and tonumber(bits) <= width) then
    return string.format("'%s' has no mask width 0 to %d", token, width)
  end
  return nil
end

-- Whether `token` is a list of ports and port ranges, 0 to 65535.
local function ip_filter_ports(token)
  for part in (token .. ","):gmatch("([^,]*),") do
    local low, high = part:match("^(%d+)%-(%d+)$")
    if low then
      if tonumber(low) > tonumber(high) or tonumber(high) > 65535 then
        return false
      end
    elseif not (part:match("^%d+$") and tonumber(part) <= 65535) then
      return false
    end
  end
  return true
end

-- Why `text` is no IPFilterRule (RFC 6733 clause 4.3.1) as the documents
-- restrict it: "permit", a direction, a protocol number or "ip", "from" a
-- source and "to" a destination, each an address and optional ports, no
-- options and no "!"; and as an encoding rule's `f` restricts it further,
-- nil for nothing: its direction `d`, and the source's keywords `sk` and
-- form of its ports `sp` ("port", "port-or-range"), the destination's `dk`
-- and `dp`, a keyword list nil for both and a form nil for any list.
local function ip_filter_problem(text, f)
  f = f or {}
  if text:find("!", 1, true) then
    return "the invert modifier '!' is used"
  end
  local tokens = {}
  for token in text:gmatch("%S+") do
    tokens[#tokens + 1] = token
  end
  if tokens[1] ~= "permit" then
    return "the action is not 'permit'"
  end
  if not (tokens[2] == "out" or tokens[2] == "in") then
    return "no direction 'in' or 'out'"
  end
  if f.d and tokens[2] ~= f.d then
    return string.format("the direction is not '%s'", f.d)
  end
  local protocol = tokens[3]
  if not (protocol == "ip" or (protocol and protocol:match("^%d+$")
    and tonumber(protocol) <= 255)) then
    return "no protocol number or 'ip'"
  end
  local position = 4
  for _, end_ in ipairs({ { "from", f.sk, f.sp, "source" },
    { "to", f.dk, f.dp, "destination" } }) do
    local keyword, keywords, ports, name = end_[1], end_[2], end_[3], end_[4]
    if tokens[position] ~= keyword then
      return string.format("no '%s'", keyword)
    end
    if not tokens[position + 1] then
      return string.format("no address after '%s'", keyword)
    end
    local problem = ip_filter_address(tokens[position + 1], keywords)
    if problem then
      return problem .. " as the " .. name
    end
    position = position + 2
    local given = tokens[position]
    if given and given ~= "to" then
      if not ip_filter_ports(given) then
        if keyword == "to" then
          return "options are used"
        end
        return string.format("'%s' are no ports", given)
      end
      if ports == "port" and not given:match("^%d+$") then
        return string.format("the %s port '%s' is a list or range", name, given)
      end
      if ports == "port-or-range" and given:find(",", 1, true) then
        return string.format("the %s port '%s' is a list", name, given)
      end
      position = position + 1
    end
  end
  if tokens[position] then
    return "options are used"
  end
  return nil
end

local function codec_problem(codec, s, f)
  if codec == "e164-tbcd" then
    if #s < 1 or #s > 8 then
      return string.format("%d octets, a TBCD E.164 number is 1 to 8", #s)
    end
    local digits = tbcd_digits(s)
    if not digits then
      return "not TBCD digits, '1111' filling only the end"
    end
    if #digits > 15 then
      return string.format("%d digits, an E.164 number is at most 15", #digits)
    end
    return nil
  elseif codec == "plmn-id" then
    if #s ~= 3 then
      return string.format("%d octets, a PLMN identity is 3", #s)
    end
    return plmn_problem(s)
  elseif codec == "plmn-id-prefix" then
    return plmn_problem(s)
  elseif codec == "ip-address" then
    if #s < 2 then
      return "no 2-octet address family"
    end
    local family, size = string.byte(s, 1) * 256 + string.byte(s, 2), #s - 2
    if not ((family == 1 and size == 4) or (family == 2 and size == 16)) then
      return string.format("no IPv4 or IPv6 address (family %d, %d octets)",
        family, size)
    end
    return nil
  end
  if not valid_utf8(s, 1, #s) then
    return "not UTF-8"
  end
  if codec == "digits" then
    if s == "" or s:find("[^0-9]") then
      return "not decimal digits"
    end
  elseif codec == "labels" then
    if not labels_ok(s) then
      return "not dot-separated labels"
    end
  elseif codec == "apn" then
    if s ~= "*" and not labels_ok(s) then
      return "neither dot-separated labels nor *"
    end
  elseif codec == "apn-ni" then
    return apn_ni_problem(s)
  elseif codec == "plmn-domain" then
    if not s:lower():match("^mnc%d%d%d?%.mcc%d%d%d%.3gppnetwork%.org$") then
      return "not mnc<MNC>.mcc<MCC>.3gppnetwork.org"
    end
  elseif codec == "epc-plmn-domain" then
    if not s:lower():match("^epc%.mnc%d%d%d?%.mcc%d%d%d%.3gppnetwork%.org$") then
      return "not epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org"
    end
  elseif codec == "time-zone" then
    if not s:match("^[+-]%d+$") then
      return "not a sign and a number of 15 minutes"
    end
    if s:match("^%-0+$") then
      return "a zero offset signed -, which UTC itself takes as +"
    end
  elseif codec == "base64" then
    -- RFC 4648 clause 4: groups of four, the last padded with "=".
    local body, pad = s:match("^([A-Za-z0-9+/]*)(=*)$")
    if not body or #s % 4 ~= 0 or #pad > 2 then
      return "not base64: groups of four, the last padded with '='"
    end
  elseif codec == "mac-address" then
    local octet = "[0-9A-F][0-9A-F]"
    if not s:match("^" .. octet .. ("%-" .. octet):rep(5) .. "$") then
      return "not six upper-case hexadecimal octets joined by '-'"
    end
  elseif codec == "session-id" then
    -- RFC 6733 clause 8.8: the sender's DiameterIdentity, then ";" and the
    -- remainder, any text but none.
    local problem = identity_problem(s:match("^[^;]*"))
    if problem then
      return "not begun by its sender's: " .. problem
    end
    local remainder = s:match("^[^;]*;(.*)$")
    if not remainder then
      return "no ';' after its sender's identity"
    end
    if remainder == "" then
      return "nothing after its sender's identity's ';'"
    end
  elseif codec == "ip-filter" then
    return ip_filter_problem(s, f)
  end
  return nil
end

local function digit_count(codec, s)
  if codec == "e164-tbcd" then
    local digits = tbcd_digits(s)
    return digits and #digits
  end
  if codec == "digits" and codec_problem(codec, s) == nil then
    return #s
  end
  return nil
end

local function character_count(s)
  if not valid_utf8(s, 1, #s) then
    return nil
  end
  local _, continuations = s:gsub("[\128-\191]", "")
  return #s - continuations
end

-- Integers, exact in every Lua (docs/consumers.md#integer-keys): an integer v
-- from -2^63 to 2^64-1 is compared as its key, a 9-octet string, "\128" and
-- v's 8 octets big-endian for v >= 0, "\127" and those of v + 2^64 below: the
-- big-endian octets of v + 2^71, so the keys' octet order is the numbers'.
-- Keys are equal by `==` and ordered by `ikey_less` alone, never by `<` on
-- strings, which reads the locale; no float holds one.

local function ikey_less(a, b)
  for i = 1, 9 do
    local x, y = string.byte(a, i), string.byte(b, i)
    if x ~= y then
      return x < y
    end
  end
  return false
end

-- The keys of a table keyed by name, in `name_less` order: what is reported
-- of each comes out in one order, whatever order `pairs` gives.
local function sorted_names(map)
  local names = {}
  for name in pairs(map) do
    names[#names + 1] = name
  end
  table.sort(names, name_less)
  return names
end

-- Whether key `v` lies within the keys `lo` and `hi`, either nil for no bound.
local function ikey_within(v, lo, hi)
  return (lo == nil or not ikey_less(v, lo)) and (hi == nil or not ikey_less(hi, v))
end

-- A key's decimal digits: a negative's magnitude from the two's complement of
-- its octets 2 to 9, then long division by 10 over 8 octets, each step below
-- 2560, with `math.floor` alone.
local function ikey_decimal(key)
  local negative = string.byte(key, 1) == 127
  local octets = { string.byte(key, 2, 9) }
  if negative then
    for i = 1, 8 do
      octets[i] = 255 - octets[i]
    end
    local i = 8
    while i >= 1 do
      if octets[i] == 255 then
        octets[i] = 0
        i = i - 1
      else
        octets[i] = octets[i] + 1
        break
      end
    end
  end
  local digits = {}
  while true do
    local zero = true
    for i = 1, 8 do
      if octets[i] ~= 0 then
        zero = false
        break
      end
    end
    if zero then
      break
    end
    local rem = 0
    for i = 1, 8 do
      local cur = rem * 256 + octets[i]
      local q = math.floor(cur / 10)
      rem = cur - q * 10
      octets[i] = q
    end
    digits[#digits + 1] = string.char(48 + rem)
  end
  if #digits == 0 then
    return "0"
  end
  local text = {}
  for i = #digits, 1, -1 do
    text[#text + 1] = digits[i]
  end
  return (negative and "-" or "") .. table.concat(text)
end

-- A Time payload's key, its seconds since 1900 read with RFC 4330 clause 3's
-- era rule, which RFC 6733 clause 4.3.1 makes mandatory: a top bit clear is
-- era 1, from 2036-02-07 06:28:16, 2^32 seconds on. nil for another length.
local function time_key(s)
  if #s ~= 4 then
    return nil
  end
  if string.byte(s, 1) >= 128 then
    return "\128\000\000\000\000" .. s
  end
  return "\128\000\000\000\001" .. s
end

-- An integer-typed payload's key, an Enumerated being an Integer32; nil for
-- another type or a wrong length.
local function integer_value(kind, s)
  if #s == 4 and (kind == "Integer32" or kind == "Enumerated") then
    if string.byte(s, 1) < 128 then
      return "\128\000\000\000\000" .. s
    end
    return "\127\255\255\255\255" .. s
  elseif #s == 4 and kind == "Unsigned32" then
    return "\128\000\000\000\000" .. s
  elseif #s == 8 and kind == "Unsigned64" then
    return "\128" .. s
  elseif #s == 8 and kind == "Integer64" then
    if string.byte(s, 1) < 128 then
      return "\128" .. s
    end
    return "\127" .. s
  end
  return nil
end

-- The types an octet literal is held to: OctetString and those derived from
-- it (RFC 6733 sections 4.2 and 4.3).
local OCTET_TYPES = {
  OctetString = true, UTF8String = true, DiameterIdentity = true,
  DiameterURI = true, IPFilterRule = true, QoSFilterRule = true, Address = true,
}

-- Whether data of `kind` meets one of a list's items (`rule.x`, `rule.v` or
-- `rule.vs`, `rule.rs`): octet literals, each `o` the octets and `s` true for
-- a prefix, compared octet for octet on an octet type; or integers' keys and
-- ranges of keys, `rs[i][2]` nil for no high bound, on an integer type. true
-- and the literal or key met, false and the key read, or nil where it cannot
-- tell: a value not read, a type the items are not held to.
local function items_hold(kind, data, rule)
  if rule.x then
    if not OCTET_TYPES[kind] then
      return nil
    end
    for _, item in ipairs(rule.x) do
      if data == item.o or (item.s and data:sub(1, #item.o) == item.o) then
        return true, item
      end
    end
    return false
  end
  local value = integer_value(kind, data)
  if value == nil then
    return nil
  end
  for _, each in ipairs(rule.v or rule.vs or {}) do
    if value == each then
      return true, value
    end
  end
  for _, range in ipairs(rule.rs or {}) do
    if ikey_within(value, range[1], range[2]) then
      return true, value
    end
  end
  return false, value
end

-- A count's or a length's decimal digits: plain numbers, all below 2^31.
local function number(value)
  return string.format("%.0f", value)
end

local function within(count, low, high)
  return (low == nil or count >= low) and (high == nil or count <= high)
end

-- Bounds in words, of numbers (`number`) or, with `text`, of keys
-- (`ikey_decimal`).
local function bounds(low, high, text)
  text = text or number
  if low == high then
    return text(low)
  elseif high == nil then
    return "at least " .. text(low)
  elseif low == nil then
    return "at most " .. text(high)
  end
  return text(low) .. " to " .. text(high)
end

-- Whether bit `bit` of the octets `s` is set, read as one unsigned big-endian
-- number, bit 0 the last octet's least significant; a bit beyond them is
-- clear.
local function octet_bit(s, bit)
  local octet = #s - math.floor(bit / 8)
  return octet >= 1 and has(string.byte(s, octet), 2 ^ (bit % 8))
end

-- Whether bit `bit` of a bits rule's number is set: the payload's octets read
-- as one unsigned big-endian number (`octet_bit`), an OctetString's of any
-- length, an integer type's of its own, so an Integer32 of -1 has bits 0 to
-- 31 set; and the width, 8 bits an octet. nil where the payload has no such
-- number.
local function bit_reader(kind, s)
  if kind ~= "OctetString" and integer_value(kind, s) == nil then
    return nil
  end
  return function(bit)
    return octet_bit(s, bit)
  end, #s * 8
end

-- "bit 3" or "bits 3, 5".
local function bits_text(list, joiner)
  return (#list == 1 and "bit " or "bits ") .. table.concat(list, joiner or ", ")
end

local function bits_problem(rule, set, width)
  local named, held, unset = {}, {}, {}
  local listed = {}
  for _, each in ipairs(rule.b) do
    named[#named + 1] = tostring(each)
    listed[each] = true
    if set(each) then
      held[#held + 1] = tostring(each)
    else
      unset[#unset + 1] = tostring(each)
    end
  end
  if rule.r == "at-most-one" and #held > 1 then
    return string.format("%s set, at most one may be", bits_text(held, " and "))
  elseif rule.r == "at-least-one" and #held == 0 then
    return string.format("none of bits %s set, one must be",
      table.concat(named, ", "))
  elseif rule.r == "set" and #unset > 0 then
    return string.format("%s clear, must be set", bits_text(unset))
  elseif rule.r == "clear" and #held > 0 then
    return string.format("%s set, must be clear", bits_text(held))
  elseif rule.r == "only" then
    local others = {}
    for bit = 0, width - 1 do
      if not listed[bit] and set(bit) then
        others[#others + 1] = tostring(bit)
      end
    end
    if #others > 0 then
      return string.format("%s set, only %s may be", bits_text(others),
        table.concat(named, ", "))
    end
  end
  return nil
end

-- A field's value as the documents print it: in binary up to 8 bits, else
-- in hexadecimal.
local function field_text(value, width)
  if width > 8 then
    return string.format("0x%0" .. math.ceil(width / 4) .. "x", value)
  end
  local digits = {}
  for bit = width - 1, 0, -1 do
    digits[#digits + 1] = has(value, 2 ^ bit) and "1" or "0"
  end
  return table.concat(digits)
end

-- Why `s`, an AVP's data of `kind`, is not laid out as the element registry's
-- entry `entry` says (seanchai.elements), or nil: the first check broken.
-- Each check is {s=shape, ...}: `octets` (`lo`, `hi`, `t` the bounds in
-- words), `plmn` (a PLMN identity at octet `o`), `field` (bits `hi` of octet
-- `o` to bit `lo` of octet `l`, `w` bits wide, a value in one of the ranges
-- `a`; `p` its place and `t` the values in words), `onebit` (at most one bit
-- of octet `o`), `integer` (`lo`, `hi`, `t`), `tbcd` (TBCD digits from octet
-- `o`) and `fqdn` (text matching one of the patterns `p`, lowercased; `t`
-- what it is not).
local function element_problem(entry, s, kind)
  for _, check in ipairs(entry.c) do
    local shape = check.s
    if shape == "octets" then
      if #s < check.lo or (check.hi and #s > check.hi) then
        return string.format("%d octets, not %s", #s, check.t)
      end
    elseif shape == "plmn" then
      local part = s:sub(check.o, check.o + 2)
      if #part < 3 then
        return string.format("no PLMN identity in octets %d to %d", check.o,
          check.o + 2)
      end
      local problem = plmn_problem(part)
      if problem then
        return "PLMN identity: " .. problem
      end
    elseif shape == "field" then
      if #s >= check.l then
        local number = 0
        for i = check.o, check.l do
          number = number * 256 + string.byte(s, i)
        end
        local value = math.floor(number / 2 ^ (check.lo - 1)) % 2 ^ check.w
        local ok = false
        for _, range in ipairs(check.a) do
          ok = ok or (value >= range[1] and value <= range[2])
        end
        if not ok then
          return string.format("%s %s, not %s", check.p, field_text(value, check.w),
            check.t)
        end
      end
    elseif shape == "onebit" then
      if #s >= check.o then
        local octet, held = string.byte(s, check.o), {}
        for bit = 8, 1, -1 do
          if has(octet, 2 ^ (bit - 1)) then
            held[#held + 1] = tostring(bit)
          end
        end
        if #held > 1 then
          return string.format("bits %s of octet %d set, at most one may be",
            table.concat(held, " and "), check.o)
        end
      end
    elseif shape == "integer" then
      local value = integer_value(kind, s)
      if value and not ikey_within(value, check.lo, check.hi) then
        return string.format("%s, not %s", ikey_decimal(value), check.t)
      end
    elseif shape == "tbcd" then
      for i = check.o, #s do
        local octet = string.byte(s, i)
        if octet % 16 == 15 or (math.floor(octet / 16) == 15 and i < #s) then
          return string.format("octet %d: '1111' filler before the last digit", i)
        end
      end
    elseif shape == "fqdn" then
      if not valid_utf8(s, 1, #s) then
        return "not UTF-8 text"
      end
      local text, ok = s:lower(), false
      for _, pattern in ipairs(check.p) do
        ok = ok or text:match(pattern) ~= nil
      end
      if not ok then
        return check.t
      end
    end
  end
  return nil
end

local function interpreted(ctx, cons, rule, message, offset, length, path, name)
  local found = finding(ctx.findings, NOTE, "constraint-" .. rule, message, offset,
    length, path, cons.at, name)
  found.interpreted = true
  return found
end

-- The names a grouped reading's body gives the member identities `ids`: up
-- to three, then the first two and how many more, and all of them.
local function members_text(reading, ids)
  local named = {}
  for _, identity in ipairs(ids) do
    local name = identity
    for _, member in ipairs(reading.members or {}) do
      if member.id and member.id:match("^[^@]+") == identity then
        name = member.name
        break
      end
    end
    named[#named + 1] = name
  end
  local all = table.concat(named, ", ")
  if #named <= 3 then
    return all, all
  end
  return string.format("%s, %s and %d more", named[1], named[2], #named - 2), all
end

-- Whether octets `a` order before octets `b` of the same length, unsigned.
local function octets_less(a, b)
  for i = 1, #a do
    local x, y = string.byte(a, i), string.byte(b, i)
    if x ~= y then
      return x < y
    end
  end
  return false
end

-- Whether `findings`, what `parse_avps` found splitting a run, hold an error:
-- the run does not frame as AVPs, so it may hold more than was read.
local function unframed(findings)
  for _, each in ipairs(findings) do
    if each.severity == ERROR then
      return true
    end
  end
  return false
end

-- The identity of an AVP, "vendor:code".
local function identity_of(avp)
  return avp.vendor .. ":" .. avp.code
end

local function is_failed(avp)
  return avp.vendor == BASE_VENDOR and avp.code == FAILED_AVP
end

-- Gives `member`, an AVP of grouped `holder`, what `validate_body` gives an AVP
-- of a run it checks: how many grouped AVPs hold it (`depth`), the reading it
-- is held to (`reading`), and whether that is known to be the one (`sure`):
-- where the holder's body lists it, the holder's reading being known. Of an
-- AVP a `* [ AVP ]` admits it is the identity's own, not known to be it.
local function settle(rules, holder, member)
  local identity = identity_of(member)
  member.depth = holder.depth + 1
  member.reading, member.sure = rules.avps[identity], false
  for _, listed in ipairs(holder.reading and holder.reading.members or {}) do
    if listed.id and listed.id:match("^[^@]+") == identity then
      member.reading, member.sure = rules.avps[listed.id], holder.sure
      break
    end
  end
end

-- The AVPs a Grouped AVP holds, or nil where nothing below it is read: its
-- payload does not frame, so that not even those before the octets that do
-- not are known for its members, or as many grouped AVPs hold it as are read
-- through (`rules.depth`). Every rule reading into an AVP does so by this, and
-- `check_data` goes down the message under the same conditions. Failed-AVP's
-- AVPs are those of another message: who asks says what they are to it.
local function inside(rules, pdu, avp)
  if avp.depth >= rules.depth then
    return nil
  end
  local framing = {}
  local members = parse_avps(pdu, avp.data, avp.data + avp.size, framing)
  if unframed(framing) then
    return nil
  end
  for _, member in ipairs(members) do
    settle(rules, avp, member)
  end
  return members
end

-- The reading whose type an AVP's value is read as, or nil: where none is
-- known, and of a contested identity where the reading is not known to be
-- the one selected, or is not of the type `kt` the rule was written for, which
-- leaves the rule unchecked (`ctx.seen.untyped`).
local function value_reading(ctx, avp, kt)
  if ctx.rules.contested[identity_of(avp)]
    and not (avp.sure and avp.reading and (kt == nil or avp.reading.type == kt)) then
    ctx.seen.untyped = true
    return nil
  end
  return avp.reading
end

-- An AVP's value as a rule compares it: its octets, the reading typing them
-- (`value_reading`), and the AVP and the octets holding it.
local function value_of(ctx, avp, kt)
  return { data = data_text(ctx.pdu, avp), reading = value_reading(ctx, avp, kt),
    avp = avp, ctx = ctx }
end

-- Whether a Grouped AVP frames as AVPs to full depth: its own payload, and each
-- member's the rules type Grouped, as far down as anything is read (`inside`);
-- of Failed-AVP its own alone, which is never read into. A member no reading
-- types may be Grouped, and its data not frame: not known, so no; so may one
-- of a contested identity.
local function frames(ctx, avp)
  local members = inside(ctx.rules, ctx.pdu, avp)
  if not members then
    return false
  elseif is_failed(avp) then
    return true
  end
  for _, member in ipairs(members) do
    local kind = member.reading and member.reading.type
    local contested = ctx.rules.contested[identity_of(member)]
    if contested and not member.sure then
      if contested == "Grouped" then
        ctx.seen.untyped = true
        return false
      end
    elseif not kind or (kind == "Grouped" and not frames(ctx, member)) then
      return false
    end
  end
  return true
end

-- Whether a value (`value_of`) can be read as its type's: a fixed-size type's
-- of its size, an Address's of its 2-octet family at least, a Grouped one's
-- framing to full depth (`frames`); every other type's octets are its value.
local function readable(value)
  local kind = value.reading and value.reading.type
  if not kind then
    return false
  end
  local size = FIXED_SIZE[kind]
  if size then
    return #value.data == size
  elseif kind == "Grouped" then
    return frames(value.ctx, value.avp)
  end
  return kind ~= "Address" or #value.data >= 2
end

-- Whether `mine` stands to `theirs` as `word` says, `less` ordering them.
local function related(word, mine, theirs, less)
  if word == "equals" then
    return mine == theirs
  elseif word == "differs" then
    return mine ~= theirs
  elseif word == "at-most" then
    return not less(theirs, mine)
  elseif word == "at-least" then
    return not less(mine, theirs)
  end
  return less(mine, theirs)
end

-- Whether a value (`value_of`) stands to one target as a relation says,
-- compared as `ty` (nil: octets; `int`, `time`, `addr`): a target is a value,
-- or `{key=}`, a header number's or a count's. nil where a value cannot be
-- read, or Addresses differ in family or length.
local function relation_holds(rule, mine, theirs)
  local ty = rule.ty
  local kind = mine.reading and mine.reading.type
  local other = theirs.reading and theirs.reading.type
  if kind == nil or (other == nil and not theirs.key) then
    return nil
  end
  local data = mine.data
  if not ty then
    -- Two values of one type, octet for octet, each read: an integer, a
    -- Float or a Time of its length, an Address holding its family, a Grouped
    -- AVP framing to full depth.
    if other ~= kind or not readable(mine) or not readable(theirs) then
      return nil
    end
    local same = data == theirs.data
    if rule.k == "equals" then
      return same
    end
    return not same
  elseif ty == "addr" then
    local target = theirs.data
    if #data < 2 or #data ~= #target or data:sub(1, 2) ~= target:sub(1, 2) then
      return nil
    end
    return related(rule.k, data:sub(3), target:sub(3), octets_less)
  end
  local one, two
  if ty == "time" then
    one, two = time_key(data), theirs.data and time_key(theirs.data)
  else
    one = integer_value(kind, data)
    two = theirs.key or integer_value(other, theirs.data)
  end
  if one == nil or two == nil then
    return nil
  end
  return related(rule.k, one, two, ikey_less)
end

-- The integer types, which two AVPs of compare as integers, whatever their
-- widths (`constraints.relation_type`).
local INTEGER_TYPES = {
  Integer32 = true, Integer64 = true, Unsigned32 = true, Unsigned64 = true,
}

-- Whether two values (`value_of`) are the same, as a condition `X = Y` reads
-- them and an equals rule does: of one type, octet for octet, each readable as
-- that type; of two integer types, as integers; nil where a value cannot be
-- read, or for two other types or one not known, which compare nothing.
local function same_value(mine, theirs)
  local kind, other = mine.reading and mine.reading.type,
    theirs.reading and theirs.reading.type
  if kind ~= nil and kind == other then
    return relation_holds({ k = "equals" }, mine, theirs)
  elseif INTEGER_TYPES[kind] and INTEGER_TYPES[other] then
    return relation_holds({ k = "equals", ty = "int" }, mine, theirs)
  end
  return nil
end

-- The AVPs a term names: every AVP of the run of its identity
-- (`held[identity]`), with `m` of the message's top level (`ctx.top`), with
-- `q` of the request's (`ctx.request`, `M.request_values`), and on through
-- the members of the identities `p` lists, one a level, each step's
-- instances those its selector keeps (`w`). The second value is true where
-- the path may name more than those: what a grouped AVP it passes through
-- holds is not read (`inside`), a selector cannot tell of an instance, or the top level
-- it starts at, the request's, the message's (`ctx.partial`) or the run's
-- (`held.partial`), may hold more than was read; not so of the one instance
-- a rule is on, bound as `held.own`. Failed-AVP is never read into. The third
-- is the `ctx` whose octets they are in, the request's or the message's.
local term_avps, condition_holds

-- The instances of `found` a selector's `tests` keep, each a condition on
-- the instance's members, and whether one could not be told: what it holds is
-- not read, or a test cannot be read and none fails.
local function select_instances(ctx, found, tests)
  local kept, unsure = {}, false
  for _, avp in ipairs(found) do
    local members = not is_failed(avp) and inside(ctx.rules, ctx.pdu, avp) or nil
    local met = true
    if not members then
      met = nil
    else
      local by = {}
      for _, member in ipairs(members) do
        local key = identity_of(member)
        by[key] = by[key] or {}
        by[key][#by[key] + 1] = member
      end
      for _, test in ipairs(tests) do
        local holds = condition_holds(ctx, by, test)
        if holds ~= nil and test.n then
          holds = not holds
        end
        if holds == false then
          met = false
          break
        elseif holds == nil then
          met = nil
        end
      end
    end
    if met then
      kept[#kept + 1] = avp
    elseif met == nil then
      unsure = true
    end
  end
  return kept, unsure
end

-- The tests of a term's selector on step `step` (0 the first name), or nil.
local function selector_at(term, step)
  for _, each in ipairs(term.w or {}) do
    if each.s == step then
      return each.c
    end
  end
  return nil
end

term_avps = function(ctx, held, term)
  local found
  local unknown = false
  if term.q then
    -- The request's top level, from the octets kept of it, read with the
    -- same rules (`ctx.asked`); unknown throughout where it does not frame.
    local request = ctx.request
    if not request then
      return {}, false, ctx
    end
    ctx = ctx.asked
    found = request.top[term.avp] or {}
    unknown = request.unframed
  else
    found = (term.m and ctx.top or held)[term.avp] or {}
    if term.m then
      unknown = ctx.partial
    else
      unknown = held.partial == true and held.own ~= term.avp
    end
  end
  local tests = selector_at(term, 0)
  if tests then
    local unsure
    found, unsure = select_instances(ctx, found, tests)
    unknown = unknown or unsure
  end
  for step, identity in ipairs(term.p or {}) do
    local inner = {}
    for _, avp in ipairs(found) do
      if not is_failed(avp) then
        local members = inside(ctx.rules, ctx.pdu, avp)
        -- Where it is not read, what it holds is not known.
        unknown = unknown or members == nil
        for _, member in ipairs(members or {}) do
          if identity_of(member) == identity then
            inner[#inner + 1] = member
          end
        end
      end
    end
    found = inner
    tests = selector_at(term, step)
    if tests then
      local unsure
      found, unsure = select_instances(ctx, found, tests)
      unknown = unknown or unsure
    end
  end
  return found, unknown, ctx
end

-- The header's flags (RFC 6733 section 3) by the field a term names.
local HEADER_FLAGS = { R = CMD_R, P = CMD_P, E = CMD_E, T = CMD_T }

-- Whether a condition on a header field (`h`) holds: a flag set, or the
-- application id (`app`) or command code (`code`), keys as the wire carries
-- them, meeting `v`, or one of `vs` and the ranges `rs`.
-- Whether a number's key (a header number's, a count's) meets a condition's
-- `v`, or one of `vs` and the ranges `rs`.
local function number_holds(condition, value)
  if condition.v ~= nil then
    return value == condition.v
  end
  for _, each in ipairs(condition.vs or {}) do
    if value == each then
      return true
    end
  end
  for _, range in ipairs(condition.rs or {}) do
    if ikey_within(value, range[1], range[2]) then
      return true
    end
  end
  return false
end

local function header_holds(ctx, condition)
  local header = ctx.header
  local flag = HEADER_FLAGS[condition.h]
  if flag then
    return has(header.flags, flag)
  end
  return number_holds(condition,
    condition.h == "app" and header.application or header.code)
end

-- A count's key: a number of AVPs, below 2^31, as an Unsigned32's.
local function count_key(n)
  local octets = {}
  for i = 4, 1, -1 do
    local q = math.floor(n / 256)
    octets[i] = string.char(n - q * 256)
    n = q
  end
  return "\128\000\000\000\000" .. table.concat(octets)
end

-- Whether a predicate's condition holds of a run's AVPs: true, false, or nil
-- where a value it tests cannot be read. A value read from another AVP (`r`)
-- holds where the two hold the same value (`same_value`); one of several
-- (`vs`, numbers, and `rs`, ranges `{low, high}`) where any of them is met,
-- as an "or" of tests of each would.
condition_holds = function(ctx, held, condition)
  if condition.h then
    return header_holds(ctx, condition)
  end
  local list, unknown, from = term_avps(ctx, held, condition)
  if condition.cnt then
    -- How many AVPs the path names, unknown through a grouped AVP that
    -- does not frame.
    if unknown then
      return nil
    end
    return number_holds(condition, count_key(#list))
  end
  if #list == 0 then
    if unknown then
      return nil
    end
    return false
  end
  if condition.r then
    -- The same value as one the other path names, each read as its type;
    -- one not read leaves the rest unknown.
    local others, hidden, where = term_avps(ctx, held, condition.r)
    unknown = unknown or hidden
    for _, other in ipairs(others) do
      for _, avp in ipairs(list) do
        local same = same_value(value_of(from, avp, condition.kt),
          value_of(where, other, condition.r.kt))
        if same then
          return true
        elseif same == nil then
          unknown = true
        end
      end
    end
    if unknown then
      return nil
    end
    return false
  end
  if condition.v == nil and condition.b == nil and condition.vs == nil
    and condition.x == nil then
    return true
  end
  for _, avp in ipairs(list) do
    local reading = value_reading(from, avp, condition.kt)
    local data = data_text(from.pdu, avp)
    if condition.x then
      -- Octet literals: any data meeting one meets the condition.
      local met = reading and items_hold(reading.type, data, condition)
      if met then
        return true
      elseif met == nil then
        unknown = true
      end
    else
      local value = reading and integer_value(reading.type, data)
      if value == nil then
        unknown = true
      elseif condition.vs ~= nil then
        if items_hold(reading.type, data, condition) then
          return true
        end
      elseif condition.v ~= nil then
        if value == condition.v then
          return true
        end
      elseif octet_bit(data, condition.b) then
        return true
      end
    end
  end
  if unknown then
    return nil
  end
  return false
end

-- The alternatives joined by "or", each its conditions joined by "and", a
-- bit of the AVP the one before names by its name alone: `DSR-Flags bit "A"
-- or "B"`.
local function conditions_text(alternatives)
  local parts, prefix = {}, nil
  for _, conjunction in ipairs(alternatives) do
    local terms = {}
    for _, condition in ipairs(conjunction) do
      terms[#terms + 1] = condition.t
    end
    local text = table.concat(terms, " and ")
    local own = #conjunction == 1 and text:match('^(.- bit )"') or nil
    if own and own == prefix then
      text = text:sub(#own + 1)
    end
    prefix = own
    parts[#parts + 1] = text
  end
  return table.concat(parts, " or ")
end

-- Whether one of a rule's alternatives holds, each when every condition of
-- it does, a negated one (`n`) when it does not: true, false, or nil where
-- that rests on a value not read. Settled without it, a value whose type is
-- not known (`value_reading`) leaves nothing unchecked.
local function alternatives_hold(ctx, held, alternatives)
  local unknown = false
  local untyped = ctx.seen.untyped
  for _, conjunction in ipairs(alternatives) do
    local met = true
    for _, condition in ipairs(conjunction) do
      local holds = condition_holds(ctx, held, condition)
      if holds ~= nil and condition.n then
        holds = not holds
      end
      if holds == false then
        met = false
        break
      elseif holds == nil then
        met = nil
      end
    end
    if met then
      ctx.seen.untyped = untyped
      return true
    end
    unknown = unknown or met == nil
  end
  if unknown then
    return nil
  end
  ctx.seen.untyped = untyped
  return false
end

-- The words relating an AVP's value to another's, and why each is broken.
local RELATIONS = {
  equals = "not the value of ", differs = "the value of ",
  ["at-most"] = "above the value of ", ["at-least"] = "below the value of ",
  below = "not below the value of ",
}

-- What breaks an equals or other relation rule on `subject` in the run whose
-- AVPs by identity are `held`: against every value its target names (`r`), an
-- AVP's, a header number (`h`) or a count (`cnt`); one a readable value proves
-- broken, whatever else cannot be read.
local function relation_problem(ctx, rule, held, subject)
  local r, targets = rule.r, {}
  local untyped = ctx.seen.untyped
  if r.h then
    targets[1] = { key = r.h == "app" and ctx.header.application
      or ctx.header.code }
  else
    local list, unknown, from = term_avps(ctx, held, r)
    if r.cnt then
      if unknown then
        return nil
      end
      targets[1] = { key = count_key(#list) }
    else
      for i, each in ipairs(list) do
        targets[i] = value_of(from, each, r.kt)
      end
    end
  end
  local mine = value_of(ctx, subject)
  for _, target in ipairs(targets) do
    if relation_holds(rule, mine, target) == false then
      ctx.seen.untyped = untyped
      return RELATIONS[rule.k] .. rule.t
    end
  end
  return nil
end

-- What breaks an equals rule, a predicate or a values rule on the AVP
-- `subject` (nil where absent), named `name`, of the run whose AVPs by identity
-- are `held`: the problem's words, or nil.
local function predicate_problem(ctx, rule, held, subject, name)
  if (rule.k == "present-if") == (subject ~= nil) then
    -- Nothing of the one breaks the other.
    return nil
  elseif RELATIONS[rule.k] and rule.c and subject
    and alternatives_hold(ctx, held, rule.c) ~= true then
    -- After `if`: where no condition holds, or one cannot be read.
    return nil
  end
  if RELATIONS[rule.k] then
    -- Every value the target names: each Monitoring-Event-Configuration's
    -- SCEF-ID is the CIR's Origin-Host (TS 29.336 clause 8.4.5). One a
    -- readable value proves different is a breach, however much more the
    -- path may name.
    return subject and relation_problem(ctx, rule, held, subject)
  end
  if not rule.c and rule.k ~= "values" then
    return nil
  end
  -- A values rule with no conditions holds always.
  local holds = true
  if rule.c then
    holds = alternatives_hold(ctx, held, rule.c)
  end
  local any, unknown = holds == true, holds == nil
  local said = rule.c and conditions_text(rule.c) or ""
  if rule.k == "present-if" and any and not subject then
    if held.partial then
      -- What was not read of the run may hold it.
      return nil
    end
    return string.format("missing %s, required with %s", name, said)
  elseif rule.k == "absent-if" and any and subject then
    return "not allowed with " .. said
  elseif rule.k == "requires" and subject and not any and not unknown then
    return "not allowed without " .. said
  elseif rule.k == "excludes" and subject and any then
    return "not allowed with " .. said
  elseif rule.k == "values" and subject and any then
    -- Its items, `lt` in words: an integer one of them, or octets meeting
    -- one of its literals.
    local reading = value_reading(ctx, subject)
    if reading then
      local met, value = items_hold(reading.type, data_text(ctx.pdu, subject), rule)
      if met == false then
        local text = rule.x and ("not " .. rule.lt)
          or string.format("%s, but only %s", ikey_decimal(value), rule.lt)
        if rule.c then
          text = text .. " with " .. said
        end
        return text
      end
    end
  end
  return nil
end

local function avp_label(rules, avp)
  local reading = rules.avps[avp.vendor .. ":" .. avp.code]
  if reading then
    return reading.name
  end
  return string.format("AVP %d (vendor %d)", avp.code, avp.vendor)
end

-- Notes where a flag rule's M flag (`set`) is broken: on `avp`, and with
-- `deep` on every AVP framed inside it, down through each member the rules
-- type Grouped with a body, never into Failed-AVP nor one not read (`inside`),
-- each note on the AVP breaking it.
local function check_flag_rule(ctx, cons, rule, avp, path, name, within)
  if has(avp.flags, AVP_M) ~= rule.set then
    interpreted(ctx, cons, "flag", rule.set and "M flag clear, must be set"
      or "M flag set, must be clear", avp.offset, avp.span, path, name)
  end
  if not rule.deep or is_failed(avp) then
    return
  end
  local reading = within and value_reading(ctx, avp)
  if within and not (reading and reading.type == "Grouped" and reading.members) then
    return
  end
  local members = inside(ctx.rules, ctx.pdu, avp) or {}
  local totals, indexes = instances(members)
  for _, member in ipairs(members) do
    local label = avp_label(ctx.rules, member)
    check_flag_rule(ctx, cons, rule, member, join(path, instance(label,
      indexes[member], totals[identity_of(member)])), label, true)
  end
end

-- What breaks a members rule on grouped `avp` of `reading`: the problem's
-- words and the detail naming every member, or nil. `at-most-one` and
-- `exactly-one` count the instances of the members named.
local function members_problem(ctx, avp, reading, rule)
  local held, count = {}, 0
  local listed, any = {}, false
  for _, identity in ipairs(rule.m) do
    listed[identity] = true
  end
  local members = inside(ctx.rules, ctx.pdu, avp)
  if not members then
    return nil
  end
  for _, each in ipairs(members) do
    local identity = each.vendor .. ":" .. each.code
    held[identity] = true
    if listed[identity] then
      any, count = true, count + 1
    end
  end
  local short, all = members_text(reading, rule.m)
  if (rule.r == "at-least-one" or rule.r == "exactly-one") and not any
    and #rule.m == 1 then
    return "missing " .. all
  elseif (rule.r == "at-least-one" or rule.r == "exactly-one") and not any then
    return string.format("none of %s, one must be held", short),
      string.format("none of %s, one must be held", all)
  elseif (rule.r == "at-most-one" or rule.r == "exactly-one") and count > 1 then
    return string.format("%d of %s, one at most", count, short),
      string.format("%d of %s, one at most", count, all)
  elseif rule.r == "only" then
    for identity in pairs(held) do
      if not listed[identity] then
        return string.format("holds a member besides %s", short),
          string.format("holds a member besides %s", all)
      end
    end
  end
  return nil
end

-- What breaks a members total rule on grouped `avp`: how many member AVPs
-- its payload frames, every occurrence of every name, none of their
-- payloads read, against the rule's bounds; nil where it holds or where what
-- it holds is not read (`inside`).
local function members_total_problem(ctx, avp, rule)
  local members = inside(ctx.rules, ctx.pdu, avp)
  if not members or within(#members, rule.lo, rule.hi) then
    return nil
  end
  local said = string.format("%d members, not %s", #members,
    bounds(rule.lo, rule.hi))
  if rule.c then
    said = said .. ", with " .. conditions_text(rule.c)
  end
  return said
end

-- The value rules that take conditions after `if`, and the codecs a
-- `digits` length counts with.
local VALUE_KINDS = { length = true, range = true, exclude = true,
  encoding = true, element = true, bits = true }
-- The rules on whether the AVP is there, whatever its value is read as.
local PRESENCE = { absent = true, present = true, occurs = true }
local DIGIT_CODECS = { ["e164-tbcd"] = true, digits = true }

-- A run's AVPs by identity, `held`, as a rule on one of them reads it: of its
-- identity this instance alone.
local function bind(held, identity, avp)
  local bound = {}
  for key, value in pairs(held) do
    bound[key] = value
  end
  bound[identity], bound.own = { avp }, identity
  return bound
end

-- Checks one AVP's data against its reading's constraints and `scoped`,
-- those its command or grouped AVP holds for it. `path` names the AVP, and
-- `run` is the run holding it, its siblings, which a scope's conditions read;
-- with `loose` a `* [ AVP ]` admits it (`held_cons`). A rule left unchecked
-- since the type of a value it reads is not known is counted
-- (`ctx.untyped_unchecked`); of a scope's, its value rules alone, the rest
-- being the predicates' to say.
local function check_constraints(ctx, avp, reading, path, scoped, run, loose)
  local lists = { own_cons(ctx, reading, loose), scoped or {} }
  local data = data_text(ctx.pdu, avp)
  local identity = avp.vendor .. ":" .. avp.code
  -- What a value rule's conditions after `if` read: with no scope paths
  -- from the AVP itself; a scope's, the AVP's siblings in `run`, a path from
  -- the AVP reading this instance alone.
  local siblings
  local function bound_of(list)
    if list == lists[1] then
      return { [identity] = { avp } }
    end
    if not siblings then
      siblings = { partial = run and run.partial }
      for _, each in ipairs(run or {}) do
        local key = each.vendor .. ":" .. each.code
        siblings[key] = siblings[key] or {}
        siblings[key][#siblings[key] + 1] = each
      end
    end
    return bind(siblings, identity, avp)
  end
  -- Whether a value rule applies here: true with no conditions or where one
  -- holds; false where none does; nil where that cannot be read, or where
  -- it reads the request and none is at hand.
  local function applies(rule, list)
    if not rule.c then
      return true
    end
    if rule.q and not ctx.request then
      return nil
    end
    return alternatives_hold(ctx, bound_of(list), rule.c)
  end
  -- The codec a `digits` length counts with: the one digit-carrying codec
  -- among the encodings that apply here, none where two different ones do
  -- or one's conditions cannot be read.
  local codec, unsure = nil, false
  ctx.seen.untyped = false
  for _, list in ipairs(lists) do
    for _, cons in ipairs(list) do
      for _, rule in ipairs(cons.rules) do
        if rule.k == "encoding" and DIGIT_CODECS[rule.codec] then
          local held = applies(rule, list)
          if held == nil or (held and codec and codec ~= rule.codec) then
            unsure = true
          elseif held then
            codec = rule.codec
          end
        end
      end
    end
  end
  if unsure then
    codec = nil
  end
  local no_codec = ctx.seen.untyped
  for _, list in ipairs(lists) do
    for _, cons in ipairs(list) do
      local typed = cons.st == nil or cons.st == reading.type
      for _, rule in ipairs(cons.rules) do
        local problem, detail, element
        local skip = not typed and not PRESENCE[rule.k]
        -- What this AVP's rules here leave unchecked, the predicates do not
        -- count.
        local counts = list == lists[1] or VALUE_KINDS[rule.k] ~= nil
        ctx.seen.untyped = skip or rule.k == "untyped" or (no_codec
          and rule.k == "length" and rule.u == "digits")
        if not skip and rule.c and VALUE_KINDS[rule.k] then
          -- One reading the request with none at hand is unchecked, which
          -- `check_predicates` counts, as of a scope's every rule.
          skip = applies(rule, list) ~= true
        end
        if skip then
          -- Its conditions do not hold, or cannot be read: not checked.
        elseif rule.k == "length" then
          local count
          if rule.u == "octets" then
            count = #data
          elseif rule.u == "characters" then
            -- Octets no UTF-8 text holds have no characters to count: the
            -- rule is broken, as `seanchai.constraints` reads it.
            count = character_count(data)
            if count == nil then
              problem = "not UTF-8 text"
            end
          elseif codec then
            count = digit_count(codec, data)
          end
          if count and not within(count, rule.lo, rule.hi) then
            problem = string.format("%d %s, not %s", count, rule.u,
              bounds(rule.lo, rule.hi))
          end
        elseif rule.k == "range" or rule.k == "exclude" then
          local value = integer_value(reading.type, data)
          if value and rule.k == "range"
            and not ikey_within(value, rule.lo, rule.hi) then
            problem = string.format("%s, not %s", ikey_decimal(value),
              bounds(rule.lo, rule.hi, ikey_decimal))
          elseif rule.k == "exclude" then
            local met, item = items_hold(reading.type, data, rule)
            if met and rule.x then
              problem = item.t .. " is excluded"
            elseif met then
              problem = string.format("%s is excluded", ikey_decimal(item))
            end
          end
        elseif rule.k == "encoding" then
          problem = codec_problem(rule.codec, data, rule.f)
        elseif rule.k == "element" then
          element = ctx.rules.elements[rule.e]
          problem = element and element_problem(element, data, reading.type)
        elseif rule.k == "bits" then
          local set, width = bit_reader(reading.type, data)
          if set then
            problem = bits_problem(rule, set, width)
          end
        elseif rule.k == "absent" and list == lists[1] then
          -- Wherever the document reads it; a scope's own, the predicates'.
          problem = "not allowed"
        elseif rule.k == "flag" and list == lists[1] then
          -- A block with no scope: its conditions on paths from the AVP.
          local holds = not rule.c
            or alternatives_hold(ctx, { [identity] = { avp } }, rule.c)
          if holds then
            check_flag_rule(ctx, cons, rule, avp, path, reading.name)
          end
        elseif rule.k == "members" and reading.type == "Grouped" then
          -- Under conditions, a block with no scope's on paths from the AVP
          -- itself; a scope's, on its siblings, the predicates'.
          local holds = not rule.c
          if rule.c and list == lists[1] then
            holds = alternatives_hold(ctx, { [identity] = { avp } }, rule.c)
          end
          if holds then
            problem, detail = members_problem(ctx, avp, reading, rule)
          end
        elseif rule.k == "members-total" and reading.type == "Grouped" then
          -- Under conditions, a block with no scope's on paths from the AVP
          -- itself; a scope's, each instance on its siblings, the
          -- predicates'.
          local holds = not rule.c
          if rule.c and list == lists[1] then
            holds = alternatives_hold(ctx, { [identity] = { avp } }, rule.c)
          end
          if holds then
            problem = members_total_problem(ctx, avp, rule)
          end
        elseif (rule.c or RELATIONS[rule.k] or rule.k == "values")
          and list == lists[1] then
          -- A block with no scope: its paths start at the AVP itself.
          problem = predicate_problem(ctx, rule, { [identity] = { avp } }, avp,
            reading.name)
        end
        if counts and ctx.seen.untyped then
          ctx.untyped_unchecked = ctx.untyped_unchecked + 1
        end
        if problem then
          local found = interpreted(ctx, cons, rule.k, problem, avp.offset,
            avp.span, path, reading.name)
          found.detail = detail
          if rule.k == "element" then
            -- Beneath the line, the element and where its layout is read.
            found.element = string.format("%s (%s): %s", element.said,
              element.read, element.check)
          end
        end
      end
    end
  end
end

-- Checks the predicates `scoped` (constraints by member name) states of a
-- run of AVPs, each constraint on the AVPs of its identity (`s`). `path`
-- names what holds the run, nil for the message, `here` names it either way,
-- and `anchor` is its octets, for a member missing from it.
-- Whether a term reads what one instance of the AVP of `identity` holds
-- rather than whether one is present: a path from it (`p`), a selector on it
-- (`w`), which keeps or leaves out the instance itself, or a test of its
-- value (`v`, `vs`, `rs`, `b`, `x`, or another AVP's `r`).
local function reads_instance(term, identity)
  return not term.q and not term.m and term.avp == identity
    and ((term.p ~= nil and #term.p > 0) or term.w ~= nil or term.v ~= nil
      or term.vs ~= nil or term.rs ~= nil or term.b ~= nil or term.x ~= nil
      or term.r ~= nil)
end

-- Whether a rule's condition reads the instance of the AVP of `identity` it
-- is on (`reads_instance`), or reads its value as the value another is
-- compared with (`r`), so that each instance is checked as itself.
local function binds(rule, identity)
  for _, conjunction in ipairs(rule.c or {}) do
    for _, term in ipairs(conjunction) do
      local other = term.r
      if reads_instance(term, identity) or (other and not other.q
        and not other.m and other.avp == identity) then
        return true
      end
    end
  end
  return false
end

local function check_predicates(ctx, scoped, avps, path, here, anchor)
  if not scoped then
    return
  end
  -- With `partial`, the run may hold more than was read: what it lacks is
  -- not known to be absent.
  local held = { partial = avps.partial }
  for _, avp in ipairs(avps) do
    local identity = avp.vendor .. ":" .. avp.code
    held[identity] = held[identity] or {}
    held[identity][#held[identity] + 1] = avp
  end
  -- Each subject in turn, by name, so that its findings come out in one
  -- order in every Lua; each its blocks and instances in their order.
  for _, name in ipairs(sorted_names(scoped)) do
    local list = scoped[name]
    for _, cons in ipairs(list) do
      -- A member the body names, or one only its `* [ AVP ]` admits.
      local identity = cons.s
      local subjects = identity and held[identity] or {}
      -- Each of one reading: where that is not of the type the rules were
      -- written for, none is checked.
      local typed = cons.st == nil or not subjects[1]
        or (subjects[1].reading ~= nil and subjects[1].reading.type == cons.st)
      for _, rule in ipairs(cons.rules) do
        local skip = not typed and not PRESENCE[rule.k]
        ctx.seen.untyped = subjects[1] ~= nil and (skip or rule.k == "untyped")
        if skip then
          -- Counted below; a value rule by `check_constraints`.
        elseif rule.k == "absent" then
          -- Of every instance alike: on the first, named without a number.
          if subjects[1] then
            interpreted(ctx, cons, rule.k, "not allowed", subjects[1].offset,
              subjects[1].span, join(path, name), name)
          end
        elseif rule.k == "present" then
          if not subjects[1] and not held.partial then
            interpreted(ctx, cons, rule.k, "missing " .. name, anchor[1],
              anchor[2], here, name)
          end
        elseif rule.k == "members" then
          -- A conditional one, its conditions on the instance's siblings or
          -- on paths from it: each instance its own (`binds`).
          local reading = subjects[1] and subjects[1].reading
          if rule.c and reading and reading.type == "Grouped" then
            for index, subject in ipairs(subjects) do
              local bound = bind(held, identity, subject)
              if alternatives_hold(ctx, bound, rule.c) then
                local at = join(path, instance(name, index, #subjects))
                local problem, detail = members_problem(ctx, subject, reading,
                  rule)
                if problem then
                  local found = interpreted(ctx, cons, rule.k, problem,
                    subject.offset, subject.span, at, name)
                  found.detail = detail
                end
              end
            end
          end
        elseif rule.k == "members-total" then
          -- A conditional one, its conditions on the instance's siblings or
          -- on paths from it: each instance its own.
          local reading = subjects[1] and subjects[1].reading
          if rule.c and reading and reading.type == "Grouped" then
            for index, subject in ipairs(subjects) do
              local bound = bind(held, identity, subject)
              if alternatives_hold(ctx, bound, rule.c) then
                local problem = members_total_problem(ctx, subject, rule)
                if problem then
                  interpreted(ctx, cons, rule.k, problem, subject.offset,
                    subject.span, join(path, instance(name, index, #subjects)),
                    name)
                end
              end
            end
          end
        elseif rule.k == "occurs" then
          -- Where its condition holds, or with none: a count beyond the
          -- bounds on the first instance past them, too few on the scope;
          -- of a run that may hold more, too many alone.
          local count = #subjects
          if not within(count, rule.lo, rule.hi)
            and not (held.partial and within(count, nil, rule.hi))
            and (not rule.c or alternatives_hold(ctx, held, rule.c)) then
            local said = string.format("%d instances, not %s", count,
              bounds(rule.lo, rule.hi))
            if rule.c then
              said = said .. ", with " .. conditions_text(rule.c)
            end
            local past = rule.hi and subjects[rule.hi + 1]
            if past then
              interpreted(ctx, cons, rule.k, said, past.offset, past.span,
                join(path, instance(name, rule.hi + 1, count)), name)
            else
              interpreted(ctx, cons, rule.k, said, anchor[1], anchor[2], here,
                name)
            end
          end
        elseif rule.q and not ctx.request then
          -- Reads the request, which is not at hand: unchecked, said once
          -- for the answer (`result.request_unchecked`).
          ctx.request_unchecked = ctx.request_unchecked + 1
        elseif VALUE_KINDS[rule.k] or rule.k == "untyped" then
          -- `check_constraints`'s, and one that compares nothing.
        elseif rule.k == "flag" then
          -- Each instance, its conditions on its siblings, a path from it
          -- reading that one alone.
          for index, subject in ipairs(subjects) do
            if not rule.c
              or alternatives_hold(ctx, bind(held, identity, subject), rule.c) then
              check_flag_rule(ctx, cons, rule, subject,
                join(path, instance(name, index, #subjects)), name)
            end
          end
        else
          -- Each instance in turn, a path starting at the AVP's name reading
          -- that one alone (every Multiple-Services-Credit-Control of an
          -- initial request holds a Requested-Service-Unit), or none. A
          -- predicate no path of which starts there reads every instance
          -- alike: the first stands for them, reported once, on its octets
          -- and named without a number, being of them all.
          local each = #subjects > 0 and subjects or { false }
          local alike = false
          if #each > 1 and rule.k ~= "values" and not RELATIONS[rule.k]
            and not binds(rule, identity) then
            each, alike = { each[1] }, true
          end
          for index, subject in ipairs(each) do
            local bound = subject and bind(held, identity, subject) or held
            local problem = predicate_problem(ctx, rule, bound, subject or nil,
              name)
            local found
            if problem and subject then
              found = interpreted(ctx, cons, rule.k, problem, subject.offset,
                subject.span, join(path, alike and name
                  or instance(name, index, #subjects)), name)
            elseif problem then
              found = interpreted(ctx, cons, rule.k, problem, anchor[1], anchor[2],
                here, name)
            end
            if found and rule.q then
              -- Read against the request: the plugin links it.
              found.request = true
            end
          end
        end
        if ctx.seen.untyped and not VALUE_KINDS[rule.k] and rule.k ~= "unique" then
          ctx.untyped_unchecked = ctx.untyped_unchecked + 1
        end
      end
    end
  end
end

-- Whether a command's path rule's `ids`, the grouped AVPs from the top level
-- down, are those holding the run checked (`ctx.chain`), and with `last`,
-- those and then `last`, a grouped AVP of that run.
local function chained(ctx, ids, last)
  local chain = ctx.chain
  if #ids ~= #chain + (last and 1 or 0) then
    return false
  end
  for i = 1, #chain do
    if ids[i] ~= chain[i] then
      return false
    end
  end
  return last == nil or ids[#ids] == last
end

-- Checks the unique rules the grouped readings of a run hold for their
-- members: `grouped` lists each grouped AVP of the run with its reading and
-- its path. No two AVPs of one reading hold the member with the same value:
-- every instance of it in each, read as its type octet for octet, against
-- those of the grouped AVPs before, never its own; one not readable as its
-- type, or in a grouped AVP not read (`inside`), is not read. Several rules of
-- one scope on one member are one, the first's.
local function check_unique(ctx, grouped)
  local seen, untyped = {}, {}
  for _, entry in ipairs(grouped) do
    local reading = entry.reading
    local all = member_cons(ctx, reading, entry.loose) or {}
    -- Each a list of the rules on a member's name and what tells its
    -- grouped AVPs apart from another list's: the reading's own, and the
    -- command's on the path to this grouped AVP.
    local lists = {}
    for _, name in ipairs(sorted_names(all)) do
      lists[#lists + 1] = { name = name, list = all[name], key = tostring(reading) }
    end
    for _, path in ipairs(ctx.wcons or {}) do
      if chained(ctx, path.ids, identity_of(entry.avp)) then
        lists[#lists + 1] = { name = path.n, list = { path.c }, 
          key = "path " .. identity_of(entry.avp) }
      end
    end
    local members
    -- The values this grouped AVP adds to each scope's, once it is read.
    local here = {}
    for _, each in ipairs(lists) do
      local name = each.name
      for _, cons in ipairs(each.list) do
        for _, rule in ipairs(cons.rules) do
          local key = rule.k == "unique" and each.key .. "\0" .. rule.i
          if key and not here[key] then
            here[key] = {}
            seen[key] = seen[key] or {}
            members = members or inside(ctx.rules, ctx.pdu, entry.avp) or {}
            local totals, indexes = instances(members)
            ctx.seen.untyped = false
            for _, member in ipairs(members) do
              if identity_of(member) == rule.i then
                local value = value_of(ctx, member, rule.kt)
                if readable(value) then
                  if seen[key][value.data] then
                    interpreted(ctx, cons, "unique", string.format(
                      "same as in another %s beside it", reading.name),
                      member.offset, member.span,
                      join(entry.path, instance(name, indexes[member],
                        totals[rule.i])), name)
                  end
                  here[key][value.data] = true
                end
              end
            end
            if ctx.seen.untyped and not untyped[key] then
              untyped[key] = true
              ctx.untyped_unchecked = ctx.untyped_unchecked + 1
            end
          end
        end
      end
    end
    for key, values in pairs(here) do
      for data in pairs(values) do
        seen[key][data] = true
      end
    end
  end
end

-- What one value table says of a number: its name, or nil.
local function enum_problem(reading, value)
  for _, entry in ipairs(reading.ranges or {}) do
    if value >= entry[2] and value <= entry[3] then
      if entry[1] == "reserved" then
        return ERROR, "is reserved"
      elseif entry[1] == "void" then
        return ERROR, "is void, withdrawn"
      else
        return nil
      end
    end
  end
  if reading.values and reading.values[value] then
    return nil
  end
  -- No values: an Enumerated the clause leaves to another document
  -- (`values_open`), or a type a table prints for an AVP the corpus holds
  -- no values of (RFC 5777's Treatment-Action): nothing to hold it to.
  if reading.values_open or reading.values == nil then
    return nil
  end
  return WARN, "is no value the document defines"
end

-- Validation of a run of AVPs against a body.

local validate_body

-- `path` names the AVP; with `loose` a `* [ AVP ]` admits it: where the document
-- printing the message's command has no row putting the AVP's M or P bit under
-- its reading's rule (`stated`), its M bit is as the sender sets it, and its P
-- bit, unless another document of the application allows it, RFC 6733's to warn
-- of; the V bit is the identity's.
local function check_flags(ctx, avp, reading, path, loose)
  local flags = reading.flags
  if not flags then
    return
  end
  local function rule_for(letter)
    if flags.must:find(letter, 1, true) then return "must" end
    if flags.must_not:find(letter, 1, true) then return "must_not" end
    if flags.should_not:find(letter, 1, true) then return "should_not" end
    if flags.may:find(letter, 1, true) then return "may" end
    if flags.application:find(letter, 1, true) then return "application" end
    return nil
  end
  local bits = { M = AVP_M, V = AVP_V, P = AVP_P }
  for _, letter in ipairs({ "M", "V", "P" }) do
    local set = has(avp.flags, bits[letter])
    local rule = rule_for(letter)
    if loose and letter ~= "V" then
      local stated = reading.stated and reading.stated[letter] or {}
      local asked = stated[ctx.document] and command_says(ctx, reading, ctx.document)
      if letter == "P" and rule == "may" then
        -- What another document of its application allows is no more than that:
        -- RFC 6733's warning alone rests on it.
        for document in pairs(stated) do
          asked = asked or command_says(ctx, reading, document, true)
        end
      end
      rule = asked and rule or nil
    end
    -- Where this bit's rule is written, which its finding names: one place
    -- for every bit, or one per letter.
    local cite = reading.flags_at
    if type(cite) == "table" then
      cite = cite[letter]
    end
    -- With no place to cite, the line names the document read.
    local source = not M.reference(ctx.rules, cite) and reading.read_through or nil
    local found
    if rule == "must" and not set then
      found = finding(ctx.findings, ERROR, "flag-must",
        string.format("%s bit clear, must be set", letter),
        avp.offset, avp.span, path, cite, reading.name)
    elseif rule == "must_not" and set then
      found = finding(ctx.findings, ERROR, "flag-must-not",
        string.format("%s bit set, must not be", letter),
        avp.offset, avp.span, path, cite, reading.name)
    elseif rule == "should_not" and set then
      found = finding(ctx.findings, WARN, "flag-should-not",
        string.format("%s bit set, should not be", letter),
        avp.offset, avp.span, path, cite, reading.name)
    elseif rule == nil and letter == "P" and set then
      -- RFC 6733 section 4.1: no end-to-end security is specified, "therefore,
      -- the P bit SHOULD be set to 0".
      about(finding(ctx.findings, WARN, "flag-p", "P bit set, should be 0",
        avp.offset, avp.span, path), reading)
    end
    if found then
      found.source = source
    end
  end
end

-- `path` names the AVP, and `loose` is whether a `* [ AVP ]` admits it or a
-- grouped AVP holding it, for what it holds.
local function check_data(ctx, avp, reading, path, depth, loose)
  local kind = reading.type
  local findings = ctx.findings
  local pdu = ctx.pdu
  local size = FIXED_SIZE[kind]
  if size then
    if avp.size ~= size then
      about(finding(findings, ERROR, "data-length",
        string.format("%d octets, %s is %d", avp.size, kind, size),
        avp.offset, avp.span, path,
        -- Time and Enumerated are section 4.3.1's, the rest section 4.2's.
        ctx.rules.base and ctx.rules.base[(kind == "Time" or kind == "Enumerated")
          and "derived" or "basic"]), reading)
      return
    end
    if kind == "Enumerated" then
      local value = int32(u32(pdu, avp.data + 1))
      local severity, problem = enum_problem(reading, value)
      if severity then
        finding(findings, severity, "enum-value",
          string.format("%d %s", value, problem),
          avp.offset, avp.span, path, reading.at, reading.name)
      end
    elseif kind == "Unsigned32" then
      local value = u32(pdu, avp.data + 1)
      local identity = avp.vendor .. ":" .. avp.code
      if identity == RESULT_CODE then
        if depth == 0 then
          -- The message's own, which its E bit is held to.
          ctx.result_code = value
        end
        local names = ctx.rules.result_codes[BASE_VENDOR] or {}
        if not names[value] then
          finding(findings, WARN, "result-code",
            string.format("%d is no code a document defines", value),
            avp.offset, avp.span, path, reading.at, reading.name)
        end
      elseif identity == EXPERIMENTAL_CODE then
        ctx.experimental_codes[#ctx.experimental_codes + 1] = {
          value = value, offset = avp.offset, length = avp.span, path = path,
          cite = reading.at,
        }
      elseif ctx.rules.bits[identity] then
        local known = ctx.rules.bits[identity]
        local unknown = {}
        local mask = 1
        for bit = 0, 31 do
          if has(value, mask) and not known[bit] then
            unknown[#unknown + 1] = tostring(bit)
          end
          mask = mask * 2
        end
        if #unknown > 0 then
          finding(findings, NOTE, "bits",
            string.format("%s set, which no document names", bits_text(unknown)),
            avp.offset, avp.span, path, ctx.rules.bits_at[identity] or reading.at,
            reading.name)
        end
      elseif ctx.rules.values and ctx.rules.values[identity] then
        -- A value of an integer AVP no table names: as a bit, a note, since
        -- no table says it is all there is.
        if not ctx.rules.values[identity][value] then
          finding(findings, NOTE, "values",
            string.format("%d is no value a document names", value),
            avp.offset, avp.span, path, ctx.rules.values_at[identity] or reading.at,
            reading.name)
        end
      end
    end
    return
  end
  if kind == "UTF8String" then
    local ok, at = valid_utf8(pdu, avp.data + 1, avp.data + avp.size)
    if not ok then
      about(finding(findings, ERROR, "utf8",
        string.format("invalid UTF-8 at octet %d", at),
        avp.offset, avp.span, path), reading)
    end
  elseif kind == "DiameterIdentity" then
    -- A character no host name holds alone is a warning
    -- (`identity_problem`).
    local problem, weak = identity_problem(data_text(pdu, avp))
    if problem then
      about(finding(findings, weak and WARN or ERROR, "diameter-identity",
        problem, avp.offset, avp.span, path), reading)
    end
  elseif kind == "DiameterURI" then
    local problem, weak = uri_problem(data_text(pdu, avp))
    if problem then
      about(finding(findings, weak and WARN or ERROR, "diameter-uri", problem,
        avp.offset, avp.span, path), reading)
    end
  elseif kind == "IPFilterRule" then
    local problem = filter_problem(data_text(pdu, avp))
    if problem then
      about(finding(findings, ERROR, "ip-filter-rule", problem,
        avp.offset, avp.span, path), reading)
    end
  elseif kind == "Address" then
    if avp.size < 2 then
      about(finding(findings, ERROR, "address",
        "shorter than its 2-octet address family",
        avp.offset, avp.span, path), reading)
      return
    end
    local family = string.byte(pdu, avp.data + 1) * 256 + string.byte(pdu, avp.data + 2)
    local expected = ({ [1] = 4, [2] = 16 })[family]
    if expected and avp.size - 2 ~= expected then
      about(finding(findings, ERROR, "address",
        string.format("IPv%d address of %d octets, not %d", family == 1 and 4 or 6,
          avp.size - 2, expected),
        avp.offset, avp.span, path), reading)
    end
  elseif kind == "Grouped" then
    if depth >= ctx.rules.depth then
      -- Nothing below is read (`inside`).
      return
    end
    if is_failed(avp) then
      -- RFC 6733 section 7.5: what it holds is the AVP that could not be
      -- processed, as received, or a zero-filled stand-in for a missing one,
      -- so nothing inside is held to its own definition, nor read as this
      -- answer's (a copied Result-Code). Only `1* { AVP }` applies.
      if avp.size < 8 then
        finding(findings, ERROR, "avp-missing",
          "holds no AVP, 1* { AVP } requires one",
          avp.offset, avp.span, path, reading.at, reading.name)
      end
      return
    end
    local framing = {}
    local held = parse_avps(pdu, avp.data, avp.data + avp.size, framing, path,
      ctx.rules)
    for _, each in ipairs(framing) do
      findings[#findings + 1] = each
    end
    if unframed(framing) or reading.members == nil then
      -- What does not frame is not known for its members, not even those read
      -- before: nothing below is held to anything (`inside`). One typed
      -- Grouped by a table that prints no rule for it (TS 29.128's
      -- APN-Rate-Control-Status, OMA's charging AVPs) is framed, and no body
      -- says more of it.
      return
    end
    -- The grouped AVPs from the top level down to this one (`ctx.chain`),
    -- which a command's rules on a path within it are matched against.
    ctx.chain[#ctx.chain + 1] = identity_of(avp)
    validate_body(ctx, reading.members, held, path, depth + 1, reading,
      { avp.offset, avp.span }, loose)
    ctx.chain[#ctx.chain] = nil
  end
end

local function times(count)
  return count == 1 and "1 time" or (count .. " times")
end

-- Checks a run of AVPs against `body`: occurrences, positions, what the
-- wildcard admits, each AVP's flags and data, and grouped AVPs inside.
-- `path` names the grouped AVP holding the run, nil for the message's own,
-- and `anchor` is its octets, {offset, length}, where a finding about what
-- the run lacks goes. Of a message's top level that may hold more than was
-- read (`avps.partial`) nothing is said of what it lacks, nor of an AVP too
-- far from its end; what was read of it still breaks a bound or a position.
-- `inner` is set where a `* [ AVP ]` admits `owner`, the grouped AVP's reading,
-- or one holding it (`held_cons`).
validate_body = function(ctx, body, avps, path, depth, owner, anchor, inner)
  local rules = ctx.rules
  local findings = ctx.findings
  anchor = anchor or { ctx.anchor_offset, ctx.anchor_length }
  -- What holds the run, as a finding about the run names it.
  local here = path or ctx.label
  -- The rule the body is: the Grouped AVP's, else the command's ABNF.
  local cite, cite_name = ctx.cite, ctx.cite_name
  if owner then
    cite, cite_name = owner.at, owner.name
  end
  local by_identity = {}
  for index, member in ipairs(body) do
    if member.id then
      local identity = member.id:match("^[^@]+")
      by_identity[identity] = by_identity[identity] or { member = member, index = index }
    end
  end
  -- The constraints the grouped AVP, or at the top the command, holds for
  -- its members.
  local scoped
  if owner then
    scoped = member_cons(ctx, owner, inner)
    -- The command's rules on a path within it whose grouped AVPs, from the
    -- top level, are those holding this run (`ctx.chain`), beside the grouped
    -- AVP's own.
    for _, entry in ipairs(ctx.wcons or {}) do
      if chained(ctx, entry.ids, nil) then
        scoped = scoped or {}
        scoped[entry.n] = scoped[entry.n] or {}
        scoped[entry.n][#scoped[entry.n] + 1] = entry.c
      end
    end
  elseif depth == 0 then
    scoped = ctx.cons
  end
  -- The reading an AVP only `* [ AVP ]` admits is held to, by identity:
  -- the one the scope's rules on it were read for (TS 32.299's CCA, its
  -- Supported-Features), else the message's application's
  -- (`admitted_reading`). And the constraints on each identity, by name, then
  -- in order.
  local admits, on = {}, {}
  for _, name in ipairs(sorted_names(scoped or {})) do
    for _, cons in ipairs(scoped[name]) do
      local id = cons.a or cons.ar
      if id and not admits[cons.s] then
        admits[cons.s] = rules.avps[id]
      end
      if cons.s then
        on[cons.s] = on[cons.s] or {}
        on[cons.s][#on[cons.s] + 1] = cons
      end
    end
  end
  local partial = avps.partial == true
  local counts = {}
  local positions = {}
  -- Each identity's AVPs in order, for the first beyond what is allowed.
  local held = {}
  local unlisted = 0
  local grouped = {}
  -- Each AVP's path names it among the run's AVPs of its identity.
  local totals, indexes = instances(avps)
  local function place_of(avp, name)
    return join(path, instance(name, indexes[avp],
      totals[avp.vendor .. ":" .. avp.code]))
  end
  -- Each AVP's depth and reading, before any rule reads another of the run
  -- (`settle`): this one is the reading selected.
  for _, avp in ipairs(avps) do
    local identity = identity_of(avp)
    local slot = by_identity[identity]
    avp.depth, avp.sure = depth, true
    if slot then
      avp.reading = rules.avps[slot.member.id]
    else
      avp.reading = admits[identity] or admitted_reading(ctx, identity)
    end
  end
  for position, avp in ipairs(avps) do
    local identity = identity_of(avp)
    local slot = by_identity[identity]
    local reading = avp.reading
    local name
    local loose = inner or not slot
    if slot then
      if depth == 0 then
        ctx.listed = ctx.listed + 1
      end
      counts[identity] = (counts[identity] or 0) + 1
      positions[identity] = positions[identity] or position
      held[identity] = held[identity] or {}
      held[identity][#held[identity] + 1] = avp
      name = slot.member.name
    else
      name = avp_label(rules, avp)
      unlisted = unlisted + 1
      if not body.wildcard then
        finding(findings, ERROR, "avp-not-allowed",
          "not allowed, unlisted and no * [ AVP ]",
          avp.offset, avp.span, place_of(avp, name), cite, cite_name)
      elseif ctx.prefs.wildcard_notes then
        finding(findings, NOTE, "avp-by-wildcard", "unlisted, * [ AVP ] admits it",
          avp.offset, avp.span, place_of(avp, name), cite, cite_name)
      end
    end
    local place = place_of(avp, name)
    if reading then
      check_flags(ctx, avp, reading, place, loose)
      check_data(ctx, avp, reading, place, depth, loose)
      check_constraints(ctx, avp, reading, place, on[identity], avps, loose)
      -- A grouped AVP whose members a unique rule may be on: its reading's,
      -- or the command's on a path to it.
      if reading.member_cons or (ctx.wcons and reading.type == "Grouped") then
        grouped[#grouped + 1] = { avp = avp, reading = reading, path = place,
          loose = loose }
      end
    elseif has(avp.flags, AVP_M) then
      about(finding(findings, WARN, "unknown-mandatory",
        "no document defines it, M bit set (DIAMETER_AVP_UNSUPPORTED)",
        avp.offset, avp.span, place), nil, identity)
    else
      finding(findings, NOTE, "unknown-avp", "no document defines it",
        avp.offset, avp.span, place)
    end
  end
  -- Occurrences.
  check_predicates(ctx, scoped, avps, path, here, anchor)
  check_unique(ctx, grouped)
  local wildcard = body.wildcard
  if wildcard and unlisted < wildcard.min then
    if not partial then
      finding(findings, ERROR, "avp-missing",
        string.format("%d unlisted AVP%s, * [ AVP ] needs %d", unlisted,
          unlisted == 1 and "" or "s", wildcard.min),
        anchor[1], anchor[2], here, cite, cite_name)
    end
  elseif wildcard and wildcard.max >= 0 and unlisted > wildcard.max then
    finding(findings, ERROR, "avp-occurrences",
      string.format("%d unlisted AVPs, * [ AVP ] allows %d", unlisted, wildcard.max),
      anchor[1], anchor[2], here, cite, cite_name)
  end
  -- A body listing one AVP on several lines (TS 29.234's RAR, `{
  -- Destination-Host }` and `[ Destination-Host ]`) admits as many as the
  -- lines together do.
  local allowed, order = {}, {}
  for _, member in ipairs(body) do
    if member.id then
      local identity = member.id:match("^[^@]+")
      local bound = allowed[identity]
      if not bound then
        bound = { member = member, min = 0, max = 0 }
        allowed[identity] = bound
        order[#order + 1] = identity
      end
      bound.min = bound.min + member.min
      if bound.max >= 0 then
        bound.max = member.max < 0 and -1 or bound.max + member.max
      end
    end
  end
  for _, identity in ipairs(order) do
    local bound = allowed[identity]
    local member = bound.member
    local count = counts[identity] or 0
    if partial and count < bound.min then
      -- The rest may be in what was not read.
    elseif count == 0 and bound.min > 0 then
      finding(findings, ERROR, "avp-missing",
        string.format("missing %s%s", member.name,
          bound.min > 1 and (", required " .. times(bound.min)) or ""),
        anchor[1], anchor[2], here, cite, cite_name)
    elseif count < bound.min then
      finding(findings, ERROR, "avp-missing",
        string.format("%s occurs %s, at least %d", member.name, times(count),
          bound.min),
        anchor[1], anchor[2], here, cite, cite_name)
    elseif bound.max >= 0 and count > bound.max then
      -- On the first beyond the bound.
      local extra = held[identity][bound.max + 1]
      finding(findings, ERROR, "avp-occurrences",
        string.format("occurs %s, at most %d", times(count), bound.max),
        extra.offset, extra.span, place_of(extra, member.name), cite, cite_name)
    end
  end
  for _, member in ipairs(body) do
    if not member.id and (member.hole or member.placeholder) then
      finding(findings, NOTE, "unverifiable",
        string.format("%s unchecked, the corpus cannot complete it (%s)", member.name,
          member.hole or "undefined"),
        anchor[1], anchor[2], here, cite, cite_name)
    end
  end
  -- Fixed positions: the fixed members the body lists before any other must
  -- lead the run, in that order, and those after every other must end it.
  local leading = {}
  for _, member in ipairs(body) do
    if member.presence ~= "fixed" then
      break
    end
    leading[#leading + 1] = member
  end
  local expected = 1
  for _, member in ipairs(leading) do
    local identity = member.id and member.id:match("^[^@]+")
    local at = identity and positions[identity]
    if at then
      if at ~= expected then
        local avp = avps[at]
        finding(findings, ERROR, "avp-position",
          string.format("AVP %d, must be AVP %d", at, expected),
          avp.offset, avp.span, place_of(avp, member.name), cite, cite_name)
      end
      expected = expected + 1
    end
  end
  local trailing = {}
  for index = #body, 1, -1 do
    local member = body[index]
    if member.presence ~= "fixed" or index <= #leading then
      break
    end
    table.insert(trailing, 1, member)
  end
  expected = #avps - #trailing + 1
  for _, member in ipairs(trailing) do
    local identity = member.id and member.id:match("^[^@]+")
    local at = identity and positions[identity]
    -- What was not read may follow: an AVP too near the end of what was is
    -- not out of place.
    if at and (at < expected or (at > expected and not partial)) then
      local avp = avps[at]
      finding(findings, ERROR, "avp-position",
        string.format("AVP %d of %d, must be among the last", at, #avps),
        avp.offset, avp.span, place_of(avp, member.name), cite, cite_name)
    end
    expected = expected + 1
  end
end

-- One candidate: validates the message's AVPs against `body`. A rule reads
-- the message's header (`ctx.header`: its flags, and its command code and
-- application id as keys of what the wire carries) and its top-level AVPs by
-- identity (`ctx.top`), whatever its scope; `ctx.partial` is true where the
-- message may hold more than those (`avps.partial`).
local function run(rules, prefs, pdu, avps, header_findings, form, anchor, request)
  local top = {}
  for _, avp in ipairs(avps) do
    local identity = avp.vendor .. ":" .. avp.code
    top[identity] = top[identity] or {}
    top[identity][#top[identity] + 1] = avp
  end
  local seen = { untyped = false }
  local ctx = {
    header = {
      flags = u8(pdu, 5),
      code = "\128\000\000\000\000\000" .. pdu:sub(6, 8),
      application = "\128\000\000\000\000" .. pdu:sub(9, 12),
    },
    top = top,
    partial = avps.partial == true,
    chain = {},
    document = form.candidate and form.candidate.document,
    wcons = form.wcons,
    request = request,
    -- What reads the request: its octets kept, the same rules.
    asked = request and { pdu = request.pdu, rules = rules, seen = seen },
    request_unchecked = 0,
    -- The rules unchecked since the type of a value they read is not known,
    -- and whether the rule being checked met one (`value_reading`).
    untyped_unchecked = 0,
    seen = seen,
    rules = rules,
    prefs = prefs,
    pdu = pdu,
    findings = {},
    label = form.label,
    cite = form.cite,
    cite_name = form.cite_name,
    anchor_offset = anchor[1],
    anchor_length = anchor[2],
    experimental_codes = {},
    listed = 0,
    cons = form.cons,
    application = form.application,
  }
  for _, each in ipairs(header_findings) do
    ctx.findings[#ctx.findings + 1] = each
  end
  validate_body(ctx, form.body, avps, nil, 0, nil)
  return ctx
end

-- How many findings are errors, warnings and notes, and how many of the
-- notes are of interpreted rules.
local function score(findings)
  local errors, warnings, notes, interpreted = 0, 0, 0, 0
  for _, each in ipairs(findings) do
    if each.severity == ERROR then
      errors = errors + 1
    elseif each.severity == WARN then
      warnings = warnings + 1
    else
      notes = notes + 1
      if each.interpreted then
        interpreted = interpreted + 1
      end
    end
  end
  return errors, warnings, notes, interpreted
end

-- The application a relayed message (id 0xffffffff) belongs to: the one id its
-- application-id AVPs name, each at its top level and in each
-- Vendor-Specific-Application-Id, or nil where it holds none. Where that is
-- not known, `unresolved`: they name several, or one may be in what was not
-- read, the top level held in part (`avps.partial`), a
-- Vendor-Specific-Application-Id not read (`inside`), or an application-id AVP
-- that is no Unsigned32; then the findings of those that do not frame, else
-- nil.
local function relayed_application(pdu, avps, rules)
  local application
  local unresolved = avps.partial and {} or nil
  local totals, indexes = instances(avps)
  local function named(avp)
    if avp.vendor ~= BASE_VENDOR or (avp.code ~= 258 and avp.code ~= 259) then
      return
    end
    local id = avp.size == 4 and u32(pdu, avp.data + 1) or nil
    if id == nil or (application ~= nil and application ~= id) then
      unresolved = unresolved or {}
    end
    application = application or id
  end
  for _, avp in ipairs(avps) do
    named(avp)
    if avp.vendor == BASE_VENDOR and avp.code == 260 then
      local framing = {}
      local inner = parse_avps(pdu, avp.data, avp.data + avp.size, framing,
        instance("Vendor-Specific-Application-Id", indexes[avp], totals["0:260"]),
        rules)
      if unframed(framing) then
        unresolved = unresolved or {}
        for _, each in ipairs(framing) do
          unresolved[#unresolved + 1] = each
        end
      else
        for _, each in ipairs(inner) do
          named(each)
        end
      end
    end
  end
  return application, unresolved
end

local function pinned(prefs, candidates)
  if not prefs.pin or prefs.pin == "" then
    return candidates
  end
  local wanted = {}
  for reference in prefs.pin:gmatch("[^,%s]+") do
    wanted[reference] = true
  end
  local kept = {}
  for _, candidate in ipairs(candidates) do
    if wanted[candidate.document] then
      kept[#kept + 1] = candidate
    end
  end
  if #kept == 0 then
    return candidates
  end
  return kept
end

local function find_candidates(rules, application, code, request)
  local flag = request and "1" or "0"
  local exact = rules.commands[application .. ":" .. code .. ":" .. flag]
  if exact then
    return exact, "exact"
  end
  local any = rules.commands["*:" .. code .. ":" .. flag]
  if any then
    return any, "any-application"
  end
  return nil, nil
end

-- Whether `held` octets of a message are fewer than its header's `length`,
-- or that is no length a header allows: what else it holds is not known.
local function cut(length, held)
  return length > held or length < 20
end

-- What an answer's rules read of a request, kept from the request until its
-- answer comes: the octets of each of its top-level AVPs whose identity a
-- rule's path on the request starts at (`rules.requests` lists them for the
-- request's "app:code", or "*:code" for a command printed with no
-- application), as {pdu=octets, top={[identity]={avp, ...}}, unframed=}:
-- `top` those AVPs read again from the octets kept, which a path on the
-- request reads as a sibling path reads the run (`term_avps`), and `unframed`
-- true where the request's top level does not frame as AVPs, or the octets
-- given are fewer than its header's length (a capture cut short, at an AVP's
-- end too), so that an AVP not read may be one beyond what was. `application`
-- is whose answers' rules say what is kept: another's do not read it. Nil for
-- an answer, a header too short, a request no rule reads, or a relayed one
-- whose application is not known.
function M.request_values(rules, pdu)
  if #pdu < 20 or not rules.requests or not has(u8(pdu, 5), CMD_R) then
    return nil
  end
  local code = u24(pdu, 6)
  local application = u32(pdu, 9)
  local framing = {}
  local avps = parse_avps(pdu, 20, math.min(u24(pdu, 2), #pdu), framing, nil,
    rules)
  avps.partial = unframed(framing) or cut(u24(pdu, 2), #pdu)
  if application == RELAY then
    local found, unresolved = relayed_application(pdu, avps, rules)
    if unresolved then
      return nil
    end
    application = found or application
  end
  local wanted, any = {}, false
  for _, key in ipairs({ application .. ":" .. code, "*:" .. code }) do
    for _, identity in ipairs(rules.requests[key] or {}) do
      wanted[identity], any = true, true
    end
  end
  if not any then
    return nil
  end
  local parts = {}
  for _, avp in ipairs(avps) do
    if wanted[avp.vendor .. ":" .. avp.code] then
      parts[#parts + 1] = pdu:sub(avp.offset + 1, avp.offset + avp.span)
    end
  end
  return M.request_read(rules, table.concat(parts), avps.partial, application)
end

-- What `request_values` gives of a request, from its `pdu`, `unframed` and
-- `application` alone, which a store may keep in its place: `top` read again.
function M.request_read(rules, pdu, unframed_, application)
  local top = {}
  for _, avp in ipairs(parse_avps(pdu, 0, #pdu, {})) do
    local identity = identity_of(avp)
    -- Which print it is held to is not looked up: the identity's own reading,
    -- not known to be the one selected (`settle`).
    avp.depth, avp.reading, avp.sure = 0, rules.avps[identity], false
    top[identity] = top[identity] or {}
    top[identity][#top[identity] + 1] = avp
  end
  return { pdu = pdu, top = top, unframed = unframed_, application = application }
end

-- Whether the run `a` ranks ahead of `b`: fewer errors, then fewer warnings,
-- then, between prints of one document (`same`), fewer breaches of
-- interpreted rules, then the body listing more of the message's AVPs rather
-- than leaving them to * [ AVP ]; on a tie the first, which the generator
-- orders by the documents' precedence. Interpreted rules tell one document's
-- procedures apart (TS 29.273's S6b AA-Request, for PMIPv6 and for MIPv4
-- FACoA), but not one document from another: a document whose prose no one
-- has read would win every message breaking a rule another's prose was read
-- for (3GPP2 X.S0013-006's Cx commands, printed as TS 29.229 prints them).
local function ahead(a, b, same)
  for _, index in ipairs(same and { 1, 2, 3, 4 } or { 1, 2, 4 }) do
    if a.score[index] ~= b.score[index] then
      return a.score[index] < b.score[index]
    end
  end
  return a.order < b.order
end

-- The run a message is held to: each document's best print, ranked among
-- its prints (`ahead`, interpreted rules counted), then the best of those,
-- ranked across documents (interpreted rules not counted).
local function choose(runs)
  local leading, documents = {}, {}
  for _, each in ipairs(runs) do
    local document = each.form.candidate and each.form.candidate.document or ""
    local held = leading[document]
    if held == nil then
      documents[#documents + 1] = document
      leading[document] = each
    elseif ahead(each, held, true) then
      leading[document] = each
    end
  end
  local best = nil
  for _, document in ipairs(documents) do
    local each = leading[document]
    if best == nil or ahead(each, best, false) then
      best = each
    end
  end
  return best
end

-- How many other readings `other_readings` gives at most.
local MAX_READINGS = 3

-- What `other_readings` tells findings apart by: the AVP instance or body a
-- finding is about and its problem, the message up to its first comma:
-- "missing Result-Code" of a body's "missing Result-Code, required with not
-- Experimental-Result", "16 digits" of "16 digits, not 14 to 15". The rule
-- alone would not do, a body's predicates naming the member in the message.
local function finding_key(each)
  local message = each.message or each.rule
  return (each.path or "") .. "\0" .. (message:match("^(.-), ") or message)
end

-- The other prints of the command the message fits as well as the chosen
-- one, `best`, but for interpreted rules: the same errors and warnings,
-- losing on breaches of interpreted rules, tying on them too, or another
-- document's print, whose interpreted rules the ranking does not count
-- (`ahead`). The ranking cannot tell which procedure the message belongs
-- to, nor which document's prose was read for it, so their interpreted
-- findings, which the choice would hide, are kept: but those
-- saying of an AVP instance or body what a finding of the chosen print says
-- of it, by whatever rule (its avp-missing "missing Result-Code" for a
-- predicate's "missing Result-Code, required with ..."), each candidate
-- with none left out. Each is {candidate, form, where, label, reference,
-- findings}, cited as
-- the chosen print's findings are (`M.cited`); at most MAX_READINGS, the
-- closest by the ranking first, and how many more there are.
local function other_readings(rules, prefs, runs, best, best_score, findings)
  local reported = {}
  for _, each in ipairs(findings) do
    reported[finding_key(each)] = true
  end
  local readings = {}
  for _, each in ipairs(runs) do
    if each.form ~= best and each.form.candidate
      and each.score[1] == best_score[1] and each.score[2] == best_score[2] then
      local kept = {}
      for _, found in ipairs(each.ctx.findings) do
        if found.interpreted and not reported[finding_key(found)] then
          kept[#kept + 1] = found
        end
      end
      if #kept > 0 then
        readings[#readings + 1] = { run = each, findings = kept }
      end
    end
  end
  table.sort(readings, function(one, other)
    local a, b = one.run.score, other.run.score
    if a[3] ~= b[3] then
      return a[3] < b[3]
    end
    if a[4] ~= b[4] then
      return a[4] < b[4]
    end
    return one.run.order < other.run.order
  end)
  local shown = {}
  for index = 1, math.min(#readings, MAX_READINGS) do
    local form = readings[index].run.form
    -- `command` for `M.cited`, which gives the reading its `reference`.
    shown[index] = M.cited(rules, {
      candidate = form.candidate,
      command = form.candidate,
      form = form.form,
      where = form.where,
      label = form.label,
      findings = readings[index].findings,
    }, prefs)
  end
  return shown, #readings - #shown
end

-- Validates one Diameter PDU, a string of its octets, and for an answer
-- `asked`, what `M.request_values` kept of the request it answers, nil where
-- that is not at hand. Returns a table:
--   command     the chosen candidate {name, abbreviation, document, section}
--   reference   where the command is defined (`M.reference`), or nil
--   form        "command", "answer-message" or nil when nothing matched
--   findings    {severity, rule, message, offset, length, path, reference,
--               interpreted, where, line, full}: `path` the AVP or body the
--               finding is about, from the message's top; `reference` where
--               the rule broken is written, or nil; `interpreted` true for a
--               rule read in prose, a note; `where`, `line` and `full` from
--               `M.cited`
--   label       what the message's own AVPs are named by: the command's
--               abbreviation, "answer-message" or nil
--   others      the other candidates, each {candidate, errors, warnings, notes}
--   other_readings  the other candidates the message fits as well but for
--               interpreted rules, whose interpreted findings it hides
--               (`other_readings`), each {candidate, form, where, label,
--               reference, findings}, at most MAX_READINGS, the closest first
--   more_readings  how many more there are than that
--   header      code, flags, application, length
--   request_unchecked  how many rules reading the request were left unchecked
--               for want of it; a finding of one that was checked has
--               `request` true
--   asked       whether the rules were held to `asked`: false for none, and
--               for one kept for another application's answers
--   untyped_unchecked  how many rules were left unchecked since the type of a
--               value they read is not known (`rules.contested`)
function M.validate(rules, pdu, prefs, asked)
  prefs = prefs or {}
  local header_findings = {}
  local result = {
    findings = header_findings, others = {}, other_readings = {}, more_readings = 0,
  }
  if #pdu < 20 then
    finding(header_findings, ERROR, "header-truncated",
      string.format("%d octets, too few for a header", #pdu), 0, #pdu, HEADER)
    return M.cited(rules, result, prefs)
  end
  local version = u8(pdu, 1)
  local length = u24(pdu, 2)
  local flags = u8(pdu, 5)
  local code = u24(pdu, 6)
  local application = u32(pdu, 9)
  local request = has(flags, CMD_R)
  local error_bit = has(flags, CMD_E)
  result.header = {
    version = version, length = length, flags = flags, code = code,
    application = application, request = request, error_bit = error_bit,
  }
  if version ~= 1 then
    finding(header_findings, ERROR, "header-version",
      string.format("version %d, not 1", version), 0, 1, HEADER)
  end
  if length ~= #pdu then
    finding(header_findings, ERROR, "header-length",
      string.format("length %d, the message holds %d", length, #pdu), 1, 3, HEADER)
  end
  if length % 4 ~= 0 then
    finding(header_findings, ERROR, "header-length",
      string.format("length %d, not a multiple of 4", length), 1, 3, HEADER)
  end
  if flags % 16 ~= 0 then
    finding(header_findings, WARN, "header-reserved-flags",
      string.format("reserved flags set (0x%02x)", flags % 16), 4, 1, HEADER)
  end
  if request and error_bit then
    finding(header_findings, ERROR, "header-e-bit", "E bit set on a request", 4, 1,
      HEADER)
  end
  if not request and has(flags, CMD_T) then
    finding(header_findings, ERROR, "header-t-bit", "T bit set on an answer", 4, 1,
      HEADER)
  end
  local last = math.min(length, #pdu)
  local framing = {}
  local avps = parse_avps(pdu, 20, last, framing, nil, rules)
  for _, each in ipairs(framing) do
    header_findings[#header_findings + 1] = each
  end
  -- The message may hold more than was read: its top level does not frame as
  -- AVPs, or the octets given are fewer than its header's length (a capture
  -- cut short, at an AVP's end too). Nothing is known absent from its top
  -- level then, nor any count over it; a value read there may still prove a
  -- rule broken.
  avps.partial = unframed(framing) or cut(length, #pdu)

  local looked_up = application
  if application == RELAY then
    local found, unresolved = relayed_application(pdu, avps, rules)
    if unresolved then
      -- Whose command it is is not known.
      for _, each in ipairs(unresolved) do
        header_findings[#header_findings + 1] = each
      end
      return M.cited(rules, result, prefs)
    end
    looked_up = found or application
  end
  if asked and asked.application ~= looked_up then
    -- Kept for the rules of another application's answers, not for these.
    asked = nil
  end
  result.asked = asked ~= nil
  local candidates, tier = find_candidates(rules, looked_up, code, request)
  result.tier = tier
  local forms = {}
  if candidates then
    candidates = pinned(prefs, candidates)
    for _, candidate in ipairs(candidates) do
      if error_bit and not request then
        local answer = rules.answers[candidate.answer or ""] or rules.answers[rules.base_answer]
        if answer then
          forms[#forms + 1] = {
            application = looked_up,
            candidate = candidate,
            body = answer.members,
            form = "answer-message",
            where = "the answer-message of " .. answer.defined_in .. " section "
              .. answer.section,
            label = "answer-message",
            cite = answer.at,
            cons = answer.cons,
          }
        end
      else
        forms[#forms + 1] = {
          application = looked_up,
          candidate = candidate,
          body = candidate.members,
          form = "command",
          where = candidate.abbreviation,
          label = candidate.abbreviation,
          cite = candidate.at,
          cite_name = candidate.name,
          cons = candidate.cons,
          wcons = candidate.wcons,
        }
      end
    end
  elseif error_bit and not request and rules.answers[rules.base_answer] then
    local answer = rules.answers[rules.base_answer]
    forms[1] = {
      application = looked_up,
      body = answer.members,
      form = "answer-message",
      where = "the answer-message of " .. answer.defined_in .. " section "
        .. answer.section,
      label = "answer-message",
      cite = answer.at,
      cons = answer.cons,
    }
  end
  if #forms == 0 then
    finding(header_findings, NOTE, "unknown-command",
      string.format("no document defines command %d %s, application %d", code,
        request and "request" or "answer", looked_up),
      5, 3, HEADER)
    return M.cited(rules, result, prefs)
  end

  local runs = {}
  for _, form in ipairs(forms) do
    local ctx = run(rules, prefs, pdu, avps, header_findings, form, { 0, last }, asked)
    local errors, warnings, notes, interpreted = score(ctx.findings)
    runs[#runs + 1] = {
      form = form, ctx = ctx, errors = errors, warnings = warnings, notes = notes,
      score = { errors, warnings, interpreted, -ctx.listed }, order = #runs + 1,
    }
  end
  local chosen = choose(runs)
  local best, best_ctx, best_score = chosen.form, chosen.ctx, chosen.score

  -- What the answer's codes say, against the chosen reading.
  for _, each in ipairs(best_ctx.experimental_codes) do
    local vendor_codes = nil
    for vendor, names in pairs(rules.result_codes) do
      if vendor ~= BASE_VENDOR and names[each.value] then
        vendor_codes = names
      end
    end
    if not vendor_codes then
      finding(best_ctx.findings, NOTE, "experimental-result-code",
        string.format("%d is no code a document defines", each.value),
        each.offset, each.length, each.path, each.cite, "Experimental-Result-Code")
    end
  end
  local result_code = best_ctx.result_code
  if result_code and not request then
    -- RFC 6733 section 7.1.3: a protocol error (3xxx) only with the E bit;
    -- 7.1.4: a transient failure (4xxx) only without it; 7.1.5: a permanent
    -- failure (5xxx) "SHOULD" go without it and "MAY" in an answer-message
    -- with it; 7.2: the E bit is set for a protocol error, so not for a
    -- success (2xxx) or an informational code (1xxx).
    local protocol = result_code >= 3000 and result_code < 4000
    local transient = result_code >= 4000 and result_code < 5000
    local permanent = result_code >= 5000 and result_code < 6000
    if protocol and not error_bit then
      finding(best_ctx.findings, WARN, "e-bit-missing",
        string.format("E bit clear, Result-Code %d is a protocol error",
          result_code), 4, 1, HEADER)
    elseif error_bit and transient then
      finding(best_ctx.findings, WARN, "e-bit-transient",
        string.format("E bit set, Result-Code %d is a transient failure (4xxx)",
          result_code), 4, 1, HEADER)
    elseif error_bit and not protocol and not permanent then
      finding(best_ctx.findings, WARN, "e-bit-unexpected",
        string.format("E bit set, Result-Code %d is no protocol error (3xxx)"
          .. " or permanent failure (5xxx)", result_code), 4, 1, HEADER)
    end
  end
  if best.candidate then
    if best.candidate.proxiable ~= nil
      and best.candidate.proxiable ~= has(flags, CMD_P) then
      finding(best_ctx.findings, ERROR, "header-p-bit",
        string.format("P bit %s, %s's header %s PXY",
          has(flags, CMD_P) and "set" or "clear", best.candidate.abbreviation,
          best.candidate.proxiable and "prints" or "lacks"), 4, 1, HEADER,
        best.candidate.at, best.candidate.name)
    end
  end

  result.other_readings, result.more_readings = other_readings(rules, prefs, runs,
    best, best_score, best_ctx.findings)
  result.command = best.candidate
  result.request_unchecked = best_ctx.request_unchecked
  result.untyped_unchecked = best_ctx.untyped_unchecked
  result.form = best.form
  result.where = best.where
  result.label = best.label
  result.findings = best_ctx.findings
  for _, each in ipairs(runs) do
    if each.form ~= best and each.form.candidate then
      result.others[#result.others + 1] = {
        candidate = each.form.candidate, errors = each.errors, warnings = each.warnings,
        notes = each.notes,
      }
    end
  end
  return M.cited(rules, result, prefs)
end

-- Where the explorer shows a finding whose cited clause it cannot: the AVP the
-- finding is about, at its defining clause, for a check of RFC 6733's data
-- formats or AVP framing; the command's definition for one of the header or
-- the E bit; else the cited document. Gives `reference` its `explorer` and,
-- as `explorer_place`, what that link shows, as "Destination-Host, RFC 6733
-- section 6.5".
local function explore_instead(rules, each, result, reference, explorer)
  local cite, name = each.explore, each.explore_name
  if not cite and each.identity and rules.avps[each.identity] then
    local reading = rules.avps[each.identity]
    cite, name = reading.at, reading.name
  end
  if not cite and HEADER_RULES[each.rule] and result.command then
    cite, name = result.command.at, result.command.name
  end
  local instead = M.reference(rules, cite, name, explorer)
  if instead and instead.explorer then
    reference.explorer = instead.explorer
    reference.explorer_place = (name and name .. ", " or "") .. instead.place
  else
    reference.explorer, reference.explorer_place = reference.top, reference.label
  end
end

local FLAG_RULES = {
  ["flag-must"] = true, ["flag-must-not"] = true, ["flag-should-not"] = true,
}

-- A path cut to its last two names, "… > MIP-Home-Agent-Host >
-- Destination-Realm", which is enough to find the AVP in the message's tree.
local function shortened(path)
  local names = {}
  for name in (path .. " > "):gmatch("(.-) > ") do
    names[#names + 1] = name
  end
  if #names <= 2 then
    return path
  end
  return "\226\128\166 > " .. names[#names - 1] .. " > " .. names[#names]
end

-- What a finding's line ends in: where its rule is written, as
-- "[TS 29.272 7.3.43, interpreted]" or "[TS 29.061 table 9a]" for a flag
-- rule, which a row of the table states; "" with nothing to say.
local function source_text(each)
  local said = each.source
  local reference = each.reference
  if reference then
    said = FLAG_RULES[each.rule] and reference.table and reference.short
      or reference.brief
  end
  if each.interpreted then
    said = said and (said .. ", interpreted") or "interpreted"
  end
  return said and (" [" .. said .. "]") or ""
end

-- Gives each finding its `reference` (`M.reference`), a base check RFC 6733's
-- section, and the result the `reference` of its command's definition. The
-- explorer links start at `prefs.explorer`, else `rules.explorer`; an empty
-- address leaves them out. A finding with a reference has an explorer link
-- whenever there is an address: where its cited clause holds nothing the
-- explorer can show, `explore_instead`'s. Gives each its `path` where it had
-- none, the message's AVPs being named by the command, its `where`, the path
-- shortened, and its `line`, as "… > MIP-Home-Agent-Host > Destination-Realm:
-- not epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org [TS 29.272 7.3.43, interpreted]",
-- and its `full`, the line with what it cuts short (`detail`), a list of
-- more than three members, in full.
function M.cited(rules, result, prefs)
  local base = rules.base or {}
  local explorer = prefs and prefs.explorer
  if explorer == nil then
    explorer = rules.explorer
  end
  if explorer == "" then
    explorer = nil
  end
  for _, each in ipairs(result.findings) do
    if each.cite == nil and BASE_RULES[each.rule] then
      each.cite = base[BASE_RULES[each.rule]]
    end
    each.reference = M.reference(rules, each.cite, each.cite_name, explorer)
    if explorer and each.reference and not each.reference.explorer then
      explore_instead(rules, each, result, each.reference, explorer)
    end
    each.path = each.path or result.label or "Message"
    each.where = shortened(each.path)
    local source = source_text(each)
    each.line = each.where .. ": " .. (each.message or each.rule) .. source
    each.full = each.detail and (each.where .. ": " .. each.detail .. source)
      or each.line
  end
  if result.command then
    result.reference = M.reference(rules, result.command.at, result.command.name,
      explorer)
    if result.reference and not result.reference.explorer then
      result.reference.explorer = result.reference.top
    end
  end
  return result
end

M.parse_avps = parse_avps
M.codec_problem = codec_problem
M.element_problem = element_problem
M.digit_count = digit_count

-- Why a bits rule {r=relation, b={bits}} does not hold of an AVP's data of
-- `kind`, or nil where it holds or the data is no such number.
function M.bits_problem(rule, kind, s)
  local set, width = bit_reader(kind, s)
  return set and bits_problem(rule, set, width)
end
M.valid_utf8 = valid_utf8
M.integer_value = integer_value
M.time_key = time_key
M.ikey_less = ikey_less
M.ikey_within = ikey_within
M.ikey_decimal = ikey_decimal
M.identity_problem = identity_problem
M.uri_problem = uri_problem
-- What the rule set's engine (`engine.lua`) reads of the core besides.
M.character_count = character_count
M.filter_problem = filter_problem
M.octet_bit = octet_bit
M.bit_reader = bit_reader
M.set_bits_problem = bits_problem
M.enum_problem = enum_problem
M.relayed_application = relayed_application
M.name_less = name_less
M.time_key = time_key

return M
