-- Seanchaí Diameter validation: the checks, over one PDU's bytes.
--
-- Plain Lua that runs on 5.1 through 5.5, and nothing of Wireshark's: no
-- bitwise operators, no `string.unpack`, no `utf8` library, no `goto`, since
-- Wireshark 4.2 (Ubuntu 24.04) embeds Lua 5.2, 4.4 and 4.6 Lua 5.4, and 5.0's
-- official builds Lua 5.5. The plugin glue hands `validate` a PDU as a string
-- and draws what comes back.
--
-- `rules` is the table `seanchai wireshark-plugin` writes from the corpus:
--   rs              the resolved rule set (`seanchai.ruleset`, written by
--                   `seanchai.wireshark._engine`): its prints (a command's
--                   body, its attached rules and, per identity, the flag
--                   entries of each place: `any`, `uses`, `below`, `inside`),
--                   readings, bodies, rules (each with where it holds and its
--                   lowered check), error forms, candidates per header key
--                   (`by_key`, "app:code:R", "*:code:R" for id-less ones),
--                   the request paths answers read, the default reading of
--                   each identity, the `contested` identities and the values
--                   registry
--   avps[id]        what an AVP is: name, the document it is read through,
--                   its definition's flags (the V bit is read from them),
--                   values and citations
--   result_codes[vendor][code], bits[identity][bit], values[identity][value]
--   docs[n]         a document: reference, label, explorer id, URL, link kind
--   cites[n]        a place in one: document number, clause, page or false,
--                   the table's label or false, and true for a clause the
--                   corpus places nothing in, which the explorer cannot show
--   elements[n]     an element registry entry a rule's encoding reads
--   depth           how many grouped AVPs at most hold an AVP that is read
--                   (`seanchai.constraints.MAX_DEPTH`)
--   base[kind]      the RFC 6733 sections the header and format checks cite
--   explorer        the explorer site's address, or nil (`--rules-only`
--                   writes it; the plugin passes its preference instead)
-- An AVP is its identity, "vendor:code", wherever a rule is on one or reads
-- one; its name is only what a finding calls it, two AVPs sharing some.
--
-- Every check holds, breaks with a finding, or is not checked with one
-- reason, the first of REASON_ORDER where several say (`result.unchecked`,
-- by reason; `unchecked_total`; `unchecked_rules`, each rule's locator,
-- reason and offset).

local M = {}

local ERROR, WARN, NOTE = "error", "warn", "note"
M.ERROR, M.WARN, M.NOTE = ERROR, WARN, NOTE

local BASE_VENDOR = 0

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
    text = text .. ", page " .. page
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

-- Interpreted constraints (docs/consumers.md#interpreted-constraints): what a
-- person read in a clause's prose of an AVP's value or presence, compiled
-- into `rs.rules` (`seanchai.ruleset`): each rule on an identity (`on`), its
-- check lowered (`c`: a value rule, a count, an implication, members, a
-- total, unique, a relation or a flag, `seanchai.ruleset._lower`), where it
-- holds (`w`) and its clause (`at`), `rq` where it reads the request an
-- answer answers. Every finding is a note marked `interpreted`, citing its
-- clause. Every integer a check compares a value with is its key
-- (`ikey_less`); a length's, a count's and a bits rule's numbers are plain
-- numbers.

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
  elseif codec == "ip-address" or codec == "ip-address-ipv6-prefix"
      or codec == "ip-address-ipv6-interface-id" then
    -- An Address of no family, or of an IP family not holding its
    -- address's octets, is no value to read: its format finding reports it
    -- (REVIEW-N B3).
    if #s < 2 then
      return nil, "unreadable"
    end
    local family, size = string.byte(s, 1) * 256 + string.byte(s, 2), #s - 2
    if (family == 1 and size ~= 4) or (family == 2 and size ~= 16) then
      return nil, "unreadable"
    end
    if not ((family == 1 and size == 4) or (family == 2 and size == 16)) then
      return string.format("no IPv4 or IPv6 address (family %d, %d octets)",
        family, size)
    end
    -- An IPv6 prefix's interface identifier, the lower 64 bits (octets 11
    -- to 18), or an interface identifier's prefix, the higher 64 (octets 3
    -- to 10), is zero.
    local zero = string.rep("\000", 8)
    if family == 2 and codec == "ip-address-ipv6-prefix"
        and s:sub(11, 18) ~= zero then
      return "an IPv6 prefix whose lower 64 bits are not zero"
    end
    if family == 2 and codec == "ip-address-ipv6-interface-id"
        and s:sub(3, 10) ~= zero then
      return "an IPv6 interface identifier whose higher 64 bits are not zero"
    end
    return nil
  end
  if not valid_utf8(s, 1, #s) then
    if codec == "imsi-root-nai" then
      -- No text, no NAI to read (REVIEW-N B3).
      return nil, "unreadable"
    end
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
  elseif codec == "imsi-root-nai" then
    -- TS 23.003 clauses 19.2 and 19.3.2: <IMSI>@nai.epc.mnc<MNC>.mcc<MCC>.
    -- 3gppnetwork.org; a two-digit MNC is padded with a leading 0 there, so
    -- either reading of such a realm's MNC is taken. Any other NAI is not
    -- read.
    -- The digit prepended in front of the IMSI alone is read: a user part
    -- whose digits after its first begin with the realm's MCC and MNC, its
    -- own not; any other disagreeing with its realm is not (REVIEW-N B2).
    local user, mnc, mcc = s:lower():match(
      "^(%d+)@nai%.epc%.mnc(%d%d%d)%.mcc(%d%d%d)%.3gppnetwork%.org$")
    local function begun(digits)
      return digits:sub(1, 6) == mcc .. mnc
        or (mnc:sub(1, 1) == "0" and digits:sub(1, 5) == mcc .. mnc:sub(2))
    end
    if user and not begun(user) and begun(user:sub(2)) then
      return string.format(
        "the digit %s prepended in front of the IMSI, which the realm's MCC %s"
        .. " and MNC %s begin", user:sub(1, 1), mcc, mnc)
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
  elseif codec == "mac-address-any-case" then
    local octet = "%x%x"
    if not s:match("^" .. octet .. ("%-" .. octet):rep(5) .. "$") then
      return "not six hexadecimal octets joined by '-'"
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

-- Why `s` does not hold the list an `items` check (element_problem) says,
-- or nil.
local function items_problem(check, s)
  local held = #s - (check.f - 1)
  if held < 0 then
    return nil
  end
  if check.n then
    if #s < check.nl then
      return nil
    end
    local counted = 0
    for i = check.n, check.nl do
      counted = counted * 256 + string.byte(s, i)
    end
    counted = counted + check.b
    if held ~= counted * check.z then
      return string.format("%s counts %d %s, %d octets, where %d follow", check.np,
        counted, counted == 1 and check.t or check.ts, counted * check.z, held)
    end
  elseif held % check.z ~= 0 then
    return string.format("%d octets of %s, not a whole number of %d", held, check.ts,
      check.z)
  end
  local seen, index = {}, 0
  for at = check.f, #s - check.z + 1, check.z do
    index = index + 1
    local item = s:sub(at, at + check.z - 1)
    if check.pl then
      local problem = plmn_problem(item:sub(check.pl, check.pl + 2))
      if problem then
        return string.format("%s %d: PLMN identity: %s", check.t, index, problem)
      end
    end
    if check.d then
      if seen[item] then
        return string.format("%s %d repeats %s %d", check.t, index, check.t,
          seen[item])
      end
      seen[item] = index
    end
  end
  return nil
end

-- Why `s`, an AVP's data of `kind`, is not laid out as the element registry's
-- entry `entry` says (seanchai.elements), or nil: the first check broken.
-- Each check is {s=shape, ...}: `octets` (`lo`, `hi`, `t` the bounds in
-- words), `plmn` (a PLMN identity at octet `o`), `field` (bits `hi` of octet
-- `o` to bit `lo` of octet `l`, `w` bits wide, a value in one of the ranges
-- `a`; `p` its place and `t` the values in words), `onebit` (at most one bit
-- of octet `o`), `integer` (`lo`, `hi`, `t`), `tbcd` (TBCD digits from octet
-- `o`), `items` (items of `z` octets from octet `f` to the end, one a `t`
-- and more `ts`: as many as octets `n` to `nl` count plus `b`, `np` their
-- place, where `n` is given, a whole number otherwise; each a PLMN identity
-- from its octet `pl` where given, no two alike where `d`) and `fqdn` (text
-- matching one of the patterns `p`, lowercased; `t` what it is not).
local function element_problem(entry, s, kind)
  if #s == 0 then
    -- A payload of none, where an octets check allows it, is read no
    -- further (RFC 4072 section 3.1's EAP-Start).
    for _, check in ipairs(entry.c) do
      if check.s == "octets" and check.e then
        return nil
      end
    end
  end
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
    elseif shape == "length" then
      if #s >= check.l then
        local number = 0
        for i = check.o, check.l do
          number = number * 256 + string.byte(s, i)
        end
        if number < check.lo then
          return string.format("%s %d, less than %d", check.p, number, check.lo)
        elseif number > #s then
          return string.format("%s %d, more than the %d octets held", check.p, number,
            #s)
        elseif check.k and #s >= check.k then
          -- The key octet's own bounds (an EAP Code's, RFC 3748 4.1, 4.2).
          local key = string.byte(s, check.k)
          for _, each in ipairs(check.kb) do
            if each.v == key and (number < each.lo or (each.hi and number > each.hi)) then
              return string.format("%s %d, not %s where %s is %d", check.p, number,
                each.t, check.kp, key)
            end
          end
        end
      end
    elseif shape == "items" then
      local problem = items_problem(check, s)
      if problem then
        return problem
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
  ["flag-must-preferred"] = true, ["flag-must-not-preferred"] = true,
  ["flag-should-not-preferred"] = true,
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
M.integer_value = integer_value
M.time_key = time_key
M.ikey_less = ikey_less
M.ikey_decimal = ikey_decimal
M.identity_problem = identity_problem
M.uri_problem = uri_problem

local RELAY = 4294967295
local FAILED_AVP = 279
local RESULT_CODE, EXPERIMENTAL_CODE = "0:268", "0:298"
local CMD_R, CMD_P, CMD_E, CMD_T = 128, 64, 32, 16
local HEADER = "Header"

-- Why a check is not checked, first of the order where several say.
local REASON_ORDER = { "truncated", "unframed", "deep", "failed", "untyped",
  "unreadable", "codec", "request-unavailable", "request-incomplete",
  "flag-scope" }
local RANK = {}
for index, reason in ipairs(REASON_ORDER) do
  RANK[reason] = index
end
M.REASON_ORDER = REASON_ORDER

local function pick(a, b)
  if a == nil then
    return b
  elseif b == nil then
    return a
  end
  return (RANK[b] or 99) < (RANK[a] or 99) and b or a
end

local function number(value)
  return string.format("%.0f", value)
end

local function within(count, low, high)
  return (low == nil or count >= low) and (high == nil or count <= high)
end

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

local function times(count)
  return count == 1 and "1 time" or (count .. " times")
end

local FIXED_SIZE = {
  Integer32 = 4, Unsigned32 = 4, Float32 = 4, Time = 4, Enumerated = 4,
  Integer64 = 8, Unsigned64 = 8, Float64 = 8,
}
local OCTET_TYPES = {
  OctetString = true, UTF8String = true, DiameterIdentity = true,
  DiameterURI = true, IPFilterRule = true, QoSFilterRule = true, Address = true,
}
local INTEGER_TYPES = {
  Integer32 = true, Integer64 = true, Unsigned32 = true, Unsigned64 = true,
}
local DIGIT_CODECS = { ["e164-tbcd"] = true, digits = true }

local function count_key(n)
  local octets = {}
  for i = 4, 1, -1 do
    local q = math.floor(n / 256)
    octets[i] = string.char(n - q * 256)
    n = q
  end
  return "\128\000\000\000\000" .. table.concat(octets)
end

-- Whether a key is among `items`' keys or ranges ({v, rs}).
local function key_in(items, key)
  for _, each in ipairs(items.v or {}) do
    if each == key then
      return true
    end
  end
  for _, range in ipairs(items.rs or {}) do
    if ikey_within(key, range.lo, range.hi) then
      return true
    end
  end
  return false
end

-- Whether some key at least `key` is among `items`.
local function key_at_least_in(items, key)
  for _, each in ipairs(items.v or {}) do
    if not ikey_less(each, key) then
      return true
    end
  end
  for _, range in ipairs(items.rs or {}) do
    if range.hi == nil or not ikey_less(range.hi, key) then
      return true
    end
  end
  return false
end

-- Whether data of `kind` meets one of `items`: an octet literal on an octet
-- type, a key or range on an integer type. true and what met it, false and
-- the key read, or nil and why not known.
local function items_hold(kind, data, items)
  if items.x then
    if not OCTET_TYPES[kind] then
      return nil, "untyped"
    end
    for _, item in ipairs(items.x) do
      if data == item.o or (item.s and data:sub(1, #item.o) == item.o) then
        return true, item
      end
    end
    return false
  end
  local value = integer_value(kind, data)
  if value == nil then
    if FIXED_SIZE[kind] then
      return nil, "unreadable"
    end
    return nil, "untyped"
  end
  if key_in(items, value) then
    return true, value
  end
  return false, value
end

-- Applicability ----------------------------------------------------------

-- The port of `seanchai.ruleset.applies`: on an E-bit answer held to an
-- error form (`ctx.form_id`), an attached rule holds where it is attached to
-- that form, else where it is attached to the print.
local function applies(ctx, rule, listed)
  local w = rule.w
  if w.app and w.app ~= ctx.application then
    return false
  end
  if w.a == "attached" then
    if ctx.form_id then
      return w.fo ~= nil and w.fo[ctx.form_id] == true
    end
    return ctx.print ~= nil and w.pr ~= nil and w.pr[ctx.print.id] == true
  elseif w.a == "format" then
    return true
  end
  return listed
end
M.applies = applies

-- The rule set ----------------------------------------------------------

-- A body's slot for an identity, its first; indexed once.
local function slot_of(body, id)
  local by = body._by
  if not by then
    by = {}
    for _, slot in ipairs(body.s) do
      if slot.i and not by[slot.i] then
        by[slot.i] = slot
      end
    end
    body._by = by
  end
  return by[id]
end

-- A body's listed identities, in the order first listed, each with the
-- bounds its slots add up to, and the fixed slots that lead it and end it:
-- what a run of it is held to, the same for every run; made once.
local function shape_of(body)
  local shape = body._shape
  if shape then
    return shape
  end
  local allowed, order = {}, {}
  for _, slot in ipairs(body.s) do
    if slot.i then
      local bound = allowed[slot.i]
      if not bound then
        bound = { slot = slot, min = 0, max = 0 }
        allowed[slot.i] = bound
        order[#order + 1] = slot.i
      end
      bound.min = bound.min + slot.lo
      if bound.max >= 0 then
        bound.max = slot.hi < 0 and -1 or bound.max + slot.hi
      end
    end
  end
  local leading = {}
  for _, slot in ipairs(body.s) do
    if slot.p ~= "fixed" then
      break
    end
    leading[#leading + 1] = slot
  end
  local trailing = {}
  for index = #body.s, 1, -1 do
    local slot = body.s[index]
    if slot.p ~= "fixed" or index <= #leading then
      break
    end
    table.insert(trailing, 1, slot)
  end
  shape = { allowed = allowed, order = order, leading = leading, trailing = trailing }
  body._shape = shape
  return shape
end

-- The candidate a print stands for, as core's results name a command.
local function candidate_of(print)
  local made = print._candidate
  if not made then
    made = {
      name = print.n, abbreviation = print.ab, document = print.doc,
      section = print.sec, at = print.at, proxiable = print.pxy,
      print = print.id,
    }
    print._candidate = made
  end
  return made
end

-- Nodes ------------------------------------------------------------------

local function data_of(node)
  return node.src:sub(node.data + 1, node.data + node.size)
end

local function mark(nodes, src, depth)
  for _, node in ipairs(nodes) do
    node.id = node.vendor .. ":" .. node.code
    node.src = src
    node.depth = depth
  end
  return nodes
end

local function is_failed(node)
  return node.vendor == BASE_VENDOR and node.code == FAILED_AVP
end

-- What a grouped AVP's payload frames as, once per PDU: its AVPs, and
-- whether it does not frame.
local function frame(ctx, node)
  local cache = ctx.frames
  local found = cache[node]
  if not found then
    local framing = {}
    local avps = parse_avps(node.src, node.data, node.data + node.size, framing)
    local unframed = false
    for _, each in ipairs(framing) do
      if each.severity == ERROR then
        unframed = true
      end
    end
    -- `clean`: the octets hold no framing finding, whatever names them.
    found = { avps = mark(avps, node.src, node.depth + 1), unframed = unframed,
      clean = #framing == 0 }
    cache[node] = found
  end
  return found
end

local function admitted(ctx, id)
  local rs = ctx.rs
  local index = ctx.print and ctx.print.adm and ctx.print.adm[id]
  index = index or rs.defaults[id]
  return index and rs.readings[index] or nil
end

-- What a candidate holds an AVP to: its reading, whether that is known to be
-- the one (`sure`), whether every step down to it is listed, its slot, and
-- what holds it.
local function settle(ctx, holder, node, body)
  local slot = body and slot_of(body, node.id)
  local above = holder and ctx.info[holder]
  local info = { holder = holder }
  if slot and slot.r then
    info.reading = ctx.rs.readings[slot.r]
    info.slot = slot
    info.listed = holder == nil or (above ~= nil and above.listed)
    info.sure = holder == nil or (above ~= nil and above.sure)
  else
    info.reading = admitted(ctx, node.id)
    info.listed = false
    info.sure = not ctx.rs.contested[node.id]
  end
  ctx.info[node] = info
  return info
end

local function info_of(ctx, node)
  return ctx.info[node] or settle(ctx, nil, node, nil)
end

local function body_of(ctx, reading)
  return reading and reading.b and ctx.rs.bodies[reading.b] or nil
end

local EMPTY = { items = {}, complete = true }

-- The members of a grouped AVP as a rule reads them: not read of one surely
-- of another type (`unreadable`), however many octets it holds; none of one
-- with no octets whose type is not known; not known of one whose type is
-- not known (`untyped`), of Failed-AVP, beyond MAX_DEPTH or of one that does
-- not frame.
local function members(ctx, node)
  local info = info_of(ctx, node)
  if is_failed(node) then
    return { items = {}, complete = false, why = "failed" }
  end
  local reading = info.reading
  if reading and info.sure and reading.ty ~= "Grouped" then
    -- A scalar's data is no AVPs, an empty one's no more than another's
    -- (REVIEW-E B2): a rule counting or naming its members is not read.
    return { items = {}, complete = false, why = "unreadable" }
  end
  if node.size == 0 then
    -- No octets hold no member, of a Grouped AVP or of one that may be.
    return EMPTY
  end
  if not reading or not info.sure then
    return { items = {}, complete = false, why = "untyped" }
  end
  if node.depth >= ctx.rules.depth then
    return { items = {}, complete = false, why = "deep" }
  end
  local framed = frame(ctx, node)
  if framed.unframed then
    return { items = {}, complete = false, why = "unframed" }
  end
  local body = body_of(ctx, reading)
  for _, kid in ipairs(framed.avps) do
    if not ctx.info[kid] then
      settle(ctx, node, kid, body)
    end
  end
  return { items = framed.avps, complete = true }
end

-- An AVP's value as `expect`: its type and octets, or nil and why not.
local function value_of(ctx, node, expect)
  local info = info_of(ctx, node)
  local reading = info.reading
  if not reading or not info.sure then
    return nil, "untyped"
  end
  if expect and reading.ty ~= expect then
    return nil, "untyped"
  end
  return reading.ty, data_of(node)
end

-- Whether some reading of the whole corpus types `id` Grouped
-- (`rs.grouped`).
local function may_group(rs, id)
  return rs.grouped[id] == true
end

-- Whether a grouped AVP frames to full depth, every member typed; false
-- and why not where it does not (REVIEW-C S3: the reason a member's read
-- gives, never folded into `unreadable`). A member of no settled reading
-- that no reading types Grouped is octets whatever its type: it frames; one
-- no document defines may be Grouped, and is untyped.
local function frames(ctx, node)
  local run = members(ctx, node)
  if not run.complete then
    return false, run.why
  end
  -- Every member is read, the reason ranked first kept whatever their order
  -- (REVIEW-E S2).
  local why = nil
  for _, kid in ipairs(run.items) do
    local info = info_of(ctx, kid)
    if not info.reading then
      why = pick(why, "untyped")
    elseif not info.sure then
      if may_group(ctx.rs, kid.id) then
        why = pick(why, "untyped")
      end
    -- A Failed-AVP frames or not itself: what it holds is never read, its
    -- octets compared as they are.
    elseif info.reading.ty == "Grouped" and not is_failed(kid) then
      local ok, inner = frames(ctx, kid)
      if not ok then
        why = pick(why, inner)
      end
    end
  end
  if why then
    return false, why
  end
  return true
end

-- Whether a value of `kind` can be compared: true, or false and why not.
local function readable(ctx, node, kind, data)
  local size = FIXED_SIZE[kind]
  if size then
    return #data == size, "unreadable"
  elseif kind == "Grouped" then
    return frames(ctx, node)
  end
  return kind ~= "Address" or #data >= 2, "unreadable"
end

-- Paths and conditions ----------------------------------------------------

local eval_cond
local malformed

local function only(items, id)
  local kept = {}
  for _, node in ipairs(items) do
    if node.id == id then
      kept[#kept + 1] = node
    end
  end
  return kept
end

-- The instances a selector keeps, and how many it cannot tell of (possible
-- matches).
local function select(ctx, items, complete, why, cond)
  if not cond then
    return items, complete, why, 0
  end
  local kept, possible = {}, 0
  for _, node in ipairs(items) do
    local v, w = eval_cond(ctx, { node = node }, cond)
    if v then
      kept[#kept + 1] = node
    elseif v == nil then
      possible, why = possible + 1, pick(why, w)
    end
  end
  return kept, complete, why, possible
end

-- The request's top level as the rule being evaluated reads it: as the
-- request print it was bound in lists it (`rule.rqb`, its body), each AVP
-- settled against that body, so that a listed grouped AVP is read as the
-- request's print types it (REVIEW-C S1); else as read, each AVP held to
-- the answer's print's meaning of it.
local function request_run(ctx)
  local request = ctx.request
  local b = ctx.asking
  if not b then
    return request.run
  end
  local run = ctx.request_views[b]
  if not run then
    local pdu = request.pdu
    local items = mark(parse_avps(pdu, 0, #pdu, {}), pdu, 0)
    local body = ctx.rs.bodies[b]
    for _, node in ipairs(items) do
      settle(ctx, nil, node, body)
    end
    run = { items = items, complete = request.run.complete, why = request.run.why }
    ctx.request_views[b] = run
  end
  return run
end

-- The instances a path names: {items}, complete, why. With `interval`, a
-- fourth value: the possible matches of the last step's selector, which
-- leave a complete read complete, its count the interval [#items, #items +
-- possible] (APPLICABILITY-2 3.3, REVIEW-C S4); otherwise, and on any step
-- before the last, a possible match leaves the read incomplete.
local function read_path(ctx, env, path, interval)
  local steps = path.s
  local first = steps[1]
  local root = path.r
  local items, complete, why
  if root == "self" then
    items, complete = {}, true
    if env.bound and env.bound.id == first.i then
      items = { env.bound }
    end
  elseif root == "scope" then
    if env.bound and env.bound.id == first.i then
      items, complete = { env.bound }, true
    else
      local run = env.run
      items, complete, why = only(run.items, first.i), run.complete, run.why
    end
  elseif root == "kids" then
    local run = members(ctx, env.node)
    items, complete, why = only(run.items, first.i), run.complete, run.why
  elseif root == "message" then
    local run = ctx.top
    items, complete, why = only(run.items, first.i), run.complete, run.why
  else
    if not ctx.request then
      return {}, false, "request-unavailable"
    end
    local run = request_run(ctx)
    items, complete, why = only(run.items, first.i), run.complete, run.why
  end
  local possible
  items, complete, why, possible = select(ctx, items, complete, why, first.w)
  for k = 2, #steps do
    if possible > 0 then
      complete = false
    end
    local step = steps[k]
    local found = {}
    for _, node in ipairs(items) do
      local run = members(ctx, node)
      if not run.complete then
        complete, why = false, pick(why, run.why)
      end
      for _, kid in ipairs(run.items) do
        if kid.id == step.i then
          found[#found + 1] = kid
        end
      end
    end
    items, complete, why, possible = select(ctx, found, complete, why, step.w)
  end
  if interval then
    return items, complete, why, possible
  end
  if possible > 0 then
    complete = false
  end
  return items, complete, why
end

-- Why an operand read as `kind` (nil where it is not typed, `data` then
-- why) cannot be compared; nil where it can.
local function unread(ctx, node, kind, data)
  if not kind then
    return data
  end
  local ok, why = readable(ctx, node, kind, data)
  if not ok then
    return why
  end
  return nil
end

-- Why two operands cannot be compared, where one is not typed or their
-- types differ: the reason ranked first of what either says (REVIEW-F S4),
-- else `untyped`.
local function apart(ctx, a, kind, data, b, other, theirs)
  return pick(pick(unread(ctx, a, kind, data), unread(ctx, b, other, theirs)), "untyped")
end

-- Whether two values are the same, as `A = B` and `equals` read them.
local function same_value(ctx, a, b, a_expect, b_expect)
  local kind, data = value_of(ctx, a, a_expect)
  local other, theirs = value_of(ctx, b, b_expect)
  if not kind or not other then
    return nil, apart(ctx, a, kind, data, b, other, theirs)
  end
  local bad = pick(malformed(ctx, a), malformed(ctx, b))
  if bad then
    return nil, bad
  end
  if kind == other then
    local mine, why = readable(ctx, a, kind, data)
    local yours, how = readable(ctx, b, other, theirs)
    if not mine or not yours then
      return nil, pick(not mine and why or nil, not yours and how or nil)
    end
    return data == theirs
  elseif INTEGER_TYPES[kind] and INTEGER_TYPES[other] then
    local one, two = integer_value(kind, data), integer_value(other, theirs)
    if one == nil or two == nil then
      return nil, "unreadable"
    end
    return one == two
  end
  return nil, apart(ctx, a, kind, data, b, other, theirs)
end

local HEADER_FLAGS = { R = CMD_R, P = CMD_P, E = CMD_E, T = CMD_T }

local function last_step(path)
  return path.s[#path.s]
end

-- Why a path reading the request reads one held in part (its capture cut
-- short, or its AVPs not framing): `request-incomplete`. What such a
-- request holds proves no condition on it (REVIEW-L B2): the request is
-- not the message checked, and a rule reading it is checked on the whole
-- request alone, as a relation is. nil for any other path.
local function held_in_part(ctx, path)
  local root = path.r
  if root == "self" or root == "kids" or root == "message" or root == "scope"
    or not ctx.request then
    return nil
  end
  local run = request_run(ctx)
  if not run.complete then
    return run.why or "request-incomplete"
  end
  return nil
end

local path_test

-- A condition in Strong Kleene logic: true, false, or nil and why.
eval_cond = function(ctx, env, c)
  local t = c.t
  if t == "and" then
    local result, why = true, nil
    for _, each in ipairs(c.cs) do
      local v, w = eval_cond(ctx, env, each)
      if v == false then
        return false
      elseif v == nil then
        result, why = nil, pick(why, w)
      end
    end
    return result, why
  elseif t == "or" then
    local result, why = false, nil
    for _, each in ipairs(c.cs) do
      local v, w = eval_cond(ctx, env, each)
      if v == true then
        return true
      elseif v == nil then
        result, why = nil, pick(why, w)
      end
    end
    return result, why
  elseif t == "not" then
    local v, w = eval_cond(ctx, env, c.c)
    if v == nil then
      return nil, w
    end
    return not v
  elseif t == "hdr" then
    local header = ctx.header
    local flag = HEADER_FLAGS[c.f]
    if flag then
      return has(header.flags, flag)
    end
    return key_in(c.v, c.f == "app" and header.application or header.code)
  end
  local v, why = path_test(ctx, env, c)
  if v ~= nil then
    -- What a request held in part holds proves no condition on it, true or
    -- false (REVIEW-L B2, REVIEW-M B6): not known.
    local cut = pick(held_in_part(ctx, c.p), c.q and held_in_part(ctx, c.q))
    if cut then
      return nil, cut
    end
  end
  return v, why
end

-- A test on a path, existential: true, false, or nil and why.
path_test = function(ctx, env, c)
  local op = c.o
  local items, complete, why, possible = read_path(ctx, env, c.p, op == "count")
  if op == "present" then
    if #items > 0 then
      return true
    elseif complete then
      return false
    end
    return nil, why
  elseif op == "count" then
    if complete then
      -- Every count the possible matches allow: true where each is in the
      -- items, false where none is.
      local all, any = true, false
      for n = #items, #items + possible do
        if key_in(c.v, count_key(n)) then
          any = true
        else
          all = false
        end
      end
      if all then
        return true
      elseif not any then
        return false
      end
      return nil, why
    end
    if not key_at_least_in(c.v, count_key(#items)) then
      return false
    end
    return nil, why
  elseif op == "same" then
    local others, done, hidden = read_path(ctx, env, c.q)
    complete, why = complete and done, pick(why, hidden)
    local unknown = false
    for _, a in ipairs(items) do
      for _, b in ipairs(others) do
        local v, w = same_value(ctx, a, b, last_step(c.p).e, last_step(c.q).e)
        if v then
          return true
        elseif v == nil then
          unknown, why = true, pick(why, w)
        end
      end
    end
    if complete and not unknown then
      return false
    end
    return nil, why or "unreadable"
  end
  local expect = last_step(c.p).e
  local unknown = false
  for _, node in ipairs(items) do
    local kind, data = value_of(ctx, node, expect)
    local met, w
    if not kind then
      met, w = nil, data
    elseif malformed(ctx, node) then
      met, w = nil, malformed(ctx, node)
    elseif op == "bit" then
      if integer_value(kind, data) == nil then
        met, w = nil, FIXED_SIZE[kind] and "unreadable" or "untyped"
      else
        met = octet_bit(data, c.b)
      end
    else
      met, w = items_hold(kind, data, c.v)
    end
    if met then
      return true
    elseif met == nil then
      unknown, why = true, pick(why, w)
    end
  end
  if complete and not unknown then
    return false
  end
  return nil, why
end

-- Findings and what is not checked ---------------------------------------

local function rule_name(rule)
  local check = rule.c
  if check.t == "value" and check.k == "element" then
    return "element"
  end
  return rule.k
end

local function note(ctx, rule, problem, offset, length, path, name)
  local found = finding(ctx.findings, NOTE, "constraint-" .. rule_name(rule), problem,
    offset, length, path, rule.at, name)
  found.interpreted = true
  found.locator = rule.loc
  if rule.rq then
    found.request = true
  end
  return found
end

local function unchecked(ctx, locator, why, offset)
  why = why or "unreadable"
  ctx.unchecked[why] = (ctx.unchecked[why] or 0) + 1
  ctx.unchecked_rules[#ctx.unchecked_rules + 1] = {
    locator = locator, reason = why, offset = offset,
  }
end

-- What a verdict leaves: nothing where it holds or is broken (its finding
-- made), a count where it is not known.
local function settle_verdict(ctx, rule, v, why, offset)
  if v == nil then
    unchecked(ctx, rule.loc, why, offset)
  end
end

local function name_of(ctx, node)
  local info = info_of(ctx, node)
  if info.slot then
    return info.slot.n
  end
  local old = ctx.rules.avps[node.id]
  if old then
    return old.name
  end
  return string.format("AVP %d (vendor %d)", node.code, node.vendor)
end

-- Checks ----------------------------------------------------------------

local RELATIONS = {
  equals = "not the value of ", differs = "the value of ",
  ["at-most"] = "above the value of ", ["at-least"] = "below the value of ",
  below = "not below the value of ",
}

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

local function octets_less(a, b)
  for i = 1, #a do
    local x, y = string.byte(a, i), string.byte(b, i)
    if x ~= y then
      return x < y
    end
  end
  return false
end

-- Whether a subject's value stands to one target as the relation says:
-- the target an AVP (`node`) or a key (`key`). nil and why where not known.
local function relation_holds(ctx, check, subject, target)
  local kind, data = value_of(ctx, subject, check.ty)
  if not kind then
    if target.node then
      local other, theirs = value_of(ctx, target.node, target.expect)
      return nil, apart(ctx, subject, kind, data, target.node, other, theirs)
    end
    return nil, data
  end
  local bad = pick(malformed(ctx, subject), target.node and malformed(ctx, target.node))
  if bad then
    return nil, bad
  end
  local mode = check.mo
  if target.key then
    local one = integer_value(kind, data)
    if one == nil then
      return nil, "unreadable"
    end
    return related(check.k, one, target.key, ikey_less)
  end
  local other, theirs = value_of(ctx, target.node, target.expect)
  if not other then
    return nil, apart(ctx, subject, kind, data, target.node, other, theirs)
  end
  if not mode then
    if other ~= kind then
      return nil, apart(ctx, subject, kind, data, target.node, other, theirs)
    end
    local mine, why = readable(ctx, subject, kind, data)
    local yours, how = readable(ctx, target.node, other, theirs)
    if not mine or not yours then
      return nil, pick(not mine and why or nil, not yours and how or nil)
    end
    if check.k == "equals" then
      return data == theirs
    end
    return data ~= theirs
  elseif mode == "addr" then
    if #data < 2 or #data ~= #theirs or data:sub(1, 2) ~= theirs:sub(1, 2) then
      return nil, "unreadable"
    end
    return related(check.k, data:sub(3), theirs:sub(3), octets_less)
  end
  local one, two
  if mode == "time" then
    one, two = time_key(data), time_key(theirs)
  else
    one, two = integer_value(kind, data), integer_value(other, theirs)
  end
  if one == nil or two == nil then
    return nil, "unreadable"
  end
  return related(check.k, one, two, ikey_less)
end

-- Whether a guard holds: true where there is none.
local function guard(ctx, env, check)
  if not check.g then
    return true
  end
  return eval_cond(ctx, env, check.g)
end

-- `text` with the guard's words after `sep` (" with " where not given), as
-- the core writes them: a values rule's " with ", an occurs or total rule's
-- ", with ".
local function with_guard(text, check, sep)
  if check.gt then
    return text .. (sep or " with ") .. check.gt
  end
  return text
end

-- The digit codec a `digits` length counts with on `node`: the one of the
-- encodings that hold there; nil and `codec` where none, two differing, or
-- one whose guard cannot be read.
local function on_node(ctx, node)
  local seen = ctx.on_node[node]
  if not seen or seen.list then
    return seen and seen.list or {}
  end
  local list = {}
  for _, id in ipairs(seen.reading and seen.reading.r or {}) do
    local rule = ctx.rs.rules[id]
    if rule.an == "subject" and applies(ctx, rule, seen.listed) then
      list[#list + 1] = { rule = rule, env = { run = { items = { node },
        complete = true }, bound = node } }
    end
  end
  for _, rule in ipairs(seen.held) do
    if rule.an == "subject" and rule.on == node.id then
      list[#list + 1] = { rule = rule, env = { run = seen.run, bound = node } }
    end
  end
  seen.list = list
  return list
end

-- The one digit-carrying codec the AVP's value is in: nil where none or
-- two apply, or where whether one applies is not known, and why: the
-- reason ranked first of an `if` not read, else `codec`.
local function codec_of(ctx, node)
  local codec, unsure, why = nil, false, nil
  for _, held in ipairs(on_node(ctx, node)) do
    local check = held.rule.c
    if check.t == "value" and check.k == "encoding" and DIGIT_CODECS[check.codec] then
      local asking, raw = ctx.asking, ctx.raw
      ctx.asking, ctx.raw = held.rule.rqb, node
      local v, w = guard(ctx, held.env, check)
      ctx.asking, ctx.raw = asking, raw
      if v == nil then
        unsure, why = true, pick(why, w)
      elseif v and codec and codec ~= check.codec then
        unsure = true
      elseif v then
        codec = check.codec
      end
    end
  end
  if unsure or not codec then
    return nil, pick(why, "codec")
  end
  return codec
end

-- The `encoding` and `encoding element` rules on each identity, made
-- once: every block's, scoped or not.
local function encodings_on(rs, id)
  local by = rs._encodings
  if not by then
    by = {}
    for _, rule in pairs(rs.rules) do
      local check = rule.c
      if rule.an == "subject" and check.t == "value"
        and (check.k == "encoding" or check.k == "element") then
        by[rule.on] = by[rule.on] or {}
        table.insert(by[rule.on], rule)
      end
    end
    rs._encodings = by
  end
  return by[id] or {}
end

-- The rules held on an AVP whose encoding an operand is read with: those
-- the walk listed on it (`on_node`), and true; else, for one not walked yet
-- or not walked at all (the request's), those its reading carries where
-- they apply, and beside them, `unsure`, each other `encoding` rule a
-- block in the application holds on its identity, which a scope not read
-- here may hold on it (REVIEW-M B4), and false.
local function operand_rules(ctx, node)
  if ctx.on_node[node] then
    return on_node(ctx, node), true
  end
  local info = info_of(ctx, node)
  local list, mine = {}, {}
  for _, id in ipairs(info.reading and info.reading.r or {}) do
    local rule = ctx.rs.rules[id]
    mine[rule] = true
    if rule.an == "subject" and applies(ctx, rule, info.listed) then
      list[#list + 1] = { rule = rule, env = { run = { items = { node },
        complete = true }, bound = node } }
    end
  end
  for _, rule in ipairs(encodings_on(ctx.rs, node.id)) do
    if not mine[rule] and (not rule.w.app or rule.w.app == ctx.application) then
      list[#list + 1] = { rule = rule, unsure = true }
    end
  end
  return list, false
end

-- Why an AVP's value is no value to compare or test: an `encoding` rule
-- held on it breaks, a TBCD number of no digits, an Address of no address,
-- an EAP packet of no header (REVIEW-L B1, B3), which that rule's finding
-- reports: `unreadable`; or whether one breaks is not known, its guard not
-- read: the guard's reason. nil where none breaks. Once per AVP.
malformed = function(ctx, node)
  -- An encoding's own guard reads its own AVP's value as it is: which
  -- encoding holds is not asked of an encoding (`raw`, that AVP); any
  -- other it reads is read as every operand is (REVIEW-M B5).
  if ctx.raw == node then
    return nil
  end
  -- Read with the rules the walk listed on it, where it has; else with
  -- those its reading carries and those a scope may, each held apart, so
  -- that what was read before the walk reached it is not kept after.
  local held_rules, walked = operand_rules(ctx, node)
  local cache = walked and ctx.malformed or ctx.malformed_unsure
  local found = cache[node]
  if found ~= nil then
    return found or nil
  end
  cache[node] = false
  local why = nil
  for _, held in ipairs(held_rules) do
    local check = held.rule.c
    if check.t == "value" and (check.k == "encoding" or check.k == "element") then
      local kind, data = value_of(ctx, node, check.ty)
      local problem, unread
      if kind and check.k == "encoding" then
        problem, unread = codec_problem(check.codec, data, check.f)
      elseif kind then
        local entry = ctx.rules.elements[check.e]
        problem = entry and element_problem(entry, data, kind)
      end
      if unread then
        -- No value the codec reads, whatever its condition (REVIEW-N B3).
        why = pick(why, unread)
      elseif problem and held.unsure then
        -- A scope not read here may hold it, its guard read there: not
        -- known to be a value (REVIEW-M B4).
        why = pick(why, "unreadable")
      elseif problem then
        local asking, raw = ctx.asking, ctx.raw
        ctx.asking, ctx.raw = held.rule.rqb, node
        local v, w = guard(ctx, held.env, check)
        ctx.asking, ctx.raw = asking, raw
        if v then
          why = pick(why, "unreadable")
        elseif v == nil then
          why = pick(why, w)
        end
      end
    end
  end
  cache[node] = why or false
  return why
end

-- The value rules reading what the value is, which an encoding breaking
-- leaves unchecked; a length in octets or characters is read whatever it.
local READS_VALUE = { range = true, exclude = true, values = true, bits = true }

-- A value rule on one instance: true, false (its problem), or nil and why.
local function value_problem(ctx, check, node)
  local kind, data = value_of(ctx, node, check.ty)
  if not kind then
    return nil, data
  end
  local k = check.k
  if READS_VALUE[k] then
    local bad = malformed(ctx, node)
    if bad then
      return nil, bad
    end
  end
  if k == "length" then
    local count
    if check.u == "octets" then
      count = #data
    elseif check.u == "characters" then
      count = character_count(data)
      if count == nil then
        return false, "not UTF-8 text"
      end
    else
      -- Digits are counted of a value its encodings hold alone (REVIEW-M):
      -- the codec counted with breaking, its digits are none to count.
      local bad = malformed(ctx, node)
      if bad then
        return nil, bad
      end
      local codec, why = codec_of(ctx, node)
      if not codec then
        return nil, why
      end
      count = digit_count(codec, data)
      if count == nil then
        return nil, "unreadable"
      end
    end
    if within(count, check.lo, check.hi) then
      return true
    end
    return false, string.format("%d %s, not %s", count, check.u,
      bounds(check.lo, check.hi))
  elseif k == "range" then
    local value = integer_value(kind, data)
    if value == nil then
      -- A fixed type's octets of another length are unreadable; a type with
      -- no integer (a rule carried to a reading of another type) untyped.
      return nil, FIXED_SIZE[kind] and "unreadable" or "untyped"
    end
    if ikey_within(value, check.lo, check.hi) then
      return true
    end
    return false, string.format("%s, not %s", ikey_decimal(value),
      bounds(check.lo, check.hi, ikey_decimal))
  elseif k == "exclude" then
    local met, item = items_hold(kind, data, check.v)
    if met == nil then
      return nil, item
    elseif not met then
      return true
    elseif check.v.x then
      return false, item.t .. " is excluded"
    end
    return false, string.format("%s is excluded", ikey_decimal(item))
  elseif k == "values" then
    local met, value = items_hold(kind, data, check.v)
    if met == nil then
      return nil, value
    elseif met then
      return true
    end
    local text = check.v.x and ("not " .. check.lt)
      or string.format("%s, but only %s", ikey_decimal(value), check.lt)
    return false, with_guard(text, check)
  elseif k == "bits" then
    local set, width = bit_reader(kind, data)
    if not set then
      return nil, FIXED_SIZE[kind] and "unreadable" or "untyped"
    end
    local problem = bits_problem({ r = check.r, b = check.b }, set, width)
    if problem then
      return false, problem
    end
    return true
  elseif k == "encoding" then
    local problem, unread = codec_problem(check.codec, data, check.f)
    if problem then
      return false, problem
    elseif unread then
      return nil, unread
    end
    return true
  elseif k == "element" then
    local entry = ctx.rules.elements[check.e]
    local problem = entry and element_problem(entry, data, kind)
    if problem then
      return false, problem, entry
    end
    return true
  end
  return nil, "unreadable"
end

local function eval_value(ctx, rule, env, node, path)
  local check = rule.c
  local raw = ctx.raw
  ctx.raw = (check.k == "encoding" or check.k == "element") and node or nil
  local g, gw = guard(ctx, env, check)
  ctx.raw = raw
  if g == false then
    return true
  end
  local v, said, entry = value_problem(ctx, check, node)
  if g == nil then
    if v == true then
      return true
    end
    return nil, pick(gw, v == nil and said or nil)
  end
  if v == false then
    local found = note(ctx, rule, said, node.offset, node.span, path, name_of(ctx, node))
    if entry then
      found.element = string.format("%s (%s): %s", entry.said, entry.read, entry.check)
    end
    return false
  end
  return v, said
end

-- A `flag` rule on one instance, and with `deep` every member read below.
local function eval_flag(ctx, rule, node, path, name)
  local check = rule.c
  local v, why = true, nil
  if has(node.flags, AVP_M) ~= check.set then
    note(ctx, rule, check.set and "M flag clear, must be set"
      or "M flag set, must be clear", node.offset, node.span, path, name)
    v = false
  end
  if not check.deep then
    return v, why
  end
  local info = info_of(ctx, node)
  if info.reading and (info.sure and info.reading.ty ~= "Grouped"
      or not info.sure and not may_group(ctx.rs, node.id)) then
    -- A known scalar holds no AVP whose bit to read, nor one no reading
    -- types Grouped (as `frames` reads it): done once its own bit is
    -- (REVIEW-E S1, REVIEW-F M3).
    return v, why
  end
  local run = members(ctx, node)
  if not run.complete then
    if v ~= false then
      v, why = nil, run.why
    end
    return v, why
  end
  local totals, indexes = instances(run.items)
  for _, kid in ipairs(run.items) do
    local label = name_of(ctx, kid)
    local inner, w = eval_flag(ctx, rule, kid,
      join(path, instance(label, indexes[kid], totals[kid.id])), label)
    if inner == false then
      v = false
    elseif inner == nil and v ~= false then
      v, why = nil, pick(why, w)
    end
  end
  return v, why
end

-- The members a rule counting or naming them reads: those `members` gives,
-- but of an AVP with no octets whose type is not settled none known, an
-- empty string being as like as an empty group (REVIEW-F B1). A path
-- stepping into it finds no AVP whatever its type, and reads `members`.
local function counted(ctx, node)
  local info = info_of(ctx, node)
  if node.size == 0 and not is_failed(node) and not (info.reading and info.sure) then
    return { items = {}, complete = false, why = "untyped" }
  end
  return members(ctx, node)
end

local function eval_members(ctx, rule, node, path)
  local check = rule.c
  local run = counted(ctx, node)
  local listed, count = {}, 0
  for _, id in ipairs(check.m) do
    listed[id] = true
  end
  local outside = false
  for _, kid in ipairs(run.items) do
    if listed[kid.id] then
      count = count + 1
    else
      outside = true
    end
  end
  local r = check.r
  local problem, detail
  if (r == "at-least-one" or r == "exactly-one") and count == 0 and run.complete then
    if #check.m == 1 then
      problem = "missing " .. check.ma
    else
      problem = string.format("none of %s, one must be held", check.ms)
      detail = string.format("none of %s, one must be held", check.ma)
    end
  elseif (r == "at-most-one" or r == "exactly-one") and count > 1 then
    problem = string.format("%d of %s, one at most", count, check.ms)
    detail = string.format("%d of %s, one at most", count, check.ma)
  elseif r == "only" and outside then
    problem = string.format("holds a member besides %s", check.ms)
    detail = string.format("holds a member besides %s", check.ma)
  end
  if problem then
    local found = note(ctx, rule, problem, node.offset, node.span, path,
      name_of(ctx, node))
    found.detail = detail
    return false
  end
  if not run.complete then
    return nil, run.why
  end
  return true
end

local function eval_total(ctx, rule, node, path)
  local check = rule.c
  local run = counted(ctx, node)
  local n = #run.items
  local broken = (run.complete and not within(n, check.lo, check.hi))
    or (check.hi ~= nil and n > check.hi)
  if broken then
    local said = string.format("%d members, not %s", n, bounds(check.lo, check.hi))
    note(ctx, rule, with_guard(said, check, ", with "), node.offset, node.span, path,
      name_of(ctx, node))
    return false
  end
  if not run.complete then
    return nil, run.why
  end
  return true
end

-- A relation is checked on no message the capture holds in part, nor read
-- through a path not read whole (a request held in part, a grouped AVP not
-- framing, a selector not settled): whatever the octets read hold, it is
-- not checked there, a target, header number or count alike (REVIEW-K B2).
local function eval_relation(ctx, rule, env, node, path)
  local check = rule.c
  local top, run = ctx.top, env.run
  if not top.complete then
    return nil, top.why or "truncated"
  elseif run and not run.complete then
    return nil, run.why or "truncated"
  end
  local targets, why = {}, nil
  if check.h then
    targets[1] = { key = check.h == "app" and ctx.header.application or ctx.header.code }
  else
    local items, done, w = read_path(ctx, env, check.p)
    if not done then
      return nil, w
    end
    if check.n then
      targets[1] = { key = count_key(#items) }
    else
      local expect = last_step(check.p).e
      for i, each in ipairs(items) do
        targets[i] = { node = each, expect = expect }
      end
    end
  end
  local unknown = false
  for _, target in ipairs(targets) do
    local v, w = relation_holds(ctx, check, node, target)
    if v == false then
      note(ctx, rule, RELATIONS[check.k] .. check.tt, node.offset, node.span, path,
        name_of(ctx, node))
      return false
    elseif v == nil then
      unknown, why = true, pick(why, w)
    end
  end
  if unknown then
    return nil, why
  end
  return true
end

-- Evaluating a rule ------------------------------------------------------

-- A rule anchored at its subject, on one instance `node` at `path`, read in
-- `env` (its run and the instance bound).
local function eval_on(ctx, rule, env, node, path)
  local check = rule.c
  local t = check.t
  if t == "value" then
    return eval_value(ctx, rule, env, node, path)
  end
  local g, gw = guard(ctx, env, check)
  if g == false then
    return true
  end
  -- Under a guard not known, what the checker finds is held back: a rule
  -- whose guard is not known yields a finding nowhere, an unchecked entry
  -- unless its consequence holds (REVIEW-C B1).
  local published = ctx.findings
  if g == nil then
    ctx.findings = {}
  end
  local v, why
  if t == "members" then
    v, why = eval_members(ctx, rule, node, path)
  elseif t == "total" then
    v, why = eval_total(ctx, rule, node, path)
  elseif t == "relation" then
    v, why = eval_relation(ctx, rule, env, node, path)
  elseif t == "flag" then
    v, why = eval_flag(ctx, rule, node, path, name_of(ctx, node))
  else
    ctx.findings = published
    return nil, "unreadable"
  end
  ctx.findings = published
  if g == nil and v ~= true then
    return nil, pick(gw, why)
  end
  return v, why
end

-- A presence rule, or one tying presence to a condition, on a run.
local function eval_presence(ctx, rule, run, anchor, here, path_of)
  local check = rule.c
  local subjects = only(run.items, rule.on)
  -- The subject as the print binds it (BUILD-D ruling 7): an occurrence's
  -- slot or reading, else the print's document's meaning of the identity.
  local name
  local info = subjects[1] and ctx.info[subjects[1]]
  if info then
    name = info.slot and info.slot.n or info.reading and info.reading.n
  else
    local reading = admitted(ctx, rule.on)
    name = reading and reading.n
  end
  if not name then
    local known = ctx.rules.avps[rule.on]
    name = known and known.name or rule.on
  end
  local k = check.k
  if check.t == "count" then
    if k == "present" then
      if #subjects > 0 then
        return true
      elseif run.complete then
        note(ctx, rule, "missing " .. name, anchor[1], anchor[2], here, name)
        return false
      end
      return nil, run.why
    elseif k == "absent" then
      if #subjects > 0 then
        local first = subjects[1]
        note(ctx, rule, "not allowed", first.offset, first.span, join(here ~= ctx.label
          and here or nil, name), name)
        return false
      elseif run.complete then
        return true
      end
      return nil, run.why
    end
    -- occurs
    local count = #subjects
    local inside
    if run.complete then
      inside = within(count, check.lo, check.hi)
    elseif check.hi ~= nil and count > check.hi then
      inside = false
    end
    if inside then
      return true
    end
    local g, gw = guard(ctx, { run = run }, check)
    if g == false then
      return true
    elseif g == nil then
      return nil, pick(gw, run.why)
    elseif inside == nil then
      return nil, run.why
    end
    local said = string.format("%d instances, not %s", count, bounds(check.lo, check.hi))
    said = with_guard(said, check, ", with ")
    local past = check.hi and subjects[check.hi + 1]
    if past then
      note(ctx, rule, said, past.offset, past.span,
        join(here ~= ctx.label and here or nil, instance(name, check.hi + 1, count)),
        name)
    else
      note(ctx, rule, said, anchor[1], anchor[2], here, name)
    end
    return false
  end
  -- implies
  if k == "present-if" then
    if #subjects > 0 then
      return true
    end
    local c, w = eval_cond(ctx, { run = run }, check.c)
    if c == false then
      return true
    elseif c == nil then
      -- What the run lacks is one more reason, ranked with the condition's
      -- (REVIEW-F B2).
      return nil, pick(w, run.why)
    elseif not run.complete then
      return nil, run.why
    end
    note(ctx, rule, string.format("missing %s, required with %s", name, check.ct),
      anchor[1], anchor[2], here, name)
    return false
  end
  -- absent-if, requires, excludes: each instance, or the first for them all
  -- where the condition does not read the instance.
  local each, alike = subjects, false
  if #each > 1 and not check.bd then
    each, alike = { subjects[1] }, true
  end
  local verdict, why = true, nil
  for index, subject in ipairs(each) do
    local c, w = eval_cond(ctx, { run = run, bound = subject }, check.c)
    local problem
    if c == nil then
      if verdict ~= false then
        verdict, why = nil, pick(why, w)
      end
    elseif k == "absent-if" and c then
      problem = "not allowed with " .. check.ct
    elseif k == "requires" and not c then
      problem = "not allowed without " .. check.ct
    elseif k == "excludes" and c then
      problem = "not allowed with " .. check.ct
    end
    if problem then
      local base = here ~= ctx.label and here or nil
      note(ctx, rule, problem, subject.offset, subject.span,
        path_of and path_of(subject, alike, index, #subjects)
          or join(base, alike and name or instance(name, index, #subjects)), name)
      verdict = false
    end
  end
  if verdict ~= false and not run.complete then
    -- A run that may hold more may hold an instance not read (REVIEW-F
    -- B2). With none read, the rule holds of one where the condition
    -- settles it: false for `absent-if` and `excludes`, true for
    -- `requires`. Where the condition reads each instance, one not read is
    -- not known whatever those read say.
    if #subjects == 0 then
      local c, w = eval_cond(ctx, { run = run }, check.c)
      if c ~= (k == "requires") then
        return nil, pick(w, run.why)
      end
    elseif check.bd then
      return nil, pick(why, run.why)
    end
  end
  return verdict, why
end

-- Flags ------------------------------------------------------------------

local function flag_entry(ctx, node, info)
  local entries = ctx.flags and ctx.flags[node.id]
  if not entries then
    return nil
  end
  if info.listed then
    for _, entry in ipairs(entries) do
      if entry.pos == "below" then
        local up = info.holder
        while up do
          if up.id == entry.bl then
            return entry
          end
          local above = ctx.info[up]
          up = above and above.holder
        end
      end
    end
    -- Inside a grouped AVP whose body another document defines: what that
    -- document and the print's say together.
    local up = info.holder
    if up then
      for _, entry in ipairs(entries) do
        if entry.pos == "inside" and up.id == entry.bl then
          return entry
        end
      end
    end
    for _, entry in ipairs(entries) do
      if entry.pos == "uses" then
        return entry
      end
    end
  end
  for _, entry in ipairs(entries) do
    if entry.pos == "any" then
      return entry
    end
  end
  return nil
end

local CELL_FINDINGS = {
  must = { ERROR, "flag-must", "%s bit clear, must be set", false },
  must_not = { ERROR, "flag-must-not", "%s bit set, must not be", true },
  should_not = { WARN, "flag-should-not", "%s bit set, should not be", true },
}

local M_AND_P = { "M", "P" }

local BIT_OF = { M = AVP_M, V = AVP_V, P = AVP_P }

-- A cell no text decides, held by precedence alone (FLAGPREC tier 2): the
-- document defining the interface the print belongs to is preferred to the
-- one the AVP or the grouped AVP holding it is taken from, which says
-- otherwise. Its breach is a note, `preferred`, naming both.
local PREFERRED_FINDINGS = {
  must = { "flag-must-preferred", "%s bit clear, must be set" },
  must_not = { "flag-must-not-preferred", "%s bit set, must not be" },
  should_not = { "flag-should-not-preferred", "%s bit set, should not be" },
}

-- A finding where the flag `letter` of `node` breaks `cell`, cited at
-- `cite`, else where `old` is read through. Where the cell is preferred,
-- `over` is where the document it is preferred to writes its own, and
-- `source` where that one takes the AVP from, stating the bit.
local function flag_report(ctx, node, place, reading, old, letter, cell, cite,
                           preferred, over, source)
  local said = CELL_FINDINGS[cell]
  local set = has(node.flags, BIT_OF[letter])
  if said and set == said[4] then
    local found
    if preferred then
      local text = PREFERRED_FINDINGS[cell]
      local other = M.reference(ctx.rules, over)
      local from = M.reference(ctx.rules, source)
      local says = (other and other.short or "the specification it re-uses")
      if from then
        says = says .. " takes the AVP from " .. from.short .. ", which"
      end
      found = finding(ctx.findings, NOTE, text[1],
        string.format(text[2], letter) .. " by the interface's specification; "
          .. says .. " says otherwise and the text does not say which governs",
        node.offset, node.span, place, cite, reading.n)
      found.preferred = true
    else
      found = finding(ctx.findings, said[1], said[2],
        string.format(said[3], letter), node.offset, node.span, place, cite, reading.n)
    end
    if not M.reference(ctx.rules, cite) and old then
      found.source = old.read_through
    end
  end
end

local function check_flags(ctx, node, info, place)
  local reading = info.reading
  local old = ctx.rules.avps[reading.k] or ctx.rules.avps[node.id]
  -- V: the reading's own.
  local flags = old and old.flags
  if flags then
    local cell
    if flags.must:find("V", 1, true) then
      cell = "must"
    elseif flags.must_not:find("V", 1, true) then
      cell = "must_not"
    elseif flags.should_not:find("V", 1, true) then
      cell = "should_not"
    end
    local cite = old.flags_at
    if type(cite) == "table" then
      cite = cite.V
    end
    flag_report(ctx, node, place, reading, old, "V", cell, cite)
  end
  local entry = flag_entry(ctx, node, info)
  for _, letter in ipairs(M_AND_P) do
    local fact = entry and entry[letter == "M" and "m" or "p"]
    if fact and fact.u then
      unchecked(ctx, "flags " .. letter, "flag-scope", node.offset)
    elseif fact and fact.c then
      flag_report(ctx, node, place, reading, old, letter, fact.c, fact.at,
        fact.pf, fact.ov, fact.os)
    elseif letter == "P" then
      if fact and fact.pu then
        if has(node.flags, AVP_P) then
          unchecked(ctx, "flags P", "flag-scope", node.offset)
        end
      -- A cell held by precedence alone that requires nothing checks
      -- nothing: RFC 6733 4.1's default is one of its two readings only.
      elseif not (fact and (fact.pm or fact.pf)) and has(node.flags, AVP_P) then
        about(finding(ctx.findings, WARN, "flag-p", "P bit set, should be 0",
          node.offset, node.span, place), old)
      end
    end
  end
end

-- What an AVP's data is ------------------------------------------------

local walk, scope_rules

-- The rules a grouped AVP's body holds on its run, where the run cannot be
-- read (it does not frame, or lies beyond MAX_DEPTH): each that applies is
-- unchecked for that reason, none inspecting a member (REVIEW-C S2). Its
-- `unique` rules are the parent run's (`check_unique`).
local function blocked(ctx, node, body, chain, why)
  chain[#chain + 1] = node.id
  for _, rule in ipairs(scope_rules(ctx, body, node, chain)) do
    unchecked(ctx, rule.loc, why, node.offset)
  end
  chain[#chain] = nil
  local info = ctx.info[node]
  local listed = info ~= nil and info.listed
  local done = {}
  for _, slot in ipairs(body.s) do
    -- Each rule once, by the identity's first slot (REVIEW-F S3).
    if slot.i and slot.r and not done[slot.i] then
      done[slot.i] = true
      for _, id in ipairs(ctx.rs.readings[slot.r].r or {}) do
        local rule = ctx.rs.rules[id]
        if rule.an ~= "subject" and rule.on == slot.i and applies(ctx, rule, listed) then
          unchecked(ctx, rule.loc, why, node.offset)
        end
      end
    end
  end
end

local function check_data(ctx, node, info, place, depth, chain)
  local reading = info.reading
  local old = ctx.rules.avps[reading.k] or ctx.rules.avps[node.id] or {}
  local kind = reading.ty
  local findings = ctx.findings
  local pdu = node.src
  local size = FIXED_SIZE[kind]
  local base = ctx.rules.base
  if size then
    if node.size ~= size then
      about(finding(findings, ERROR, "data-length",
        string.format("%d octets, %s is %d", node.size, kind, size),
        node.offset, node.span, place,
        base and base[(kind == "Time" or kind == "Enumerated") and "derived"
          or "basic"]), old)
      return
    end
    if kind == "Enumerated" then
      local value = u32(pdu, node.data + 1)
      if value >= 2147483648 then
        value = value - 4294967296
      end
      local severity, problem = enum_problem(old, value)
      -- The values the texts give the AVP (BUILD-D ruling 4): its
      -- definition's and those extending it add, a value none lists no
      -- finding where the enumeration is open.
      local stated = ctx.rs.values[node.id]
      if severity == WARN and stated and (stated.x[value] or stated.open) then
        severity = nil
      end
      if severity then
        finding(findings, severity, "enum-value", string.format("%d %s", value, problem),
          node.offset, node.span, place, old.at, reading.n)
      end
    elseif kind == "Unsigned32" then
      local value = u32(pdu, node.data + 1)
      local identity = node.id
      if identity == RESULT_CODE then
        if depth == 0 then
          ctx.result_code = value
        end
        local names = ctx.rules.result_codes[BASE_VENDOR] or {}
        if not names[value] then
          finding(findings, WARN, "result-code",
            string.format("%d is no code a document defines", value),
            node.offset, node.span, place, old.at, reading.n)
        end
      elseif identity == EXPERIMENTAL_CODE then
        ctx.experimental_codes[#ctx.experimental_codes + 1] = {
          value = value, offset = node.offset, length = node.span, path = place,
          cite = old.at,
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
            string.format("%s set, which no document names",
              (#unknown == 1 and "bit " or "bits ") .. table.concat(unknown, ", ")),
            node.offset, node.span, place, ctx.rules.bits_at[identity] or old.at,
            reading.n)
        end
      elseif ctx.rules.values and ctx.rules.values[identity] then
        if not ctx.rules.values[identity][value] then
          finding(findings, NOTE, "values",
            string.format("%d is no value a document names", value),
            node.offset, node.span, place, ctx.rules.values_at[identity] or old.at,
            reading.n)
        end
      end
    end
    return
  end
  local text = data_of(node)
  if kind == "UTF8String" then
    local ok, at = valid_utf8(pdu, node.data + 1, node.data + node.size)
    if not ok then
      about(finding(findings, ERROR, "utf8", string.format("invalid UTF-8 at octet %d", at),
        node.offset, node.span, place), old)
    end
  elseif kind == "DiameterIdentity" then
    local problem, weak = identity_problem(text)
    if problem then
      about(finding(findings, weak and WARN or ERROR, "diameter-identity", problem,
        node.offset, node.span, place), old)
    end
  elseif kind == "DiameterURI" then
    local problem, weak = uri_problem(text)
    if problem then
      about(finding(findings, weak and WARN or ERROR, "diameter-uri", problem,
        node.offset, node.span, place), old)
    end
  elseif kind == "IPFilterRule" then
    local problem = filter_problem(text)
    if problem then
      about(finding(findings, ERROR, "ip-filter-rule", problem, node.offset, node.span,
        place), old)
    end
  elseif kind == "Address" then
    if node.size < 2 then
      about(finding(findings, ERROR, "address", "shorter than its 2-octet address family",
        node.offset, node.span, place), old)
      return
    end
    local family = string.byte(pdu, node.data + 1) * 256 + string.byte(pdu, node.data + 2)
    local expected = ({ [1] = 4, [2] = 16 })[family]
    if expected and node.size - 2 ~= expected then
      about(finding(findings, ERROR, "address",
        string.format("IPv%d address of %d octets, not %d", family == 1 and 4 or 6,
          node.size - 2, expected), node.offset, node.span, place), old)
    end
  elseif kind == "Grouped" then
    if depth >= ctx.rules.depth then
      local body = body_of(ctx, reading)
      if body and not is_failed(node) then
        blocked(ctx, node, body, chain, "deep")
      end
      return
    end
    if is_failed(node) then
      if node.size < 8 then
        finding(findings, ERROR, "avp-missing", "holds no AVP, 1* { AVP } requires one",
          node.offset, node.span, place, old.at, reading.n)
      end
      return
    end
    local framed = frame(ctx, node)
    -- The framing findings, named as this candidate names the members: read
    -- again only where there are some (the octets alone decide that).
    if not framed.clean then
      local framing = {}
      parse_avps(pdu, node.data, node.data + node.size, framing, place, ctx.rules)
      for _, each in ipairs(framing) do
        findings[#findings + 1] = each
      end
    end
    local body = body_of(ctx, reading)
    if not body then
      return
    elseif framed.unframed then
      blocked(ctx, node, body, chain, "unframed")
      return
    end
    chain[#chain + 1] = node.id
    walk(ctx, { items = framed.avps, complete = true }, body, node, place, depth + 1,
      chain, { node.offset, node.span }, reading, old)
    chain[#chain] = nil
  end
end

-- Walking a run ----------------------------------------------------------

local function chained(chain, ids, last)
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

-- The rules a run's holder holds on it, each with whether it applies.
scope_rules = function(ctx, body, holder, chain)
  local held = {}
  local rs = ctx.rs
  if holder == nil then
    local ids = ctx.form_rules or {}
    for _, id in ipairs(ids) do
      local rule = rs.rules[id]
      if applies(ctx, rule, true) then
        held[#held + 1] = rule
      end
    end
    return held
  end
  local info = ctx.info[holder]
  for _, id in ipairs(body.r or {}) do
    local rule = rs.rules[id]
    if rule.c.t ~= "unique" then
      local listed = info.listed and slot_of(body, rule.on) ~= nil
      if applies(ctx, rule, listed) then
        held[#held + 1] = rule
      end
    end
  end
  for _, entry in ipairs(ctx.print and ctx.print.pr or {}) do
    if chained(chain, entry.ids, nil) then
      local rule = rs.rules[entry.r]
      if rule.c.t ~= "unique" and applies(ctx, rule, true) then
        held[#held + 1] = rule
      end
    end
  end
  return held
end

-- The unique rules on the grouped AVPs of a run, across the instances of
-- each: no two hold the member with one value.
local function check_unique(ctx, run, chain, place_of_node)
  local rs = ctx.rs
  local order, holders = {}, {}
  local function add(rule, node)
    if not holders[rule.id] then
      holders[rule.id] = {}
      order[#order + 1] = rule
    end
    local list = holders[rule.id]
    list[#list + 1] = node
  end
  for _, node in ipairs(run.items) do
    local info = ctx.info[node]
    local reading = info and info.reading
    local body = reading and info.sure and body_of(ctx, reading)
    if body then
      for _, id in ipairs(body.r or {}) do
        local rule = rs.rules[id]
        if rule.c.t == "unique" then
          local listed = info.listed and slot_of(body, rule.on) ~= nil
          if applies(ctx, rule, listed) then
            add(rule, node)
          end
        end
      end
    end
    for _, entry in ipairs(ctx.print and ctx.print.pr or {}) do
      local rule = rs.rules[entry.r]
      if rule.c.t == "unique" and chained(chain, entry.ids, node.id)
        and applies(ctx, rule, true) then
        add(rule, node)
      end
    end
  end
  for _, rule in ipairs(order) do
    local check = rule.c
    -- Every reason a comparison is not complete is folded by rank, whatever
    -- the wire order (REVIEW-C S3); a run cut short leaves the comparison
    -- over it incomplete (S2); a duplicate read is a finding still.
    local seen, broken, why = {}, false, nil
    if not run.complete then
      why = pick(why, run.why or "truncated")
    end
    for _, holder in ipairs(holders[rule.id]) do
      local kids = members(ctx, holder)
      if not kids.complete then
        why = pick(why, kids.why)
      end
      local here = {}
      local totals, indexes = instances(kids.items)
      local holder_name = name_of(ctx, holder)
      for _, kid in ipairs(kids.items) do
        if kid.id == check.i then
          local kind, data = value_of(ctx, kid, check.ty)
          local ok, how = false, data
          if kind then
            ok, how = readable(ctx, kid, kind, data)
          end
          if ok and malformed(ctx, kid) then
            ok, how = false, malformed(ctx, kid)
          end
          if not ok then
            why = pick(why, how)
          else
            if seen[data] then
              local name = name_of(ctx, kid)
              note(ctx, rule, string.format("same as in another %s beside it",
                holder_name), kid.offset, kid.span,
                join(place_of_node[holder], instance(name, indexes[kid], totals[kid.id])),
                name)
              broken = true
            end
            here[data] = true
          end
        end
      end
      for data in pairs(here) do
        seen[data] = true
      end
    end
    local verdict = true
    if broken then
      verdict = false
    elseif why then
      verdict = nil
    end
    settle_verdict(ctx, rule, verdict, why, nil)
  end
end

-- Evaluates a rule anchored at its subject on every instance of it in `run`.
local function eval_subjects(ctx, rule, run, places)
  for _, node in ipairs(only(run.items, rule.on)) do
    local env = { run = run, bound = node }
    local v, why = eval_on(ctx, rule, env, node, places[node])
    settle_verdict(ctx, rule, v, why, node.offset)
  end
end

-- Whether a rule reading the request can be checked; nil where no request
-- is at hand, which leaves the whole rule unchecked.
local function gate(ctx, rule, offset)
  if rule.rq and not ctx.request then
    unchecked(ctx, rule.loc, "request-unavailable", offset)
    return false
  end
  return true
end

-- Checks a run against `body`: occurrences, positions, what the wildcard
-- admits, each AVP's flags and data, the rules on each AVP and the run's
-- own, and grouped AVPs inside. `holder` is the grouped AVP holding it (nil
-- for the message's top level), `owner` its reading and `old` today's
-- table of it, for where the body is written.
walk = function(ctx, run, body, holder, path, depth, chain, anchor, owner, old)
  local rules = ctx.rules
  local findings = ctx.findings
  anchor = anchor or { ctx.anchor_offset, ctx.anchor_length }
  local here = path or ctx.label
  local cite, cite_name = ctx.cite, ctx.cite_name
  if owner then
    cite, cite_name = old and old.at, owner.n
  end
  local avps = run.items
  local partial = not run.complete
  for _, node in ipairs(avps) do
    if not ctx.info[node] or ctx.info[node].holder ~= holder then
      settle(ctx, holder, node, body)
    end
  end
  local totals, indexes = instances(avps)
  local places = {}
  local held_scope = scope_rules(ctx, body, holder, chain)
  -- What the rules on each AVP of the run are made of, which `codec_of`
  -- reads (`on_node`, made when first asked).
  for _, node in ipairs(avps) do
    local info = ctx.info[node]
    ctx.on_node[node] = { reading = info.reading, listed = info.listed,
      held = held_scope, run = run }
  end
  local counts, by_id = {}, {}
  local unlisted = 0
  -- An unscoped `absent` on the AVP is read once on the run, at its first
  -- instance, as a scoped one is (REVIEW-F M3).
  local absent_read = {}
  for _, node in ipairs(avps) do
    local info = ctx.info[node]
    local slot = info.slot
    local reading = info.reading
    local name
    if slot then
      if depth == 0 then
        ctx.listed = ctx.listed + 1
      end
      counts[node.id] = (counts[node.id] or 0) + 1
      by_id[node.id] = by_id[node.id] or {}
      by_id[node.id][#by_id[node.id] + 1] = node
      name = slot.n
    else
      -- An unlisted AVP is named as the reading it is held to names it:
      -- the print's document's own meaning of it (BUILD-D ruling 7), else
      -- its definition's.
      local known = rules.avps[node.id]
      name = reading and reading.n or known and known.name
        or string.format("AVP %d (vendor %d)", node.code, node.vendor)
      unlisted = unlisted + 1
    end
    local place = join(path, instance(name, indexes[node], totals[node.id]))
    places[node] = place
    if not slot then
      if not body.w then
        finding(findings, ERROR, "avp-not-allowed", "not allowed, unlisted and no * [ AVP ]",
          node.offset, node.span, place, cite, cite_name)
      elseif ctx.prefs.wildcard_notes then
        finding(findings, NOTE, "avp-by-wildcard", "unlisted, * [ AVP ] admits it",
          node.offset, node.span, place, cite, cite_name)
      end
    end
    if reading then
      check_flags(ctx, node, info, place)
      -- What the data is is read only of a settled reading (REVIEW-C B2):
      -- a wildcard step of a contested identity has none, its header and
      -- flags alone being what the wire says.
      if info.sure then
        check_data(ctx, node, info, place, depth, chain)
      end
      -- The rules the reading carries, on this AVP.
      for _, id in ipairs(reading.r or {}) do
        local rule = ctx.rs.rules[id]
        if applies(ctx, rule, info.listed) and gate(ctx, rule, node.offset) then
          ctx.asking = rule.rqb
          local one = { items = { node }, complete = true }
          -- An unscoped presence rule (`absent`), or one tying the AVP's
          -- presence to a condition (`excludes @message/X`), on the AVP
          -- itself: its run is the AVP alone, named where the AVP is.
          if rule.an == "subject" and rule.c.t ~= "implies" then
            local v, why = eval_on(ctx, rule, { run = one, bound = node }, node, place)
            settle_verdict(ctx, rule, v, why, node.offset)
          elseif not absent_read[id] then
            if rule.c.t == "count" and rule.c.k == "absent" then
              absent_read[id] = true
            end
            local v, why = eval_presence(ctx, rule, one, { node.offset, node.span },
              here, function()
                return place
              end)
            settle_verdict(ctx, rule, v, why, node.offset)
          end
        end
      end
    elseif has(node.flags, AVP_M) then
      about(finding(findings, WARN, "unknown-mandatory",
        "no document defines it, M bit set (DIAMETER_AVP_UNSUPPORTED)",
        node.offset, node.span, place), nil, node.id)
    else
      finding(findings, NOTE, "unknown-avp", "no document defines it",
        node.offset, node.span, place)
    end
  end
  -- The run's own rules: the print's at the top, the grouped AVP's or the
  -- command's on a path within it below.
  local function path_of(subject, alike, index, total)
    if alike then
      return join(path, name_of(ctx, subject))
    end
    return places[subject]
  end
  for _, rule in ipairs(held_scope) do
    if gate(ctx, rule, anchor[1]) then
      ctx.asking = rule.rqb
      if rule.an == "subject" then
        if rule.c.t == "implies" then
          local v, why = eval_presence(ctx, rule, run, anchor, here, path_of)
          settle_verdict(ctx, rule, v, why, anchor[1])
        else
          eval_subjects(ctx, rule, run, places)
        end
      else
        local v, why = eval_presence(ctx, rule, run, anchor, here, path_of)
        settle_verdict(ctx, rule, v, why, anchor[1])
      end
    end
  end
  -- A listed AVP's own presence rules (an unscoped `present-if` on it) on
  -- the run that lists it, where it is not there: its absence is read on
  -- the holder's run, not on an occurrence (REVIEW-C B4). A body listing
  -- the identity twice holds each rule once, by its first slot, the one
  -- every AVP of it is settled by (REVIEW-F S3).
  local listed_here = holder == nil or (ctx.info[holder] ~= nil and ctx.info[holder].listed)
  local done = {}
  for _, slot in ipairs(body.s) do
    if slot.i and slot.r and not counts[slot.i] and not done[slot.i] then
      done[slot.i] = true
      local reading = ctx.rs.readings[slot.r]
      for _, id in ipairs(reading.r or {}) do
        local rule = ctx.rs.rules[id]
        if rule.an ~= "subject" and rule.on == slot.i
          and applies(ctx, rule, listed_here) and gate(ctx, rule, anchor[1]) then
          ctx.asking = rule.rqb
          local v, why = eval_presence(ctx, rule, run, anchor, here, path_of)
          settle_verdict(ctx, rule, v, why, anchor[1])
        end
      end
    end
  end
  check_unique(ctx, run, chain, places)
  local wildcard = body.w
  if wildcard and unlisted < wildcard.lo then
    if not partial then
      finding(findings, ERROR, "avp-missing",
        string.format("%d unlisted AVP%s, * [ AVP ] needs %d", unlisted,
          unlisted == 1 and "" or "s", wildcard.lo),
        anchor[1], anchor[2], here, cite, cite_name)
    end
  elseif wildcard and wildcard.hi >= 0 and unlisted > wildcard.hi then
    finding(findings, ERROR, "avp-occurrences",
      string.format("%d unlisted AVPs, * [ AVP ] allows %d", unlisted, wildcard.hi),
      anchor[1], anchor[2], here, cite, cite_name)
  end
  local shape = shape_of(body)
  local allowed = shape.allowed
  for _, id in ipairs(shape.order) do
    local bound = allowed[id]
    local slot = bound.slot
    local count = counts[id] or 0
    if partial and count < bound.min then
      -- The rest may be in what was not read.
    elseif count == 0 and bound.min > 0 then
      finding(findings, ERROR, "avp-missing",
        string.format("missing %s%s", slot.n,
          bound.min > 1 and (", required " .. times(bound.min)) or ""),
        anchor[1], anchor[2], here, cite, cite_name)
    elseif count < bound.min then
      finding(findings, ERROR, "avp-missing",
        string.format("%s occurs %s, at least %d", slot.n, times(count), bound.min),
        anchor[1], anchor[2], here, cite, cite_name)
    elseif bound.max >= 0 and count > bound.max then
      local extra = by_id[id][bound.max + 1]
      finding(findings, ERROR, "avp-occurrences",
        string.format("occurs %s, at most %d", times(count), bound.max),
        extra.offset, extra.span, places[extra], cite, cite_name)
    end
  end
  for _, slot in ipairs(body.s) do
    if not slot.i and slot.u then
      finding(findings, NOTE, "unverifiable",
        string.format("%s unchecked, the corpus cannot complete it (%s)", slot.n, slot.u),
        anchor[1], anchor[2], here, cite, cite_name)
    end
  end
  -- Fixed positions (REVIEW-C B5): the fixed slots the body lists before
  -- any other lead the run, in order, each as many times as it occurs up to
  -- its bound (`2*2< Session-Id >` holds two), and those after every other
  -- end it likewise.
  local index_of = {}
  for at, node in ipairs(avps) do
    index_of[node] = at
  end
  local function held(slot)
    local list = slot.i and by_id[slot.i] or {}
    local bound = slot.hi >= 0 and math.min(#list, slot.hi) or #list
    return list, bound
  end
  local leading = shape.leading
  -- A slot's occurrences take its places whether or not they are there, so
  -- that one misplaced AVP is one finding, as the core's.
  local expected = 1
  for _, slot in ipairs(leading) do
    local list, bound = held(slot)
    for k = 1, bound do
      local node = list[k]
      local at = index_of[node]
      if at ~= expected + k - 1 then
        finding(findings, ERROR, "avp-position",
          string.format("AVP %d, must be AVP %d", at, expected + k - 1),
          node.offset, node.span, places[node], cite, cite_name)
        break
      end
    end
    expected = expected + bound
  end
  local trailing = shape.trailing
  local last = 0
  for _, slot in ipairs(trailing) do
    local _, bound = held(slot)
    last = last + bound
  end
  expected = #avps - last + 1
  for _, slot in ipairs(trailing) do
    local list, bound = held(slot)
    for k = 1, bound do
      local node = list[k]
      local at, want = index_of[node], expected + k - 1
      if at < want or (at > want and not partial) then
        finding(findings, ERROR, "avp-position",
          string.format("AVP %d of %d, must be among the last", at, #avps),
          node.offset, node.span, places[node], cite, cite_name)
        break
      end
    end
    expected = expected + bound
  end
end

-- One candidate ----------------------------------------------------------

local function run_form(rules, prefs, pdu, top, header_findings, form, anchor, request,
  frames_cache)
  local ctx = {
    rules = rules,
    rs = rules.rs,
    prefs = prefs,
    pdu = pdu,
    header = {
      flags = u8(pdu, 5),
      code = "\128\000\000\000\000\000" .. pdu:sub(6, 8),
      application = "\128\000\000\000\000" .. pdu:sub(9, 12),
    },
    top = top,
    request = request,
    print = form.print,
    -- The flag entries of the form's positions: the print's, or for an
    -- error form, those the print places it with, else the form's own
    -- (REVIEW-E B1).
    flags = form.flags,
    form_id = form.form_id,
    form_rules = form.rules,
    application = form.application,
    findings = {},
    label = form.label,
    cite = form.cite,
    cite_name = form.cite_name,
    anchor_offset = anchor[1],
    anchor_length = anchor[2],
    experimental_codes = {},
    listed = 0,
    info = {},
    on_node = {},
    malformed = {},
    malformed_unsure = {},
    frames = frames_cache,
    unchecked = {},
    unchecked_rules = {},
    request_views = {},
  }
  for _, each in ipairs(header_findings) do
    ctx.findings[#ctx.findings + 1] = each
  end
  walk(ctx, top, form.body, nil, nil, 0, {}, nil, nil, nil)
  return ctx
end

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

local function ahead(a, b, same)
  for _, index in ipairs(same and { 1, 2, 3, 4 } or { 1, 2, 4 }) do
    if a.score[index] ~= b.score[index] then
      return a.score[index] < b.score[index]
    end
  end
  return a.order < b.order
end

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

local MAX_READINGS = 3

local function finding_key(each)
  local message = each.message or each.rule
  return (each.path or "") .. "\0" .. (message:match("^(.-), ") or message)
end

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
    shown[index] = M.cited(rules, {
      candidate = form.candidate, command = form.candidate, form = form.form,
      where = form.where, label = form.label, findings = readings[index].findings,
    }, prefs)
  end
  return shown, #readings - #shown
end

local function cut(length, held)
  return length > held or length < 20
end

-- The request ------------------------------------------------------------

-- What an answer's rules read of a request, kept until its answer comes: as
-- `request_values`, the identities `rs.requests` lists for the
-- request's "app:code" (or "*:code").
function M.request_values(rules, pdu)
  local rs = rules.rs
  if #pdu < 20 or not has(u8(pdu, 5), CMD_R) then
    return nil
  end
  local code = u24(pdu, 6)
  local application = u32(pdu, 9)
  local framing = {}
  local avps = parse_avps(pdu, 20, math.min(u24(pdu, 2), #pdu), framing, nil, rules)
  local unframed = cut(u24(pdu, 2), #pdu)
  for _, each in ipairs(framing) do
    if each.severity == ERROR then
      unframed = true
    end
  end
  avps.partial = unframed
  if application == RELAY then
    local found, unresolved = relayed_application(pdu, avps, rules)
    if unresolved then
      return nil
    end
    application = found or application
  end
  local wanted, any = {}, false
  for _, key in ipairs({ application .. ":" .. code, "*:" .. code }) do
    for _, identity in ipairs(rs.requests[key] or {}) do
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
  return M.request_read(rules, table.concat(parts), unframed, application)
end

function M.request_read(rules, pdu, unframed, application)
  local avps = mark(parse_avps(pdu, 0, #pdu, {}), pdu, 0)
  return {
    pdu = pdu, unframed = unframed, application = application,
    run = { items = avps, complete = not unframed,
      why = unframed and "request-incomplete" or nil },
  }
end

-- Validating a PDU -------------------------------------------------------

-- The prints a pin keeps: `prefs.pin`, documents by reference (comma or
-- space separated), and with `prefs.section` the print of that clause alone
-- (a test vector pins its print, APPLICABILITY-2 Q8). A pin keeping none
-- keeps every candidate, as the plugin's preference may name a document
-- printing no such command.
local function pinned(prefs, prints)
  if not prefs.pin or prefs.pin == "" then
    return prints
  end
  local wanted = {}
  for reference in prefs.pin:gmatch("[^,%s]+") do
    wanted[reference] = true
  end
  local section = prefs.section ~= "" and prefs.section or nil
  local kept = {}
  for _, print in ipairs(prints) do
    if wanted[print.doc] and (section == nil or print.sec == section) then
      kept[#kept + 1] = print
    end
  end
  if #kept == 0 then
    return prints
  end
  return kept
end

-- A print's flag entries over its E-bit form, where the form's own do not
-- hold: the print's own, each `efl` holds in place of its, `false` none.
local function error_flags_of(print)
  local merged = print._efl
  if not merged then
    merged = {}
    for id, entries in pairs(print.fl or {}) do
      merged[id] = entries
    end
    for id, entries in pairs(print.efl) do
      merged[id] = entries or nil
    end
    print._efl = merged
  end
  return merged
end

local function form_of(rs, id)
  local form = rs.forms[id]
  return {
    form_id = id,
    body = rs.bodies[form.b],
    rules = form.r or {},
    flags = form.fl,
    form = "answer-message",
    where = "the answer-message of " .. form.doc .. " section " .. form.sec,
    label = "answer-message",
    cite = form.at,
  }
end

-- Validates one PDU as `validate` does, and says besides what it left
-- unchecked: `unchecked` {[reason]=count}, `unchecked_total`,
-- `unchecked_rules` {{locator, reason, offset}}.
function M.validate(rules, pdu, prefs, asked)
  prefs = prefs or {}
  local rs = rules.rs
  local header_findings = {}
  local result = {
    findings = header_findings, others = {}, other_readings = {}, more_readings = 0,
    unchecked = {}, unchecked_rules = {}, unchecked_total = 0,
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
  local unframed_top = false
  for _, each in ipairs(framing) do
    header_findings[#header_findings + 1] = each
    if each.severity == ERROR then
      unframed_top = true
    end
  end
  local truncated = cut(length, #pdu)
  avps.partial = unframed_top or truncated
  local top = { items = mark(avps, pdu, 0), complete = not avps.partial,
    why = truncated and "truncated" or (unframed_top and "unframed" or nil) }
  local looked_up = application
  if application == RELAY then
    local found, unresolved = relayed_application(pdu, avps, rules)
    if unresolved then
      for _, each in ipairs(unresolved) do
        header_findings[#header_findings + 1] = each
      end
      return M.cited(rules, result, prefs)
    end
    looked_up = found or application
  end
  if asked and asked.application ~= looked_up then
    asked = nil
  end
  result.asked = asked ~= nil
  local flag = request and "1" or "0"
  local ids = rs.by_key[looked_up .. ":" .. code .. ":" .. flag]
  result.tier = ids and "exact" or nil
  if not ids then
    ids = rs.by_key["*:" .. code .. ":" .. flag]
    result.tier = ids and "any-application" or nil
  end
  local forms = {}
  if ids then
    local prints = {}
    for _, id in ipairs(ids) do
      prints[#prints + 1] = rs.prints[id]
    end
    for _, print in ipairs(pinned(prefs, prints)) do
      local candidate = candidate_of(print)
      if error_bit and not request then
        local body = print.ef or rs.base_form
        if body then
          local form = form_of(rs, body)
          form.print, form.candidate, form.application = print, candidate, looked_up
          if print.efl then
            form.flags = error_flags_of(print)
          end
          forms[#forms + 1] = form
        end
      else
        forms[#forms + 1] = {
          application = looked_up, print = print, candidate = candidate,
          body = rs.bodies[print.b], rules = print.r, flags = print.fl,
          form = "command",
          where = print.ab, label = print.ab, cite = print.at, cite_name = print.n,
        }
      end
    end
  elseif error_bit and not request and rs.base_form then
    local form = form_of(rs, rs.base_form)
    form.application = looked_up
    forms[1] = form
  end
  if #forms == 0 then
    finding(header_findings, NOTE, "unknown-command",
      string.format("no document defines command %d %s, application %d", code,
        request and "request" or "answer", looked_up), 5, 3, HEADER)
    return M.cited(rules, result, prefs)
  end
  local frames_cache = {}
  local runs = {}
  for _, form in ipairs(forms) do
    local ctx = run_form(rules, prefs, pdu, top, header_findings, form, { 0, last },
      asked, frames_cache)
    local errors, warnings, notes, interpreted = score(ctx.findings)
    runs[#runs + 1] = {
      form = form, ctx = ctx, errors = errors, warnings = warnings, notes = notes,
      score = { errors, warnings, interpreted, -ctx.listed }, order = #runs + 1,
    }
  end
  local chosen = choose(runs)
  local best, best_ctx, best_score = chosen.form, chosen.ctx, chosen.score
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
    local protocol = result_code >= 3000 and result_code < 4000
    local transient = result_code >= 4000 and result_code < 5000
    local permanent = result_code >= 5000 and result_code < 6000
    if protocol and not error_bit then
      finding(best_ctx.findings, WARN, "e-bit-missing",
        string.format("E bit clear, Result-Code %d is a protocol error", result_code),
        4, 1, HEADER)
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
    local candidate = best.candidate
    if candidate.proxiable ~= nil and candidate.proxiable ~= has(flags, CMD_P) then
      finding(best_ctx.findings, ERROR, "header-p-bit",
        string.format("P bit %s, %s's header %s PXY",
          has(flags, CMD_P) and "set" or "clear", candidate.abbreviation,
          candidate.proxiable and "prints" or "lacks"), 4, 1, HEADER,
        candidate.at, candidate.name)
    end
  end
  result.other_readings, result.more_readings = other_readings(rules, prefs, runs,
    best, best_score, best_ctx.findings)
  result.command = best.candidate
  result.unchecked = best_ctx.unchecked
  result.unchecked_rules = best_ctx.unchecked_rules
  local total = 0
  for _, count in pairs(best_ctx.unchecked) do
    total = total + count
  end
  result.unchecked_total = total
  result.request_unchecked = best_ctx.unchecked["request-unavailable"] or 0
  result.untyped_unchecked = best_ctx.unchecked.untyped or 0
  result.form = best.form
  result.where = best.where
  result.label = best.label
  result.findings = best_ctx.findings
  for _, each in ipairs(runs) do
    if each.form ~= best and each.form.candidate then
      result.others[#result.others + 1] = {
        candidate = each.form.candidate, errors = each.errors,
        warnings = each.warnings, notes = each.notes,
      }
    end
  end
  return M.cited(rules, result, prefs)
end

return M
