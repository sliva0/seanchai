-- Seanchaí Diameter validation: the rule set's engine (APPLICABILITY-2,
-- step 4), on a private test path beside `core.lua`.
--
-- Plain Lua 5.1 to 5.4, as `core.lua` is. A chunk taking `core` as its
-- argument and returning a module with core's `validate`, `request_values`,
-- `request_read` and `cited`, so that the plugin's glue and the tests' runners
-- take either. It reads `rules.rs`, the compiled rule set
-- (`seanchai.wireshark._engine`): prints, readings, bodies, rules with their
-- checks, flag entries, error forms and the candidates per header key, every
-- index 1-based; and of today's tables what an AVP is (`rules.avps`: its
-- name, values, V rule and where it is written), the value tables, element
-- entries and citations.
--
-- What it decides, and how:
--   * One parse of the message's top level per PDU; a grouped AVP's members
--     framed on first need, once, and read only where the reading a
--     candidate holds the AVP to is surely Grouped. A run read is
--     {items, complete, why}: `why` says what keeps it from being complete,
--     one of REASON_ORDER.
--   * Which reading an AVP is held to: a listed slot's, else the print's
--     own meaning of the identity (`print.adm`), else the definition's
--     (`rs.defaults`); sure where listed under a sure holder, or where the
--     identity's readings over the whole corpus are of one type.
--   * Whether an interpreted rule holds on an occurrence: `applies`, the
--     port of `seanchai.ruleset.applies`: ATTACHED on the prints the model
--     attached it to, FORMAT everywhere, CARRIED where every step down to the
--     subject is listed; an application filter on each.
--   * Every check is three-valued: holds, broken (a finding), or not checked
--     with one reason, counted (`result.unchecked`) and listed
--     (`result.unchecked_rules`).
--   * Flags: the print's entries for the identity at the occurrence's
--     position (`below`, `uses` where listed, `any`), never a reading's
--     merged cells; the V bit is the reading's own.

local core = ...
local E = {}

local ERROR, WARN, NOTE = "error", "warn", "note"
local RELAY = 4294967295
local BASE_VENDOR = 0
local FAILED_AVP = 279
local RESULT_CODE, EXPERIMENTAL_CODE = "0:268", "0:298"
local AVP_V, AVP_M, AVP_P = 128, 64, 32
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
E.REASON_ORDER = REASON_ORDER

local function pick(a, b)
  if a == nil then
    return b
  elseif b == nil then
    return a
  end
  return (RANK[b] or 99) < (RANK[a] or 99) and b or a
end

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

local function has(value, mask)
  return math.floor(value / mask) % 2 == 1
end

local function finding(list, severity, rule, message, offset, length, path, cite, name)
  local found = {
    severity = severity, rule = rule, message = message, offset = offset,
    length = length, path = path, cite = cite, cite_name = name,
  }
  list[#list + 1] = found
  return found
end

local function about(found, old, identity)
  if old then
    found.explore, found.explore_name = old.at, old.name
  end
  found.identity = identity
end

local function join(path, name)
  if path then
    return path .. " > " .. name
  end
  return name
end

local function instance(name, index, total)
  if total and total > 1 then
    return string.format("%s[%d]", name, index)
  end
  return name
end

local function instances(avps)
  local totals, indexes = {}, {}
  for _, avp in ipairs(avps) do
    totals[avp.id] = (totals[avp.id] or 0) + 1
    indexes[avp] = totals[avp.id]
  end
  return totals, indexes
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
    if core.ikey_within(key, range.lo, range.hi) then
      return true
    end
  end
  return false
end

-- Whether some key at least `key` is among `items`.
local function key_at_least_in(items, key)
  for _, each in ipairs(items.v or {}) do
    if not core.ikey_less(each, key) then
      return true
    end
  end
  for _, range in ipairs(items.rs or {}) do
    if range.hi == nil or not core.ikey_less(range.hi, key) then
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
  local value = core.integer_value(kind, data)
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

-- The rule set ----------------------------------------------------------

local function rs_of(rules)
  return rules.rs
end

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
    local avps = core.parse_avps(node.src, node.data, node.data + node.size, framing)
    local unframed = false
    for _, each in ipairs(framing) do
      if each.severity == ERROR then
        unframed = true
      end
    end
    found = { avps = mark(avps, node.src, node.depth + 1), unframed = unframed }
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

-- The members of a grouped AVP as a rule reads them: none of one surely
-- of another type; not known of one whose type is not known (`untyped`), of
-- Failed-AVP, beyond MAX_DEPTH or of one that does not frame.
local function members(ctx, node)
  local info = info_of(ctx, node)
  if is_failed(node) then
    return { items = {}, complete = false, why = "failed" }
  end
  if node.size == 0 then
    -- No octets hold no member, whatever the AVP's type.
    return EMPTY
  end
  local reading = info.reading
  if not reading or not info.sure then
    return { items = {}, complete = false, why = "untyped" }
  end
  if reading.ty ~= "Grouped" then
    return EMPTY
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

-- Whether a grouped AVP frames to full depth, every member typed; false
-- and why not where it does not (REVIEW-C S3: the reason a member's read
-- gives, never folded into `unreadable`).
local function frames(ctx, node)
  local run = members(ctx, node)
  if not run.complete then
    return false, run.why
  end
  for _, kid in ipairs(run.items) do
    local info = info_of(ctx, kid)
    if not info.reading or not info.sure then
      return false, "untyped"
    end
    if info.reading.ty == "Grouped" then
      local ok, why = frames(ctx, kid)
      if not ok then
        return false, why
      end
    end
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
    local items = mark(core.parse_avps(pdu, 0, #pdu, {}), pdu, 0)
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

-- Whether two values are the same, as `A = B` and `equals` read them.
local function same_value(ctx, a, b, a_expect, b_expect)
  local kind, data = value_of(ctx, a, a_expect)
  if not kind then
    return nil, data
  end
  local other, theirs = value_of(ctx, b, b_expect)
  if not other then
    return nil, theirs
  end
  if kind == other then
    local mine, why = readable(ctx, a, kind, data)
    local yours, how = readable(ctx, b, other, theirs)
    if not mine or not yours then
      return nil, pick(not mine and why or nil, not yours and how or nil)
    end
    return data == theirs
  elseif INTEGER_TYPES[kind] and INTEGER_TYPES[other] then
    local one, two = core.integer_value(kind, data), core.integer_value(other, theirs)
    if one == nil or two == nil then
      return nil, "unreadable"
    end
    return one == two
  end
  return nil, "untyped"
end

local HEADER_FLAGS = { R = CMD_R, P = CMD_P, E = CMD_E, T = CMD_T }

local function last_step(path)
  return path.s[#path.s]
end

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
  -- A test on a path: existential.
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
    elseif op == "bit" then
      if core.integer_value(kind, data) == nil then
        met, w = nil, FIXED_SIZE[kind] and "unreadable" or "untyped"
      else
        met = core.octet_bit(data, c.b)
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
    return nil, data
  end
  local mode = check.mo
  if target.key then
    local one = core.integer_value(kind, data)
    if one == nil then
      return nil, "unreadable"
    end
    return related(check.k, one, target.key, core.ikey_less)
  end
  local other, theirs = value_of(ctx, target.node, target.expect)
  if not other then
    return nil, theirs
  end
  if not mode then
    if other ~= kind then
      return nil, "untyped"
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
    one, two = core.time_key(data), core.time_key(theirs)
  else
    one, two = core.integer_value(kind, data), core.integer_value(other, theirs)
  end
  if one == nil or two == nil then
    return nil, "unreadable"
  end
  return related(check.k, one, two, core.ikey_less)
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
local function codec_of(ctx, node)
  local codec, unsure = nil, false
  for _, held in ipairs(ctx.on_node[node] or {}) do
    local check = held.rule.c
    if check.t == "value" and check.k == "encoding" and DIGIT_CODECS[check.codec] then
      local asking = ctx.asking
      ctx.asking = held.rule.rqb
      local v = guard(ctx, held.env, check)
      ctx.asking = asking
      if v == nil or (v and codec and codec ~= check.codec) then
        unsure = true
      elseif v then
        codec = check.codec
      end
    end
  end
  if unsure or not codec then
    return nil
  end
  return codec
end

-- A value rule on one instance: true, false (its problem), or nil and why.
local function value_problem(ctx, check, node)
  local kind, data = value_of(ctx, node, check.ty)
  if not kind then
    return nil, data
  end
  local k = check.k
  if k == "length" then
    local count
    if check.u == "octets" then
      count = #data
    elseif check.u == "characters" then
      count = core.character_count(data)
      if count == nil then
        return false, "not UTF-8 text"
      end
    else
      local codec = codec_of(ctx, node)
      if not codec then
        return nil, "codec"
      end
      count = core.digit_count(codec, data)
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
    local value = core.integer_value(kind, data)
    if value == nil then
      return nil, "unreadable"
    end
    if core.ikey_within(value, check.lo, check.hi) then
      return true
    end
    return false, string.format("%s, not %s", core.ikey_decimal(value),
      bounds(check.lo, check.hi, core.ikey_decimal))
  elseif k == "exclude" then
    local met, item = items_hold(kind, data, check.v)
    if met == nil then
      return nil, item
    elseif not met then
      return true
    elseif check.v.x then
      return false, item.t .. " is excluded"
    end
    return false, string.format("%s is excluded", core.ikey_decimal(item))
  elseif k == "values" then
    local met, value = items_hold(kind, data, check.v)
    if met == nil then
      return nil, value
    elseif met then
      return true
    end
    local text = check.v.x and ("not " .. check.lt)
      or string.format("%s, but only %s", core.ikey_decimal(value), check.lt)
    return false, with_guard(text, check)
  elseif k == "bits" then
    local set, width = core.bit_reader(kind, data)
    if not set then
      return nil, FIXED_SIZE[kind] and "unreadable" or "untyped"
    end
    local problem = core.set_bits_problem({ r = check.r, b = check.b }, set, width)
    if problem then
      return false, problem
    end
    return true
  elseif k == "encoding" then
    local problem = core.codec_problem(check.codec, data, check.f)
    if problem then
      return false, problem
    end
    return true
  elseif k == "element" then
    local entry = ctx.rules.elements[check.e]
    local problem = entry and core.element_problem(entry, data, kind)
    if problem then
      return false, problem, entry
    end
    return true
  end
  return nil, "unreadable"
end

local function eval_value(ctx, rule, env, node, path)
  local check = rule.c
  local g, gw = guard(ctx, env, check)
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

local function eval_members(ctx, rule, node, path)
  local check = rule.c
  local run = members(ctx, node)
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
  local run = members(ctx, node)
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

local function eval_relation(ctx, rule, env, node, path)
  local check = rule.c
  local targets, complete, why = {}, true, nil
  if check.h then
    targets[1] = { key = check.h == "app" and ctx.header.application or ctx.header.code }
  else
    local items, done, w = read_path(ctx, env, check.p)
    if check.n then
      if not done then
        return nil, w
      end
      targets[1] = { key = count_key(#items) }
    else
      complete, why = done, w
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
  if unknown or not complete then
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
      return nil, w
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
  if k == "absent-if" and #subjects == 0 and not run.complete then
    -- Nothing witnessed of a run that may hold more: holds where the
    -- condition does not.
    local c, w = eval_cond(ctx, { run = run }, check.c)
    if c ~= false then
      return nil, pick(w, run.why)
    end
  end
  return verdict, why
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
E.applies = applies

-- Flags ------------------------------------------------------------------

local function flag_entry(ctx, node, info)
  local entries = ctx.print and ctx.print.fl and ctx.print.fl[node.id]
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

local function check_flags(ctx, node, info, place)
  local reading = info.reading
  local old = ctx.rules.avps[reading.k] or ctx.rules.avps[node.id]
  local function cite_of(letter)
    local cite = old and old.flags_at
    if type(cite) == "table" then
      cite = cite[letter]
    end
    return cite
  end
  local function report(letter, cell, cite)
    local said = CELL_FINDINGS[cell]
    local set = has(node.flags, ({ M = AVP_M, V = AVP_V, P = AVP_P })[letter])
    if said and set == said[4] then
      local found = finding(ctx.findings, said[1], said[2],
        string.format(said[3], letter), node.offset, node.span, place, cite, reading.n)
      if not core.reference(ctx.rules, cite) and old then
        found.source = old.read_through
      end
    end
  end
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
    report("V", cell, cite_of("V"))
  end
  local entry = flag_entry(ctx, node, info)
  for _, letter in ipairs({ "M", "P" }) do
    local fact = entry and entry[letter == "M" and "m" or "p"]
    if fact and fact.u then
      unchecked(ctx, "flags " .. letter, "flag-scope", node.offset)
    elseif fact and fact.c then
      report(letter, fact.c, fact.at)
    elseif letter == "P" then
      if fact and fact.pu then
        if has(node.flags, AVP_P) then
          unchecked(ctx, "flags P", "flag-scope", node.offset)
        end
      elseif not (fact and fact.pm) and has(node.flags, AVP_P) then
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
  for _, slot in ipairs(body.s) do
    if slot.i and slot.r then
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
      local severity, problem = core.enum_problem(old, value)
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
    local ok, at = core.valid_utf8(pdu, node.data + 1, node.data + node.size)
    if not ok then
      about(finding(findings, ERROR, "utf8", string.format("invalid UTF-8 at octet %d", at),
        node.offset, node.span, place), old)
    end
  elseif kind == "DiameterIdentity" then
    local problem, weak = core.identity_problem(text)
    if problem then
      about(finding(findings, weak and WARN or ERROR, "diameter-identity", problem,
        node.offset, node.span, place), old)
    end
  elseif kind == "DiameterURI" then
    local problem, weak = core.uri_problem(text)
    if problem then
      about(finding(findings, weak and WARN or ERROR, "diameter-uri", problem,
        node.offset, node.span, place), old)
    end
  elseif kind == "IPFilterRule" then
    local problem = core.filter_problem(text)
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
    local framing = {}
    core.parse_avps(pdu, node.data, node.data + node.size, framing, place, ctx.rules)
    for _, each in ipairs(framing) do
      findings[#findings + 1] = each
    end
    local framed = frame(ctx, node)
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
  for _, node in ipairs(run.items) do
    local info = ctx.info[node]
    local reading = info and info.reading
    local body = reading and info.sure and body_of(ctx, reading)
    local function add(rule)
      if not holders[rule.id] then
        holders[rule.id] = {}
        order[#order + 1] = rule
      end
      local list = holders[rule.id]
      list[#list + 1] = node
    end
    if body then
      for _, id in ipairs(body.r or {}) do
        local rule = rs.rules[id]
        if rule.c.t == "unique" then
          local listed = info.listed and slot_of(body, rule.on) ~= nil
          if applies(ctx, rule, listed) then
            add(rule)
          end
        end
      end
    end
    for _, entry in ipairs(ctx.print and ctx.print.pr or {}) do
      local rule = rs.rules[entry.r]
      if rule.c.t == "unique" and chained(chain, entry.ids, node.id)
        and applies(ctx, rule, true) then
        add(rule)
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
  -- The rules on each AVP of the run, as `codec_of` reads them.
  for _, node in ipairs(avps) do
    local info = ctx.info[node]
    local list = {}
    local reading = info.reading
    for _, id in ipairs(reading and reading.r or {}) do
      local rule = ctx.rs.rules[id]
      if rule.an == "subject" and applies(ctx, rule, info.listed) then
        list[#list + 1] = { rule = rule, env = { run = { items = { node },
          complete = true }, bound = node } }
      end
    end
    for _, rule in ipairs(held_scope) do
      if rule.an == "subject" and rule.on == node.id then
        list[#list + 1] = { rule = rule, env = { run = run, bound = node } }
      end
    end
    ctx.on_node[node] = list
  end
  local counts, by_id = {}, {}
  local unlisted = 0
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
          if rule.an == "subject" then
            local v, why = eval_on(ctx, rule, { run = one, bound = node }, node, place)
            settle_verdict(ctx, rule, v, why, node.offset)
          else
            local v, why = eval_presence(ctx, rule, one, { node.offset, node.span },
              place, function()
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
  -- the holder's run, not on an occurrence (REVIEW-C B4).
  local listed_here = holder == nil or (ctx.info[holder] ~= nil and ctx.info[holder].listed)
  for _, slot in ipairs(body.s) do
    if slot.i and slot.r and not counts[slot.i] then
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
  for _, id in ipairs(order) do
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
  local leading = {}
  for _, slot in ipairs(body.s) do
    if slot.p ~= "fixed" then
      break
    end
    leading[#leading + 1] = slot
  end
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
  local trailing = {}
  for index = #body.s, 1, -1 do
    local slot = body.s[index]
    if slot.p ~= "fixed" or index <= #leading then
      break
    end
    table.insert(trailing, 1, slot)
  end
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
    shown[index] = core.cited(rules, {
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
-- `core.request_values`, the identities `rs.requests` lists for the
-- request's "app:code" (or "*:code").
function E.request_values(rules, pdu)
  local rs = rules.rs
  if #pdu < 20 or not has(u8(pdu, 5), CMD_R) then
    return nil
  end
  local code = u24(pdu, 6)
  local application = u32(pdu, 9)
  local framing = {}
  local avps = core.parse_avps(pdu, 20, math.min(u24(pdu, 2), #pdu), framing, nil, rules)
  local unframed = cut(u24(pdu, 2), #pdu)
  for _, each in ipairs(framing) do
    if each.severity == ERROR then
      unframed = true
    end
  end
  avps.partial = unframed
  if application == RELAY then
    local found, unresolved = core.relayed_application(pdu, avps, rules)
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
  return E.request_read(rules, table.concat(parts), unframed, application)
end

function E.request_read(rules, pdu, unframed, application)
  local avps = mark(core.parse_avps(pdu, 0, #pdu, {}), pdu, 0)
  return {
    pdu = pdu, unframed = unframed, application = application,
    run = { items = avps, complete = not unframed,
      why = unframed and "request-incomplete" or nil },
  }
end

-- Validating a PDU -------------------------------------------------------

local function pinned(prefs, prints)
  if not prefs.pin or prefs.pin == "" then
    return prints
  end
  local wanted = {}
  for reference in prefs.pin:gmatch("[^,%s]+") do
    wanted[reference] = true
  end
  local kept = {}
  for _, print in ipairs(prints) do
    if wanted[print.doc] then
      kept[#kept + 1] = print
    end
  end
  if #kept == 0 then
    return prints
  end
  return kept
end

local function form_of(rs, id)
  local form = rs.forms[id]
  return {
    form_id = id,
    body = rs.bodies[form.b],
    rules = form.r or {},
    form = "answer-message",
    where = "the answer-message of " .. form.doc .. " section " .. form.sec,
    label = "answer-message",
    cite = form.at,
  }
end

-- Validates one PDU as `core.validate` does, and says besides what it left
-- unchecked: `unchecked` {[reason]=count}, `unchecked_total`,
-- `unchecked_rules` {{locator, reason, offset}}.
function E.validate(rules, pdu, prefs, asked)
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
    return core.cited(rules, result, prefs)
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
  local avps = core.parse_avps(pdu, 20, last, framing, nil, rules)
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
    local found, unresolved = core.relayed_application(pdu, avps, rules)
    if unresolved then
      for _, each in ipairs(unresolved) do
        header_findings[#header_findings + 1] = each
      end
      return core.cited(rules, result, prefs)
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
          forms[#forms + 1] = form
        end
      else
        forms[#forms + 1] = {
          application = looked_up, print = print, candidate = candidate,
          body = rs.bodies[print.b], rules = print.r, form = "command",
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
    return core.cited(rules, result, prefs)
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
  return core.cited(rules, result, prefs)
end

-- "untyped 1, truncated 3": a result's unchecked counts, in REASON_ORDER.
function E.unchecked_text(result)
  local parts = {}
  for _, reason in ipairs(REASON_ORDER) do
    local count = result.unchecked and result.unchecked[reason]
    if count and count > 0 then
      parts[#parts + 1] = reason .. " " .. count
    end
  end
  return table.concat(parts, ", ")
end

E.cited = core.cited
E.reference = core.reference
E.parse_avps = core.parse_avps
E.engine = "ruleset"

return E
