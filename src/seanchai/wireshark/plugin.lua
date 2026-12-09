-- Seanchaí Diameter validation: the Wireshark side.
--
-- A post-dissector: after Wireshark's own Diameter dissector has reassembled
-- and dissected a frame, every `diameter` PDU in it is handed, as its bytes,
-- to `core.validate`, which reads them on its own rather than through
-- Wireshark's dictionary. What it finds becomes a `seanchai` subtree, expert
-- info on the octets concerned and fields a display filter can use:
--
--   seanchai.errors > 0          messages breaking a rule of their document
--   seanchai.warnings > 0, seanchai.notes > 0
--   seanchai.interpreted         breaches of rules read in prose, notes
--   seanchai.flag_preferred      flag bits breaking a cell held by
--                                precedence alone, notes
--   seanchai.rule == "avp-missing"
--   seanchai.document == "TS29.272"
--   seanchai.cited == "TS29.061"  findings citing a document
--   seanchai.request_missing     answers whose rules on the request went
--                                unchecked, the request not in the capture
--   seanchai.request_frame       the request an answer's findings were read
--                                against
--   seanchai.other_reading       messages another print of the command reads
--                                as well, but for interpreted rules it
--                                breaks; seanchai.other_finding,
--                                seanchai.other_rule and seanchai.other_path
--                                its findings
--
-- A post-dissector cannot add to the items Wireshark's Diameter dissector
-- drew, so the findings are listed in the subtree, each, with its expert
-- info, on the octets of the AVP instance it is about (the grouped AVP's or
-- the message's for what they lack) and named by the AVP's place shortened
-- ("… > Parent[2] > AVP", a name numbered among several of its kind); the
-- whole path is beneath it.
--
-- Each finding, and the command it was held to, has the place its rule is
-- written beneath it: a reference ("TS 29.061 clause 16a.5, table 9a, page
-- 129"), the publisher's copy at that place and the explorer site's. They are
-- string fields: Wireshark's Lua API has no way to mark a field as a URL (C
-- dissectors' proto_item_set_url), so they are copied (Copy, Value) rather
-- than clicked.
--
-- `seanchai wireshark-plugin` puts `EXPLORER`, `RULES` and `core` in scope
-- ahead of this file. `EXPLORER` is the explorer preference's default, on the
-- file's one line marked seanchai:explorer.

local proto = Proto("seanchai", "Seanchaí Diameter validation")

local fields = {
  command = ProtoField.string("seanchai.command", "Command"),
  document = ProtoField.string("seanchai.document", "Document"),
  section = ProtoField.string("seanchai.section", "Section"),
  form = ProtoField.string("seanchai.form", "Checked against"),
  errors = ProtoField.uint32("seanchai.errors", "Errors"),
  warnings = ProtoField.uint32("seanchai.warnings", "Warnings"),
  notes = ProtoField.uint32("seanchai.notes", "Notes"),
  finding = ProtoField.string("seanchai.finding", "Finding"),
  rule = ProtoField.string("seanchai.rule", "Rule"),
  path = ProtoField.string("seanchai.path", "Path"),
  element = ProtoField.string("seanchai.element", "Element"),
  candidate = ProtoField.string("seanchai.candidate", "Other definition"),
  corpus = ProtoField.string("seanchai.corpus", "Corpus"),
  reference = ProtoField.string("seanchai.reference", "Reference"),
  cited = ProtoField.string("seanchai.cited", "Cited document"),
  url = ProtoField.string("seanchai.url", "Specification"),
  explorer = ProtoField.string("seanchai.explorer", "Explorer"),
  request_missing = ProtoField.uint32("seanchai.request_missing",
    "Rules on the request unchecked"),
  untyped = ProtoField.uint32("seanchai.untyped",
    "Rules unchecked, the type of a value they read unknown"),
  request_frame = ProtoField.framenum("seanchai.request_frame", "Request",
    base.NONE, frametype and frametype.REQUEST or nil),
  other_reading = ProtoField.string("seanchai.other_reading", "Also read as"),
  other_finding = ProtoField.string("seanchai.other_finding",
    "Finding of another reading"),
  other_rule = ProtoField.string("seanchai.other_rule", "Rule of another reading"),
  other_path = ProtoField.string("seanchai.other_path", "Path in another reading"),
  other_more = ProtoField.uint32("seanchai.other_more", "Other readings not shown"),
  unchecked = ProtoField.uint32("seanchai.unchecked", "Rules not checked"),
  unchecked_reason = ProtoField.string("seanchai.unchecked.reason", "Not checked"),
}
proto.fields = {
  fields.command, fields.document, fields.section, fields.form, fields.errors,
  fields.warnings, fields.notes, fields.finding, fields.rule, fields.path,
  fields.element, fields.candidate,
  fields.corpus, fields.reference, fields.cited, fields.url, fields.explorer,
  fields.request_missing, fields.untyped, fields.request_frame, fields.other_reading,
  fields.other_finding, fields.other_rule, fields.other_path, fields.other_more,
  fields.unchecked, fields.unchecked_reason,
}

local experts = {
  error = ProtoExpert.new("seanchai.violation", "Breaks its specification",
    expert.group.MALFORMED, expert.severity.ERROR),
  warn = ProtoExpert.new("seanchai.warning", "Departs from its specification",
    expert.group.PROTOCOL, expert.severity.WARN),
  note = ProtoExpert.new("seanchai.note", "Specification note",
    expert.group.PROTOCOL, expert.severity.NOTE),
  -- A rule a person read in a clause's prose: a note, however the
  -- specification words it, since the reading is ours.
  interpreted = ProtoExpert.new("seanchai.interpreted", "Breaks an interpreted rule",
    expert.group.PROTOCOL, expert.severity.NOTE),
  -- A flag cell no text decides, held to the document defining the
  -- interface over the one the AVP is taken from: a note, the text not
  -- saying which governs.
  preferred = ProtoExpert.new("seanchai.flag_preferred",
    "Breaks a flag cell held by precedence",
    expert.group.PROTOCOL, expert.severity.NOTE),
  -- An interpreted rule of another print of the command the message fits as
  -- well, which the choice of print would hide: the message may belong to
  -- either procedure, so it is told, as Chat, and not counted.
  other = ProtoExpert.new("seanchai.other_interpreted",
    "Breaks an interpreted rule of another reading",
    expert.group.PROTOCOL, expert.severity.CHAT),
}
proto.experts = {
  experts.error, experts.warn, experts.note, experts.interpreted,
  experts.preferred, experts.other,
}

proto.prefs.pin = Pref.string("Pinned documents", "",
  "Comma-separated references (TS29.229, RFC8506) to check a command against"
  .. " alone where they define it, instead of the best match among every"
  .. " document defining it")
proto.prefs.wildcard_notes = Pref.bool("Note AVPs only * [ AVP ] admits", false,
  "Add a note for every AVP the command's ABNF does not list and its"
  .. " * [ AVP ] admits")
proto.prefs.explorer_url = Pref.string("Explorer address", EXPLORER,
  "The explorer site each reference links to at its clause; empty for no"
  .. " such links")

local diameter = Field.new("diameter")
-- The request frame Wireshark's own Diameter dissector pairs an answer with,
-- by conversation, Hop-by-Hop and End-to-End identifiers: a field at the
-- answer's own offset, so that of several answers in one frame each has its
-- own.
local answer_to = Field.new("diameter.answer_to")

-- What the rules read of each request met (`core.request_values`), until
-- its answer comes: by the request's frame and its `key`, the command code,
-- application and identifiers of its header, octets 6 to 20. Kept from the
-- first pass, so a frame dissected again finds the request whatever the
-- order, and cleared with each capture. Of a request only the octets the
-- rules read are kept (`pdu`, read again into AVPs where an answer reads
-- them, `core.request_read`). At most MAX_KEPT requests and MAX_BYTES are
-- kept, the oldest dropped first, each request costing its octets and
-- ENTRY_COST for the records indexing it, an estimate erring high; one
-- costing more than MAX_BYTES alone is not kept. An answer whose request was
-- dropped, or never kept, is read with none: its rules on the request go
-- unchecked.
local MAX_KEPT = 100000
local MAX_BYTES = 64 * 1024 * 1024
local ENTRY_COST = 1024
local kept_by_frame, kept_order, kept_first, kept_last, kept_bytes

local function forget()
  kept_by_frame, kept_order = {}, {}
  kept_first, kept_last, kept_bytes = 1, 0, 0
end
forget()

function proto.init()
  forget()
end

-- Drops the oldest request kept, and its index entry where that still names
-- it.
local function drop_oldest()
  local oldest = kept_order[kept_first]
  kept_order[kept_first] = nil
  kept_first = kept_first + 1
  kept_bytes = kept_bytes - oldest.cost
  local held = kept_by_frame[oldest.frame]
  if held and held[oldest.key] == oldest then
    held[oldest.key] = nil
    if next(held) == nil then
      kept_by_frame[oldest.frame] = nil
    end
  end
end

-- Keeps what the rules read of the request `key` of `frame`: `values`, nil
-- where they read none. A second request of one frame and key leaves it
-- unknown which an answer is to: the one kept is marked `repeated`, and
-- answers none.
local function keep(frame, key, values)
  local held = kept_by_frame[frame]
  if held and held[key] then
    held[key].repeated = true
    return
  end
  local size = values and ENTRY_COST + #values.pdu
  if not size or size > MAX_BYTES then
    return
  end
  while kept_last - kept_first + 1 >= MAX_KEPT or kept_bytes + size > MAX_BYTES do
    drop_oldest()
  end
  local entry = { frame = frame, key = key, cost = size, pdu = values.pdu,
    unframed = values.unframed, application = values.application }
  kept_by_frame[frame] = kept_by_frame[frame] or {}
  kept_by_frame[frame][key] = entry
  kept_last = kept_last + 1
  kept_order[kept_last] = entry
  kept_bytes = kept_bytes + size
end

-- The request kept for the answer of `key` at `offset` of its frame: the one
-- of its key in the frame Wireshark pairs it with. None where Wireshark pairs
-- it with no frame, or with more than one, or that request is not kept or not
-- the only one of its frame and key: no other request stands in for it.
local function kept_for(paired, offset, key)
  local frame
  for _, each in ipairs(paired) do
    if each.offset == offset then
      if frame and frame ~= each.value then
        return nil
      end
      frame = each.value
    end
  end
  local entry = frame and kept_by_frame[frame] and kept_by_frame[frame][key]
  if entry and not entry.repeated then
    return entry
  end
  return nil
end

local LABELS = { error = "Error", warn = "Warning", note = "Note" }

local function clamp(range, offset, length)
  local total = range:len()
  if offset >= total then
    offset, length = 0, 0
  end
  if offset + length > total then
    length = total - offset
  end
  return range:range(offset, length)
end

-- The reference beneath `item`: its text, with the document, and both links.
local function cite(item, range, reference)
  if not reference then
    return
  end
  local text = item:add(fields.reference, range, reference.text)
  text:set_generated()
  text:add(fields.cited, range, reference.document):set_generated()
  if reference.url then
    item:add(fields.url, range, reference.url):set_generated()
  end
  if reference.explorer then
    -- The link may go elsewhere than the reference, to where the AVP or the
    -- command is defined: the label says where, the value stays the URL.
    local link
    if reference.explorer_place then
      link = item:add(fields.explorer, range, reference.explorer,
        string.format("Explorer: %s: %s", reference.explorer_place,
          reference.explorer))
    else
      link = item:add(fields.explorer, range, reference.explorer)
    end
    link:set_generated()
  end
end

local function describe(candidate)
  return string.format("%s (%s) in %s section %s", candidate.name,
    candidate.abbreviation, candidate.document, candidate.section)
end

local function counted(count, word)
  return string.format("%d %s%s", count, word, count == 1 and "" or "s")
end

-- "1 error, 0 warnings, 2 notes".
local function tally(errors, warnings, notes)
  return counted(errors, "error") .. ", " .. counted(warnings, "warning") .. ", "
    .. counted(notes, "note")
end

-- The fields of a finding's line, rule and path: the chosen reading's, and
-- another reading's, which a display filter tells apart.
local CHOSEN = { finding = fields.finding, rule = fields.rule, path = fields.path }
local OTHER = {
  finding = fields.other_finding, rule = fields.other_rule, path = fields.other_path,
}

-- A finding's line beneath `parent`, on the octets it is about, with its
-- rule, path, element, request and reference, in the fields `as` names.
local function show(parent, range, each, request, as)
  local at = clamp(range, each.offset, each.length)
  -- The line alone, without the field's name before it.
  local line = LABELS[each.severity] .. ": " .. each.line
  local item = parent:add(as.finding, at, line, line)
  item:add(as.rule, at, each.rule)
  item:add(as.path, at, each.path):set_generated()
  if each.element then
    -- The element another document defines, and where it was read.
    item:add(fields.element, at, each.element):set_generated()
  end
  if each.request and request then
    item:add(fields.request_frame, at, request.frame):set_generated()
  end
  cite(item, at, each.reference)
  return item
end

function proto.dissector(tvb, pinfo, tree)
  local pdus = { diameter() }
  if #pdus == 0 then
    return
  end
  local prefs = {
    pin = proto.prefs.pin,
    wildcard_notes = proto.prefs.wildcard_notes,
    explorer = proto.prefs.explorer_url,
  }
  local paired = { answer_to() }
  -- How many requests of one key the frame holds: of several, none is kept.
  local times = {}
  for _, info in ipairs(pdus) do
    local bytes = info.range:bytes():raw()
    if #bytes >= 20 and bytes:byte(5) >= 128 then
      local key = bytes:sub(6, 20)
      times[key] = (times[key] or 0) + 1
    end
  end
  local total_errors = 0
  for _, info in ipairs(pdus) do
    local range = info.range
    local bytes = range:bytes():raw()
    -- The command code, the application and the Hop-by-Hop and End-to-End
    -- identifiers, which a request and its answer share.
    local key = bytes:sub(6, 20)
    local request
    if #bytes >= 20 and range:range(4, 1):uint() >= 128 then
      if not pinfo.visited and times[key] == 1 then
        keep(pinfo.number, key, core.request_values(RULES, bytes))
      end
    elseif #bytes >= 20 then
      request = kept_for(paired, info.offset, key)
    end
    local result = core.validate(RULES, bytes, prefs,
      request and core.request_read(RULES, request.pdu, request.unframed,
        request.application))
    if not result.asked then
      -- Kept for another application's answers, whose rules this one is not
      -- held to: the rules on the request went unchecked.
      request = nil
    end
    local subtree = tree:add(proto, range)
    local counts = { error = 0, warn = 0, note = 0 }
    for _, each in ipairs(result.findings) do
      counts[each.severity] = counts[each.severity] + 1
    end
    total_errors = total_errors + counts.error
    local candidate = result.command
    local said = tally(counts.error, counts.warn, counts.note)
    if candidate then
      subtree:append_text(": " .. candidate.abbreviation .. ", " .. said)
      local command = subtree:add(fields.command, clamp(range, 5, 3), describe(candidate))
      cite(command, clamp(range, 5, 3), result.reference)
      subtree:add(fields.document, clamp(range, 5, 3), candidate.document)
      subtree:add(fields.section, clamp(range, 5, 3), candidate.section)
    else
      subtree:append_text(": " .. said)
    end
    if result.where then
      subtree:add(fields.form, clamp(range, 0, 0), result.where)
    end
    if request then
      subtree:add(fields.request_frame, clamp(range, 0, 0), request.frame)
        :set_generated()
    elseif result.request_unchecked and result.request_unchecked > 0 then
      subtree:add(fields.request_missing, clamp(range, 0, 0), result.request_unchecked)
        :set_generated()
    end
    if result.untyped_unchecked and result.untyped_unchecked > 0 then
      subtree:add(fields.untyped, clamp(range, 0, 0), result.untyped_unchecked)
        :set_generated()
    end
    -- What the core left unchecked, by reason.
    if result.unchecked_total and result.unchecked_total > 0 then
      local item = subtree:add(fields.unchecked, clamp(range, 0, 0),
        result.unchecked_total)
      item:set_generated()
      for _, reason in ipairs(core.REASON_ORDER or {}) do
        local count = result.unchecked[reason]
        if count and count > 0 then
          item:add(fields.unchecked_reason, clamp(range, 0, 0),
            string.format("%s: %d", reason, count)):set_generated()
        end
      end
    end
    subtree:add(fields.errors, clamp(range, 0, 0), counts.error)
    subtree:add(fields.warnings, clamp(range, 0, 0), counts.warn)
    subtree:add(fields.notes, clamp(range, 0, 0), counts.note)
    for _, each in ipairs(result.findings) do
      local item = show(subtree, range, each, request, CHOSEN)
      item:add_proto_expert_info(
        each.interpreted and experts.interpreted
          or each.preferred and experts.preferred
          or experts[each.severity], each.full)
    end
    -- What another print of the command, which the message fits as well, reads
    -- in it besides: told, not counted.
    for _, reading in ipairs(result.other_readings) do
      local as = describe(reading.candidate)
      if reading.form == "answer-message" then
        as = as .. ", " .. reading.where
      end
      local text = string.format("Also read as %s: %s", as,
        counted(#reading.findings, "note"))
      local head = subtree:add(fields.other_reading, clamp(range, 0, 0), as, text)
      cite(head, clamp(range, 0, 0), reading.reference)
      for _, each in ipairs(reading.findings) do
        local item = show(head, range, each, request, OTHER)
        item:add_proto_expert_info(experts.other,
          each.full .. " (read as " .. as .. ")")
      end
    end
    if result.more_readings > 0 then
      subtree:add(fields.other_more, clamp(range, 0, 0), result.more_readings,
        counted(result.more_readings, "more reading") .. " not shown")
    end
    for _, other in ipairs(result.others) do
      subtree:add(fields.candidate, clamp(range, 0, 0),
        describe(other.candidate) .. ": "
          .. tally(other.errors, other.warnings, other.notes))
    end
    subtree:add(fields.corpus, clamp(range, 0, 0), RULES.corpus)
  end
  if total_errors > 0 then
    pinfo.cols.info:append(string.format(" [%d spec error%s]", total_errors,
      total_errors == 1 and "" or "s"))
  end
end

register_postdissector(proto)
