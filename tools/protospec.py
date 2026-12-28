#!/usr/bin/env python3
"""Read the definitions of the SkyLight protocol, lay the messages out, and check them.

    protospec.py check DEFINITIONS TABLE          every rule of definitions/README.md, against the stubs' table (20G1443.tsv)
    protospec.py export DEFINITIONS [TABLE]       everything as JSON: layouts, values, vectors, what was seen, every text with its evidence, and
                                                  the stubs' table, which is 20G1443.tsv beside DEFINITIONS by default
    protospec.py verify DEFINITIONS RECORDING...  count again what was seen, in ws-dtrace.txt files, and compare
    protospec.py verify --write DEFINITIONS RECORDING...  the same, and first write the counts to counts/

A message's layout is worked out from the order and the types of its fields, so no definition has an offset or a size. What was
seen in the recordings is in counts/, one file for each, which only this tool writes.
"""
import argparse
import dataclasses
import json
import math
import plistlib
import re
import struct
import sys
import tomllib
import uuid
from pathlib import Path

EXPORT_FORMAT = 6
BUILD = "20G1443"

# The formats of the numbers, for `struct`.
NUMBERS = {"u8": "B", "u16": "H", "u32": "I", "i32": "i", "f32": "f", "u64": "Q", "i64": "q", "f64": "d"}
PORTS = {"port", "memory entry", "semaphore"}
RIGHTS = {17: "MOVE_SEND", 19: "COPY_SEND", 20: "MAKE_SEND"}
SERVED_ON = {"service", "session", "connection"}
KINDS = {"id", "enum", "flags", "number", "struct", "bytes"}
FORMAT_KINDS = {"message", "record", "data", "memory", "sequence"}
SENDERS = {"server", "client", "both"}
# The types of the values in an event's field, by the number in its key: the type's name, and whether it is big-endian. A key
# does not say whether an integer has a sign, so a definition can have `i32` for `u32`. The bytes (`u8`) have no padding.
EVENT_VALUES = {0: ("u64", False), 1: ("u8", False), 4: ("u32", False), 12: ("f32", True)}
# The letters for lengths that vary, in the order in which a message has them.
LETTERS = "nmkj"

EVIDENCE = {"mac", "binary", "run", "inferred", "public"}
# The strongest requirement that each kind of evidence can carry.
SUPPORTS_MUST = {"binary", "run", "public"}
SUPPORTS_MAY = EVIDENCE - {"inferred"}
LEVELS = {"MUST", "MUST NOT", "SHOULD", "SHOULD NOT", "MAY"}
KEYWORD = re.compile(r"\b(MUST|SHALL|SHOULD|REQUIRED|RECOMMENDED|MAY|OPTIONAL)\b")
WHO = {"server", "client"}
NAME_SOURCES = {"public", "binary", "community"}

# Every key a file may have. A key that is not here is a typo, and an error.
ROUTINE_KEYS = {
    "id", "port", "one_way", "one_way_evidence", "status_only", "summary", "summary_evidence",
    "request", "reply", "error", "fact", "rule", "unknown",
}
FIELD_KEYS = {
    "name", "type", "in", "right", "list", "times", "size_of", "count_of", "max", "meaning", "unknown", "ignored", "evidence",
    "note", "hex", "counted",
}
STRUCT_KEYS = {"name", "type", "times", "meaning", "unknown", "evidence", "hex"}
TYPE_KEYS = {
    "kind", "wire", "field", "hex", "counted", "apple", "summary", "evidence", "value", "other_values", "other_values_evidence", "life",
    "fact", "rule", "unknown",
}
VALUE_KEYS = {"value", "bit", "name", "apple", "meaning", "unknown", "evidence"}
ERROR_KEYS = {"code", "when", "evidence", "recorded"}
FACT_KEYS = {"text", "evidence", "holds"}
HOLDS_KEYS = {"in", "when", "then", "count"}
RULE_KEYS = {"id", "who", "level", "text", "why", "evidence"}
UNKNOWN_KEYS = {"text"}
FORMAT_KEYS = {
    "kind", "sent_by", "summary", "summary_evidence", "panel", "part", "from", "size", "size_chosen", "mapped", "access", "evidence", "examples",
    "fact", "rule", "unknown",
}
PANEL_KEYS = {"title", "summary", "closed", "field"}
FORMAT_FIELD_KEYS = {
    "name", "type", "list", "times", "size_of", "meaning", "unknown", "evidence", "note", "hex",
    "at", "key", "bits", "repeats", "big_endian", "events", "seen", "value",
}
PART_KEYS = {"title", "repeats", "step"}
STEP_KEYS = {"routine", "title", "only", "text", "evidence"}
LIFE_KEYS = {"made_by", "ends_with", "after", "evidence"}
APPLE_KEYS = {"name", "source", "where"}
VECTOR_KEYS = {
    "name", "title", "from", "recording", "evidence", "status", "cut", "no_reply", "request", "request_memory", "reply",
    "reply_memory",
}
COUNT_KEYS = {"samples", "sizes", "reply_sizes", "refused", "request", "reply"}
SEEN_KEYS = {"values", "distinct", "not_saved"}
RECORDING_KEYS = {"files", "recorded", "about"}
# The keys whose text a reader sees.
PROSE_KEYS = {
    "summary", "meaning", "unknown", "ignored", "note", "when", "text", "why", "made_by", "ends_with", "after",
    "other_values", "title", "events", "seen", "only",
}


class DefinitionError(Exception):
    """A definition that cannot be read or laid out at all."""


# --- Loading ---------------------------------------------------------------------------------------------------------


@dataclasses.dataclass
class Definitions:
    types: dict
    routines: dict
    formats: dict
    vectors: dict
    recordings: dict
    # What was seen: by recording, then by routine.
    counts: dict
    # The folder a routine is in, which is its subject.
    subjects: dict

    def counted(self, routine):
        """What each recording has of a routine, in the order of recordings.toml, also when that is nothing."""
        return {group: self.counts[group][routine] for group in self.recordings if routine in self.counts.get(group, {})}

    def samples(self, routine):
        """How many requests each recording has, without those that have none."""
        return {group: found["samples"] for group, found in self.counted(routine).items() if found["samples"]}

    def answered(self, routine, way="reply"):
        """The samples less those that were refused, which have no reply to look at."""
        found = self.counted(routine)
        return {
            group: number - (sum(found[group].get("refused", {}).values()) if way == "reply" else 0)
            for group, number in self.samples(routine).items()
        }

    def refused(self, routine, code):
        """How many requests got this status, by recording."""
        found = {group: each.get("refused", {}).get(str(code), 0) for group, each in self.counted(routine).items()}
        return {group: number for group, number in found.items() if number}

    def seen(self, routine, way, name):
        """The values of a field, by recording: `{"values": [[value, count], ...]}` or, if they are many, `{"distinct": n}`."""
        return {group: each[way][name] for group, each in self.counted(routine).items() if name in each.get(way, {})}

    def sizes(self, routine, way="request"):
        """The sizes of the recorded requests or replies, if they can vary."""
        key = "sizes" if way == "request" else "reply_sizes"
        return sorted({size for each in self.counted(routine).values() for size in each.get(key, [])})

    def is_counted(self, field):
        """Whether the values of a field are worth writing down, and may be. A text could name a person or a file, so it is
        written only where a definition says so."""
        if field.get("in") == "port" or "size_of" in field or "length_of" in field:
            return False
        kind = self.types.get(field.get("type"), {})
        plain = field.get("type") not in ("str", "bytes") and kind.get("kind") not in ("bytes", "struct")
        return field.get("counted", kind.get("counted", plain))


def read_toml(path):
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise DefinitionError(f"{path}: {error}") from error


def with_strings(fields, way):
    """The fields as they are on the wire: an inline string is an offset word, a length and then its bytes."""
    result = []
    for field in fields:
        if field.get("type") == "str" and "name" in field and "in" not in field:
            name = field["name"]
            ignored = "The string's offset word. " + ("The server does not read it." if way == "request" else "It is not initialized.")
            length = f"Length of `{name}` with its NUL, at most {field.get('max')}."
            result.append({"name": f"{name}_offset", "type": "u32", "ignored": ignored, "evidence": "binary"})
            result.append({"name": f"{name}_length", "type": "u32", "length_of": name, "meaning": length, "evidence": "binary"})
            if "max" in field:
                result[-1]["max"] = field["max"]
        result.append(field)
    return result


def with_event_fields(name, definition, folder):
    """The definition, in which a field that only has the `key` of an event's field gets its name and type from Event.toml."""
    keyed = [field for panel in definition.get("panel", []) for field in panel.get("field", []) if "key" in field and "type" not in field]
    if keyed and name != "Event":
        event = read_toml(folder / "formats" / "Event.toml")
        known = {field["key"]: field for panel in event["panel"] for field in panel["field"] if "key" in field}
        for field in keyed:
            if field["key"] not in known:
                raise DefinitionError(f"formats/{name}: Event.toml has no field {field['key']}, so it needs a `name` and a `type` here")
            for key in ("name", "type", "times", "list", "big_endian", "hex"):
                if key in known[field["key"]]:
                    field.setdefault(key, known[field["key"]][key])
    return definition


def load(folder):
    folder = Path(folder)
    if not (folder / "routines").is_dir():
        raise DefinitionError(f"{folder}: no folder `routines` in it")

    def by_name(sub):
        return {path.stem: path for path in sorted((folder / sub).rglob("*.toml"))}

    routines = by_name("routines")
    definitions = {name: read_toml(path) for name, path in routines.items()}
    for definition in definitions.values():
        definition |= {way: with_strings(definition[way], way) for way in ("request", "reply") if way in definition}
    return Definitions(
        types={name: read_toml(path) for name, path in by_name("types").items()},
        routines=definitions,
        formats={name: with_event_fields(name, read_toml(path), folder) for name, path in by_name("formats").items()},
        vectors={name: read_toml(path).get("vector", []) for name, path in by_name("vectors").items()},
        recordings=read_toml(folder / "recordings.toml"),
        counts={path.stem: read_toml(path) for path in sorted((folder / "counts").glob("*.toml"))},
        subjects={name: path.parent.name for name, path in routines.items()},
    )


def load_table(path):
    """The rows of the stubs' message table, by routine name."""
    text = Path(path).read_text(encoding="utf-8")
    lines = [line.split("\t") for line in text.splitlines() if not line.startswith("# ")]
    rows = [dict(zip(lines[0], line)) for line in lines[1:]]
    return {row["routine"]: row for row in rows}


# --- Text ------------------------------------------------------------------------------------------------------------

TOKEN = re.compile(r"`(?P<code>[^`]+)`|\[(?P<label>[^\]`]+)\]\((?P<target>[^)]*)\)|\[(?P<name>[A-Z]\w*)\]")
TOPIC = re.compile(r"(flow|format|note):[a-z][a-z-]*")


def tokens(text):
    """The pieces of a text: ("text", s), ("code", s), ("link", label, target) and ("name", a type or routine)."""
    at = 0
    for match in TOKEN.finditer(text):
        if match.start() > at:
            yield "text", text[at : match.start()]
        if match["code"]:
            yield "code", match["code"]
        elif match["name"]:
            yield "name", match["name"]
        else:
            yield "link", match["label"], match["target"]
        at = match.end()
    if at < len(text):
        yield "text", text[at:]


def prose(value, key=None):
    """Every text in a definition that a reader sees."""
    if isinstance(value, dict):
        for name, inner in value.items():
            yield from prose(inner, name)
    elif isinstance(value, list):
        for inner in value:
            yield from prose(inner, key)
    elif isinstance(value, str) and key in PROSE_KEYS:
        yield value


# --- Types on the wire ---

WIRE = re.compile(r"(\w+)(?:\[(\d+)\])?")


def members(name, types):
    """What a type is on the wire: a list of (name, type), or the kind of number it is and how many of them."""
    if name in NUMBERS:
        return name, 1
    known = types.get(name)
    if known is None or known.get("kind") == "bytes":
        raise DefinitionError(f"no type {name!r}, or not one that fits in the message")
    if known.get("kind") == "struct":
        return known.get("field", [])
    match = WIRE.fullmatch(known["wire"])
    if not match or match[1] not in NUMBERS:
        raise DefinitionError(f"no wire type {known['wire']!r}")
    return match[1], int(match[2] or 1)


def size_of(name, types, times=1):
    """How many bytes a value takes, without padding after it."""
    inside = members(name, types)
    if isinstance(inside, tuple):
        return struct.calcsize("<" + NUMBERS[inside[0]]) * inside[1] * times
    return times * sum(padded(size_of(field["type"], types, field.get("times", 1))) for field in inside)


def padded(size):
    return size + -size % 4


def on_wire(name, types):
    """A type in words, for a reader: `u32`, `f64[4]`, or the size of a structure of several kinds of numbers."""
    inside = members(name, types)
    if isinstance(inside, tuple):
        return inside[0] + (f"[{inside[1]}]" if inside[1] > 1 else "")
    numbers = {re.sub(r"\[.*", "", on_wire(field["type"], types)) for field in inside}
    if len(numbers) == 1 and (number := numbers.pop()) in NUMBERS:
        return f"{number}[{size_of(name, types) // struct.calcsize('<' + NUMBERS[number])}]"
    return f"{size_of(name, types)} bytes"


def read_value(name, types, data, times=1):
    """The value that `data` starts with: a number, a list for an array or a structure, or a UUID as text."""
    if times > 1:
        each = size_of(name, types)
        return [read_value(name, types, data[at * each :]) for at in range(times)]
    inside = members(name, types)
    if isinstance(inside, tuple):
        kind, count = inside
        if (kind, count) == ("u8", 16):
            return str(uuid.UUID(bytes=bytes(data[:16]))).upper()
        values = [short(kind, value) for value in struct.unpack_from(f"<{count}{NUMBERS[kind]}", data)]
        return values if count > 1 else values[0]
    values = []
    for field in inside:
        values.append(read_value(field["type"], types, data, field.get("times", 1)))
        data = data[padded(size_of(field["type"], types, field.get("times", 1))) :]
    return values


LARGEST_F32 = struct.unpack("<f", b"\xff\xff\x7f\x7f")[0]


def short(kind, value):
    """An `f32` as the shortest number that stands for it: 0.44, and not 0.4399999976158142."""
    if kind != "f32" or not math.isfinite(value) or abs(value) == LARGEST_F32:
        return value
    return next(each for digits in range(3, 10) if struct.pack("<f", each := float(f"{value:.{digits}g}")) == struct.pack("<f", value))


def is_bytes(field, types):
    """Whether a field is bytes that this tool does not read, such as a property list."""
    return field.get("type") == "bytes" or types.get(field.get("type"), {}).get("kind") == "bytes"


# --- Layout ----------------------------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Part:
    """One piece of a message: a field, or one of the pieces that every message has."""

    name: str
    # header, descriptors (their number), memory, port, ndr, status, number (also a structure), text, bytes, list or padding
    role: str
    # The offset is `at`, and more if fields of variable length come before: for each, the name of the field with its count,
    # and how many bytes each one adds. A text is padded to 4 bytes, so its count is rounded up.
    at: int | None
    after: tuple = ()
    # `None` if it varies.
    size: int | None = None
    field: dict | None = None

    def offset(self):
        """The offset as a reader sees it, such as `36 + 4n`. After something whose length is not in a field there is none."""
        if self.at is None:
            return "…"
        terms = [f"{each if each > 1 else ''}{letter}" for (_, each, _), letter in zip(self.after, LETTERS)]
        return " + ".join([str(self.at), *terms])


@dataclasses.dataclass(frozen=True)
class Layout:
    parts: tuple
    # The size of the message. The two differ if it varies.
    least: int
    most: int

    def fields(self):
        return [part for part in self.parts if part.field is not None and part.role != "padding"]


def label(field, at):
    """The name of a field, which is that of its place if it has none: its offset, or the key of an event's field."""
    return field.get("name") or f"unknown_{at}"


def layout(definitions, routine, way):
    """The parts of a request or a reply, or `None` for a reply that is not sent."""
    definition = definitions.routines[routine]
    if way == "reply" and definition.get("one_way"):
        return None
    fields = definition.get(way, [])
    parts = [Part("header", "header", 0, size=24)]
    if way == "request" and not fields:
        return Layout(tuple(parts), 24, 24)

    descriptors = [field for field in fields if "in" in field]
    body = fields[len(descriptors) :]
    if fields[: len(descriptors)] != descriptors:
        raise DefinitionError(f"{way}: a field that is `in` something comes after one that is not")
    at = 24
    if descriptors:
        parts.append(Part("count", "descriptors", at, size=4))
        at += 4
        for field in descriptors:
            size = {"memory": 16, "port": 12}.get(field["in"])
            if size is None:
                raise DefinitionError(f"{way}: a field cannot be `in` {field['in']!r}")
            parts.append(Part(label(field, at), field["in"], at, size=size, field=field))
            at += size
    if body or way == "reply" and not descriptors:
        parts.append(Part("NDR", "ndr", at, size=8))
        at += 8
    if way == "reply" and not descriptors:
        parts.append(Part("status", "status", at, size=4))
        at += 4

    types = definitions.types
    counts = {field[key]: field for field in body for key in ("length_of", "count_of", "size_of") if key in field}
    after = ()
    most = 0
    for field in body:
        name = label(field, at)
        role = "text" if field.get("type") == "str" else "bytes" if is_bytes(field, types) else "list" if field.get("list") else None
        if role:
            count = counts.get(field.get("name"))
            if count is None or "max" not in count or count not in body[: body.index(field)]:
                raise DefinitionError(f"{way}: `{name}` needs a field with its count before it, and that a `max`")
            each = size_of(field["type"], types) if role == "list" else 1
            parts.append(Part(name, role, at, after, None, field))
            after += ((label(count, 0), each, role != "list"),)
            most += each * count["max"]
            continue
        size = size_of(field.get("type"), types, field.get("times", 1))
        parts.append(Part(name, "number", at, after, size, field))
        if size % 4:
            parts.append(Part("padding", "padding", at + size, after, 4 - size % 4, field))
        at += padded(size)
    return Layout(tuple(parts), at, at + most)


# --- Formats ---


def words(name):
    """The name of a format for a reader: `EventStream` is "Event stream"."""
    return re.sub(r"(?<=[a-z])[A-Z]", lambda match: " " + match[0].lower(), name)


def topic(name):
    """How a text links to a format: `EventStream` is `format:event-stream`."""
    return "format:" + words(name).lower().replace(" ", "-")


def panel_layout(definitions, panel, size=None):
    """The parts of a panel. A field is at its place in the order, or at its `at`, with a gap before it. An event's field has
    its key in place of an offset, and a piece of a word its first bit. `size` is that of a page, which can end with a gap."""
    parts, at, least = [], 0, 0

    def gap(until):
        if at is not None and until > at:
            parts.append(Part("not_decoded", "gap", at, size=until - at))

    for field in panel.get("field", []):
        types, times = definitions.types, field.get("times", 1)
        name = label(field, field.get("key", at))
        if "bits" in field:
            first, last = field["bits"]
            parts.append(Part(name, "bits", first, size=last - first + 1, field=field))
            continue
        is_open = field.get("list") or "repeats" in field or is_bytes(field, types)
        length = None if is_open else size_of(field.get("type"), types, times)
        if "key" in field:
            parts.append(Part(name, "key", field["key"], size=length, field=field))
            continue
        if "at" in field:
            if at is None or field["at"] < at:
                raise DefinitionError(f"`{name}` starts before the field in front of it ends")
            gap(field["at"])
            at = field["at"]
        role = "repeat" if "repeats" in field else "list" if field.get("list") else "bytes" if is_open else "number"
        parts.append(Part(name, role, at, size=length, field=field))
        least += length or 0
        at = None if is_open or at is None else at + length
    if size is not None:
        if at is not None and at > size:
            raise DefinitionError(f"the fields end at {at}, and there are {size} bytes")
        gap(size)
        least = size
    return Layout(tuple(parts), least, least if at is not None else None)


def panel_of(definitions, name, title=None):
    """A panel of a format, by its title. Without one it is the first."""
    panels = definitions.formats[name].get("panel", [])
    found = [panel for panel in panels if title in (None, panel["title"])]
    if not found:
        raise DefinitionError(f"{name} has no panel {title!r}")
    return found[0]


def event_fields(definitions):
    """The fields of an event that have a definition, by their number."""
    return {field["key"]: field for panel in definitions.formats["Event"]["panel"] for field in panel["field"] if "key" in field}


def read_format(definitions, name, data):
    """Take one example of a format apart. Every byte is in one of the pieces."""
    pieces = {"Region": read_region, "Event": read_event, "EventStream": read_stream}.get(name, read_panel)(definitions, name, data)
    if b"".join(piece.data for piece in pieces) != data:
        raise DefinitionError(f"the definition of {name} does not cover all of its {len(data)} bytes")
    return pieces


def read_panel(definitions, name, data):
    """A format with one panel, whose last field can take all that is left."""
    pieces = []
    for part in panel_layout(definitions, panel_of(definitions, name)).parts:
        raw = data[part.at :] if part.size is None else data[part.at : part.at + part.size]
        if len(raw) < (part.size or 0):
            raise DefinitionError(f"it ends before `{part.name}` does")
        value = None
        if part.role == "number":
            kind = part.field["type"]
            value = struct.unpack(">I", raw)[0] if part.field.get("big_endian") else read_value(kind, definitions.types, raw, part.field.get("times", 1))
        pieces.append(Piece(part, raw, value))
    return pieces


def read_region(definitions, name, data):
    """Each word, under the name that it has in the two panels of the definition."""
    if region_text(data) is None or not data:
        raise DefinitionError("this is no region")
    fields = {part.name: part for panel in definitions.formats[name]["panel"] for part in panel_layout(definitions, panel).fields()}
    names, left = ["start"], 0
    values = struct.unpack(f"<{len(data) // 4}i", data)
    for at in range(1, len(values) - 1):
        if names[-1] in ("start", "y"):
            names.append("count")
            left = values[at] - 2
        elif left:
            names.append("x")
            left -= 1
        else:
            names.append("y")
    pieces = []
    for at, (each, value) in enumerate(zip([*names, "end"], values)):
        if each not in fields:
            raise DefinitionError(f"no field `{each}`")
        pieces.append(Piece(dataclasses.replace(fields[each], at=4 * at, size=4, role="number"), data[4 * at : 4 * at + 4], value))
    return pieces


def read_event(definitions, name, data):
    """The format word, and then each field with its key in front. A field without a definition is named after its number."""
    first = panel_layout(definitions, panel_of(definitions, name)).parts[0]
    pieces, at, known = [Piece(first, data[:4], struct.unpack(">I", data[:4])[0])], 4, event_fields(definitions)
    while at < len(data):
        key = word(data, at)
        number, kind, count = key & 0xFFF, key >> 12 & 15, key >> 16
        if kind not in EVENT_VALUES:
            raise DefinitionError(f"field {number} has values of type {kind}")
        wire, is_big = EVENT_VALUES[kind]
        end = at + 4 + struct.calcsize(NUMBERS[wire]) * count
        if end > len(data):
            raise DefinitionError(f"the event ends before its field {number} does")
        field = known.get(number)
        if field:
            declared, times = ("u8", count) if is_bytes(field, definitions.types) else members(field["type"], definitions.types)
            times = count if field.get("list") else times * field.get("times", 1)
            if (declared, wire) == ("i32", "u32"):
                wire = declared
            if (declared, times, field.get("big_endian", False)) != (wire, count, is_big):
                raise DefinitionError(f"field {number} has {count} {wire}, and its definition says {times} {declared}")
        part = Part(label(field, number) if field else f"field_{number}", "key", number, size=end - at, field=field)
        if wire == "u8":
            value = data[at + 4 : end].hex()
        else:
            values = [short(wire, value) for value in struct.unpack(f"{'>' if is_big else '<'}{count}{NUMBERS[wire]}", data[at + 4 : end])]
            value = values[0] if count == 1 else values
        pieces.append(Piece(part, data[at:end], value))
        at = end
    return pieces


def records(definitions, data):
    """The records of an event stream: the pieces in front of each, and what is in it."""
    head = [part for part in panel_layout(definitions, panel_of(definitions, "EventStream")).parts if part.size]
    at = 0
    while at < len(data):
        if len(data) - at < 8 or len(data) - at - 8 < word(data, at + 4):
            raise DefinitionError("the stream ends in the middle of a record")
        pieces = [Piece(part, data[at + part.at : at + part.at + part.size], word(data, at + part.at)) for part in head]
        end = at + 8 + pieces[1].value
        yield pieces, data[at + 8 : end]
        at = end


# What each kind of record holds, by the number in front of it.
RECORDS = {0: "Event", 1: "Notification"}


def read_stream(definitions, name, data):
    pieces = []
    for head, body in records(definitions, data):
        if head[0].value not in RECORDS:
            raise DefinitionError(f"no kind of record {head[0].value}")
        pieces += head + read_format(definitions, RECORDS[head[0].value], body)
    return pieces


def format_examples(definitions, name):
    """Each example of a format: its vector and its bytes. They are in the memory of a routine's message, or a message of its own."""
    for vector in definitions.vectors.get(name, []):
        yield vector, bytes.fromhex(vector["message"])
    for reference in definitions.formats[name].get("examples", []):
        routine, _, called = reference.partition(".")
        found = [vector for vector in definitions.vectors.get(routine, []) if vector["name"] == called]
        memory = [bytes.fromhex(text) for vector in found for way in ("request_memory", "reply_memory") for text in vector.get(way, [])]
        if len(memory) != 1:
            raise DefinitionError(f"`{reference}` is no vector with one piece of memory")
        if name in RECORDS.values():
            memory = [body for head, body in records(definitions, memory[0]) if RECORDS.get(head[0].value) == name]
        for data in memory:
            yield found[0], data


# --- Decoding --------------------------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Piece:
    """A part of one message: its bytes, and what they say. `value` is `None` where that is nothing one can compare."""

    part: Part
    data: bytes
    value: object = None


def region_text(data):
    """A region in words if it has at most three rectangles, and otherwise their number. `None` for what is no region."""
    if not data:
        return "no bytes"
    if len(data) % 4 or len(data) < 12:
        return None
    first, *words, last = struct.unpack(f"<{len(data) // 4}i", data)
    if first != -(2**31) or last != 2**31 - 1:
        return None
    rectangles, top, edges, at = [], None, [], 0
    while at < len(words):
        count = words[at]
        if count < 2 or count % 2 or at + count - 1 > len(words):
            return None
        band = words[at + 1 : at + count - 1]
        at += count - 1
        if at == len(words):
            return region_words(rectangles) if not band else None
        bottom = words[at]
        rectangles += [(left, top, right, bottom) for left, right in zip(band[::2], band[1::2])] if band else []
        if top is None and band:
            return None
        edges, top, at = band, bottom, at + 1
    return None


def region_words(rectangles):
    if not rectangles:
        return "empty"
    if len(rectangles) > 3:
        return f"{len(rectangles)} rectangles"
    return " and ".join(f"{right - left}×{bottom - top} at ({left}, {top})" for left, top, right, bottom in rectangles)


def memory_value(definitions, field, data):
    """What out-of-line memory holds, if it is short enough to say it."""
    kind = field["type"]
    if field.get("list"):
        each = size_of(kind, definitions.types)
        return [read_value(kind, definitions.types, data[at:]) for at in range(0, len(data) - each + 1, each)]
    if kind == "Region":
        return region_text(data)
    if kind == "PropertyList" and data:
        value = plistlib.loads(data)
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, str):
            return f'"{value}"'
    return None


def place(part, values):
    """Where a part is in a message whose fields before it have these values."""
    return part.at + sum(each * (padded(values[name]) if is_padded else values[name]) for name, each, is_padded in part.after)


def decode(definitions, message, data, memory=()):
    """Take one message apart. `memory` has the bytes of its out-of-line regions in order, `None` for one not saved."""
    memory = iter(memory)
    pieces, values = [], {}
    for part in message.parts:
        at = place(part, values)
        field = part.field
        if part.role == "text":
            length = values[next(f["name"] for f in fields_of(message) if f.get("length_of") == part.name)]
            raw = data[at : at + (length + 3) // 4 * 4]
            value = raw.split(b"\0")[0].decode("utf-8", "replace")
        elif part.role == "bytes":
            length = values[next(label(f, 0) for f in fields_of(message) if f.get("size_of") == part.name)]
            raw = data[at : at + padded(length)]
            value = region_text(raw[:length]) if field["type"] == "Region" else None
        elif part.role == "list":
            count = values[next(f["name"] for f in fields_of(message) if f.get("count_of") == part.name)]
            each = size_of(field["type"], definitions.types)
            raw = data[at : at + count * each]
            if len(raw) == count * each:
                value = [read_value(field["type"], definitions.types, raw[start:]) for start in range(0, len(raw), each)]
            else:
                value = None
        else:
            raw, value = data[at : at + part.size], None
        if len(raw) < (part.size or 0):
            raise DefinitionError(f"the message ends before `{part.name}` does, at {at}")
        if part.role == "number":
            value = read_value(field["type"], definitions.types, raw, field.get("times", 1))
        elif part.role == "status":
            (value,) = struct.unpack("<i", raw)
        elif part.role == "memory":
            region = next(memory, None)
            value = memory_value(definitions, field, region) if region is not None else None
        values[part.name] = value
        pieces.append(Piece(part, raw, value))
    end = place(pieces[-1].part, values)
    if end + len(pieces[-1].data) != len(data):
        raise DefinitionError(f"the fields end at {end + len(pieces[-1].data)}, the message at {len(data)}")
    return pieces


def ports_of(definition):
    """The ports that serve a routine: one, or for a few routines a list."""
    ports = definition.get("port", [])
    return [ports] if isinstance(ports, str) else ports


def fields_of(message):
    return [part.field for part in message.parts if part.field is not None]


def way_of(definitions, routine, name):
    """Where a field of this name is: ("request" or "reply", name). `reply.` before it means the reply's of two."""
    way, _, rest = name.rpartition(".")
    for each in (way,) if way else ("request", "reply"):
        try:
            message = layout(definitions, routine, each)
        except DefinitionError:
            return None
        if message and any(part.name == rest for part in message.fields()):
            return each, rest
    return None


def is_hex(definitions, field):
    return field.get("hex", definitions.types.get(field.get("type"), {}).get("hex", False))


def show(value, in_hex=False):
    """A value as the book and the messages of this tool write it. A number near the end of its range is easier in hex."""
    if isinstance(value, int) and (in_hex and value or value >= 2**31):
        return f"{value:#x}"
    if isinstance(value, float):
        return {math.inf: "infinity", LARGEST_F32: "the largest f32"}.get(value) or repr(value).removesuffix(".0")
    if isinstance(value, list):
        nested = any(isinstance(one, list) for one in value)
        return ", ".join(f"({show(one, in_hex)})" if nested and isinstance(one, list) else show(one, in_hex) for one in value) or "none"
    return "empty" if value == "" else str(value)


def word(data, at):
    return struct.unpack_from("<I", data, at)[0]


def neutral(data):
    """A message without what is only good in the process that sent it: the names of ports and the addresses are 0."""
    data = bytearray(data)
    data[8:16] = bytes(8)
    if word(data, 0) & 0x80000000:
        at = 28
        for _ in range(word(data, 24)):
            is_port = data[at + 11] == 0
            data[at : at + (4 if is_port else 8)] = bytes(4 if is_port else 8)
            at += 12 if is_port else 16
    return bytes(data)


def unnamed(data):
    """The same for a message of the server, whose header can name a voucher port too."""
    data = neutral(data)
    return data[:16] + bytes(4) + data[20:]


@dataclasses.dataclass(frozen=True)
class Vector:
    """A vector whose bytes were read: `request` and `reply` are pieces, and `reply` is `None` if there is none. The memory of
    a vector that is `cut` has only the first bytes."""

    definition: dict
    request: list
    memory: list
    reply: list | None
    reply_memory: list


def read_vector(definitions, routine, vector):
    def read(way):
        memory = [bytes.fromhex(text) for text in vector.get(f"{way}_memory", [])]
        if way not in vector:
            return None, memory
        shown = [None] * len(memory) if vector.get("cut") else memory
        return decode(definitions, layout(definitions, routine, way), bytes.fromhex(vector[way]), shown), memory

    request, memory = read("request")
    reply, reply_memory = read("reply")
    return Vector(vector, request, memory, reply, reply_memory)


# --- Checks ----------------------------------------------------------------------------------------------------------


class Checker:
    def __init__(self, definitions, table):
        self.definitions, self.table, self.problems = definitions, table, []

    def bad(self, where, text):
        self.problems.append(f"{where}: {text}")

    def keys(self, where, value, allowed, needed=()):
        for key in sorted(set(value) - allowed):
            self.bad(where, f"unknown key `{key}`")
        for key in needed:
            if key not in value:
                self.bad(where, f"no `{key}`")

    def evidence(self, where, value, key="evidence"):
        if value.get(key) not in EVIDENCE:
            self.bad(where, f"no evidence, or not one of {', '.join(sorted(EVIDENCE))}: `{key} = {value.get(key)!r}`")

    def run(self):
        definitions = self.definitions
        for name, recording in definitions.recordings.items():
            self.keys(f"recordings/{name}", recording, RECORDING_KEYS, ("files", "recorded", "about"))
        for name in sorted(set(definitions.types) & set(self.table)):
            self.bad(f"types/{name}", "a routine has the same name, so a link to it could be either")
        for name, definition in definitions.types.items():
            self.type(f"types/{name}", definition)
            self.texts(f"types/{name}", definition)
        for name, definition in definitions.routines.items():
            self.routine(f"routines/{name}", name, definition)
            self.texts(f"routines/{name}", definition)
        for name, definition in definitions.formats.items():
            self.format(f"formats/{name}", name, definition)
            self.texts(f"formats/{name}", definition)
        for group, counts in definitions.counts.items():
            self.counts(f"counts/{group}", group, counts)
        for name, vectors in definitions.vectors.items():
            self.vectors(f"vectors/{name}", name, vectors)
            self.texts(f"vectors/{name}", {"vector": vectors})
        return self.problems

    def texts(self, where, definition):
        for text in prose(definition):
            short = text if len(text) < 60 else text[:57] + "..."
            if match := KEYWORD.search(text):
                self.bad(where, f"{match[0]} outside of a rule's `level`: {short!r}")
            if re.search(r"\[(mac|binary|run|inferred|public)\]", text):
                self.bad(where, f"evidence goes in the key `evidence`, not in the text: {short!r}")
            if "../" in text:
                self.bad(where, f"a path out of the definitions: {short!r}")
            if "—" in text:
                self.bad(where, f"a long dash: {short!r}")
            for kind, *rest in tokens(text):
                if kind == "name" and rest[0] not in self.definitions.types and rest[0] not in self.table:
                    self.bad(where, f"[{rest[0]}] is neither a type nor a routine: {short!r}")
                if kind == "link" and not TOPIC.fullmatch(rest[1]):
                    self.bad(where, f"a link goes to a [Name], `flow:` or `format:`, not to {rest[1]!r}: {short!r}")
                if kind == "text" and ("](" in rest[0] or "`" in rest[0]):
                    self.bad(where, f"a link or a piece of code that does not end: {short!r}")

    def facts_and_rules(self, where, definition):
        for fact in definition.get("fact", []):
            self.keys(f"{where} fact", fact, FACT_KEYS, ("text",))
            self.evidence(f"{where} fact {fact.get('text', '')[:40]!r}", fact)
            for holds in fact.get("holds", []):
                self.keys(f"{where} fact holds", holds, HOLDS_KEYS, ("when", "then", "count"))
        for unknown in definition.get("unknown", []):
            self.keys(f"{where} unknown", unknown, UNKNOWN_KEYS, ("text",))
        ids = [rule.get("id") for rule in definition.get("rule", [])]
        for rule in definition.get("rule", []):
            at = f"{where} rule `{rule.get('id')}`"
            self.keys(at, rule, RULE_KEYS, ("id", "who", "level", "text", "why"))
            self.evidence(at, rule)
            level, evidence = rule.get("level"), rule.get("evidence")
            if rule.get("text", "").endswith("."):
                self.bad(at, "its `text` has no period at the end: the page writes it")
            if ids.count(rule.get("id")) > 1:
                self.bad(at, "another rule has the same id")
            if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", str(rule.get("id"))):
                self.bad(at, "an id has lowercase letters, digits and hyphens")
            if rule.get("who") not in WHO:
                self.bad(at, f"a rule is for a server or a client, not for {rule.get('who')!r}")
            if level not in LEVELS:
                self.bad(at, f"no level {level!r}")
            elif level.startswith("MUST") and evidence not in SUPPORTS_MUST:
                self.bad(at, f"a {level} cannot rest on `{evidence}`")
            elif level == "MAY" and evidence not in SUPPORTS_MAY:
                self.bad(at, f"a MAY cannot rest on `{evidence}`")
            elif level.startswith("SHOULD") and evidence == "mac" and "not known" not in rule.get("why", ""):
                self.bad(at, "a SHOULD that rests on `mac` has to say in `why` what is not known")

    def type(self, where, definition):
        self.keys(where, definition, TYPE_KEYS, ("kind", "field" if definition.get("kind") == "struct" else "wire", "summary"))
        self.evidence(where, definition)
        kind = definition.get("kind")
        if kind not in KINDS:
            self.bad(where, f"no kind {kind!r}")
        if kind == "struct":
            self.struct(where, definition)
        elif kind != "bytes":
            match = WIRE.fullmatch(str(definition.get("wire")))
            if not match or match[1] not in NUMBERS:
                self.bad(where, f"no wire type {definition.get('wire')!r}")
        if "apple" in definition:
            self.keys(f"{where} apple", definition["apple"], APPLE_KEYS, ("name", "source", "where"))
            if definition["apple"].get("source") not in NAME_SOURCES:
                self.bad(where, f"Apple's name has no source: {definition['apple'].get('source')!r}")
        key = "bit" if kind == "flags" else "value"
        numbers = [value.get(key) for value in definition.get("value", [])]
        for value in definition.get("value", []):
            at = f"{where} {key} {value.get(key)}"
            self.keys(at, value, VALUE_KEYS, (key,))
            self.evidence(at, value)
            if numbers.count(value.get(key)) > 1:
                self.bad(at, "it is there twice")
            if ("unknown" in value) == ("name" in value or "meaning" in value):
                self.bad(at, "it has either a `name` with a `meaning`, or `unknown`")
        if "other_values" in definition:
            self.evidence(where, definition, "other_values_evidence")
        if "life" in definition:
            self.keys(f"{where} life", definition["life"], LIFE_KEYS, ("made_by",))
            self.evidence(f"{where} life", definition["life"])
        self.facts_and_rules(where, definition)

    def struct(self, where, definition):
        """The fields of a structure. Every one starts at a multiple of 4."""
        if "wire" in definition:
            self.bad(where, "what a structure is on the wire follows from its fields, so it has no `wire`")
        names = [field.get("name") for field in definition.get("field", [])]
        for field in definition.get("field", []):
            at = f"{where} field `{field.get('name')}`"
            self.keys(at, field, STRUCT_KEYS, ("type",))
            if "unknown" not in field or field["unknown"]:
                self.evidence(at, field)
            if "name" in field and names.count(field["name"]) > 1:
                self.bad(at, "it is there twice")
            if "unknown" in field and "meaning" in field or not {"unknown", "meaning", "name"} & set(field):
                self.bad(at, "it needs a `name`, and at most one of `meaning` and `unknown`")
            try:
                size_of(field.get("type"), self.definitions.types)
            except DefinitionError as error:
                self.bad(at, str(error))

    def routine(self, where, name, definition):
        self.keys(where, definition, ROUTINE_KEYS, ("id", "port", "summary"))
        if not set(ports_of(definition)) <= SERVED_ON or not ports_of(definition):
            self.bad(where, f"no port {definition.get('port')!r}")
        if "summary_evidence" in definition:
            self.evidence(where, definition, "summary_evidence")
        samples = self.definitions.samples(name)
        if definition.get("one_way"):
            if definition.get("reply") or definition.get("status_only"):
                self.bad(where, "a one-way routine has no reply")
            is_counted = set(self.definitions.counted(name)) == set(self.definitions.recordings)
            if is_counted and not samples or "one_way_evidence" in definition:
                self.evidence(where, definition, "one_way_evidence")
        elif bool(definition.get("reply")) == bool(definition.get("status_only")):
            self.bad(where, "say what the reply is: `[[reply]]` fields, `status_only = true` or `one_way = true`")

        for error in definition.get("error", []):
            at = f"{where} error {error.get('code')}"
            self.keys(at, error, ERROR_KEYS, ("code", "when"))
            self.evidence(at, error)
        codes = [error.get("code") for error in definition.get("error", [])]
        marked = [error.get("code") for error in definition.get("error", []) if error.get("recorded")]
        for code in sorted(set(codes)):
            if marked.count(code) > 1 or not marked.count(code) and codes.count(code) > 1 and self.definitions.refused(name, code):
                self.bad(where, f"several errors have the code {code}, and one needs `recorded = true`: the one the recordings have")
        self.facts_and_rules(where, definition)

        for fact in definition.get("fact", []):
            for holds in fact.get("holds", []):
                for field in [*holds.get("when", {}), *holds.get("then", {})]:
                    if way_of(self.definitions, name, field) is None:
                        self.bad(where, f"`holds` names `{field}`, which is no field")
                if samples and holds.get("in", next(iter(samples))) not in samples:
                    self.bad(where, f"`holds` is about `{holds['in']}`, which has no samples")

        for way in ("request", "reply"):
            fields = definition.get(way, [])
            names = [field["name"] for field in fields if "name" in field]
            for name_twice in sorted({each for each in names if names.count(each) > 1}):
                self.bad(where, f"{way}: two fields are named `{name_twice}`")
            for index, field in enumerate(fields):
                self.field(f"{where} {way} `{field.get('name', f'number {index + 1}')}`", field, names, fields)
        self.layout(where, name, definition)

    def field(self, where, field, names, fields):
        # The length of a string is made by `with_strings`, and never written.
        self.keys(where, field, FIELD_KEYS | ({"length_of"} if field.get("name") == f"{field.get('length_of')}_length" else set()), ("type",))
        ways = [key for key in ("meaning", "unknown", "ignored") if key in field]
        if len(ways) > 1:
            self.bad(where, "it needs one of `meaning`, `unknown` and `ignored`")
        if not ways and field.get("type") not in self.definitions.types:
            self.bad(where, "it can do without a `meaning` only if its type is one of types/")
        said = field.get("meaning", "").removeprefix("The ").rstrip(".").lower()
        if said and said == field.get("name", "").replace("_", " "):
            self.bad(where, "its `meaning` only repeats its name: leave it out")
        if ways != ["unknown"] or field["unknown"]:
            self.evidence(where, field)
        if ways != ["unknown"] and "name" not in field:
            self.bad(where, "it needs a `name`")
        if not re.fullmatch(r"[a-z][a-z0-9_]*", field.get("name", "x")):
            self.bad(where, "a name has lowercase letters, digits and underscores")
        for text in prose(field):
            if re.search(r"\b(always|every sample)\b", text):
                self.bad(where, f"the values that were seen are in counts/: {text!r}")
        if field.get("in") == "port":
            if field.get("type") not in PORTS:
                self.bad(where, f"no kind of port {field.get('type')!r}")
            if field.get("right") not in RIGHTS.values():
                self.bad(where, f"no `right` {field.get('right')!r}")
        elif field.get("in") == "memory" and not field.get("list") and not is_bytes(field, self.definitions.types):
            self.bad(where, f"memory is `bytes`, a type of that kind, or a list, not {field.get('type')!r}")
        if field.get("list") and is_bytes(field, self.definitions.types):
            self.bad(where, "a list is of numbers or structures")
        for key in ("size_of", "length_of", "count_of"):
            if key in field and field[key] not in names:
                self.bad(where, f"`{key}` names `{field[key]}`, which is no field")
        if field.get("in") == "memory":
            counts = [key for other in fields for key in ("size_of", "count_of") if other.get(key) == field.get("name")]
            if len(counts) != 1 or counts == ["count_of"] and not field.get("list"):
                self.bad(where, "one field has to have the size of this memory in bytes (`size_of`), or in items (`count_of`)")

    def format(self, where, name, definition):
        kind = definition.get("kind")
        self.keys(where, definition, FORMAT_KEYS, ("kind",))
        if kind not in FORMAT_KINDS:
            self.bad(where, f"no kind {kind!r}")
        if definition.get("sent_by", "both") not in SENDERS:
            self.bad(where, f"it is `sent_by` the server, the client or both, not {definition['sent_by']!r}")
        if (kind == "memory") != ("from" in definition) or not set(definition) & {"size", "mapped", "access"} <= ({"size", "mapped", "access"} if kind == "memory" else set()):
            self.bad(where, "`from`, `size`, `mapped` and `access` are for `memory`, which needs a `from`")
        if "size_chosen" in definition and (definition["size_chosen"] is not True or "size" not in definition):
            self.bad(where, "`size_chosen` is `true`, next to a `size`")
        if (kind == "sequence") != ("part" in definition):
            self.bad(where, "a `sequence` has a `[[part]]` with steps, and nothing else has one")
        if "summary_evidence" in definition:
            self.evidence(where, definition, "summary_evidence")
        if kind == "memory":
            self.evidence(where, definition)
            routine, _, field = definition.get("from", "").partition(".")
            fields = self.definitions.routines.get(routine, {}).get("reply", [])
            if not any(each.get("name") == field and each.get("in") == "port" for each in fields):
                self.bad(where, f"`from` names a port in a reply, as in `GetEventShmem.scoreboard`, and not {definition.get('from')!r}")
        for part in definition.get("part", []):
            at = f"{where} part {part.get('title')!r}"
            self.keys(at, part, PART_KEYS, ("title",))
            if part.get("repeats", True) is not True:
                self.bad(at, "`repeats` is `true`, or is left out")
            if not part.get("step"):
                self.bad(at, "it has no `[[part.step]]`")
            for number, step in enumerate(part.get("step", []), 1):
                self.keys(f"{at} step {number}", step, STEP_KEYS, ("text",))
                self.evidence(f"{at} step {number}", step)
                if ("routine" in step) == ("title" in step):
                    self.bad(f"{at} step {number}", "it needs a `routine` or, if no message is sent, a `title`, and not both")
                if "routine" in step and step["routine"] not in self.definitions.routines:
                    self.bad(f"{at} step {number}", f"no definition of the routine {step['routine']!r}")
        titles = [panel.get("title") for panel in definition.get("panel", [])]
        for panel in definition.get("panel", []):
            at = f"{where} panel {panel.get('title')!r}"
            self.keys(at, panel, PANEL_KEYS, ("title", "field"))
            if titles.count(panel.get("title")) > 1:
                self.bad(at, "it is there twice")
            for field in panel.get("field", []):
                self.format_field(f"{at} `{field.get('name')}`", field, titles, [each.get("name") for each in panel["field"]])
            try:
                panel_layout(self.definitions, panel, definition.get("size"))
            except (DefinitionError, KeyError, ValueError) as error:
                self.bad(at, f"cannot lay it out: {error}")
        numbers = [field["key"] for panel in definition.get("panel", []) for field in panel.get("field", []) if "key" in field]
        for number in sorted({each for each in numbers if name == "Event" and numbers.count(each) > 1}):
            self.bad(where, f"the field {number} is there twice")
        self.facts_and_rules(where, definition)
        try:
            for vector, data in format_examples(self.definitions, name):
                read_format(self.definitions, name, data)
        except (DefinitionError, KeyError, ValueError, struct.error) as error:
            self.bad(where, f"cannot read an example: {error}")

    def format_field(self, where, field, titles, names):
        self.keys(where, field, FORMAT_FIELD_KEYS, () if "repeats" in field or "bits" in field else ("type",))
        self.evidence(where, field)
        says = [key for key in ("meaning", "unknown", "value") if field.get(key) is not None]
        if len(says) > 1 or not says and field.get("type") not in self.definitions.types:
            self.bad(where, "it needs one of `meaning`, `unknown` and a list of `value`, or a type from `types/`")
        if not re.fullmatch(r"[a-z][a-z0-9_]*", field.get("name", "x")) or "name" not in field and "unknown" not in field:
            self.bad(where, "it needs a `name`, with lowercase letters, digits and underscores")
        if len({"at", "key", "bits"} & set(field)) > 1:
            self.bad(where, "it needs one of `at`, `key` and `bits`, or none")
        if "repeats" in field and field["repeats"] not in titles:
            self.bad(where, f"it repeats {field['repeats']!r}, which is no panel here")
        if "size_of" in field and field["size_of"] not in names:
            self.bad(where, f"`size_of` names `{field['size_of']}`, which is no field")
        for value in field.get("value", []):
            self.keys(f"{where} value {value.get('value')}", value, {"value", "meaning", "evidence"}, ("value", "meaning"))
            self.evidence(f"{where} value {value.get('value')}", value)
        if re.search(r"\b(always|every sample)\b", field.get("meaning", "")):
            self.bad(where, "the values that were seen go in `seen`")

    def counts(self, where, group, counts):
        """What the tool wrote. An edit by hand, or a field that has another name now, is found here."""
        if group not in self.definitions.recordings:
            self.bad(where, "no such recording in recordings.toml")
            return
        for name, found in counts.items():
            at = f"{where} {name}"
            if name not in self.definitions.routines:
                self.bad(at, "no such routine")
                continue
            self.keys(at, found, COUNT_KEYS, ("samples",))
            codes = [str(error["code"]) for error in self.definitions.routines[name].get("error", [])]
            for code in sorted(set(found.get("refused", {})) - set(codes)):
                self.bad(at, f"the status {code} was seen, and no error has it")
            for way in ("request", "reply"):
                try:
                    message = layout(self.definitions, name, way)
                except (DefinitionError, KeyError):
                    continue
                parts = {part.name: part for part in message.fields()} if message else {}
                for field in sorted(set(found.get(way, {})) - set(parts)):
                    self.bad(at, f"`{field}` is no field of the {way}")
                for field in sorted(set(found.get(way, {})) & set(parts)):
                    self.seen(f"{at} {way} `{field}`", parts[field].field, found[way][field], self.definitions.answered(name, way).get(group, 0))
                for size in found.get("sizes" if way == "request" else "reply_sizes", []):
                    if not message.least <= size <= message.most:
                        self.bad(at, f"a {way} of {size} bytes was recorded, outside of {message.least} to {message.most}")

    def seen(self, where, field, seen, answered):
        self.keys(where, seen, SEEN_KEYS)
        if not self.definitions.is_counted(field):
            self.bad(where, "its values are not to be written down (`counted`)")
        known = self.definitions.types.get(field.get("type"), {})
        listed = {value["value"] for value in known.get("value", []) if "value" in value}
        if "distinct" in seen:
            return
        total = sum(count for _, count in seen.get("values", [])) + seen.get("not_saved", 0)
        if total != answered:
            self.bad(where, f"the values add up to {total}, and there are {answered} samples")
        for value, _ in seen.get("values", []):
            if known.get("kind") == "enum" and value not in listed:
                self.bad(where, f"{value} was seen, and {field['type']} does not list it")

    def layout(self, where, name, definition):
        row = self.table.get(name)
        if row is None:
            self.bad(where, "the table has no such routine")
            return
        if int(row["msgh_id"]) != definition.get("id"):
            self.bad(where, f"the table has the id {row['msgh_id']}, not {definition.get('id')}")
        for way in ("request", "reply"):
            try:
                message = layout(self.definitions, name, way)
            except (DefinitionError, KeyError) as error:
                self.bad(where, f"cannot lay out the {way}: {error}")
                continue
            if message is None:
                continue
            if way == "reply":
                want = {"most": int(row["max_reply_size"])}
            else:
                want = {"least": int(row["min_request_size"]), "most": int(row["max_request_size"])}
                has_descriptors = any("in" in field for field in definition.get("request", []))
                if has_descriptors != (row["request_complex"] == "yes"):
                    self.bad(where, "the table says something else about whether the request has descriptors")
            for which, size in want.items():
                if getattr(message, which) != size:
                    self.bad(where, f"the {way} is {getattr(message, which)} bytes at {which}, and the table has {size}")

    def origin(self, where, vector):
        if vector.get("from") == "recorded":
            files = [file for group in self.definitions.recordings.values() for file in group["files"]]
            if vector.get("recording") not in files:
                self.bad(where, f"no recording {vector.get('recording')!r}")
        elif vector.get("from") == "constructed":
            self.evidence(where, vector)
        else:
            self.bad(where, "a vector is either `recorded` or `constructed`")

    def message(self, where, vector):
        """A message that is no call of a routine, such as a wakeup."""
        self.keys(where, vector, {"name", "title", "from", "recording", "evidence", "message"}, ("name", "title", "from", "message"))
        data = bytes.fromhex(vector.get("message", ""))
        if len(data) < 24 or word(data, 4) != len(data):
            self.bad(where, f"it is {len(data)} bytes, and its header does not say so")
        elif unnamed(data) != data:
            self.bad(where, "it has a port name or an address, which should be 0")

    def vectors(self, where, name, vectors):
        if name in self.definitions.formats:
            for vector in vectors:
                at = f"{where} `{vector.get('name')}`"
                self.origin(at, vector)
                self.message(at, vector)
            return
        if name not in self.definitions.routines:
            self.bad(where, "no such routine")
            return
        definition = self.definitions.routines[name]
        for vector in vectors:
            at = f"{where} `{vector.get('name')}`"
            self.keys(at, vector, VECTOR_KEYS, ("name", "title", "from", "request"))
            self.origin(at, vector)
            if ("reply" in vector) == bool(definition.get("one_way") or "status" in vector or vector.get("no_reply")):
                self.bad(at, "it has a `reply`, or its routine is one-way, or it has the `status` of a refusal or `no_reply`")
            try:
                self.vector(at, name, definition, vector)
            except (DefinitionError, KeyError, ValueError, struct.error) as error:
                self.bad(at, f"cannot read it: {error}")

    def vector(self, where, name, definition, vector):
        read = read_vector(self.definitions, name, vector)
        for way, extra in (("request", 0), ("reply", 100)):
            if way not in vector:
                continue
            data = bytes.fromhex(vector[way])
            if word(data, 4) != len(data):
                self.bad(where, f"the {way} is {len(data)} bytes, and its header says {word(data, 4)}")
            if word(data, 20) != definition["id"] + extra:
                self.bad(where, f"the {way} has the id {word(data, 20)}")
            if neutral(data) != data:
                self.bad(where, f"the {way} has a port name or an address, which should be 0")
        for way, pieces, given in (("request", read.request, read.memory), ("reply", read.reply or [], read.reply_memory)):
            self.memory(f"{where} {way}", pieces, given, vector.get("cut", False))
        for piece in [*read.request, *(read.reply or [])]:
            known = self.definitions.types.get((piece.part.field or {}).get("type"), {})
            if known.get("kind") == "enum" and piece.part.role == "number" and "status" not in vector:
                if piece.value not in {value["value"] for value in known.get("value", [])}:
                    self.bad(where, f"`{piece.part.name}` is {piece.value}, which its type does not list")


    def memory(self, where, pieces, given, cut):
        """Whether the memory, its descriptor and the count in the message agree."""
        regions = [piece for piece in pieces if piece.part.role == "memory"]
        if len(regions) != len(given):
            self.bad(where, f"it has {len(regions)} regions, and the vector the bytes of {len(given)}")
        sizes = {}
        for piece, data in zip(regions, given):
            size = sizes[piece.part.name] = word(piece.data, 12)
            if len(data) > size or len(data) < size and not cut:
                self.bad(where, f"`{piece.part.name}` has {len(data)} bytes, its descriptor says {size}")
        for piece in pieces:
            field = piece.part.field or {}
            of, items = field.get("size_of", field.get("count_of")), "count_of" in field
            if of in sizes:
                kind = next(region.part.field["type"] for region in regions if region.part.name == of)
                each = size_of(kind, self.definitions.types) if items else 1
                if piece.value * each != sizes[of]:
                    self.bad(where, f"`{piece.part.name}` is {piece.value}, and `{of}` has {sizes[of]} bytes")


def check(definitions, table):
    return Checker(definitions, table).run()


def not_counted(definitions):
    """Notes about the routines that no `verify --write` has counted. That needs the recordings, so it is no error."""
    for group in definitions.recordings:
        missing = [name for name in definitions.routines if name not in definitions.counts.get(group, {})]
        if missing:
            some = ", ".join(missing[:3]) + (f" and {len(missing) - 3} more" if len(missing) > 3 else "")
            yield f"not counted in `{group}`: {some}. `verify --write` does it"


# --- Export ----------------------------------------------------------------------------------------------------------


MOST_VALUES = 8  # A field with more different values has only their number, as in counts/.


def all_seen(definitions, routine, way, name):
    """The values of a field in all recordings together: `{"values": [[value, count], ...]}`, the most frequent first, or their
    number if they are many. That is `at_least` so many if several recordings have the field and one of them has only a number.
    `not_saved` counts the samples whose memory is missing. `None` if nothing was written down."""
    seen = definitions.seen(routine, way, name)
    if not seen:
        return None
    counts = {}
    for each in seen.values():
        for value, count in each.get("values", []):
            old = counts.get(str(value), (value, 0))
            counts[str(value)] = (value, old[1] + count)
    numbers = [each["distinct"] for each in seen.values() if "distinct" in each]
    if numbers or len(counts) > MOST_VALUES:
        result = {"distinct": max([len(counts), *numbers])}
        if numbers and len(seen) > 1:
            result["at_least"] = True
    else:
        result = {"values": [list(each) for each in sorted(counts.values(), key=lambda each: -each[1])]}
    missing = sum(each.get("not_saved", 0) for each in seen.values())
    return result | ({"not_saved": missing} if missing else {})


def export(definitions, table):
    """Everything a program needs to build, read and test the messages, and everything that the definitions say about them,
    with its evidence, so that code can have the same documentation as the book. `table` has every routine of the server, also
    those without a definition."""

    def some(value, *keys):
        """These keys of a table, those that it has."""
        return {key: value[key] for key in keys if key in value}

    def said(definition):
        """What a routine, a type and a format can all have."""
        return {
            "facts": [some(fact, "text", "evidence") for fact in definition.get("fact", [])],
            "rules": [some(rule, "id", "who", "level", "text", "why", "evidence") for rule in definition.get("rule", [])],
            "unknowns": [unknown["text"] for unknown in definition.get("unknown", [])],
        }

    def texts(field):
        hexadecimal = {"hex": True} if is_hex(definitions, field) else {}
        return some(field, "meaning", "unknown", "ignored", "note", "evidence") | hexadecimal

    def message(name, way):
        found = layout(definitions, name, way)
        if found is None:
            return None
        fields = []
        for part in found.fields():
            entry = {"name": part.name, "at": part.at, "type": part.field["type"]}
            if part.after:
                entry["after"] = [{"count": count, "each": each, "padded": is_padded} for count, each, is_padded in part.after]
            if part.role in ("memory", "port"):
                entry["in"] = part.role
                if part.role == "port":
                    entry["right"] = part.field["right"]
            else:
                entry["wire"] = part.role if part.role in ("text", "bytes") else on_wire(part.field["type"], definitions.types)
            entry |= some(part.field, "list", "times", "size_of", "length_of", "count_of", "max") | texts(part.field)
            if seen := all_seen(definitions, name, way, part.name):
                entry["seen"] = finite(seen)
            fields.append(entry)
        result = {"size": found.least if found.least == found.most else [found.least, found.most], "fields": fields}
        return result | ({"recorded_sizes": sizes} if (sizes := definitions.sizes(name, way)) else {})

    def errors(name, definition):
        """The errors in their order. `refused` has how many requests got the status, by recording. If several errors have the
        same code, it is with the one that was recorded."""
        codes = [error["code"] for error in definition.get("error", [])]
        for error in definition.get("error", []):
            is_the_one = error.get("recorded") or codes.count(error["code"]) == 1
            refused = definitions.refused(name, error["code"]) if is_the_one else {}
            yield some(error, "code", "when", "evidence") | ({"refused": refused} if refused else {})

    def vector(name, one):
        read = read_vector(definitions, name, one)
        result = some(one, "name", "title", "from", "recording", "evidence", "status", "cut", "no_reply")
        result["request"] = bytes.fromhex(one["request"]).hex()
        if read.memory:
            result["request_memory"] = [data.hex() for data in read.memory]
        if read.reply is not None:
            result["reply"] = bytes.fromhex(one["reply"]).hex()
            if read.reply_memory:
                result["reply_memory"] = [data.hex() for data in read.reply_memory]
        for way, pieces in (("request", read.request), ("reply", read.reply or [])):
            values = {p.part.name: p.value for p in pieces if p.part.field and p.part.role != "padding" and p.value is not None}
            result[f"{way}_values"] = finite(values)
        return result

    def finite(value):
        """JSON has no infinity, so that is a text."""
        if isinstance(value, dict):
            return {key: finite(inner) for key, inner in value.items()}
        if isinstance(value, list):
            return [finite(inner) for inner in value]
        return str(value) if isinstance(value, float) and not math.isfinite(value) else value

    def placed(part):
        """A field of a format, at its offset, with its key in an event, or with its bits. `wire` is one of its numbers."""
        place = {"key": part.at} if part.role == "key" else {"bits": part.field["bits"]} if part.role == "bits" else {"at": part.at}
        result = {"name": part.name} | place | some(part.field, "type", "list", "times", "size_of", "repeats", "big_endian", "events", "seen")
        if "type" in part.field and not is_bytes(part.field, definitions.types):
            result["wire"] = on_wire(part.field["type"], definitions.types)
        result |= texts(part.field)
        if "value" in part.field:
            result["values"] = [some(value, "value", "meaning", "evidence") for value in part.field["value"]]
        return result

    types = {}
    for name, definition in definitions.types.items():
        types[name] = some(definition, "kind", "summary", "evidence", "apple") | ({"hex": True} if definition.get("hex") else {})
        if definition["kind"] == "struct":
            types[name]["size"] = size_of(name, definitions.types)
            types[name]["fields"], at = [], 0
            for field in definition["field"]:
                types[name]["fields"].append(some(field, "name", "type", "times") | {"at": at} | texts(field))
                at += padded(size_of(field["type"], definitions.types, field.get("times", 1)))
        else:
            types[name]["wire"] = definition["wire"]
            key = "bit" if definition["kind"] == "flags" else "value"
            types[name]["values"] = [
                {key: value[key], "name": value.get("name")} | some(value, "apple", "meaning", "unknown", "evidence") for value in definition.get("value", [])
            ]
        types[name] |= some(definition, "other_values", "other_values_evidence", "life") | said(definition)
    formats = {}
    for name, definition in definitions.formats.items():
        formats[name] = some(definition, "kind", "sent_by", "summary", "summary_evidence", "from", "size", "size_chosen", "mapped", "access", "evidence")
        formats[name]["panels"] = [
            some(panel, "title", "summary") | {"fields": [placed(part) for part in panel_layout(definitions, panel).fields()]}
            for panel in definition.get("panel", [])
        ]
        formats[name]["parts"] = [
            some(part, "title", "repeats") | {"steps": [some(step, "routine", "title", "only", "text", "evidence") for step in part["step"]]}
            for part in definition.get("part", [])
        ]
        formats[name]["examples"] = [
            some(vector, "name", "title", "from", "recording")
            | {"bytes": data.hex(), "values": [[p.part.name, finite(p.value)] for p in read_format(definitions, name, data)]}
            for vector, data in format_examples(definitions, name)
        ]
        formats[name] |= said(definition)
    routines = {}
    for name, definition in definitions.routines.items():
        routines[name] = {
            "id": definition["id"],
            "ports": ports_of(definition),
            "subject": definitions.subjects[name],
            **some(definition, "summary", "summary_evidence"),
            "one_way": definition.get("one_way", False),
            **some(definition, "one_way_evidence"),
            **({"samples": definitions.samples(name)} if definitions.counted(name) else {}),
            "request": message(name, "request"),
            "reply": message(name, "reply"),
            "errors": list(errors(name, definition)),
            **said(definition),
            "vectors": [vector(name, one) for one in definitions.vectors.get(name, [])],
        }
    return {"format": EXPORT_FORMAT, "build": BUILD, "types": types, "formats": formats, "routines": routines, "table": list(rows(table))}


def rows(table):
    """The stubs' table in the order of the file. What was not read out of a stub is `None`: how many bytes a request has at most, or
    its size and whether it is complex."""
    for row in table.values():
        least, most = (int(row[key]) if row[key] else None for key in ("min_request_size", "max_request_size"))
        yield {
            "subsystem": row["subsystem"],
            "id": int(row["msgh_id"]),
            "routine": row["routine"],
            "size": least if row["request_size_kind"] == "fixed" or least is None else [least, most],
            "complex": {"yes": True, "no": False}.get(row["request_complex"]),
        }


# --- Command line ----------------------------------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("check")
    one.add_argument("definitions", type=Path)
    one.add_argument("table", type=Path)
    one = commands.add_parser("export")
    one.add_argument("definitions", type=Path)
    one.add_argument("table", type=Path, nargs="?")
    one = commands.add_parser("verify")
    one.add_argument("definitions", type=Path)
    one.add_argument("recordings", type=Path, nargs="+", metavar="RECORDING")
    one.add_argument("--write", action="store_true", help="write the counts of these recordings first")
    args = parser.parse_args()

    try:
        definitions = load(args.definitions)
        if args.command == "export":
            table = load_table(args.table or args.definitions.resolve().parent / f"{BUILD}.tsv")
            print(json.dumps(export(definitions, table), indent=1, ensure_ascii=False))
            return 0
        if args.command == "check":
            problems, notes = check(definitions, load_table(args.table)), list(not_counted(definitions))
        else:
            import recordings

            if args.write:
                for path in recordings.write(definitions, args.definitions, args.recordings):
                    print(f"wrote {path}")
                definitions = load(args.definitions)
            problems, notes = recordings.verify(definitions, args.recordings), []
    except DefinitionError as error:
        problems, notes = [str(error)], []
    for note in notes:
        print(f"note: {note}")
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if not problems:
        print(f"{args.command}: ok, {len(definitions.routines)} routines, {len(definitions.types)} types, {len(definitions.formats)} formats")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
