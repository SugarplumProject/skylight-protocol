#!/usr/bin/env python3
"""Lay out the messages of the SkyLight protocol, take recorded ones apart, and count what the recordings have.

    protospec.py verify DEFINITIONS RECORDING...          count again what was seen, in ws-dtrace.txt files, and compare
    protospec.py verify --write DEFINITIONS RECORDING...  the same, and first write the counts to counts/

`skylight-idl` checks and exports the definitions (https://github.com/SugarplumProject/skylight-idl). This reads them through its
`json` command, so it has to be in the PATH, as it is in the development shell. The layouts are here a second time, for `verify`
and for the book. Both move into that tool with SugarplumProject/sugarplum#225.
"""
import argparse
import dataclasses
import json
import math
import plistlib
import re
import struct
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

# The formats of the numbers, for `struct`.
NUMBERS = {"u8": "B", "u16": "H", "u32": "I", "i32": "i", "f32": "f", "u64": "Q", "i64": "q", "f64": "d"}
# The types of the values in an event's field, by the number in its key: the type's name, and whether it is big-endian. A key
# does not say whether an integer has a sign, so a definition can have `i32` for `u32`. The bytes (`u8`) have no padding.
EVENT_VALUES = {0: ("u64", False), 1: ("u8", False), 4: ("u32", False), 12: ("f32", True)}
# The letters for lengths that vary, in the order in which a message has them.
LETTERS = "nmkj"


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


ARGUMENT = re.compile(r"(\w+)<(.+)>")


def base_type(name):
    """The name of a type without its argument: `Rect` for `Rect<DesktopPoints<f64>>`."""
    match = ARGUMENT.fullmatch(name or "")
    return match[1] if match else name


class Types(dict):
    """The types by name. It also finds one with an argument, such as `Rect<DesktopPoints<f64>>` or `Pid<u32>`, but only the
    types that have a definition are listed when it is iterated."""

    def __contains__(self, name):
        return self.get(name) is not None

    def __getitem__(self, name):
        if (found := self.get(name)) is None:
            raise KeyError(name)
        return found

    def get(self, name, default=None):
        match = ARGUMENT.fullmatch(name or "")
        if not match:
            return super().get(name, default)
        if match[1] == "Bool":
            return {"kind": "bool", "wire": match[2]}
        definition = super().get(match[1])
        if definition is None:
            return default
        if "parameter" not in definition:
            return definition | {"wire": match[2]}
        given = re.compile(rf"\b{definition['parameter']}\b")
        if "field" not in definition:
            return definition
        return definition | {"field": [field | {"type": given.sub(match[2], field["type"])} for field in definition["field"]]}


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


def read_sky(folder):
    """What the .sky files say, by folder and name, such as `types/WindowId`."""
    try:
        result = subprocess.run(["skylight-idl", "json", str(folder)], capture_output=True, text=True, encoding="utf-8")
    except FileNotFoundError as error:
        raise DefinitionError("no program `skylight-idl`: use the development shell (`nix develop`)") from error
    if result.returncode:
        raise DefinitionError(result.stderr.strip())
    return json.loads(result.stdout)


def with_event_fields(name, definition, event):
    """The definition, in which a field that only has the `key` of an event's field gets its name and type from `Event`."""
    keyed = [field for panel in definition.get("panel", []) for field in panel.get("field", []) if "key" in field and "type" not in field]
    if keyed and name != "Event":
        known = {field["key"]: field for panel in (event or {}).get("panel", []) for field in panel["field"] if "key" in field}
        for field in keyed:
            if field["key"] not in known:
                raise DefinitionError(f"formats/{name}: `Event` has no field {field['key']}, so it needs a `name` and a `type` here")
            for key in ("name", "type", "times", "list", "big_endian", "hex"):
                if key in known[field["key"]]:
                    field.setdefault(key, known[field["key"]][key])
    return definition


def load(folder):
    folder = Path(folder)
    if not (folder / "routines").is_dir():
        raise DefinitionError(f"{folder}: no folder `routines` in it")

    said = {tuple(path.split("/")): definition for path, definition in read_sky(folder).items()}

    def by_name(kind):
        return {path[-1]: definition for path, definition in said.items() if path[0] == kind}

    routines, formats = by_name("routines"), by_name("formats")
    for definition in routines.values():
        definition |= {way: with_strings(definition[way], way) for way in ("request", "reply") if way in definition}
    return Definitions(
        types=Types(by_name("types")),
        routines=routines,
        formats={name: with_event_fields(name, definition, formats.get("Event")) for name, definition in formats.items()},
        vectors={path.stem: read_toml(path).get("vector", []) for path in sorted((folder / "vectors").glob("*.toml"))},
        recordings=read_toml(folder / "recordings.toml"),
        counts={path.stem: read_toml(path) for path in sorted((folder / "counts").glob("*.toml"))},
        subjects={path[-1]: path[-2] for path in said if path[0] == "routines"},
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
    if base_type(kind) == "Region":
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
            value = region_text(raw[:length]) if base_type(field["type"]) == "Region" else None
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
    """Where a field of this name is: ("request" or "reply", its name, where in its value). `reply.` before it means the reply's
    of two, and `.width` after it a field of its structure. The third is empty for a whole field."""
    first, _, rest = name.partition(".")
    ways, rest = ((first,), rest) if first in ("request", "reply") and rest else (("request", "reply"), name)
    field, *inside = rest.split(".")
    for each in ways:
        try:
            message = layout(definitions, routine, each)
        except DefinitionError:
            return None
        part = next((part for part in message.fields() if part.name == field), None) if message else None
        if part:
            at = member_at(part.field.get("type"), inside, definitions.types)
            return None if at is None else (each, field, at)
    return None


def member_at(kind, names, types):
    """Where the field `names` of a structure is in its value, as an index for each level. None if there is no such field."""
    at = ()
    for name in names:
        fields = types.get(kind, {}).get("field", [])
        index = next((index for index, field in enumerate(fields) if field.get("name") == name), None)
        if index is None:
            return None
        at, kind = (*at, index), fields[index]["type"]
    return at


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


# --- Command line ----------------------------------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("verify")
    one.add_argument("definitions", type=Path)
    one.add_argument("recordings", type=Path, nargs="+", metavar="RECORDING")
    one.add_argument("--write", action="store_true", help="write the counts of these recordings first")
    args = parser.parse_args()

    import recordings

    try:
        definitions = load(args.definitions)
        if args.write:
            for path in recordings.write(definitions, args.definitions, args.recordings):
                print(f"wrote {path}")
            definitions = load(args.definitions)
        problems = recordings.verify(definitions, args.recordings)
    except DefinitionError as error:
        problems = [str(error)]
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if not problems:
        print(f"verify: ok, {len(definitions.routines)} routines")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
