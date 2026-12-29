"""Count what was seen in recordings of WindowServer, write it to counts/, and compare the definitions with it.

A recording is a `ws-dtrace.txt` of Sugarplum's `harness/macos-probe/ws-mig.d`. Its folder has the recording's name. The
recordings are private, so nobody can run this from this repository alone, and `just check` leaves it out.
"""
import collections
import dataclasses
import json
import re
from pathlib import Path

import protospec

# A field with more values than this has only their number written down.
MOST_VALUES = 8

HEADER = """\
# What was seen in the recording `{group}`. Written by `protospec.py verify --write`: do not edit.
# `values` has each value and the number of samples with it. A field with more than {most} has only their number, `distinct`.
"""

RECORD = re.compile(r"^\d+ (req|rep|ool|send|rool)(?: _X(\w+))? (.*)$")
HEX_LINE = re.compile(r"^\s+[0-9a-f]+:((?: [0-9a-f]{2})+)")


@dataclasses.dataclass
class Call:
    """A request, what the server answered, and the out-of-line memory of each by index."""

    routine: str
    request: bytearray
    one_way: bool
    reply: bytearray | None = None
    memory: dict = dataclasses.field(default_factory=dict)
    reply_memory: dict = dataclasses.field(default_factory=dict)


def read_calls(text):
    """The calls of one recording, in order. A call's records are on one thread, before the next request on it. A message that
    the server sends by itself, such as a wakeup, is a call of the routine `None`."""
    calls, open_calls, data = [], {}, None
    for line in text.splitlines():
        if (match := HEX_LINE.match(line)) and data is not None:
            data.extend(bytes.fromhex(match[1].replace(" ", "")))
            continue
        match = RECORD.match(line)
        if not match:
            continue
        kind, routine, rest = match.groups()
        fields, data = dict(re.findall(r"(\w+)=(\S+)", rest)), bytearray()
        call = open_calls.get(fields.get("tid"))
        if kind == "req":
            call = Call(routine, data, one_way=int(fields["remote"], 16) == 0)
            open_calls[fields["tid"]] = call
            calls.append(call)
        elif kind == "send":
            calls.append(Call(None, data, one_way=True))
        elif call is None or call.routine != routine:
            continue
        elif kind == "rep" and call.reply is None:
            call.reply = data
        elif kind == "ool":
            call.memory[int(fields["index"])] = data
        elif kind == "rool":
            call.reply_memory[int(fields["index"])] = data
    return calls


@dataclasses.dataclass
class Sample:
    """One call of a defined routine, read. `reply` is empty for a refusal."""

    request: dict
    reply: dict
    # Fields in memory whose bytes the recording does not have, or not all of them.
    not_saved: dict
    status: int
    sizes: dict
    one_way: bool


def read_message(definitions, routine, way, data, saved):
    """The values of one message, and the fields whose memory was not saved."""
    message = protospec.layout(definitions, routine, way)
    memory, not_saved, regions = [], set(), [part for part in message.parts if part.role in ("memory", "port")]
    for index, part in enumerate(regions):
        if part.role == "memory":
            size = protospec.word(data, part.at + 12)
            whole = b"" if size == 0 else bytes(saved.get(index, b""))
            memory.append(whole if len(whole) == size else None)
            if len(whole) != size:
                not_saved.add(part.name)
    pieces = protospec.decode(definitions, message, bytes(data), memory)
    return {piece.part.name: piece.value for piece in pieces if piece.part.field and piece.part.role != "padding"}, not_saved


def read_sample(definitions, call):
    request, not_saved = read_message(definitions, call.routine, "request", call.request, call.memory)
    reply, status, not_saved, sizes = {}, 0, {"request": not_saved, "reply": set()}, {"request": len(call.request)}
    if call.reply:
        if not protospec.word(call.reply, 0) & 0x80000000:
            status = int.from_bytes(call.reply[32:36], "little", signed=True)
        if status == 0 and protospec.layout(definitions, call.routine, "reply") is not None:
            reply, not_saved["reply"] = read_message(definitions, call.routine, "reply", call.reply, call.reply_memory)
            sizes["reply"] = len(call.reply)
    return Sample(request, reply, not_saved, status, sizes, call.one_way)


def recorded_calls(definitions, paths, problems):
    """The calls by group and by recording, and only of the groups that are complete."""
    group_of = {file: group for group, recording in definitions.recordings.items() for file in recording["files"]}
    by_file = {}
    for path in paths:
        path = path / "ws-dtrace.txt" if path.is_dir() else path
        name = Path(path).resolve().parent.name
        if name not in group_of:
            problems.append(f"{path}: recordings.toml has no recording `{name}`")
            continue
        by_file[name] = read_calls(path.read_text(encoding="utf-8", errors="replace"))
    groups = {}
    for group, recording in definitions.recordings.items():
        given = [file for file in recording["files"] if file in by_file]
        if given == recording["files"]:
            groups[group] = [call for file in given for call in by_file[file]]
        elif given:
            problems.append(f"`{group}` needs all of {', '.join(recording['files'])}")
    return groups, by_file


def all_samples(definitions, groups):
    """The samples by group and by routine, with an empty list for a routine that a recording does not have."""
    result = {group: {name: [] for name in definitions.routines} for group in groups}
    for group, calls in groups.items():
        for call in calls:
            if call.routine in definitions.routines:
                result[group][call.routine].append(read_sample(definitions, call))
    return result


def count(definitions, name, samples):
    """What one recording has of a routine, as counts/ has it."""
    found = {"samples": len(samples)}
    if not samples:
        return found
    for way, key in (("request", "sizes"), ("reply", "reply_sizes")):
        message = protospec.layout(definitions, name, way)
        if message and message.least != message.most:
            found[key] = sorted({sample.sizes[way] for sample in samples if way in sample.sizes})
    refused = collections.Counter(sample.status for sample in samples if sample.status)
    if refused:
        found["refused"] = {str(code): number for code, number in sorted(refused.items())}
    for way, those in (("request", samples), ("reply", [sample for sample in samples if sample.reply])):
        message = protospec.layout(definitions, name, way)
        fields = {}
        for part in message.fields() if message else []:
            if those and definitions.is_counted(part.field):
                fields[part.name] = count_field(part.name, [getattr(sample, way) for sample in those], [s.not_saved[way] for s in those])
        if fields:
            found[way] = fields
    return found


def count_field(name, messages, not_saved):
    """The values of one field, most often first."""
    values = [message[name] for message, missing in zip(messages, not_saved) if name not in missing]
    # Memory that memory_text() has no words for, such as a region of several rectangles.
    values = ["something else" if value is None else value for value in values]
    numbers = collections.Counter(frozen(value) for value in values)
    if len(numbers) > MOST_VALUES:
        found = {"distinct": len(numbers)}
    else:
        ordered = sorted(numbers.items(), key=lambda each: (-each[1], each[0]))
        found = {"values": [[thawed(value), number] for value, number in ordered]}
    if missing := len(messages) - len(values):
        found["not_saved"] = missing
    return found


def frozen(value):
    return tuple(frozen(one) for one in value) if isinstance(value, list) else value


def thawed(value):
    return [thawed(one) for one in value] if isinstance(value, tuple) else value


def write(definitions, folder, paths):
    """Write counts/GROUP.toml for each group that is complete. The files are the tool's own, so it writes them anew."""
    problems = []
    groups, _ = recorded_calls(definitions, paths, problems)
    if problems:
        raise protospec.DefinitionError("; ".join(problems))
    (folder / "counts").mkdir(exist_ok=True)
    for group, routines in all_samples(definitions, groups).items():
        lines = [HEADER.format(group=group, most=MOST_VALUES)]
        for name in sorted(routines):
            lines.append(to_toml(definitions, name, count(definitions, name, routines[name])))
        path = folder / "counts" / f"{group}.toml"
        path.write_text("\n".join(lines), encoding="utf-8")
        yield path


def to_toml(definitions, name, found):
    """One routine. Each field has a line of its own, so that a change of one shows as one line."""

    def value(one, in_hex=False):
        if isinstance(one, dict):
            return "{ " + ", ".join(f"{key} = {value(inner)}" for key, inner in one.items()) + " }"
        if isinstance(one, list):
            return "[" + ", ".join(value(inner, in_hex) for inner in one) + "]"
        if isinstance(one, str):
            return json.dumps(one, ensure_ascii=False)
        return f"{one:#x}" if in_hex and isinstance(one, int) and one else repr(one)

    lines = [f"[{name}]"] + [f"{key} = {value(found[key])}" for key in ("samples", "sizes", "reply_sizes", "refused") if key in found]
    for way in ("request", "reply"):
        if way in found:
            parts = {part.name: part.field for part in protospec.layout(definitions, name, way).fields()}
            lines += ["", f"[{name}.{way}]"]
            for field, seen in found[way].items():
                # In a pair the count comes last, and stays in decimal.
                in_hex, shown = protospec.is_hex(definitions, parts[field]), []
                if "values" in seen:
                    pairs = [f"[{value(one, in_hex)}, {number}]" for one, number in seen["values"]]
                    shown.append(f"values = [{', '.join(pairs)}]")
                shown += [f"{key} = {seen[key]}" for key in ("distinct", "not_saved") if key in seen]
                lines.append(f"{field} = {{ {', '.join(shown)} }}")
    return "\n".join(lines) + "\n"


def verify(definitions, paths):
    """Where counts/, the facts with `holds`, `one_way` or the vectors differ from the recordings."""
    problems = []
    groups, by_file = recorded_calls(definitions, paths, problems)
    samples = all_samples(definitions, groups)
    for group, routines in samples.items():
        for name, found in routines.items():
            compare(f"{name}: `{group}`", definitions.counts.get(group, {}).get(name), count(definitions, name, found), problems)
    for name, definition in definitions.routines.items():
        everything = [sample for group in groups for sample in samples[group][name]]
        if everything and {sample.one_way for sample in everything} != {definition.get("one_way", False)}:
            problems.append(f"{name}: `one_way` is wrong for some of the samples")
        for fact in definition.get("fact", []):
            for holds in fact.get("holds", []):
                wanted = definitions.recordings if "in" not in holds else [holds["in"]]
                if set(wanted) <= set(groups):
                    those = [sample for group in wanted for sample in samples[group][name]]
                    verify_fact(definitions, name, fact, holds, those, problems)

    for name, vectors in definitions.vectors.items():
        for vector in vectors:
            if vector["from"] == "recorded" and vector["recording"] in by_file:
                if not is_recorded(name, vector, by_file[vector["recording"]]):
                    problems.append(f"vectors/{name} `{vector['name']}`: {vector['recording']} has no such call")
    return problems


def compare(where, written, counted, problems):
    """Every difference, by the name of what differs."""
    if written is None:
        problems.append(f"{where} was not counted yet: use --write")
        return
    for key in sorted(set(written) | set(counted)):
        if isinstance(written.get(key), dict) and isinstance(counted.get(key), dict) and key in ("request", "reply"):
            compare(f"{where} {key}", written[key], counted[key], problems)
        elif written.get(key) != counted.get(key):
            problems.append(f"{where} `{key}` is {counted.get(key)}, and counts/ has {written.get(key)}")


def value_at(value, at):
    """The part of a structure's value that `protospec.way_of` found, or the whole value."""
    for index in at:
        value = None if value is None else value[index]
    return value


def verify_fact(definitions, name, fact, holds, samples, problems):
    """Whether every sample with the values of `when` has those of `then`, and how many there are. A sample that did not
    save the memory it is about does not count."""

    def matches(sample, wanted):
        places = {protospec.way_of(definitions, name, field): value for field, value in wanted.items()}
        return all(value_at(getattr(sample, way).get(field), at) == value for (way, field, at), value in places.items())

    about = {protospec.way_of(definitions, name, field)[:2] for field in (*holds["when"], *holds["then"])}

    def is_saved(sample):
        return not any(field in sample.not_saved[way] for way, field in about)

    chosen = [sample for sample in samples if is_saved(sample) and matches(sample, holds["when"])]
    right = sum(matches(sample, holds["then"]) for sample in chosen)
    if len(chosen) != holds["count"] or right != len(chosen):
        problems.append(f"{name}: {right} of {len(chosen)} samples fit {fact['text'][:50]!r}, not {holds['count']} of them")


def is_recorded(name, vector, calls):
    """Whether a recording has this call, or this message of the server. Of memory that the vector cuts, only the first bytes
    have to be the same."""
    if "message" in vector:
        return any(call.routine is None and protospec.unnamed(call.request).hex() == "".join(vector["message"].split()) for call in calls)
    wanted = {way: bytes.fromhex(vector[way]) for way in ("request", "reply") if way in vector}
    memory = {way: [bytes.fromhex(text) for text in vector.get(f"{way}_memory", [])] for way in wanted}
    status, cut = vector.get("status", 0), vector.get("cut", False)

    def same_memory(way, saved):
        found = [bytes(saved[index]) for index in sorted(saved)]
        given = [each for each in memory[way] if each]
        return len(found) == len(given) and all(a.startswith(b) if cut else a == b for a, b in zip(found, given))

    return any(
        call.routine == name
        and (not status or call.reply is not None and int.from_bytes(call.reply[32:36], "little", signed=True) == status)
        and protospec.neutral(call.request) == wanted["request"]
        and same_memory("request", call.memory)
        and ("reply" not in wanted or call.reply is not None and protospec.neutral(call.reply) == wanted["reply"])
        and ("reply" not in wanted or same_memory("reply", call.reply_memory))
        for call in calls
    )
