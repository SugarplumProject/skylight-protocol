#!/usr/bin/env python3
"""Convert the definitions from TOML to the language of skylight-idl.

This tool is temporary. It goes when the TOML files do (SugarplumProject/sugarplum#222). TOOL is the program of
https://github.com/SugarplumProject/skylight-idl, and what each key becomes is in section 13 of its docs/SYNTAX.md.

    toml_to_sky.py convert DEFINITIONS OUT --tool TOOL    write each routine, type and format as a .sky file
    toml_to_sky.py compare DEFINITIONS --tool TOOL        convert into a temporary folder, and check that nothing is lost

Formats of the kind `sequence` are left out: they say how a client uses several messages, which belongs in the book.

`compare` checks that the tool accepts all files, that it reads the same data from them as tomllib from the TOML files, and that
`protospec.py export` writes the same bytes with that data. The files that are left out are in neither of the two exports.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import protospec

FOLDERS = ("routines", "types", "formats")
WIDTH = 100

EVIDENCE = {"mac": "recorded", "binary": "binary", "run": "tested", "inferred": "inferred", "public": "header"}
KINDS = {"number": "quantity", "bytes": "blob", "data": "encoding", "memory": "shmem"}
PORTS = {"port": "Port", "memory entry": "MemoryEntry", "semaphore": "Semaphore"}
SENDERS = {"server": "server", "client": "client", "both": "server, client"}
SOURCES = {"public": "header", "binary": "binary", "community": "community"}
ACCESS = {"read": "read", "read and write": "read_write"}
LIFETIME = {"made_by": "made_by", "ends_with": "ends_with", "after": "after_end"}


class ConversionError(Exception):
    pass


class Integer(int):
    """An integer that is written as it was in the TOML file."""

    def __new__(cls, spelling):
        self = super().__new__(cls, spelling, 0)
        self.spelling = spelling
        return self

    def __str__(self):
        return self.spelling


def read(text):
    """The data of a TOML file, in which each integer keeps its spelling."""
    hexadecimal, first = [], 10**40

    def hide(match):
        if match[0] in ("#", '"""', "'''"):
            line = text.count("\n", 0, match.start()) + 1
            raise ConversionError(f"line {line}: a comment or a text over several lines has no form here")
        if match[0].startswith(('"', "'")):
            return match[0]
        hexadecimal.append(match[0])
        return str(first + len(hexadecimal) - 1)

    def restore(value):
        if isinstance(value, dict):
            return {key: restore(inner) for key, inner in value.items()}
        if isinstance(value, list):
            return [restore(inner) for inner in value]
        if type(value) is not int:
            return value
        return Integer(hexadecimal[value - first] if value >= first else str(value))

    # The texts are matched too, so that nothing in one of them is taken for something else.
    parts = r"""\"{3}|'{3}|"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|#|(?<![\w.])0x[0-9a-fA-F_]+"""
    return restore(tomllib.loads(re.sub(parts, hide, text)))


def quoted(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def word_for(place, key, value, words):
    """The new word for one of the old ones."""
    if not isinstance(value, str) or value not in words:
        raise ConversionError(f"{place}: no form for `{key} = {value!r}`")
    return words[value]


def literal(value):
    return quoted(value) if isinstance(value, str) else str(value)


class Declaration:
    """One thing in a list: its text, its attributes, itself, and the braces behind it."""

    def __init__(self, front, line, inside=()):
        self.doc, self.attributes = front
        self.line = line
        self.inside = list(inside)

    def is_tall(self, depth):
        """Whether it has several lines of attributes. That is so if it is too long for one line and an attribute has a text."""
        line = f"{' ' * 4 * depth}#[{', '.join(self.attributes)}] {self.line}{' {' if self.inside else ','}"
        return len(line) > WIDTH and any('"' in attribute for attribute in self.attributes)

    def lines(self, end=","):
        if self.doc:
            yield f"/// {self.doc}"
        if self.attributes:
            yield f"#[{', '.join(self.attributes)}]"
        if self.inside:
            yield f"{self.line} {{"
            yield from self.inside
            yield "}" + end
        else:
            yield self.line + end


def listed(declarations, depth):
    """The lines of a list. An empty line stands between its declarations if one of them has several lines of attributes. The
    formatter keeps it."""
    is_open = any(declaration.is_tall(depth) for declaration in declarations)
    for index, declaration in enumerate(declarations):
        if index and is_open:
            yield ""
        yield from declaration.lines()


class Table:
    """A table of the TOML file. Each key has to be asked for, so that none is lost."""

    def __init__(self, place, values):
        self.place = place
        self.values = dict(values)

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        if kind is None and self.values:
            raise ConversionError(f"{self.place}: no form for {', '.join(map(repr, self.values))}")

    def take(self, key, default=None):
        return self.values.pop(key, default)

    def word(self, key, words):
        return word_for(self.place, key, self.take(key), words)

    def true(self, key):
        """A key that is `true` or not there."""
        if self.values.get(key) is False:
            raise ConversionError(f"{self.place}: no form for `{key} = false`")
        return self.take(key, False)

    def tables(self, key):
        """The tables of a list, one after another."""
        for index, values in enumerate(self.take(key, [])):
            with Table(f"{self.place}, {key} {index + 1}", values) as table:
                yield table

    def evidence(self, key="evidence"):
        return [self.word(key, EVIDENCE)] if key in self.values else []

    def switch(self, key, word):
        """An attribute that can be `false`."""
        return [word if self.take(key) else f"{word} = false"] if key in self.values else []

    def attribute(self, key, word):
        """An attribute with a value."""
        return [f"{word} = {literal(self.take(key))}"] if key in self.values else []

    def front(self):
        """The text and the attributes that several things have."""
        attributes, doc = self.evidence(), self.take("meaning")
        for key in ("unknown", "ignored"):
            if key in self.values:
                doc = self.take(key)
                attributes.append(key)
        attributes += self.switch("hex", "hex") + self.switch("counted", "tally") + self.attribute("max", "max")
        attributes += self.attribute("at", "offset")
        if "bits" in self.values:
            attributes.append("bits({}..={})".format(*self.take("bits")))
        for key in ("apple", "events", "seen", "note"):
            attributes += self.attribute(key, key)
        return doc, attributes


def type_of(table):
    """The type of a field, or `None`."""
    if "repeats" in table.values:
        return f"[{quoted(table.take('repeats'))}]"
    name = table.take("type")
    if name is None:
        return None
    for key, word in (("size_of", "SizeOf"), ("count_of", "CountOf")):
        if key in table.values:
            if name != "u32":
                raise ConversionError(f"{table.place}: `{key}` needs the type `u32`")
            return f"{word}<{table.take(key)}>"
    place = table.take("in")
    if place == "port":
        return f"{word_for(table.place, 'type', name, PORTS)}<{table.take('right')}>"
    if table.true("big_endian"):
        name = f"Be<{name}>"
    if table.true("list"):
        name = f"[{name}]"
    if "times" in table.values:
        name = f"[{name}; {table.take('times')}]"
    return f"Memory<{name}>" if place == "memory" else name


def field(table, depth):
    line, kind = table.take("name", "_"), type_of(table)
    if kind:
        line += f": {kind}"
    if "key" in table.values:
        line += f" = {table.take('key')}"
    front = table.front()
    values = [Declaration(value.front(), str(value.take("value"))) for value in table.tables("value")]
    return Declaration(front, line, listed(values, depth + 1))


def block(line, inside, front=(None, ())):
    return list(Declaration(front, line, inside).lines(end=""))


def braces(values):
    return "{ " + ", ".join(f"{key}: {literal(value)}" for key, value in values.items()) + " }"


def common(table):
    """Facts, rules and unknowns."""
    facts, rules = [], []
    for fact in table.tables("fact"):
        conditions = []
        for one in fact.tables("holds"):
            line = f"{braces(one.take('when'))} => {braces(one.take('then'))} count {one.take('count')}"
            conditions.append(line + (f" in {quoted(one.take('in'))}" if "in" in one.values else "") + ",")
        line = quoted(fact.take("text")) + (" holds" if conditions else "")
        facts.append(Declaration((None, fact.evidence()), line, conditions))
    for rule in table.tables("rule"):
        line = f"{rule.take('who')} {rule.take('level').lower()} {rule.take('id').replace('-', '_')}"
        rules += block(line, [quoted(rule.take("text"))], (rule.take("why"), rule.evidence()))
    unknowns = [quoted(unknown.take("text")) + "," for unknown in table.tables("unknown")]
    if facts:
        yield block("facts", listed(facts, 2))
    if rules:
        yield block("rules", rules)
    if unknowns:
        yield block("unknowns", unknowns)


def routine(name, table):
    ports = table.take("port")
    line = f"routine {name} = {table.take('id')} on {ports if isinstance(ports, str) else ', '.join(ports)}"
    if table.true("status_only"):
        line += " -> status"
    if table.true("one_way"):
        evidence = table.evidence("one_way_evidence")
        line += " -> " + (f"#[{evidence[0]}] " if evidence else "") + "none"
    blocks = []
    for way in ("request", "reply"):
        if way in table.values:
            blocks.append(block(way, listed([field(each, 2) for each in table.tables(way)], 2)))
    errors = []
    for error in table.tables("error"):
        attributes = error.evidence() + (["in_recordings"] if error.true("recorded") else [])
        errors.append(Declaration((error.take("when"), attributes), str(error.take("code"))))
    if errors:
        blocks.append(block("errors", listed(errors, 2)))
    return (table.take("summary"), table.evidence("summary_evidence")), line, [*blocks, *common(table)]


def definition(name, table):
    kind = table.take("kind")
    line = f"{KINDS.get(kind, kind)} {name}"
    if "wire" in table.values:
        text = table.take("wire")
        wire = re.fullmatch(r"(\w+)(?:\[(\d*)\])?", text) if isinstance(text, str) else None
        if wire is None:
            raise ConversionError(f"{table.place}: no form for `wire = {text!r}`")
        line += f": {wire[1]}" if wire[2] is None else f": [{wire[1]}; {wire[2]}]" if wire[2] else f": [{wire[1]}]"
    attributes = table.evidence() + table.switch("hex", "hex") + table.switch("counted", "tally")
    if "apple" in table.values:
        with Table(f"{table.place}, apple", table.take("apple")) as apple:
            attributes += apple.attribute("name", "apple") + [f"source = {apple.word('source', SOURCES)}"]
            attributes += apple.attribute("where", "found_in")
    members = [field(each, 1) for each in table.tables("field")]
    for value in table.tables("value"):
        number = f"1 << {value.take('bit')}" if "bit" in value.values else literal(value.take("value"))
        members.append(Declaration(value.front(), f"{value.take('name', '_')} = {number}"))
    if "other_values" in table.values:
        front = (table.take("other_values"), table.evidence("other_values_evidence"))
        members.append(Declaration(front, "others"))
    blocks = [list(listed(members, 1))] if members else []
    if "life" in table.values:
        with Table(f"{table.place}, life", table.take("life")) as life:
            texts = [f"{word}: {quoted(life.take(key))}," for key, word in LIFETIME.items() if key in life.values]
            blocks.append(block("lifetime", texts, (None, life.evidence())))
    return (table.take("summary"), attributes), line, [*blocks, *common(table)]


def form(name, table):
    kind = table.take("kind")
    line = f"{KINDS.get(kind, kind)} {name} from {table.word('sent_by', SENDERS)}"
    blocks = []
    if "from" in table.values:
        properties = [f"port: {table.take('from')}"]
        properties += [f"{key}: {table.take(key)}" for key in ("size", "mapped") if key in table.values]
        if "access" in table.values:
            properties.append(f"access: {table.word('access', ACCESS)}")
        attributes = table.evidence() + (["our_size"] if table.true("size_chosen") else [])
        blocks.append(block("page", [", ".join(properties)], (None, attributes)))
    for panel in table.tables("panel"):
        front = (panel.take("summary"), ["folded"] if panel.true("closed") else [])
        fields = [field(each, 2) for each in panel.tables("field")]
        blocks.append(block(f"layout {quoted(panel.take('title'))}", listed(fields, 2), front))
    if "examples" in table.values:
        blocks.append(block("examples", [f"{quoted(example)}," for example in table.take("examples")]))
    return (table.take("summary"), table.evidence("summary_evidence")), line, [*blocks, *common(table)]


def converted(folder, name, data):
    """The text of a definition, before the tool formats it. `folder` is the one that it is in, such as `types`."""
    with Table(f"{folder}/{name}", data) as table:
        convert_item = {"routines": routine, "types": definition, "formats": form}[folder]
        front, line, blocks = convert_item(name, table)
        inside = [line for each in blocks for line in ["", *each]]
        return "\n".join(Declaration(front, line, inside).lines(end="" if inside else ";")) + "\n"


def paths_of(definitions):
    """The files of routines, types and formats, below the folder of the definitions."""
    return [path.relative_to(definitions) for folder in FOLDERS for path in sorted((definitions / folder).rglob("*.toml"))]


def convert(definitions, out, tool):
    """Writes the definitions as .sky files, in the same folders. Gives the paths of their TOML files, and of those left out."""
    paths, left_out = [], []
    out.mkdir(parents=True, exist_ok=True)
    (out / "syntax.sky").write_text("syntax 1;\n", encoding="utf-8")
    for path in paths_of(definitions):
        try:
            data = read((definitions / path).read_text(encoding="utf-8"))
            if path.parts[0] == "formats" and data.get("kind") == "sequence":
                left_out.append(path)
                continue
            text = converted(path.parts[0], path.stem, data)
        except ConversionError as error:
            raise ConversionError(f"{path}: {error}") from error
        except (AttributeError, LookupError, TypeError, ValueError) as error:
            # Something that `protospec.py check` would tell more about, or no TOML.
            raise ConversionError(f"{path}: {type(error).__name__}: {error}") from error
        (out / path).parent.mkdir(parents=True, exist_ok=True)
        (out / path.with_suffix(".sky")).write_text(text, encoding="utf-8")
        paths.append(path)
    run(tool, "fmt", out)
    by_folder = ", ".join(f"{sum(path.parts[0] == each for path in paths)} {each}" for each in FOLDERS)
    print(f"converted {len(paths)} files: {by_folder}")
    if left_out:
        print(f"left out {len(left_out)} of the kind `sequence`: {', '.join(map(str, left_out))}")
    return paths, left_out


def run(tool, *arguments):
    result = subprocess.run([tool, *arguments], capture_output=True, text=True, encoding="utf-8")
    if result.returncode:
        raise ConversionError(f"`{Path(tool).name} {arguments[0]}` failed:\n{result.stderr}")
    return result.stdout


def differences(old, new, place=""):
    """Where two values differ, also in the kind of a number and in the order of a list."""
    if type(old) is not type(new):
        yield f"{place}: {old!r} is {new!r} now"
    elif isinstance(old, dict):
        for key in [*old, *(key for key in new if key not in old)]:
            if key not in old or key not in new:
                yield f"{place}.{key}: only in the {'new' if key in new else 'old'} data"
            else:
                yield from differences(old[key], new[key], f"{place}.{key}")
    elif isinstance(old, list) and len(old) == len(new):
        for index, (one, other) in enumerate(zip(old, new)):
            yield from differences(one, other, f"{place}[{index}]")
    elif old != new:
        yield f"{place}: {old!r} is {new!r} now"


def exported(definitions, left_out):
    """What `protospec.py export` writes without the formats that are left out."""
    table = protospec.load_table(definitions.resolve().parent / f"{protospec.BUILD}.tsv")
    loaded = protospec.load(definitions)
    for path in left_out:
        del loaded.formats[path.stem]
    return json.dumps(protospec.export(loaded, table), indent=1, ensure_ascii=False)


def exported_from(definitions, left_out, data):
    """The same if it reads this data in place of the TOML files."""
    original = protospec.read_toml

    def read_toml(path):
        relative = path.relative_to(definitions)
        if relative.parts[0] not in FOLDERS or relative in left_out:
            return original(path)
        # The caller changes what it gets.
        return json.loads(json.dumps(data[relative.with_suffix("").as_posix()]))

    protospec.read_toml = read_toml
    try:
        return exported(definitions, left_out)
    finally:
        protospec.read_toml = original


def compare(definitions, tool):
    """Converts everything, and gives what is lost or different."""
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder)
        paths, left_out = convert(definitions, out, tool)
        run(tool, "check", out)
        run(tool, "fmt", "--check", out)
        data = json.loads(run(tool, "json", out))
    old = {path.with_suffix("").as_posix(): protospec.read_toml(definitions / path) for path in paths}
    problems = list(differences(old, data))
    print(f"the data of {sum(old[key] == data.get(key) for key in old)} files is the same")
    if not problems:
        before, after = exported(definitions, left_out), exported_from(definitions, left_out, data)
        print(f"the export has {len(before.encode())} bytes, and {len(after.encode())} from the new files")
        if before != after:
            problems.append("the export is not the same")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("convert")
    one.add_argument("definitions", type=Path)
    one.add_argument("out", type=Path)
    one.add_argument("--tool", required=True, help="the program `skylight-idl`")
    one = commands.add_parser("compare")
    one.add_argument("definitions", type=Path)
    one.add_argument("--tool", required=True, help="the program `skylight-idl`")
    args = parser.parse_args()
    try:
        if args.command == "convert":
            convert(args.definitions, args.out, args.tool)
            return 0
        problems = compare(args.definitions, args.tool)
    except (ConversionError, protospec.DefinitionError, OSError) as error:
        problems = [str(error)]
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
