"""Tests of the temporary converter. They go with it (SugarplumProject/sugarplum#222). `just compare-sky` tests all definitions."""
import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import protospec
import toml_to_sky
from test_protospec import FILES, TABLE

ROUTINE = """
    id = 0x64
    port = ["service", "session"]
    one_way = true
    one_way_evidence = "binary"
    summary = "Moves a thing."
    [[request]]
    name = "things"
    type = "ThingId"
    in = "memory"
    list = true
    meaning = "The \\"things\\"."
    counted = false
    evidence = "mac"
    [[request]]
    type = "u32"
    count_of = "things"
    max = 0x10
    unknown = ""
    evidence = "run"
    [[error]]
    code = 1000
    when = "It is gone."
    recorded = true
    evidence = "public"
    [[fact]]
    text = "It moves."
    evidence = "mac"
    [[fact.holds]]
    when = { things = 0x2F, "reply.x" = 24.0 }
    then = { shape = "empty" }
    count = 7
    in = "dock"
    [[rule]]
    id = "wait-first"
    who = "client"
    level = "MUST NOT"
    text = "wait"
    why = "It is slow."
    evidence = "binary"
    [[unknown]]
    text = "Why."
    """

ROUTINE_SKY = """\
/// Moves a thing.
routine MoveThing = 0x64 on service, session -> #[binary] none {

request {
/// The "things".
#[recorded, tally = false]
things: Memory<[ThingId]>,
#[tested, unknown, max = 0x10]
_: CountOf<things>,
}

errors {
/// It is gone.
#[header, in_recordings]
1000,
}

facts {
#[recorded]
"It moves." holds {
{ things: 0x2F, reply.x: 24.0 } => { shape: "empty" } count 7 in "dock",
},
}

rules {
/// It is slow.
#[binary]
client must not wait_first {
"wait"
}
}

unknowns {
"Why.",
}
}
"""

TYPE = """
    kind = "bytes"
    wire = "u8[16]"
    summary = "A thing."
    evidence = "mac"
    [apple]
    name = "Thing"
    source = "public"
    where = "Thing.h"
    [life]
    made_by = "A."
    after = "B."
    evidence = "binary"
    """

TYPE_SKY = """\
/// A thing.
#[recorded, apple = "Thing", source = header, found_in = "Thing.h"]
blob Thing: [u8; 16] {

#[binary]
lifetime {
made_by: "A.",
after_end: "B.",
}
}
"""

FORMAT = """
    kind = "memory"
    sent_by = "both"
    from = "GetThing.page"
    size = 0x400
    size_chosen = true
    access = "read and write"
    evidence = "binary"
    examples = ["One.two"]
    [[panel]]
    title = "All"
    closed = true
    [[panel.field]]
    name = "at"
    type = "f32"
    big_endian = true
    times = 2
    key = 56
    evidence = "mac"
    [[panel.field]]
    name = "kind"
    bits = [0, 3]
    evidence = "mac"
    [[panel.field.value]]
    value = 1
    meaning = "One."
    evidence = "mac"
    """

FORMAT_SKY = """\
shmem Board from server, client {

#[binary, our_size]
page {
port: GetThing.page, size: 0x400, access: read_write
}

#[folded]
layout "All" {
#[recorded]
at: [Be<f32>; 2] = 56,
#[recorded, bits(0..=3)]
kind {
/// One.
#[recorded]
1,
},
}

examples {
"One.two",
}
}
"""


class Conversion(unittest.TestCase):
    maxDiff = None

    def convert(self, folder, name, text):
        return toml_to_sky.converted(folder, name, toml_to_sky.read(text.replace("\n    ", "\n")))

    def test_each_key_has_a_form(self):
        for folder, name, old, new in (
            ("routines", "MoveThing", ROUTINE, ROUTINE_SKY),
            ("types", "Thing", TYPE, TYPE_SKY),
            ("formats", "Board", FORMAT, FORMAT_SKY),
        ):
            with self.subTest(name):
                self.assertEqual(self.convert(folder, name, old), new)

    def test_a_key_without_a_form_is_an_error(self):
        for old, extra, message in (
            ("[[unknown]]", 'color = "red"\n    [[unknown]]', "rule 1: no form for 'color'"),
            ("one_way = true", "one_way = false", "no form for `one_way = false`"),
            ("list = true", "list = false", "no form for `list = false`"),
            ('type = "u32"', 'type = "u16"', "needs the type `u32`"),
            ('evidence = "run"', 'evidence = "guess"', "request 2: no form for `evidence = 'guess'`"),
        ):
            with self.subTest(extra), self.assertRaisesRegex(toml_to_sky.ConversionError, message):
                self.convert("routines", "MoveThing", ROUTINE.replace(old, extra))
        for wire in ('"u8[16"', '"u8[4][4]"', '""', "8"):
            text = f'kind = "id"\nwire = {wire}\nsummary = "A."\nevidence = "mac"\n'
            with self.subTest(wire), self.assertRaisesRegex(toml_to_sky.ConversionError, "types/Thing: no form for `wire = "):
                self.convert("types", "Thing", text)

    def test_a_sequence_is_left_out(self):
        sequence = 'kind = "sequence"\nsent_by = "client"\n[[part]]\ntitle = "Draw"\n'
        with tempfile.TemporaryDirectory() as folder:
            definitions, out, said = Path(folder, "definitions"), Path(folder, "out"), io.StringIO()
            (definitions / "formats").mkdir(parents=True)
            (definitions / "formats" / "Drawing.toml").write_text(sequence)
            (definitions / "formats" / "Board.toml").write_text('kind = "record"\nsent_by = "server"\n')
            with contextlib.redirect_stdout(said):
                paths, left_out = toml_to_sky.convert(definitions, out, shutil.which("true"))
            self.assertEqual((paths, left_out), ([Path("formats/Board.toml")], [Path("formats/Drawing.toml")]))
            self.assertEqual(sorted(path.name for path in out.rglob("*.sky")), ["Board.sky", "syntax.sky"])
            self.assertIn("converted 1 files: 0 routines, 0 types, 1 formats\n", said.getvalue())
            self.assertIn("left out 1 of the kind `sequence`: formats/Drawing.toml\n", said.getvalue())
        # Nothing else is left out.
        with self.assertRaisesRegex(toml_to_sky.ConversionError, "no form for 'part'"):
            self.convert("formats", "Drawing", sequence.replace("sequence", "record"))

    def test_a_comment_is_an_error(self):
        for text, line in (
            ("# Why.\nhex = true", 1),
            ("hex = true # why", 1),
            ("hex = true# why", 1),
            ("a = 1\n  # why", 2),
            ('a = "b" # why', 1),
            ('a = "\\\\" # "', 1),
            ("a = 'b\\' # why", 1),
            ("a = [\n  1, # why\n]", 2),
            ('a = """\nb"""', 1),
            ("a = '''b'''", 1),
        ):
            with self.subTest(text), self.assertRaisesRegex(toml_to_sky.ConversionError, f"line {line}: a comment"):
                toml_to_sky.read(text)
        # A `#` in a text is none.
        text = """a = "# b"\nc = "\\"# d"\ne = '"# 0x1'\nf = ""\n"g#" = 1\n"""
        self.assertEqual(toml_to_sky.read(text), {"a": "# b", "c": '"# d', "e": '"# 0x1', "f": "", "g#": 1})

    def test_an_error_names_the_file(self):
        good = 'kind = "id"\nwire = "u32"\nsummary = "A."\nevidence = "mac"\n'
        for text, message in (
            (good.replace("mac", "guess"), "no form for `evidence = 'guess'`"),
            (good.replace("u32", "u32[["), "no form for `wire = "),
            (good + "hex = true # why\n", "line 5: a comment"),
            (good + "x =\n", "TOMLDecodeError: "),
            (good + "apple = 1\n", "TypeError: "),
        ):
            with self.subTest(message), tempfile.TemporaryDirectory() as folder:
                path = Path(folder, "definitions", "types", "Thing.toml")
                path.parent.mkdir(parents=True)
                path.write_text(text)
                with self.assertRaises(toml_to_sky.ConversionError) as raised:
                    # It stops before it runs the tool.
                    toml_to_sky.convert(path.parent.parent, Path(folder, "out"), "no-tool")
                self.assertTrue(str(raised.exception).startswith("types/Thing.toml: "), raised.exception)
                self.assertIn(message, str(raised.exception))

    def test_an_integer_keeps_its_spelling(self):
        data = toml_to_sky.read('a = 0x0F\nb = -5\nc = [1, 0x2]\nd = "x = 0x3"\ne = 1.5\nf = true\n')
        self.assertEqual([str(data["a"]), str(data["b"]), *map(str, data["c"])], ["0x0F", "-5", "1", "0x2"])
        self.assertEqual(data, {"a": 15, "b": -5, "c": [1, 2], "d": "x = 0x3", "e": 1.5, "f": True})
        self.assertIs(data["f"], True)

    def test_empty_lines_between_tall_declarations(self):
        """One declaration with several lines of attributes is enough for its whole list."""
        field = '\n[[panel.field]]\nname = "a"\ntype = "u32"\nevidence = "mac"\nnote = "{}"\n'
        for length, is_open in ((40, False), (90, True)):
            text = 'kind = "record"\nsent_by = "server"\n[[panel]]\ntitle = "All"' + field.format("x") + field.format("x" * length)
            self.assertEqual("a: u32,\n\n#[" in self.convert("formats", "Thing", text), is_open)


class Comparison(unittest.TestCase):
    def test_every_difference_is_found(self):
        for old, new, wanted in (
            ({"a": [1, 2]}, {"a": [1, 2]}, []),
            ({"a": 1}, {"a": 1.0}, [".a: 1 is 1.0 now"]),
            ({"a": 1}, {"a": True}, [".a: 1 is True now"]),
            ({"a": [1, 2]}, {"a": [2, 1]}, [".a[0]: 1 is 2 now", ".a[1]: 2 is 1 now"]),
            ({"a": [1]}, {"a": [1, 2]}, [".a: [1] is [1, 2] now"]),
            ({"a": 1}, {"b": 1}, [".a: only in the old data", ".b: only in the new data"]),
        ):
            self.assertEqual(list(toml_to_sky.differences(old, new)), wanted)

    def test_the_export_is_made_from_the_new_data(self):
        with tempfile.TemporaryDirectory() as folder:
            definitions = Path(folder, "definitions")
            for name, text in FILES.items():
                path = definitions / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            Path(folder, f"{protospec.BUILD}.tsv").write_text(TABLE)
            paths = toml_to_sky.paths_of(definitions)
            data = {path.with_suffix("").as_posix(): protospec.read_toml(definitions / path) for path in paths}
            before = toml_to_sky.exported(definitions, [])
            self.assertEqual(toml_to_sky.exported_from(definitions, [], data), before)
            data["types/ThingId"]["summary"] = "Changed."
            after = json.loads(toml_to_sky.exported_from(definitions, [], data))
            self.assertEqual(after["types"]["ThingId"]["summary"], "Changed.")
            # The original function is back.
            self.assertEqual(toml_to_sky.exported(definitions, []), before)
            # A file that is left out is in neither of the two.
            sequence = 'kind = "sequence"\nsent_by = "client"\nsummary = "A."\nsummary_evidence = "mac"\n'
            (definitions / "formats").mkdir(exist_ok=True)
            (definitions / "formats" / "Drawing.toml").write_text(sequence)
            left_out = [Path("formats/Drawing.toml")]
            self.assertIn("Drawing", json.loads(toml_to_sky.exported(definitions, []))["formats"])
            self.assertEqual(toml_to_sky.exported(definitions, left_out), before)
            self.assertNotIn("Drawing", json.loads(toml_to_sky.exported_from(definitions, left_out, data))["formats"])


if __name__ == "__main__":
    unittest.main()
