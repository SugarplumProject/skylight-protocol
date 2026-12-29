"""Tests of the layouts, the decoding and the counting, on small definitions and on the real ones."""
import tempfile
import unittest
from pathlib import Path

import protospec
import recordings

FILES = {
    "syntax.sky": "syntax 2;\n",
    "recordings.toml": """
        [one]
        files = ["rec-a", "rec-b"]
        recorded = 2026-12-21
        about = "Two runs."
        """,
    "types/ThingId.sky": """
        /// Names a thing, as [GetThing] gets it.
        #[recorded, tally = false]
        id ThingId: u32;
        """,
    "types/Mode.sky": """
        /// How it is.
        #[binary]
        enum Mode: u8 {
            /// On.
            #[binary] ON = 1,
            /// Taken.
            #[binary, unknown] _ = 2,
        }
        """,
    "types/PropertyList.sky": """
        /// A [list](format:lists).
        #[recorded]
        blob PropertyList: bplist00;
        """,
    "routines/things/GetThing.sky": """
        /// Gets a thing.
        routine GetThing = 100 on connection {
            request {
                #[recorded] thing: ThingId,
            }

            reply {
                /// How it is, see [Mode].
                #[binary] mode: Mode,
            }

            errors {
                /// No such `thing`.
                #[recorded] 1000,
            }

            facts {
                #[recorded] "It answers." holds {
                    { thing: 7 } => { mode: 1 } count 2,
                },
            }

            rules {
                /// The client waits.
                #[binary]
                server must answer { "answer" }
            }
        }
        """,
    "routines/things/SetName.sky": """
        /// Names a thing.
        routine SetName = 101 on connection -> #[tested] none {
            request {
                #[recorded] value: Memory<PropertyList>,
                /// Which one.
                #[recorded, max = 16] key: str,
                /// Its size.
                #[recorded] value_size: SizeOf<value>,
            }
        }
        """,
    "routines/things/SetThings.sky": """
        /// Sets things.
        routine SetThings = 102 on connection -> #[tested] none {
            request {
                /// How many.
                #[binary, max = 8] count: CountOf<things>,
                #[recorded] things: [ThingId],
                #[inferred, unknown] _: u32,
            }
        }
        """,
    "counts/one.toml": """
        [GetThing]
        samples = 3
        refused = { 1000 = 1 }
        [GetThing.reply]
        mode = { values = [[1, 2]] }
        [SetName]
        samples = 0
        [SetThings]
        samples = 0
        """,
    "vectors/GetThing.toml": """
        [[vector]]
        name = "seven"
        title = "thing 7"
        from = "recorded"
        recording = "rec-a"
        request = "12110000 24000000 00000000 00000000 00000000 64000000 00000000 01000000 07000000"
        reply = "12000000 28000000 00000000 00000000 00000000 c8000000 00000000 01000000 00000000 01aaaaaa"
        """,
}

RECORDING = """\
1 begin
2 req _XGetThing tid=1 id=100 size=36 bits=0x1112 remote=0x1c local=0xaa

             0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f  0123456789abcdef
         0: 12 11 00 00 24 00 00 00 1c 00 00 00 aa 00 00 00  ....$...........
        10: 00 00 00 00 64 00 00 00 00 00 00 00 01 00 00 00  ....d...........
        20: 07 00 00 00                                      ....

2 rep _XGetThing tid=1 id=200 size=40 bits=0x12 retcode=0
         0: 12 00 00 00 28 00 00 00 1c 00 00 00 00 00 00 00  ....(...........
        10: 00 00 00 00 c8 00 00 00 00 00 00 00 01 00 00 00  ................
        20: 00 00 00 00 01 aa aa aa                          ........
"""
# A routine with everything that GetThing has not: a structure, an array of them in the reply's memory, a type several times.
POINTS = {
    "types/Point.sky": """
        /// A point.
        #[recorded]
        struct Point<T> {
            #[recorded] x: T,
            #[recorded] y: T,
        }
        """,
    "types/Points.sky": """
        /// Points on the screen.
        #[recorded]
        unit Points;
        """,
    "routines/things/GetPoints.sky": """
        /// Gets points.
        routine GetPoints = 103 on connection, session {
            request {
                /// Where to start.
                #[recorded] from: Point<Points<i32>>,
                #[inferred, unknown] _: [u32; 2],
            }

            reply {
                /// All of them.
                #[recorded] points: Memory<[Point<Points<i32>>]>,
                /// How many.
                #[recorded] count: CountOf<points>,
            }
        }
        """,
    "vectors/GetPoints.toml": """
        [[vector]]
        name = "two"
        title = "two points"
        from = "recorded"
        recording = "rec-a"
        request = "12110000 30000000 00000000 00000000 00000000 67000000 00000000 01000000 01000000 02000000 00000000 00000000"
        reply = """ + '"""' + """
        12000080 38000000 00000000 00000000 00000000 cb000000 01000000 00000000 00000000 00010001 10000000 00000000 01000000
        02000000
        """ + '"""' + """
        reply_memory = ["01000000 02000000 03000000 ffffffff"]
        """,
}

REFUSED = """\
3 req _XGetThing tid=1 id=100 size=36 bits=0x1112 remote=0x1c local=0xaa
         0: 12 11 00 00 24 00 00 00 1c 00 00 00 aa 00 00 00  ....$...........
        10: 00 00 00 00 64 00 00 00 00 00 00 00 01 00 00 00  ....d...........
        20: 08 00 00 00                                      ....
3 rep _XGetThing tid=1 id=200 size=36 bits=0x12 retcode=1000
         0: 12 00 00 00 24 00 00 00 1c 00 00 00 00 00 00 00  ....$...........
        10: 00 00 00 00 c8 00 00 00 00 00 00 00 01 00 00 00  ................
        20: e8 03 00 00                                      ....
"""


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        for name, text in FILES.items():
            self.write(name, text)

    def write(self, name, text):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def load(self):
        return protospec.load(self.folder)


class Layouts(Case):
    def test_types_with_an_argument(self):
        types = protospec.Types(
            {
                "Pid": {"kind": "id", "wire": "i32"},
                "Points": {"kind": "unit"},
                "Point": {"kind": "struct", "parameter": "T", "field": [{"name": "x", "type": "T"}, {"name": "y", "type": "T"}]},
                "Line": {"kind": "struct", "parameter": "T", "field": [{"name": "from", "type": "Point<T>"}, {"name": "to", "type": "Point<T>"}]},
                "Region": {"kind": "bytes", "wire": "[i32]", "parameter": "U"},
            }
        )
        found = [protospec.on_wire(name, types) for name in ("Pid", "Pid<u32>", "Bool<u8>", "Points<f64>", "Point<Points<f32>>", "Line<Points<i32>>")]
        self.assertEqual(found, ["i32", "u32", "u8", "f64", "f32[2]", "i32[4]"])
        self.assertTrue(protospec.is_bytes({"type": "Region<Points>"}, types))
        self.assertIn("Point<Points<f32>>", types)
        self.assertNotIn("Rect<Points<f32>>", types)
        self.assertEqual(protospec.read_value("Line<Points<i32>>", types, bytes(range(0, 1)) + bytes(15)), [[0, 0], [0, 0]])
        self.assertEqual(protospec.member_at("Line<Points<i32>>", ["to", "y"], types), (1, 1))
        self.assertEqual(protospec.member_at("Pid", [], types), ())
        self.assertIsNone(protospec.member_at("Pid", ["y"], types))

    def test_offsets_follow_from_order_and_types(self):
        message = protospec.layout(self.load(), "SetName", "request")
        self.assertEqual(
            [(part.name, part.offset()) for part in message.parts],
            [("header", "0"), ("count", "24"), ("value", "28"), ("NDR", "44"), ("key_offset", "52"), ("key_length", "56"), ("key", "60"), ("value_size", "60 + n")],
        )
        self.assertEqual((message.least, message.most), (64, 80))
        message = protospec.layout(self.load(), "SetThings", "request")
        self.assertEqual([part.offset() for part in message.fields()], ["32", "36", "36 + 4n"])
        self.assertEqual(message.fields()[-1].name, "unknown_36")

    def test_a_byte_is_followed_by_padding(self):
        message = protospec.layout(self.load(), "GetThing", "reply")
        self.assertEqual([(part.name, part.at, part.size) for part in message.parts[-2:]], [("mode", 36, 1), ("padding", 37, 3)])
        self.assertEqual(message.most, 40)
        self.assertIsNone(protospec.layout(self.load(), "SetName", "reply"))

    def test_a_message_of_varying_length_is_read(self):
        definitions = self.load()
        head = "00110080 44000000 00000000 00000000 00000000 65000000 01000000 00000000 00000000 01010001 2a000000 00000000 01000000"
        data = bytes.fromhex(head + "00000000 03000000 61620000 2a000000")
        plist = bytes.fromhex("62706c6973743030 09 08" + "0000000000000101 0000000000000001 0000000000000000 0000000000000009")
        values = {piece.part.name: piece.value for piece in protospec.decode(definitions, protospec.layout(definitions, "SetName", "request"), data, [plist])}
        self.assertEqual((values["key"], values["value_size"], values["value"]), ("ab", 42, "true"))
        with self.assertRaises(protospec.DefinitionError):
            protospec.decode(definitions, protospec.layout(definitions, "SetName", "request"), data + bytes(4), [plist])

    def test_structures_and_an_array_in_the_memory_of_a_reply(self):
        for name, text in POINTS.items():
            self.write(name, text)
        definitions = self.load()
        request = protospec.layout(definitions, "GetPoints", "request")
        self.assertEqual([(part.name, part.at, part.size) for part in request.fields()], [("from", 32, 8), ("unknown_40", 40, 8)])
        vector = protospec.read_vector(definitions, "GetPoints", definitions.vectors["GetPoints"][0])
        values = {piece.part.name: piece.value for piece in vector.request + vector.reply}
        self.assertEqual((values["from"], values["points"], values["count"]), ([1, 2], [[1, 2], [3, -1]], 2))

    def test_regions_in_words(self):
        box = "00000080 02000000 00000000 04000000 0a000000 00050000 18000000 02000000 ffffff7f"
        self.assertEqual(protospec.region_text(bytes.fromhex(box)), "1270×24 at (10, 0)")
        self.assertEqual(protospec.region_text(bytes.fromhex("00000080 02000000 ffffff7f")), "empty")
        self.assertIsNone(protospec.region_text(b"abcd"))


class Formats(unittest.TestCase):
    """The real definitions, since three of the formats have a reader of their own."""

    def setUp(self):
        self.definitions = protospec.load(Path(__file__).resolve().parent.parent / "definitions")

    def test_every_example_is_read_to_its_last_byte(self):
        seen = set()
        for name in self.definitions.formats:
            for _, data in protospec.format_examples(self.definitions, name):
                pieces = protospec.read_format(self.definitions, name, data)
                self.assertEqual(b"".join(piece.data for piece in pieces), data)
                seen.add(name)
        self.assertEqual(seen, {"Region", "Wakeup", "EventStream", "Event", "Notification"})

    def test_the_words_of_a_region_have_names(self):
        data = next(protospec.format_examples(self.definitions, "Region"))[1]
        names = [piece.part.name for piece in protospec.read_format(self.definitions, "Region", data)]
        self.assertEqual(names, ["start", "count", "y", "count", "x", "x", "y", "count", "end"])

    def test_the_fields_of_an_event_are_found_by_their_key(self):
        data = next(protospec.format_examples(self.definitions, "Event"))[1]
        pieces = {piece.part.name: piece for piece in protospec.read_format(self.definitions, "Event", data)}
        self.assertEqual((pieces["format"].value, pieces["type"].value, pieces["location"].value), (3, 8, [640, 400]))
        # A field without a name is named after its number, and one without a definition too, in another way.
        self.assertEqual(pieces["unknown_53"].part.field["key"], 53)
        event = bytes.fromhex("00000003 c8400100 07000000")
        undefined = protospec.read_format(self.definitions, "Event", event)[1]
        self.assertEqual((undefined.part.name, undefined.part.field, undefined.value), ("field_200", None, 7))
        with self.assertRaisesRegex(protospec.DefinitionError, "ends before its field"):
            protospec.read_format(self.definitions, "Event", data[:-1])
        with self.assertRaisesRegex(protospec.DefinitionError, "values of type 8"):
            protospec.read_format(self.definitions, "Event", data[:4] + bytes.fromhex("35800100 03000000"))
        with self.assertRaisesRegex(protospec.DefinitionError, "middle of a record"):
            protospec.read_format(self.definitions, "EventStream", bytes(7))

    def test_an_event_can_have_bytes_and_signed_integers(self):
        data = next(data for vector, data in protospec.format_examples(self.definitions, "Event") if vector["name"] == "scroll")
        pieces = {piece.part.name: piece for piece in protospec.read_format(self.definitions, "Event", data)}
        self.assertEqual((pieces["type"].value, pieces["scroll_lines"].value, pieces["scroll_fixed_lines"].value, pieces["scroll_points"].value), (22, -1, -6554, -1))
        self.assertEqual(len(pieces["device_event"].data), 4 + 236)
        self.assertEqual(pieces["device_event"].value, pieces["device_event"].data[4:].hex())
        # The bytes have no padding, whatever their number.
        event = bytes.fromhex("00000003 6d100300 010203 0b400100 ffffffff")
        self.assertEqual([piece.value for piece in protospec.read_format(self.definitions, "Event", event)], [3, "010203", -1])
        with self.assertRaisesRegex(protospec.DefinitionError, "field 109 has 1 u32, and its definition says 1 u8"):
            protospec.read_format(self.definitions, "Event", bytes.fromhex("00000003 6d400100 01000000"))

    def test_a_page_has_gaps(self):
        page = self.definitions.formats["EventSource"]
        layout = protospec.panel_layout(self.definitions, page["panel"][0], page["size"])
        self.assertEqual([(part.role, part.at, part.size) for part in layout.parts], [("gap", 0, 0x194), ("number", 0x194, 32), ("gap", 0x1B4, 0x214)])

    def test_an_event_field_elsewhere_is_that_of_event(self):
        field = self.definitions.formats["StatusItemEvents"]["panel"][2]["field"][4]
        self.assertEqual((field["name"], field["type"], field["times"], field["big_endian"]), ("location", "DesktopPoints<f32>", 2, True))


class Recordings(Case):
    def verify(self, second=RECORDING + REFUSED):
        paths = []
        for name, text in (("rec-a", RECORDING), ("rec-b", second)):
            self.write(f"{name}/ws-dtrace.txt", text)
            paths.append(self.folder / name / "ws-dtrace.txt")
        return recordings.verify(self.load(), paths)

    def test_true_counts_pass(self):
        self.assertEqual(self.verify(), [])

    def test_a_message_of_the_server_is_found(self):
        send = "4 send tid=1 id=0 size=24 bits=0x130013 remote=0x5 local=0x0\n 0: 13 00 13 00 18 00 00 00 05 00 00 00 00 00 00 00\n 10: 03 0a 00 00 00 00 00 00\n"
        calls = recordings.read_calls(RECORDING + send)
        message = "13001300 18000000 00000000 00000000 00000000 00000000"
        self.assertTrue(recordings.is_recorded("Wakeup", {"message": message}, calls))
        self.assertFalse(recordings.is_recorded("Wakeup", {"message": message.replace("18", "19")}, calls))

    def test_wrong_ones_do_not(self):
        found = "\n".join(self.verify(RECORDING + RECORDING.replace("01 aa aa aa", "02 aa aa aa")))
        self.assertIn("GetThing: `one` `refused` is None, and counts/ has {'1000': 1}", found)
        self.assertIn("GetThing: `one` reply `mode` is {'values': [[1, 2], [2, 1]]}", found)
        self.assertIn("2 of 3 samples fit", found)
        self.assertIn("`one` `samples` is 2, and counts/ has 3", "\n".join(self.verify(RECORDING)))
        self.write("vectors/GetThing.toml", FILES["vectors/GetThing.toml"].replace("01aaaaaa", "01000000"))
        self.assertIn("rec-a has no such call", "\n".join(self.verify()))

    def test_the_counts_are_written(self):
        before = {name: (self.folder / name).read_text() for name in FILES}
        self.write("counts/one.toml", "")
        self.assertIn("was not counted yet", "\n".join(self.verify()))
        paths = [self.folder / name for name in ("rec-a", "rec-b")]
        self.assertEqual(list(recordings.write(self.load(), self.folder, paths)), [self.folder / "counts/one.toml"])
        self.assertEqual(self.verify(), [])
        self.assertEqual(self.load().counts["one"], protospec.tomllib.loads(before.pop("counts/one.toml")))
        # Nothing else is touched, and a second run changes nothing.
        self.assertEqual(before, {name: (self.folder / name).read_text() for name in before})
        written = (self.folder / "counts/one.toml").read_text()
        list(recordings.write(self.load(), self.folder, paths))
        self.assertEqual((self.folder / "counts/one.toml").read_text(), written)

    def test_an_incomplete_group_is_not_written(self):
        self.verify()
        with self.assertRaisesRegex(protospec.DefinitionError, "needs all of rec-a, rec-b"):
            list(recordings.write(self.load(), self.folder, [self.folder / "rec-a"]))

    def test_a_field_with_many_values_has_only_their_number(self):
        messages = [{"x": number} for number in range(9)]
        self.assertEqual(recordings.count_field("x", messages, [set()] * 9), {"distinct": 9})
        self.assertEqual(recordings.count_field("x", messages[:2], [set(), {"x"}]), {"values": [[0, 1]], "not_saved": 1})

    def test_a_text_is_not_written_unless_a_definition_says_so(self):
        definitions = self.load()
        self.assertFalse(definitions.is_counted({"name": "key", "type": "str"}))
        self.assertTrue(definitions.is_counted({"name": "key", "type": "str", "counted": True}))
        self.assertFalse(definitions.is_counted({"name": "value", "type": "PropertyList", "in": "memory"}))
        self.assertFalse(definitions.is_counted({"name": "thing", "type": "ThingId"}))
        self.assertTrue(definitions.is_counted({"name": "count", "type": "u32"}))

    def test_a_group_needs_all_of_its_recordings(self):
        self.write("rec-a/ws-dtrace.txt", RECORDING)
        self.assertIn("needs all of rec-a, rec-b", "\n".join(recordings.verify(self.load(), [self.folder / "rec-a"])))


if __name__ == "__main__":
    unittest.main()
