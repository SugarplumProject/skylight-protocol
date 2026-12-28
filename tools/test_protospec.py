"""Tests of the tool on small definitions of its own: that good ones pass, and that every check fires on a bad one."""
import json
import tempfile
import unittest
from pathlib import Path

import protospec
import recordings

TABLE = """\
# A comment.
subsystem\tmsgh_id\treply_id\troutine\targc\tdescr_count\tmax_reply_size\tmin_request_size\tmax_request_size\trequest_size_kind\trequest_complex
S\t100\t200\tGetThing\t3\t0\t40\t36\t36\tfixed\tno
S\t101\t201\tSetName\t3\t0\t36\t64\t80\tvariable\tyes
S\t102\t202\tSetThings\t3\t0\t36\t40\t72\tvariable\tno
"""

FILES = {
    "recordings.toml": """
        [one]
        files = ["rec-a", "rec-b"]
        recorded = 2026-12-21
        about = "Two runs."
        """,
    "types/ThingId.toml": """
        kind = "id"
        wire = "u32"
        counted = false
        summary = "Names a thing, as [GetThing] gets it."
        evidence = "mac"
        """,
    "types/Mode.toml": """
        kind = "enum"
        wire = "u8"
        summary = "How it is."
        evidence = "binary"
        [[value]]
        value = 1
        name = "ON"
        meaning = "On."
        evidence = "binary"
        [[value]]
        value = 2
        unknown = "Taken."
        evidence = "binary"
        """,
    "types/PropertyList.toml": """
        kind = "bytes"
        wire = "bplist00"
        summary = "A [list](format:lists)."
        evidence = "mac"
        """,
    "routines/things/GetThing.toml": """
        id = 100
        port = "connection"
        summary = "Gets a thing."
        [[request]]
        name = "thing"
        type = "ThingId"
        evidence = "mac"
        [[reply]]
        name = "mode"
        type = "Mode"
        meaning = "How it is, see [Mode]."
        evidence = "binary"
        [[error]]
        code = 1000
        when = "No such `thing`."
        evidence = "mac"
        [[fact]]
        text = "It answers."
        evidence = "mac"
        holds = [{ when = { thing = 7 }, then = { mode = 1 }, count = 2 }]
        [[rule]]
        id = "answer"
        who = "server"
        level = "MUST"
        text = "answer"
        why = "The client waits."
        evidence = "binary"
        """,
    "routines/things/SetName.toml": """
        id = 101
        port = "connection"
        one_way = true
        one_way_evidence = "run"
        summary = "Names a thing."
        [[request]]
        name = "value"
        type = "PropertyList"
        in = "memory"
        evidence = "mac"
        [[request]]
        name = "key"
        type = "str"
        max = 16
        meaning = "Which one."
        evidence = "mac"
        [[request]]
        name = "value_size"
        type = "u32"
        size_of = "value"
        meaning = "Its size."
        evidence = "mac"
        """,
    "routines/things/SetThings.toml": """
        id = 102
        port = "connection"
        one_way = true
        one_way_evidence = "run"
        summary = "Sets things."
        [[request]]
        name = "count"
        type = "u32"
        count_of = "things"
        max = 8
        meaning = "How many."
        evidence = "binary"
        [[request]]
        name = "things"
        type = "ThingId"
        list = true
        evidence = "mac"
        [[request]]
        type = "u32"
        unknown = ""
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
    "types/Point.toml": """
        kind = "struct"
        summary = "A point."
        evidence = "mac"
        [[field]]
        name = "x"
        type = "i32"
        evidence = "mac"
        [[field]]
        name = "y"
        type = "i32"
        evidence = "mac"
        """,
    "routines/things/GetPoints.toml": """
        id = 103
        port = ["connection", "session"]
        summary = "Gets points."
        [[request]]
        name = "from"
        type = "Point"
        meaning = "Where to start."
        evidence = "mac"
        [[request]]
        type = "u32"
        times = 2
        unknown = ""
        [[reply]]
        name = "points"
        type = "Point"
        in = "memory"
        list = true
        meaning = "All of them."
        evidence = "mac"
        [[reply]]
        name = "count"
        type = "u32"
        count_of = "points"
        meaning = "How many."
        evidence = "mac"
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
        self.write("table.tsv", TABLE)

    def write(self, name, text):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def load(self):
        return protospec.load(self.folder)

    def export(self):
        return protospec.export(self.load(), protospec.load_table(self.folder / "table.tsv"))

    def problems(self):
        return protospec.check(self.load(), protospec.load_table(self.folder / "table.tsv"))

    def broken(self, name, old, new, expected):
        """Change one text in a file, and expect a problem that says so."""
        text = FILES[name]
        self.assertIn(old, text)
        self.write(name, text.replace(old, new, 1))
        problems = self.problems()
        self.write(name, text)
        self.assertTrue(any(expected in problem for problem in problems), f"{expected!r} not in {problems}")


class Layouts(Case):
    def test_good_definitions_have_no_problems(self):
        self.assertEqual(self.problems(), [])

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
        self.write("table.tsv", TABLE + "S\t103\t203\tGetPoints\t3\t1\t56\t48\t48\tfixed\tno\n")
        self.assertEqual(self.problems(), [])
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

    def test_the_export_has_layouts_and_texts(self):
        self.write("routines/things/SetThings.toml", FILES["routines/things/SetThings.toml"] + 'note = "Always 1."\n')
        text = json.dumps(self.export())
        export = json.loads(text)
        self.assertEqual(export["format"], protospec.EXPORT_FORMAT)
        routine = export["routines"]["GetThing"]
        self.assertEqual(routine["summary"], "Gets a thing.")
        self.assertEqual(routine["errors"], [{"code": 1000, "when": "No such `thing`.", "evidence": "mac", "refused": {"one": 1}}])
        mode = {"name": "mode", "at": 36, "type": "Mode", "wire": "u8", "meaning": "How it is, see [Mode].", "evidence": "binary", "seen": {"values": [[1, 2]]}}
        self.assertEqual(routine["reply"]["fields"][0], mode)
        self.assertEqual(routine["request"]["fields"][0], {"name": "thing", "at": 32, "type": "ThingId", "wire": "u32", "evidence": "mac"})
        self.assertEqual(routine["facts"], [{"text": "It answers.", "evidence": "mac"}])
        rule = {"id": "answer", "who": "server", "level": "MUST", "text": "answer", "why": "The client waits.", "evidence": "binary"}
        self.assertEqual((routine["rules"], routine["unknowns"], routine["samples"]), ([rule], [], {"one": 3}))
        self.assertEqual(routine["vectors"][0]["title"], "thing 7")
        last = export["routines"]["SetThings"]["request"]["fields"][-1]
        self.assertEqual((last["unknown"], last["note"]), ("", "Always 1."))
        self.assertIn("does not read it", export["routines"]["SetName"]["request"]["fields"][1]["ignored"])
        self.assertEqual(export["routines"]["SetName"]["one_way_evidence"], "run")
        self.assertEqual(export["routines"]["SetName"]["samples"], {})

    def test_the_export_has_the_table(self):
        self.write("table.tsv", TABLE + "S\t103\t203\tGetMost\t3\t1\t56\t48\t\tvariable\tyes\nS\t104\t204\tGetLost\t3\t1\t56\t\t\tunknown\t\n")
        table = self.export()["table"]
        self.assertEqual(table[0], {"subsystem": "S", "id": 100, "routine": "GetThing", "size": 36, "complex": False})
        self.assertEqual([(row["size"], row["complex"]) for row in table[1:]], [([64, 80], True), ([40, 72], False), ([48, None], True), (None, None)])

    def test_the_export_has_what_is_said_about_a_type(self):
        types = self.export()["types"]
        values = [{"value": 1, "name": "ON", "meaning": "On.", "evidence": "binary"}, {"value": 2, "name": None, "unknown": "Taken.", "evidence": "binary"}]
        self.assertEqual((types["Mode"]["values"], types["Mode"]["summary"], types["Mode"]["evidence"]), (values, "How it is.", "binary"))
        file = "types/Point.toml"
        life = '[life]\n        made_by = "The server."\n        evidence = "mac"\n        [[unknown]]\n        text = "Why."\n'
        self.write(file, POINTS[file].replace('name = "x"\n', 'name = "x"\n        meaning = "In points."\n') + life)
        point = self.export()["types"]["Point"]
        x = {"name": "x", "type": "i32", "at": 0, "meaning": "In points.", "evidence": "mac"}
        self.assertEqual(point["fields"], [x, {"name": "y", "type": "i32", "at": 4, "evidence": "mac"}])
        self.assertEqual((point["life"], point["unknowns"], point["facts"]), ({"made_by": "The server.", "evidence": "mac"}, ["Why."], []))

    def test_no_text_is_missing_from_the_export(self):
        definitions = protospec.load(Path(__file__).resolve().parent.parent / "definitions")
        there = set(protospec.prose(protospec.export(definitions, {})))
        # `facts` and so on are lists of the same tables, and the unknowns are only texts.
        there |= {text for kind in ("types", "routines", "formats") for each in protospec.export(definitions, {})[kind].values() for text in each["unknowns"]}
        for group in (definitions.types, definitions.routines, definitions.formats):
            for name, definition in group.items():
                for text in protospec.prose(definition):
                    self.assertIn(text, there, name)

    def test_what_was_seen_is_put_together_from_all_recordings(self):
        definitions = self.load()

        def seen(**recordings):
            definitions.recordings, definitions.counts = recordings, {name: {"GetThing": {"samples": 1, "reply": {"mode": found}}} for name, found in recordings.items()}
            return protospec.all_seen(definitions, "GetThing", "reply", "mode")

        self.assertEqual(seen(a={"values": [[1, 2], [3, 4]]}, b={"values": [[1, 5]], "not_saved": 2}), {"values": [[1, 7], [3, 4]], "not_saved": 2})
        self.assertEqual(seen(a={"distinct": 12}), {"distinct": 12})
        self.assertEqual(seen(a={"distinct": 12}, b={"values": [[1, 5]]}), {"distinct": 12, "at_least": True})
        five = {"values": [[number, 1] for number in range(5)]}
        self.assertEqual(seen(a=five, b={"values": [[number, 1] for number in range(4, 9)]}), {"distinct": 9})
        self.assertIsNone(protospec.all_seen(definitions, "GetThing", "request", "thing"))


class Checks(Case):
    def test_the_layout_is_compared_with_the_table(self):
        file = "routines/things/GetThing.toml"
        self.broken(file, 'type = "ThingId"', 'type = "u64"', "the request is 40 bytes")
        self.broken(file, 'type = "Mode"', 'type = "Mood"', "cannot lay out the reply: no type 'Mood'")
        self.broken(file, "id = 100", "id = 99", "the table has the id 100, not 99")
        self.broken("routines/things/SetThings.toml", "max = 8", "max = 9", "the request is 76 bytes at most")
        self.broken("counts/one.toml", "[SetName]\n        samples = 0", "[SetName]\n        samples = 1\n        sizes = [84]", "a request of 84 bytes was recorded")

    def test_unknown_keys(self):
        self.broken("routines/things/GetThing.toml", "port =", "prot =", "unknown key `prot`")
        self.broken("routines/things/GetThing.toml", 'name = "thing"', 'name = "thing"\nseem = 1', "unknown key `seem`")
        self.broken("types/Mode.toml", 'name = "ON"', 'label = "ON"', "unknown key `label`")

    def test_evidence(self):
        file = "routines/things/GetThing.toml"
        self.broken(file, 'type = "ThingId"\n        evidence = "mac"', 'type = "ThingId"', "no evidence")
        self.broken(file, 'evidence = "mac"', 'evidence = "seen"', "not one of")
        self.broken(file, "How it is", "How [mac] it is", "evidence goes in the key")
        self.broken("routines/things/SetName.toml", 'one_way_evidence = "run"', "", "no evidence")

    def test_keywords_need_evidence_and_a_rule(self):
        file, start = "routines/things/GetThing.toml", 'why = "The client waits."\n        evidence = '
        for weak in ("inferred", "mac"):
            self.broken(file, start + '"binary"', start + f'"{weak}"', f"a MUST cannot rest on `{weak}`")
        self.broken(file, 'level = "MUST"', 'level = "SHALL"', "no level 'SHALL'")
        self.broken(file, 'who = "server"', 'who = "Big Sur"', "a rule is for a server or a client")
        self.broken(file, "It answers.", "Big Sur MUST answer.", "MUST outside of a rule's `level`")
        self.write(file, FILES[file].replace('level = "MUST"', 'level = "SHOULD"').replace(start + '"binary"', start + '"mac"'))
        self.assertTrue(any("what is not known" in problem for problem in self.problems()))
        self.write(file, FILES[file].replace('level = "MUST"', 'level = "MAY"').replace(start + '"binary"', start + '"inferred"'))
        self.assertTrue(any("a MAY cannot rest on `inferred`" in problem for problem in self.problems()))
        self.broken("routines/things/GetThing.toml", 'text = "answer"', 'text = "answer."', "no period at the end")

    def test_links(self):
        file = "routines/things/GetThing.toml"
        self.broken(file, "[Mode]", "[Mood]", "[Mood] is neither a type nor a routine")
        self.broken(file, "It answers.", "See [this](flow:Bad Name).", "a link goes to")
        self.broken(file, "It answers.", "See [this](../src/a.md).", "a path out of the definitions")
        self.broken(file, "It answers.", "A `code that never ends.", "does not end")
        self.broken(file, "It answers.", "It — answers.", "a long dash")

    def test_counts(self):
        file = "counts/one.toml"
        self.broken(file, "[[1, 2]]", "[[1, 3]]", "add up to 3, and there are 2 samples")
        self.broken(file, "[[1, 2]]", "[[3, 2]]", "3 was seen, and Mode does not list it")
        self.broken(file, "mode =", "mood =", "`mood` is no field of the reply")
        self.broken(file, "1000 = 1", "1001 = 1", "the status 1001 was seen, and no error has it")
        self.broken(file, "[GetThing.reply]", "[GetThing.request]\n        thing = { values = [[7, 3]] }\n        [GetThing.reply]", "not to be written down")
        self.broken(file, "[SetName]", "[SetNames]", "no such routine")
        self.broken("routines/things/GetThing.toml", "How it is, see", "1 in every sample, see", "the values that were seen are in counts/")
        two = '[[error]]\n        code = 1000\n        when = "Not yours."\n        evidence = "binary"\n        [[error]]'
        self.broken("routines/things/GetThing.toml", "[[error]]", two, "one needs `recorded = true`")

    def test_a_routine_without_counts_is_only_noted(self):
        self.assertEqual(list(protospec.not_counted(self.load())), [])
        self.write("counts/one.toml", "")
        self.assertEqual(self.problems(), [])
        self.assertIn("GetThing, SetName, SetThings", next(protospec.not_counted(self.load())))

    def test_fields(self):
        file = "routines/things/SetName.toml"
        self.broken(file, 'size_of = "value"', 'size_of = "valve"', "names `valve`, which is no field")
        self.broken(file, 'max = 16', "", "and that a `max`")
        self.broken(file, 'max = 16', 'max = 16\n        length_of = "key"', "unknown key `length_of`")
        self.broken(file, 'size_of = "value"', "", "one field has to have the size of this memory")
        self.broken(file, 'meaning = "Which one."', "", "it can do without a `meaning` only if")
        self.broken(file, "Which one.", "The key.", "only repeats its name")
        self.broken("routines/things/GetThing.toml", "{ thing = 7 }", "{ thong = 7 }", "names `thong`, which is no field")

    def test_vectors(self):
        file = "vectors/GetThing.toml"
        self.broken(file, "24000000", "28000000", "its header says 40")
        self.broken(file, "64000000", "65000000", "the request has the id 101")
        self.broken(file, "24000000 00000000", "24000000 1c000000", "a port name or an address")
        self.broken(file, "01aaaaaa", "05aaaaaa", "`mode` is 5, which its type does not list")
        self.broken(file, "07000000", "", "cannot read it")
        self.broken(file, "rec-a", "rec-z", "no recording 'rec-z'")
        self.broken(file, 'recording = "rec-a"', 'recording = "rec-a"\nno_reply = true', "it has a `reply`, or")


class Formats(unittest.TestCase):
    """The real definitions, since three of the formats have a reader of their own."""

    def setUp(self):
        self.definitions = protospec.load(Path(__file__).resolve().parent.parent / "definitions")

    def problems(self, name):
        checker = protospec.Checker(self.definitions, {})
        checker.format(name, name, self.definitions.formats[name])
        return checker.problems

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
        self.assertEqual((pieces["type"].value, pieces["lines"].value, pieces["fixed_lines"].value, pieces["points"].value), (22, -1, -6554, -1))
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
        self.assertEqual((field["name"], field["type"], field["times"], field["big_endian"]), ("location", "f32", 2, True))

    def test_mistakes_are_problems(self):
        def field(name, panel=0, number=0):
            return self.definitions.formats[name]["panel"][panel]["field"][number]

        def step(name):
            return self.definitions.formats[name]["part"][0]["step"][0]

        for name, change, expected in (
            ("Wakeup", lambda: self.definitions.formats["Wakeup"].update(kind="letter"), "no kind 'letter'"),
            ("Region", lambda: self.definitions.formats["Region"].update(sent_by="me"), "it is `sent_by`"),
            ("Region", lambda: field("Region", 0, 1).update(repeats="Each hand"), "which is no panel here"),
            ("Region", lambda: field("Region", 1, 1).update(evidence="sure"), "no evidence"),
            ("Event", lambda: field("Event", 3, 0).update(type="u64"), "field 55 has 1 u32, and its definition says 1 u64"),
            ("Event", lambda: field("Event", 4, 0).update(key=55), "the field 55 is there twice"),
            ("EventStream", lambda: field("EventStream", 0, 1).update(size_of="rest"), "is no field"),
            ("Notification", lambda: field("Notification", 0, 2).update(meaning="0 in every sample."), "go in `seen`"),
            ("Notification", lambda: field("Notification", 0, 1).pop("meaning"), "it needs one of `meaning`"),
            ("Scoreboard", lambda: field("Scoreboard", 0, 1).update(at=4), "starts before the field"),
            ("EventSource", lambda: self.definitions.formats["EventSource"].update(size=0x100), "and there are 256 bytes"),
            ("Callbacks", lambda: self.definitions.formats["Callbacks"].update({"from": "GetDisplayShmem.calls"}), "names a port in a reply"),
            ("Connecting", lambda: step("Connecting").update(routine="GetLost"), "no definition of the routine 'GetLost'"),
            ("Connecting", lambda: step("Connecting").update(title="Ask"), "and not both"),
            ("Connecting", lambda: step("Connecting").pop("routine"), "it needs a `routine`"),
            ("Connecting", lambda: step("Connecting").update(port="session"), "unknown key `port`"),
            ("WindowBacking", lambda: self.definitions.formats["WindowBacking"]["part"][1].update(step=[]), "it has no `[[part.step]]`"),
            ("WindowBacking", lambda: self.definitions.formats["WindowBacking"].pop("part"), "has a `[[part]]`"),
        ):
            with self.subTest(expected):
                self.setUp()
                self.assertEqual(self.problems(name), [])
                change()
                self.assertTrue(any(expected in problem for problem in self.problems(name)), self.problems(name))

    def test_a_message_names_no_port(self):
        checker = protospec.Checker(self.definitions, {})
        vector = self.definitions.vectors["Wakeup"][0]
        for message, expected in ((vector["message"], None), ("13001300 18000000 00000000 00000000 030a0000 00000000", "a port name"), ("13001300", "4 bytes")):
            checker.problems.clear()
            checker.message("Wakeup", vector | {"message": message})
            self.assertEqual([expected in problem for problem in checker.problems], [True] if expected else [])

    def test_the_export_has_them(self):
        found = protospec.export(self.definitions, {})["formats"]
        self.assertEqual(found["EventSource"]["panels"][0]["fields"][0]["at"], 0x194)
        self.assertEqual(found["Event"]["panels"][3]["fields"][0], {"name": "type", "key": 55, "type": "EventType", "wire": "u32", "meaning": "What happened.", "evidence": "mac"})
        nameless = {"name": "unknown_54", "key": 54, "type": "u32", "wire": "u32", "unknown": "", "seen": "0 in every sample", "evidence": "mac"}
        self.assertEqual(found["Event"]["panels"][3]["fields"][2], nameless)
        self.assertEqual(found["EventStream"]["panels"][0]["fields"][0]["values"][1], {"value": 1, "meaning": "A [notification](format:notification).", "evidence": "mac"})
        self.assertEqual(found["Wakeup"]["examples"][0]["values"][1], ["size", 24])
        drawing = found["WindowBacking"]["parts"][1]
        self.assertIs(drawing["repeats"], True)
        self.assertEqual(drawing["steps"][0], {"routine": "SynchronizeWindowBackingStore", "text": "Waits until the display is done with the pixels.", "evidence": "binary"})
        self.assertEqual(drawing["steps"][1]["title"], "Compare the generation")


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
        self.assertEqual(self.problems(), [])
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
