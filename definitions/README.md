# The definitions

What we know about each message, as data. The book's entries are made from these files, and so is anything else that needs the layouts: change a fact here, not in a page. Nothing in this folder knows about the book or about our Rust code, so the folder can move.

| Path | Holds |
| --- | --- |
| `routines/SUBJECT/NAME.sky` | One routine: its request, reply, errors, and what we know about it |
| `types/NAME.sky` | One named type, such as `WindowId` |
| `formats/NAME.sky` | One shared format, such as the event stream: what is not the message of one routine |
| `syntax.sky` | The version of the language |
| `vectors/NAME.toml` | Whole messages of a routine or a format, as examples and for tests |
| `recordings.toml` | The recordings |
| `counts/RECORDING.toml` | What was seen in each. The tool writes it, never a person |

```rust
/// Gets the connection that has a right to a window.
routine GetWindowRightHolder = 29216 on connection {
    request {
        #[recorded] window: WindowId,
        #[binary] right: WindowRight,
    }

    reply {
        #[recorded] holder: ConnectionId,
    }
}
```

The `.sky` files are in a language of our own. [`SYNTAX.md`](https://github.com/SugarplumProject/skylight-idl/blob/main/docs/SYNTAX.md) in `skylight-idl` describes all of it, with whole [examples](https://github.com/SugarplumProject/skylight-idl/tree/main/docs/examples). This page says what to write with it. How a client uses several messages is not here but in the [book](https://sugarplumproject.github.io/macos-internals/reference/formats/sequences.html).

## Evidence

Everything starts with how we know it: `#[recorded]`, `#[binary]`, `#[tested]` (a run of ours), `#[inferred]` or `#[header]` (Apple's public headers), as [Marks and conventions](https://sugarplumproject.github.io/macos-internals/reference/reading.html#marks) explains. The book and the export call three of them `mac`, `run` and `public`. It covers the text (`///`) next to it, or the name and type of a field without one. It never covers the values that were seen.

## Fields

The fields are in their order, with no offsets and no sizes. The tool works out every offset from the order and the types, and compares the size of the message with the stubs' table.

- **The text** can be left out if the name and a type from `types/` say it all. With `unknown` it says what little we know, or is empty. `ignored` is for a field that the server does not read.
- **Every number has a type** that says what it is: an id, a unit (`Seconds<f32>`), one of several values, or yes or no (`Bool<u8>`, or `Bool<u32>` if the server reads all four bytes). One that is only a number, such as a count, is `plain`. One that nobody understands is `unknown`. The tool refuses any other.
- **`none`** is the number that means that there is none, such as `none = -1`.
- **A field that is not understood** can be `_`. It is then named after its offset, such as `unknown_56`.
- **Memory and ports** (`Memory<…>`, `Port<…>`) come first, as their descriptors do. Another field has the size of the memory (`SizeOf<shape>`), or the number of its items (`CountOf<windows>`).
- **A string** (`str`) has `max`, its longest length with the NUL. On the wire an offset word and a length come before it. They get the names `key_offset` and `key_length`, and need no fields here.
- **Lists and bytes in the message** need a field before them with their count or size, and that a `max`.
- **`hex`** shows the values in hexadecimal. A type can have it too.
- **`tally`** says whether the tool writes down the values that were seen. See [Counts](#counts).
- **`note`** is a remark. The book folds it away, so what one needs to read the field goes in the text.

A `u8` and a `Bool<u8>` get their three bytes of padding by themselves.

## The rest of a routine

- **`client`**, before the routine, is the function of SkyLight that sends it, if its name is not the routine's with `SLS` before it.
- **`-> none`** if there is no reply, or **`-> status`** if the reply has only a status. If no recording has the routine, `none` needs evidence: `-> #[binary] none`.
- **The first text** has evidence only if it is not certain.
- **`errors`** are in the order in which the server checks. If several have the same code and a recording has it, `in_recordings` marks the one that was seen.
- **`facts`** say what Big Sur does, in the present tense. `holds` lets `verify` count one: every sample with the values before `=>` also has those after it, and there are `count` of them. `verify` says the right number if this one is wrong.
- **`rules`** read "A server MUST text. why." The id is part of a link, so don't change it.
- **`unknowns`** are what we do not know.

A rule is only as strong as its evidence. `must` needs `binary`, `tested` or `header`. With `recorded` it is a `should` at most, and its reason says what is not known. With `inferred` it is a `should` at most. The words in capitals, such as MUST, are in no text.

## Types

`id`, `enum`, `flags`, `quantity` (such as a time), `unit` (what a number counts), `struct` or `blob` (memory).

- A type that is one number has its usual size, such as `Pid`. A field with another size says so: `Pid<u32>`.
- A `unit` has no size, so a field always gives one: `DesktopPoints<f64>`. `DesktopPoints`, `WindowPoints` and `MenuBarPoints` say where they are counted from. `Points` is a length that is counted from nowhere, such as a height.
- `Point`, `Size`, `Rect` and `Transform` need a type for their fields: `Rect<DesktopPoints<f64>>`. Numbers that belong together are one of these, and not several fields. `Region<WindowPoints>` only has the unit, because its numbers are always `i32`.
- An `enum` lists every value that was seen. `others` says what happens with the rest.
- A value has a name, or `unknown`.
- `apple`, `source` and `found_in` are Apple's name, how we know it, and where it is.
- `lifetime` says what makes an id and what ends it.

## Formats

`message`, `record`, `encoding` (a value in a message) or `shmem` (a shared page). The name of the file is the title: `EventStream` is "Event stream", and a text links to it with `format:event-stream`.

- **A `layout`** is one table of fields. In one, a length may just be all that is left, so it needs no `max`.
- **`page`** is for `shmem`: the port that hands it out, the size that we make, the bytes that the client maps, and with what access. Leave out what is not known. `our_size` says that the size is only our choice.
- **`= 56`** is the id of an event's field. Outside of `Event.sky`, its name and type come from there.
- **`offset`** is for a field after something that is not decoded.
- **`seen`** has what the recordings had, in words. `counts/` covers only routines.
- **`examples`** name recorded memory that holds the format, as `ROUTINE.VECTOR`. A `message` has its own file in `vectors/`, with the bytes in `message`.

The check takes every example apart by its definition. Each byte must be in a field, and each field of an event must have the type that its definition says.

## Counts

`counts/` has one file for each entry of `recordings.toml`: the samples, the sizes of requests and replies that vary (`sizes`, `reply_sizes`), the refusals, and the values of each field. `just count` writes these files anew and touches nothing else. So a new recording is one new file, and a correction to a routine never mixes with changes of numbers. To add a recording, name it in `recordings.toml` and run `just count` with its folder.

- A field with more than 8 values has only their number, `distinct`.
- `not_saved` counts the samples whose memory the recorder did not save.
- Ports, the sizes of memory and the lengths of strings are left out. So are types with `tally = false`, whose values mean nothing outside of one session, such as `WindowId`.
- **Strings and memory are left out unless the definition has `tally`,** because they can hold names of people and files, and this repository is public. Look at the values in the recording before you set it.

The check works without the recordings. It finds counts that do not add up, a value that an enum lacks, and a field that has another name now. It only notes a routine that was not counted yet. After a field gets another name, or moves and has none, run `just count` again.

## Text

Short, plain sentences. `[CreateWindow]` or `[WindowId]` links to a routine or a type, `[words](flow:drawing)`, `[words](format:event-stream)` and `[words](note:levels)` to a subject that the book gives a place. Put the name of a field, a function or a constant between backticks. There are no paths, and no evidence in square brackets.

## Vectors

`name`, `title`, `from` (`recorded` with a `recording`, or `constructed` with `evidence`), then the bytes in hexadecimal: `request`, `request_memory` (a list, one for each region), `reply` and `reply_memory`. A refused request has a `status` in place of the reply. `no_reply = true` says that the recorder missed the reply. With `cut = true` the memory has only its first bytes. Port names and addresses are set to 0, because they mean nothing outside of the process that had them.

The evidence of a vector is written with the words of the export, such as `mac`.

This repository is public. Take no message with a user's name, file names, a picture, a keyboard layout or a color profile.

## The tools

```bash
just check                 # every rule above, the form of the files, and the links
just fmt                   # write each .sky file in its one form
just export                # everything as JSON, with the texts and 20G1443.tsv
just verify RECORDING...   # count again, and compare counts/, `holds` and the vectors
just count RECORDING...    # write counts/ first
```

`verify` needs the recordings, which are not public. It needs all files of a recording, and leaves alone the ones it is not given.

The export is for the programs that still read JSON, and goes with [SugarplumProject/sugarplum#225](https://github.com/SugarplumProject/sugarplum/issues/225). It has every text here with its evidence. Section 13 of [`SYNTAX.md`](https://github.com/SugarplumProject/skylight-idl/blob/main/docs/SYNTAX.md#13-from-toml-to-the-new-form) has the names of its keys, except for these:

| Key | Holds |
| --- | --- |
| `facts`, `rules`, `unknowns` | Those of a routine, a type or a format. An unknown is only its text |
| `at`, `after`, `size`, `wire` | Where a field is, how long the message is, and what a type is on the wire |
| `samples` | How many requests each recording has. A routine that was not counted yet has no `samples` |
| `seen` | The values of a message's field in all recordings together: `values` with the number of samples for each, or `distinct` if there are more than 8, which can be `at_least` so many. `not_saved` as in `counts/` |
| `table` | Every routine of [`20G1443.tsv`](../20G1443.tsv), also those without a definition: `subsystem`, `id`, `routine`, `size` (a number, or the least and the most) and `complex`. What the tool that wrote the table could not read is `null` |
| `recorded_sizes`, `refused` | The sizes that were seen of a message whose size can vary, and how many requests got the status of an error, by recording |
