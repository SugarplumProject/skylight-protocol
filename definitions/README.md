# The definitions

What we know about each message, as data. The book's entries are made from these files, and so is anything else that needs the layouts: change a fact here, not in a page. Nothing in this folder knows about the book or about our Rust code, so the folder can move.

| Path | Holds |
| --- | --- |
| `routines/SUBJECT/NAME.toml` | One routine: its request, reply, errors, and what we know about it |
| `types/NAME.toml` | One named type, such as `WindowId` |
| `formats/NAME.toml` | One shared format, such as the event stream: what is not the message of one routine |
| `vectors/NAME.toml` | Whole messages of a routine or a format, as examples and for tests |
| `recordings.toml` | The recordings |
| `counts/RECORDING.toml` | What was seen in each. The tool writes it, never a person |

```toml
id = 29216
port = "connection"                       # or "service", "session", or a list of them
summary = "Gets the connection that has a right to a window."

[[request]]                               # the fields in their order; no offsets, no sizes
name = "window"
type = "WindowId"                         # says it all, so there is no `meaning`
evidence = "mac"

[[request]]
name = "right"
type = "WindowRight"
evidence = "binary"

[[reply]]
name = "holder"
type = "ConnectionId"
evidence = "mac"
```

## Evidence

`evidence` is `mac`, `binary`, `run`, `inferred` or `public` (Apple's public headers), as [Marks and conventions](https://sugarplumproject.github.io/macos-internals/reference/reading.html#marks) explains. It covers the meaning next to it, or the name and type of a field without one. It never covers the values that were seen.

## Fields

The tool works out every offset from the order and the types, and compares the size of the message with the stubs' table. A type is a named one from `types/`, or `u8`, `u16`, `u32`, `i32`, `f32`, `u64`, `i64`, `f64`, `str`.

| Key | Meaning |
| --- | --- |
| `name` | In lowercase with underscores. A field that is not understood can do without, and is then named after its offset: `unknown_56` |
| `meaning`, `unknown` or `ignored` | One of them, or none if the name and a type from `types/` say it all. `unknown` says what little we know, or is empty. `ignored` is for a field that the server does not read |
| `counted` | `true` or `false`: whether the tool writes down the values that were seen. See [Counts](#counts) |
| `hex = true` | Show the values in hexadecimal. A type can have it too |
| `in = "memory"` | Out-of-line memory. Another field has its size in bytes, with `size_of = "shape"`. With `list = true` it is an array of the type, and another field has the number of items, with `count_of` |
| `in = "port"` | A port, with `right = "MOVE_SEND"` and so on. Its type is `port`, `memory entry` or `semaphore` |
| `type = "str"` | An inline string, with `max`, its longest length with the NUL. On the wire an offset word and a length come before it. They get the names `key_offset` and `key_length`, and need no fields here |
| `list = true` | An inline list. A field before it has `count_of = "windows"` and `max` |
| `type = "bytes"`, `PropertyList` or `Region` | Without `in`, these are inline bytes. A field before them has `size_of` and `max` |
| `times = 6` | That many of the type in a row |
| `note` | A remark. The book folds it away, so what one needs to read the field goes in `meaning` |

Fields with `in` come first, as their descriptors do. A `u8` gets its three bytes of padding by itself.

## The rest of a routine

- **`one_way = true`** if there is no reply, or **`status_only = true`** if the reply has only a status. If no recording has the routine, `one_way_evidence` says how we know.
- **`summary_evidence`** if the summary is not certain.
- **`[[error]]`**: `code`, `when`, `evidence`, in the order in which the server checks. If several have the same code and a recording has it, `recorded = true` marks the one that was seen.
- **`[[fact]]`**: `text`, `evidence`. What Big Sur does, in the present tense. `holds` lets `verify` count it: every sample with the values of `when` also has those of `then`, and there are `count` of them. `verify` says the right number if this one is wrong.
- **`[[rule]]`**: `id`, `who` (`server` or `client`), `level`, `text`, `why`, `evidence`. It reads "A server MUST text. why." The id is part of a link, so don't change it.
- **`[[unknown]]`**: `text`. What we do not know.

A rule is only as strong as its evidence. MUST needs `binary`, `run` or `public`. With `mac` it is a SHOULD at most, and `why` says what is not known. With `inferred` it is a SHOULD at most. The words in capitals are only for `level`.

## Types

`kind` is `id`, `enum`, `flags`, `number` (a quantity, such as a time), `struct` or `bytes` (memory), and `wire` what is on the wire. A `struct` has a `[[field]]` for each of its fields in place of `wire`: `name`, `type`, `times`, `meaning` or `unknown`, `hex` and `evidence`. A field of one can do with its name alone. Then `summary`, `evidence`, and if known:

- **`apple`**: Apple's `name`, its `source` (`public`, `binary` or `community`) and `where` it is.
- **`[[value]]`**: a `value` or, for flags, a `bit`. It has a `name` and a `meaning`, or `unknown`, and `evidence`. An enum lists every value that was seen.
- **`counted`**: as for a field, for all fields of this type.
- **`other_values`** and `other_values_evidence`: what happens with the rest.
- **`[life]`**: `made_by`, `ends_with`, `after`, `evidence`.
- `[[fact]]`, `[[rule]]` and `[[unknown]]` as above.

## Formats

The name of the file is the title: `EventStream` is "Event stream", and a text links to it with `format:event-stream`. A format has these keys, then `[[fact]]`, `[[rule]]` and `[[unknown]]` as above.

| Key | Meaning |
| --- | --- |
| `kind` | `message`, `record`, `data` (a value in a message), `memory` (a shared page) or `sequence` (steps, not bytes) |
| `sent_by` | `server`, `client` or `both` |
| `summary`, `summary_evidence` | As for a routine |
| `[[panel]]` | One layout, with a `title` and a `[[panel.field]]` for each of its fields. `summary` is a sentence above them, and `closed = true` folds it |
| `examples` | Recorded memory that holds the format, as `ROUTINE.VECTOR`. A `message` has its own file in `vectors/`, with the bytes in `message` |
| `from`, `size`, `mapped`, `access`, `evidence` | For `memory`: the port that hands it out, as `ROUTINE.FIELD`, the size that we make, the bytes that the client maps, and with what access. Leave out what is not known. `size_chosen = true` says that the size is only our choice |
| `[[part]]` | For a `sequence`: a `title`, and a `[[part.step]]` for each step. `repeats = true` if the client does the part again and again |
| `[[part.step]]` | A `routine` that the client calls, or a `title` for what it does without a message. Then `text`, `evidence` and, if not every client does it, `only`. The port comes from the routine |

A field of a panel has the `name`, `type`, `times`, `list`, `size_of`, `hex`, `meaning`, `unknown`, `note` and `evidence` of a routine's field, and no `max`: the length may just be all that is left. These are new:

| Key | Meaning |
| --- | --- |
| `at` | Its offset, if something that is not decoded comes before it |
| `key` | The id of an event's field, in place of an offset. Outside of `Event.toml`, its name and type come from there |
| `bits = [0, 13]` | The first and the last bit, for a piece of a word |
| `repeats = "Each band"` | Another panel, as many times as there are |
| `big_endian = true` | The other numbers are little-endian |
| `events` | Which events have the field, if the panel does not say it |
| `seen` | What the recordings had, in words. `counts/` covers only routines |
| `[[panel.field.value]]` | What each `value` means, in place of `meaning` |

`check` takes every example apart by its definition. Each byte must be in a field, and each field of an event must have the type that its definition says.

## Counts

`counts/` has one file for each entry of `recordings.toml`: the samples, the sizes of requests and replies that vary (`sizes`, `reply_sizes`), the refusals, and the values of each field. `verify --write` writes these files anew and touches nothing else. So a new recording is one new file, and a correction to a routine never mixes with changes of numbers. To add a recording, name it in `recordings.toml` and run `verify --write` with its folder.

- A field with more than 8 values has only their number, `distinct`.
- `not_saved` counts the samples whose memory the recorder did not save.
- Ports, the sizes of memory and the lengths of strings are left out. So are types with `counted = false`, whose values mean nothing outside of one session, such as `WindowId`.
- **Strings and memory are left out unless the definition has `counted = true`,** because they can hold names of people and files, and this repository is public. Look at the values in the recording before you set it.

`check` works without the recordings. It finds counts that do not add up, a value that an enum lacks, and a field that has another name now. It only notes a routine that was not counted yet. After a field gets another name, or moves and has none, run `verify --write` again.

## Text

Short, plain sentences. `[CreateWindow]` or `[WindowId]` links to a routine or a type, `[words](flow:drawing)`, `[words](format:event-stream)` and `[words](note:levels)` to a subject that the book gives a place. Put the name of a field, a function or a constant between backticks. There are no paths, and no evidence in square brackets.

## Vectors

`name`, `title`, `from` (`recorded` with a `recording`, or `constructed` with `evidence`), then the bytes in hexadecimal: `request`, `request_memory` (a list, one for each region), `reply` and `reply_memory`. A refused request has a `status` in place of the reply. `no_reply = true` says that the recorder missed the reply. With `cut = true` the memory has only its first bytes. Port names and addresses are set to 0, because they mean nothing outside of the process that had them.

This repository is public. Take no message with a user's name, file names, a picture, a keyboard layout or a color profile.

## The tool

```bash
python3 tools/protospec.py check definitions 20G1443.tsv       # every rule above
python3 tools/protospec.py export definitions                     # everything as JSON, with the texts and 20G1443.tsv
python3 tools/protospec.py verify definitions RECORDING...        # count again, and compare counts/, `holds` and the vectors
python3 tools/protospec.py verify --write definitions RECORDING... # write counts/ first
```

`export` has every text here with its `evidence`, so a program can write the same documentation as the book. The keys are those of the files, except for these:

| Key | Holds |
| --- | --- |
| `facts`, `rules`, `unknowns` | The `[[fact]]`, `[[rule]]` and `[[unknown]]` of a routine, a type or a format. An unknown is only its text |
| `at`, `after`, `size`, `wire` | Where a field is, how long the message is, and what a type is on the wire |
| `samples` | How many requests each recording has. A routine that was not counted yet has no `samples` |
| `seen` | The values of a message's field in all recordings together: `values` with the number of samples for each, or `distinct` if there are more than 8, which can be `at_least` so many. `not_saved` as in `counts/` |
| `table` | Every routine of [`20G1443.tsv`](../20G1443.tsv), also those without a definition: `subsystem`, `id`, `routine`, `size` (a number, or the least and the most) and `complex`. What the tool that wrote the table could not read is `null` |
| `recorded_sizes`, `refused` | The sizes that were seen of a message whose size can vary, and how many requests got the status of an error, by recording |

`verify` needs the recordings, which are not public. It needs all files of a recording, and leaves alone the ones it is not given.
