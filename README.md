# SkyLight protocol

The Mach messages that Apple's SkyLight framework sends to WindowServer in macOS Big Sur 11.7.11 (`20G1443`, Intel), as data that programs can read. Apple does not document this protocol. We learned it by recording a real WindowServer and reading its binary, to write a server for [Sugarplum](https://github.com/SugarplumProject/sugarplum), which runs the macOS UI on Linux using [Darling](https://www.darlinghq.org/).

**To read about the protocol, see the book [Inside the macOS Desktop](https://github.com/SugarplumProject/macos-internals)**, which has a guide and a reference made from this data. The pages that used to be here, such as `windowserver-mig.md` and `notes.md`, are [part of it](https://github.com/SugarplumProject/macos-internals/blob/main/src/SUMMARY.md) now.

| Path | Holds |
| --- | --- |
| [`definitions/`](definitions/README.md) | One file for each routine, type and shared format we understand, recorded examples, and how often each value was seen. Its README explains the format. |
| [`20G1443.tsv`](20G1443.tsv) | All 660 routines with their ids and sizes. [`skylight-mig-table.py`](https://github.com/SugarplumProject/sugarplum/blob/main/harness/tools/skylight-mig-table.py) generates it from SkyLight's message tables, so do not edit it by hand. |
| [`tools/`](tools/protospec.py) | The program that compares the definitions with recordings and counts what those have |

The routines, types and formats are written in a small language of our own that looks like Rust. [`skylight-idl`](https://github.com/SugarplumProject/skylight-idl) checks, formats and exports them, and its [`SYNTAX.md`](https://github.com/SugarplumProject/skylight-idl/blob/main/docs/SYNTAX.md) describes the language.

Every fact says how we know it, and what we don't know is named as such. The Rust types are in Sugarplum's [`crates/skylight-protocol`](https://github.com/SugarplumProject/rust/tree/main/crates/skylight-protocol), where a build [generates](https://github.com/SugarplumProject/rust/blob/main/README.md#generated-code) most of them from the export, and the tools that recorded Big Sur are in its [`harness/macos-probe`](https://github.com/SugarplumProject/sugarplum/tree/main/harness/macos-probe).

## Issues

Issues are kept in one place, the [Sugarplum repository](https://github.com/SugarplumProject/sugarplum/issues). This repository has none of its own. In a commit message, name an issue in full: `SugarplumProject/sugarplum#128`.

## Checks

`just check` checks the definitions and their form, tests the program and checks the links. `just fmt` brings the definitions into their one form. `just export` writes the definitions and the table of routines as JSON. `just verify RECORDING...` compares the definitions with the recordings, and `just count RECORDING...` writes their counts. Both need the recordings, which are not public. The dev shell (`nix develop`, or direnv) has what it needs.

## License

[Mozilla Public License 2.0](LICENSE).

_Not affiliated with, authorized, sponsored or endorsed by Apple Inc. macOS and SkyLight are Apple's. This repository has no Apple software, code or disassembly. See [Legal](https://github.com/SugarplumProject/sugarplum/blob/main/docs/LEGAL.md)._
