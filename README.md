# SkyLight protocol

The Mach messages that Apple's SkyLight framework sends to WindowServer in macOS Big Sur 11.7.11 (`20G1443`, Intel), as far as we understand them. Apple does not document this protocol. We learned it by recording a real WindowServer and reading its binary, to write a server for [Sugarplum](https://github.com/SugarplumProject/sugarplum), which runs Mac apps on Linux.

This repository is documentation only. The Rust types are in Sugarplum's [`crates/skylight-protocol`](https://github.com/SugarplumProject/sugarplum/tree/main/crates/skylight-protocol), and the tools that recorded Big Sur are in its [`harness/macos-probe`](https://github.com/SugarplumProject/sugarplum/tree/main/harness/macos-probe).

## Where to look

| File | Holds |
| --- | --- |
| [`windowserver-mig.md`](windowserver-mig.md) | The reference: wire rules, and an index of the routines by id. Start here. |
| [`formats.md`](windowserver-mig/formats.md) | Formats that several routines share: regions, property lists, the event stream, shared pages |
| [`connections.md`](windowserver-mig/connections.md) | Sessions, connections and processes |
| [`windows.md`](windowserver-mig/windows.md) | Windows, their order, surfaces and transactions |
| [`displays-and-spaces.md`](windowserver-mig/displays-and-spaces.md) | Displays, color, Spaces and the menu bar |
| [`events.md`](windowserver-mig/events.md) | Events and input |
| [`notes.md`](notes.md) | The evidence, and how the parts work together |
| [`20G1443.tsv`](20G1443.tsv) | All 660 routines with their ids and sizes, generated from SkyLight's message tables by [`skylight-mig-table.py`](https://github.com/SugarplumProject/sugarplum/blob/main/harness/tools/skylight-mig-table.py). Do not edit it by hand. |

Every fact has a tag that says how we know it, and unknowns are named as such ([terms and tags](windowserver-mig.md#terms-and-tags)). More about how macOS works is in the [macOS internals notes](https://github.com/SugarplumProject/macos-internals).

## Issues

Issues are kept in one place, the [Sugarplum repository](https://github.com/SugarplumProject/sugarplum/issues). This repository has none of its own. In a commit message, name an issue in full: `SugarplumProject/sugarplum#128`.

## Checks

`just check` checks the links between the files. The dev shell (`nix develop`, or direnv) has what it needs.

## License

[Mozilla Public License 2.0](LICENSE).

_Not affiliated with, authorized, sponsored or endorsed by Apple Inc. macOS and SkyLight are Apple's. This repository has no Apple software, code or disassembly. See [Legal](https://github.com/SugarplumProject/sugarplum/blob/main/docs/LEGAL.md)._
