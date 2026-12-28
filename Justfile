# List available recipes
default:
    @just --list

# Count again what the definitions say was seen. It needs the recordings, which are not public: name their folders
verify +recordings:
    python3 -B tools/protospec.py verify definitions {{ recordings }}

# Write the counts of these recordings to definitions/counts/, then verify them
count +recordings:
    python3 -B tools/protospec.py verify --write definitions {{ recordings }}

# Write the definitions as JSON, for a program
export:
    @python3 -B tools/protospec.py export definitions

# Check the definitions and the links between the files; `just check --web` also checks web links
check mode="": check-definitions
    #!/usr/bin/env bash
    set -euo pipefail
    offline=(--offline)
    case "{{ mode }}" in
        '') ;;
        --web) offline=() ;;
        *) echo 'Usage: just check [--web]' >&2; exit 2 ;;
    esac
    files=()
    while IFS= read -r -d '' file; do
        if [[ -f $file ]]; then files+=("$file"); fi
    done < <(git ls-files -coz --exclude-standard -- '*.md')
    if ((${#files[@]} == 0)); then echo 'check: git listed no Markdown files' >&2; exit 1; fi
    lychee "${offline[@]}" --include-fragments --no-progress -- "${files[@]}"

# What the commit hook runs: everything, as it takes seconds
check-commit: check

# Check the definitions, and test the tool that reads them
check-definitions:
    python3 -B tools/protospec.py check definitions 20G1443.tsv
    python3 -B -m unittest discover -s tools

# Check that the definitions can move to the language of skylight-idl without a loss: name its program. It goes with SugarplumProject/sugarplum#222
compare-sky tool:
    python3 -B tools/toml_to_sky.py compare definitions --tool {{ quote(tool) }}
