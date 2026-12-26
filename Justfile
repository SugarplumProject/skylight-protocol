# List available recipes
default:
    @just --list

# Check the links between the files and to their headings; `just check --web` also checks web links
check mode="":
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
