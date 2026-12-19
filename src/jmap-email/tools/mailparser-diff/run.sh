#!/bin/sh
# Compare jmap_email with mail-parser on the .eml files of MSGDIR.
# Usage: run.sh MSGDIR [OUT.jsonl]
# PYTHON: a Python with jmap_email installed (default: python3).
set -eu

msgdir=$(cd "$1" && pwd)
out=${2:-$msgdir.mailparser.jsonl}
here=$(cd "$(dirname "$0")" && pwd)

cargo build --quiet --release --locked --manifest-path "$here/Cargo.toml"
bin=$(cargo metadata --format-version 1 --no-deps --manifest-path "$here/Cargo.toml" |
    "${PYTHON:-python3}" -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')/release/mailparser-diff
find "$msgdir" -maxdepth 1 -type f -name "*.eml" -print0 | xargs -0 -n 500 "$bin" > "$out"

"${PYTHON:-python3}" "$here/../rspamd-diff/compare.py" "$out" "$msgdir"
