#!/bin/sh
# Compare jmap_email with rspamd on the .eml files of MSGDIR.
# Usage: run.sh MSGDIR [OUT.jsonl]
# PYTHON: a Python with jmap_email installed (default: python3).
set -eu

msgdir=$(cd "$1" && pwd)
out=${2:-$msgdir.rspamd.jsonl}
here=$(cd "$(dirname "$0")" && pwd)
image=rspamd/rspamd:4.3.3

docker run --rm \
    -v "$here/jmapdiff.lua:/usr/share/rspamd/lualib/rspamadm/jmapdiff.lua:ro" \
    -v "$msgdir:/msgs:ro" \
    --entrypoint sh "$image" \
    -c 'cd /msgs && ls | grep "\.eml$" | sed "s#^#/msgs/#" | xargs -n 500 rspamadm jmapdiff 2>/dev/null' \
    > "$out"

"${PYTHON:-python3}" "$here/compare.py" "$out" "$msgdir"
