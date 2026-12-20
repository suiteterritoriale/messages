#!/bin/sh
# Compare jmap_email with rspamd on the .eml files of MSGDIR.
# Usage: run.sh MSGDIR [OUT.jsonl]
# PYTHON: a Python with jmap_email installed (default: python3).
set -eu

msgdir=$(cd "$1" && pwd)
out=${2:-$msgdir.rspamd.jsonl}
here=$(cd "$(dirname "$0")" && pwd)
image=rspamd/rspamd:4.3.3@sha256:03afc1fc363b96d4bfa54dabed7af312428dc1ceaf04761859f07ad047d07581

# As the caller, so files only the caller may read are read.
docker run --rm --user "$(id -u):$(id -g)" \
    -v "$here/jmapdiff.lua:/usr/share/rspamd/lualib/rspamadm/jmapdiff.lua:ro" \
    -v "$msgdir:/msgs:ro" \
    --entrypoint sh "$image" \
    -c 'find /msgs -maxdepth 1 -type f -name "*.eml" -print0 | xargs -0 -n 500 rspamadm jmapdiff' \
    > "$out"

"${PYTHON:-python3}" "$here/compare.py" "$out" "$msgdir"
