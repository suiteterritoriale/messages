#!/bin/sh
# Compare jmap_email with rspamd on the .eml files of MSGDIR.
# Usage: run.sh MSGDIR [OUT.jsonl]
# PYTHON: a Python with jmap_email installed (default: python3).
# MPA_IMAGE: an image of src/mpa/rspamd, to use instead of the stock rspamd.
set -eu

msgdir=$(cd "$1" && pwd)
out=${2:-$msgdir.rspamd.jsonl}
here=$(cd "$(dirname "$0")" && pwd)
image=rspamd/rspamd:4.3.4@sha256:c153d32e63c872db3541c666edc5768b95c3b9a0585264126fd45e9bf8915cf8
mpa=${MPA_IMAGE:-}

# As the caller, so files only the caller may read are read.
docker run --rm --user "$(id -u):$(id -g)" \
    -v "$here/jmapdiff.lua:/usr/share/rspamd/lualib/rspamadm/jmapdiff.lua:ro" \
    ${mpa:+-e MPA_IMAGE -v "$here/mpa.conf:/usr/share/rspamd/config/rspamd.conf:ro"} \
    -v "$msgdir:/msgs:ro" \
    --entrypoint sh "${mpa:-$image}" \
    -c 'find /msgs -maxdepth 1 -type f -name "*.eml" -print0 | xargs -0 -n 500 rspamadm jmapdiff' \
    > "$out"

"${PYTHON:-python3}" "$here/compare.py" ${mpa:+--mpa} "$out" "$msgdir"
