#!/bin/sh
# Entrypoint of the dev containers: run the command, after an install if the lockfile changed.
set -e

stamp=node_modules/.installed
wanted="$(uname -m) $(cat .npmrc package-lock.json | sha256sum)"

# One install at a time: the containers share the volume.
exec 9<node_modules
flock 9
if [ "$(cat "$stamp" 2>/dev/null)" != "$wanted" ]; then
    echo "Installing the frontend packages, this might take a few minutes..." >&2
    # It first empties node_modules, so a failed install leaves no stamp.
    npm ci >&2
    echo "$wanted" > "$stamp"
fi
exec 9<&-

exec "$@"
