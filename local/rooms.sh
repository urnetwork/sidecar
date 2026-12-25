#!/usr/bin/env bash
# The rooms of an evaluation's measured agents (DESIGN-COMPUTE §41.19) on a kernel that makes them. macOS has none, and
# the end-to-end tests' container may make none, so there something else stands in for a room, and only this shows that
# the script which makes the product's own holds.
#
# usage: local/rooms.sh          builds this package's tests for Linux and runs the rooms' in a container
#        local/rooms.sh --exec   the program go test -exec starts, with the test program and its arguments
#
# The container lasts as long as the tests. Its root may make namespaces and mounts (CAP_SYS_ADMIN), as the agents'
# container's root may, and it has no network and nothing of this machine's: the test program goes in through its input.
# Docker pulls nothing for it, so its image must be here: the local stack's PostgreSQL, whose system has the programs a
# room is made with. SIDECAR_ROOMS_IMAGE names another.
#
# GO names the go to test with, as make check's does.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
image=${SIDECAR_ROOMS_IMAGE:-postgres:18}

if [ "${1:-}" = --exec ]; then
  program=$2
  shift 2
  # a room covers /tmp and makes what it needs of it anew, so the tests' folders are there
  tar -C "$(dirname "$program")" -cf - "$(basename "$program")" |
    docker run -i --rm --pull=never --network none --cap-add SYS_ADMIN --memory 3g --pids-limit 1024 --user 0:0 \
      --env UR_TEST_OWN_ROOMS=1 --env TMPDIR=/tmp --entrypoint /bin/bash "$image" \
      -c 'set -e; mkdir /opt/rooms; tar -xf - -C /opt/rooms --no-same-owner 2>/dev/null; program=/opt/rooms/$1; shift; cd /opt/rooms; exec "$program" "$@" </dev/null' \
      bash "$(basename "$program")" "$@"
  exit
fi
[ $# -eq 0 ] || { echo "usage: local/rooms.sh" >&2; exit 64; }
docker image inspect "$image" >/dev/null 2>&1 || { echo "local/rooms.sh: no image $image here, or no docker, and this pulls nothing" >&2; exit 1; }
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
cd "$(dirname "$here")"
GOOS=linux GOARCH=$arch CGO_ENABLED=0 exec "${GO:-go}" test -count=1 -timeout 10m -tags sidecar_testhooks \
  -exec "$here/rooms.sh --exec" -run '^TestProgramTemplateEvalRoom(Own)?$' .
