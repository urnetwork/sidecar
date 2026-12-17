#!/usr/bin/env bash
# Runs a direct Go test in a server checkout through the repository's private test guard.
set -o pipefail
if [ "$#" -lt 1 ]; then
  printf '%s\n' 'usage: server-test.sh <server-dir> <go test args...>' >&2
  exit 64
fi
stack_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 2
dir=$1
shift
cd -- "$dir" || exit 2
if [ ! -f "$stack_dir/env.sh" ]; then
  printf '%s\n' 'server-test.sh: create a local .stack/env.sh using env.example.sh and privately provisioned test services' >&2
  exit 78
fi
source "$stack_dir/env.sh" || exit $?
source ./test-env.sh || exit $?
export GOFLAGS="-trimpath"
exec "$stack_dir/tools/lowgo" test "$@"
