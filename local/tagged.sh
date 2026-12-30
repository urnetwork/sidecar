#!/usr/bin/env bash
# The tests that only a build with a tag of its own has. go test ./... leaves their files out, with the test hooks too, so a
# test that no script names is run by nobody, and nobody sees that it fails or no longer builds.
#
# usage: local/tagged.sh           runs the builds whose tests run on this machine
#        local/tagged.sh --linux   runs those that need a Linux kernel, in a container
#        local/tagged.sh --list    prints the builds, and the tags whose tests something else runs
#        local/tagged.sh --exec    the program go test -exec starts for --linux, with the test program and its arguments
#
# Only the builds are written down here. Which tests a build alone has is asked of go, so a test file that comes or goes needs
# nothing here, and check/'s TestEveryTestFileHasARunner holds that each test file has a build here or something else that runs
# it. In one run a file runs once, in the first build that has it.
#
# The container of --linux lasts as long as the tests. Its root may make namespaces, mounts and links of its own, as the root
# of an enclave may, and Docker's filter of system calls is off, since it refuses the pivot_root that a private command's
# start needs. It has no network and nothing of this machine's: the test program and its package's folder go in through its
# input. Docker pulls nothing for it, so its image must be here: the end-to-end tests' worker, which has git
# (server's sidecare2e/container/README.md builds it), unless SIDECAR_TAGGED_IMAGE names another. What a test needs beyond
# that it names as it skips: systemd-nspawn, nft, a volume of its own. enclave/image/room-test.sh runs those in the enclave's
# own image.
#
# GO names the go to test with and TEST_TIMEOUT its -timeout, as make check's do.
set -euo pipefail

# module|package|tags|machine
builds='cli|.|sidecar_e2e,sidecar_testhooks|host
.|./mcp|sidecar_e2e,sidecar_search_diagnostics|host
.|.|sidecar_check|host
cli|.|sidecar_e2e|linux
.|.|ur_enclave|linux
cli|.|ur_enclave|linux
.|.|sidecar_enc6_companion|linux'

# a tag, or one test file's name|its packages|what runs its tests
elsewhere='pagestack_member|cli|the staged browser of ur.io, whose Playwright fixture builds them and starts them beside it
safety_bench|.|the release pipeline, once for each safety model it carries (safety_bench_release_test.go)
sidecar_alone_days|sidecartest/passeddays|by hand on linux/amd64 or linux/arm64 itself, no emulation (sidecartest/passeddays/passed_days_test.go)
program_template_eval_room_linux_test.go|.|make rooms-test
sidecar_check|check|make check
sidecar_go_toolchain|goapp goappbuilder|make go-apps-test
sidecar_leaktest|sidecartest/computetest|make leaktest
sidecar_legs|sidecartest/legs|test.sh --legs
sidecar_legs_fixture|sidecartest/legs/fixture|test.sh --legs, by the runner of the legs
sidecar_localstack|sidecartest/computetest sidecartest/localstack|make stack-test
sidecar_signbench_driver|sidecartest/signbench|by hand (sidecartest/signbench/README.md)
sidecar_signbench_forwardcell|sidecartest/signbench|by hand (sidecartest/signbench/README.md)
sidecar_size|check|make size, page-leg-spike and ios-extension-leg
sidecar_tlc|sidecartest/model|the model phase of test.sh --cadence gate'

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
top=$(dirname "$here")
image=${SIDECAR_TAGGED_IMAGE:-sidecar-test-e2e-worker:2}
GO=${GO:-go}

# In the container: the test program is no first process, as in an enclave, and alone in a scope of its own that is delegated to
# it. Only the settings of the container's own network and its own cgroups are made writable; the kernel's others stay as they are in /proc. A whole proc stands beside that one, since the
# kernel gives a user namespace, as a private command has, a proc of its own only while a whole one is in sight.
start='set -e
program=./$1; shift
mkdir /opt/tagged; cd /opt/tagged
tar -ixf - --no-same-owner --warning=no-unknown-keyword
mount --bind /proc/sys/net /proc/sys/net
mount -o remount,bind,rw /proc/sys/net
mount -o remount,bind,rw /sys/fs/cgroup
mkdir /opt/proc; mount -t proc proc /opt/proc
mkdir /sys/fs/cgroup/first /sys/fs/cgroup/tests
echo $$ >/sys/fs/cgroup/first/cgroup.procs
echo +cpu +memory +pids >/sys/fs/cgroup/cgroup.subtree_control
code=0
(echo $BASHPID >/sys/fs/cgroup/tests/cgroup.procs && exec "$program" "$@" </dev/null) || code=$?
exit $code'

if [ "${1:-}" = --exec ]; then
  program=$2
  shift 2
  # go starts it in the package's folder, whose files the tests read
  # two archives, one after the other: the Mac's tar takes a -C for the names it reads too
  { git ls-files -z -- . ':!*.go' | tar --null -cf - -T -; tar -cf - -C "$(dirname "$program")" "$(basename "$program")"; } |
    docker run -i --rm --pull=never --network none --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt seccomp=unconfined \
      --memory 4g --pids-limit 1024 --user 0:0 --env TMPDIR=/tmp --entrypoint /bin/bash "$image" -c "$start" bash "$(basename "$program")" "$@"
  exit
fi

machine=host
case "${1:-}" in
  '') ;;
  --linux) machine=linux ;;
  --list)
    printf '%s\n' "$builds" | sed 's/^/build|/'
    printf '%s\n' "$elsewhere" | sed 's/^/elsewhere|/'
    exit
    ;;
  *)
    sed -n '/^# usage/,/^#$/p' "$0" | sed 's/^# *//' >&2
    exit 64
    ;;
esac

# a test that starts git or go of its own does so for itself
unset GIT_DIR GIT_INDEX_FILE GIT_WORK_TREE
if [ "$machine" = linux ]; then
  docker image inspect "$image" >/dev/null 2>&1 || {
    echo "local/tagged.sh: no image $image here, or no docker, and this pulls nothing" >&2
    exit 1
  }
  GOOS=linux
  GOARCH=$(docker image inspect --format '{{.Architecture}}' "$image")
  CGO_ENABLED=0
  export GOOS GOARCH CGO_ENABLED
fi

# The test files of package $1 under each of the other arguments as its tags, one a line, sorted.
test_files() {
  local package=$1 tags listed
  shift
  for tags in "$@"; do
    # a list that go can't make ends the run: an empty one would read as a build that has everything alone
    listed=$("$GO" list -e -find -tags "$tags" -f '{{range .TestGoFiles}}{{println .}}{{end}}{{range .XTestGoFiles}}{{println .}}{{end}}' "$package") || exit 1
    printf '%s\n' "$listed"
  done | sed '/^$/d' | LC_ALL=C sort -u
}

ran=$(mktemp)
trap 'rm -f "$ran"' EXIT
while IFS='|' read -r module package tags needs; do
  [ "$needs" = "$machine" ] || continue
  cd "$top/$module"
  # what go test ./... has here, with the hooks too, what it has in the Linux legs, which build without them, and what an
  # earlier build of this run had
  others=$(GOOS="" GOARCH="" CGO_ENABLED="" test_files "$package" "" sidecar_testhooks)
  [ "$machine" = host ] || others=$(printf '%s\n' "$others"; test_files "$package" "")
  others=$({ printf '%s\n' "$others"; sed -n "s#^$module|$package|##p" "$ran"; } | LC_ALL=C sort -u)
  own=$(test_files "$package" "$tags")
  names=""
  for file in $(LC_ALL=C comm -23 <(printf '%s\n' "$own") <(printf '%s\n' "$others")); do
    printf '%s|%s|%s\n' "$module" "$package" "$file" >>"$ran"
    names="$names $(sed -nE 's/^func (Test([^a-z(][A-Za-z0-9_]*)?)\(.*/\1/p' "$package/$file" | tr '\n' ' ')"
  done
  # an empty pattern would run every test there is
  names=$(echo $names | tr ' ' '|')
  [ -n "$names" ] || { echo "local/tagged.sh: no test has the build $module $package $tags alone" >&2; exit 1; }
  echo "tests of $module $package that only a build with $tags has: $(printf '%s\n' "$names" | tr '|' '\n' | wc -l | tr -d ' ')"
  if [ "$machine" = linux ]; then
    "$GO" test -count=1 -v -timeout "${TEST_TIMEOUT:-30m}" -tags "$tags" -exec "$here/tagged.sh --exec" -run "^($names)\$" "$package" </dev/null
  else
    "$GO" test -count=1 -v -timeout "${TEST_TIMEOUT:-30m}" -tags "$tags" -run "^($names)\$" "$package" </dev/null
  fi
done <<<"$builds"
