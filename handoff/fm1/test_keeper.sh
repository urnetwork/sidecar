#!/bin/bash
# Exercise only the process check. Nothing in this fixture traverses a real work directory.
set -uo pipefail
source "$(dirname "$0")/keeper-in-use.sh"

# Mock the two system commands in this test process.
ps() {
  case "$mode" in
    early) echo 'perl compile-gate -o /example/go-build110/b611/_pkg_.a' ;;
    short) echo 'partial'; return 0 ;;
    partial) awk 'BEGIN {for(i=0;i<60;i++) print "worker"}'; return 1 ;;
  esac
  awk 'BEGIN {for (i=0;i<20000;i++) print "worker number " i " with many arguments to fill a pipe"}'
  case "$mode" in
    late) echo 'perl compile-gate -o /example/go-build110/b611/_pkg_.a' ;;
    other) echo 'perl compile-gate -o /example/go-build111/b611/_pkg_.a' ;;
  esac
  return 0
}
lsof() {
  case "$mode" in
    open) printf 'NAME\nworker\n' ;;
    failed) echo 'inspection failed' >&2 ;;
  esac
  return 1
}

exitcode=0
for mode in early late short partial open failed unused other; do
  expected=in_use
  if [[ $mode = unused || $mode = other ]]; then expected=unused; fi
  actual=unused
  in_use /example/go-build110 && actual=in_use
  printf '%s %s (expected %s)\n' "$mode" "$actual" "$expected"
  if [[ $actual != "$expected" ]]; then exitcode=1; fi
done
exit "$exitcode"
