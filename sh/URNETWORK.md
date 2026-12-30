# Our copy of mvdan.cc/sh's interpreter

These packages are from `mvdan.cc/sh/v3 v3.15.0`, the version that sidecar's go.mod pins: `interp`, which runs a script,
with `expand` and `internal`, which it can't do without. `interp` tells some errors of `expand` apart by types of
`internal`, so one can't be a copy without the others. The parser, `syntax`, and `pattern` stay upstream's own packages.

The license is BSD-3-Clause, in `LICENSE`, Copyright (c) 2016, Daniel Martí.

## Why a copy

ur bash runs people's scripts inside the harness, the daemon and the apps. A panic there must end that one script, and our
own code sees to that (`bash/crash.go`). The interpreter starts goroutines of its own for a pipe, for a background job and
for `<( )`. No caller can recover a panic in those, so one ended the whole process. A text can reach such a panic:
upstream's expander panics at `x=1; echo ${x@a$x} | cat`. ur bash refuses that one before it runs (`bash/bad_operator.go`),
and the copy is for those that nobody has found yet.

## What is ours

- `interp/urnetwork.go` and its test. `WithPanicHandler` hands such a panic to the caller.
- `expand/urnetwork_test.go`, which holds the one generated file to its source, as our rules ask of each.
- Three lines of `interp/runner.go`, where those goroutines run their part of the script. The line before each says what
  upstream has there: `// sidecar has the next line for: `.
- The import paths of the three packages.

Everything else is as published, without upstream's tests, which are of the same code. `check/shell_interpreter_test.go`
holds the copy to that: it compares every file with the module that go.mod pins, and fails if another file of sidecar's
imports upstream's `interp` or `expand`.

Upstream starts four more goroutines, which run nothing of the script: two write a here-document into a pipe, one copies
the script's input, and one reads a line. They stay as they are.

## Taking in a newer upstream

1. Move `mvdan.cc/sh/v3` in go.mod and in every nested module that has it.
2. Copy the `.go` files of `interp`, `expand`, `internal` and `internal/arithm` over these, without the tests. Files that
   upstream dropped go, and the files named `urnetwork` stay.
3. Change the import paths of those packages to the ones here.
4. Put the three lines back, each with its mark. Look for new goroutines (`go func`, `.Go(`) that run a part of the
   script: they need the same.
5. Run `go test ./sh/... ./bash/... ./urbash` and the check. If upstream has a hook for such panics by then, drop the copy.
