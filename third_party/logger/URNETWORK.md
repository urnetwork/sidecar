# The silent logger shim

This directory is not a copy of upstream. It is a module named `github.com/google/logger`, written here for
QD-1526, holding only the API that the vendored `../go-tdx-guest` and `../go-sev-guest` call: `Init`, `SetFlags`,
`SetLevel`, `V` with `Verbose`'s `Info`, `Infof` and `Infoln`, `Info`, `Infof`, `Warning`, `Warningf`, `Error`,
`Errorf`, and the `Logger`, `Level` and `Verbose` types. Every function writes nowhere. It is Apache-2.0, in
`LICENSE`, Copyright (c) 2026 BringYour, Inc.

The two libraries log through upstream's logger, which they require at v1.1.1. Two things made that a problem:

- v1.1.1, upstream's latest release when QD-1526 was asked, builds no js target: its `logger.go` calls a `setup`
  that only its syslog and Windows files define. So neither verifier linked on the js legs, ur.io's page Worker
  among them, and those legs refused every quote and report as unverifiable (the former `attest_tee_js.go`).
  v1.1.2, which the graph selects since the 2026-12-01 upgrade, adds a `setup` for other platforms.
- go-tdx-guest's `verify` calls `logger.Init("", false, false, os.Stdout)` in its `init`, which points upstream's
  default logger at standard output in every binary that links sidecar's root. That includes `ur mcp`, whose
  standard output carries its protocol.

With the shim the verifiers build on every compute leg, js included, and no log line can reach a process's standard
output. The vendored trees stay as published: their own `go.mod` files still require upstream v1.1.1, and their
own tests, run in their own directories, link upstream's logger.

## Who replaces it

Go does not inherit a replace. Each module that repeats go-tdx-guest's and go-sev-guest's replaces (CONTRACTS
C-28) therefore repeats this one too:

- `./third_party/logger` in sidecar's `go.mod`;
- `../third_party/logger` in `cli`, `smtpproof` and `mlsinterop`;
- `../sidecar/third_party/logger` in server, sn and the sdk's root module;
- `../../sidecar/third_party/logger` in the sdk's `build`, `cgo` and `js` modules.

`check/hygiene_modules_test.go`'s `forkReplaces` holds each module to its replace, and `check/release_test.go`
expects the replace beside the forks on a release tree. `dependencies.yml` keeps upstream's name and version,
with the shim given as the reason. NOTICE names the shim, and the sdk's license catalogs carry this directory's
`LICENSE` for the module's row.

## Moving a pin

If a go-tdx-guest or go-sev-guest pin move calls a function the shim lacks, the build fails to compile here. Add
the function with upstream's signature and have it write nowhere, rather than patching the vendored tree.
