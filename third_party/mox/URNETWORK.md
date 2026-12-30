# Local mox subset

This directory holds ten packages of `github.com/mjl-/mox v0.0.17` (module zip
`h1:mzB61AwbTPD2jShT+THCgAeMkoFAfWHOXE7IbMedK9I=`, fetched through
proxy.golang.org and checked against Go's checksum database): `dkim`, `dmarc`
and `spf`, which D-MAIL-3 names, and the seven they import, `dns`, `message`,
`mlog`, `moxio`, `publicsuffix`, `smtp` and `stub`. Each is as published, its
tests included, except for the changes to `mlog/log.go`,
`publicsuffix/list.go` and `dns` below. Beside them are
mox's two license files, `testdata/message/`'s two messages, which `message`'s
tests read, a `go.mod` naming only what these packages need, and this file.
Nothing else of mox is here. The module path stays `github.com/mjl-/mox`, so a
module replaces it here (QD-193, RESOLUTIONS.md's plan-MAIL-mox-subset).

mox is MIT, in `LICENSE.MIT`. `publicsuffix/public_suffix_list.txt`, and
`icann_rules.txt`, the part of it that `publicsuffix` embeds, are Mozilla's
Public Suffix List under MPL-2.0, in `LICENSE.MPLv2.0`, so `dependencies.yml` lists the module as `MIT AND
MPL-2.0`. No file here carries the Go Authors' BSD code mox's README mentions.

## The changes

As published, every mox package imports `mlog`, and `mlog` registers three
Prometheus counters, `mox_logging_level_{info,warn,error}_total`, which pull
`prometheus/client_golang` and its dependencies into every leg that links a
verifier. §4.5 keeps prometheus out of sidecar, and plan-MAIL-mox-subset
measured them at about 5.8 MB of an android/arm64 binary. `mlog/log.go`
drops the two prometheus imports, the three counters and the block of
`handler.Handle` that counts a record at info, warn or error. Nothing else
reads them, and logging is otherwise unchanged.

As published, `publicsuffix` parses its embedded list in a package `init`,
into a tree of maps that holds about 2 MiB of heap for the life of the
process, so every process that links a verifier carries it whether or not it
ever looks a domain up. The sdk links one through sidecar's mail checks in
every build but the iOS packet tunnel's, whose `ios_extension` tag leaves
those checks out, so the Android and iOS apps and the desktop builds carried
it, provide path and all: the sdk's TestDeviceLocalProviderMemoryUnderLoad,
which holds the provide path to a 32 MiB budget, measured the tree at 2.0 MiB
of an 8.4 MiB idle heap (2026-11-21). `publicsuffix/list.go` parses the list
at the first `Lookup` instead, once, under a `sync.Once`. The list, the parse
and every answer are unchanged.

As published, `publicsuffix` embeds the whole list, 331,108 bytes, of which
`ParseList` reads the ICANN domains' rules, 73,976 bytes: the rest is comments
and the private domains. Every program that links a verifier carried it, ur.io's
page program, which has a size limit, among them. `publicsuffix/list.go` embeds
`icann_rules.txt` instead, the same list's license, version and ICANN rules,
which `icann_test.go` makes from `public_suffix_list.txt` beside it and compares
with it. The rules `ParseList` reads, and so every answer, are unchanged.

As published, `dns` takes its record types from `github.com/mjl-/adns` and has
a `StrictResolver` over adns's resolver, which does not compile on js: a
browser opens no sockets. A page Worker checks SPF, DKIM, DMARC and ARC with
a `Resolver` of its own, over DNS over HTTPS, and needs only the types. So
`resolver.go`, `StrictResolver` and its metrics, is `!js`; its `Resolver`
interface is in `interface.go`; `dns.go` and `mock.go` name `Result`,
`DNSError` and `TLSA` as this package's; and those are aliases of adns's in
`adns.go` everywhere but js, and the same fields, methods and error text in
`types_js.go` there. Off js the package's types and answers are unchanged.
`spf`'s and `dmarc`'s example tests, which name `StrictResolver`, are `!js`.

`go.mod` requires `github.com/mjl-/adns`, `github.com/mjl-/flate`,
`golang.org/x/net` and `golang.org/x/text`, and no other module, so a
consumer's module graph gains none of mox's server dependencies (bbolt,
prometheus, sherpa and the rest). adns and flate are at mox v0.0.17's
versions. x/net and x/text, with x/sys indirect, are at v0.63.0, v0.44.0 and
v0.50.0 since the dependency upgrade of 2026-12-01, where mox v0.0.17 has
v0.58.0, v0.41.0 and v0.47.0; those releases declare `go 1.26.0`, so the
`go` line rose from mox's 1.25.0 to it.

## Checked here

- `go list -deps ./dkim ./dmarc ./spf` on darwin/arm64, linux/amd64,
  windows/amd64, android/arm64, ios/arm64 and js/wasm holds no prometheus, no
  bbolt and no template package, and no third-party module but adns and flate.
- As published, `go build ./...` passes on each of those but js/wasm, where
  adns does not compile. With the change to `dns` above, `dns`, `dkim`,
  `dmarc` and `spf` build on js/wasm too, where the root links them. Their
  tests have not run there.
- `go test ./...` here passes. The `Example` functions that would resolve
  through the system resolver have no `Output` comment, so they compile and
  never run, and every test resolves through `dns.MockResolver`. `message`'s
  `TestWalkdir` makes empty `testdata/train/ham` and `testdata/train/spam`
  directories, which git does not record, and `moxio`'s `TestLinkOrCopy`
  writes and removes a file beside its package and one in the system's
  temporary directory.

The verifiers log through the `*slog.Logger` their caller passes, and through
mlog's own handler to standard error when it passes nil. A caller in sidecar
passes a logger that writes nothing, since a verifier's log lines name
domains and addresses (I-13).

## Who replaces it

The same modules as `../go-smtp`, with the same paths: `./third_party/mox`
in `sidecar/go.mod`, `../third_party/mox` in `sidecar/cli`,
`sidecar/smtpproof` and `sidecar/mlsinterop`, and
`../sidecar/third_party/mox` (one level further up in the nested sdk modules)
in server, sn and the four sdk modules. A project outside that requires
sidecar's or the sdk's published module links upstream instead, as the
release fixture does, which builds without replaces. Upstream has every name
of this subset but the six that `dns/adns.go` adds: `Result`, `DNSError`,
`TLSA`, `TLSAUsage`, `TLSASelector` and `TLSAMatchType`. So no file outside
this directory uses those off js: the root names adns's types itself
(`sidecar/mail_auth_resolver_types.go`), and `sidecar/check`'s
`forkOnlyNames` holds it to that. A name added here goes into that table.
Such a project gets the same checks and answers, and also what the first
three changes above take out: prometheus, and the list's memory and size.
Offering any change upstream is an outward action for the owner.
