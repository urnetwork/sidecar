# Vendored rrule-go

This directory holds `github.com/teambition/rrule-go v1.8.2`, its last release
(module zip `h1:lIjpjvWTj9fFUZCmuoVDrKVOtdiyzbzc93qTmRVe/J8=`, the hash
Go's checksum database holds for it and sidecar's go.sum pinned until the
replace below made the line unused, copied from the module cache that
proxy.golang.org and Go's checksum database filled). DESIGN-COMPUTE.md §23.7
expands calendars' recurrences with it and has it vendored, fuzzed and run
under a cap of 10,000 instances a series, since it has been unmaintained since
2023 and parses the RRULE of anyone's invitation (Appendix D's §4.5 and §4.7
row; MAILCAL-M13-02). The module path stays `github.com/teambition/rrule-go`,
so a module replaces it here, as QD-193's forks are replaced.

rrule-go is MIT, in `LICENSE`, Copyright (c) 2017-2023 Teambition. Every kept
file is as published, its tests included: `rrule.go`, `rruleset.go`, `str.go`,
`util.go`, their tests and `example_test.go`, `README.md`, `go.mod` and the
empty `go.sum`. Left out are its CI's files, `.github/`, `.travis.yml`,
`.gitignore` and `Makefile`, which no build reads.

## The build's copy

Every module that builds the root replaces rrule-go with this directory, as
`go-tdx-guest`'s and `mox`'s are (QD-1469, which reads CONTRACTS C-28's "with
no go.mod line" as CARCH-M11-02 adding none): `./third_party/rrule-go` in
sidecar's go.mod, `../third_party/rrule-go` in cli's, smtpproof's and
mlsinterop's, and `sidecar/third_party/rrule-go` by its sibling path in
server's, sn's and the sdk's four modules. Go reaches a module's copy only by a
replace, and does not inherit one, so each module carries its own line, which
check/hygiene_modules_test.go's forkReplaces holds it to; go-ical's own import
of rrule-go links this copy through the same line. The release leaves
`third_party/` at the top beside `v2026/` (QD-920), where every module's
replace still reaches it. Until the review phase changes them, these files are
v1.8.2's as published, and `calendar_recurrence.go` keeps the generator
bounded from outside:

- it refuses a sub-daily rule whose INTERVAL never reaches its BYHOUR, BYMINUTE
  or BYSECOND from its start, on which v1.8.2's generator loops forever (for
  example `FREQ=HOURLY;INTERVAL=24;BYHOUR=1` from 09:00);
- it refuses a daily or sub-daily rule whose day filters (BYMONTH,
  BYMONTHDAY, BYYEARDAY) no date of a leap year and a common year matches,
  which v1.8.2 iterates to the year 9999;
- it refuses a negative COUNT, which v1.8.2 reads as no end, and BYEASTER,
  which RFC 5545 does not define;
- it pulls at most `SeriesInstanceMaxCount` instances and turns a panic into
  invalid input;
- it gives a rule with neither COUNT nor UNTIL an UNTIL in the year 9999,
  since v1.8.2 ends such a rule about 292 years after its start (it adds the
  longest `time.Duration`), so an observance from 1601 would stop in 1893.

What the guards cannot bound from outside is a yearly, monthly or weekly rule
no period of which matches (a February 30th), or a daily one whose INTERVAL
never lands on its BYDAY: v1.8.2 iterates it to the year 9999, at most a few
hundred thousand periods, tens of milliseconds a series. Since this copy is
the build's, the review phase can bound the generator itself (no period past
the caller's window, no inner loop without its own bound), here, with each
change listed in this file.
