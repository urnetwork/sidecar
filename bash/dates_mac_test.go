package bash

import (
	"bytes"
	"testing"
	"time"
)

// What a Mac's date takes goes by the call's own clock and zone, and the words that GNU's date reads keep their meaning.
// bash/testdata/mac has what a Mac answers.
func TestDateTakesAMacsFormsByItsOwnClock(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Zurich")
	if err != nil {
		t.Fatal(err)
	}
	// a Saturday, 31 January, 23:30 in Zurich
	now := func() time.Time { return time.Date(2026, 1, 31, 22, 30, 15, 500, time.UTC) }
	const noFile = ": No such file or directory\n"
	for _, one := range []struct {
		script, stdout, stderr string
		status                 int
	}{
		{script: "date -v+1d +%F", stdout: "2026-02-01\n"},
		{script: "date -v+1m +%F", stdout: "2026-02-28\n"},
		{script: "date -v+1H '+%F %T'", stdout: "2026-02-01 00:30:15\n"},
		{script: "date -v-mon '+%a %F %T %Z'", stdout: "Mon 2026-01-26 23:30:15 CET\n"},
		{script: "date -v+3m '+%F %T %Z'", stdout: "2026-04-30 23:30:15 CEST\n"},
		{script: "date -u -v+1H '+%F %T %Z'", stdout: "2026-01-31 23:30:15 UTC\n"},
		{script: "TZ=Asia/Tokyo date -v1d +%F", stdout: "2026-02-01\n"},
		{script: "date -j", stdout: "Sat Jan 31 23:30:15 CET 2026\n"},
		{script: "date -j +%F", stdout: "2026-01-31\n"},

		// what the form leaves out is as it is now
		{script: "date -j -f %F 2026-05-02 '+%F %T %Z'", stdout: "2026-05-02 23:30:15 CEST\n"},
		{script: "date -j -f %H:%M 09:15 '+%F %T'", stdout: "2026-01-31 09:15:15\n"},
		{script: "date -j -f %F -v+2w 2026-05-02 +%F", stdout: "2026-05-16\n"},
		{script: "date -j 0915 '+%F %T'", stdout: "2026-01-31 09:15:00\n"},

		// GNU's words, alone and with a change
		{script: "date -d 2026-05-02 -v+1d +%F", stdout: "2026-05-03\n"},
		{script: "date -d 'next month' +%F", stdout: "2026-03-03\n"},
		{script: "date -j -d 2026-05-02 +%F", stdout: "2026-05-02\n"},
		{script: "printf '2026-05-02\\n2026-05-31\\n' > days; date -f days +%F; date -f days -v+1m +%F", stdout: "2026-05-02\n2026-05-31\n2026-06-02\n2026-06-30\n"},
		{script: "date -f %F 2026-05-02", stderr: "date: the argument '2026-05-02' lacks a leading '+';\nwhen using an option to specify date(s), any non-option\nargument must be a format string beginning with '+'\n", status: 1},
		{script: "touch -d 2026-05-02 86400; date -r 86400 +%F; date -r 172800 -u +%F", stdout: "2026-05-02\n1970-01-03\n"},
		{script: "date -r 0172800", stderr: "date: 0172800" + noFile, status: 1},
		{script: "date -r boat", stderr: "date: boat" + noFile, status: 1},
		{script: "date -j -f %F -r 5 2026-05-02", stderr: "date: the options to specify dates for printing are mutually exclusive\n", status: 1},

		// a failure says what would do
		{script: "date -v+2weeks", stderr: "date: +2weeks: Cannot apply date adjustment; -v takes N with y, m, w, d, H, M or S after it, or the name of a day or a month, and + or - before it to move by that\n", status: 1},
		{script: "date -v2m -v30d", stderr: "date: 30d: Cannot apply date adjustment to 2026-02-28; without + or - before it, it sets that part of the date\n", status: 1},
		{script: "date -v+9999y", stderr: "date: +9999y: Cannot apply date adjustment to 2026-01-31; there is no such year\n", status: 1},
		{script: "date -j -f %F", stderr: "date: no date is given for the form '%F' of -f\n", status: 1},
		{script: "date -j -f %F tomorrow", stderr: "date: illegal time format: 'tomorrow' can't be read by the form '%F'\n", status: 1},
		{script: "date -j tomorrow", stderr: "date: illegal time format: 'tomorrow' isn't [[[mm]dd]HH]MM[[cc]yy][.SS]; -d reads words, and -f before it gives another form\n", status: 1},
		{script: "date -j -f %F 2026-05-02 2026-05-03", stderr: "date: extra operand '2026-05-03'\n", status: 1},
	} {
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		status, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), now), Dir: "/", Now: now, Zone: zone, Stdout: stdout, Stderr: stderr, Env: map[string]string{"LC_ALL": "C"}}, one.script)
		if err != nil || stdout.String() != one.stdout || stderr.String() != one.stderr || status != one.status {
			t.Errorf("%s: ended with %d, %v, and printed\n%s%s", one.script, status, err, stdout, stderr)
		}
	}
}
