package bash

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// The caller's zone is asked for by a command that writes a time in it, and by no other: the one who is asked tells the
// person whose zone it is, which a plain ls has no need of.
func TestTheZoneIsAskedForWhereATimeIsWritten(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		asks   bool
	}{
		{script: "ls d", stdout: "a\nb\n"},
		{script: "ls -1 d", stdout: "a\nb\n"},
		{script: "ls -Cw 40 d", stdout: "a  b\n"},
		{script: "ls -t d | wc -l", stdout: "2\n"},
		{script: "ls -l --time-style=+%R d/a | grep -o '..:.. .*'", stdout: "13:30 d/a\n", asks: true},
		{script: "stat -c '%s %Y' d/a", stdout: "2 1798054200\n"},
		{script: "stat -c %y d/a | cut -c 1-16", stdout: "2026-12-23 13:30\n", asks: true},
		{script: "date -u '+%F %R'", stdout: "2026-12-30 03:00\n"},
		{script: "date '+%F %R'", stdout: "2026-12-29 21:00\n", asks: true},
		{script: "awk 'BEGIN { print strftime(\"%R\", 0, 1), mktime(\"1970 01 01 00 01 00\", 1) }'", stdout: "00:00 60\n"},
		{script: "awk 'BEGIN { print strftime(\"%R\", 0), mktime(\"1970 01 01 00 01 00\") }'", stdout: "18:00 21660\n", asks: true},
	} {
		now := func() time.Time { return time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC) }
		files := NewMemoryFiles(DefaultSettings(), now)
		asked := false
		run := func(script string, ownZone func() *time.Location) (string, string) {
			out, errs := &bytes.Buffer{}, &bytes.Buffer{}
			if _, err := Run(context.Background(), &Args{Files: files, Dir: "/", Env: map[string]string{"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, Now: now,
				Zone: time.UTC, OwnZone: ownZone, Stdout: out, Stderr: errs}, script); err != nil {
				t.Fatal(err)
			}
			return out.String(), errs.String()
		}
		if out, errs := run("mkdir d; echo x > d/a; echo y > d/b; touch -d '2026-12-23 19:30 UTC' d/a", nil); out != "" || errs != "" {
			t.Fatalf("the files: %q, %q", out, errs)
		}
		stdout, stderr := run(one.script, func() *time.Location {
			asked = true
			return time.FixedZone("CST", -6*60*60)
		})
		if stdout != one.stdout || stderr != "" || asked != one.asks {
			t.Errorf("%s: %q, %q, the zone was asked for: %t", one.script, stdout, stderr, asked)
		}
	}
}
