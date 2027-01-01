package bash

import (
	"bytes"
	"testing"
	"time"
)

// A command that shows no local time asks for no zone: where the network has none, the question prints a note.
func TestZoneIsAskedOnlyForALocalTime(t *testing.T) {
	zone := time.FixedZone("XST", 3*60*60)
	for _, c := range []struct {
		script string
		asks   bool
	}{
		{"ls", false}, {"ls -1 /tmp", false}, {"ls -t", false}, {"dir", false},
		{"date -u +%F", false}, {"date -u -d 2026-12-29 +%F", false},
		{`awk 'BEGIN { print strftime("%F", 0, 1), mktime("2026 12 29 0 0 0", 1) }'`, false},
		{"TZ=UTC date +%F", false}, {"TZ=UTC ls -l", false},
		{"ls -l", true}, {"vdir", true}, {"date +%F", true},
		{`awk 'BEGIN { print strftime("%F", 0) }'`, true}, {`awk 'BEGIN { print mktime("2026 12 29 0 0 0") }'`, true},
	} {
		asked, out, errs := 0, &bytes.Buffer{}, &bytes.Buffer{}
		status, err := Run(t.Context(), &Args{Files: corpusFiles(t), Dir: "/tmp/w", Env: map[string]string{"HOME": "/tmp/w", "PATH": "/usr/bin", "LANG": "C.UTF-8"}, Zone: time.UTC,
			OwnZone: func() *time.Location { asked++; return zone }, Stdout: out, Stderr: errs}, "touch a; "+c.script)
		if err != nil || status != 0 || errs.Len() != 0 {
			t.Errorf("%s: %d, %v, %s", c.script, status, err, errs)
		}
		if 0 < asked != c.asks {
			t.Errorf("%s asked for the zone %d times and printed %q", c.script, asked, out)
		}
	}
}
