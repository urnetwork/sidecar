package urbash

import (
	"bytes"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/timezone"
)

// Runs a script at a moment, in the zone of a network whose people live in Chicago, and answers how often it asked for
// that zone.
func runInChicago(t *testing.T, moment string, script string) (stdout string, stderr string, askedCount int) {
	t.Helper()
	now, err := time.Parse(time.RFC3339, moment)
	if err != nil {
		t.Fatal(err)
	}
	chicago, err := timezone.Load("America/Chicago")
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	out, errs := &bytes.Buffer{}, &bytes.Buffer{}
	status, err := Run(t.Context(), &Args{Evs: newFakeEvs(), Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), clock), Now: clock, Stdout: out, Stderr: errs,
		OwnZone: func() (*time.Location, string) {
			askedCount += 1
			return chicago, "America/Chicago, the network's time zone"
		}}, script)
	if err != nil || status != 0 {
		t.Fatalf("%s: %d, %v, %s", script, status, err, errs)
	}
	return out.String(), errs.String(), askedCount
}

// A script's clocks are those of its caller's zone: an evening there is no tomorrow, though it is one in UTC. TZ in the
// script wins, and what asks for UTC gets it.
func TestAScriptHasItsCallersZone(t *testing.T) {
	const evening = "2026-12-30T01:30:00Z"
	for script, want := range map[string]string{
		"date":                     "Tue Dec 29 19:30:00 CST 2026\n",
		"date -Iseconds":           "2026-12-29T19:30:00-06:00\n",
		"date +%F":                 "2026-12-29\n",
		"date -d tomorrow +%F":     "2026-12-30\n",
		"date -u":                  "Wed Dec 30 01:30:00 UTC 2026\n",
		"date -u +%F":              "2026-12-30\n",
		"date --utc -Iseconds":     "2026-12-30T01:30:00+00:00\n",
		"TZ=Asia/Tokyo date":       "Wed Dec 30 10:30:00 JST 2026\n",
		"TZ=UTC date":              "Wed Dec 30 01:30:00 UTC 2026\n",
		"export TZ=UTC0; date +%F": "2026-12-30\n",
		"touch -d '2026-12-29 09:12' /tmp/a; date -u -r /tmp/a -Iseconds":                      "2026-12-29T15:12:00+00:00\n",
		"touch -d 2026-12-29T15:12:00Z /tmp/a; stat -c %y /tmp/a":                              "2026-12-29 09:12:00.000000000 -0600\n",
		"date -d 2026-07-04T15:12:00Z -Iminutes":                                               "2026-07-04T10:12-05:00\n",
		`printf '%(%F)T\n' -1`:                                                                 "2026-12-29\n",
		`awk 'BEGIN { print strftime("%F %H:%M"); print strftime("%F %H:%M", systime(), 1) }'`: "2026-12-29 19:30\n2026-12-30 01:30\n",
		"calc 'today()'; calc 'today() + 1'":                                                   "2026-12-29\n2026-12-30\n",
		"TZ=Asia/Tokyo calc 'today()'":                                                         "2026-12-30\n",
	} {
		if stdout, _, askedCount := runInChicago(t, evening, script); stdout != want || 1 < askedCount {
			t.Errorf("%s: %q, expected %q; the zone was asked for %d times", script, stdout, want, askedCount)
		}
	}
	for script, want := range map[string]string{
		"calc 'today()'":               "ur calc: today is 2026-12-29 in America/Chicago, the network's time zone\n",
		"TZ=Asia/Tokyo calc 'today()'": "ur calc: today is 2026-12-30 in Asia/Tokyo\n",
	} {
		if _, stderr, _ := runInChicago(t, evening, script); stderr != want {
			t.Errorf("%s says %q", script, stderr)
		}
	}
	// a script that shows no time waits for nobody
	for _, script := range []string{"echo a > /tmp/a; cat /tmp/a", "date -u", "TZ=UTC date"} {
		if _, _, askedCount := runInChicago(t, evening, script); askedCount != 0 {
			t.Errorf("%s asked for the zone", script)
		}
	}
}

// The hour that comes twice in autumn: each of its moments has its own offset, and the first of them is no hour later.
func TestAScriptInTheHourThatComesTwice(t *testing.T) {
	const script = "date; date -Iseconds; date +%s; date -d '1 hour ago' -Iseconds; date -d '1 hour' -Iseconds"
	for moment, want := range map[string]string{
		"2026-11-01T06:30:00Z": "Sun Nov  1 01:30:00 CDT 2026\n2026-11-01T01:30:00-05:00\n1793514600\n2026-11-01T00:30:00-05:00\n2026-11-01T01:30:00-06:00\n",
		"2026-11-01T07:30:00Z": "Sun Nov  1 01:30:00 CST 2026\n2026-11-01T01:30:00-06:00\n1793518200\n2026-11-01T01:30:00-05:00\n2026-11-01T02:30:00-06:00\n",
	} {
		if stdout, _, _ := runInChicago(t, moment, script); stdout != want {
			t.Errorf("%s: %q", moment, stdout)
		}
	}
}
