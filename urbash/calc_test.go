package urbash

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// calc reads the script's own files, whatever way they are named, and what is piped to it.
func TestCalcInAScript(t *testing.T) {
	const table = "who,price\nIlse,40.00\nOda,2.50\n"
	run := func(script string) *fakeRun {
		evs := newFakeEvs()
		evs.put(notesId, "sales/may.csv", table)
		evs.put(notesId, "sales/june.csv", "who,price\nOda,1.50\n")
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		commands := map[string]bash.Command{"ur": func(_ context.Context, call *bash.Call) int {
			fmt.Fprintf(call.Stdout, "ur %q\n", call.Args)
			return 0
		}}
		commands["calc"] = commands["ur"]
		status, err := Run(t.Context(), &Args{Evs: evs, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Dir: "/evs/notes", Commands: commands, Now: func() time.Time { return time.Date(2025, 3, 15, 2, 30, 0, 0, time.UTC) }, Zone: time.UTC,
			Stdout: stdout, Stderr: stderr,
			HasHeader: func(rows [][]string) (bool, bool) { return rows[0][0] == "who", true }}, script)
		return &fakeRun{stdout: stdout.String(), stderr: stderr.String(), status: status, err: err}
	}
	for _, name := range []string{"sales/may.csv", "./sales/may.csv", "/evs/notes/sales/may.csv", "evs/notes/sales/may.csv", "./evs/notes/sales/may.csv", "/notes/sales/may.csv", "ur://notes/sales/may.csv",
		"ur://home/notes/sales/may.csv", "/evs/id:" + notesId + "/sales/may.csv"} {
		if got := run("ur calc 'sum(price)' " + name); got.stdout != "42.50\n" || got.stderr != "" || got.status != 0 {
			t.Errorf("%s: %q %q %d", name, got.stdout, got.stderr, got.status)
		}
	}
	for script, want := range map[string]string{
		"calc 1/4": "0.25\n",
		// the same day as date has, whatever the zone
		"calc 'today()'; date +%F":                                "2025-03-15\n2025-03-15\n",
		"export TZ=America/Chicago; calc 'today() + 1'; date +%F": "2025-03-15\n2025-03-14\n",
		"ur calc 2 + 3":             "5\n",
		"ur calc '(40.00 + 2.5)*2'": "85.00\n",
		"ur other calc":             "ur [\"other\" \"calc\"]\n",
		"tail -n +2 sales/may.csv | cut -d, -f2 | ur calc sum":                                        "42.50\n",
		"cat sales/may.csv | ur calc 'max(price)'":                                                    "40.00\n",
		"cp sales/may.csv /tmp/a.csv; cd /tmp; echo Oda,1 >> a.csv; calc 'sum(price)' a.csv --by who": "who,sum(price)\nIlse,40.00\nOda,3.50\n",
		"n=$(ur calc 'count(price)' sales/may.csv); echo $((n + 1))":                                  "3\n",
		"ur calc 'sum(price)' sales/*.csv 2>/dev/null":                                                "44.00\n",
		"buffer; echo Ilse,1 >> sales/june.csv; ur calc 'sum(price)' sales/june.csv; sync":            "2.50\n",
	} {
		if got := run(script); got.stdout != want || got.status != 0 || got.err != nil {
			t.Errorf("%s: %q %q %d, expected %q", script, got.stdout, got.stderr, got.status, want)
		}
	}
	for script, want := range map[string]string{
		"ur calc 'sum(price)' sales/mai.csv":        "ur calc: there is no file /evs/notes/sales/mai.csv. In its folder: may.csv, june.csv\n",
		"ur calc 'sum(price)' ./sales":              "/evs/notes/sales is a folder",
		"ur calc 'sum(price)' /evs/passwords/a.csv": "ermission",
		"ur calc sum(price) sales/may.csv":          "put the expression in single quotes",
		"ur calc 'sum(price)'":                      "none is given",
	} {
		if got := run(script); got.stdout != "" || !strings.Contains(got.stderr, want) || got.status == 0 {
			t.Errorf("%s: %q %q %d, expected %q", script, got.stdout, got.stderr, got.status, want)
		}
	}
}
