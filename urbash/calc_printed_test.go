package urbash

import (
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/calc"
)

// A table that calc writes is heard of as the shell gave calc its words, and its files by their whole names, so that the call
// is right from any folder. What becomes of its output is no part of that.
func TestAScriptsTablesAreHeardOf(t *testing.T) {
	const words = `["sum(crates)" "/evs/notes/in/may.csv" "--by" "who"]`
	for script, want := range map[string]string{
		"ur calc 'sum(crates)' in/may.csv --by who":                     words,
		"cd in && calc 'sum(crates)' may.csv --by who > /tmp/a.csv":     words,
		"f=in/may.csv; ur calc 'sum(crates)' \"$f\" --by who | sort":    words,
		"ur calc 'sum(crates)' in/may.csv":                              "",
		"cat in/may.csv | ur calc 'sum(crates)' --by who":               `["sum(crates)" "--by" "who"]|`,
		"for f in in/*.csv; do ur calc 'sum(crates)' $f --by who; done": words,
	} {
		evs, heard := newFakeEvs(), ""
		evs.put(notesId, "in/may.csv", "who,crates\nBram,2\nOdile,3\n")
		commands := map[string]bash.Command{"ur": func(context.Context, *bash.Call) int { return 1 }}
		status, err := Run(t.Context(), &Args{Evs: evs, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Dir: "/evs/notes", Commands: commands, Now: time.Now, Zone: time.UTC, Stdout: io.Discard, Stderr: io.Discard,
			HasHeader: func(rows [][]string) (bool, bool) { return rows[0][0] == "who", true },
			Printed: func(table *calc.Printed) {
				if heard += fmt.Sprintf("%q", table.Words); table.IsPiped {
					heard += "|"
				}
			}}, script)
		if heard != want || status != 0 || err != nil {
			t.Errorf("%s: heard %s, want %s; %d %v", script, heard, want, status, err)
		}
	}
}
