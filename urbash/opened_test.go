package urbash

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// Whoever asked hears of each file of the network that a script opens, and hears that it is closed again, however the
// script ends. A file in /tmp and one that isn't there are none of them.
func TestTheShellSaysWhichFilesAreOpen(t *testing.T) {
	for _, one := range []struct {
		script string
		// The most files that were open at once, and every one that was.
		mostOpen int
		names    []string
	}{
		{script: "cat todo.md; cat todo.md", mostOpen: 1, names: []string{"todo.md"}},
		{script: "while read -r line; do cat 2026/may.md; done < todo.md", mostOpen: 2, names: []string{"2026/may.md", "todo.md"}},
		{script: "for i in 1 2; do echo $i >> n; done; cat n > /tmp/n; cat /tmp/n", mostOpen: 1, names: []string{"n"}},
		{script: "exec > out.md; echo one; exit 3", mostOpen: 1, names: []string{"out.md"}},
		{script: "cat none.md; ls; echo x > /tmp/x; rm todo.md"},
	} {
		open, seen, mostOpen := map[string]int{}, map[string]bool{}, 0
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		_, err := Run(t.Context(), &Args{Evs: newFakeEvs(), Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Dir: "/evs/notes", Now: time.Now,
			Stdout: stdout, Stderr: stderr, Opened: func(place *Place, isOpen bool) {
				if place.Repo.Name != "notes" {
					t.Errorf("%s: a file of %s", one.script, place.Repo.Name)
				}
				if seen[place.Path] = true; isOpen {
					open[place.Path] += 1
				} else if open[place.Path] -= 1; open[place.Path] == 0 {
					delete(open, place.Path)
				}
				mostOpen = max(mostOpen, len(open))
			}}, one.script)
		names := []string{}
		for name := range seen {
			names = append(names, name)
		}
		slices.Sort(names)
		if err != nil || len(open) != 0 || mostOpen != one.mostOpen || fmt.Sprint(names) != fmt.Sprint(one.names) {
			t.Errorf("%s: %d open at once of %q, want %d of %q, and %v stay open: %v %s", one.script, mostOpen, names, one.mostOpen, one.names, open, err, stderr)
		}
	}
}
