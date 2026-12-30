package urbash

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// SHL-24. A file of the network that an agent's command reads and writes is saved once, with what the command made of it, and
// not at all where the command fails or makes the same of it.
func TestAReadFileOfTheNetworkIsSavedOnce(t *testing.T) {
	const first = "read /evs/notes/todo.md before writing it"
	for _, one := range []struct {
		script string
		holds  string
		pushes []string
		said   []string
		stderr string
	}{
		{script: "sort todo.md > todo.md", holds: "fix the gate\noil the lamps\n", pushes: []string{"notes: todo.md"}, said: []string{first}},
		{script: "cat todo.md | sort | tee todo.md", holds: "fix the gate\noil the lamps\n", pushes: []string{"notes: todo.md"}, said: []string{first}},
		{script: "cd /tmp; { echo first; cat /evs/notes/todo.md; } > /evs/notes/todo.md", holds: "first\noil the lamps\nfix the gate\n", pushes: []string{"notes: todo.md"}, said: []string{first}},
		{script: "cat todo.md > todo.md", holds: "oil the lamps\nfix the gate\n", said: []string{first}},
		{script: "cat todo.md none > todo.md", holds: "oil the lamps\nfix the gate\n", said: []string{"/evs/notes/todo.md stays as it was: cat ended with exit 1"}, stderr: "cat: none: No such file or directory\n"},
		{script: "sed -i s/oil/fill/ todo.md > todo.md", holds: "fill the lamps\nfix the gate\n", pushes: []string{"notes: todo.md"}},
	} {
		evs, said, stderr := newFakeEvs(), []string{}, &bytes.Buffer{}
		say := func(text string) { said = append(said, text) }
		status, err := Run(t.Context(), &Args{Evs: evs, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Dir: "/evs/notes", Now: time.Now, Say: say, ReadsFirst: say, Stderr: stderr}, one.script)
		if holds := evs.text(notesId, "todo.md"); err != nil || holds != one.holds || !slices.Equal(evs.pushes, one.pushes) || !slices.Equal(said, one.said) || stderr.String() != one.stderr {
			t.Errorf("%s\n%d %v %q\nholds %q\npushes %s\nsaid %s", one.script, status, err, stderr, holds, strings.Join(evs.pushes, " | "), strings.Join(said, " | "))
		}
	}
}
