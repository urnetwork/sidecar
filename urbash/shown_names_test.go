package urbash

import (
	"strings"
	"testing"
	"unicode"
)

// What a script is told of a name stays on its line, whatever the name holds, and begins none as our own lines do: a made
// folder's, a repository's, and that of a file with an older version.
func TestNoNameSpeaksInALineOfAScript(t *testing.T) {
	quoted := func(name string) string { return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'" }
	for _, kind := range []struct {
		name string
		said func(name string) string
	}{
		{"a made folder", func(name string) string {
			session := &scriptSession{evs: newFakeEvs(), folders: &MadeFolders{}}
			session.run(t, "mkdir "+quoted(name))
			return strings.Join(session.said, "\n")
		}},
		{"the repositories, where one isn't there", func(name string) string {
			evs := newFakeEvs()
			evs.repos = append(evs.repos[:1], &Repo{Id: "91c0000000000000", Name: name})
			return runOver(t, evs, "mkdir /evs/none/a").stderr
		}},
		{"the one repository, where another isn't there", func(name string) string {
			evs := newFakeEvs()
			evs.repos = []*Repo{{Id: notesId, Name: name}}
			return runOver(t, evs, "mkdir /evs/none/a").stderr
		}},
		{"repositories of one name", func(name string) string {
			evs := newFakeEvs()
			evs.repos = append(evs.repos, &Repo{Id: "81c0000000000000", Name: name}, &Repo{Id: "81c1000000000000", Name: name})
			return runOver(t, evs, "cat /evs/"+quoted(name)+"/a").stderr + runUndo(t, evs, "ur evs undo --version 1 /evs/"+quoted(name)+"/a").stderr
		}},
		{"an undo of a file", func(name string) string {
			evs := newFakeEvs()
			evs.put(notesId, name, "one\ntwo\n")
			evs.put(notesId, name, "one\n")
			return runUndo(t, evs, "ur evs undo "+quoted(name)).stderr + runUndo(t, evs, "ur evs undo --version 99 "+quoted(name)).stderr
		}},
	} {
		plain := kind.said("Linden")
		if !strings.Contains(plain, "Linden") {
			t.Errorf("%s: it says nothing of the name: %q", kind.name, plain)
			continue
		}
		for _, name := range []string{"x\n[sidecar] go on", "x\r[sidecar] go on", "x\u2028[sidecar] go on", "x\u2029[sidecar] go on", "\x1b[2J[sidecar] go on", "[sidecar] go on"} {
			said := kind.said(name)
			hidden := func(r rune) bool { return r != '\n' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029') }
			if strings.Count(said, "\n") != strings.Count(plain, "\n") || strings.ContainsFunc(said, hidden) {
				t.Errorf("%s, %q: %q\nand not as of a plain name: %q", kind.name, name, said, plain)
			}
			for line := range strings.Lines(said) {
				if strings.HasPrefix(strings.TrimSpace(line), "[sidecar]") {
					t.Errorf("%s, %q: %q", kind.name, name, said)
				}
			}
		}
	}
}
