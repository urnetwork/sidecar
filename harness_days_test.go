//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
)

func TestADaysFormIsTold(t *testing.T) {
	for _, one := range []struct {
		want     string
		names    bool
		patterns []string
	}{
		{want: "letters", patterns: []string{"YYYY", "YYYY-MM-DD", "DD/MM/YYYY", "yyyymmdd", "^YYYY-MM-DD$"}},
		{want: "letters", names: true, patterns: []string{"*YYYY*", "*YYYY-MM-DD*", "YYYY-MM-DD-*.md"}},
		{want: "digits", patterns: []string{`\d{4}`, `[0-9]{4}-[0-9]{2}-[0-9]{2}`, `[0-9]\{4\}`, `20[0-9][0-9]`, `(19|20)\d{2}`, `\b\d{1,2}/\d{1,2}/\d{2}\b`, `\d+/\d+/\d+`,
			`\d{1,2} (January|February|March) \d{4}`, `[0-9]{1,2} [A-Z][a-z]+ [0-9]{4}`, `\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4}`, `\d{1,2} \w+ \d{4}`}},
		{want: "digits", names: true, patterns: []string{"*[0-9][0-9][0-9][0-9]*", "[0-9][0-9][0-9][0-9]-[0-9][0-9]-*.md"}},
		{patterns: []string{"2026", "add", "mm", `\d`, `\d+`, `[0-9]{3}-[0-9]{4}`, `tel \d{4}`, `rope|\d{4}`, "May", `v\d+\.\d+`, "", ".*", "dd mm-long", `\d{5}`}},
		{names: true, patterns: []string{"*.md", "*day*", "*2026*", "*[0-9]*", "*"}},
	} {
		for _, pattern := range one.patterns {
			if got := harnessDayFormOf(pattern, &HarnessScriptSearch{Names: one.names}); got != one.want {
				t.Errorf("%q: %q, want %q", pattern, got, one.want)
			}
		}
	}
}

func TestASearchForADaysFormIsAnsweredWithDays(t *testing.T) {
	files := [][2]string{
		{"/evs/shed/rope.md", "# Rope\nBought on 4 June 2026, 20 m\nby 5 June 2026\n"},
		{"/evs/shed/tar.md", "Tar, 1/2/26\n"},
		{"/evs/shed/oars.md", "see https://boats.example/2026/oars and file 2026/oars.md, 3000 or 20260 of them\n"},
	}
	const want = ` A day or a year stands in 2:
  /evs/shed/rope.md:2   "Bought on 4 June 2026, 20 m"
  /evs/shed/tar.md:1   "Tar, 1/2/26"
  none that is known here in /evs/shed/oars.md`
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"YYYY-MM-DD"}}, files); got != `Nothing holds "YYYY-MM-DD", in 3 files searched. The letters stand for themselves.`+want {
		t.Error(got)
	}
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{`\d{4}-\d{2}`}}, files); got != `Nothing holds "\\d{4}-\\d{2}", in 3 files searched.`+want {
		t.Error(got)
	}
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{`\d{4}-\d{2}`}}, files[2:]); got != `Nothing holds "\\d{4}-\\d{2}", in 1 file searched. No day and no year that is known here stands in what the files hold.` {
		t.Error(got)
	}
	// what the person hid is told as neither
	near := newHarnessNearSearch(&HarnessScriptSearch{Patterns: []string{"YYYY"}}, DefaultHarnessNearSettings(), func(text string) string { return strings.ReplaceAll(text, "4 June 2026", "[hidden]") }, nil)
	near.File("/evs/shed/rope.md")
	near.Line(1, []byte("Bought on 4 June 2026"))
	if got := near.dayText(DefaultHarnessNoteSettings(), nil); got != "" {
		t.Error(got)
	}
}

// A text has a day or a year in every form that people write one in.
func TestADayIsKnownInItsForms(t *testing.T) {
	for text, want := range map[string]bool{
		"4 June": true, "June 4": true, "the 4th of June": true, "on 4. June 2026": true, "2026/06/04": true, "20260604": true, "2026.06.04": true, "06/2026": true, "2026-06": true, "May 3rd": true,
		"4/6/26": true, "summer of 2026": true,
		"2026/oars.md": false, "3000": false, "20260": false, "20261350": false, "you may 3 times": false, "40 june bugs": false, "June": false, "4 juniper": false, "1.25": false, "a/2026/06/oars": false,
	} {
		if got := harnessHasDay(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestAMoveSaysWhatItsNewDayIsFrom(t *testing.T) {
	for _, one := range []struct{ from, to, text, want string }{
		{"/evs/shed/a.md", "/evs/shed/2026-06-04-rope.md", "Rope\n20 m\n", "the new name brings in 2026-06-04, and no year stands in its text"},
		{"/evs/shed/a.md", "/evs/shed/2026/a.md", "Rope, 4 June\n", "the new name brings in 2026, and no year stands in its text"},
		{"/evs/shed/a.md", "/evs/shed/2026/2026-06-04-rope.md", "on 11 October 2025\n", "the new name brings in 2026-06-04, and its text says 11 October 2025"},
		{"/evs/shed/a.md", "/evs/shed/2026-06.md", "2026-05-01, May 2nd, 2026, 3 May 2026, 4 May 2026", "the new name brings in 2026-06, and none of the 4 days in its text is that one: 2026-05-01, 3 May 2026, 4 May 2026, …"},
		// it agrees, or there is no telling
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "on June 4th, 2026\nby 1 July 2026", ""},
		{"/evs/shed/a.md", "/evs/shed/2026/a.md", "11 October 2025, for the summer of 2026", ""},
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "4/6/26\n", ""},
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "on 20260604, not 3 May 2025\n", ""},
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "the summer of 2025\n", ""},
		// it may agree in a form that isn't known
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "4. Juni 2026, valid until 1 March 2028\n", ""},
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "4 June '26, valid until 1 March 2028\n", ""},
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "4 June, valid until 1 March 2028\n", ""},
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "2026/06/04, valid until 1 March 2028\n", ""},
		{"/evs/shed/a.md", "/evs/shed/2026-06-04.md", "5 June, valid until 1 March 2028\n", "the new name brings in 2026-06-04, and its text says 1 March 2028"},
		{"/evs/shed/2026-06-04.md", "/evs/shed/2026/2026-06-04.md", "Rope\n", ""},
		{"/evs/shed/a.md", "/evs/shed/old/a.md", "Rope\n", ""},
		{"/evs/shed/a.md", "/evs/shed/20267.md", "Rope\n", ""},
	} {
		if got := harnessNewNameDay(one.from, one.to, &one.text); got != one.want {
			t.Errorf("%s to %s with %q: %q, want %q", one.from, one.to, one.text, got, one.want)
		}
	}
	if got := harnessNewNameDay("a.md", "2026.md", nil); got != "" {
		t.Error(got)
	}
}

// SKL-21. A script that moved files is told both, the form of the names once a folder.
func TestAScriptIsToldOfDaysInNames(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	for name, text := range map[string]string{"a.md": "Rope\n", "b.md": "Tar\n", "c.md": "Oars, 2 July 2026\n", "d.md": "Nails, 2 July 2025\n", "2025/2025-03-21-mast.md": "Mast\n", "2026/2026-03-21-mast.md": "Mast\n", "2026/2026-04-02-sail.md": "Sail\n"} {
		world.repo.put(name, text, own, &EvsPushProvenance{})
	}
	move := func(from string, to string) string {
		_, result := world.answer(t, "mv", func(script *testNoteScript) {
			_, base := script.read(world.repoId, from)
			script.script.Watch.Moved("/evs/shed/"+from, "/evs/shed/"+to)
			text, _ := script.read(world.repoId, from)
			script.save(world.repoId, &ScriptChange{Path: from, Remove: true, BaseVersion: base}, &ScriptChange{Path: to, Content: []byte(text)})
		})
		return result.Changed
	}
	if got := move("a.md", "2026/2026-06-04-rope.md"); !strings.Contains(got, "2026-06-04-rope.md\n  the new name brings in 2026-06-04, and no year stands in its text\n") || strings.Contains(got, "begin") {
		t.Errorf("a day of its own: %q", got)
	}
	if got := move("c.md", "2026/c.md"); strings.Contains(got, "brings in") || !strings.Contains(got, "\nThe 2 that were there before this run begin with a day, and c.md doesn't") {
		t.Errorf("another form: %q", got)
	}
	// one alone is no form of a folder's names
	if got := move("d.md", "2025/d.md"); strings.Contains(got, "with a day") {
		t.Errorf("beside a single one: %q", got)
	}
	if got := move("b.md", "2026/b.md"); strings.Contains(got, "with a day") || !strings.Contains(got, "brings in 2026, and no year") {
		t.Errorf("a second time: %q", got)
	}
}
