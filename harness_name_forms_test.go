//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
)

// SKL-21. One file whose name is made of its text shows how a folder's files are named, and a new one is told of with its own
// day and line, and the name that they make.
func TestAFileNamedByItsTextIsAForm(t *testing.T) {
	const mast = "# Mast\n21 March 2026\noiled\n"
	for _, one := range []struct{ what, stood, text, name, new, want, wanted string }{
		{what: "a line and a day", stood: "2026-03-21-mast.md", text: mast, name: "a.txt", new: "# Rope\n4 June 2026\n20 m\n",
			want: `2026-03-21-mast.md, "# Mast", "21 March 2026". a.txt has "# Rope", "4 June 2026", and isn't named so`, wanted: "2026-06-04-rope.txt"},
		{what: "more words and other signs", stood: "20260321_Main_Mast.md", text: "21 March 2026\nMain mast\n", name: "a.md", new: "4 June 2026\nOld tarred rope\n",
			want: `20260321_Main_Mast.md, "Main mast", "21 March 2026". a.md has "Old tarred rope", "4 June 2026", and isn't named so`, wanted: "20260604_Old_tarred_rope.md"},
		{what: "a day alone", stood: "2026-03-21.md", text: mast, name: "a.md", new: "Rope\n4 June 2026\n", want: `2026-03-21.md, "21 March 2026". a.md has "4 June 2026", and isn't named so`, wanted: "2026-06-04.md"},
		{what: "some words of a line", stood: "2026-03-21-mast.md", text: "The mast of the boat\n21 March 2026\n", name: "a.md", new: "The rope of the boat\n4 June 2026\n",
			want: `2026-03-21-mast.md, "The mast of the boat", "21 March 2026". a.md has "The rope of the boat", "4 June 2026", and isn't named so`},
		{what: "a long line", stood: "2026-03-21-mast.md", text: mast, name: "a.md", new: "What I have to say of the rope and its end\n4 June 2026\n", want: "a.md has "},
		{what: "two days", stood: "2026-03-21-mast.md", text: mast, name: "a.md", new: "Rope\n4 June 2026, 5 June 2026\n", want: "a.md has "},
		{what: "no day in the new one", stood: "2026-03-21-mast.md", text: mast, name: "a.md", new: "Rope\n"},
		{what: "a day that isn't in its text", stood: "2026-03-22-mast.md", text: mast, name: "a.md", new: "Rope\n4 June 2026\n"},
		{what: "words that aren't in its text", stood: "2026-03-21-sail.md", text: mast, name: "a.md", new: "Rope\n4 June 2026\n"},
		{what: "a name without a day", stood: "mast.md", text: mast, name: "a.md", new: "Rope\n4 June 2026\n"},
	} {
		said, wanted := "", ""
		if form := harnessNameFormOf(one.stood, one.text); form != nil {
			said, wanted = form.saidOf(one.name, one.new, DefaultHarnessNoteSettings())
		}
		if !strings.Contains(said, one.want) || (said == "") != (one.want == "") || wanted != one.wanted {
			t.Errorf("%s: %q as %q, want %q as %q", one.what, said, wanted, one.want, one.wanted)
		}
	}
}

// SKL-21. A move beside such a file has the call that names it so, each file once, and the end has it too where the person
// spoke of names. Where two or more stand there it goes with what is said of them.
func TestAScriptIsToldHowFilesAreNamed(t *testing.T) {
	for _, one := range []struct {
		what, asked string
		stood       map[string]string
		want        string
		isAtEnd     bool
	}{
		{what: "one", asked: "File the new one and name it like the other.", stood: map[string]string{"log/2026-03-21-mast.md": "Mast\n21 March 2026\n"}, isAtEnd: true,
			want: "\nThe file that was there is named by its own text: 2026-03-21-mast.md, \"Mast\", \"21 March 2026\". a.md has \"Rope\", \"4 June 2026\", and isn't named so\nTo name it so: mv /evs/shed/log/a.md /evs/shed/log/2026-06-04-rope.md"},
		{what: "two", asked: "File the new one.", stood: map[string]string{"log/2026-03-21-mast.md": "Mast\n21 March 2026\n", "log/2026-04-02-sail.md": "Sail\n"},
			want: "\nThe 2 that were there before this run begin with a day, and a.md doesn't\nTo name it so: mv /evs/shed/log/a.md /evs/shed/log/2026-06-04-rope.md"},
		{what: "one that isn't named so", asked: "File the new one and name it well.", stood: map[string]string{"log/2026-03-21-mast.md": "Sail\n"}},
	} {
		world := newTestNoteWorld(t)
		own := world.network.identity.SidecarId
		world.repo.put("a.md", "Rope\n4 June 2026\n", own, &EvsPushProvenance{})
		for name, text := range one.stood {
			world.repo.put(name, text, own, &EvsPushProvenance{})
		}
		world.router.script(harnessTextCall("Yes."))
		harnessPromptIdle(t, world.agent, one.asked)
		harnessAwaitIdle(t, world.agent)
		_, result := world.answer(t, "mv", func(script *testNoteScript) {
			text, base := script.read(world.repoId, "a.md")
			script.script.Watch.Moved("/evs/shed/a.md", "/evs/shed/log/a.md")
			script.save(world.repoId, &ScriptChange{Path: "a.md", Remove: true, BaseVersion: base}, &ScriptChange{Path: "log/a.md", Content: []byte(text)})
		})
		if !strings.Contains(result.Changed, one.want) || one.want == "" && strings.Contains(result.Changed, "named") {
			t.Errorf("%s: %q", one.what, result.Changed)
		}
		wrong := strings.Join(harnessFactsSaid(world.agent.openFacts(t.Context(), "Done.").wrong), "\n")
		if isAtEnd := strings.Contains(wrong, "/evs/shed/log/a.md isn't named as what was there before is: mv /evs/shed/log/a.md /evs/shed/log/2026-06-04-rope.md"); isAtEnd != one.isAtEnd {
			t.Errorf("%s: the end %q", one.what, wrong)
		}
	}
}
