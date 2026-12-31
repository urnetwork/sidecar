//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
	"time"
)

// SKL-21. A move that gives a file a year, a month or a day which nothing known says of it isn't made. Where its text names
// another one, the move that the text wants is said.
func TestAMoveIntoAYearThatNothingSaysIsHeld(t *testing.T) {
	const none = ", and no year stands in the file's text, in its name or in your person's words. Leave it there, do all the rest, and name it in your last message"
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for _, one := range []struct {
		what, from, to, text, asked string
		lines                       []string
		came                        time.Time
		want                        string
	}{
		{what: "no year", from: "/evs/boat/in/d.md", to: "/evs/boat/2026/d.md", text: "Rope\n20 m\n", want: "/evs/boat/in/d.md is where it was: the folder is of 2026" + none},
		{what: "a day without its year", from: "/evs/boat/in/d.md", to: "/evs/boat/2026/d.md", text: "Rope, 4 June\n", want: "/evs/boat/in/d.md is where it was: the folder is of 2026" + none},
		{what: "a month", from: "/evs/boat/in/d.md", to: "/evs/boat/2026-03/d.md", text: "Rope\n", want: "/evs/boat/in/d.md is where it was: the folder is of 2026-03" + none},
		{what: "a new name", from: "/evs/boat/in/d.md", to: "/evs/boat/2026-03-21-rope.md", text: "Rope\n", want: "/evs/boat/in/d.md is where it was: the new name is of 2026-03-21" + none},
		{what: "a year in a path", from: "/evs/boat/in/d.md", to: "/evs/boat/2026/d.md", text: "Goes with /evs/boat/2026/mast.md and https://boat.example/2026/x\n", want: "/evs/boat/in/d.md is where it was: the folder is of 2026" + none},
		{what: "another year", from: "/evs/boat/in/b.md", to: "/evs/boat/2026/b.md", text: "Rope, 11 October 2025\n",
			want: "/evs/boat/in/b.md is where it was: the folder is of 2026, and its text says 11 October 2025: mkdir -p /evs/boat/2025 && mv /evs/boat/in/b.md /evs/boat/2025/b.md"},
		{what: "another month", from: "/evs/boat/in/b.md", to: "/evs/boat/2026/03/b.md", text: "Rope, 11 October 2025\n",
			want: "/evs/boat/in/b.md is where it was: the folder is of 2026/03, and its text says 11 October 2025: mkdir -p /evs/boat/2025/10 && mv /evs/boat/in/b.md /evs/boat/2025/10/b.md"},
		{what: "another day", from: "/evs/boat/in/b.md", to: "/evs/boat/20260321_rope.md", text: "Rope, 11 October 2025\n",
			want: "/evs/boat/in/b.md is where it was: the new name is of 20260321, and its text says 11 October 2025: mv /evs/boat/in/b.md /evs/boat/20251011_rope.md"},
		{what: "two other years", from: "/evs/boat/in/b.md", to: "/evs/boat/2026/b.md", text: "11 October 2025, not 3 May 2024\n", want: "/evs/boat/in/b.md is where it was: the folder is of 2026, and its text says 11 October 2025, 3 May 2024"},
		// it is known
		{what: "its text", from: "/evs/boat/in/b.md", to: "/evs/boat/2026/b.md", text: "Rope, 11 October 2026\n"},
		{what: "a month by its name", from: "/evs/boat/in/b.md", to: "/evs/boat/2026/b.md", text: "Rope, 11/Oct/2026\n"},
		{what: "its text in another form", from: "/evs/boat/in/b.md", to: "/evs/boat/2026/b.md", text: "Rope, 11/10/26\n"},
		{what: "its old name", from: "/evs/boat/in/2026-03-21.md", to: "/evs/boat/2026/a.md", text: "Rope\n"},
		{what: "the folder it is from", from: "/evs/boat/2026/in/a.md", to: "/evs/boat/2026/a.md", text: "Rope\n"},
		{what: "their words", from: "/evs/boat/in/a.md", to: "/evs/boat/2026/a.md", text: "Rope\n", asked: "What is in there is all of 2026."},
		{what: "their words by the clock", from: "/evs/boat/in/a.md", to: "/evs/boat/2025/a.md", text: "Rope\n", asked: "What is in there is all from last year."},
		{what: "the clock says another", from: "/evs/boat/in/a.md", to: "/evs/boat/2026/a.md", text: "Rope\n", asked: "What is in there is all from last year.", want: "the folder is of 2026"},
		{what: "a line on it", from: "/evs/boat/in/a.md", to: "/evs/boat/2026/a.md", text: "Rope\n", lines: []string{"- a.md: March 2026"}},
		{what: "a line on another", from: "/evs/boat/in/a.md", to: "/evs/boat/2026/a.md", text: "Rope\n", lines: []string{"- b.md: March 2026"}, want: "the folder is of 2026"},
		{what: "when it came", from: "/evs/boat/in/a.md", to: "/evs/boat/2026/a.md", text: "Rope\n", asked: "Sort them by the year I added them.", came: now},
		// no such place
		{what: "a room", from: "/evs/boat/in/a.md", to: "/evs/boat/room-2014/a.md", text: "Rope\n"},
		{what: "a year in the middle", from: "/evs/boat/in/a.md", to: "/evs/boat/rope-2026.md", text: "Rope\n"},
		{what: "a number", from: "/evs/boat/in/a.md", to: "/evs/boat/3000/a.md", text: "Rope\n"},
		{what: "a year with no such month", from: "/evs/boat/in/a.md", to: "/evs/boat/2026-13/a.md", text: "Rope\n"},
	} {
		got := ""
		if held := harnessHeldMoveOf(one.from, one.to, one.text, one.asked, one.lines, one.came, now); held != nil {
			got = held.text()
		}
		if !strings.Contains(got, one.want) || (got == "") != (one.want == "") {
			t.Errorf("%s: %q, want %q", one.what, got, one.want)
		}
	}
}

// SKL-21. A script is told before the move, and the last message names the file that waits. What isn't a text moves as it is
// asked, and so does what the run made itself.
func TestAScriptsMoveIntoAYearWaits(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("in/d.md", "Rope\n", own, &EvsPushProvenance{})
	world.repo.put("in/b.md", "Rope, 11 October 2025\n", own, &EvsPushProvenance{})
	world.repo.put("in/a.jpg", "\xff\xd8\x00\x01", own, &EvsPushProvenance{})
	world.agent.runMemory(world.agent.run.Id()).changed([]*harnessChange{{path: "/evs/shed/in/new.md"}})
	world.repo.put("in/new.md", "Rope\n", own, &EvsPushProvenance{})
	for name, want := range map[string]string{
		"d.md":   "[sidecar] /evs/shed/in/d.md is where it was: the folder is of 2026, and no year stands in the file's text",
		"b.md":   "[sidecar] /evs/shed/in/b.md is where it was: the folder is of 2026, and its text says 11 October 2025: mkdir -p /evs/shed/2025 && mv /evs/shed/in/b.md /evs/shed/2025/b.md",
		"a.jpg":  "",
		"new.md": "",
	} {
		may := false
		text, _ := world.answer(t, "mv", func(script *testNoteScript) {
			if may = script.script.Watch.MayMove(script.ctx, "/evs/shed/in/"+name, "/evs/shed/2026/"+name); !may {
				script.end.Status = 1
			}
		})
		if may != (want == "") || !strings.Contains(text, want) {
			t.Errorf("%s: may be moved %t\n%s", name, may, text)
		}
		facts := world.agent.openFacts(t.Context(), "I moved the others.")
		waits, wrong := strings.Join(harnessFactsSaid(facts.waits), "\n"), strings.Join(harnessFactsSaid(facts.wrong), "\n")
		switch name {
		case "d.md":
			if waits != "/evs/shed/in/d.md wasn't moved, since no year stands in it. Name it" || facts.waits[0].isSaid || wrong != "" {
				t.Errorf("the end of %s: waits %q, open %q", name, waits, wrong)
			}
			if facts := world.agent.openFacts(t.Context(), "d.md has no date, so it is where it was."); len(facts.waits) != 1 || !facts.waits[0].isSaid {
				t.Errorf("named by now: %+v", facts.waits)
			}
		case "b.md":
			if waits != "" || !strings.HasPrefix(wrong, "/evs/shed/in/b.md is where it was, and its text is of 11 October 2025: mkdir -p /evs/shed/2025 && mv ") {
				t.Errorf("the end of %s: waits %q, open %q", name, waits, wrong)
			}
		default:
			if waits != "" || wrong != "" {
				t.Errorf("the end of %s: waits %q, open %q", name, waits, wrong)
			}
		}
	}
}
