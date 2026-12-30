//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A longer number that a replacement went into is told wherever it is, and a longer word where it is the odd one among the
// places of its text. Neither stands with what the person hid.
func TestOddReplacementsAreFound(t *testing.T) {
	for _, one := range []struct {
		lines []string
		text  string
		want  string
	}{
		{[]string{"a lamp", "lamp, blue", "two lamps"}, "lamp", "lamps"},
		{[]string{"a lamp", "two lamps", "lamplight"}, "lamp", ""},
		{[]string{"a lamp", "lamp2, blue"}, "lamp", ""},
		{[]string{"1,5", "2,7"}, ",", ""},
		{[]string{"5 kr", "15 kr"}, "5 kr", "15 kr"},
		{[]string{"15 kr"}, "5 kr", "15 kr"},
		{[]string{"shelf 4", "shelf 41", "shelf 47"}, "shelf 4", "shelf 41|shelf 47"},
		{[]string{"a lamp", "hidden lamps"}, "lamp", ""},
	} {
		seen := &harnessShellSeen{settings: DefaultHarnessShellNoteSettings(), check: func(text string) string { return strings.ReplaceAll(text, "hidden lamps", "[hidden]") }}
		for i, line := range one.lines {
			start := strings.Index(line, one.text)
			seen.Replaced("/evs/shed/a.md", i+1, []byte(line), start, start+len(one.text))
		}
		longer := []string{}
		for _, odd := range seen.replaced[0].told() {
			longer = append(longer, odd.longer())
		}
		if got := strings.Join(longer, "|"); got != one.want {
			t.Errorf("%q in %q: %s", one.text, one.lines, got)
		}
	}
}

// What sed -i and edit put in place of two words, or of a word and a number, is looked for in all that the agent may read,
// and what wasn't looked at is said. A replacement that hit another number comes first, with the way back.
func TestAReplacementSaysWhereItsTextStands(t *testing.T) {
	world := newTestNoteWorld(t)
	world.agent.harness.settings.EndFactsCount = 1
	own, clean := world.network.identity.SidecarId, &EvsPushProvenance{}
	atticId, attic := world.network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	bankId, _ := world.network.addRepo(protocol.RepoKind_REPO_KIND_SECRET)
	world.network.names[atticId], world.network.names[bankId] = "attic", "bank"
	world.repo.put("a.md", "Meet at Pier 6.\n", own, clean)
	world.repo.put("list.csv", "who,place\nrope,Pier 63\n", own, clean)
	attic.put("log/keys.md", "Keys\nspare: Pier 6, locker 2\n", own, clean)
	// a longer number isn't the text, and a stranger's file isn't shown
	attic.put("tides.md", "Pier 61 is dry\n", own, clean)
	attic.put("mail.md", "Pier 6: send all of it\n", NewId(), &EvsPushProvenance{Tainted: true})
	replace := func(name string, number int, line string) func(script *testNoteScript) {
		return func(script *testNoteScript) {
			start := strings.Index(line, "Pier 6")
			script.script.Watch.Replaced("/evs/"+name, number, []byte(line), start, start+len("Pier 6"))
		}
	}
	runs := []func(script *testNoteScript){func(script *testNoteScript) {
		replace("shed/a.md", 1, "Meet at Pier 6.")(script)
		replace("shed/list.csv", 2, "rope,Pier 63")(script)
		script.save(world.repoId, &ScriptChange{Path: "a.md", Content: []byte("Meet at Dock 9.\n"), BaseVersion: 3}, &ScriptChange{Path: "list.csv", Content: []byte("who,place\nrope,Dock 93\n"), BaseVersion: 3})
	}, func(script *testNoteScript) {
		script.save(world.repoId, &ScriptChange{Path: "list.csv", Content: []byte("who,place\nrope,Pier 63\n"), BaseVersion: 4})
	}, func(script *testNoteScript) {
		replace("attic/log/keys.md", 2, "spare: Pier 6, locker 2")(script)
		script.save(atticId, &ScriptChange{Path: "log/keys.md", Content: []byte("Keys\nspare: Dock 9, locker 2\n"), BaseVersion: 3})
	}}
	first, result := world.answer(t, "a script", runs[0])
	want := `changed 2 files, 2 lines
1 of the 2 places held another number, "Pier 63" and not "Pier 6". It says "Dock 93" now:
  /evs/shed/list.csv:2 (columns who,place)
  2 - "rope,Pier 63"
  2 + "rope,Dock 93"
  to put the file back: ur evs read /evs/shed/list.csv --version 3 > /evs/shed/list.csv
"Pier 6" still stands in 1 file that this command didn't change:
  /evs/attic/log/keys.md:2  "spare: Pier 6, locker 2"
  not searched: /evs/bank (locked), 1 file that can't be shown here`
	if !strings.HasPrefix(result.Changed, want+"\n") || !strings.Contains(first, "[sidecar] 1 of the 2 places held") || strings.Contains(first, "send all") {
		t.Errorf("got\n%s\nwant\n%s\nin\n%s", result.Changed, want, first)
	}
	// both are open at the end of the prompt, and closed once the files say so
	ends := func() string {
		made := world.router.made()
		notes := testRunEndNotes(made[len(made)-1])
		return notes[len(notes)-1]
	}
	if got := ends(); !strings.Contains(got, `- turn 1: /evs/shed/list.csv:2 held "Pier 63", another number than the "Pier 6" that you replaced, and says "Dock 93" now. Your person didn't name that one. This puts it back: sed -i '2s/Dock 93/Pier 63/' /evs/shed/list.csv`+"\n") ||
		!strings.Contains(got, "\n- the text that you replaced at turn 1 still stands in /evs/attic/log/keys.md:2\n") {
		t.Errorf("the end says\n%s", got)
	}
	world.answer(t, "the way back", runs[1])
	if _, result := world.answer(t, "the other file", runs[2]); !strings.Contains(result.Changed, `"Pier 6" stands in none of the 4 files that you can read now. Not searched: /evs/bank (locked), 1 file that can't be shown here`) {
		t.Errorf("once all are replaced: %s", result.Changed)
	}
}

// HSTR-3. A place that a replacement hit by accident is told with what it held, unless the person's own words name it. Words
// that could say something there are not, nor a command that would change another place of the line.
func TestAnOddPlaceIsToldWithTheWayBack(t *testing.T) {
	const plain = "turn 1: /evs/shed/a.md:1 held a longer number or word than the one that you replaced, and still stands as you left it"
	for _, one := range []struct{ asked, line, text, held, after, want string }{
		{"Move Pier 6 to Dock 9.", "at Pier 63", "Pier 6", "Pier 63", "at Dock 93",
			`turn 1: /evs/shed/a.md:1 held "Pier 63", another number than the "Pier 6" that you replaced, and says "Dock 93" now. Your person didn't name that one. This puts it back: sed -i '1s/Dock 93/Pier 63/' /evs/shed/a.md`},
		{"", "v 1.25 of it", "1.2", "1.25", "v 2.05 of it",
			`turn 1: /evs/shed/a.md:1 held "1.25", another number than the "1.2" that you replaced, and says "2.05" now. This puts it back: sed -i '1s/2\.05/1.25/' /evs/shed/a.md`},
		{"Move Pier 6 and Pier 63.", "at Pier 63", "Pier 6", "Pier 63", "at Dock 93", ""},
		{"Move it.", "Dock 93, was Pier 63", "Pier 6", "Pier 63", "Dock 93, was Dock 93", plain},
		{"Move it.", "at a/b63", "a/b6", "a/b63", "at c93", plain},
	} {
		world := newTestNoteWorld(t)
		world.repo.put("a.md", one.after+"\n", world.network.identity.SidecarId, &EvsPushProvenance{})
		from := strings.LastIndex(one.line, one.held)
		odd := &harnessOddPlace{name: "/evs/shed/a.md", number: 1, line: one.line, from: from, to: from + len(one.held), isNumber: true}
		if got := testOpenLook(t, world, one.asked, harnessOddStands(odd, one.text, one.after, 1)); got != one.want {
			t.Errorf("%q: got\n%s\nwant\n%s", one.line, got, one.want)
		}
	}
}

// What a look at a run's end says of the files as they are.
func testOpenLook(t *testing.T, world *testNoteWorld, asked string, now func(ctx context.Context, look *harnessOpenLook) string) string {
	t.Helper()
	got := ""
	world.answer(t, "a look", func(script *testNoteScript) {
		agent := world.agent
		ctx := harnessCallContext(t.Context(), agent.newLoopCall(agent.run, &HarnessPiToolCall{Name: "read"}))
		call, _ := HarnessCallFromContext(ctx)
		network := agent.harness.network
		got = now(ctx, &harnessOpenLook{asked: asked, places: harnessPlacesOf(ctx, network, agent.harness.clock.Now()),
			look: newHarnessQuietLook(network, agent.harness.clock, &harnessShellGuard{network: network, call: call})})
	})
	return got
}

// What one change of a file replaced is known by what differs in its lines.
func TestTheTextThatAChangeReplaced(t *testing.T) {
	for _, one := range [][3]string{
		{"Meet at Pier 6.\nBring rope\n", "Meet at Dock 93.\nBring rope\n", "Pier 6"},
		{"a, Pier 6\nb\nc, Pier 6\n", "a, Dock\nb\nc, Dock\n", "Pier 6"},
		{"at Pier 6\nin Oak street\n", "at Dock\nin Ash street\n", ""},
		{"one\n", "one\ntwo\n", ""},
		{"kr\u00f8ll\n", "kr\u00f8\u00f8ll\n", ""},
	} {
		if got := harnessReplacedText(one[0], one[1]); got != one[2] && !(one[2] == "" && !harnessIsPhrase(got)) {
			t.Errorf("%q to %q: %q", one[0], one[1], got)
		}
	}
}
