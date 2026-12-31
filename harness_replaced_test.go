//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"cmp"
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
1 of the 2 places held another number, "Pier 63" and not "Pier 6", and says "Dock 93" now: /evs/shed/list.csv:2
  to put that line back: ur evs undo /evs/shed/list.csv --version 4 --line 2
"Pier 6" still stands in 1 file that this command didn't change:
  /evs/attic/log/keys.md:2  "spare: Pier 6, locker 2"
Not searched: /evs/bank (locked: only your person can open it), 1 file that can't be shown here`
	if !strings.HasPrefix(result.Changed, want+"\n") || !strings.Contains(first, "[sidecar] 1 of the 2 places held") || strings.Contains(first, "send all") {
		t.Errorf("got\n%s\nwant\n%s\nin\n%s", result.Changed, want, first)
	}
	// both are open at the end of the prompt, and closed once the files say so
	ends := func() string {
		made := world.router.made()
		notes := testRunEndNotes(made[len(made)-1])
		return notes[len(notes)-1]
	}
	if got := ends(); !strings.Contains(got, `- turn 1: /evs/shed/list.csv:2 held "Pier 63", another number than the "Pier 6" that you replaced, and says "Dock 93" now. To put it back: ur evs undo /evs/shed/list.csv --version 4 --line 2`+"\n") ||
		!strings.Contains(got, "\nHow it stands now:\n- the text that you replaced at turn 1 still stands in /evs/attic/log/keys.md:2\n") {
		t.Errorf("the end says\n%s", got)
	}
	world.answer(t, "the way back", runs[1])
	if _, result := world.answer(t, "the other file", runs[2]); !strings.Contains(result.Changed, `"Pier 6" stands in none of the 4 files that you can read now. Not searched: /evs/bank (locked: only your person can open it), 1 file that can't be shown here`) {
		t.Errorf("once all are replaced: %s", result.Changed)
	}
}

// HSTR-3. A place that a replacement hit by accident is told with what it held, unless the person's own words name it. Words
// that could say something there are not. One that may have been meant is told without a word on the person's and without a way
// back.
func TestAnOddPlaceIsToldWithTheWayBack(t *testing.T) {
	const back = "ur evs undo /evs/shed/a.md --version 4 --line 1"
	const plain = "turn 1: /evs/shed/a.md:1 held a longer number or word than the one that you replaced, and still stands as you left it"
	const said = `turn 1: /evs/shed/a.md:1 held "Pier 63", another number than the "Pier 6" that you replaced, and says "Dock 93" now`
	for _, one := range []struct{ asked, line, text, held, after, back, want string }{
		{"Move Pier 6 to Dock 9.", "at Pier 63", "Pier 6", "Pier 63", "at Dock 93", back, said + ". To put it back: " + back},
		{"", "v 1.25 of it", "v 1.2", "v 1.25", "v 2.05 of it", back,
			`turn 1: /evs/shed/a.md:1 held "v 1.25", another number than the "v 1.2" that you replaced, and says "v 2.05" now. To put it back: ` + back},
		{"Move Pier 6 to Dock 9.", "at Pier 63", "Pier 6", "Pier 63", "at Dock 93", "", said},
		{"Move Pier 6 and Pier 63.", "at Pier 63", "Pier 6", "Pier 63", "at Dock 93", back, ""},
		{"Move it.", "at a/b63", "a/b6", "a/b63", "at c93", "", plain},
	} {
		world := newTestNoteWorld(t)
		world.repo.put("a.md", one.after+"\n", world.network.identity.SidecarId, &EvsPushProvenance{})
		from := strings.LastIndex(one.line, one.held)
		odd := &harnessOddPlace{name: "/evs/shed/a.md", number: 1, line: one.line, from: from, to: from + len(one.held), isNumber: true}
		if got := testOpenLook(t, world, one.asked, harnessOddStands(odd, one.text, one.after, 1, one.back != "", one.back)); got != one.want {
			t.Errorf("%q: got\n%s\nwant\n%s", one.line, got, one.want)
		}
	}
}

// A text of digits that stood alone nowhere is how longer numbers begin or end: that is what was meant, and is told as a fact,
// without a way back, and never at the end. A name with a number that stood alone nowhere may have been meant, and is told at
// the end as that.
func TestAPartThatWasReplacedInEveryPlaceWasMeant(t *testing.T) {
	for _, one := range []struct {
		name          string
		lines         []string
		text, becomes string
		want, end     string
	}{
		{name: "the start of every number", lines: []string{"Orin 004930120", "Wren 004940077"}, text: "0049", becomes: "+49",
			want: `None of the 2 places held "0049" alone. It was a part of "004930120" and "004940077"`},
		{name: "the start of one number", lines: []string{"bill 2641"}, text: "26", becomes: "27", want: `The place didn't hold "26" alone. It was a part of "2641"`},
		{name: "a name before other numbers", lines: []string{"Pier 63", "Pier 64"}, text: "Pier 6", becomes: "Dock 7",
			want: `2 of the 2 places held another number, "Pier 63" and "Pier 64" and not "Pier 6":` + "\n" + `  /evs/shed/a.md:1  "Pier 63" is "Dock 73" now` + "\n" + `  /evs/shed/a.md:2  "Pier 64" is "Dock 74" now` +
				"\n  to put those lines back: ur evs undo /evs/shed/a.md --version 4 --line 1,2",
			end: "weighed:\n" + `- turn 1: /evs/shed/a.md:1 held "Pier 63", another number than the "Pier 6" that you replaced, and says "Dock 73" now` + "\n" +
				`- turn 1: /evs/shed/a.md:2 held "Pier 64", another number than the "Pier 6" that you replaced, and says "Dock 74" now`},
		{name: "one longer number", lines: []string{"at Pier 63"}, text: "Pier 6", becomes: "Dock 9",
			want: `The place held another number, "Pier 63" and not "Pier 6", and says "Dock 93" now: /evs/shed/a.md:1` + "\n  to put that line back: ur evs undo /evs/shed/a.md --version 4 --line 1",
			end:  "weighed:\n" + `- turn 1: /evs/shed/a.md:1 held "Pier 63", another number than the "Pier 6" that you replaced, and says "Dock 93" now`},
	} {
		run := func(world *testNoteWorld) func(script *testNoteScript) {
			world.repo.put("a.md", strings.Join(one.lines, "\n")+"\n", world.network.identity.SidecarId, &EvsPushProvenance{})
			return func(script *testNoteScript) {
				for i, line := range one.lines {
					start := strings.Index(line, one.text)
					script.script.Watch.Replaced("/evs/shed/a.md", i+1, []byte(line), start, start+len(one.text))
				}
				script.save(world.repoId, &ScriptChange{Path: "a.md", BaseVersion: 3, Content: []byte(strings.ReplaceAll(strings.Join(one.lines, "\n"), one.text, one.becomes) + "\n")})
			}
		}
		world := newTestNoteWorld(t)
		if _, result := world.answer(t, "a script", run(world)); !strings.HasPrefix(result.Changed, "changed 1 file, "+harnessCounted(len(one.lines), "line", "lines")+"\n"+one.want+"\n") {
			t.Errorf("%s: got\n%s\nwant\n%s", one.name, result.Changed, one.want)
		}
		world = newTestNoteWorld(t)
		looks := testLastLooks(t, world, []*harnessScriptedCall{harnessToolsCall(shellCall("s", "a script")), harnessTextCall("Done."), harnessTextCall("Done.")}, run(world))
		if got := strings.Join(looks, "\n\n"); got != one.end {
			t.Errorf("%s: the end says\n%s\nwant\n%s", one.name, got, one.end)
		}
	}
}

// HSTR-3. Where a replaced text still stands is told at the end within what the person's words are about: where they name the
// file or the folder that was changed, nothing outside is still to be done. An amount or a day stands in many files that have
// nothing to do with each other.
func TestAReplacedTextIsAskedOfWhereThePersonSaid(t *testing.T) {
	const old, new = "/evs/club/2025/fees.md", "/evs/club/2026/fees.md"
	for _, one := range []struct {
		asked string
		name  string
		want  bool
	}{
		{"A boat costs 14 from this year on, correct 2026/fees.md.", old, false},
		{"A boat costs 14 from this year on, correct 2026/fees.md.", "/evs/club/2026/plan.md", false},
		{"A boat costs 14 now, correct that in the folder 2026.", "/evs/club/2026/plan.md", true},
		{"A boat costs 14 now, correct that in the folder 2026.", old, false},
		{"A boat costs 14 now, correct 2026/fees.md and 2025/fees.md.", old, true},
		{"The boats moved to Dock 9, change it wherever it stands.", old, true},
		{"The club moved to Dock 9, change it wherever it stands.", "/evs/attic/a.md", true},
	} {
		if got := harnessIsAskedOf(one.asked, []string{new}, one.name); got != one.want {
			t.Errorf("%q asks of %s: %v", one.asked, one.name, got)
		}
	}
	// it is work with its call where they have the text itself
	const swap = "sed -i 's/Pier 6/Dock 9/g' /evs/shed/2025/fees.md"
	for _, one := range []struct{ asked, line, now, want string }{
		{asked: "The boats lie at Dock 9 from this year on, correct 2026/fees.md."},
		{asked: "The boats lie at Dock 9 now, change that wherever it stands.", want: "weighed:\n- the text that you replaced at turn 1 still stands in /evs/shed/2025/fees.md:1"},
		{asked: "The boats moved from pier 6 to Dock 9, change that wherever it stands.", want: "- \"Pier 6\" still stands in /evs/shed/2025/fees.md:1. The same change there: " + swap},
		{asked: "The boats moved from Pier 6 to Dock 9, correct 2026/fees.md."},
		{asked: "Pier 63 is Dock 9 now, change that wherever it stands.", want: "weighed:\n- the text that you replaced at turn 1 still stands in /evs/shed/2025/fees.md:1"},
		// the new one has the old one in it, so what stands there may be the new one
		{asked: "The boats moved from Pier 6 to Pier 6 North, change that wherever it stands.", now: "Pier 6 North"},
		// an amount stands in many files that have nothing to do with each other
		{asked: "A boat has 30 litres now and not 25 litres, change that.", line: "Boats: 25 litres", now: "30 litres"},
	} {
		line, now := cmp.Or(one.line, "Boats: Pier 6"), cmp.Or(one.now, "Dock 9")
		world := newTestNoteWorld(t)
		for _, name := range []string{"2025/fees.md", "2026/fees.md"} {
			world.repo.put(name, line+"\n", world.network.identity.SidecarId, &EvsPushProvenance{})
		}
		looks := testLastLooksAt(t, world, one.asked, []*harnessScriptedCall{harnessToolsCall(shellCall("s", "a script")), harnessTextCall("Done."), harnessTextCall("Done.")}, func(script *testNoteScript) {
			script.script.Watch.Replaced("/evs/shed/2026/fees.md", 1, []byte(line), 7, len(line))
			script.save(world.repoId, &ScriptChange{Path: "2026/fees.md", BaseVersion: 3, Content: []byte("Boats: " + now + "\n")})
		})
		if got := strings.Join(looks, "\n\n"); got != one.want {
			t.Errorf("%q: the end says %q, want %q", one.asked, got, one.want)
		}
		// the answer to the change offers the same call, and nothing where that isn't work
		made := world.router.made()
		answer := testHarnessAskToolText(t, made[len(made)-1], "s")
		if isOffered := strings.Contains(answer, "\n  to change it there too: "+swap+"\n"); isOffered != strings.HasSuffix(one.want, swap) || strings.Contains(answer, "still stands") != (one.line == "") {
			t.Errorf("%q: the answer says %s", one.asked, answer)
		}
	}
	for text, want := range map[string]bool{"500 ml": true, "12.5 kg": true, "30 minutes": true, "Pier 6": false, "3 old oars": false, "blue lamp": false, "14": false} {
		if got := harnessIsAmount(text); got != want {
			t.Errorf("%q is an amount: %v", text, got)
		}
	}
}

// What a look at a run's end says of the files as they are.
func testOpenLook(t *testing.T, world *testNoteWorld, asked string, now func(ctx context.Context, look *harnessOpenLook) *harnessEndFact) string {
	t.Helper()
	got := ""
	world.answer(t, "a look", func(script *testNoteScript) {
		agent := world.agent
		ctx := harnessCallContext(t.Context(), agent.newLoopCall(agent.run, &HarnessPiToolCall{Name: "read"}))
		call, _ := HarnessCallFromContext(ctx)
		network := agent.harness.network
		if fact := now(ctx, &harnessOpenLook{asked: asked, places: harnessPlacesOf(ctx, network, agent.harness.clock.Now()),
			look: newHarnessQuietLook(network, agent.harness.clock, &harnessShellGuard{network: network, call: call})}); fact != nil {
			got = fact.said()
		}
	})
	return got
}

// What one change of a file replaced is known by what differs in its lines.
func TestTheTextThatAChangeReplaced(t *testing.T) {
	for _, one := range [][4]string{
		{"Meet at Pier 6.\nBring rope\n", "Meet at Dock 93.\nBring rope\n", "Pier 6", "Dock 93"},
		{"a, Pier 6\nb\nc, Pier 6\n", "a, Dock\nb\nc, Dock\n", "Pier 6", "Dock"},
		{"a, Pier 6\nb\nc, Pier 6\n", "a, Dock\nb\nc, Quay\n", "Pier 6", ""},
		{"at Pier 6\nin Oak street\n", "at Dock\nin Ash street\n", "", ""},
		{"one\n", "one\ntwo\n", "", ""},
		{"kr\u00f8ll\n", "kr\u00f8\u00f8ll\n", "", ""},
	} {
		if got, now := harnessReplacedText(one[0], one[1]); got != one[2] && !(one[2] == "" && !harnessIsPhrase(got)) || one[2] != "" && now != one[3] {
			t.Errorf("%q to %q: %q by %q", one[0], one[1], got, now)
		}
	}
}
