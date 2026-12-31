//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"fmt"
	"strings"
	"testing"
)

const testOtherPump = "# The pump\nkeep_hours: 48\nport: 8080\nbars: 2\n"

// SHL-23. A number alone under a name that says nothing of its unit is another value where one beside it is just as much in
// its own unit, and a longer number is another one than the person's. What may be what they meant is not.
func TestAnotherValueIsFoundInAChange(t *testing.T) {
	for _, one := range []struct{ what, asked, replaced, before, after, named, want string }{
		{what: "another name", asked: "Keep the backups for 3 days now, not 2.", before: testOtherPump, after: strings.Replace(testOtherPump, "bars: 2", "bars: 3", 1), want: "4 beside 2"},
		{what: "by its name", asked: "Keep the backups for 3 days now, not 2.", before: testOtherPump, after: strings.Replace(testOtherPump, "bars: 2", "bars: 3", 1), named: "bars"},
		{what: "a name of theirs", asked: "Let the bars go up to 3 after 2 days.", before: testOtherPump, after: strings.Replace(testOtherPump, "bars: 2", "bars: 3", 1)},
		{what: "the unit of what was replaced before", asked: "It is 3 now.", replaced: "2 days", before: testOtherPump, after: strings.Replace(testOtherPump, "bars: 2", "bars: 3", 1), want: "4 beside 2"},
		{what: "no unit is known", asked: "It is 3 now.", before: testOtherPump, after: strings.Replace(testOtherPump, "bars: 2", "bars: 3", 1)},
		{what: "nothing is as much", asked: "Wait 10 seconds between two tries, not 5.", before: "retry_after: 5\nport: 8080\n", after: "retry_after: 10\nport: 8080\n"},
		{what: "nothing is as much, with another unit there", asked: "A walk takes 25 minutes and not 20.", before: "duration: 20\npause_seconds: 90\n", after: "duration: 25\npause_seconds: 90\n"},
		{what: "a price", asked: "Rope costs 14 a metre now.", before: "rope: 12\nlength_mm: 2000\n", after: "rope: 14\nlength_mm: 2000\n"},
		{what: "the right one", asked: "Keep the backups for 3 days now, not 2.", before: testOtherPump, after: strings.Replace(testOtherPump, "48", "72", 1)},
		{what: "both at once", asked: "Uploads may have 20 MB, not 5.", before: "{\n  \"rows\": 5,\n  \"maxBytes\": 5242880\n}\n", after: "{\n  \"rows\": 20,\n  \"maxBytes\": 20971520\n}\n", want: "2 beside 3"},
		{what: "another number", asked: "The boats moved from Pier 6 to Dock 9.", before: "who,where\nrope,Pier 63\n", after: "who,where\nrope,Dock 9\n", want: "2 is Pier 63 and not Pier 6"},
		{what: "another number of one name", asked: "Pier 6 is Pier 9 now.", before: "at Pier 63, left\n", after: "at Pier 9, left\n", want: "1 is Pier 63 and not Pier 6"},
		{what: "their number", asked: "The boats moved from Pier 6 to Dock 9.", before: "rope,Pier 6\n", after: "rope,Dock 9\n"},
		{what: "both are theirs", asked: "Pier 6 and Pier 63 are Dock 9 now.", before: "rope,Pier 63\n", after: "rope,Dock 9\n"},
		{what: "what comes isn't theirs", asked: "Is anything at Pier 6?", before: "rope,Pier 63\n", after: "rope,Dock 9\n"},
		{what: "the new one is the shorter one", asked: "Go back to version 1.2 of it.", before: "version 1.25\n", after: "version 1.2\n"},
	} {
		got, replaced := "", []string{}
		if one.replaced != "" {
			replaced = append(replaced, one.replaced)
		}
		if other := harnessOtherValueOf(one.before, one.after, one.asked, replaced, func(name string) bool { return name == one.named }); other != nil && other.beside != nil {
			got = fmt.Sprintf("%d beside %d", other.number, other.beside.number)
		} else if other != nil {
			got = fmt.Sprintf("%d is %s and not %s", other.number, other.held, other.asked)
		}
		if got != one.want {
			t.Errorf("%s: %q, want %q", one.what, got, one.want)
		}
	}
}

// SHL-23. What a script saves is stopped there, with the call for the value that is as much and the one for the line that was
// meant all the same. Each is taken and does what it says. For another number no call is offered.
func TestASaveOfAnotherValueIsNotMade(t *testing.T) {
	save := func(asked string, script string, before string, after string) (isStopped bool, said string) {
		world := newTestNoteWorld(t)
		world.repo.put("pump.yaml", before, world.network.identity.SidecarId, &EvsPushProvenance{})
		world.router.script(harnessTextCall("Done."))
		harnessPromptIdle(t, world.agent, asked)
		harnessAwaitIdle(t, world.agent)
		text, _ := world.answer(t, script, func(script *testNoteScript) {
			_, base := script.read(world.repoId, "pump.yaml")
			if reply := testHeldSave(script, world.repoId, &ScriptChange{Path: "pump.yaml", BaseVersion: base, Content: []byte(after)}); reply.Refusal != nil {
				isStopped, script.end.Status = true, 4
			}
		})
		return isStopped, strings.ReplaceAll(text, harnessOwnLinePrefix+" ", "")
	}
	const asked = "Keep the backups for 3 days now, not 2."
	const right, same = "sed -i '/keep_hours/s/48/72/' /evs/shed/pump.yaml", "sed -i '/bars/s/2/3/' /evs/shed/pump.yaml"
	wrong := strings.Replace(testOtherPump, "bars: 2", "bars: 3", 1)
	isStopped, said := save(asked, "sed -i 's/2/3/' pump.yaml", testOtherPump, wrong)
	if want := `Nothing was changed in /evs/shed/pump.yaml: line 4, "bars: 2", has the number 2 and says nothing of days. 2 days stand in line 2, in hours: "keep_hours: 48"` +
		"\nFor 3 days there: " + right + "\nIf you mean line 4 all the same: " + same; !isStopped || !strings.Contains(said, want) {
		t.Errorf("stopped %t\n%s", isStopped, said)
	}
	for call, want := range map[string]string{right: strings.Replace(testOtherPump, "48", "72", 1), same: wrong} {
		if first, second := testRunOfferedCall(t, "/evs/shed/pump.yaml", testOtherPump, call); first != want || second != want {
			t.Errorf("%s makes\n%s\nand then\n%s", call, first, second)
		}
		if isStopped, said := save(asked, call, testOtherPump, want); isStopped {
			t.Errorf("%s is stopped: %s", call, said)
		}
	}
	isStopped, said = save("The boats moved from Pier 6 to Dock 9.", "sed -i 's/Pier 63/Dock 9/' pump.yaml", "a: Pier 63\nb: Pier 63\n", "a: Dock 9\nb: Dock 9\n")
	if want := `Nothing was changed in /evs/shed/pump.yaml: line 1, "a: Pier 63", has "Pier 63". Your person's words have "Pier 6", and that is another one. Leave the line as it is. ` +
		"1 other line of it was to be changed with it, and that wasn't done either: do that by itself"; !isStopped || !strings.Contains(said, want) || strings.Contains(said, "sed -i") {
		t.Errorf("another number: stopped %t\n%s", isStopped, said)
	}
}

// SHL-23. edit stops there as well, in a file of the network and in the workspace's, and offers edits that name the value.
func TestAnEditOfAnotherValueIsNotMade(t *testing.T) {
	const file = "/evs/workshop/pump.yaml"
	edit := func(oldText string, newText string) string {
		arguments, _ := harnessToolReadingJson(map[string]any{"path": file, "edits": []*harnessEditReplacement{{OldText: oldText, NewText: newText}}})
		return string(arguments)
	}
	const before = "keep_hours: 48\nbars: 2\n"
	ask := func(arguments string, tainted bool) (string, string) {
		world := newHarnessPlaceWriteTestWorld(t)
		world.workshop.put("pump.yaml", before, world.network.identity.SidecarId, &EvsPushProvenance{Tainted: tainted})
		world.router.script(harnessToolsCall([3]string{"a", "edit", arguments}), harnessTextCall("Done."))
		harnessPromptIdle(t, world.agent, "Keep the backups for 3 days now, not 2.")
		harnessAwaitIdle(t, world.agent)
		made := world.router.made()
		return string(world.workshop.files["pump.yaml"].content), testHarnessAskToolText(t, made[len(made)-1], "a")
	}
	held, said := ask(edit("2", "3"), false)
	if want := `Nothing was changed in ` + file + `: line 2, "bars: 2", has the number 2 and says nothing of days. 2 days stand in line 1, in hours: "keep_hours: 48"`; held != before || !strings.Contains(said, want) {
		t.Fatalf("the file holds %q\n%s", held, said)
	}
	for words, want := range map[string]string{"For 3 days there": "keep_hours: 72\nbars: 2\n", "If you mean line 2 all the same": "keep_hours: 48\nbars: 3\n"} {
		_, edits := testOfferedEdit(t, said, words)
		if held, said := ask(edit(edits[0].OldText, edits[0].NewText), false); held != want {
			t.Errorf("%s: the file holds %q\n%s", words, held, said)
		}
	}
	// what others wrote isn't shown
	if held, said := ask(edit("2", "3"), true); held != before || strings.Contains(said, "keep_hours") || !strings.Contains(said, "line 2 has a number of something else than days. Line 1 has as much, in hours") {
		t.Errorf("a file of others holds %q\n%s", held, said)
	}
}

// SHL-23. The same call once more is answered with the call for the value that is as much, and never with the one for the line
// that was held. Another number has no other way, and says all of it again.
func TestAnotherValueHasItsOtherWay(t *testing.T) {
	offer := func(value *harnessNamedValue, number string) string { return "sed " + value.name + " " + number }
	isNamed := func(string) bool { return false }
	unit := harnessOtherValueOf(testOtherPump, strings.Replace(testOtherPump, "bars: 2", "bars: 3", 1), "Keep the backups for 3 days now, not 2.", nil, isNamed)
	number := harnessOtherValueOf("rope,Pier 63\n", "rope,Dock 9\n", "The boats moved from Pier 6 to Dock 9.", nil, isNamed)
	number.otherChangeCount = 2
	noCall := func(*harnessNamedValue, string) string { return "" }
	for _, one := range []struct {
		what, text, want string
	}{
		{"another unit", unit.text("/evs/shed/a.md", false, offer, DefaultHarnessNoteSettings()), "For 3 days there: sed keep_hours 72"},
		{"another unit with the held line's call alone", unit.text("/evs/shed/a.md", false, func(value *harnessNamedValue, number string) string {
			if value == unit.beside {
				return ""
			}
			return offer(value, number)
		}, DefaultHarnessNoteSettings()), ""},
		{"another number", number.text("/evs/shed/a.md", false, noCall, DefaultHarnessNoteSettings()), ""},
	} {
		if got := harnessWayIn(one.text); got != one.want {
			t.Errorf("%s: %q, want %q in\n%s", one.what, got, one.want, one.text)
		}
		if got := harnessAnotherWay(&HarnessPiToolCall{Name: "edit"}, refusalSaying(errHarnessOtherValue, one.text)); got != one.want {
			t.Errorf("%s, by edit: %q", one.what, got)
		}
	}
}
