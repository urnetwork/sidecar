//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
)

// SHL-23. A line that a deletion was meant for stayed, since the pattern had a space more than the line: the answer showed the
// two in one sentence, and they looked the same. It says what differs, and gives the call for the one line that is that near.
func TestASedThatFitsNothingSaysWhatKeepsItFromALine(t *testing.T) {
	const text = "# Shed\n\n- Oil the lamp\n- Buy oars [new]\n- Mend the Net\nPier 63\n- tar\n- tar\nropes: 3 4\n"
	const say, space, capitals = "Nothing was changed: line ", " of /evs/shed/list.md differs from your pattern only in white space: ", " of /evs/shed/list.md differs from your pattern only in large and small letters: "
	for _, one := range []struct{ commands, pattern, want string }{
		// a space more inside, at the start and at the end, one less, and a tab
		{"s/- Oil the  lamp//", "- Oil the  lamp", say + "3" + space + "\"- Oil the lamp\"\n  to take that line out: sed -i '/^- Oil the lamp$/d' /evs/shed/list.md"},
		{"/^  - Oil the lamp$/d", "^  - Oil the lamp$", say + "3" + space + "\"- Oil the lamp\"\n  to take that line out: sed -i '/^- Oil the lamp$/d' /evs/shed/list.md"},
		{"/Oil the lamp /d", "Oil the lamp ", say + "3" + space + "\"- Oil the lamp\"\n  to take that line out: sed -i '/^- Oil the lamp$/d' /evs/shed/list.md"},
		{"s/-Oil the lamp/- Fill the lamp/", "-Oil the lamp", say + "3" + space + "\"- Oil the lamp\"\n  to change that line: sed -i 's/- Oil the lamp/- Fill the lamp/' /evs/shed/list.md"},
		{"s/the\tlamp/the lantern/g", "the\tlamp", say + "3" + space + "\"- Oil the lamp\"\n  to change that line: sed -i 's/the lamp/the lantern/g' /evs/shed/list.md"},
		// capitals, and both
		{"s/mend the net/Sell the Net/", "mend the net", say + "5" + capitals + "\"- Mend the Net\"\n  to change that line: sed -i 's/Mend the Net/Sell the Net/' /evs/shed/list.md"},
		{"/mend  the net/d", "mend  the net", say + "5 of /evs/shed/list.md differs from your pattern only in white space and in large and small letters: \"- Mend the Net\"\n" +
			"  to take that line out: sed -i '/^- Mend the Net$/d' /evs/shed/list.md"},
		// a sign that means something in a pattern
		{"/- Buy oars [new]/d", "- Buy oars [new]", say + "4 of /evs/shed/list.md has your pattern letter for letter, but [ means something else in a pattern: \"- Buy oars [new]\"\n" +
			"  to take that line out: sed -i '/^- Buy oars \\[new]$/d' /evs/shed/list.md"},
		{"s/oars [new]/oars/", "oars [new]", say + "4 of /evs/shed/list.md has your pattern letter for letter, but [ means something else in a pattern: \"- Buy oars [new]\"\n" +
			"  to change that line: sed -i 's/oars \\[new]/oars/' /evs/shed/list.md"},
		// two lines are as near, the new text would hold the old one each time, and the script did more than one thing
		{"/-  tar/d", "-  tar", say + "7" + space + "\"- tar\". So does another line"},
		{"s/Oil the  lamp/Oil the lamp twice/", "Oil the  lamp", say + "3" + space + "\"- Oil the lamp\""},
		{"s/Oil the  \\(lamp\\)/\\1/", "Oil the  \\(lamp\\)", "Nothing was changed: no line of /evs/shed/list.md fits s/Oil the  \\(lamp\\)/\\1/. The nearest is line 3: \"- Oil the lamp\""},
		{"", "Oil the  lamp", say + "3" + space + "\"- Oil the lamp\""},
		// another number isn't near, whatever its white space, and neither is what begins elsewhere
		{"s/Pier  6/Dock/", "Pier  6", "Nothing was changed: no line of /evs/shed/list.md fits s/Pier  6/Dock/. The nearest is line 6: \"Pier 63\""},
		{"s/ropes: 34/x/", "ropes: 34", "Nothing was changed: no line of /evs/shed/list.md fits s/ropes: 34/x/. The nearest is line 9: \"ropes: 3 4\""},
		{"s/^the  lamp/x/", "^the  lamp", "Nothing was changed: no line of /evs/shed/list.md fits s/^the  lamp/x/. The nearest is line 3: \"- Oil the lamp\""},
	} {
		world := newTestNoteWorld(t)
		world.repo.put("list.md", text, world.network.identity.SidecarId, &EvsPushProvenance{})
		_, result := world.answer(t, "sed -i", func(script *testNoteScript) {
			script.read(world.repoId, "list.md")
			script.script.Watch.Unchanged("/evs/shed/list.md", one.commands, []string{one.pattern})
		})
		if result.Changed != one.want {
			t.Errorf("%q:\ngot  %q\nwant %q", one.commands, result.Changed, one.want)
		}
	}
}

// SHL-23. The same of one of several files, never of a stranger's, whose lines aren't quoted, and once more with its call as the
// run ends, where nothing has changed the file since.
func TestASedThatFitsNothingIsToldWithItsCallAtTheEnd(t *testing.T) {
	const call = "sed -i '/^- Oil the lamp$/d' /evs/shed/b.md"
	const missed = "- /evs/shed/b.md is as it was: your sed at turn 1 fitted none of its lines"
	for name, one := range map[string]struct {
		author      func(world *testNoteWorld) (Id, *EvsPushProvenance)
		later       string
		said, atEnd string
	}{
		"its own":         {said: "Line 3 of /evs/shed/b.md differs from your pattern only in white space: \"- Oil the lamp\"\n  to take that line out: " + call, atEnd: missed + ". To take that line out: " + call},
		"changed since":   {later: "# Shed\n\n- Oil\n", said: "\n  to take that line out: " + call},
		"of a stranger's": {author: func(world *testNoteWorld) (Id, *EvsPushProvenance) { return NewId(), &EvsPushProvenance{Tainted: true} }},
	} {
		world := newTestNoteWorld(t)
		author, provenance := world.network.identity.SidecarId, &EvsPushProvenance{}
		if one.author != nil {
			author, provenance = one.author(world)
		}
		world.repo.put("a.md", "# Boat\n", world.network.identity.SidecarId, &EvsPushProvenance{})
		world.repo.put("b.md", "# Shed\n\n- Oil the lamp\n", author, provenance)
		runs := []func(script *testNoteScript){func(script *testNoteScript) {
			for _, name := range []string{"a.md", "b.md"} {
				script.script.Watch.Unchanged("/evs/shed/"+name, "s/- Oil the  lamp//", []string{"- Oil the  lamp"})
			}
		}}
		calls := []*harnessScriptedCall{harnessToolsCall(shellCall("s", "a script"))}
		if one.later != "" {
			runs = append(runs, func(script *testNoteScript) {
				script.save(world.repoId, &ScriptChange{Path: "b.md", BaseVersion: 3, Content: []byte(one.later)})
			})
			calls = append(calls, harnessToolsCall(shellCall("ss", "another")))
		}
		looks := strings.Join(testLastLooksAt(t, world, "Take the lamp off the list.", append(calls, harnessTextCall("Done."), harnessTextCall("Done.")), runs...), "\n\n")
		if strings.Contains(looks, call) != (one.atEnd != "") || !strings.Contains(looks, one.atEnd) {
			t.Errorf("%s: the end says\n%s\nwant\n%s", name, looks, one.atEnd)
		}
		answer := testHarnessAskToolText(t, world.router.made()[1], "s")
		if !strings.Contains(answer, one.said) || strings.Contains(answer, "lamp$/d") != (one.said != "") {
			t.Errorf("%s: the answer says\n%s\nwant\n%s", name, answer, one.said)
		}
	}
}
