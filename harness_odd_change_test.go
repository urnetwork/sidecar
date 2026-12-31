//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testOddPlan = "# Shed\n\n- Oil the door\n- Mend the rack by the window\n\n- Sweep\n"

// SHL-23. One line that becomes its neighbour, or an item that becomes one without any word of it, is odd. A line that keeps
// half its words, more than one line, and what isn't an item of a text are not.
func TestAnOddLineIsFoundInAChange(t *testing.T) {
	for _, one := range []struct{ what, name, before, after, want string }{
		{what: "the next line", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "Oil the door", "Mend the rack by the window", 1), want: "3 as 4"},
		{what: "the line before", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "Mend the rack by the window", "Oil the door", 1), want: "4 as 3"},
		{what: "a row like the next", name: "a.csv", before: "x,1\nred rope,2\nblue oar,3\n", after: "x,1\nblue oar,3\nblue oar,3\n", want: "2 as 3"},
		{what: "line ends of another kind", name: "a.md", before: "- Oil the door\r\n- Mend the rack\r\n", after: "- Mend the rack\r\n- Mend the rack\r\n", want: "1 as 2"},
		{what: "a state like the next one's", name: "a.csv", before: "rope,open now\nrope,paid now\n", after: "rope,paid now\nrope,paid now\n"},
		{what: "a brace", name: "a.js", before: "a\nif b {\n}\n}\n", after: "a\n}\n}\n}\n"},
		{what: "another item", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "Oil the door", "Buy paint", 1), want: "3 another"},
		{what: "another item of two lines", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "Oil the door", "Buy paint\n- Buy nails", 1), want: "3 another"},
		{what: "no item any more", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "- Oil the door", "Buy paint", 1), want: "3 another"},
		{what: "the last item", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "Sweep", "Buy paint", 1), want: "6 another"},
		{what: "a word of it", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "Oil the door", "Paint the door red", 1)},
		{what: "another count", name: "a.md", before: "- 2 ropes\n- oars\n", after: "- 1 rope\n- oars\n"},
		{what: "a number alone", name: "a.md", before: "- 1400\n- 1500\n", after: "- 2700\n- 1500\n"},
		{what: "a line that is no item", name: "a.md", before: "Shed\nPier 6\nOpen\n", after: "Shed\nDock 9\nOpen\n"},
		{what: "a list of settings", name: "a.yml", before: "use:\n  - rope\n  - oar\n", after: "use:\n  - net\n  - oar\n"},
		{what: "two lines", name: "a.md", before: "- rope\n- oar\n- net\n", after: "- mast\n- sail\n- net\n"},
		{what: "nothing beside it", name: "a.md", before: "- rope\n", after: "- net\n"},
		{what: "a line that goes", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "- Oil the door\n", "", 1)},
		{what: "a line more", name: "a.md", before: testOddPlan, after: strings.Replace(testOddPlan, "- Sweep\n", "- Sweep\n- Buy paint\n", 1)},
		{what: "nothing", name: "a.md", before: testOddPlan, after: testOddPlan},
	} {
		got := ""
		if odd := harnessOddLineOf(one.name, one.before, one.after); odd != nil && odd.sameAs != 0 {
			got = fmt.Sprintf("%d as %d", odd.number, odd.sameAs)
		} else if odd != nil {
			got = fmt.Sprintf("%d another", odd.number)
		}
		if got != one.want {
			t.Errorf("%s: %q, want %q", one.what, got, one.want)
		}
	}
	odd := harnessOddLineOf("a.md", testOddPlan, strings.Replace(testOddPlan, "Oil the door", "Buy paint for it", 1))
	for asked, want := range map[string]bool{
		"":                                      false,
		"Tidy the shed.":                        false,
		"Is the door done?":                     false,
		"What came after oil the door?":         true,
		"Doors are oiled, we have to buy paint": false,
		"Put 'buy paint' where it says to oil the door.": true,
	} {
		if got := odd.isNamed(asked); got != want {
			t.Errorf("%q names it: %t", asked, got)
		}
	}
}

// The edit that a text offers behind words, as its two arguments.
func testOfferedEdit(t *testing.T, text string, words string) (path string, edits []*harnessEditReplacement) {
	t.Helper()
	_, offered, ok := strings.Cut(text, words+": ")
	offered, _, _ = strings.Cut(offered, "\n")
	in := struct {
		Path  string                    `json:"path"`
		Edits []*harnessEditReplacement `json:"edits"`
	}{}
	if err := json.Unmarshal([]byte(offered), &in); !ok || err != nil {
		t.Fatalf("no %q in %s: %v", words, text, err)
	}
	return in.Path, in.Edits
}

// SHL-23. edit doesn't make such a change, in a file of the network and in the workspace's, and names the line and two calls.
// Each does what its words say and is taken, and so is what the person asked for and what the run changes of its own.
func TestAnEditThatMakesAnotherLineIsNotMade(t *testing.T) {
	const file = "/evs/workshop/plan.md"
	edit := func(oldText string, newText string) string {
		arguments, _ := harnessToolReadingJson(map[string]any{"path": file, "edits": []*harnessEditReplacement{{OldText: oldText, NewText: newText}}})
		return string(arguments)
	}
	newWorld := func(tainted bool) *harnessPlaceWriteTestWorld {
		world := newHarnessPlaceWriteTestWorld(t)
		world.workshop.put("plan.md", testOddPlan, world.network.identity.SidecarId, &EvsPushProvenance{Tainted: tainted})
		return world
	}
	for _, one := range []struct {
		newText, says, likely, isLikely, asked, isAsked string
	}{
		{newText: "- Mend the rack by the window",
			says:   `Nothing was changed in ` + file + `: line 3, "- Oil the door", would say the same as line 4, "- Mend the rack by the window", which then stands there twice` + "\n",
			likely: "To take line 3 out", isLikely: strings.Replace(testOddPlan, "- Oil the door\n", "", 1),
			asked: "To have the other one twice all the same", isAsked: strings.Replace(testOddPlan, "Oil the door", "Mend the rack by the window", 1)},
		{newText: "- Buy paint",
			says:   `Nothing was changed in ` + file + `: line 3, "- Oil the door", was there before you began, and would be lost: "- Buy paint" has no word of it` + "\n",
			likely: "To add the new line and keep the old one", isLikely: strings.Replace(testOddPlan, "- Oil the door\n", "- Oil the door\n- Buy paint\n", 1),
			asked: "To replace the old one all the same", isAsked: strings.Replace(testOddPlan, "Oil the door", "Buy paint", 1)},
	} {
		world := newWorld(false)
		answers := world.calls(t, [3]string{"a", "edit", edit("- Oil the door", one.newText)})
		if held := string(world.workshop.files["plan.md"].content); held != testOddPlan || !strings.Contains(answers["a"], one.says) {
			t.Fatalf("%s: the file holds %q\n%s", one.newText, held, answers["a"])
		}
		// the same call once more is no yes
		if again := world.calls(t, [3]string{"b", "edit", edit("- Oil the door", one.newText)}); !strings.Contains(again["b"], one.says) || string(world.workshop.files["plan.md"].content) != testOddPlan {
			t.Errorf("%s, once more: %s", one.newText, again["b"])
		}
		for i, way := range [][2]string{{one.likely, one.isLikely}, {one.asked, one.isAsked}} {
			world := newWorld(false)
			path, edits := testOfferedEdit(t, answers["a"], way[0])
			arguments, _ := harnessToolReadingJson(map[string]any{"path": path, "edits": edits})
			answers := world.calls(t, [3]string{fmt.Sprint("c", i), "edit", string(arguments)})
			if held := string(world.workshop.files["plan.md"].content); held != way[1] {
				t.Errorf("%s, %s: the file holds %q\n%s", one.newText, way[0], held, answers[fmt.Sprint("c", i)])
			}
		}
	}

	// what others wrote isn't shown in a refusal
	theirs := newWorld(true)
	if answers := theirs.calls(t, [3]string{"a", "edit", edit("- Oil the door", "- Buy paint")}); strings.Contains(answers["a"], "rack") ||
		!strings.Contains(answers["a"], "line 3 was there before you began, and would be lost") || !strings.Contains(answers["a"], "To replace the old one all the same, have the line beside it in oldText and in newText too") {
		t.Errorf("a file of others: %s", answers["a"])
	}

	// its own line, and one that the person named
	own := newWorld(false)
	own.calls(t, [3]string{"a", "edit", edit("- Sweep", "- Sweep\n- Wash the net")})
	if answers := own.calls(t, [3]string{"b", "edit", edit("- Wash the net", "- Buy paint")}); !strings.Contains(string(own.workshop.files["plan.md"].content), "- Sweep\n- Buy paint\n") {
		t.Errorf("its own line: %s", answers["b"])
	}
	named := newWorld(false)
	named.router.script(harnessToolsCall([3]string{"a", "edit", edit("- Oil the door", "- Buy paint")}), harnessTextCall("Done."))
	harnessPromptIdle(t, named.agent, "In the plan, replace 'oil the door' with 'buy paint'.")
	harnessAwaitIdle(t, named.agent)
	if held := string(named.workshop.files["plan.md"].content); !strings.Contains(held, "- Buy paint\n- Mend") {
		t.Errorf("as the person asked: %q", held)
	}

	workspace := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"edit": harnessToolSpecs["edit"]}, nil)
	agent := workspace.agent(t, &HarnessAgentSpec{Tools: []string{"edit"}}).(*harnessAgent)
	if _, err := agent.workspace.WriteFile("plan.md", []byte(testOddPlan)); err != nil {
		t.Fatal(err)
	}
	workspace.router.script(harnessToolsCall([3]string{"a", "edit", `{"path":"plan.md","oldText":"- Oil the door","newText":"- Mend the rack by the window"}`}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "tidy up")
	harnessAwaitIdle(t, agent)
	made := workspace.router.made()
	if held, _, err := agent.workspace.ReadFile("plan.md", 1024); err != nil || string(held) != testOddPlan {
		t.Errorf("the workspace's holds %q: %v\n%s", held, err, testHarnessAskToolText(t, made[len(made)-1], "a"))
	}
}

// SHL-23. A script's save is refused in the same way, whole, with sed's commands for the line's words. A script that names
// the line by its number or whole, or has the line beside it, is saved, and so is a replacement that is made in other files too.
func TestASaveThatMakesAnotherLineIsNotMade(t *testing.T) {
	const both = "- Mend the rack by the window"
	for _, one := range []struct {
		what, script, after string
		isOther             bool
		want                string
	}{
		{what: "the next line", script: "sed -i 's/- Oil.*/" + both + "/' plan.md", after: both,
			want: `/evs/shed/plan.md wasn't changed: line 3, "- Oil the door", would say the same as line 4, "` + both + `", which then stands there twice
To take line 3 out: sed -i '/^- Oil the door$/d' /evs/shed/plan.md
To have the other one twice all the same: sed -i '/^- Oil the door$/c\` + both + `' /evs/shed/plan.md`},
		{what: "the next line, in more files than one", script: "for f in plan.md old.md; do sed -i 's/- Oil.*/" + both + "/' $f; done; sed -i 's/- Oil.*/" + both + "/' plan.md", after: both, want: "would say the same as line 4"},
		{what: "both lines", script: "cat > plan.md <<'E'\n# Shed\n\n" + both + "\n" + both + "\nE", after: both},
		{what: "both lines in one", script: `printf '# Shed\n\n` + both + `\n` + both + `\n\n- Sweep\n' > plan.md`, after: both},
		{what: "the next line by the number", script: "sed -i '3c\\" + both + "' plan.md", after: both},
		{what: "the next line by the whole line", script: "sed -i '/^- Oil the door$/c\\" + both + "' plan.md", after: both},
		{what: "another item", script: "sed -i 's/- Oil.*/- Orin'\"'\"'s paint/' plan.md", after: "- Orin's paint",
			want: `/evs/shed/plan.md wasn't changed: line 3, "- Oil the door", was there before you began, and would be lost: "- Orin's paint" has no word of it
To add the new line and keep the old one: grep -qxF -e '- Orin'\''s paint' /evs/shed/plan.md || sed -i '/^- Oil the door$/a\- Orin'\''s paint' /evs/shed/plan.md
To replace the old one all the same: sed -i '/^- Oil the door$/c\- Orin'\''s paint' /evs/shed/plan.md`},
		{what: "two items", script: `sed -i 's/- Oil.*/- Buy paint\n- Buy C:\\nails/' plan.md`, after: "- Buy paint\n- Buy C:\\nails",
			want: `To add the new line and keep the old one: grep -qxF -e '- Buy paint' /evs/shed/plan.md || sed -i '/^- Oil the door$/a\- Buy paint\n- Buy C:\\nails' /evs/shed/plan.md`},
		{what: "by its number", script: `sed -i '3c\- Buy paint' plan.md`, after: "- Buy paint"},
		{what: "by its number in s", script: `sed -i '3s/.*/- Buy paint/' plan.md`, after: "- Buy paint"},
		{what: "by another number", script: `sed -i '13s/.*/x/;s/- Oil.*/- Buy paint/' plan.md`, after: "- Buy paint", want: `/evs/shed/plan.md wasn't changed: line 3`},
		{what: "by its number with no quote", script: `sed -i 3s/Oil.*/Buy_paint/ plan.md`, after: "- Buy_paint"},
		{what: "by its number after another command", script: `sed -i -e '/Sweep/d; 3cBuy paint' plan.md`, after: "- Buy paint"},
		{what: "by its number and a space", script: `sed -i '3 s/.*/- Buy paint/' plan.md`, after: "- Buy paint"},
		{what: "its number as a count", script: `sed -i 's/- Oil.*/- 3 cups of paint/' plan.md`, after: "- 3 cups of paint", want: `/evs/shed/plan.md wasn't changed: line 3`},
		{what: "its number as a length", script: `sed -i 's/- Oil.*/- 3cm nails/' plan.md`, after: "- 3cm nails", want: `/evs/shed/plan.md wasn't changed: line 3`},
		{what: "with the line beside it", script: "cat > plan.md <<'E'\n- Buy paint\n" + both + "\nE", after: "- Buy paint"},
		{what: "in other files too", script: "sed -i 's/Oil the door/Buy paint/' *.md", after: "- Buy paint", isOther: true},
	} {
		world := newTestNoteWorld(t)
		own := world.network.identity.SidecarId
		world.repo.put("plan.md", testOddPlan, own, &EvsPushProvenance{})
		world.repo.put("old.md", "Oil the door today\n", own, &EvsPushProvenance{})
		reply := (*ScriptSaveReply)(nil)
		text, _ := world.answer(t, one.script, func(script *testNoteScript) {
			_, base := script.read(world.repoId, "plan.md")
			_, otherBase := script.read(world.repoId, "old.md")
			changes := []*ScriptChange{{Path: "plan.md", BaseVersion: base, Content: []byte(strings.Replace(testOddPlan, "- Oil the door", one.after, 1))}}
			if one.isOther {
				changes = append(changes, &ScriptChange{Path: "old.md", BaseVersion: otherBase, Content: []byte("Buy paint today\n")})
			}
			if reply = testHeldSave(script, world.repoId, changes...); reply.Refusal != nil {
				script.end.Status = 4
			}
		})
		said := strings.ReplaceAll(text, harnessOwnLinePrefix+" ", "")
		if isStopped := reply.Refusal != nil; isStopped != (one.want != "") || !strings.Contains(said, one.want) {
			t.Errorf("%s: stopped %t\n%s", one.what, isStopped, text)
		}
	}

	// at a terminal nothing is known of the run: another item is said, and the same line stopped
	changed := func(after string) (*ScriptRefusal, string) {
		look := &ScriptOddLook{Script: "sed -i 's/- Oil.*/" + after + "/' plan.md",
			Name: func(context.Context, Id, *ScriptChange) string { return "/evs/shed/plan.md" },
			Read: func(context.Context, Id, *ScriptChange) (string, bool) { return testOddPlan, true }}
		return look.Of(t.Context(), &ScriptSaveParams{Changes: []*ScriptChange{{Path: "plan.md", BaseVersion: 1, Content: []byte(strings.Replace(testOddPlan, "- Oil the door", after, 1))}, {Path: "new.md"}}})
	}
	if refusal, text := changed("- Buy paint"); refusal != nil || text != `line 3 of /evs/shed/plan.md, "- Oil the door", was replaced by one that has no word of it. If it was to stay: grep -qxF -e '- Oil the door' /evs/shed/plan.md || sed -i '/^- Buy paint$/i\- Oil the door' /evs/shed/plan.md` {
		t.Errorf("another item at a terminal: %+v %s", refusal, text)
	}
	if refusal, text := changed(both); refusal == nil || refusal.Path != "plan.md" || !strings.HasSuffix(text, "\n1 other change was to be saved with it, and that wasn't done either") {
		t.Errorf("the same line at a terminal: %+v %s", refusal, text)
	}
}
