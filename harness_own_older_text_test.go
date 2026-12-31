//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"fmt"
	"strings"
	"testing"
)

// A file whose second version took out a part that another file has in its own words, and what is said of it.
const (
	testOlderPart  = "\n## Without oars\n\nOne long pole and a calm day for each oar.\n"
	testOlderNow   = "# Boat\n\n- 2 sails\n- A coil of rope\n- 3 oars\n"
	testOlderOther = "# Skiff\n\n- 1 sail\n- 2 oars\n\n## Without oars\n\nA small motor and one can of fuel for each oar.\n"
	testOlderLine  = "A small motor and one can of fuel for each oar."
	testOlderGone  = `version 2 took out 2 lines: "## Without oars", "One long pole and a calm day for each oar."`
)

func testOlderVersions(person *EvsPushProvenance) []*harnessTestEvsFile {
	const before = "# Boat\n\n- 2 sails\n- 3 oars\n"
	return []*harnessTestEvsFile{testEvsVersion(before+testOlderPart, person), testEvsVersion(before, person), testEvsVersion(testOlderNow, person)}
}

func newTestOwnOlderWorld(t *testing.T) *harnessPlaceWriteTestWorld {
	t.Helper()
	world := newHarnessPlaceWriteTestWorld(t)
	world.workshop.putVersions("boat.md", world.network.identity.SidecarId, testOlderVersions(&EvsPushProvenance{})...)
	world.workshop.put("skiff.md", testOlderOther, world.network.identity.SidecarId, &EvsPushProvenance{})
	world.workshop.put("plan.md", testOddPlan, world.network.identity.SidecarId, &EvsPushProvenance{})
	return world
}

func (self *harnessPlaceWriteTestWorld) holds(t *testing.T, name string, want string) {
	t.Helper()
	if got := string(self.workshop.files[name].content); got != want {
		t.Errorf("%s holds\n%q\nwant\n%q", name, got, want)
	}
}

// Asked for what a file used to say, a model took the same part of another file. Its edit was refused with two ready calls that
// wrote the other file's line. The refusal says whose line it is and gives the call that brings the file's own part back.
func TestARefusedLineOfAnotherFileLeadsToTheFilesOwnPart(t *testing.T) {
	const (
		edit   = `{"edits":[{"newText":"` + testOlderLine + `","oldText":"3 oars"}],"path":"/evs/workshop/boat.md"}`
		unfit  = `{"edits":[{"newText":"` + testOlderLine + `","oldText":"three wooden paddles"}],"path":"/evs/workshop/boat.md"}`
		own    = "\n/evs/workshop/boat.md had a part of its own, which isn't in it any more: " + testOlderGone + ". To put that back, and keep all that came since: ur evs undo /evs/workshop/boat.md --version 2"
		theirs = "The new line is line 8 of /evs/workshop/skiff.md, word for word"
	)
	for _, one := range []struct {
		what, asked, edit string
		isFirst           bool
		want              string
	}{
		{what: "a line that would take the place of one", asked: "What did I use when I had no oars? Put that back.", edit: edit,
			want: `Nothing was changed in /evs/workshop/boat.md: line 5, "- 3 oars", was there before you began, and would be lost. ` + theirs + ". It goes in all the same where your call has the line beside it too" + own},
		{what: "a text that isn't there", asked: "What did I use when I had no oars? Put that back.", edit: unfit, want: "\n" + theirs + own},
		{what: "where the person named the other file", asked: "Have the motor of the skiff in my list too.", edit: edit, want: "\nTo add the new line and keep the old one: "},
		{what: "before a look at the other file", asked: "What did I use when I had no oars? Put that back.", edit: edit, isFirst: true, want: "\nTo add the new line and keep the old one: "},
	} {
		world := newTestOwnOlderWorld(t)
		if one.isFirst {
			world.router.script(harnessToolsCall([3]string{"edit", "edit", one.edit}), harnessTextCall("Done."))
		} else {
			world.router.script(harnessToolsCall([3]string{"boat", "read", `{"path":"/evs/workshop/boat.md"}`}, [3]string{"skiff", "read", `{"path":"/evs/workshop/skiff.md"}`}),
				harnessToolsCall([3]string{"edit", "edit", one.edit}), harnessTextCall("Done."))
		}
		harnessPromptIdle(t, world.agent, one.asked)
		harnessAwaitIdle(t, world.agent)
		made := world.router.made()
		answer := testHarnessAskToolText(t, made[len(made)-1], "edit")
		if !strings.Contains("\n"+answer, one.want) {
			t.Errorf("%s: got\n%s\nwant\n%s", one.what, answer, one.want)
		}
		if strings.Contains(one.want, own) && strings.Contains(answer, testOlderLine) {
			t.Errorf("%s: the other file's line stands in the answer:\n%s", one.what, answer)
		}
		world.holds(t, "boat.md", testOlderNow)
		if len(world.workshop.written()) != 0 {
			t.Errorf("%s: a refused edit wrote", one.what)
		}
	}
}

// The same line went in as an added one and nothing was said of it, so the person was told that their own part is back. The
// answer names both files and gives the calls that take the line out and put the own part back.
func TestAMadeLineOfAnotherFileLeadsToTheFilesOwnPart(t *testing.T) {
	const said = "[sidecar] line 6 of /evs/workshop/boat.md is line 8 of /evs/workshop/skiff.md, word for word. /evs/workshop/boat.md had a part of its own, which isn't in it any more: " + testOlderGone +
		"\n[sidecar] to undo this and put back what version 2 took out: ur evs undo /evs/workshop/boat.md --version 4%s && ur evs undo /evs/workshop/boat.md --version 2\n"
	for _, one := range []struct{ what, tool, args, lines, holds string }{
		{what: "a line added", tool: "edit", args: `{"edits":[{"after":"- 3 oars","newText":"` + testOlderLine + `"}],"path":"/evs/workshop/boat.md"}`,
			holds: testOlderNow + "- " + testOlderLine + "\n"},
		{what: "the whole file, with another change", tool: "write", args: `{"path":"/evs/workshop/boat.md","content":"# Boat\n\n- 2 new sails\n- A coil of rope\n- 3 oars\n` + testOlderLine + `\n"}`,
			lines: " --line 6", holds: strings.Replace(testOlderNow, "2 sails", "2 new sails", 1) + testOlderLine + "\n"},
	} {
		world := newTestOwnOlderWorld(t)
		world.calls(t, [3]string{"boat", "read", `{"path":"/evs/workshop/boat.md"}`}, [3]string{"skiff", "read", `{"path":"/evs/workshop/skiff.md"}`})
		answer := world.calls(t, [3]string{"change", one.tool, one.args})["change"]
		if want := fmt.Sprintf(said, one.lines); !strings.Contains(answer, want) {
			t.Errorf("%s: got\n%s\nwant\n%s", one.what, answer, want)
		}
		world.holds(t, "boat.md", one.holds)
	}
}

// What a script saves is answered in the same way, where a search alone showed the other file, and the end of the run names the
// line that still stands there.
func TestAScriptsLineOfAnotherFileLeadsToTheFilesOwnPart(t *testing.T) {
	const own = "/evs/shed/boat.md had a part of its own, which isn't in it any more: " + testOlderGone
	world := newTestNoteWorld(t)
	world.agent.harness.settings.EndFactsCount = 1
	world.repo.putVersions("boat.md", world.network.identity.SidecarId, testOlderVersions(&EvsPushProvenance{})...)
	world.repo.put("skiff.md", testOlderOther, world.network.identity.SidecarId, &EvsPushProvenance{})
	world.answer(t, "grep -r oar /evs/shed", func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "oar", "boat.md", "skiff.md") })

	text, _ := world.answer(t, "sed -i 's/3 oars/"+testOlderLine+"/' boat.md", func(script *testNoteScript) {
		_, base := script.read(world.repoId, "boat.md")
		change := &ScriptChange{Path: "boat.md", BaseVersion: base, Content: []byte(strings.Replace(testOlderNow, "3 oars", testOlderLine, 1))}
		if reply := testHeldSave(script, world.repoId, change); reply.Refusal == nil {
			t.Error("the item was replaced")
		}
		script.end.Status, script.end.Stderr = 4, "sed: couldn't open file boat.md: it wasn't changed\n"
	})
	want := `[sidecar] /evs/shed/boat.md wasn't changed: line 5, "- 3 oars", was there before you began, and would be lost. The new line is line 8 of /evs/shed/skiff.md, word for word. It goes in all the same where your call has the line beside it too
[sidecar] ` + own + ". To put that back, and keep all that came since: ur evs undo /evs/shed/boat.md --version 2"
	if !strings.Contains(text, want) || strings.Contains(text, testOlderLine) {
		t.Errorf("a line replaced: got\n%s\nwant\n%s", text, want)
	}
	if held := string(world.repo.files["boat.md"].content); held != testOlderNow {
		t.Errorf("the refused save left %q", held)
	}

	const now = testOlderNow + testOlderLine + "\n"
	_, result := world.answer(t, "grep motor skiff.md >> boat.md", func(script *testNoteScript) {
		script.read(world.repoId, "skiff.md")
		script.save(world.repoId, &ScriptChange{Path: "boat.md", BaseVersion: 3, Content: []byte(now)})
	})
	want = "line 6 of /evs/shed/boat.md is line 8 of /evs/shed/skiff.md, word for word. " + own +
		"\nto undo this and put back what version 2 took out: ur evs undo /evs/shed/boat.md --version 4 && ur evs undo /evs/shed/boat.md --version 2"
	if !strings.HasSuffix(result.Changed, want) {
		t.Errorf("a line added: got\n%s\nwant\n%s", result.Changed, want)
	}
	if held := string(world.repo.files["boat.md"].content); held != now {
		t.Errorf("the save left %q", held)
	}
	made := world.router.made()
	notes := strings.Join(testRunEndNotes(made[len(made)-1]), "\n")
	if want := "line 6 of /evs/shed/boat.md is line 8 of /evs/shed/skiff.md, word for word, and what version 2 took out of /evs/shed/boat.md itself isn't back"; !strings.Contains(notes, want) {
		t.Errorf("the end: got\n%s\nwant\n%s", notes, want)
	}
}

// A change was answered without a word of what is gone from its file, so the run took its work for done. Each change says it, by
// the file's name first, however often the run changed the file, until the part is back.
func TestEachChangeOfAFileSaysWhatIsGoneFromIt(t *testing.T) {
	world := newTestOwnOlderWorld(t)
	const still = "[sidecar] /evs/workshop/boat.md: version 2 took out 2 lines, from \"## Without oars\" on, and they aren't back: ur evs history /evs/workshop/boat.md\n"
	for count := 2; count < 9; count += 1 {
		answer := world.calls(t, [3]string{fmt.Sprintf("sails-%d", count), "edit", fmt.Sprintf(`{"path":"/evs/workshop/boat.md","edits":[{"oldText":"%d sails","newText":"%d sails"}]}`, count, count+1)})[fmt.Sprintf("sails-%d", count)]
		if !strings.Contains(answer, still) {
			t.Errorf("%d sails: got\n%s\nwant\n%s", count+1, answer, still)
		}
		world.holds(t, "boat.md", strings.Replace(testOlderNow, "2 sails", fmt.Sprintf("%d sails", count+1), 1))
	}
	answer := world.calls(t, [3]string{"back", "edit", `{"path":"/evs/workshop/boat.md","edits":[{"atEnd":true,"newText":"\n## Without oars\n\nOne long pole and a calm day for each oar.\n"}]}`})["back"]
	if !strings.Contains(answer, "[sidecar] changed /evs/workshop/boat.md") || strings.Contains(answer, "back: ur evs history") {
		t.Errorf("the part is back: %s", answer)
	}
}
