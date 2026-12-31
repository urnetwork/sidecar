//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// Each result of a run as the session's own renderer shows it to a model, by its call.
func testShownResults(t *testing.T, world *harnessTestWorld, agent HarnessAgent) map[string]string {
	t.Helper()
	shown := map[string]string{}
	for _, id := range world.journal.order {
		node := world.journal.node(agent.Run().Id(), id)
		if node == nil || node.Entry.Type() != HarnessPiEntryMessage || node.Entry.Message().Role() != HarnessPiRoleToolResult {
			continue
		}
		item, err := node.Entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		message, err := sessionHarnessMessage(&SessionRenderItem{Item: item, Untrusted: node.Untrusted, Sender: node.Sender}, false)
		if err != nil {
			t.Fatal(err)
		}
		shown[message.ToolCallId] = message.Text()
	}
	return shown
}

// One refused edit came eight times, and was answered in full each time, with the call that was refused among the ways on. The
// second time the answer is one other way and that it is refused as before, and from the third on that way alone.
func TestARefusedCallThatComesAgainHasAnotherWay(t *testing.T) {
	const (
		paint = `{"path":"/evs/workshop/plan.md","edits":[{"oldText":"- Oil the door","newText":"- Buy paint"}]}`
		again = `{"path":"/evs/workshop/plan.md","edits":[{"oldText":"Oil the door","newText":"Buy paint"}]}`
		add   = `To add the new line and keep the old one: {"edits":[{"oldText":"- Oil the door","newText":"- Oil the door\n- Buy paint"}],"path":"/evs/workshop/plan.md"}`
		oars  = `{"path":"/evs/workshop/boat.md","edits":[{"oldText":"3 oars","newText":"` + testOlderLine + `"}]}`
		own   = "/evs/workshop/boat.md had a part of its own, which isn't in it any more: " + testOlderGone + ". To put that back, and keep all that came since: ur evs undo /evs/workshop/boat.md --version 2"
		unfit = `{"path":"/evs/workshop/plan.md","edits":[{"oldText":"seven grey geese","newText":"eight"}]}`
		look  = `Nothing was changed. See first what stands there now, read {"path":"/evs/workshop/plan.md"}, and copy oldText from it with the line beside it`
	)
	for _, one := range []struct {
		what  string
		calls []string
		first string
		way   string
	}{
		{what: "an item for another", calls: []string{paint, again, paint, again}, first: "\nTo replace the old one all the same: ", way: add},
		{what: "another file's line", calls: []string{oars, oars}, first: "The new line is line 8 of /evs/workshop/skiff.md", way: own},
		{what: "a text that isn't there", calls: []string{unfit, unfit}, first: "/evs/workshop/plan.md", way: look},
	} {
		world := newTestOwnOlderWorld(t)
		script := []*harnessScriptedCall{harnessToolsCall([3]string{"read", "read", `{"path":"/evs/workshop/skiff.md"}`})}
		ids := []string{}
		for i, args := range one.calls {
			ids = append(ids, strings.Repeat("e", i+1))
			script = append(script, harnessToolsCall([3]string{ids[i], "edit", args}))
		}
		world.router.script(append(script, harnessTextCall("Done."))...)
		harnessPromptIdle(t, world.agent, "What did I use when I had no oars? Put that back.")
		harnessAwaitIdle(t, world.agent)
		shown := testShownResults(t, world.harnessTestWorld, world.agent)
		for i, id := range ids {
			answer := shown[id]
			first, rest, _ := strings.Cut(answer, "\n")
			switch {
			case i == 0:
				if !strings.Contains(answer, one.first) || !strings.HasPrefix(answer, "Nothing was changed") {
					t.Errorf("%s: the first answer: %s", one.what, answer)
				}
			case first != one.way || strings.Contains(rest, "all the same"):
				t.Errorf("%s: answer %d: got\n%s\nwant\n%s", one.what, i+1, answer, one.way)
			case i == 1 != strings.Contains(rest, "[sidecar] Failed as at turn "):
				t.Errorf("%s: answer %d: %s", one.what, i+1, answer)
			}
		}
		world.holds(t, "plan.md", testOddPlan)
		world.holds(t, "boat.md", testOlderNow)
	}
}

// A script's save that is refused again is answered in the same way, and a refusal that has no other way says all of it each
// time.
func TestARefusedSaveThatComesAgainHasAnotherWay(t *testing.T) {
	world := newTestNoteWorld(t)
	world.repo.put("plan.md", testOddPlan, world.network.identity.SidecarId, &EvsPushProvenance{})
	world.shell.run = func(script *testNoteScript) {
		_, base := script.read(world.repoId, "plan.md")
		change := &ScriptChange{Path: "plan.md", BaseVersion: base, Content: []byte(strings.Replace(testOddPlan, "Oil the door", "Buy paint", 1))}
		if reply := testHeldSave(script, world.repoId, change); reply.Refusal == nil {
			t.Error("the item was replaced")
		}
		script.end.Status, script.end.Stderr = 4, "sed: couldn't open file plan.md: it wasn't changed\n"
	}
	const command = "sed -i 's/Oil the door/Buy paint/' plan.md"
	world.router.script(harnessToolsCall(shellCall("e", command)), harnessToolsCall(shellCall("ee", command)), harnessToolsCall(shellCall("eee", command+" ")), harnessTextCall("Done."))
	harnessPromptIdle(t, world.agent, "go on")
	harnessAwaitIdle(t, world.agent)
	shown := testShownResults(t, world.harnessTestWorld, world.agent)
	const way = "[sidecar] To add the new line and keep the old one: grep -qxF -e '- Buy paint' /evs/shed/plan.md || sed -i '/^- Oil the door$/a\\- Buy paint' /evs/shed/plan.md"
	for i, id := range []string{"e", "ee", "eee"} {
		answer := shown[id]
		first, rest, _ := strings.Cut(answer, "\n")
		if isFull := strings.Contains(answer, "To replace the old one all the same: "); isFull != (i == 0) || i != 0 && first != way || i != 0 && (i == 1) != strings.Contains(rest, "[sidecar] Failed as at turn ") {
			t.Errorf("answer %d: %s", i+1, answer)
		}
	}
	if held := string(world.repo.files["plan.md"].content); held != testOddPlan {
		t.Errorf("the refused saves left %q", held)
	}

	result := &harnessCallResult{toolCall: &HarnessPiToolCall{Name: "edit", Arguments: []byte(`{"path":"/evs/shed/plan.md"}`)}, text: "there is no repository, and only they make one", isError: true}
	repeats := harnessRepeats{}
	for turn := 1; turn < 5; turn += 1 {
		result.way = harnessAnotherWay(result.toolCall, errors.New(result.text))
		repeat := repeats.note(result, turn, 0, true, 100).refusedAgain(result)
		if result.text != "there is no repository, and only they make one" || (repeat == nil) != (turn == 1) {
			t.Errorf("turn %d: %+v, %s", turn, repeat, result.text)
		}
	}
}

// Of the ways that a refusal names, the one that comes again is never the one that loses what the call was held for.
func TestTheWayOfARefusalLosesNothing(t *testing.T) {
	for _, one := range []struct{ text, want string }{
		{text: "Nothing was changed in boat.md: line 3 would be lost\nTo add the new line and keep the old one: one\nTo replace the old one all the same: two", want: "To add the new line and keep the old one: one"},
		{text: "sed: it wasn't changed\nboat.md wasn't changed: line 1, its heading, would be gone\nTo take the heading out all the same, call edit with one\nTo keep it and add below it, call edit with two", want: "To keep it and add below it, call edit with two"},
		{text: "boat.md wasn't changed: line 3 would be lost\nTo replace the old one all the same: two"},
		{text: "boat.md wasn't changed: line 3 would be lost"},
		{text: "To have it all the same, ask\nNothing is there"},
		{text: ""},
	} {
		if got := harnessWayIn(one.text); got != one.want {
			t.Errorf("%q: %q, want %q", one.text, got, one.want)
		}
	}
}
