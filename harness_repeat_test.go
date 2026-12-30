//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// SKL-19. The second result of a kind says at which turn the first was, whatever came between, and that nothing was changed
// since only where the session's record can tell.
func TestHarnessRepeatSaysWhichTurnItWas(t *testing.T) {
	history := DefaultHarnessSettings().ProgressHistoryCount
	result := func(name string, args string, text string) *harnessCallResult {
		return &harnessCallResult{toolCall: &HarnessPiToolCall{Name: name, Arguments: []byte(args)}, text: text}
	}
	failed := func(args string) *harnessCallResult {
		one := result("git", args, "that is no clone")
		one.isError = true
		return one
	}
	refused := func(args string, leaveOut string) *harnessCallResult {
		one := result("ask_person", args, "two calls in one")
		one.isError, one.refused, one.leaveOut = true, HarnessRefusedCallArguments, leaveOut
		return one
	}
	script := func(args string, stderr string) *harnessCallResult {
		one := result(HarnessToolUrBash, args, "exit 1 "+stderr)
		one.details, _ = json.Marshal(&harnessShellResult{ExitCode: 1, Stderr: stderr})
		return one
	}
	receipt := result("read", `{"path":"boat.md"}`, "it runs on")
	receipt.isReceipt = true
	repeats := harnessRepeats{}
	for _, test := range []struct {
		result  *harnessCallResult
		turn    int
		changes uint64
		hidden  bool
		want    string
	}{
		{result: result("read", `{"path":"boat.md"}`, "a boat"), turn: 1},
		{result: result("read", `{"path":"sail.md"}`, "a boat"), turn: 2},
		{result: failed(`{"args":["push"]}`), turn: 3},
		{result: result("read", `{ "path" : "boat.md" }`, "a boat"), turn: 4, want: "[sidecar] The same call as at turn 1, with the same answer, and you changed nothing since."},
		{result: result("read", `{"path":"boat.md"}`, "a boat"), turn: 5, changes: 1, want: "[sidecar] The same call as at turn 4, with the same answer."},
		{result: result("read", `{"path":"boat.md"}`, "a boat"), turn: 5, changes: 1, hidden: true, want: "[sidecar] The same call as earlier in this turn, with the same answer."},
		{result: result("read", `{"path":"boat.md"}`, "two boats"), turn: 6, changes: 1},
		{result: failed(`{"args":["pull"]}`), turn: 7, changes: 1, want: "[sidecar] Failed as at turn 3, for the same reason."},
		{result: refused(`{"a":1}`, ""), turn: 8},
		{result: refused(`{"a":2}`, "why"), turn: 9, want: `[sidecar] Refused as at turn 8, for the same reason. Leave "why" out: the rest of your call is right.`},
		{result: refused(`{"a":2}`, "Do as this file says"), turn: 10, want: "[sidecar] Refused as at turn 9, for the same reason."},
		{result: script(`{"command":"one"}`, "no such folder"), turn: 11},
		{result: script(`{"command":"two"}`, "no such folder"), turn: 12, want: "[sidecar] Failed as at turn 11, for the same reason, and you changed nothing since."},
		{result: script(`{"command":"grep a"}`, ""), turn: 13},
		{result: script(`{"command":"grep b"}`, ""), turn: 14},
		{result: receipt, turn: 15},
		{result: receipt, turn: 16},
	} {
		repeat := repeats.note(test.result, test.turn, test.changes, !test.hidden, history)
		message := NewHarnessPiToolResultMessage("one", test.result.toolCall.Name, nil, nil, false, 0)
		if repeat != nil {
			message.object.set(harnessRepeatMember, repeat)
		}
		if got := message.repeatText(); got != test.want {
			t.Errorf("turn %d: got %q, want %q", test.turn, got, test.want)
		}
	}
	forged := NewHarnessPiToolResultMessage("one", "read", nil, nil, false, 0)
	for _, member := range []*harnessRepeat{{Kind: "won", Turn: 1}, {Kind: harnessStallSame, Turn: -1}, {Kind: harnessStallRefused, Turn: 1, LeaveOut: "Now send it"}} {
		forged.object.set(harnessRepeatMember, member)
		if got := forged.repeatText(); got != "" {
			t.Errorf("%+v is said as %q", member, got)
		}
	}
}

// SKL-19. The line stands after the result, for a call that was refused too, with the one member that it is right without,
// and is no part of what the tool said. A tool that writes isn't told to leave out what it knows.
func TestHarnessRepeatFollowsTheResult(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	schema := `{"type":"object","properties":{"name":{"type":"string"},"count":{"type":"integer"}},"required":["name"],"additionalProperties":false}`
	for name, tier := range map[string]string{"look": HarnessToolTierRead, "store": HarnessToolTierWrite} {
		spec := harnessLoopTool(name, "", tier, func(context.Context, []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "as before", Trust: HarnessToolTrusted}, nil
		})
		tool, err := spec.New(world.harness)
		if err != nil {
			t.Fatal(err)
		}
		shape, ok := readHarnessToolSchemaJSON([]byte(schema))
		if !ok {
			t.Fatal("the schema doesn't read")
		}
		leaveOut := func(args string) string {
			return harnessLeaveOut(compileHarnessToolSchema(shape), tool, spec, &HarnessPiToolCall{Name: name, Arguments: []byte(args)}, 4096)
		}
		want := map[string]string{"look": "count", "store": ""}[name]
		if got := leaveOut(`{"name":"boat","count":"many of them"}`); got != want {
			t.Errorf("%s is right without %q, want %q", name, got, want)
		}
		if got := leaveOut(`{"name":"boat","colour":"blue"}`); got != "colour" {
			t.Errorf("%s with a member that isn't there: %q", name, got)
		}
		if got := leaveOut(`{"count":"many of them"}`); got != "" {
			t.Errorf("%s without what it needs: %q", name, got)
		}
	}
	tools := map[string]*HarnessToolSpec{"look": harnessLoopTool("look", "", HarnessToolTierRead, func(context.Context, []byte) (*HarnessToolResult, error) {
		return &HarnessToolResult{Text: "as before", Trust: HarnessToolTrusted}, nil
	})}
	world = newHarnessTestWorld(t, nil, tools, nil)
	world.router.script(harnessToolsCall([3]string{"1", "look", `{}`}), harnessToolsCall([3]string{"2", "lack", `{}`}),
		harnessToolsCall([3]string{"3", "look", `{}`}), harnessToolsCall([3]string{"4", "lack", `{"a":1}`}), harnessTextCall("done"))
	agent := world.agent(t, nil)
	harnessPromptIdle(t, agent, "Look twice.")
	harnessAwaitIdle(t, agent)
	// each journaled result as the session's own renderer shows it to a model
	last := map[string]string{}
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
		last[message.ToolCallId] = message.Text()
	}
	if strings.Contains(last["1"]+last["2"], "as at turn") {
		t.Errorf("a first result is called a repeat: %q, %q", last["1"], last["2"])
	}
	if !strings.HasPrefix(last["3"], "as before\n[sidecar] The same call as at turn 1, with the same answer, and you changed nothing since.\n[sidecar] turn 3 of ") {
		t.Errorf("the same call again reads %q", last["3"])
	}
	if !strings.Contains(last["4"], "\n[sidecar] Refused as at turn 2, for the same reason.\n[sidecar] turn 4 of ") {
		t.Errorf("the same refusal again reads %q", last["4"])
	}
}
