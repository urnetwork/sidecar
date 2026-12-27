//go:build !ios_extension && !sidecar_http && !js

// The screens after a redaction (DESIGN-COMPUTE §37.11; SCRUB-10, SCRUB-12): what a view reads again, what a listener
// gets next. Synthetic values only.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The raw events the view log would serve a console that attaches now.
func testHarnessKeptEvents(t *testing.T, view *harnessViewLog, agentId Id) (string, []HarnessEventType) {
	t.Helper()
	read := view.read(agentId, 0, 4096, 1<<24)
	text := strings.Builder{}
	types := []HarnessEventType{}
	for _, raw := range read.events {
		event := &HarnessEvent{}
		if err := json.Unmarshal(raw, event); err != nil {
			t.Fatalf("a kept event does not read: %v", err)
		}
		types = append(types, event.Type)
		text.Write(raw)
	}
	return text.String(), types
}

// A redaction masks what the views kept, says so once to each open agent's listeners, and masks what a later tool
// prints. A value the person kept still shows.
func TestHarnessRedactionMasksTheScreens(t *testing.T) {
	list := newTestRedactionList(t, nil, 61)
	value, other := testScrubToken("lilac-", testScrubAlnum, 18, 62), testScrubToken("cedar-", testScrubAlnum, 18, 63)
	router := newHarnessScriptedRouter(t)
	tools := map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "found " + value + " and " + other, Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Redactions: func() *RedactionList { return list }})
	view := world.harness.viewLog()
	router.script(harnessToolsCall([3]string{"call_1", "lookup", `{}`}), harnessTextCall("It is "+value+"."),
		harnessToolsCall([3]string{"call_2", "lookup", `{}`}), harnessTextCall("Again."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "finder"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "Find "+value, nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	before, _ := testHarnessKeptEvents(t, view, agent.Id())
	if !strings.Contains(before, value) {
		t.Fatal("the run never showed the value, so its redaction proves nothing")
	}

	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	if redacted := log.until(t, HarnessEventRedaction); len(redacted) != 1 {
		t.Fatalf("the redaction reached the listener after %v", harnessEventTypesOf(redacted))
	}
	kept, types := testHarnessKeptEvents(t, view, agent.Id())
	if strings.Contains(kept, value) || !strings.Contains(kept, "[REDACTED:redact:") || !strings.Contains(kept, other) {
		t.Fatalf("a console that attaches now reads %s", kept)
	}
	if slices.Contains(types, HarnessEventMessageUpdate) || types[len(types)-1] != HarnessEventRedaction {
		t.Fatalf("the views keep %v", types)
	}

	harnessPromptIdle(t, agent, "Find it again")
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		encoded, err := event.Json()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), value) {
			t.Fatalf("a later event shows the value: %s", encoded)
		}
		if event.Type == HarnessEventToolExecutionEnd && (!strings.Contains(string(encoded), "[REDACTED:redact:") || !strings.Contains(string(encoded), other)) {
			t.Fatalf("the later result reads %s", encoded)
		}
	}
}

// A closed Harness no longer answers for a list that outlives it.
func TestHarnessRedactionAfterClose(t *testing.T) {
	list := newTestRedactionList(t, nil, 64)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Redactions: func() *RedactionList { return list }})
	agent := world.agent(t, &HarnessAgentSpec{Name: "closer"})
	if err := world.harness.Emit(agent.Id(), NewHarnessTurnStartEvent()); err != nil {
		t.Fatal(err)
	}
	if len(list.redactedCallbacks) != 1 {
		t.Fatalf("%d callbacks while the Harness is open", len(list.redactedCallbacks))
	}
	world.harness.Close()
	if len(list.redactedCallbacks) != 0 {
		t.Fatalf("%d callbacks after the Harness closed", len(list.redactedCallbacks))
	}
}
