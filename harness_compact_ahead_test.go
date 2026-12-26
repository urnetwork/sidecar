//go:build !ios_extension && !sidecar_http && !js

// Hold the summary open while a new message crosses the trigger, then install without losing it.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Hold the summary open while a new message crosses the trigger, then install without losing it.
func TestHarnessCompactionAheadRetainsNewTurns(t *testing.T) {
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 32768
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	appendPrompt := func(text string) {
		t.Helper()
		message := NewHarnessPiUserMessage(text, nil, world.clock.Now().UnixMilli())
		if _, err := agent.journalMessage(ctx, message, false, ""); err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		if err := agent.compactIfDue(ctx); err != nil {
			t.Fatal(err)
		}
	}
	appendPrompt(strings.Repeat("A", 71000))
	check()
	if agent.ahead != nil {
		t.Fatal("summarized below four fifths of the trigger")
	}
	appendPrompt(strings.Repeat("B", 13000))
	allowSummary := make(chan struct{})
	summary := harnessTextCall("Saved earlier work")
	summary.release = allowSummary
	router.script(summary)
	check()
	fork := agent.ahead
	if fork == nil {
		t.Fatal("no background summary")
	}
	select {
	case <-router.called:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	newest := strings.Repeat("C", 20000)
	appendPrompt(newest)
	check()
	if agent.ahead != fork || agent.contextTokens() < 24576 || len(router.made()) != 1 {
		t.Fatal("the agent lost a turn or replaced a pending summary")
	}
	// the start is told as the summary's call starts, not once its summary is ready
	if events := log.until(t, HarnessEventCompactionStart); harnessEventCount(events, HarnessEventCompactionEnd) != 0 {
		t.Fatal("a compaction ended before its summary")
	}
	close(allowSummary)
	select {
	case <-fork.done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if fork.err != nil {
		t.Fatal(fork.err)
	}
	check()
	if agent.ahead != nil || len(router.made()) != 1 || agent.contextTokens() >= 24576 {
		t.Fatal("the completed summary did not replace its snapshot")
	}
	if events := log.until(t, HarnessEventCompactionEnd); harnessEventCount(events, HarnessEventCompactionStart) != 0 {
		t.Fatal("one summary started twice")
	}
	nodes := agent.contextNodes
	if len(nodes) < 2 || nodes[len(nodes)-1].entry.Message().Text() != newest {
		t.Fatal("a turn since preparation changed")
	}
	for _, message := range router.made()[0].Messages {
		if strings.Contains(message.Text(), newest) {
			t.Fatal("the fork included work beyond its snapshot")
		}
	}
}

// The summary's request names the turn's call it was prepared beside, which the router sends it after, and carries that
// call's messages and one more. The turn's end lets it go whatever the turn's outcome.
func TestHarnessCompactionAheadFollowsItsTurn(t *testing.T) {
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 32768
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	message := NewHarnessPiUserMessage(strings.Repeat("A", 71000), nil, world.clock.Now().UnixMilli())
	if _, err := agent.journalMessage(ctx, message, false, ""); err != nil {
		t.Fatal(err)
	}
	router.script(harnessTextCall("Saved earlier work"), harnessTextCall("Saved earlier work"))
	if err := agent.Prompt(ctx, strings.Repeat("B", 13000), nil); err != nil {
		t.Fatal(err)
	}
	var turn, fork *InferRequest
	for range 2 {
		select {
		case request := <-router.called:
			if request.cacheFollows != nil {
				fork = request
			} else {
				turn = request
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if turn == nil || fork == nil || turn.cacheLead == nil || fork.cacheFollows != turn.cacheLead || fork.cacheLead != nil || fork.cacheWait == nil {
		t.Fatal("the summary does not go after the turn's own call")
	}
	if len(fork.Messages) != len(turn.Messages)+1 {
		t.Fatalf("the summary's request has %d messages beside the turn's %d", len(fork.Messages), len(turn.Messages))
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-turn.cacheLead.warm:
	default:
		t.Fatal("the turn ended and still holds its summary back")
	}
}

// How many of events are of eventType.
func harnessEventCount(events []*HarnessEvent, eventType HarnessEventType) int {
	count := 0
	for _, event := range events {
		if event.Type == eventType {
			count++
		}
	}
	return count
}

// A context that changes under a prepared summary drops it, and says so once.
func TestHarnessCompactionAheadSaysItWasDropped(t *testing.T) {
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 32768
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	for _, size := range []int{71000, 13000} {
		message := NewHarnessPiUserMessage(strings.Repeat("A", size), nil, world.clock.Now().UnixMilli())
		if _, err := agent.journalMessage(t.Context(), message, false, ""); err != nil {
			t.Fatal(err)
		}
	}
	held := make(chan struct{})
	defer close(held)
	router.script(&harnessScriptedCall{events: harnessTextCall("never used").events, release: held})
	if err := agent.compactIfDue(t.Context()); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventCompactionStart)
	agent.stateLock.Lock()
	agent.contextNodes = agent.contextNodes[:1]
	agent.stateLock.Unlock()
	if err := agent.compactIfDue(t.Context()); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventCompactionEnd)
	aborted := false
	if events[len(events)-1].Decode("aborted", &aborted); !aborted || agent.ahead != nil {
		t.Fatalf("the dropped summary's end %+v", events[len(events)-1])
	}
}

// A summary lists what the replaced turns' calls touched and ran, each once, the newest within the limit.
func TestHarnessSummaryListsRecordedWork(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	nodes := []*harnessContextNode{}
	for _, call := range [][3]string{{"1", "read", `{"path":"notes.md"}`}, {"2", "write", `{"path":"out.md","content":"x"}`},
		{"3", "bash", `{"command":"go test\n./..."}`}, {"4", "read", `{"path":"notes.md"}`}, {"5", "agent_wait", `{}`}} {
		message := &HarnessPiMessage{}
		if err := json.Unmarshal(fmt.Appendf(nil, `{"role":"assistant","content":[{"type":"toolCall","id":%q,"name":%q,"arguments":%s}]}`, call[0], call[1], call[2]), message); err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, &harnessContextNode{entry: NewHarnessPiMessageEntry(call[0], "", world.clock.Now(), message)})
	}
	if section := agent.recordedWorkSection(nodes); !strings.Contains(section, "write out.md\nbash go test ./...\nread notes.md") {
		t.Fatalf("the section %q", section)
	}
	world.harness.settings.SummaryWorkByteCount = 20
	if section := agent.recordedWorkSection(nodes); !strings.Contains(section, "read notes.md") || strings.Contains(section, "go test") {
		t.Fatalf("the bounded section %q", section)
	}
	if section := agent.recordedWorkSection(nil); section != "" {
		t.Fatalf("no calls listed %q", section)
	}
}

// PAR-10. The summary a model wrote need not name what the run did, so the context after a compaction lists it, and so
// does the one after a summary prepared ahead of its turn.
func TestHarnessCompactionsListRecordedWork(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
		entry.ContextWindow = 32768
		router := newHarnessScriptedRouter(t, entry)
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(10*time.Second))
		defer cancel()
		now := world.clock.Now().UnixMilli()
		call := &HarnessPiMessage{}
		if err := json.Unmarshal([]byte(`{"role":"assistant","content":[{"type":"toolCall","id":"1","name":"write","arguments":{"path":"out.md"}}]}`), call); err != nil {
			t.Fatal(err)
		}
		add := func(messages ...*HarnessPiMessage) {
			t.Helper()
			for _, message := range messages {
				if _, err := agent.journalMessage(ctx, message, false, ""); err != nil {
					t.Fatal(err)
				}
			}
		}
		threshold, keep := harnessWorkingBudget(world.harness.settings, entry)
		perToken := int64(world.harness.settings.TokenEstimateByteCount)
		// The message after the call passes what a cut keeps, so the cut comes right before it and the call is summarized
		// with the large message that led to it. What is kept is far below the line where the next summary is prepared.
		early := threshold - threshold/5
		later := strings.Repeat("B", int(perToken*(keep+200)))
		newest := NewHarnessPiUserMessage(strings.Repeat("C", int(perToken*(threshold-early+200))), nil, now)
		add(NewHarnessPiUserMessage(strings.Repeat("A", int(perToken*(early-keep))), nil, now), call,
			NewHarnessPiToolResultMessage("1", "write", []*HarnessPiBlock{NewHarnessPiTextBlock("Saved.")}, nil, false, now), NewHarnessPiUserMessage(later, nil, now))
		router.script(harnessTextCall("Saved earlier work"), harnessTextCall("Done."))
		if prepared {
			if err := agent.compactIfDue(ctx); err != nil || agent.ahead == nil {
				t.Fatalf("no summary is prepared: %v", err)
			}
			select {
			case <-agent.ahead.done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			add(newest)
			if err := agent.compactIfDue(ctx); err != nil || agent.ahead != nil {
				t.Fatalf("the prepared summary is not used: %v", err)
			}
		} else {
			add(newest)
			if err := agent.Compact(ctx, ""); err != nil {
				t.Fatal(err)
			}
		}
		// past the early line the prompt would prepare another summary beside its own call, and either could come first
		if tokens := agent.contextTokens(); early <= tokens {
			t.Fatalf("prepared %t: the context still takes %d tokens of %d after its compaction", prepared, tokens, early)
		}
		harnessPromptIdle(t, agent, "Go on.")
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		sent := router.made()
		read := strings.Builder{}
		for _, message := range sent[len(sent)-1].Messages {
			read.WriteString(message.Text())
		}
		if len(sent) != 2 || !strings.Contains(read.String(), "Saved earlier work") || !strings.Contains(read.String(), "write out.md") {
			t.Fatalf("prepared %t: after %d calls the model reads no list of the work", prepared, len(sent))
		}
	}
}
