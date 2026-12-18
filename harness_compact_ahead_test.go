//go:build !ios_extension && !sidecar_http && !js

// Hold the summary open while a new message crosses the trigger, then install without losing it.

package sidecar

import (
	"context"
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
