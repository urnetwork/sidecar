//go:build !ios_extension && !sidecar_http && !js

// A thread over a real run (harness_view_watch.go), in the harness test's world, which js has none of. All data is synthetic.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Over a real run: each message_end names the entry the run journaled it as, the thread of a settled agent starts at the
// run's leaf with nothing left to tell, and what a later prompt adds is told once by events whose entries follow the leaf.
func TestHarnessThreadOfARun(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("first answer"), harnessTextCall("second answer"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "writer"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "one", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	start, closeView, err := world.harness.OpenThread(agent.Id())
	if err != nil {
		t.Fatal(err)
	}
	defer closeView()
	if start.LeafNodeId == "" || start.Running || start.RunId != agent.Run().Id() {
		t.Fatalf("the start: %+v", start)
	}
	order := func() []string {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		return slices.Clone(world.journal.order)
	}
	settledOrder := order()
	if settledOrder[len(settledOrder)-1] != start.LeafNodeId {
		t.Fatalf("the thread starts at %s of %v", start.LeafNodeId, settledOrder)
	}
	if events, err := world.harness.ViewEvents(t.Context(), agent.Id(), start.After, 0); err != nil || len(events.Events) != 0 || events.Gap {
		t.Fatalf("a settled agent has more to tell: %+v, %v", events, err)
	}
	// it is idle a moment after it says that it settled, and takes no prompt before
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := agent.Prompt(context.Background(), "two", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	events, err := world.harness.ViewEvents(t.Context(), agent.Id(), start.After, 0)
	if err != nil || events.Gap {
		t.Fatalf("the second prompt: %+v, %v", events, err)
	}
	texts := map[HarnessPiRole]string{}
	for _, encoded := range events.Events {
		event := harnessTestEventOf(t, encoded)
		if event.Type != HarnessEventMessageEnd {
			continue
		}
		entryId := ""
		if !event.Decode("entry", &entryId) || !slices.Contains(order(), entryId) || slices.Contains(settledOrder, entryId) {
			t.Fatalf("a message of the second prompt names entry %q", entryId)
		}
		texts[event.Message().Role()] += event.Message().Text()
	}
	if !strings.Contains(texts[HarnessPiRoleUser], "two") || texts[HarnessPiRoleAssistant] != "second answer" {
		t.Fatalf("the second prompt's messages: %v", texts)
	}
	if _, _, err := world.harness.OpenThread(NewId()); !errors.Is(err, ErrHarnessAgentUnknown) {
		t.Fatalf("a thread of an agent that is not open: %v", err)
	}
}
