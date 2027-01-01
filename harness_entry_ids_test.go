//go:build !ios_extension && !sidecar_http && !js

// Force collisions in the local generator without changing any recorded entry.

package sidecar

import (
	"fmt"
	"testing"
)

// Draw a parent key and then a free key on the normal message path, including
// the first message after a restart. The record must grow by just one entry.
func TestHarnessRedrawsAnEntryIdBeforeWriting(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
	reader := &harnessTestRunReader{journal: world.journal}
	world.harness.runReader = reader
	agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"}).(*harnessAgent)
	runId := agent.run.Id()
	appendOne := func(agent *harnessAgent) {
		t.Helper()
		parent := agent.turnPoint().leaf
		before, err := reader.Nodes(t.Context(), runId)
		if err != nil || len(before) < 2 || parent == "" {
			t.Fatalf("missing start %d %q %v", len(before), parent, err)
		}
		held := world.journal.node(runId, parent)
		fresh := ""
		for i := 0; i <= len(before); i++ {
			id := fmt.Sprintf("%08x", i)
			if world.journal.node(runId, id) == nil {
				fresh = id
				break
			}
		}
		draws := 0
		agent.entryIds.stateLock.Lock()
		agent.entryIds.draw = func() string {
			draws++
			if draws == 1 {
				return parent
			}
			if draws > 2 {
				t.Fatal("unnecessary draw")
			}
			return fresh
		}
		agent.entryIds.stateLock.Unlock()
		message := NewHarnessPiUserMessage("a new question", nil, world.clock.Now().UnixMilli())
		entry, err := agent.journalMessage(t.Context(), message, false, "")
		if err != nil {
			t.Fatal(err)
		}
		if id, ok := entry.ParentId(); !ok || id != parent || entry.Id() != fresh || draws != 2 || agent.turnPoint().leaf != fresh {
			t.Fatalf("got id %q and parent %q after %d draws, want %q and %q", entry.Id(), id, draws, fresh, parent)
		}
		after, err := reader.Nodes(t.Context(), runId)
		if err != nil || len(after) != len(before)+1 || after[len(after)-1].Entry.Id() != fresh || world.journal.node(runId, parent) != held {
			t.Fatalf("changed parent or wrong number of appends, %d to %d, %v", len(before), len(after), err)
		}
		agent.entryIds.stateLock.Lock()
		agent.entryIds.draw = nil
		agent.entryIds.stateLock.Unlock()
	}
	appendOne(agent)
	leaf := agent.turnPoint().leaf
	restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: reader})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	again := reopened[0].(*harnessAgent)
	// A fresh cache salt can separate the restored leaf from the next message.
	if again.entryIds.reserve(leaf) {
		t.Fatal("lost a recorded id on reopen")
	}
	appendOne(again)
}

// A prepared batch must stay distinct before any of it reaches the journal.
// Inherited parents and entries off the active branch also retain their ids.
func TestHarnessEntryIdsReserveBranchesAndPendingEntries(t *testing.T) {
	now := newHarnessTestClock().Now()
	ids := harnessEntryIds{}
	ids.restore([]*HarnessJournalNode{
		{Entry: NewHarnessPiCustomEntry("00000002", "00000001", now, "note", nil)},
		{Entry: NewHarnessPiCustomEntry("00000003", "00000001", now, "note", nil)},
	})
	draws := []string{"00000001", "00000003", "00000004", "00000004", "00000002", "00000005"}
	ids.draw = func() string { id := draws[0]; draws = draws[1:]; return id }
	if a, b := ids.next(), ids.next(); a != "00000004" || b != "00000005" || len(draws) != 0 {
		t.Fatalf("ids %q %q, left %v", a, b, draws)
	}
}
