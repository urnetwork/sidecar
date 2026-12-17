//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The real child route registers a name before journal preflight. If the last declaration cannot fit
// even by itself, the writer must still have only the parent's original startup.
func TestProgramStartupRefusesChildBeforeLink(t *testing.T) {
	first := &harnessTestTool{name: "rehearsal_notes", description: "Read the current rehearsal notes."}
	last := &harnessTestTool{
		name: "rehearsal_plan", schema: testHarnessSystemSchema(t, 500),
		description: strings.Repeat("Check a rehearsal detail in the plan. ", 10),
	}
	world := newTestHarnessToolCeilingWorld(t, map[string]*HarnessToolSpec{
		first.Name(): harnessTestSpec(first, true, HarnessProfileLocal),
		last.Name():  harnessTestSpec(last, true, HarnessProfileLocal),
	}, nil)
	world.harness.Settings().SystemToolByteCount = 1
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{
		Name: "lead", Model: harnessTestModel, Tools: []string{first.Name()},
	})
	if err != nil {
		t.Fatal(err)
	}
	parent := started.(*harnessAgent)
	readback := world.readback(parent)
	before, leaf := readback.head(t), parent.leafNodeId
	if before.Seq != 2 || len(readback.signedRows(t)) != 2 {
		t.Fatal("the parent did not start with one signed system and model change")
	}
	child, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{
		Name: "helper", Model: harnessTestModel, Tools: []string{first.Name(), last.Name()},
	})
	if child != nil || !errors.Is(err, ErrSessionNodeRefused) || !strings.Contains(err.Error(), "past its cap") {
		t.Fatalf("expected the child's final declaration to exceed the journal cap, got %v", err)
	}
	registrations := world.harness.skill.(*harnessTestSkill).registrations
	if len(registrations) != 2 || registrations[1].Parent == nil || *registrations[1].Parent != parent.Id() {
		t.Fatal("the launch did not reach the child's journal preflight after registration")
	}
	if readback.head(t) != before || len(readback.signedRows(t)) != 2 {
		t.Fatal("the refused startup left a signed link or system prefix")
	}
	if _, ok := world.harness.agentOf(registrations[1].AgentId); ok || parent.leafNodeId != leaf || len(world.router.made()) != 0 {
		t.Fatal("the refused startup exposed the child, changed the parent or called the model")
	}
}

// Advance the fixture clock once writes begin. None of the prepared Pi timestamps may depend on an earlier append.
type programStartupClockJournal struct {
	*harnessSessionJournal
	clock *harnessTestClock
}

func (self *programStartupClockJournal) Journal(ctx context.Context, node *HarnessJournalNode) error {
	self.clock.Advance(time.Second)
	return self.harnessSessionJournal.Journal(ctx, node)
}

// Follow the independently verified signed startup through the last system patch to the strength-bearing model change.
func TestProgramStartupPreparesTheInitialModeBeforeWriting(t *testing.T) {
	world := newTestHarnessToolCeilingWorld(t, map[string]*HarnessToolSpec{
		"lookup": harnessTestSpec(&harnessTestTool{name: "lookup"}, true, HarnessProfileLocal),
		"review": harnessTestSpec(&harnessTestTool{name: "review"}, true, HarnessProfileLocal),
	}, nil)
	world.harness.Settings().SystemToolByteCount = 1
	clock := world.harness.clock.(*harnessTestClock)
	world.harness.journal = &programStartupClockJournal{harnessSessionJournal: world.journal, clock: clock}
	before := clock.Now()
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{
		Name: "lead", Model: harnessTestModel, Tools: []string{"lookup", "review"},
	})
	if err != nil {
		t.Fatal(err)
	}
	agent := started.(*harnessAgent)
	signed := world.readback(agent).signedRows(t)
	change, tail := signed[agent.leafNodeId], signed[agent.systemNodeId]
	if len(signed) != 3 || change == nil || tail == nil || change.ref.Seq != 3 || tail.ref.Seq != 2 ||
		change.entry.Type() != HarnessPiEntryModelChange || change.entry.object.str("modelId") != harnessTestModel ||
		change.entry.object.str(harnessModelChangeStrengthMember) != string(agent.contextStrength()) {
		t.Fatal("the two signed patches did not end in the selected initial strength")
	}
	parent, linked := change.entry.ParentId()
	firstKey, patched := tail.entry.ParentId()
	first := signed[firstKey]
	if !linked || parent != agent.systemNodeId || !patched || first == nil || first.ref.Seq != 1 ||
		!sessionHarnessIsSystem(first.entry) || !sessionHarnessIsSystem(tail.entry) {
		t.Fatal("the model change is not the end of the prepared system chain")
	}
	for _, row := range signed {
		if !row.entry.Timestamp().Equal(before) || len(row.body.GetProgramId()) != 0 {
			t.Fatal("startup timing depended on a prior write or the legacy run received a program")
		}
	}
	if !clock.Now().After(before) || len(world.router.made()) != 0 {
		t.Fatal("expected a journal delay and no model request")
	}
}
