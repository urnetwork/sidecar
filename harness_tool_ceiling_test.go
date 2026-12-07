//go:build !ios_extension && !sidecar_http && !js

// The initial tool ceiling belongs to the agent through start, registration and reopen.

package sidecar

import (
	"slices"
	"testing"
)

// Reuses the row read from the sealed registry so the fixture can change its original slice after Reopen.
type harnessToolCeilingTestRuns struct {
	HarnessOpenRuns
	run *harnessOpenRun
}

// Supplies the same row across the reopen boundary.
func (self *harnessToolCeilingTestRuns) List() ([]*harnessOpenRun, error) {
	return []*harnessOpenRun{self.run}, nil
}

// Changing the caller's or the open-run reader's slice leaves the accepted ceiling and Guided catalog intact.
func TestHarnessOwnsToolCeilingOnStartAndReopen(t *testing.T) {
	store := testWorkPlanReminderRegistryStore(t)
	openRuns := &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
	tools := map[string]*HarnessToolSpec{
		"read_z": harnessTestSpec(&harnessTestTool{name: "read_z"}, true, HarnessProfileLocal),
		"read_a": harnessTestSpec(&harnessTestTool{name: "read_a"}, true, HarnessProfileLocal),
		"other":  harnessTestSpec(&harnessTestTool{name: "other"}, true, HarnessProfileLocal),
	}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: openRuns})
	want := []string{"read_z", "read_a"}
	spec := &HarnessAgentSpec{Tools: slices.Clone(want)}
	agent := world.agent(t, spec).(*harnessAgent)
	spec.Tools[0] = "other"
	if got := agent.spec.Tools; !slices.Equal(got, want) {
		t.Fatalf("accepted tool ceiling = %v, want %v", got, want)
	}
	if got := agent.toolSet.names; !slices.Equal(got, want) {
		t.Fatalf("initial Guided catalog = %v, want %v", got, want)
	}

	saved, err := openRuns.List()
	if err != nil || len(saved) != 1 {
		t.Fatalf("read %d saved runs: %v", len(saved), err)
	}
	row := saved[0]
	if row.AgentId != agent.Id() || row.RunId != agent.Run().Id() || !slices.Equal(row.Tools, want) {
		t.Fatalf("saved agent %s run %s tool ceiling %v, want agent %s run %s tools %v",
			row.AgentId, row.RunId, row.Tools, agent.Id(), agent.Run().Id(), want)
	}

	source := &harnessToolCeilingTestRuns{HarnessOpenRuns: openRuns, run: row}
	_, reopened := testWorkPlanReminderReopenFrom(t, world, tools, source, &harnessTestRunReader{journal: world.journal})
	again := reopened.(*harnessAgent)
	row.Tools[1] = "other"
	if again.Id() != agent.Id() || again.Run().Id() != agent.Run().Id() {
		t.Fatalf("reopened agent %s run %s, want agent %s run %s", again.Id(), again.Run().Id(), agent.Id(), agent.Run().Id())
	}
	if got := again.spec.Tools; !slices.Equal(got, want) {
		t.Fatalf("reopened tool ceiling = %v, want %v", got, want)
	}
	if got := again.toolSet.names; !slices.Equal(got, want) {
		t.Fatalf("reopened Guided catalog = %v, want %v", got, want)
	}
}

// An empty list still takes the tools of the Guided profile and leaves the accepted explicit ceiling empty.
func TestHarnessEmptyToolCeilingUsesGuidedProfile(t *testing.T) {
	tools := map[string]*HarnessToolSpec{
		"lookup": harnessTestSpec(&harnessTestTool{name: "lookup"}, true, HarnessProfileLocal),
	}
	world := newHarnessTestWorld(t, nil, tools, nil)
	agent := world.agent(t, &HarnessAgentSpec{Tools: []string{}}).(*harnessAgent)
	if len(agent.spec.Tools) != 0 || !slices.Equal(agent.toolSet.names, []string{"lookup"}) {
		t.Fatalf("empty ceiling selected Tools %v and catalog %v", agent.spec.Tools, agent.toolSet.names)
	}
}
