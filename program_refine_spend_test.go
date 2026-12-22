//go:build !ios_extension && !sidecar_http && !js

// QD-2032, post-run spend on T14.
package sidecar

import (
	"math"
	"testing"
	"time"
)

// Compare only the nearest completed plain run of the same owner, program and exact model.
// A real zero counts, other efforts and unfinished or overlapping runs do not.
func TestProgramRefineSpendUsesPreviousPlainCompletion(t *testing.T) {
	program := NewId()
	entry := func(name string, started, finished int64, amount uint64) *programLiveAgent {
		stamp := &programRunCharge{program: program, model: "synthetic-high", started: time.Unix(started, 0), completed: time.Unix(finished, 0), nanoUsd: amount}
		return &programLiveAgent{program: program, name: name, agentId: NewId(), runId: NewId(), local: &ProgramLocalAgent{charge: stamp}}
	}
	older := entry("older", 1, 2, 120)
	free := entry("free", 3, 4, 0)
	otherModel := entry("other effort", 4, 5, 140)
	otherModel.local.charge.model = "synthetic-low"
	otherProgram := entry("other program", 5, 6, 160)
	otherProgram.local.charge.program = NewId()
	running := entry("running", 6, 7, 180)
	running.running = true
	overlap := entry("overlap", 7, 12, 200)
	current := entry("current", 10, 11, 220)
	current.local.charge.refined = true
	child := entry("child", 10, 11, 30)
	child.parent = current.name
	agents := []*programLiveAgent{current, free, otherModel, older, otherProgram, running, overlap, child}
	comparison := func(owner bool) *ProgramRefinementSpend {
		t.Helper()
		for _, run := range programRunsOf(&programListRead{}, agents, owner) {
			if run.RunId == current.runId {
				return run.RefinementSpend
			}
		}
		t.Fatal("the page lost the current run")
		return nil
	}
	if spend := comparison(true); spend == nil || spend.RunNanoUsd != 250 || spend.PreviousPlainRunId == nil || *spend.PreviousPlainRunId != free.runId ||
		spend.PreviousPlainNanoUsd == nil || *spend.PreviousPlainNanoUsd != 0 {
		t.Fatalf("wrong comparison: %+v", spend)
	}
	if comparison(false) != nil {
		t.Fatal("a tagged page returned a comparison")
	}
	// An intervening run with no refinement record cannot be assumed plain
	// or ignored in favor of an older known result.
	gap := entry("missing record", 8, 9, 0)
	gap.started, gap.model = gap.local.charge.started, gap.local.charge.model
	gap.local = nil
	agents = append(agents, gap)
	if spend := comparison(true); spend == nil || spend.RunNanoUsd != 250 || spend.PreviousPlainNanoUsd != nil || spend.PreviousPlainRunId != nil {
		t.Fatalf("filled a gap in the refinement history: %+v", spend)
	}
	other := *gap
	other.model = "synthetic-low"
	later := *gap
	later.started = time.Unix(12, 0)
	unrelated := *gap
	unrelated.program = NewId()
	for _, excluded := range []*programLiveAgent{&other, &later, &unrelated} {
		agents[len(agents)-1] = excluded
		if spend := comparison(true); spend == nil || spend.PreviousPlainRunId == nil || *spend.PreviousPlainRunId != free.runId {
			t.Fatalf("an unrelated record hid the matched plain run: %+v", spend)
		}
	}
	agents = agents[:len(agents)-1]
	free.local.charge.incomplete = true
	if spend := comparison(true); spend == nil || spend.PreviousPlainNanoUsd != nil || spend.PreviousPlainRunId != nil {
		t.Fatalf("filled a missing amount from another run: %+v", spend)
	}
	child.local.charge.nanoUsd = math.MaxInt64
	if comparison(true) != nil {
		t.Fatal("summed an overflowing amount")
	}
	child.local = nil
	if comparison(true) != nil {
		t.Fatal("showed the entry's charge without its child's charge")
	}
}

// A run with a call whose charge has not come from the broker has no amount to show, however much the rest of it cost,
// and a measured zero is one.
func TestProgramRefineSpendOmitsAChargeThatHasNotCome(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	program := NewId()
	charge := func(usages ...*InferUsage) *programRunCharge {
		t.Helper()
		agent := world.agent(t, nil).(*harnessAgent)
		agent.spec.Program = &program
		agent.startMeter(time.Unix(1, 0))
		agent.meter.completed = time.Unix(2, 0)
		for _, usage := range usages {
			agent.countUsage(usage, true)
		}
		held := agent.completedProgramCharge()
		if held == nil {
			t.Fatal("the completed run holds no charge")
		}
		return held
	}
	settled, free, waiting := &InferUsage{InputTokens: 70, OutputTokens: 20, ChargeNanoUsd: 180_000}, &InferUsage{InputTokens: 70}, &InferUsage{InputTokens: 70, chargeUnknown: true}
	if held := charge(settled, settled); held.incomplete || held.nanoUsd != 360_000 {
		t.Errorf("two settled calls count as %+v", held)
	}
	if held := charge(free); held.incomplete || held.nanoUsd != 0 {
		t.Errorf("a call that cost nothing counts as %+v", held)
	}
	if held := charge(settled, waiting, settled); !held.incomplete {
		t.Errorf("a run with a call not yet charged counts as %+v", held)
	}
}
