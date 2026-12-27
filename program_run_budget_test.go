//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A run starts with its agent's budget held to the person's ceilings, a run's to the day's: one above them starts capped,
// one below starts as it is, and a period without a budget keeps none. The manifest and its budget's id stay.
func TestProgramRunHoldsBudgetsToTheCeilings(t *testing.T) {
	id := NewId()
	for _, c := range []struct {
		label string
		asked *HarnessBudget
		want  *HarnessBudget
	}{
		{label: "no budget"},
		{label: "each above", asked: &HarnessBudget{Id: id, DayNanoUsd: 6_000_000_000, MonthNanoUsd: 51_000_000_000, RunNanoUsd: 7_000_000_000},
			want: &HarnessBudget{Id: id, DayNanoUsd: 5_000_000_000, MonthNanoUsd: 50_000_000_000, RunNanoUsd: 5_000_000_000}},
		{label: "a run above the day's", asked: &HarnessBudget{Id: id, RunNanoUsd: 6_000_000_000}, want: &HarnessBudget{Id: id, RunNanoUsd: 5_000_000_000}},
		{label: "each below", asked: &HarnessBudget{Id: id, DayNanoUsd: 4_000_000_000, MonthNanoUsd: 40_000_000_000, RunNanoUsd: 1_000_000_000},
			want: &HarnessBudget{Id: id, DayNanoUsd: 4_000_000_000, MonthNanoUsd: 40_000_000_000, RunNanoUsd: 1_000_000_000}},
	} {
		program := testRunProgram(true)
		program.Agents[0].Spec.Budget = c.asked
		// one that the entry may launch asks too much as well, and that keeps nothing from starting
		program.Agents[1].Spec.Budget = &HarnessBudget{Id: NewId(), DayNanoUsd: 90_000_000_000}
		before, err := ProgramManifestSha256(program)
		if err != nil {
			t.Fatal(err)
		}
		world := newTestProgramRunWorld(t, program, nil)
		world.router.script(harnessTextCall("Done."))
		agent := world.idle(t, world.start(t, testRunInputs()).Agent).(*harnessAgent)
		if got := agent.spec.Budget; (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: the run started with %+v, not %+v", c.label, got, c.want)
		}
		if got := harnessAgentRunBudget(agent); c.want != nil && got != c.want.RunNanoUsd {
			t.Errorf("%s: the run's card shows %d", c.label, got)
		}
		if after, err := ProgramManifestSha256(program); err != nil || after != before {
			t.Errorf("%s: the run changed its program: %v", c.label, err)
		}
	}
}

// Unread ceilings start nothing where any agent has a budget, and say so by their own code; a program without one doesn't
// ask.
func TestProgramRunWithoutCeilingsStartsNoBudget(t *testing.T) {
	for at := range 2 {
		program := testRunProgram(true)
		program.Agents[at].Spec.Budget = &HarnessBudget{Id: NewId(), RunNanoUsd: 1}
		world := newTestProgramRunWorld(t, program, nil)
		world.ceilings, world.ceilingsErr = nil, ErrComputePolicyUnread
		_, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: program.Id, Inputs: testRunInputs(), Confirmed: true})
		refused := &ProgramRunRefusedError{}
		if !errors.As(err, &refused) || refused.Code != ProgramRunRefusedCeilings || refused.Agent != program.Agents[at].Spec.Name || !errors.Is(err, ErrComputePolicyUnread) {
			t.Errorf("agent %d: %v", at, err)
		}
		world.nothingStarted(t, "unread ceilings")
	}
	world := newTestProgramRunWorld(t, testRunProgram(true), nil)
	world.ceilings, world.ceilingsErr = nil, ErrComputePolicyUnread
	world.router.script(harnessTextCall("Done."))
	world.idle(t, world.start(t, testRunInputs()).Agent)
}

// A scheduled run has the lower of what its approval allows and what its agent starts with.
func TestScheduledRunKeepsTheLowerBudget(t *testing.T) {
	run := testScheduledOrigin().origin()
	for _, c := range []struct {
		ceiling uint64
		want    uint64
	}{{ceiling: run.runNanoUsd - 1, want: run.runNanoUsd - 1}, {ceiling: run.runNanoUsd + 1, want: run.runNanoUsd}, {want: run.runNanoUsd}} {
		held := (&ProgramRunCeilings{DayNanoUsd: c.ceiling}).hold(&HarnessBudget{RunNanoUsd: 10 * run.runNanoUsd})
		agent := &harnessAgent{run: &HarnessRun{runId: run.root, schedule: run}, spec: &HarnessAgentSpec{Budget: held}}
		if chain := agent.runBudgetChain(); len(chain) == 0 || chain[0].SubjectId != run.root || chain[0].CapNanoUsd != c.want {
			t.Errorf("under a ceiling of %d a scheduled run has %+v", c.ceiling, chain)
		}
	}
}
