//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// Anonymous, in-memory scheduling terms used by the native limits tests.
func testScheduledOrigin() *ProgramScheduledStart {
	return &ProgramScheduledStart{RunId: NewId(), ApprovalId: NewId(), Approval: &ProgramStandingApproval{
		Schedule: ProgramStandingSchedule{ProgramId: NewId(), ScheduleId: NewId()},
		Agents: []*ProgramStandingAgent{
			{Name: "entry", Model: "provider/model", Label: "none", DisclosureId: "inference:engy", DisclosureVersion: 1},
			{Name: "helper", Model: "local/model", Label: "local"},
		},
		Tools: []string{"read", "summarize"}, RunBudget: ProgramStandingBudget{Amount: 80}, MonthBudget: ProgramStandingBudget{Amount: 500},
	}}
}

// A request cannot assert schedule origin. Only the private scheduler
// binding can label a native prompt, and only for its own run.
func TestScheduledOriginNotAcceptedFromAttach(t *testing.T) {
	origin := &HarnessOrigin{Kind: HarnessOriginSchedule}
	if origin.Trusted() || !errors.Is(harnessOriginCheck(origin), ErrHarnessAttachOriginInvalid) {
		t.Fatal("accepted a caller-supplied schedule origin")
	}
	claimed := testScheduledOrigin().origin()
	agent := &harnessAgent{run: &HarnessRun{schedule: claimed}}
	if err := agent.admit(t.Context(), origin); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("missing binding = %v", err)
	}
	origin.schedule = testScheduledOrigin().origin()
	if err := agent.admit(t.Context(), origin); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("different scheduled run = %v", err)
	}
	origin.schedule = claimed
	if err := agent.admit(t.Context(), origin); err != nil {
		t.Fatal(err)
	}
	if harnessOriginCheck(origin) == nil {
		t.Fatal("a local origin became transferable")
	}
}

// A child inherits the same scope even when called with a fresh context.
// Neither a changed model nor another program's agent may be admitted.
func TestScheduledAgentKeepsModelAndTools(t *testing.T) {
	start := testScheduledOrigin()
	run := start.origin()
	start.Approval.Tools[0] = "new-tool"
	start.Approval.Agents[1].Model = "other"
	if got := run.ceiling(nil); !slices.Equal(got, []string{"read", "summarize"}) {
		t.Fatalf("tools = %v", got)
	}
	if got := run.ceiling([]string{"read", "new-tool"}); !slices.Equal(got, []string{"read"}) {
		t.Fatalf("intersection = %v", got)
	}
	empty := run.ceiling([]string{"new-tool"})
	if len(empty) != 0 {
		t.Fatal("expanded empty selection")
	}
	settings := DefaultHarnessSettings()
	budget := harnessEstimateTokens(settings, len(harnessModeSkillText(HarnessModeLean, "", "")))
	if _, err := run.toolSet(settings, nil, HarnessModeLean, HarnessProfileLocal, empty, "", budget-1); !errors.Is(err, ErrHarnessToolBudget) {
		t.Fatalf("empty selection skipped the prompt budget: %v", err)
	}
	set, err := run.toolSet(settings, nil, HarnessModeLean, HarnessProfileLocal, empty, "", budget)
	if err != nil || len(set.names) != 0 {
		t.Fatalf("empty approval gave default tools %+v, %v", set, err)
	}
	parent := &harnessAgent{run: &HarnessRun{schedule: run}, spec: &HarnessAgentSpec{Name: "entry"}}
	child := &harnessAgentStart{parent: parent}
	spec := &HarnessAgentSpec{Program: &run.program, Name: "helper", Model: "local/model"}
	got, err := child.scheduled(t.Context(), spec)
	if err != nil || got != run {
		t.Fatalf("child binding = %+v, %v", got, err)
	}
	spec.Model = "other"
	if _, err := child.scheduled(t.Context(), spec); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("changed model = %v", err)
	}
	if err := parent.SetModel("other"); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("changed parent model = %v", err)
	}
	other := NewId()
	spec.Program = &other
	spec.Model = "local/model"
	if _, err := child.scheduled(t.Context(), spec); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("different program = %v", err)
	}
}

// Run and monthly ceilings are shared across child calls. A tighter
// manifest cap on either root or child is never replaced by a higher one.
func TestScheduledBudgetChain(t *testing.T) {
	run := testScheduledOrigin().origin()
	parent := &harnessAgent{run: &HarnessRun{runId: run.root, schedule: run}, spec: &HarnessAgentSpec{Budget: &HarnessBudget{RunNanoUsd: 100}}}
	child := &harnessAgent{run: &HarnessRun{runId: NewId(), schedule: run}, parent: parent, spec: &HarnessAgentSpec{Budget: &HarnessBudget{RunNanoUsd: 20}}}
	chain := child.runBudgetChain()
	if len(chain) != 3 || chain[0].SubjectId != child.run.Id() || chain[0].CapNanoUsd != 20 || chain[1].SubjectId != run.root || chain[1].CapNanoUsd != 80 ||
		chain[2].SubjectId != run.schedule || chain[2].Period != ComputeBudgetPeriodMonth || chain[2].CapNanoUsd != 500 {
		t.Fatalf("child budgets = %+v", chain)
	}
	parent.spec.Budget.RunNanoUsd = 40
	if got := parent.runBudgetChain(); len(got) != 2 || got[0].CapNanoUsd != 40 {
		t.Fatalf("raised a tighter cap = %+v", got)
	}
	parent.spec.Budget = nil
	if got := child.runBudgetChain(); len(got) != 3 || got[1].SubjectId != run.root || got[1].CapNanoUsd != 80 {
		t.Fatalf("missing root allowance = %+v", got)
	}
	run.monthNanoUsd = 0
	if _, err := child.admitRunBudget(&InferCatalogResolution{Entry: &InferCatalogEntry{Kind: InferCatalogKindDirect}}); err == nil || err.Code != InferErrorInsufficientQuota {
		t.Fatalf("zero budget = %v", err)
	}
}

// Unlike an ordinary acknowledgment, a standing disclosure applies to
// only the approved version and selected model. It changes no personal
// acknowledgment, and a later grace period cannot expand its scope.
func TestScheduledDisclosureExactVersion(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	run := testScheduledOrigin().origin()
	ctx := run.modelContext(t.Context(), "provider/model")
	if err := world.check.Require(ctx, "inference:engy", ""); err != nil {
		t.Fatal(err)
	}
	if err := world.check.Require(t.Context(), "inference:engy", ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("personal acknowledgment changed = %v", err)
	}
	if err := world.check.Require(run.modelContext(t.Context(), "other"), "inference:engy", ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("other model = %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("inference:engy", 1)); err != nil {
		t.Fatal(err)
	}
	testDisclosureSetVersion(world.source.policy, "inference:engy", 2, world.clock.Now().Add(-time.Hour), 14)
	world.source.policy = testDisclosurePolicyCopy(world.source.policy)
	ordinary, err := world.check.Check(t.Context(), "inference:engy")
	if err != nil || !ordinary.Covered || !ordinary.InGrace {
		t.Fatalf("ordinary acknowledgment = %+v, %v", ordinary, err)
	}
	scheduled, err := world.check.Check(ctx, "inference:engy")
	if err != nil || scheduled.Covered || scheduled.InGrace || scheduled.Askable {
		t.Fatalf("standing acknowledgment = %+v, %v", scheduled, err)
	}
}

// A schedule can accompany only the program on its native root.
func TestScheduledJournalRootOnly(t *testing.T) {
	run := testScheduledOrigin().origin()
	node := &SessionNode{Key: "root", Type: SessionNodeMessage, Item: []byte("{}"), scheduleId: &run.schedule}
	if err := node.check(); !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("absent program = %v", err)
	}
	node.ProgramId = &run.program
	if err := node.check(); err != nil {
		t.Fatal(err)
	}
	node.ParentKey = "another"
	if err := node.check(); !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("non-root node = %v", err)
	}
	node.ParentKey = ""
	node.FromHarness = true
	if err := node.check(); !errors.Is(err, ErrSessionNodeRefused) {
		t.Fatalf("external origin = %v", err)
	}
}
