//go:build !ios_extension && !sidecar_http && !js

package sidecar

// harness-run-budget-accounting: a run's budget at provider admission (harness_run_budget.go). A priced call's worst
// case is held against the run's cap and each capped ancestor's in the device's real budget ledger, over the test
// world's sealed memory store, before the router sees the request; the call's end settles the charge it reported. A
// call past the room is refused with insufficient_quota, reason budget, period run, and nothing is sent; the tally
// survives a restart and a reopen; a compaction is held like a turn; a child's spending counts against its parent's
// run; and without a ledger a run with a run cap sends no priced call. Synthetic values only.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The default test entry's worst case (§9.7): a 128 KiB window at $45 a million input tokens and 32 KiB of output at
// $300 a million, in nano-USD.
const harnessRunBudgetTestWorstCase = uint64(15_728_640)

// What one scripted call charges.
const harnessRunBudgetTestCharge = uint64(10_000_000)

// The run budgets a test Harness holds against: a real ledger over the world's sealed store, and §9.7's worst case,
// both as a Sidecar's budgets give them.
type harnessTestRunBudgets struct {
	store  SidecarStore
	clock  Clock
	ledger *BudgetLedger
}

var _ HarnessRunBudgets = (*harnessTestRunBudgets)(nil)

// The ledger over instance's network store.
func newHarnessTestRunBudgets(t *testing.T, instance *SidecarInstance, clock Clock) *harnessTestRunBudgets {
	t.Helper()
	store, err := instance.Store(&testNetworkId).Directory(budgetComponentName, budgetComponentName)
	if err != nil {
		t.Fatal(err)
	}
	budgets := &harnessTestRunBudgets{store: store, clock: clock}
	budgets.ledger = budgets.reopen(t).ledger
	return budgets
}

// Another ledger over the same store: what a restarted daemon reads, with nothing in memory.
func (self *harnessTestRunBudgets) reopen(t *testing.T) *harnessTestRunBudgets {
	t.Helper()
	ledger, err := NewBudgetLedger(&BudgetLedgerArgs{Store: self.store, Clock: self.clock})
	if err != nil {
		t.Fatal(err)
	}
	return &harnessTestRunBudgets{store: self.store, clock: self.clock, ledger: ledger}
}

// See HarnessRunBudgets.
func (self *harnessTestRunBudgets) Ledger() (HarnessRunBudgetLedger, error) {
	return self.ledger, nil
}

// See HarnessRunBudgets.
func (self *harnessTestRunBudgets) WorstCase(entry *InferCatalogEntry) (uint64, bool) {
	return computeBudgetWorstCase(entry)
}

// What is left of run's budget at capNanoUsd in the ledger.
func (self *harnessTestRunBudgets) room(run Id, capNanoUsd uint64) uint64 {
	return self.ledger.Room(&ComputeBudget{Name: ComputeBudgetNameRun, SubjectId: run, Period: ComputeBudgetPeriodRun,
		CapNanoUsd: capNanoUsd, DeviceCounts: true})
}

// The holds the ledger keeps open.
func (self *harnessTestRunBudgets) holds() int {
	self.ledger.stateLock.Lock()
	defer self.ledger.stateLock.Unlock()
	return len(self.ledger.state.Holds)
}

// A text answer charging chargeNanoUsd.
func harnessRunBudgetTextCall(text string, chargeNanoUsd uint64) *harnessScriptedCall {
	call := harnessTextCall(text)
	call.events[len(call.events)-2].Usage.ChargeNanoUsd = chargeNanoUsd
	return call
}

// Prompts agent with text and answers the stop reason and error message the run settled with.
func harnessRunBudgetPrompt(t *testing.T, agent HarnessAgent, log *harnessEventLog, text string) (string, string) {
	t.Helper()
	harnessPromptIdle(t, agent, text)
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	errorMessage := ""
	events[len(events)-1].Decode("errorMessage", &errorMessage)
	return harnessStopReason(events[len(events)-1]), errorMessage
}

// Whether message is the run budget's refusal.
func harnessRunBudgetRefusal(message string) bool {
	return strings.Contains(message, string(InferErrorInsufficientQuota)) && strings.Contains(message, "run")
}

// The default world's entry costs at most harnessRunBudgetTestWorstCase a call.
func TestHarnessRunBudgetTestWorstCase(t *testing.T) {
	worst, ok := computeBudgetWorstCase(testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh))
	if !ok || worst != harnessRunBudgetTestWorstCase {
		t.Fatalf("worst case %d, %v", worst, ok)
	}
}

// Two calls fit a run's budget and settle their charges; the third would pass the room left and is refused at
// admission, before the router sees it, with no hold left open; with no person attached the run stops naming
// insufficient_quota.
func TestHarnessRunBudgetRefusesTurnAtAdmission(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	budgets := world.runBudgets
	capNanoUsd := harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge + harnessRunBudgetTestCharge/2
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: capNanoUsd}})
	runId := agent.(*harnessAgent).run.Id()
	log := harnessCollect(t, agent)
	world.router.script(harnessRunBudgetTextCall("one", harnessRunBudgetTestCharge), harnessRunBudgetTextCall("two", harnessRunBudgetTestCharge))
	for _, text := range []string{"first", "second"} {
		if stop, message := harnessRunBudgetPrompt(t, agent, log, text); stop != HarnessStopEnded {
			t.Fatalf("a call within the budget stopped %q: %s", stop, message)
		}
	}
	if room := budgets.room(runId, capNanoUsd); room != capNanoUsd-2*harnessRunBudgetTestCharge || budgets.holds() != 0 {
		t.Fatalf("after two calls the run has %d left and %d holds", room, budgets.holds())
	}
	world.router.script(harnessRunBudgetTextCall("three", harnessRunBudgetTestCharge))
	stop, message := harnessRunBudgetPrompt(t, agent, log, "third")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) {
		t.Fatalf("the third call stopped %q: %s", stop, message)
	}
	if made := len(world.router.made()); made != 2 {
		t.Fatalf("the router saw %d requests, the refused one among them", made)
	}
	if room := budgets.room(runId, capNanoUsd); room != capNanoUsd-2*harnessRunBudgetTestCharge || budgets.holds() != 0 {
		t.Fatalf("a refused call took room: %d left, %d holds", room, budgets.holds())
	}
}

// web_search names the budgets of the run that asks, its own and those of the run it was launched from, so the search
// client holds the price there before anything leaves.
func TestHarnessRunBudgetRidesASearch(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead", Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: testBudgetUsd(.30)}}).(*harnessAgent)
	router.script(harnessTextCall("done"))
	launched, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Instructions: "go"})
	if err != nil {
		t.Fatal(err)
	}
	child := launched.(*harnessAgent)
	if err := child.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	search := newTestWebSearchToolWorld(t)
	call := child.newLoopCall(search.run, &HarnessPiToolCall{Id: "search-1", Name: WebSearchToolName})
	if _, err := search.tool.Execute(harnessCallContext(t.Context(), call), call.toolCallId, []byte(testWebSearchToolArgs), nil); err != nil {
		t.Fatal(err)
	}
	budgets := search.searcher.queries[0].RunBudgets
	if len(budgets) != 2 || budgets[0].SubjectId != child.run.Id() || budgets[1].SubjectId != parent.run.Id() {
		t.Fatalf("the search named the budgets %+v", budgets)
	}
	for _, budget := range budgets {
		if budget.Name != ComputeBudgetNameRun || budget.Period != ComputeBudgetPeriodRun || budget.CapNanoUsd != testBudgetUsd(.30) || !budget.DeviceCounts {
			t.Errorf("a run's budget reads %+v", budget)
		}
	}
}

// What a run spent stays in the ledger, not in the record: after a restart the reopened run, its record branches
// past a compaction, is refused at admission with the same room left, and a ledger that lost the run's tally cannot
// give room back below what the run's own record shows spent.
func TestHarnessRunBudgetSurvivesReopen(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	registry := newHarnessTestOpenRuns()
	world.harness.openRuns = registry
	budgets := world.runBudgets
	capNanoUsd := harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge + harnessRunBudgetTestCharge/2
	original := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: capNanoUsd}}).(*harnessAgent)
	runId := original.run.Id()
	log := harnessCollect(t, original)
	world.router.script(harnessRunBudgetTextCall("one", harnessRunBudgetTestCharge))
	if stop, message := harnessRunBudgetPrompt(t, original, log, "first"); stop != HarnessStopEnded {
		t.Fatalf("the first call stopped %q: %s", stop, message)
	}
	// the compaction's summary hangs in a branch of its own, and its call is held and charged like a turn
	world.router.script(harnessRunBudgetTextCall("summary", harnessRunBudgetTestCharge))
	if err := original.Compact(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	spent := 2 * harnessRunBudgetTestCharge
	if room := budgets.room(runId, capNanoUsd); room != capNanoUsd-spent || budgets.holds() != 0 {
		t.Fatalf("after a turn and a compaction the run has %d left and %d holds", room, budgets.holds())
	}
	restart := func(budgets *harnessTestRunBudgets) *harnessAgent {
		t.Helper()
		reopened := harnessReopenedAgent(t, world, registry, budgets, original.Id())
		if reopened.run.Id() != runId || reopened.spec.Budget == nil || reopened.spec.Budget.RunNanoUsd != capNanoUsd {
			t.Fatal("the reopened run lost its id or its budget")
		}
		return reopened
	}
	restarted := budgets.reopen(t)
	agent := restart(restarted)
	if room := restarted.room(runId, capNanoUsd); room != capNanoUsd-spent {
		t.Fatalf("the restarted ledger has %d left of the run's budget", room)
	}
	log = harnessCollect(t, agent)
	world.router.script(harnessRunBudgetTextCall("two", harnessRunBudgetTestCharge))
	before := len(world.router.made())
	stop, message := harnessRunBudgetPrompt(t, agent, log, "second")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || len(world.router.made()) != before {
		t.Fatalf("the reopened run was not refused at admission: %q %s, %d requests", stop, message, len(world.router.made())-before)
	}
	if room := restarted.room(runId, capNanoUsd); room != capNanoUsd-spent || restarted.holds() != 0 {
		t.Fatalf("the refusal changed the run's tally: %d left, %d holds", room, restarted.holds())
	}

	// a ledger with no tally for the run: the run's record still shows what it spent
	empty := newHarnessTestRunBudgets(t, newHarnessRunBudgetEmptyInstance(t), world.clock)
	agent = restart(empty)
	if charge := agent.runCharge(); charge != spent {
		t.Fatalf("the reopened run's record shows %d spent", charge)
	}
	log = harnessCollect(t, agent)
	stop, message = harnessRunBudgetPrompt(t, agent, log, "third")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || len(world.router.made()) != before {
		t.Fatalf("a lost tally gave the run room back: %q %s", stop, message)
	}
	if empty.holds() != 0 || empty.room(runId, capNanoUsd) != capNanoUsd {
		t.Fatal("the record's floor refused only after holding")
	}
}

// Another enrolled instance's store, which holds no tally.
func newHarnessRunBudgetEmptyInstance(t *testing.T) *SidecarInstance {
	t.Helper()
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	return instance
}

// A compaction's call is admitted like a turn: one past the room is refused before the router sees it, and the
// compaction fails naming insufficient_quota.
func TestHarnessRunBudgetRefusesCompaction(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	capNanoUsd := harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: capNanoUsd}}).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessRunBudgetTextCall("one", harnessRunBudgetTestCharge))
	if stop, message := harnessRunBudgetPrompt(t, agent, log, "first"); stop != HarnessStopEnded {
		t.Fatalf("the first call stopped %q: %s", stop, message)
	}
	before := len(world.router.made())
	world.router.script(harnessRunBudgetTextCall("summary", harnessRunBudgetTestCharge))
	err := agent.Compact(t.Context(), "")
	refused := &InferError{}
	if !errors.As(err, &refused) || refused.Code != InferErrorInsufficientQuota || refused.Reason != InferQuotaReasonBudget ||
		refused.Budget != ComputeBudgetNameRun || refused.Period != ComputeBudgetPeriodRun.String() {
		t.Fatalf("the compaction past the room: %v", err)
	}
	if len(world.router.made()) != before || world.runBudgets.holds() != 0 {
		t.Fatal("the refused compaction reached the router or kept a hold")
	}
}

// Files the raise of a run to twice its cap, as a device does, keeping what it was asked.
type harnessRunBudgetRaiser struct {
	t      *testing.T
	raises []*HarnessBudgetRaise
}

// See HarnessBudgetRaiser.
func (self *harnessRunBudgetRaiser) BudgetRaise(ctx context.Context, raise *HarnessBudgetRaise) (*HarnessAuthorizeRequest, error) {
	self.raises = append(self.raises, raise)
	return &HarnessAuthorizeRequest{Kind: SidecarActionComputeBudgetRaise,
		Action:     testBudgetRaiseStored(self.t, raise.AgentId, approvalComputeBudgetPeriodRun, 2*raise.Budget.RunNanoUsd),
		PolicyRisk: SidecarRiskNormal, AgentAskedRisk: SidecarRiskNormal, Effect: &harnessTestEffect{}}, nil
}

// A world whose person has approved every raise its raiser files.
func newHarnessRunBudgetRaiseWorld(t *testing.T) (*harnessTestWorld, *harnessRunBudgetRaiser) {
	t.Helper()
	approvals := newHarnessTestApprovals()
	gate := &harnessTestGate{approvals: approvals, approvalId: NewId()}
	approvals.file(gate.approvalId)
	approvals.decide(gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	raiser := &harnessRunBudgetRaiser{t: t}
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{BudgetRaiser: raiser, Approvals: approvals})
	gate.runs = world.runs
	world.harness.gate = gate
	return world, raiser
}

// An approved raise of a run lifts the cap this device holds the run to: its calls, what it gives a child and the next
// raise go by the new cap, while the spec the run was started with keeps its own.
func TestHarnessRunBudgetRaiseLiftsTheRun(t *testing.T) {
	world, raiser := newHarnessRunBudgetRaiseWorld(t)
	capNanoUsd := harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: capNanoUsd}}).(*harnessAgent)
	for _, times := range []uint64{2, 4} {
		if err := agent.raiseBudget(t.Context(), &InferError{Period: "run"}); err != nil {
			t.Fatal(err)
		}
		if room, known := agent.observedRunBudgetRoom(); !known || room != times*capNanoUsd {
			t.Fatalf("the raised run has room for %d, want %d", room, times*capNanoUsd)
		}
	}
	if len(raiser.raises) != 2 || raiser.raises[0].Budget.RunNanoUsd != capNanoUsd || raiser.raises[1].Budget.RunNanoUsd != 2*capNanoUsd {
		t.Fatalf("the raises asked start from %+v", raiser.raises)
	}
	if child, err := harnessChildBudget(agent, nil); err != nil || child.RunNanoUsd != 4*capNanoUsd {
		t.Fatalf("a child of the raised run gets %+v: %v", child, err)
	}
	log := harnessCollect(t, agent)
	world.router.script(harnessRunBudgetTextCall("one", harnessRunBudgetTestCharge), harnessRunBudgetTextCall("two", harnessRunBudgetTestCharge))
	for _, text := range []string{"first", "second"} {
		if stop, message := harnessRunBudgetPrompt(t, agent, log, text); stop != HarnessStopEnded {
			t.Fatalf("a call within the raised budget stopped %q: %s", stop, message)
		}
	}
	if agent.spec.Budget.RunNanoUsd != capNanoUsd {
		t.Fatal("the raise changed the spec the run was started with")
	}
}

// A child launched under a capped parent holds its calls against the parent's run too: once the child spent the
// parent's room, the parent's own call is refused at admission though the parent itself spent nothing.
func TestHarnessRunBudgetChargesCappedAncestors(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	capNanoUsd := harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead", Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: capNanoUsd}}).(*harnessAgent)
	router.script(harnessRunBudgetTextCall("done", harnessRunBudgetTestCharge))
	launched, err := world.harness.Launch(context.Background(), parent.Id(), &HarnessLaunchSpec{Name: "helper",
		Model: harnessTestModel, Instructions: "go"})
	if err != nil {
		t.Fatal(err)
	}
	child := launched.(*harnessAgent)
	if err := child.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(router.made()) != 1 || child.spec.Budget == nil || child.spec.Budget.RunNanoUsd != capNanoUsd {
		t.Fatalf("the child made %d calls under %+v", len(router.made()), child.spec.Budget)
	}
	budgets := world.runBudgets
	if budgets.room(child.run.Id(), capNanoUsd) != capNanoUsd-harnessRunBudgetTestCharge ||
		budgets.room(parent.run.Id(), capNanoUsd) != capNanoUsd-harnessRunBudgetTestCharge || parent.runCharge() != 0 {
		t.Fatal("the child's charge did not count in both runs")
	}
	log := harnessCollect(t, parent)
	router.script(harnessRunBudgetTextCall("mine", harnessRunBudgetTestCharge))
	stop, message := harnessRunBudgetPrompt(t, parent, log, "now you")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || len(router.made()) != 1 {
		t.Fatalf("the parent's call past the room its child spent: %q %s", stop, message)
	}
}

// A call refused before anything was sent gives its hold back; one whose charge never arrived is settled at its worst
// case; a run budget binds no local model's call; and a Harness with no ledger sends no priced call of a run with a
// run cap, while one with no cap goes on.
func TestHarnessRunBudgetHoldOutcomes(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	budgets := world.runBudgets
	// the three calls below that are settled at their worst case, and room left
	capNanoUsd := 4 * harnessRunBudgetTestWorstCase
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: capNanoUsd}}).(*harnessAgent)
	runId := agent.run.Id()
	log := harnessCollect(t, agent)
	refusal := &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "below the floor"}
	world.router.script(&harnessScriptedCall{refuse: refusal})
	if stop, _ := harnessRunBudgetPrompt(t, agent, log, "refused by the router"); stop != HarnessStopError ||
		budgets.room(runId, capNanoUsd) != capNanoUsd || budgets.holds() != 0 {
		t.Fatalf("a router refusal took room: %d left, %d holds", budgets.room(runId, capNanoUsd), budgets.holds())
	}
	world.router.script(&harnessScriptedCall{events: []*InferEvent{{Kind: InferEventError, Error: &InferError{
		Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBalance, Model: harnessTestModel, Message: "the balance ran out"}}}})
	if stop, _ := harnessRunBudgetPrompt(t, agent, log, "refused by the path"); stop != HarnessStopError ||
		budgets.room(runId, capNanoUsd) != capNanoUsd || budgets.holds() != 0 {
		t.Fatalf("a refusal before the stream took room: %d left, %d holds", budgets.room(runId, capNanoUsd), budgets.holds())
	}
	world.router.script(&harnessScriptedCall{events: []*InferEvent{{Kind: InferEventError, Error: &InferError{
		Code: InferErrorTeeUnverified, Model: harnessTestModel, Message: "the answer does not open", taken: true}}}})
	// it may have been paid, so the run asks before it goes on (decision 1246), and the person ends it
	harnessPromptIdle(t, agent, "no answer that opens")
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: testLostCallAsked(t, log).Id, Cancelled: true}); err != nil {
		t.Fatal(err)
	}
	stopped, _ := testLostCallEnd(t, log)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stopped != HarnessStopLostCall ||
		budgets.room(runId, capNanoUsd) != capNanoUsd-harnessRunBudgetTestWorstCase || budgets.holds() != 0 {
		t.Fatalf("a call the broker took: %d left, %d holds", budgets.room(runId, capNanoUsd), budgets.holds())
	}
	world.router.script(&harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart}, {Kind: InferEventText, Text: "par"},
		{Kind: InferEventError, Error: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "cut off"}}}})
	if stop, _ := harnessRunBudgetPrompt(t, agent, log, "failed midway"); stop != HarnessStopError ||
		budgets.room(runId, capNanoUsd) != capNanoUsd-2*harnessRunBudgetTestWorstCase || budgets.holds() != 0 {
		t.Fatalf("a call whose charge never arrived: %d left, %d holds", budgets.room(runId, capNanoUsd), budgets.holds())
	}
	// an answer the provider counted while the broker was away is no free one
	unsettled := harnessRunBudgetTextCall("counted", 0)
	unsettled.events[len(unsettled.events)-2].Usage.chargeUnknown = true
	world.router.script(unsettled)
	if stop, _ := harnessRunBudgetPrompt(t, agent, log, "counted without a charge"); stop != HarnessStopEnded ||
		budgets.room(runId, capNanoUsd) != capNanoUsd-3*harnessRunBudgetTestWorstCase || budgets.holds() != 0 {
		t.Fatalf("an answer with no charge yet: %d left, %d holds", budgets.room(runId, capNanoUsd), budgets.holds())
	}

	local := &InferCatalogResolution{Name: "local-gemma-4-e4b-off", Entry: &InferCatalogEntry{Provider: "local", Kind: InferCatalogKindLocal}}
	if hold, refused := agent.admitRunBudget(local); hold != nil || refused != nil {
		t.Fatal("a local model's call was held against the run's budget")
	}

	world.harness.runBudgets = nil
	before := len(world.router.made())
	world.router.script(harnessRunBudgetTextCall("unchecked", harnessRunBudgetTestCharge))
	stop, message := harnessRunBudgetPrompt(t, agent, log, "no ledger")
	if stop != HarnessStopError || !harnessRunBudgetRefusal(message) || len(world.router.made()) != before {
		t.Fatalf("a run with a run cap called with no ledger: %q %s", stop, message)
	}
	uncapped := world.agent(t, nil)
	uncappedLog := harnessCollect(t, uncapped)
	if stop, message := harnessRunBudgetPrompt(t, uncapped, uncappedLog, "no cap"); stop != HarnessStopEnded {
		t.Fatalf("a run with no run cap stopped %q: %s", stop, message)
	}
}

// The turn meter's run budget left is the ledger's room for the run, which its launched child's spending narrows,
// not the cap less the run's own charges alone.
func TestHarnessRunBudgetMeterShowsLedgerRoom(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	tools := harnessAgentTestSpecs()
	tools["read"] = harnessLoopTool("read", "", HarnessToolTierRead, func(context.Context, []byte) (*HarnessToolResult, error) {
		return &HarnessToolResult{Text: "data", Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, router, tools, nil)
	capNanoUsd := 3 * harnessRunBudgetTestWorstCase
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead", Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: capNanoUsd}}).(*harnessAgent)
	router.script(harnessRunBudgetTextCall("done", harnessRunBudgetTestCharge))
	child, err := world.harness.Launch(context.Background(), parent.Id(), &HarnessLaunchSpec{Name: "helper",
		Model: harnessTestModel, Instructions: "go"})
	if err != nil {
		t.Fatal(err)
	}
	if err := child.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	ownCharge := harnessRunBudgetTestCharge / 2
	call := harnessToolsCall([3]string{"read", "read", `{}`})
	call.events[len(call.events)-2].Usage.ChargeNanoUsd = ownCharge
	router.script(call, harnessRunBudgetTextCall("read it", 0))
	log := harnessCollect(t, parent)
	harnessPromptIdle(t, parent, "read")
	var meter *HarnessTurnMeter
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		if current := event.TurnMeter(); current != nil {
			meter = current
		}
	}
	want := capNanoUsd - harnessRunBudgetTestCharge - ownCharge
	if meter == nil || meter.RunNanoUsd != ownCharge || meter.BudgetLeft == nil || meter.BudgetLeft.Period != "run" ||
		meter.BudgetLeft.NanoUsd != want {
		t.Fatalf("the meter after the child spent: %+v, want %d left", meter, want)
	}
}
