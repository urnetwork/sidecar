//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a guest of one agent may spend (harness_guest_budget.go): each priced call from their text on is held against
// their grant's limit, in the real ledger over the test world's store; the refusal past it says nothing of what is left;
// helpers, jobs and a restart carry the limit on; the person's own next prompt sheds it. Synthetic values only.

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A guest's text, under a grant of its own with this limit.
func testGuestOrigin(limitNanoUsd uint64) *HarnessOrigin {
	grantId := append(NewId().Bytes(), NewId().Bytes()...)
	origin := HarnessUnknownOrigin("member device")
	origin.work = harnessGuestWork(&aclAgentGrant{grantId: grantId, expiresMs: time.Now().Add(24 * time.Hour).UnixMilli(),
		aclAgentTerms: aclAgentTerms{agentId: NewId(), level: protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT, spendLimitNanoUsd: limitNanoUsd}}, NewId())
	return origin
}

// What is left of the limit of origin's guest.
func testGuestRoom(budgets *harnessTestRunBudgets, origin *HarnessOrigin) uint64 {
	guest := origin.work.guests[0]
	return budgets.ledger.Room(&ComputeBudget{Name: ComputeBudgetNameGuest, SubjectId: guest.Grant, Period: ComputeBudgetPeriodRun,
		CapNanoUsd: guest.LimitNanoUsd, DeviceCounts: true})
}

// Prompts agent with text from origin and answers how the run settled.
func testGuestPrompt(t *testing.T, agent *harnessAgent, log *harnessEventLog, origin *HarnessOrigin, text string) (string, string) {
	t.Helper()
	if err := agent.PromptAs(t.Context(), origin, text, nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	errorMessage := ""
	events[len(events)-1].Decode("errorMessage", &errorMessage)
	return harnessStopReason(events[len(events)-1]), errorMessage
}

// A guest's calls are held and settled against their limit though the run has no budget; past it nothing is sent, and
// the person's own prompt goes on and costs the guest nothing.
func TestHarnessGuestBudgetRefusesAtAdmission(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	budgets := world.runBudgets
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	limit := harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	guest := testGuestOrigin(limit)
	world.router.script(harnessRunBudgetTextCall("one", harnessRunBudgetTestCharge))
	if stop, message := testGuestPrompt(t, agent, log, guest, "first"); stop != HarnessStopEnded {
		t.Fatalf("a call within the limit stopped %q: %s", stop, message)
	}
	if room := testGuestRoom(budgets, guest); room != limit-harnessRunBudgetTestCharge || budgets.holds() != 0 {
		t.Fatalf("after one call %d of the limit is left, with %d holds", room, budgets.holds())
	}
	sent := len(world.router.made())
	stop, message := testGuestPrompt(t, agent, log, guest, "second")
	if stop != HarnessStopError || !strings.Contains(message, "spending limit") || !strings.Contains(message, string(InferErrorInsufficientQuota)) {
		t.Errorf("past the limit the run stopped %q: %s", stop, message)
	}
	if strings.Contains(message, "10728640") || len(world.router.made()) != sent || budgets.holds() != 0 {
		t.Errorf("the refusal says what is left, or sent or held a call: %s", message)
	}
	world.router.script(harnessRunBudgetTextCall("mine", harnessRunBudgetTestCharge))
	if stop, message := harnessRunBudgetPrompt(t, agent, log, "now me"); stop != HarnessStopEnded {
		t.Errorf("the person's own prompt stopped %q: %s", stop, message)
	}
	if room := testGuestRoom(budgets, guest); room != limit-harnessRunBudgetTestCharge {
		t.Errorf("the person's own call left the guest %d", room)
	}
}

// Whom an agent works for after each text, in order.
func TestHarnessGuestBudgetTakesWork(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent, other := world.agent(t, nil).(*harnessAgent), world.agent(t, nil).(*harnessAgent)
	one, two := testGuestOrigin(1), testGuestOrigin(2)
	run := func() *HarnessOrigin { return HarnessRunOrigin(other.run.Id(), other.id, true) }
	for _, step := range []struct {
		name   string
		origin *HarnessOrigin
		starts bool
		limits []uint64
	}{
		{name: "a guest's prompt", origin: one, starts: true, limits: []uint64{1}},
		{name: "the same guest steers", origin: one, limits: []uint64{1}},
		{name: "another guest steers", origin: two, limits: []uint64{1, 2}},
		{name: "the person steers", origin: HarnessPersonOrigin(), limits: []uint64{1, 2}},
		{name: "a prompt from outside", origin: HarnessUnknownOrigin(""), starts: true, limits: []uint64{1, 2}},
		{name: "a run that says nothing of its work", origin: run(), starts: true, limits: []uint64{1, 2}},
		{name: "a result of the person's own work", origin: run().workOf(other), starts: true, limits: []uint64{}},
		{name: "a guest steers the person's turn", origin: two, limits: []uint64{2}},
		{name: "the other guest's prompt", origin: one, starts: true, limits: []uint64{1}},
		{name: "the person's prompt", origin: HarnessPersonOrigin(), starts: true, limits: []uint64{}},
	} {
		agent.takeWork(step.origin, step.starts)
		limits := []uint64{}
		for _, budget := range agent.callBudgetChain() {
			if budget.Name != ComputeBudgetNameGuest || !budget.DeviceCounts || budget.Ends.IsZero() {
				t.Errorf("%s: %+v", step.name, budget)
			}
			limits = append(limits, budget.CapNanoUsd)
		}
		if !slices.Equal(limits, step.limits) {
			t.Errorf("%s: limits %v", step.name, limits)
		}
	}
	// what one agent tells another says whom it works for
	other.takeWork(two, true)
	agent.takeWork(run().workOf(other), true)
	if guests := agent.currentWork().guests; len(guests) != 1 || guests[0].LimitNanoUsd != 2 {
		t.Errorf("prompted by an agent that works for a guest: %+v", guests)
	}
	if limits := agent.turnCap(); limits != agent.maxTurns {
		t.Errorf("a guest's limit changed the turns of a prompt to %d", limits)
	}
}

// For a guest no helper is launched, here or on another device. One that the person had launched stays the person's and spends
// nothing of the guest's limit, until an agent that works for the guest tells it something: from then on it works for them too,
// on the same limit, also after the person has taken its launcher back.
func TestHarnessGuestBudgetFollowsHelpers(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	settings := DefaultHarnessSettings()
	// the helper's answer starts no turn of its launcher
	settings.PushChildAnswers = false
	world := newHarnessLaunchTestWorld(t, router, &HarnessArgs{Settings: settings})
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	router.script(harnessRunBudgetTextCall("done", harnessRunBudgetTestCharge))
	launched, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "own", Model: harnessTestModel, Instructions: "go"})
	if err != nil {
		t.Fatal(err)
	}
	own := launched.(*harnessAgent)
	if err := own.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	launched, err = world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	child := launched.(*harnessAgent)
	limit := harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	guest := testGuestOrigin(limit)
	parent.takeWork(guest, true)
	if _, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "theirs", Model: harnessTestModel, Instructions: "go"}); !errors.Is(err, ErrHarnessGuestTool) {
		t.Errorf("a launch for a guest: %v", err)
	}
	if room := testGuestRoom(world.runBudgets, guest); room != limit {
		t.Errorf("the person's helper left the guest %d", room)
	}
	router.script(harnessRunBudgetTextCall("done", harnessRunBudgetTestCharge))
	told := HarnessRunOrigin(parent.run.Id(), parent.id, false).workOf(parent)
	if stop, message := testGuestPrompt(t, child, harnessCollect(t, child), told, "go"); stop != HarnessStopEnded {
		t.Fatalf("the helper's work stopped %q: %s", stop, message)
	}
	if room := testGuestRoom(world.runBudgets, guest); room != limit-harnessRunBudgetTestCharge {
		t.Errorf("the helper's call left the guest %d", room)
	}
	if _, err := world.harness.launchRemote(t.Context(), parent, RemoteHarnessTarget{}, nil); !errors.Is(err, errHarnessGuestElsewhere) {
		t.Errorf("a launch on another device: %v", err)
	}
	parent.takeWork(HarnessPersonOrigin(), true)
	if len(parent.currentWork().guests) != 0 || len(child.currentWork().guests) != 1 || len(own.currentWork().guests) != 0 {
		t.Error("the person's prompt to the launcher changed whom its helpers work for")
	}
	if _, err := world.harness.launchRemote(t.Context(), parent, RemoteHarnessTarget{}, nil); errors.Is(err, errHarnessGuestElsewhere) {
		t.Error("the person's own launch on another device is refused for a guest")
	}
}

// A run that a restart takes up again counts for its guest until the person prompts it, and what they spent stays spent.
func TestHarnessGuestBudgetSurvivesReopen(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	registry := newHarnessTestOpenRuns()
	world.harness.openRuns = registry
	agent := world.agent(t, nil).(*harnessAgent)
	id := agent.Id()
	log := harnessCollect(t, agent)
	limit := harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	guest := testGuestOrigin(limit)
	world.router.script(harnessRunBudgetTextCall("one", harnessRunBudgetTestCharge))
	if stop, message := testGuestPrompt(t, agent, log, guest, "first"); stop != HarnessStopEnded {
		t.Fatalf("the guest's prompt stopped %q: %s", stop, message)
	}
	budgets := world.runBudgets.reopen(t)
	agent = harnessReopenedAgent(t, world, registry, budgets, id)
	if !slices.Equal(agent.currentWork().guests, guest.work.guests) || testGuestRoom(budgets, guest) != limit-harnessRunBudgetTestCharge {
		t.Fatalf("the reopened run works for %+v", agent.currentWork().guests)
	}
	log = harnessCollect(t, agent)
	sent := len(world.router.made())
	if stop, message := testGuestPrompt(t, agent, log, HarnessUnknownOrigin(""), "from outside"); stop != HarnessStopError ||
		!strings.Contains(message, "spending limit") || len(world.router.made()) != sent {
		t.Errorf("a prompt from outside shed the limit: %q %s", stop, message)
	}
	world.router.script(harnessRunBudgetTextCall("mine", harnessRunBudgetTestCharge))
	if stop, message := harnessRunBudgetPrompt(t, agent, log, "now me"); stop != HarnessStopEnded {
		t.Fatalf("the person's own prompt stopped %q: %s", stop, message)
	}
	agent = harnessReopenedAgent(t, world, registry, budgets.reopen(t), id)
	if guests := agent.currentWork().guests; len(guests) != 0 {
		t.Errorf("the person's own run was reopened for %+v", guests)
	}
}

// Guests that don't read in the record leave no room for a priced call, rather than no limit.
func TestHarnessGuestBudgetUnreadable(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	for _, held := range []any{"somebody", []harnessGuest{}, nil} {
		message := NewHarnessPiUserMessage("go", nil, 1)
		if err := message.SetField(harnessGuestsMember, held); err != nil {
			t.Fatal(err)
		}
		agent.restoreGuests(message)
		if chain := agent.callBudgetChain(); len(chain) != 1 || chain[0].CapNanoUsd != 0 {
			t.Errorf("%v: %+v", held, chain)
		}
	}
	// what follows a text in the record changes nothing
	agent.restoreGuests(NewHarnessPiAssistantMessage(&HarnessPiAssistant{}))
	if len(agent.callBudgetChain()) != 1 {
		t.Error("the model's own message sheds the limit")
	}
	log := harnessCollect(t, agent)
	if stop, message := testGuestPrompt(t, agent, log, HarnessUnknownOrigin(""), "go"); stop != HarnessStopError || len(world.router.made()) != 0 {
		t.Errorf("a call was sent: %q %s", stop, message)
	}
	agent.restoreGuests(NewHarnessPiUserMessage("go", nil, 1))
	if len(agent.callBudgetChain()) != 0 {
		t.Error("a message for nobody else has guests")
	}
}

// The person at the run is not offered to raise its budget where it is the guest's limit that is short.
func TestHarnessGuestBudgetOffersNoRaise(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{BudgetRaiser: &harnessTestRaiser{}, Approvals: newHarnessTestApprovals()})
	agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), DayNanoUsd: 5_000_000_000}}).(*harnessAgent)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log := harnessCollect(t, agent)
	if err := agent.PromptAs(t.Context(), testGuestOrigin(1), "go", nil); err != nil {
		t.Fatal(err)
	}
	var request *HarnessUiRequest
	for _, event := range log.until(t, HarnessEventUiRequest) {
		request = event.UiRequest()
	}
	if request == nil || slices.Contains(request.Options, HarnessFailureRaiseBudget) || len(world.router.made()) != 0 {
		t.Fatalf("the choice: %+v", request)
	}
	world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Cancelled: true})
	log.until(t, HarnessEventAgentSettled)
}

// A limit's tally lasts as long as its grant, however long nothing was spent, and is pruned only after that.
func TestBudgetLedgerKeepsGuestTally(t *testing.T) {
	ledger, _, clock := newTestBudgetLedger(t)
	limit := func(ends time.Time) *ComputeBudget {
		return &ComputeBudget{Name: ComputeBudgetNameGuest, SubjectId: Id{7}, Period: ComputeBudgetPeriodRun, CapNanoUsd: testBudgetUsd(5), DeviceCounts: true, Ends: ends}
	}
	ends := clock.Now().Add(3 * ledger.settings.LedgerRetention)
	spend := func(budgets []*ComputeBudget, nanoUsd uint64) {
		t.Helper()
		id := NewId()
		if err := errors.Join(ledger.Hold(id, budgets, nanoUsd), ledger.Settle(id, nanoUsd)); err != nil {
			t.Fatal(err)
		}
	}
	spend([]*ComputeBudget{limit(ends)}, testBudgetUsd(2))
	for _, step := range []struct {
		after time.Duration
		left  uint64
	}{
		{after: 2 * ledger.settings.LedgerRetention, left: testBudgetUsd(3)},
		{after: 3 * ledger.settings.LedgerRetention, left: testBudgetUsd(5)},
	} {
		clock.advance(step.after)
		spend(testBudgetAgentCall(NewId(), NewId(), clock.Now()), 1)
		if room := ledger.Room(limit(ends)); room != step.left {
			t.Errorf("after %s %d is left", step.after, room)
		}
	}
	if err := ledger.Hold(NewId(), []*ComputeBudget{limit(ends)}, testBudgetUsd(6)); !errors.Is(err, ErrBudgetExceeded) {
		t.Errorf("past the limit: %v", err)
	}
}

// The agent of a harness opened anew over world's journal, registry and this ledger, as after a restart.
func harnessReopenedAgent(t *testing.T, world *harnessRecordTestWorld, registry *harnessTestOpenRuns, budgets *harnessTestRunBudgets, id Id) *harnessAgent {
	t.Helper()
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return world.sessions, nil })
	harness, err := NewHarness(&HarnessArgs{Router: world.router, Journal: journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: harnessMeterRecordedNodes(t, world),
		RunBudgets: budgets})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	agents, err := harness.Reopen(t.Context())
	if err != nil || len(agents) != 1 || agents[0].Id() != id {
		t.Fatalf("reopened %d agents: %v", len(agents), err)
	}
	return agents[0].(*harnessAgent)
}
