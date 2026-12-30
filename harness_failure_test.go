//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Retries run only on a retryable code, RetryCount times from RetryBase doubling on the Harness's clock, always on the
// same model; a code no retry cures goes to the failure choice, which an unattached run cannot ask, so it stops.
func TestHarnessRetryOnlyRetryableNeverOtherModel(t *testing.T) {
	other := testInferRemoteEntry("chutes", "qwen4-max", ComputeLabelAp, InferEffortHigh)
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), other)
	world := newHarnessTestWorld(t, router, nil, nil)
	capacity := &InferError{Code: InferErrorCapacity, Model: harnessTestModel, Message: "at capacity"}
	router.script(&harnessScriptedCall{refuse: capacity}, &harnessScriptedCall{refuse: capacity}, harnessTextCall("finally"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	agent.Prompt(context.Background(), "go", nil)
	waits := []time.Duration{}
	for attempt := 0; attempt < 2; attempt += 1 {
		<-router.called
		if err := world.clock.AwaitTimers(context.Background(), 1); err != nil {
			t.Fatal(err)
		}
		wait := 2 * time.Second << attempt
		waits = append(waits, wait)
		world.clock.Advance(wait)
	}
	events := log.until(t, HarnessEventAgentSettled)
	retryStarts := []int64{}
	for _, event := range events {
		if event.Type == HarnessEventAutoRetryStart {
			delay := int64(0)
			event.Decode("delayMs", &delay)
			retryStarts = append(retryStarts, delay)
		}
	}
	if !slices.Equal(retryStarts, []int64{2000, 4000}) || harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
		t.Fatalf("retries waited %v, stop %q", retryStarts, harnessStopReason(events[len(events)-1]))
	}
	for _, request := range router.made() {
		if request.Model != harnessTestModel {
			t.Fatalf("a retry went to %s", request.Model)
		}
	}

	// model_refused is no retry's to cure: no retry, and with no person attached the run stops naming the code
	router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "below the floor"}})
	before := len(router.made())
	harnessPromptIdle(t, agent, "again")
	events = log.until(t, HarnessEventAgentSettled)
	errorMessage := ""
	events[len(events)-1].Decode("errorMessage", &errorMessage)
	if len(router.made())-before != 1 || harnessStopReason(events[len(events)-1]) != HarnessStopError ||
		!strings.Contains(errorMessage, "model_refused") {
		t.Fatalf("a refused model: %d calls, stop %q, %q", len(router.made())-before, harnessStopReason(events[len(events)-1]), errorMessage)
	}
}

// The person attached to a run answers the failure choice: add credit is offered only to a person who may buy, else
// the question names who may; raise the budget files compute_budget_raise (kind 21) through the run's gate and calls
// again once it is approved; a held answer retries at the broker's time, offering nothing, then reports.
func TestHarnessFailureChoiceOffers(t *testing.T) {
	balance := &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBalance, Model: harnessTestModel, Message: "the balance ran out."}
	asked := func(world *harnessTestWorld, agent HarnessAgent, log *harnessEventLog) *HarnessUiRequest {
		t.Helper()
		for _, event := range log.until(t, HarnessEventUiRequest) {
			if request := event.UiRequest(); request != nil {
				return request
			}
		}
		return nil
	}

	// a buyer is offered add credit
	router := newHarnessScriptedRouter(t)
	purchases := &harnessTestPlans{harnessTestPurchases: harnessTestPurchases{mayBuy: true}, line: "Compute Pro adds 15 compute credits each month"}
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Purchases: purchases})
	agent := world.agent(t, nil)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log := harnessCollect(t, agent)
	router.script(&harnessScriptedCall{refuse: balance}, harnessTextCall("bought and done"))
	agent.Prompt(context.Background(), "go", nil)
	request := asked(world, agent, log)
	if !slices.Contains(request.Options, HarnessFailureAddCredit) || !strings.Contains(request.Title, "insufficient_quota") ||
		!strings.Contains(request.Title, harnessTestModel) || !strings.HasSuffix(request.Message, " Compute Pro adds 15 compute credits each month.") {
		t.Fatalf("a buyer's choice: %+v", request)
	}
	retry := HarnessFailureRetry
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &retry}); err != nil {
		t.Fatal(err)
	}
	if events := log.until(t, HarnessEventAgentSettled); harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
		t.Fatalf("a retry after buying: %q", harnessStopReason(events[len(events)-1]))
	}

	// a person who may not buy is told who may, and offered no add credit
	router = newHarnessScriptedRouter(t)
	world = newHarnessTestWorld(t, router, nil, &HarnessArgs{Purchases: &harnessTestPurchases{who: "The network's admins"}})
	agent = world.agent(t, nil)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log = harnessCollect(t, agent)
	router.script(&harnessScriptedCall{refuse: balance})
	agent.Prompt(context.Background(), "go", nil)
	request = asked(world, agent, log)
	if slices.Contains(request.Options, HarnessFailureAddCredit) || !strings.Contains(request.Message, "The network's admins may add credit") {
		t.Fatalf("a non-buyer's choice: %+v", request)
	}
	world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Cancelled: true})
	log.until(t, HarnessEventAgentSettled)

	// a device that can run no local model says so and asks again, without that choice, and the others still work
	router = newHarnessScriptedRouter(t)
	world = newHarnessTestWorld(t, router, nil, nil)
	agent = world.agent(t, nil)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log = harnessCollect(t, agent)
	router.script(&harnessScriptedCall{refuse: balance}, harnessTextCall("done after all"))
	agent.Prompt(context.Background(), "go", nil)
	request = asked(world, agent, log)
	if !slices.Contains(request.Options, HarnessFailureLocal) || strings.Contains(request.Message, harnessFailureNoLocal) {
		t.Fatalf("the first question: %+v", request)
	}
	// who read this question, as the daemon does for a terminal that attaches, still holds its choices once it is answered
	listed := world.harness.UiBroker().Pending(agent.Run().Id())[0]
	offered := slices.Clone(listed.Options)
	local := HarnessFailureLocal
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &local}); err != nil {
		t.Fatal(err)
	}
	request = asked(world, agent, log)
	if !slices.Equal(listed.Options, offered) {
		t.Fatalf("the question before now offers %q, not %q", listed.Options, offered)
	}
	if slices.Contains(request.Options, HarnessFailureLocal) || !slices.Contains(request.Options, HarnessFailureRetry) ||
		request.Message != balance.Message+" "+harnessFailureNoLocal {
		t.Fatalf("the question after a local model that is not there: %+v", request)
	}
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &retry}); err != nil {
		t.Fatal(err)
	}
	if events := log.until(t, HarnessEventAgentSettled); harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
		t.Fatalf("a retry after no local model: %q", harnessStopReason(events[len(events)-1]))
	}

	// raise the budget files kind 21 and calls again once approved
	router = newHarnessScriptedRouter(t)
	approvals := newHarnessTestApprovals()
	gate := &harnessTestGate{approvals: approvals, approvalId: NewId(), presented: make(chan struct{}, 16)}
	raiser := &harnessTestRaiser{}
	world = newHarnessTestWorld(t, router, nil, &HarnessArgs{BudgetRaiser: raiser, Approvals: approvals})
	gate.runs = world.runs
	world.harness.gate = gate
	budget := &HarnessBudget{Id: NewId(), DayNanoUsd: 5 * 1000 * 1000 * 1000}
	agent = world.agent(t, &HarnessAgentSpec{Budget: budget})
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log = harnessCollect(t, agent)
	router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBudget,
		Budget: ComputeBudgetNameAgent, Period: "day", Model: harnessTestModel, Message: "the day's budget ran out"}},
		harnessTextCall("raised and done"))
	agent.Prompt(context.Background(), "go", nil)
	request = asked(world, agent, log)
	if !slices.Contains(request.Options, HarnessFailureRaiseBudget) || slices.Contains(request.Options, HarnessFailureAddCredit) {
		t.Fatalf("a budget's choice: %+v", request)
	}
	raise := HarnessFailureRaiseBudget
	world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &raise})
	pending := log.until(t, HarnessEventApprovalPending)
	kind := ""
	pending[len(pending)-1].Decode("kind", &kind)
	if kind != "alias_create" || raiser.count() != 1 || raiser.last().Period != "day" || raiser.last().Budget != budget {
		t.Fatalf("the raise: kind %q, %d raises", kind, raiser.count())
	}
	approvals.decide(gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	if events := log.until(t, HarnessEventAgentSettled); harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
		t.Fatalf("after the raise: %q", harnessStopReason(events[len(events)-1]))
	}

	// an agent opened with no budget of its own is held to the device's default, which is raised the same way; where the
	// device holds none there is nothing to raise
	for _, held := range []uint64{5 * 1000 * 1000 * 1000, 0} {
		router = newHarnessScriptedRouter(t)
		defaults := &harnessTestDefaultRaiser{capNanoUsd: held}
		world = newHarnessTestWorld(t, router, nil, &HarnessArgs{BudgetRaiser: defaults})
		agent = world.agent(t, nil)
		defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
		log = harnessCollect(t, agent)
		router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBudget,
			Budget: ComputeBudgetNameAgent, Period: "day", Model: harnessTestModel, Message: "the agent budget for the day ran out"}})
		agent.Prompt(context.Background(), "go", nil)
		request = asked(world, agent, log)
		if slices.Contains(request.Options, HarnessFailureRaiseBudget) != (held != 0) {
			t.Fatalf("the choice of an agent with the default budget %d: %+v", held, request)
		}
		world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Cancelled: true})
		log.until(t, HarnessEventAgentSettled)
	}

	// a server that refuses every raise: the question says where the person changes the budget, and offers no raise
	router = newHarnessScriptedRouter(t)
	world = newHarnessTestWorld(t, router, nil, &HarnessArgs{BudgetRaiser: &harnessTestNoRaiser{}})
	agent = world.agent(t, &HarnessAgentSpec{Budget: budget})
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log = harnessCollect(t, agent)
	router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBudget,
		Budget: ComputeBudgetNameAgent, Period: "day", Model: harnessTestModel, Message: "the agent budget for the day ran out"}})
	agent.Prompt(context.Background(), "go", nil)
	request = asked(world, agent, log)
	if slices.Contains(request.Options, HarnessFailureRaiseBudget) || !slices.Contains(request.Options, HarnessFailureRetry) ||
		!strings.HasSuffix(request.Message, harnessFailureBudgetInRules) {
		t.Fatalf("the choice where every raise is refused: %+v", request)
	}
	world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Cancelled: true})
	log.until(t, HarnessEventAgentSettled)

	// a budget that is not the agent's: raising the agent's would leave it standing, so no raise is offered
	router = newHarnessScriptedRouter(t)
	world = newHarnessTestWorld(t, router, nil, &HarnessArgs{BudgetRaiser: raiser})
	agent = world.agent(t, &HarnessAgentSpec{Budget: budget})
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log = harnessCollect(t, agent)
	router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBudget,
		Budget: ComputeBudgetNameCeiling, Period: "day", Model: harnessTestModel, Message: "the ceiling budget for the day ran out"}})
	agent.Prompt(context.Background(), "go", nil)
	request = asked(world, agent, log)
	if slices.Contains(request.Options, HarnessFailureRaiseBudget) || !strings.Contains(request.Message, "the ceiling budget for the day") {
		t.Fatalf("the device ceiling's choice: %+v", request)
	}
	world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Cancelled: true})
	log.until(t, HarnessEventAgentSettled)

	// held: retried at the broker's time, HeldRetryCount times, offering nothing, then reported
	router = newHarnessScriptedRouter(t)
	world = newHarnessTestWorld(t, router, nil, nil)
	agent = world.agent(t, nil)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log = harnessCollect(t, agent)
	start := world.clock.Now()
	for i := 1; i <= 4; i += 1 {
		// each answer names the broker's time a further 90 seconds on
		router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonHeld,
			RetryAtMs: start.Add(time.Duration(i) * 90 * time.Second).UnixMilli(), Model: harnessTestModel,
			Message: "holds stand in the way"}})
	}
	agent.Prompt(context.Background(), "go", nil)
	for i := 0; i < 3; i += 1 {
		<-router.called
		if err := world.clock.AwaitTimers(context.Background(), 1); err != nil {
			t.Fatal(err)
		}
		// nothing is retried before the broker's time
		world.clock.Advance(89 * time.Second)
		select {
		case <-router.called:
			t.Fatal("a held call retried before the broker's time")
		default:
		}
		world.clock.Advance(time.Second)
	}
	events := log.until(t, HarnessEventAgentSettled)
	for _, event := range events {
		if event.Type == HarnessEventUiRequest {
			t.Fatal("a held answer offered a choice")
		}
	}
	if calls := len(router.made()); calls != 4 || harnessStopReason(events[len(events)-1]) != HarnessStopError {
		t.Fatalf("held: %d calls, stop %q", calls, harnessStopReason(events[len(events)-1]))
	}
}

// A call its network's own open calls hold is tried again at each of the broker's times, past HeldRetryCount, until one
// has ended, and then answers; past HeldCallsWait the run reports it, offering nothing.
func TestHarnessWaitsForAnotherCallOfItsNetwork(t *testing.T) {
	for _, c := range []struct {
		name  string
		held  int
		calls int
		stop  string
	}{
		{name: "a call ends", held: 6, calls: 7, stop: HarnessStopEnded},
		// at 0, 10, ... 900 seconds: fifteen minutes hold 91 calls
		{name: "none ends", held: 100, calls: 91, stop: HarnessStopError},
	} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		start := world.clock.Now()
		for i := 1; i <= c.held; i += 1 {
			router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonHeld,
				HeldBy: InferHeldNetworkCalls, RetryAtMs: start.Add(time.Duration(i) * 10 * time.Second).UnixMilli(), Model: harnessTestModel,
				Message: "Another call has to end first."}})
		}
		router.script(harnessTextCall("done"))
		agent.Prompt(context.Background(), "go", nil)
		for i := 1; i < c.calls; i += 1 {
			<-router.called
			if err := world.clock.AwaitTimers(context.Background(), 1); err != nil {
				t.Fatal(err)
			}
			world.clock.Advance(10 * time.Second)
		}
		<-router.called
		events := log.until(t, HarnessEventAgentSettled)
		for _, event := range events {
			if event.Type == HarnessEventUiRequest {
				t.Fatalf("%s: a held call offered a choice", c.name)
			}
		}
		if calls := len(router.made()); calls != c.calls || harnessStopReason(events[len(events)-1]) != c.stop {
			t.Fatalf("%s: %d calls, stop %q", c.name, calls, harnessStopReason(events[len(events)-1]))
		}
	}
}

// A refusal's own time holds a run at most RetryMaxWait: one a moment later ends the call at once with an error that
// says the time, whether a provider at capacity or the broker's held named it, and one at the limit is waited for.
func TestHarnessRetryWaitsNoLongerThanItsLimit(t *testing.T) {
	limit := DefaultHarnessSettings().RetryMaxWait
	for _, test := range []struct {
		name   string
		code   InferErrorCode
		reason string
		wait   time.Duration
		calls  int
	}{
		{name: "capacity past the limit", code: InferErrorCapacity, wait: limit + time.Second, calls: 1},
		{name: "capacity at the limit", code: InferErrorCapacity, wait: limit, calls: 2},
		{name: "held past the limit", code: InferErrorInsufficientQuota, reason: InferQuotaReasonHeld, wait: limit + time.Second, calls: 1},
		{name: "held at the limit", code: InferErrorInsufficientQuota, reason: InferQuotaReasonHeld, wait: limit, calls: 2},
	} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		at := world.clock.Now().Add(test.wait)
		router.script(&harnessScriptedCall{refuse: &InferError{Code: test.code, Reason: test.reason, RetryAtMs: at.UnixMilli(),
			Model: harnessTestModel, Message: "not now"}}, harnessTextCall("done"))
		if err := agent.Prompt(context.Background(), "go", nil); err != nil {
			t.Fatal(err)
		}
		if test.calls == 2 {
			<-router.called
			if err := world.clock.AwaitTimers(context.Background(), 1); err != nil {
				t.Fatal(err)
			}
			world.clock.Advance(test.wait)
		}
		events := log.until(t, HarnessEventAgentSettled)
		settled := events[len(events)-1]
		errorMessage := ""
		settled.Decode("errorMessage", &errorMessage)
		want := HarnessStopEnded
		if test.calls == 1 {
			want = HarnessStopError
		}
		if calls := len(router.made()); calls != test.calls || harnessStopReason(settled) != want {
			t.Fatalf("%s: %d calls, stop %q, %q", test.name, calls, harnessStopReason(settled), errorMessage)
		}
		if test.calls == 1 && !strings.Contains(errorMessage, at.UTC().Format(time.RFC3339)) {
			t.Errorf("%s: the error names no time: %q", test.name, errorMessage)
		}
	}
}

// BAL's purchase rights as a test fixes them.
type harnessTestPurchases struct {
	mayBuy bool
	who    string
}

func (self *harnessTestPurchases) MayBuy(ctx context.Context) (bool, string, error) {
	return self.mayBuy, self.who, nil
}

// Purchase rights that know the plans, as the compute client's do.
type harnessTestPlans struct {
	harnessTestPurchases
	line string
}

// The line the test set.
func (self *harnessTestPlans) PlanLine(ctx context.Context) (string, error) {
	return self.line, nil
}

// Kind 21's builder as a test stands it in: an action its fake gate takes, as kind 21 for the run's check.
type harnessTestRaiser struct {
	stateLock sync.Mutex
	raises    []*HarnessBudgetRaise
}

func (self *harnessTestRaiser) BudgetRaise(ctx context.Context, raise *HarnessBudgetRaise) (*HarnessAuthorizeRequest, error) {
	self.stateLock.Lock()
	self.raises = append(self.raises, raise)
	self.stateLock.Unlock()
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: "budget"})
	if err != nil {
		return nil, err
	}
	// the fake gate reads the action's bytes alone; the run holds the kind it asked to the action it was given
	stored.Action.Kind = uint32(SidecarActionComputeBudgetRaise)
	return &HarnessAuthorizeRequest{Kind: SidecarActionComputeBudgetRaise, Action: stored, PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Effect: &harnessTestEffect{}}, nil
}

// A raiser whose server refuses every raise.
type harnessTestNoRaiser struct {
	harnessTestRaiser
}

func (self *harnessTestNoRaiser) computeBudgetRaisesTaken() bool {
	return false
}

// A raiser that holds every agent to one default cap.
type harnessTestDefaultRaiser struct {
	harnessTestRaiser
	capNanoUsd uint64
}

// The one default cap, whoever asks.
func (self *harnessTestDefaultRaiser) BudgetCap(ctx context.Context, raise *HarnessBudgetRaise) (uint64, error) {
	return self.capNanoUsd, nil
}

func (self *harnessTestRaiser) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.raises)
}

func (self *harnessTestRaiser) last() *HarnessBudgetRaise {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.raises[len(self.raises)-1]
}

// A none model's disclosure, in a run a person is attached to: the run raises the disclosure request, waits for the
// acknowledgment and calls again; a "Not now" takes it to the failure choice.
func TestHarnessDisclosureAttachedAsksThenCalls(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	acks := newHarnessTestAcks()
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Acks: acks})
	agent := world.agent(t, nil)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	log := harnessCollect(t, agent)
	required := &InferError{Code: InferErrorDisclosureRequired, Reason: InferDisclosureReasonUnacknowledged, Model: harnessTestModel,
		DisclosureId: "inference:none", DisclosureVersion: 2, Message: "acknowledge first"}
	router.script(&harnessScriptedCall{refuse: required}, harnessTextCall("now answered"))
	agent.Prompt(context.Background(), "go", nil)
	events := log.until(t, HarnessEventUiRequest)
	request := events[len(events)-1].UiRequest()
	if request.Method != HarnessUiDisclosure || request.DisclosureId != "inference:none" || request.DisclosureVersion != 2 ||
		request.Title != "" || request.Message != "" {
		t.Fatalf("the disclosure request: %+v", request)
	}
	acks.acknowledge("inference:none", 2)
	events = log.until(t, HarnessEventAgentSettled)
	if harnessStopReason(events[len(events)-1]) != HarnessStopEnded || len(router.made()) != 2 {
		t.Fatalf("after the acknowledgment: %q, %d calls", harnessStopReason(events[len(events)-1]), len(router.made()))
	}

	// "Not now" fails the call with the failure choice: a new version the store does not cover
	router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorDisclosureRequired, Reason: InferDisclosureReasonUnacknowledged,
		Model: harnessTestModel, DisclosureId: "inference:none", DisclosureVersion: 3, Message: "acknowledge the new version"}})
	harnessPromptIdle(t, agent, "again")
	events = log.until(t, HarnessEventUiRequest)
	request = events[len(events)-1].UiRequest()
	notNow := HarnessUiDisclosureDecline
	world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &notNow})
	events = log.until(t, HarnessEventUiRequest)
	choice := events[len(events)-1].UiRequest()
	if choice.Method != HarnessUiSelect || !slices.Contains(choice.Options, HarnessFailureAnotherModel) ||
		!strings.Contains(choice.Title, "disclosure_required") {
		t.Fatalf("after Not now: %+v", choice)
	}
	world.harness.UiBroker().Respond(&HarnessUiResponse{Id: choice.Id, Cancelled: true})
	log.until(t, HarnessEventAgentSettled)
}

// A call that waits for the person's yes to their key's use on what a Google calendar gave (limited_use_yes.go).
func testHarnessLimitedUseCall(id string) *harnessScriptedCall {
	return &harnessScriptedCall{refuse: &InferError{Code: InferErrorDisclosureRequired, Reason: InferDisclosureReasonUnacknowledged,
		Model: harnessTestModel, DisclosureId: id, DisclosureVersion: 1, Message: "the person says yes first"}}
}

// The yes is asked once in a session: a ui_response, which an agent may send too, never gives it; a no takes
// service_model to the failure choice, and the next message asks nothing again. The person's own Retry asks them anew, and
// their acknowledgment lets the call go.
func TestHarnessLimitedUseAskedOnceInASession(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	acks := newHarnessTestAcks()
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Acks: acks})
	agent := world.agent(t, nil)
	broker := world.harness.UiBroker()
	defer broker.AttachPerson(agent.Run().Id())()
	log := harnessCollect(t, agent)
	id := limitedUseYesId(ProviderKeyAnthropic, agent.Run().Id())
	next := func() *HarnessUiRequest {
		t.Helper()
		events := log.until(t, HarnessEventUiRequest)
		return events[len(events)-1].UiRequest()
	}
	router.script(testHarnessLimitedUseCall(id))
	agent.Prompt(context.Background(), "go", nil)
	request := next()
	if request.Method != HarnessUiDisclosure || request.DisclosureId != id || request.DisclosureVersion != 1 {
		t.Fatalf("the request: %+v", request)
	}
	confirmed := true
	if err := broker.Respond(&HarnessUiResponse{Id: request.Id, Confirmed: &confirmed}); !errors.Is(err, ErrHarnessUiAnswerRefused) {
		t.Fatalf("a ui_response said yes: %v", err)
	}
	notNow := HarnessUiDisclosureDecline
	if err := broker.Respond(&HarnessUiResponse{Id: request.Id, Value: &notNow}); err != nil {
		t.Fatal(err)
	}
	refused := func(what string) *HarnessUiRequest {
		t.Helper()
		choice := next()
		if choice.Method != HarnessUiSelect || !strings.Contains(choice.Title, string(InferErrorServiceModel)) || choice.Message != limitedUseRefusedText {
			t.Fatalf("%s: %+v", what, choice)
		}
		return choice
	}
	choice := refused("after the no")
	if err := broker.Respond(&HarnessUiResponse{Id: choice.Id, Cancelled: true}); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)

	router.script(testHarnessLimitedUseCall(id))
	harnessPromptIdle(t, agent, "again")
	choice = refused("the next message")
	router.script(testHarnessLimitedUseCall(id), harnessTextCall("answered"))
	retry := HarnessFailureRetry
	if err := broker.Respond(&HarnessUiResponse{Id: choice.Id, Value: &retry}); err != nil {
		t.Fatal(err)
	}
	if request := next(); request.Method != HarnessUiDisclosure || request.DisclosureId != id {
		t.Fatalf("after Retry: %+v", request)
	}
	acks.acknowledge(id, 1)
	events := log.until(t, HarnessEventAgentSettled)
	if harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
		t.Fatalf("after the yes: %q", harnessStopReason(events[len(events)-1]))
	}
}

// Nobody watches the run, so the yes, or the page of the privacy tiers, waits a day for the person, who answers it from any
// of their devices.
func TestHarnessLimitedUseWaitsUnwatched(t *testing.T) {
	for name, idOf := range map[string]func(runId Id) string{
		"the yes":        func(runId Id) string { return limitedUseYesId(ProviderKeyAnthropic, runId) },
		"the tiers page": func(Id) string { return ComputeDisclosureIdModelTiers },
	} {
		router := newHarnessScriptedRouter(t)
		acks := newHarnessTestAcks()
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Acks: acks})
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		id := idOf(agent.Run().Id())
		router.script(testHarnessLimitedUseCall(id), harnessTextCall("answered"))
		agent.Prompt(context.Background(), "go", nil)
		events := log.until(t, HarnessEventUiRequest)
		if request := events[len(events)-1].UiRequest(); request.Method != HarnessUiDisclosure || request.DisclosureId != id || !request.Unattended {
			t.Fatalf("%s, the request: %+v", name, request)
		}
		// it waits before they answered
		events = log.until(t, HarnessEventWait)
		if wait := events[len(events)-1].Wait(); wait == nil || wait.Row != "K-1" || wait.Phase != HarnessWaitPhaseStart ||
			!wait.Deadline.Equal(world.clock.Now().Add(world.harness.settings.ParkedCallTimeout)) {
			t.Fatalf("%s, the wait: %+v", name, wait)
		}
		acks.acknowledge(id, 1)
		events = log.until(t, HarnessEventAgentSettled)
		if harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
			t.Fatalf("%s, after it: %q", name, harnessStopReason(events[len(events)-1]))
		}
	}
}

// Nobody watches the run, so the page of the privacy tiers waits for the person, who accepts it on any of their devices
// (DESIGN-COMPUTE §59.4). It waits up to a day, as every disclosure does (K-1).
func TestHarnessModelPrivacyWaitsUnwatched(t *testing.T) {
	asked := func() (*harnessTestWorld, *harnessTestAcks, HarnessAgent, *harnessEventLog) {
		t.Helper()
		router := newHarnessScriptedRouter(t)
		acks := newHarnessTestAcks()
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Acks: acks})
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		router.script(testHarnessLimitedUseCall(ComputeDisclosureIdModelTiers), harnessTextCall("answered"))
		agent.Prompt(context.Background(), "go", nil)
		events := log.until(t, HarnessEventUiRequest)
		if request := events[len(events)-1].UiRequest(); request.Method != HarnessUiDisclosure || request.DisclosureId != ComputeDisclosureIdModelTiers || !request.Unattended {
			t.Fatalf("the request: %+v", request)
		}
		return world, acks, agent, log
	}
	_, acks, _, log := asked()
	acks.acknowledge(ComputeDisclosureIdModelTiers, 1)
	events := log.until(t, HarnessEventAgentSettled)
	if last := events[len(events)-1]; harnessStopReason(last) != HarnessStopEnded {
		words := ""
		last.Decode("errorMessage", &words)
		t.Fatalf("after the page was accepted: %q, %s", harnessStopReason(last), words)
	}

	world, _, agent, log := asked()
	log.until(t, HarnessEventWait)
	open := world.harness.RunWaits(agent.Run().Id()).Open
	if len(open) != 1 || open[0].Row != "K-1" || !open[0].Deadline.Equal(world.clock.Now().Add(24*time.Hour)) {
		t.Fatalf("the run waits on %+v", open)
	}
	agent.Abort()
	log.until(t, HarnessEventAgentSettled)
}

// A none model's disclosure in a run no person is attached to stops the run, its stop reason naming the disclosure,
// and nothing is raised.
func TestHarnessDisclosureUnattachedStopsNamingIt(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Acks: newHarnessTestAcks()})
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorDisclosureRequired, Reason: InferDisclosureReasonUnacknowledged,
		Model: harnessTestModel, DisclosureId: "inference:none", DisclosureVersion: 2, Message: "acknowledge first"}})
	agent.Prompt(context.Background(), "go", nil)
	events := log.until(t, HarnessEventAgentSettled)
	errorMessage := ""
	events[len(events)-1].Decode("errorMessage", &errorMessage)
	if harnessStopReason(events[len(events)-1]) != HarnessStopDisclosureRequired || !strings.Contains(errorMessage, "inference:none") {
		t.Fatalf("stop %q: %q", harnessStopReason(events[len(events)-1]), errorMessage)
	}
	for _, event := range events {
		if event.Type == HarnessEventUiRequest {
			t.Fatal("an unattached run raised a request")
		}
	}
}
