//go:build !ios_extension && !sidecar_http && !js

// Drive a real Harness through a provider refusal. Only the router and
// clock are synthetic. Choices arrive through the same UI as an attached app.
package sidecar

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The UI and event sink of a test run about to reach its limit.
type testPlanLimitRun struct {
	t      *testing.T
	router *harnessScriptedRouter
	world  *harnessTestWorld
	agent  HarnessAgent
	log    *harnessEventLog
}

// Hold the run's next call until a choice or its standing wait releases it.
func newTestPlanLimitRun(t *testing.T, attached, wait bool) *testPlanLimitRun {
	t.Helper()
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh)
	entry.Remote.InputNanoUsdPerMillion = 1000000000
	entry.Remote.CachedInputNanoUsdPerMillion = 1
	entry.Remote.OutputNanoUsdPerMillion = 3000000000
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil)
	if attached {
		t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	}
	log := harnessCollect(t, agent)
	failure := (&PlanLimit{Plan: PlanIdGrok, ResetAtMs: world.clock.Now().Add(time.Minute).UnixMilli(), Wait: wait}).failure()
	failure.Model = "grok-plain-off"
	router.script(&harnessScriptedCall{refuse: failure}, harnessTextCall("resumed"))
	agent.Prompt(t.Context(), "go", nil)
	return &testPlanLimitRun{t: t, router: router, world: world, agent: agent, log: log}
}

// The next question shown by the run.
func (self *testPlanLimitRun) ask() *HarnessUiRequest {
	self.t.Helper()
	for _, event := range self.log.until(self.t, HarnessEventUiRequest) {
		if request := event.UiRequest(); request != nil {
			return request
		}
	}
	self.t.Fatal("no limit request")
	return nil
}

// Return one exact option through the person's attached view.
func (self *testPlanLimitRun) choose(request *HarnessUiRequest, value string) {
	self.t.Helper()
	if err := self.world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &value}); err != nil {
		self.t.Fatal(err)
	}
}

// The event names only the plan, its reset and choices, with no implicit retry.
func TestPlanLimitStopsAndAsks(t *testing.T) {
	run := newTestPlanLimitRun(t, true, false)
	events := run.log.until(t, HarnessEventPlanLimit)
	event := events[len(events)-1]
	var plan string
	var reset int64
	event.Decode("plan", &plan)
	event.Decode("resetAtMs", &reset)
	question := run.ask()
	options := []string{}
	event.Decode("options", &options)
	// this device runs no model of its own, so it offers none
	if want := []string{PlanLimitWait, PlanLimitPaid}; plan != PlanIdGrok || reset <= 0 || !slices.Equal(question.Options, want) || !slices.Equal(options, want) {
		t.Fatalf("limit options: %+v, and %q in the event", question, options)
	}
	if question.Purpose != HarnessUiPurposePlanLimit || question.Facts == nil || question.Facts.Plan != plan || question.Facts.ResetAtMs != reset {
		t.Fatalf("the question's facts: %+v", question)
	}
	run.choose(question, PlanLimitWait)
	run.wait()
}

// The person is offered only what this device can go on with: a local model that fits it, and a paid one that is priced.
// A choice it could not carry out ended the run, and nothing said why.
func TestPlanLimitOffersOnlyWhatTheDeviceHas(t *testing.T) {
	paid := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	gone := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	gone.Unavailable = "model_refused"
	catalogOf := func(memoryGib int64, entry *InferCatalogEntry) *InferCatalog {
		catalog, err := testInferLocalCatalog(t, testInferManifest(), testInferDevice("darwin/arm64", InferDeviceClassDesktop, memoryGib, true, InferAcceleratorGpu)).Join([]*InferCatalogEntry{entry})
		if err != nil {
			t.Fatal(err)
		}
		return catalog
	}
	router := newHarnessScriptedRouter(t)
	router.catalog = catalogOf(64, paid)
	agent := newHarnessTestWorld(t, router, nil, nil).agent(t, &HarnessAgentSpec{Model: "engy-glm-5.2-high"}).(*harnessAgent)
	for _, test := range []struct {
		name      string
		memoryGib int64
		entry     *InferCatalogEntry
		want      []string
	}{
		{name: "both", memoryGib: 64, entry: paid, want: []string{PlanLimitWait, PlanLimitLocal, PlanLimitPaid}},
		{name: "a device too small", memoryGib: 4, entry: paid, want: []string{PlanLimitWait, PlanLimitPaid}},
		{name: "no paid model", memoryGib: 64, entry: gone, want: []string{PlanLimitWait, PlanLimitLocal}},
		{name: "neither", memoryGib: 4, entry: gone, want: []string{PlanLimitWait}},
	} {
		router.stateLock.Lock()
		router.catalog = catalogOf(test.memoryGib, test.entry)
		router.stateLock.Unlock()
		if options := agent.planLimitOptions(t.Context()); !slices.Equal(options, test.want) {
			t.Errorf("%s: the limit offers %q, want %q", test.name, options, test.want)
		}
		listing := InferModelsListingOf(catalogOf(test.memoryGib, test.entry), nil, nil, nil)
		if choices := listing.PlanLimitChoices(); !slices.Equal(choices, test.want) {
			t.Errorf("%s: an app's listing offers %q, want %q", test.name, choices, test.want)
		}
	}
}

// A dismissed choice neither charges nor sends another request.
func TestPlanLimitNothingCalledOrChargedBeforeChoice(t *testing.T) {
	run := newTestPlanLimitRun(t, true, false)
	question := run.ask()
	if err := run.world.harness.UiBroker().Respond(&HarnessUiResponse{Id: question.Id, Cancelled: true}); err != nil {
		t.Fatal(err)
	}
	events := run.log.until(t, HarnessEventAgentSettled)
	if len(run.router.made()) != 1 || harnessStopReason(events[len(events)-1]) != string(InferErrorPlanLimit) {
		t.Fatal("the dismissed limit sent a call")
	}
}

// A paid alternative shows input and output prices, with the next request
// still checked by the ordinary admission path.
func TestPlanLimitPaidShowsPriceAndChecksBudget(t *testing.T) {
	run := newTestPlanLimitRun(t, true, false)
	run.choose(run.ask(), PlanLimitPaid)
	priced := run.ask()
	if len(priced.Options) != 1 || !strings.Contains(priced.Options[0], "$1.00") || !strings.Contains(priced.Options[0], "<$0.01 cached") || !strings.Contains(priced.Options[0], "$3.00") || len(run.router.made()) != 1 {
		t.Fatalf("paid choices: %+v", priced)
	}
	if priced.Purpose != HarnessUiPurposePaidModel || priced.Facts == nil || len(priced.Facts.Prices) != 1 {
		t.Fatalf("the paid question's facts: %+v", priced)
	}
	if price := priced.Facts.Prices[0]; price.Option != priced.Options[0] || price.Model == "" ||
		price.InputNanoUsdPerMillion != 1_000_000_000 || price.OutputNanoUsdPerMillion != 3_000_000_000 || price.CachedInputNanoUsdPerMillion <= 0 {
		t.Fatalf("the paid model's price: %+v", price)
	}
	run.router.check = func(request *InferRequest) error {
		return newInferError(InferErrorModelRefused, "refused by the budget gate")
	}
	run.choose(priced, priced.Options[0])
	events := run.log.until(t, HarnessEventAgentSettled)
	if len(run.router.made()) != 1 {
		t.Fatal("a refused priced choice sent a request")
	}
	var message string
	events[len(events)-1].Decode("errorMessage", &message)
	if !strings.Contains(message, "reached its limit") || !strings.Contains(message, "refused by the budget gate") {
		t.Fatalf("the run ended with %q, which does not say why the picked model was refused", message)
	}
}

// Advance the fake clock only after the wait begins.
func (self *testPlanLimitRun) wait() {
	self.t.Helper()
	if err := self.world.clock.AwaitTimers(self.t.Context(), 1); err != nil {
		self.t.Fatal(err)
	}
	if len(self.router.made()) != 1 {
		self.t.Fatal("early retry")
	}
	self.world.clock.Advance(time.Minute)
	events := self.log.until(self.t, HarnessEventAgentSettled)
	if len(self.router.made()) != 2 || harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
		self.t.Fatal("standing wait did not resume")
	}
}

// A standing answer can only wait for the exact model.
func TestPlanLimitStandingWait(t *testing.T) {
	run := newTestPlanLimitRun(t, true, true)
	run.log.until(t, HarnessEventPlanLimit)
	run.wait()
	if run.router.made()[1].Model != run.router.made()[0].Model {
		t.Fatal("model changed")
	}
}

// An unattended prompt settles with a visible waiting reason.
func TestPlanLimitUnattachedStopsAndTells(t *testing.T) {
	run := newTestPlanLimitRun(t, false, true)
	events := run.log.until(t, HarnessEventAgentSettled)
	native := run.agent.(*harnessAgent)
	member, _, _ := native.workEntryAgent().workActivity.member(native.id, run.world.clock.Now())
	if harnessStopReason(events[len(events)-1]) != string(InferErrorPlanLimit) || member.Busy != AgentStateWaiting || !strings.Contains(member.Activity, "grok") || len(run.router.made()) != 1 {
		t.Fatalf("unattended limit: %+v", member)
	}
}
