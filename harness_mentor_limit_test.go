//go:build !ios_extension && !sidecar_http && !js

// A plan's limit that a mentor's consult meets.
package sidecar

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A store that knows when a login's limit is over, for the failure of a call.
func testPlanLimitStore() *PlanStore {
	return &PlanStore{limitOvers: map[Id]chan struct{}{}}
}

// A worker whose mentor's plan is spent keeps working: the views read the reset time and the choices once, the refused
// consult is not one of the run's, and the paid model the person picks answers the later ones.
func TestHarnessMentorPlanLimitAsksBesideWorker(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh),
		testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "standin", ComputeLabelA1, InferEffortHigh),
		testInferRemoteEntry("engy", "open", ComputeLabelNone, InferEffortHigh))
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
	defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
	reset := world.clock.Now().Add(time.Hour).UnixMilli()
	refused := func() *harnessScriptedCall {
		return &harnessScriptedCall{refuse: (&PlanLimit{Plan: PlanIdChatGpt, ResetAtMs: reset, RetryAtMs: reset}).failure(testPlanLimitStore(), Id{})}
	}
	// each question is its own, or the loop guard consults the mentor too
	consult := func(id string) *harnessScriptedCall {
		return harnessToolsCall([3]string{id, "mentor_ask", `{"question":"Is day ` + id + ` wrong?"}`})
	}
	held := consult("3")
	held.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(held.release) })
	defer release()
	router.script(consult("1"), refused(), consult("2"), refused(), held, harnessTextCall("Look at Tuesday."), harnessTextCall("Finished."), harnessTextCall("PASS"))
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Plan the week.", nil); err != nil {
		t.Fatal(err)
	}
	var events []*HarnessEvent
	next := func() *HarnessUiRequest {
		t.Helper()
		events = append(events, log.until(t, HarnessEventUiRequest)...)
		return events[len(events)-1].UiRequest()
	}
	answer := func(request *HarnessUiRequest, value string) {
		t.Helper()
		if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &value}); err != nil {
			t.Fatal(err)
		}
	}
	question := next()
	// this device runs no local model
	if !slices.Equal(question.Options, []string{PlanLimitWait, PlanLimitPaidMentor}) || !strings.Contains(question.Message, "resets at") {
		t.Fatalf("the mentor's limit asked %+v", question)
	}
	// the worker's third turn runs while the question is open
	for len(router.made()) < 5 {
		select {
		case <-router.called:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
	}
	ask := func() *harnessMentorAsk {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		return agent.mentor.ask
	}()
	answer(question, PlanLimitPaidMentor)
	paid := next()
	if len(paid.Options) != 1 || !strings.HasPrefix(paid.Options[0], "engy-standin-high · Not private · ") {
		t.Fatalf("the paid mentors were %q", paid.Options)
	}
	answer(paid, paid.Options[0])
	<-ask.done
	release()
	events = append(events, log.until(t, HarnessEventAgentSettled)...)
	if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopEnded {
		t.Fatalf("stop %q", stop)
	}
	limits, stood := 0, ""
	for _, event := range events {
		if event.Type != HarnessEventPlanLimit {
			continue
		}
		if event.Decode("standIn", &stood) {
			continue
		}
		limits++
		var mentor bool
		var at int64
		if !event.Decode("mentor", &mentor) || !mentor || !event.Decode("resetAtMs", &at) || at != reset {
			t.Errorf("the limit's event reads %+v", event)
		}
	}
	models := []string{}
	for _, request := range router.made() {
		models = append(models, request.Model)
	}
	worker, mentor, standIn := "engy-glm-5.2-high", "engy-mentor-high", "engy-standin-high"
	if limits != 1 || stood != standIn || !slices.Equal(models, []string{worker, mentor, worker, mentor, worker, standIn, worker, standIn}) {
		t.Errorf("%d limits were told, then the stand-in %q, and the calls went to %q", limits, stood, models)
	}
	if agent.mentor.consults != 2 {
		t.Errorf("the run counts %d consults, want the two that were read", agent.mentor.consults)
	}
}

// A limited mentor offers only what can stand in for it: not the worker's own model, nor a paid one of another label or
// tier that the person's pairing does not let read the run. Where only waiting is left, nothing is asked.
func TestHarnessMentorPlanLimitOffersStandIns(t *testing.T) {
	const local = "local-gemma-4-26b-a4b-off"
	mentor := testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh)
	paid := testInferRemoteEntry("engy", "standin", ComputeLabelA1, InferEffortHigh)
	worker := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	open := testInferRemoteEntry("engy", "open", ComputeLabelNone, InferEffortHigh)
	// the policy lists the worker and its mentor alone, so paid has their label under a lower tier
	policy := &ComputePolicy{Providers: []*ComputePolicyProvider{{Id: "engy", Label: ComputeLabelA1, Models: []*ComputePolicyModel{
		{Model: "glm-5.2", ProviderModelId: "glm-5.2"}, {Model: "mentor", ProviderModelId: "mentor"}}}}}
	listed := func(entry *InferCatalogEntry) *InferCatalogEntry {
		under := *entry
		under.HarnessStrength = HarnessStrengthStrong
		under.policyModel = &inferCatalogPolicyModel{policy: policy, provider: entry.Provider, model: entry.Model, kind: entry.Kind, label: entry.Label,
			defaultEffort: entry.DefaultEffort, providerEffort: entry.DefaultEffort, providerModelId: entry.Remote.ProviderModelId,
			harnessStrength: under.HarnessStrength}
		return &under
	}
	for _, test := range []struct {
		name         string
		model        string
		memoryGib    int64
		entries      []*InferCatalogEntry
		acknowledged bool
		want         []string
	}{
		{name: "all", model: "engy-glm-5.2-high", memoryGib: 64, entries: []*InferCatalogEntry{worker, mentor, paid},
			want: []string{PlanLimitWait, PlanLimitLocalMentor, PlanLimitPaidMentor}},
		{name: "the worker is the device's model", model: local, memoryGib: 64, entries: []*InferCatalogEntry{mentor, paid}, acknowledged: true,
			want: []string{PlanLimitWait, PlanLimitPaidMentor}},
		{name: "a device too small", model: "engy-glm-5.2-high", memoryGib: 4, entries: []*InferCatalogEntry{worker, mentor, paid},
			want: []string{PlanLimitWait, PlanLimitPaidMentor}},
		{name: "a paid model of another label", model: "engy-glm-5.2-high", memoryGib: 64, entries: []*InferCatalogEntry{worker, mentor, open},
			want: []string{PlanLimitWait, PlanLimitLocalMentor}},
		{name: "a paid model of another tier", model: "engy-glm-5.2-high", memoryGib: 64, entries: []*InferCatalogEntry{listed(worker), listed(mentor), paid},
			want: []string{PlanLimitWait, PlanLimitLocalMentor}},
		{name: "a paid model of another tier under an acknowledged pairing", model: "engy-glm-5.2-high", memoryGib: 64,
			entries: []*InferCatalogEntry{listed(worker), listed(mentor), paid}, acknowledged: true,
			want: []string{PlanLimitWait, PlanLimitLocalMentor, PlanLimitPaidMentor}},
		{name: "waiting alone", model: local, memoryGib: 64, entries: []*InferCatalogEntry{mentor}, acknowledged: true,
			want: []string{PlanLimitWait}},
	} {
		catalog, err := testInferLocalCatalog(t, testInferManifest(), testInferDevice("darwin/arm64", InferDeviceClassDesktop, test.memoryGib, true, InferAcceleratorGpu)).Join(test.entries)
		if err != nil {
			t.Fatal(err)
		}
		for _, given := range test.entries {
			// a catalog takes no tier from an entry that differs from its signed selection
			if kept, err := catalog.Resolve(given.Name(given.DefaultEffort), ""); err != nil || kept.Entry.modelTier() != given.modelTier() ||
				(kept.Entry.modelTier() == ModelTierLight) != (given.policyModel != nil) {
				t.Fatalf("%s: the catalog doesn't hold %s under its tier: %+v, %v", test.name, given.Model, kept, err)
			}
		}
		router := newHarnessScriptedRouter(t)
		router.catalog = catalog
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, &HarnessAgentSpec{Model: test.model, Mentor: "engy-mentor-high", MentorLabelAcknowledged: test.acknowledged}).(*harnessAgent)
		detach := world.harness.UiBroker().AttachPerson(agent.Run().Id())
		events := make(chan *HarnessEvent, 16)
		stop := agent.Subscribe(func(event *HarnessEvent) {
			if event.Type == HarnessEventPlanLimit || event.Type == HarnessEventUiRequest {
				events <- event
			}
		})
		reset := world.clock.Now().Add(time.Hour).UnixMilli()
		agent.mentorLimited((&PlanLimit{Plan: PlanIdChatGpt, ResetAtMs: reset, RetryAtMs: reset}).failure(testPlanLimitStore(), Id{}), false)
		options := []string{}
		if event := <-events; event.Type != HarnessEventPlanLimit || !event.Decode("options", &options) || !slices.Equal(options, test.want) {
			t.Errorf("%s: the limit's event offers %q, want %q", test.name, options, test.want)
		}
		agent.stateLock.Lock()
		asks := agent.mentor.ask != nil
		agent.stateLock.Unlock()
		if asks != (1 < len(test.want)) {
			t.Errorf("%s: the person is asked: %t", test.name, asks)
		}
		if asks {
			if question := (<-events).UiRequest(); question == nil || !slices.Equal(question.Options, test.want) {
				t.Errorf("%s: the person is asked %+v, want %q", test.name, question, test.want)
			}
		}
		agent.endMentorAsk()
		stop()
		detach()
	}
}

// Picking a stand-in accepts no label the person was not asked about. Once the worker moves to a model of another label, a
// paid stand-in reads the run only under the pairing's own acknowledgment, while a local one needs none. A restart changes
// neither, and a run whose pair no longer matches still reopens.
func TestHarnessMentorStandInAcceptsNoOtherLabel(t *testing.T) {
	const worker, mentor, paid, open, local = "engy-glm-5.2-high", "engy-mentor-high", "engy-standin-high", "engy-open-high", "local-gemma-4-26b-a4b-off"
	for _, test := range []struct {
		name         string
		option       string
		standIn      string
		moveTo       string
		acknowledged bool
		consulted    string
	}{
		{name: "a paid stand-in", option: PlanLimitPaidMentor, standIn: paid, consulted: paid},
		{name: "a paid stand-in, the worker moved to another label", option: PlanLimitPaidMentor, standIn: paid, moveTo: open},
		{name: "a paid stand-in, the worker moved to this device", option: PlanLimitPaidMentor, standIn: paid, moveTo: local},
		{name: "a paid stand-in under an acknowledged pairing", option: PlanLimitPaidMentor, standIn: paid, moveTo: open, acknowledged: true, consulted: paid},
		{name: "a local stand-in", option: PlanLimitLocalMentor, standIn: local, consulted: local},
		{name: "a local stand-in, the worker moved to another label", option: PlanLimitLocalMentor, standIn: local, moveTo: open, consulted: local},
		{name: "no stand-in, the worker moved to another label", moveTo: open},
	} {
		catalog, err := testInferLocalCatalog(t, testInferManifest(), testInferDevice("darwin/arm64", InferDeviceClassDesktop, 64, true, InferAcceleratorGpu)).Join([]*InferCatalogEntry{
			testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh),
			testInferRemoteEntry("engy", "standin", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "open", ComputeLabelNone, InferEffortHigh)})
		if err != nil {
			t.Fatal(err)
		}
		router := newHarnessScriptedRouter(t)
		router.catalog = catalog
		store := newTestAgentsStore()
		openRuns := &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
		agent := world.agent(t, &HarnessAgentSpec{Model: worker, Mentor: mentor, MentorLabelAcknowledged: test.acknowledged}).(*harnessAgent)
		if test.option != "" {
			detach := world.harness.UiBroker().AttachPerson(agent.Run().Id())
			questions := make(chan *HarnessUiRequest, 4)
			stop := agent.Subscribe(func(event *HarnessEvent) {
				if event.Type == HarnessEventUiRequest {
					questions <- event.UiRequest()
				}
			})
			answer := func(prefix string) {
				t.Helper()
				question := <-questions
				i := slices.IndexFunc(question.Options, func(option string) bool { return strings.HasPrefix(option, prefix) })
				if i < 0 {
					t.Fatalf("%s: %q is not among %q", test.name, prefix, question.Options)
				}
				if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: question.Id, Value: &question.Options[i]}); err != nil {
					t.Fatal(err)
				}
			}
			reset := world.clock.Now().Add(time.Hour).UnixMilli()
			agent.mentorLimited((&PlanLimit{Plan: PlanIdChatGpt, ResetAtMs: reset, RetryAtMs: reset}).failure(testPlanLimitStore(), Id{}), false)
			agent.stateLock.Lock()
			ask := agent.mentor.ask
			agent.stateLock.Unlock()
			answer(test.option)
			if test.option == PlanLimitPaidMentor {
				answer(test.standIn + " · ")
			}
			<-ask.done
			stop()
			detach()
		}
		if test.moveTo != "" {
			if err := agent.SetModel(test.moveTo); err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
		}
		// the worker asks its mentor, then delivers, which consults the mentor again
		consult := func(when string, agent *harnessAgent) {
			t.Helper()
			before := len(router.made())
			calls := []*harnessScriptedCall{harnessToolsCall([3]string{when, "mentor_ask", `{"question":"Is the day right ` + when + `?"}`})}
			if test.consulted != "" {
				calls = append(calls, harnessTextCall("Look at Tuesday."), harnessTextCall("Finished."), harnessTextCall("PASS"))
			} else {
				calls = append(calls, harnessTextCall("Finished."))
			}
			router.script(calls...)
			if err := agent.Prompt(t.Context(), "Plan the week "+when+".", nil); err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			// a consult past the script would wait for an answer that never comes
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if err := agent.WaitForIdle(ctx); err != nil {
				models := []string{}
				for _, request := range router.made()[before:] {
					models = append(models, request.Model)
				}
				t.Fatalf("%s, %s the restart: %v after calls to %q", test.name, when, err, models)
			}
			current := worker
			if test.moveTo != "" {
				current = test.moveTo
			}
			want := []string{current, current}
			if test.consulted != "" {
				want = []string{current, test.consulted, current, test.consulted}
			}
			models, refused := []string{}, false
			for _, request := range router.made()[before:] {
				models = append(models, request.Model)
				refused = refused || strings.Contains(request.Messages[len(request.Messages)-1].Text(), "the mentor pairing no longer matches the selected model")
			}
			if !slices.Equal(models, want) || refused != (test.consulted == "") {
				t.Errorf("%s, %s the restart: the calls went to %q, want %q, and the worker read a refusal: %t", test.name, when, models, want, refused)
			}
		}
		consult("before", agent)
		world.harness.Close()
		held, err := openRuns.List()
		if err != nil || len(held) != 1 || held[0].Mentor != mentor || held[0].MentorStandIn != test.standIn || held[0].MentorLabelAcknowledged != test.acknowledged {
			t.Errorf("%s: the open run holds %+v, %v", test.name, held, err)
		}
		restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
			Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
			WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
		if err != nil {
			t.Fatal(err)
		}
		restarted.reviewSettings = harnessTestSingleWorkerSettings
		t.Cleanup(restarted.Close)
		reopened, err := restarted.Reopen(t.Context())
		if err != nil || len(reopened) != 1 {
			t.Fatalf("%s: reopened %d: %v", test.name, len(reopened), err)
		}
		consult("after", reopened[0].(*harnessAgent))
	}
}

// Without a person to ask, or under a standing wait, the limit is told and nothing is asked.
func TestHarnessMentorPlanLimitUnattended(t *testing.T) {
	for _, attached := range []bool{false, true} {
		router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
		world := newHarnessTestWorld(t, router, nil, nil)
		agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
		if attached {
			defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
		}
		reset := world.clock.Now().Add(time.Hour).UnixMilli()
		failure := (&PlanLimit{Plan: PlanIdGrok, ResetAtMs: reset, RetryAtMs: reset, Wait: attached}).failure(testPlanLimitStore(), Id{})
		router.script(harnessTextCall("Finished."), &harnessScriptedCall{refuse: failure})
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "Plan the week.", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		told := 0
		for _, event := range events {
			switch event.Type {
			case HarnessEventPlanLimit:
				told++
			case HarnessEventUiRequest:
				t.Errorf("attached %v: the limit asked %+v", attached, event.UiRequest())
			}
		}
		if stop := harnessStopReason(events[len(events)-1]); told != 1 || stop != HarnessStopEnded {
			t.Errorf("attached %v: told %d times, stop %q", attached, told, stop)
		}
	}
}
