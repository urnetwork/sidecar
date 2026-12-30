//go:build !ios_extension && !sidecar_http && !js

// A run on one of the person's provider keys in a real Harness, whose router and clock alone are synthetic: what it asks
// where the key stops, which child may use a key, what goes back to the provider, and what an agent may learn
// (DESIGN-THIRD-PASS §56.5, §56.7, §56.8, §56.12; OWN-5, OWN-6, OWN-8, OWN-9).

package sidecar

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

// The rows of an Anthropic key, one model priced and one not, and a model of the compute balance.
func testProviderKeyHarnessEntries() []*InferCatalogEntry {
	key := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey",
		testProviderKeyModel("claude-opus-5-5", testProviderKeyTwoPrices()), testProviderKeyModel("claude-haiku-5-5", nil))
	paid := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh)
	paid.Remote.InputNanoUsdPerMillion, paid.Remote.CachedInputNanoUsdPerMillion, paid.Remote.OutputNanoUsdPerMillion = 1_000_000_000, 1, 3_000_000_000
	return append(key.catalogEntries(DefaultProviderKeySettings(), DefaultInferSettings()), paid)
}

// A key that stops, at a limit, with its account empty or as a wrong one, asks its person and nobody else, with the
// reason, the time and the provider's words. Going on calls the same model, a paid one is taken only from a list with
// prices, and nothing is called before they answer. Where nobody is at the run it ends.
func TestProviderKeyStopAsks(t *testing.T) {
	limit := &InferError{Code: InferErrorKeyLimit, Reason: InferKeyLimitReasonLimit, Model: testProviderKeyOpus, Message: "your limit is reached", RetryAtMs: 9}
	wrong := &InferError{Code: InferErrorKeyRefused, Model: testProviderKeyOpus, Message: "the provider doesn't take it", ProviderText: NewProviderWords("no such key")}
	for name, test := range map[string]struct {
		detached bool
		choice   string
		model    string
		// why the key stops, nil for an account with nothing left
		failure *InferError
	}{
		"go on": {choice: HarnessFailureRetry, model: testProviderKeyOpus}, "a paid model": {choice: PlanLimitPaid, model: harnessTestModel},
		"dismissed": {}, "nobody is there": {detached: true},
		"go on at the limit": {choice: HarnessFailureRetry, model: testProviderKeyOpus, failure: limit}, "dismissed at the limit": {failure: limit}, "nobody is there at the limit": {detached: true, failure: limit},
		"go on with another key": {choice: HarnessFailureRetry, model: testProviderKeyOpus, failure: wrong}, "a wrong key, a paid model": {choice: PlanLimitPaid, model: harnessTestModel, failure: wrong},
		"a wrong key, dismissed": {failure: wrong}, "a wrong key, nobody is there": {detached: true, failure: wrong},
	} {
		t.Log(name)
		func() {
			router := newHarnessScriptedRouter(t, testProviderKeyHarnessEntries()...)
			world := newHarnessTestWorld(t, router, nil, nil)
			agent := world.agent(t, &HarnessAgentSpec{Model: testProviderKeyOpus})
			if !test.detached {
				t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
			}
			run := &testPlanLimitRun{t: t, router: router, world: world, agent: agent, log: harnessCollect(t, agent)}
			failure := test.failure
			if failure == nil {
				failure = &InferError{Code: InferErrorKeyLimit, Reason: InferKeyLimitReasonProvider, Model: testProviderKeyOpus, Message: "no money left", RetryAtMs: 7, ProviderText: NewProviderWords("top up")}
			}
			router.script(&harnessScriptedCall{refuse: failure}, harnessTextCall("resumed"))
			agent.Prompt(t.Context(), "go", nil)
			if !test.detached {
				question := run.ask()
				if question.Purpose != HarnessUiPurposeProviderKey || !slices.Equal(question.Options, []string{HarnessFailureRetry, HarnessFailureLocal, PlanLimitPaid}) {
					t.Fatalf("it asks %+v", question)
				}
				facts := question.Facts
				if facts == nil || facts.Code != failure.Code || facts.Reason != failure.Reason || facts.ResetAtMs != failure.RetryAtMs || facts.ProviderText != failure.ProviderText || facts.Model != testProviderKeyOpus {
					t.Errorf("with the facts %+v", facts)
				}
				if len(router.made()) != 1 {
					t.Errorf("a model was called before the person answered")
				}
				if test.choice == "" {
					if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: question.Id, Cancelled: true}); err != nil {
						t.Fatal(err)
					}
				} else {
					run.choose(question, test.choice)
				}
			}
			if test.choice == PlanLimitPaid {
				priced := run.ask()
				if priced.Purpose != HarnessUiPurposePaidModel || len(priced.Options) != 1 || !strings.Contains(priced.Options[0], "engy-glm-5.2") || !strings.Contains(priced.Options[0], "$1.00") {
					t.Fatalf("the paid models %+v", priced)
				}
				if len(router.made()) != 1 {
					t.Errorf("a model was called before the price was seen")
				}
				run.choose(priced, priced.Options[0])
			}
			events := run.log.until(t, HarnessEventAgentSettled)
			made := router.made()
			if test.model == "" {
				if len(made) != 1 || harnessStopReason(events[len(events)-1]) != HarnessStopError {
					t.Errorf("it called %d times and stopped with %s", len(made), harnessStopReason(events[len(events)-1]))
				}
				return
			}
			if len(made) != 2 || made[1].Model != test.model || harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
				t.Errorf("it called %d times, last %s", len(made), made[len(made)-1].Model)
			}
		}()
	}
}

// An agent starts a child on the key its own run is on, on the same model alone. From another model it starts none, a
// price never moves it to a key, and a person's pick for a child counts.
func TestProviderKeyChildren(t *testing.T) {
	router := newHarnessScriptedRouter(t, testProviderKeyHarnessEntries()...)
	world := newHarnessLaunchTestWorld(t, router, nil)
	onKey := world.agent(t, &HarnessAgentSpec{Name: "on-key", Model: testProviderKeyOpus})
	onBalance := world.agent(t, &HarnessAgentSpec{Name: "on-balance"})
	for name, test := range map[string]struct {
		parent HarnessAgent
		model  string
		starts bool
	}{
		"the same model": {parent: onKey, model: testProviderKeyOpus, starts: true}, "at another effort": {parent: onKey, model: "anthropickey-claude-opus-5-5-low", starts: true},
		"another of the key's models": {parent: onKey, model: "anthropickey-claude-haiku-5-5-high", starts: false}, "from the balance": {parent: onBalance, model: testProviderKeyOpus, starts: false},
	} {
		router.script(harnessTextCall("done"), harnessTextCall("heard"))
		child, err := world.harness.Launch(t.Context(), test.parent.Id(), &HarnessLaunchSpec{Model: test.model, Instructions: "look"})
		if (err == nil) != test.starts || err != nil && !errors.Is(err, ErrProgramPlanChoice) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			harnessAwaitFamily(t, child, test.parent)
		}
	}
	child := &harnessAgent{harness: world.harness, parent: onBalance.(*harnessAgent), spec: &HarnessAgentSpec{}, run: onBalance.(*harnessAgent).run, lifeCtx: t.Context()}
	if err := child.setModel(testProviderKeyOpus, HarnessModelChangedByPrice); !errors.Is(err, ErrProgramPlanChoice) {
		t.Errorf("a price moved a child to a key: %v", err)
	}
	if err := child.SetModel(testProviderKeyOpus); err != nil || child.pendingModel != testProviderKeyOpus {
		t.Errorf("a person's pick for a child: %v", err)
	}
	for _, test := range []struct {
		allow []string
		want  bool
	}{
		{allow: nil, want: false}, {allow: []string{}, want: false}, {allow: []string{"*"}, want: false}, {allow: []string{"a*"}, want: false}, {allow: []string{"engy-*"}, want: false}, {allow: []string{"anthropickey-*"}, want: true},
		{allow: []string{"engy-*", testProviderKeyOpus}, want: true}, {allow: []string{"anthropickey-claude-haiku-*"}, want: false},
	} {
		if providerKeyModelListed(test.allow, testProviderKeyOpus) != test.want {
			t.Errorf("allow %q lists the key's model: %t", test.allow, !test.want)
		}
	}
}

// Changing to a key's model shows what its provider asks to write the context, or that nobody knows it, and never happens
// for a price.
func TestProviderKeyNeverForItsPrice(t *testing.T) {
	router := newHarnessScriptedRouter(t, testProviderKeyHarnessEntries()...)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil)
	router.script(harnessTextCall("read"))
	harnessPromptIdle(t, agent, strings.Repeat("The context grows with this sentence. ", 2000))
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	priced, err := agent.ModelSwitchCost(t.Context(), testProviderKeyOpus)
	if err != nil || priced.WriteNanoUsd != harnessTokensNanoUsd(priced.ContextTokens, 5_000_000_000) || priced.WriteNanoUsd == 0 {
		t.Errorf("the priced one: %+v, %v", priced, err)
	}
	unpriced, err := agent.ModelSwitchCost(t.Context(), "anthropickey-claude-haiku-5-5-high")
	if err != nil || !strings.Contains(unpriced.Text(), "its price is unknown") || strings.Contains(unpriced.Text(), "no charge") {
		t.Errorf("the unpriced one: %v, %v", unpriced, err)
	}
	if _, changed, err := agent.ChangeModelForPrice(t.Context(), "anthropickey-claude-haiku-5-5-high", math.MaxInt64); changed || err != nil {
		t.Errorf("an unknown price changed the model: %v", err)
	}
}

// What a key's model thought is kept beside its answer and goes back to the same key with the next call, sealed and
// never as text. Another model never gets it.
func TestProviderKeyReasoningGoesBack(t *testing.T) {
	router := newHarnessScriptedRouter(t, testProviderKeyHarnessEntries()...)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Model: testProviderKeyOpus})
	thought := json.RawMessage(`{"kind":"block","value":{"type":"thinking","signature":"opaque-signature"}}`)
	first := harnessTextCall("one")
	first.events[2].Usage.planReasoning = &planReasoning{Provider: "anthropickey", Items: [][]byte{thought}}
	router.script(first, harnessTextCall("two"))
	for _, prompt := range []string{"begin", "go on"} {
		harnessPromptIdle(t, agent, prompt)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	made := router.made()
	index := -1
	if len(made) == 2 {
		index = slices.IndexFunc(made[1].Messages, func(message *InferMessage) bool { return message.Role == InferRoleAssistant })
	}
	if index < 0 {
		t.Fatalf("%d calls, the second without the first's answer", len(made))
	}
	answer := made[1].Messages[index]
	if answer.planReasoning == nil || answer.planReasoning.Provider != "anthropickey" || len(answer.planReasoning.Items) != 1 || string(answer.planReasoning.Items[0]) != string(thought) {
		t.Errorf("the thought that goes back: %+v", answer.planReasoning)
	}
	if public, err := json.Marshal(made[1]); err != nil || strings.Contains(string(public), "opaque-signature") {
		t.Errorf("the thought stands in the request's public form: %v", err)
	}
	other := testProviderKeyCall(ProviderKeyOpenAi, InferEffortHigh, made[1])
	if body, err := other.body(DefaultProviderKeySettings()); err != nil || strings.Contains(string(body), "opaque-signature") {
		t.Errorf("another provider's body has it: %v", err)
	}
}

// A list for an agent says of a key's model that it exists, and at most that it can't be used now: not whose key, not
// its price, its limit or why it stopped. Its own tool offers the model only where the agent may start a child on it.
func TestProviderKeyHiddenFromAgents(t *testing.T) {
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream))
	world.spend(t, 20_000_000_000)
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	listing := InferModelsListingOf(catalog, nil, nil, nil)
	rows := []*InferPickerRow{}
	for _, entry := range listing.Entries {
		if entry.Kind == InferCatalogKindKey {
			rows = append(rows, &InferPickerRow{Name: entry.Name, Group: inferPickerKeysGroup, Worker: entry, Privacy: "models.acme-hosting.example.com sees it", Price: "On your Anthropic key · $4", Disabled: entry.Unavailable})
		}
	}
	if len(rows) != 3 {
		t.Fatalf("%d rows of keys", len(rows))
	}
	listing.Picker = &InferPicker{Rows: rows}
	person, err := json.Marshal(listing)
	if err != nil {
		t.Fatal(err)
	}
	listing.hideKeys()
	agent, err := json.Marshal(listing)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"your Anthropic key", "monthly limit", "acme-hosting", `"price":{`, "$4"} {
		if !strings.Contains(string(person), word) || strings.Contains(string(agent), word) {
			t.Errorf("%q: the person's list has it %t, the agent's %t", word, strings.Contains(string(person), word), strings.Contains(string(agent), word))
		}
	}
	if !strings.Contains(string(agent), testProviderKeyOpus) || !strings.Contains(string(agent), providerKeyUnavailableToAgent) {
		t.Errorf("the agent's list leaves the model out")
	}
	named := func(model string) *inferModelsListEntry {
		tool := &inferModelsListTool{router: world.router, settings: DefaultInferSettings()}
		call := NewHarnessCall(&HarnessCallArgs{Run: &HarnessRun{runId: NewId(), agentId: NewId()}, ToolName: inferModelsListToolName})
		call.agent = &harnessAgent{harness: &Harness{router: world.router}, model: model, spec: &HarnessAgentSpec{}}
		answer, _ := testInferModelsList(t, tool, harnessCallContext(t.Context(), call), "{}")
		index := slices.IndexFunc(answer.Models, func(entry *inferModelsListEntry) bool { return entry.OwnKey })
		if index < 0 {
			return nil
		}
		return answer.Models[index]
	}
	if entry := named("engy-glm-5.2-high"); entry != nil {
		t.Errorf("an agent on the balance is offered %s", entry.Name)
	}
	if entry := named(testProviderKeyQwen); entry == nil || !strings.Contains(entry.Name, testProviderKeyQwen) || entry.Free || entry.InputNanoUsdPerMillion != 0 {
		t.Errorf("an agent on the key is offered %+v", entry)
	}
}
