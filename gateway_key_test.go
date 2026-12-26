//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// Another program on a person's provider key (DESIGN-THIRD-PASS §56.10): real grants, tokens, fronts and checks. The
// providers are fakes on loopback.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// A gateway on the person's own computer, whose catalog also has a key's models.
func testProviderKeyGateway(t *testing.T) (*testGatewayRecordWorld, *ProviderKeyEntry) {
	t.Helper()
	world := newTestGatewayRecordWorld(t)
	world.caller.loopback = true
	world.caller.Store.planDevice = func() bool { return true }
	entry := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey", testProviderKeyModel("claude-opus-5-5", testProviderKeyTwoPrices()))
	entry.RepoId = NewId()
	entry.Choices.LimitNanoUsd = 20_000_000_000
	catalog := world.router.catalog.withKeyRows(entry.catalogEntries(DefaultProviderKeySettings(), DefaultInferSettings()))
	if catalog == nil {
		t.Fatal("the key's rows don't join")
	}
	world.router.catalog = catalog
	return world, entry
}

// Turns the caller's program on or off for entry's key.
func testProviderKeySwitch(t *testing.T, caller *GatewayCaller, entry *ProviderKeyEntry, on bool) {
	t.Helper()
	key := gatewayKeySwitchOf(entry)
	if !on {
		key = nil
	}
	if err := caller.Store.setKey(t.Context(), caller.Grant.Harness, entry.Slug, key); err != nil {
		t.Fatal(err)
	}
}

// A program is off until it is turned on, for one key, one program and one computer. The switch lasts over a restart and
// another key of the same provider, and ends with the key, with an address that changed under its name, and with the agent
// its grant was made for.
func TestProviderKeyGatewaySwitch(t *testing.T) {
	world, entry := testProviderKeyGateway(t)
	other, _ := testProviderKeyGateway(t)
	caller := world.caller
	if caller.allowsKey(entry) || caller.namesKey(entry.Slug) {
		t.Fatal("on before anybody turned it on")
	}
	testProviderKeySwitch(t, caller, entry, true)
	if !caller.allowsKey(entry) || !caller.namesKey(entry.Slug) || other.caller.allowsKey(entry) || caller.namesKey("openaikey") {
		t.Fatal("the switch is not this key's and this computer's alone")
	}
	reopened := world.testGatewayWorld.network.reopen(world.settings, world.testGatewayWorld.clock)
	reopened.planDevice = func() bool { return true }
	caller.Store = reopened
	replaced := *entry
	replaced.Generation += 1
	if !caller.allowsKey(entry) || !caller.allowsKey(&replaced) {
		t.Error("lost at a restart or with a new key for the same provider")
	}
	again := *entry
	again.RepoId = NewId()
	unread := *entry
	unread.Source = nil
	retyped := *entry
	retyped.TypeAgain = true
	for name, changed := range map[string]*ProviderKeyEntry{"removed and added again": &again, "a source that doesn't read": &unread, "to be typed again": &retyped} {
		if caller.allowsKey(changed) {
			t.Errorf("%s: still on", name)
		}
	}
	address := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyCustom, Label: "work", Address: "https://models.acme-hosting.example.com/v1"}, "workkey")
	address.RepoId = NewId()
	testProviderKeySwitch(t, caller, address, true)
	moved := *address
	moved.Source = &ProviderKeySource{Provider: ProviderKeyCustom, Label: "work", Address: "https://models.example-hosting.example.com/v1"}
	if !caller.allowsKey(address) || caller.allowsKey(&moved) {
		t.Error("another address under the same name is on")
	}
	for name, change := range map[string]func(caller *GatewayCaller){
		"from another machine":    func(caller *GatewayCaller) { caller.loopback = false },
		"in an enclave":           func(caller *GatewayCaller) { caller.Store.planDevice = func() bool { return false } },
		"with no token":           func(caller *GatewayCaller) { caller.Token = nil },
		"for another program":     func(caller *GatewayCaller) { grant := *caller.Grant; grant.Harness = "claude"; caller.Grant = &grant },
		"in a container's caller": func(caller *GatewayCaller) { grant := *caller.Grant; grant.Container = true; caller.Grant = &grant },
	} {
		changed := *caller
		change(&changed)
		if changed.allowsKey(entry) || changed.namesKey(entry.Slug) {
			t.Errorf("%s: on", name)
		}
		caller.Store.planDevice = func() bool { return true }
	}
	views, err := caller.Store.Views(Id{})
	if err != nil || len(views) != 1 || len(views[0].Grant.Keys) != 2 || views[0].Grant.Keys[0].RepoId != (Id{}) || views[0].Grant.Keys[0].ReaderSha256 != "" {
		t.Errorf("the list of grants: %+v, %v", views, err)
	}
	if harnesses, err := caller.Store.keyHarnesses(entry); err != nil || len(harnesses) != 1 || !harnesses[caller.Grant.Harness] {
		t.Errorf("the programs here: %v, %v", harnesses, err)
	}
	if harnesses, err := caller.Store.keyHarnesses(&again); err != nil || len(harnesses) != 1 || harnesses[caller.Grant.Harness] {
		t.Errorf("the programs here for a new key: %v, %v", harnesses, err)
	}
	testProviderKeySwitch(t, caller, entry, false)
	if caller.allowsKey(entry) || !caller.allowsKey(address) {
		t.Error("turning one key off left it on, or took the other")
	}
	if _, _, err := caller.Store.Make(t.Context(), &GatewayGrantArgs{Harness: caller.Grant.Harness, AgentLabel: caller.Grant.AgentLabel, AgentId: NewId()}); err != nil {
		t.Fatal(err)
	}
	if caller.allowsKey(address) {
		t.Error("a grant made for another agent kept the switch")
	}
}

// Only the person's act with the text that stands turns one on, and only while the key has a limit. Turning off needs
// neither, and works for a key that is gone.
func TestProviderKeyGatewayAct(t *testing.T) {
	gateway, _ := testProviderKeyGateway(t)
	_, _, desktop, _ := newTestProviderKeyWorld(t, nil)
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	grants, caller := gateway.caller.Store, gateway.caller
	warning, err := ProviderKeyGatewayWarning("your Anthropic key", HarnessModelsCodex)
	if err != nil || !strings.Contains(warning, "Codex on this computer can then spend from your Anthropic key, up to its limit.") ||
		!strings.Contains(warning, "Turning this off here stops it at once, but not a call that is already under way.") {
		t.Fatalf("the text: %q, %v", warning, err)
	}
	on := DaemonProviderKeyGatewayParams{Slug: "anthropickey", Harness: HarnessModelsCodex, On: true, Warning: warning}
	for name, test := range map[string]struct {
		change func(args *DaemonProviderKeyGatewayParams)
		want   error
	}{
		"without the text":       {change: func(args *DaemonProviderKeyGatewayParams) { args.Warning = "" }, want: ErrProviderKeyGatewayWarning},
		"with another's text":    {change: func(args *DaemonProviderKeyGatewayParams) { args.Warning += " " }, want: ErrProviderKeyGatewayWarning},
		"for an unknown program": {change: func(args *DaemonProviderKeyGatewayParams) { args.Harness = "opencode" }, want: ErrProviderKeyInvalid},
		"for a plan":             {change: func(args *DaemonProviderKeyGatewayParams) { args.Slug = PlanIdGrok }, want: ErrProviderKeyInvalid},
		"for a key that isn't":   {change: func(args *DaemonProviderKeyGatewayParams) { args.Slug = "openaikey" }, want: ErrProviderKeyNotFound},
	} {
		args := on
		test.change(&args)
		if _, err := grants.switchKey(t.Context(), desktop.keys, &args); !errors.Is(err, test.want) || caller.allowsKey(entry) {
			t.Errorf("%s: %v", name, err)
		}
	}
	limited := func(no bool) {
		if _, err := desktop.keys.SetChoices(t.Context(), "anthropickey", true, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
			choices.NoLimit, choices.LimitNanoUsd = no, 20_000_000_000
			if no {
				choices.LimitNanoUsd = 0
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	limited(true)
	if _, err := grants.switchKey(t.Context(), desktop.keys, &on); !errors.Is(err, ErrProviderKeyNoLimit) || caller.allowsKey(entry) {
		t.Errorf("without a limit: %v", err)
	}
	limited(false)
	if _, err := grants.switchKey(t.Context(), desktop.keys, &on); err != nil || !caller.allowsKey(entry) {
		t.Fatalf("turned on: %v", err)
	}
	if err := desktop.keys.Remove(t.Context(), "anthropickey", true); err != nil {
		t.Fatal(err)
	}
	if gone, err := grants.switchKey(t.Context(), desktop.keys, &DaemonProviderKeyGatewayParams{Slug: "anthropickey", Harness: HarnessModelsCodex}); err != nil || gone != nil || caller.namesKey("anthropickey") {
		t.Errorf("turned off for a key that is gone: %v", err)
	}
	if _, err := (&Sidecar{}).SetProviderKeyGateway(t.Context(), &on, SidecarActUnconfirmed); !errors.Is(err, ErrProviderKeyUnconfirmed) {
		t.Errorf("an agent's act: %v", err)
	}
}

// A call of another program meets every check a call of the person's agents does, and three of its own: the switch, asked
// again once the exit is open; a limit; and a price.
func TestProviderKeyGatewayCall(t *testing.T) {
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream))
	allowed := true
	granted := func(entry *ProviderKeyEntry) bool { return allowed && entry.Slug == "anthropickey" }
	call := func(model string) (*InferUsage, *InferError) {
		request := testProviderKeyAsk()
		request.Model, request.Binding, request.gatewayKey = model, &InferBinding{Handle: "h"}, granted
		events, err := world.router.Infer(t.Context(), request)
		if err != nil {
			return nil, inferErrorOf(err)
		}
		heard := testInferDrain(t, events)
		for _, event := range heard {
			if event.Kind == InferEventError {
				return nil, event.Error
			}
		}
		return testProviderKeyUsageOf(heard), nil
	}
	if usage, failed := call(testProviderKeyOpus); failed != nil || usage == nil || usage.ChargeNanoUsd == 0 || world.sent(testProviderKeyAnthropicHost) != 1 {
		t.Fatalf("a program that is on: %+v, %+v", usage, failed)
	}
	refused := func(what string, model string, reason string) {
		t.Helper()
		sent := world.sent(testProviderKeyAnthropicHost) + world.sent("models.acme-hosting.example.com")
		if _, failed := call(model); failed == nil || failed.Code != InferErrorModelRefused || failed.Reason != reason {
			t.Errorf("%s: %+v", what, failed)
		}
		if world.sent(testProviderKeyAnthropicHost)+world.sent("models.acme-hosting.example.com") != sent {
			t.Errorf("%s: it was sent", what)
		}
	}
	refused("no price", "anthropickey-claude-haiku-5-5-high", inferRefusedRuleKeyPriceUnknown)
	refused("another key", testProviderKeyQwen, InferRefusedRuleSource)
	world.online.opening = func() { allowed = false }
	refused("turned off while the exit opens", testProviderKeyOpus, InferRefusedRuleSource)
	world.online.opening = nil
	refused("turned off", testProviderKeyOpus, InferRefusedRuleSource)
	allowed = true
	listed := func() []string {
		ctx := context.WithValue(context.WithValue(t.Context(), planCatalogGrantKey{}, func(string) bool { return false }), providerKeyCatalogGrantKey{}, granted)
		catalog, err := world.router.Catalog(ctx)
		if err != nil {
			t.Fatal(err)
		}
		models := []string{}
		for _, entry := range catalog.Entries() {
			if entry.Kind == InferCatalogKindKey {
				models = append(models, entry.Provider+"-"+entry.Model)
			}
		}
		return models
	}
	if models := listed(); !slices.Equal(models, []string{"anthropickey-claude-opus-5-5", "anthropickey-claude-haiku-5-5"}) {
		t.Errorf("the program's list has %q", models)
	}
	world.choose(t, func(choices *ProviderKeyChoices) { choices.NoLimit, choices.LimitNanoUsd = true, 0 })
	refused("no limit", testProviderKeyOpus, inferRefusedRuleKeyNoLimit)
	if models := listed(); len(models) != 0 {
		t.Errorf("without a limit the program's list has %q", models)
	}
	allowed = false
	if models := listed(); len(models) != 0 {
		t.Errorf("turned off, the program's list has %q", models)
	}
}

// A program that is off hears the same of a key that is there and of one that isn't. One that is on sees the models, and
// neither the key's name nor its price.
func TestProviderKeyGatewayFront(t *testing.T) {
	world, entry := testProviderKeyGateway(t)
	ask := func(model string) *httptest.ResponseRecorder {
		return world.serve(gatewayResponsesFront{}, strings.ReplaceAll(testGatewayCodexBody(true), "chutes-kimi-k3-tee-high", model), nil)
	}
	there, missing := ask(testProviderKeyOpus), ask("fookey-claude-opus-5-5-high")
	if there.Code != http.StatusForbidden || there.Code != missing.Code || strings.ReplaceAll(there.Body.String(), "anthropickey", "fookey") != missing.Body.String() {
		t.Errorf("a key that is off: %d %s, one that isn't there: %d %s", there.Code, there.Body, missing.Code, missing.Body)
	}
	if len(world.router.inferred()) != 0 || len(world.modelCalls()) != 0 {
		t.Error("a refused call went on")
	}
	list := func(serve func(writer http.ResponseWriter, request *http.Request, caller *GatewayCaller)) string {
		recorder := httptest.NewRecorder()
		serve(recorder, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/models", nil), world.caller)
		return recorder.Body.String()
	}
	if models, catalog := list(world.fronts.serveModels), list(world.fronts.serveCatalog); strings.Contains(models+catalog, "anthropickey") {
		t.Error("a program that is off sees the key's models")
	}
	testProviderKeySwitch(t, world.caller, entry, true)
	models, catalog := list(world.fronts.serveModels), list(world.fronts.serveCatalog)
	if !strings.Contains(models, testProviderKeyOpus) || !strings.Contains(catalog, testProviderKeyOpus) || !strings.Contains(catalog, "key:anthropic") {
		t.Error("a program that is on doesn't see the key's models")
	}
	for _, word := range []string{"your Anthropic key", "4000000000", "\"reader\":\"Anthropic\""} {
		if strings.Contains(models+catalog, word) {
			t.Errorf("a program's list says %q", word)
		}
	}
	carry := &planReasoning{Provider: "anthropickey", Items: [][]byte{[]byte(`{"kind":"block","value":{"type":"thinking","signature":"private-reasoning"}}`)}}
	world.router.script(&testGatewayTurn{text: []string{"done"}, usage: &InferUsage{InputTokens: 13, OutputTokens: 2, ChargeNanoUsd: 5_000_000, planReasoning: carry}})
	answered := ask(testProviderKeyOpus)
	if answered.Code != http.StatusOK || strings.Contains(answered.Body.String(), "private-reasoning") {
		t.Fatalf("a call: %d %s", answered.Code, answered.Body)
	}
	made := world.router.inferred()
	if len(made) != 1 || made[0].gatewayKey == nil || !made[0].gatewayKey(entry) || made[0].gatewayPlan != nil {
		t.Fatalf("the call carries no way to ask for the switch again: %+v", made)
	}
	if calls := world.modelCalls(); len(calls) != 1 || calls[0].GetRoute() != RecordModelCallRouteKey || calls[0].GetInputTokens() != 13 {
		t.Errorf("the vault's copy: %+v", calls)
	}
	history, err := json.Marshal(map[string]any{"input": testGatewayCompleted(t, answered.Body.String()).output})
	if err != nil {
		t.Fatal(err)
	}
	for _, slug := range []string{"anthropickey", "openaikey"} {
		assistant := &InferMessage{Role: InferRoleAssistant}
		prepared := &gatewayPreparedCall{key: world.front.key, caller: world.caller, request: &InferRequest{Model: slug + "-claude-opus-5-5-high", Messages: []*InferMessage{assistant}, gatewayKey: world.caller.allowsKey}}
		prepared.restorePlanCarry(history)
		if (assistant.planReasoning != nil) != (slug == "anthropickey") {
			t.Errorf("the thought goes back to %s: %t", slug, assistant.planReasoning != nil)
		}
	}
}

// A key that stopped answers in words the programs don't send the call again for, or take for their own sign-in. The
// provider's words stay with the person.
func TestProviderKeyGatewayErrors(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	for code, test := range map[InferErrorCode]struct {
		status, messagesStatus int
		answer                 string
	}{
		InferErrorKeyLimit:         {status: http.StatusTooManyRequests, messagesStatus: http.StatusPaymentRequired, answer: GatewayErrorCodeInsufficientQuota},
		InferErrorKeyRefused:       {status: http.StatusForbidden, messagesStatus: http.StatusForbidden, answer: "key_refused"},
		InferErrorKeyRegion:        {status: http.StatusForbidden, messagesStatus: http.StatusForbidden, answer: "key_region"},
		InferErrorModelUnavailable: {status: http.StatusForbidden, messagesStatus: http.StatusForbidden, answer: "model_unavailable"},
		InferErrorRequestRefused:   {status: http.StatusBadRequest, messagesStatus: http.StatusBadRequest, answer: "request_refused"},
	} {
		failure := &InferError{Code: code, Model: testProviderKeyOpus, Message: "it stopped", ProviderText: NewProviderWords("top up at once"), RetryAtMs: now.Add(time.Hour).UnixMilli()}
		for api, status := range map[SessionGatewayApi]int{SessionGatewayApiResponses: test.status, SessionGatewayApiMessages: test.messagesStatus} {
			recorder := httptest.NewRecorder()
			gatewayErrorOfInfer(t.Context(), failure, nil, now).write(recorder, api)
			body := recorder.Body.String()
			if recorder.Code != status || !strings.Contains(body, test.answer) || !strings.Contains(body, "it stopped") || strings.Contains(body, "top up") || recorder.Header().Get("Retry-After") != "" {
				t.Errorf("%s in %s: %d %s", code, api, recorder.Code, body)
			}
		}
	}
}

// Another device sees which programs are on, from the computer's own file alone, and no longer once the computer is
// removed.
func TestProviderKeyGatewayShown(t *testing.T) {
	world, memberId, desktop, laptop := newTestProviderKeyWorld(t, nil)
	world.clock.firesWaits = true
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	name := providerKeySpendDirectory + "/" + desktop.id.String() + providerKeySpendFileSuffix
	on := []string{HarnessModelsCodex}
	here := newProviderKeySpending(t.Context(), desktop.keys, newTestProviderKeyMeter(t, newTestDnsMemoryStore(), world.clock), func(ctx context.Context, repoId Id) ([]string, error) {
		return on, nil
	})
	t.Cleanup(here.close)
	there := laptop.spending(t)
	shown := func(want ...string) {
		t.Helper()
		here.appsChanged(entry.RepoId)
		for until := time.Now().Add(testInferWait); ; runtime.Gosched() {
			// its write waits on the clock, for no time
			world.clock.Advance(0)
			there.stateLock.Lock()
			clear(there.heardAt)
			there.stateLock.Unlock()
			if err := there.hear(t.Context(), entry.RepoId); err != nil {
				t.Fatal(err)
			}
			said := []string{}
			for _, other := range there.othersOf(entry.RepoId) {
				said = append(said, other.harnesses...)
			}
			if slices.Equal(said, want) {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("the laptop heard %q, not %q", said, want)
			}
		}
	}
	shown(HarnessModelsCodex)
	standing := func(sidecarId Id) bool {
		consented, err := laptop.keys.sealer.host.consented(sidecarId, memberId)
		return err == nil && consented
	}
	views := providerKeyAppViews(laptop.id, map[string]bool{HarnessModelsClaudeCode: false}, there.othersOf(entry.RepoId), standing)
	if len(views) != 2 || *views[0] != (ProviderKeyAppView{SidecarId: laptop.id, Harness: HarnessModelsClaudeCode, Here: true}) ||
		*views[1] != (ProviderKeyAppView{SidecarId: desktop.id, Harness: HarnessModelsCodex, Allowed: true}) {
		t.Errorf("the laptop shows %+v", views)
	}
	if views := providerKeyAppViews(laptop.id, nil, there.othersOf(entry.RepoId), func(Id) bool { return false }); len(views) != 0 {
		t.Errorf("a removed computer's programs are shown: %+v", views)
	}
	world.putAs(entry.RepoId, name, []byte(`{"format":1,"month":"2026-12","nano_usd":0,"harnesses":["claude","rm","claude"]}`), laptop.id)
	there.stateLock.Lock()
	clear(there.heardAt)
	there.stateLock.Unlock()
	if err := there.hear(t.Context(), entry.RepoId); err != nil || len(there.othersOf(entry.RepoId)) != 0 {
		t.Errorf("a file another device wrote is believed: %v", err)
	}
	on = []string{}
	shown()
}
