//go:build !ios_extension && !sidecar_http

// A person's yes to their own key's use on what an agent read in a Google calendar (limited_use_yes.go; DESIGN-COMPUTE
// §25.10, §30.7; owner decision 1702): who is asked, for which company and session, and that nothing but the person's
// own acknowledgment lets a marked run's words reach their key.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The key world under a policy whose limited_use line names Anthropic, and address keys too, which no parsed policy
// can.
func newTestLimitedUseKeyWorld(t *testing.T) *testProviderKeyCallWorld {
	t.Helper()
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream))
	world.policy.policy.Direct.LimitedUse = append(world.policy.policy.Direct.LimitedUse, "key:anthropic", "key:openai", "key:custom")
	return world
}

// The refusal of the key world's call of model in runId, nil for one that was answered.
func (self *testProviderKeyCallWorld) askIn(t *testing.T, ctx context.Context, model string, runId Id) *InferError {
	t.Helper()
	request := testProviderKeyAsk()
	request.Model, request.RunId = model, &runId
	events, err := self.router.Infer(ctx, request)
	if err != nil {
		return inferErrorOf(err)
	}
	all := testInferDrain(t, events)
	return all[len(all)-1].Error
}

// Whether failed waits for the yes to provider in session.
func testLimitedUseWaits(failed *InferError, provider string, session Id) bool {
	return failed != nil && failed.Code == InferErrorDisclosureRequired && failed.Reason == InferDisclosureReasonUnacknowledged &&
		failed.DisclosureId == limitedUseYesId(provider, session) && failed.DisclosureVersion == 1
}

// A marked run reaches the person's own key of a named company only after their yes for its session, once: its children
// need none of their own. Another session, a copy of this one and one that goes on with it ask anew, and an unmarked run
// asks nothing.
func TestLimitedUseKeyNeedsThePersonsYes(t *testing.T) {
	world := newTestLimitedUseKeyWorld(t)
	session, child, fork := NewId(), NewId(), NewId()
	world.marks.sessions = map[Id]Id{child: session}
	for _, runId := range []Id{session, child, fork} {
		world.marks.mark(runId, inferMarkLimitedUse)
	}
	if failed := world.askIn(t, t.Context(), testProviderKeyOpus, NewId()); failed != nil {
		t.Fatalf("an unmarked run: %v", failed)
	}
	sent := world.sent(testProviderKeyAnthropicHost)
	for _, runId := range []Id{session, child} {
		failed := world.askIn(t, t.Context(), testProviderKeyOpus, runId)
		if !testLimitedUseWaits(failed, ProviderKeyAnthropic, session) || !strings.Contains(failed.Message, failed.DisclosureId) {
			t.Fatalf("before the yes: %+v", failed)
		}
	}
	// the company's own text, another company's yes, and another session's cover nothing
	world.acks.acknowledge("limited:anthropic", 1)
	world.acks.acknowledge(limitedUseYesId(ProviderKeyOpenAi, session), 1)
	world.acks.acknowledge(limitedUseYesId(ProviderKeyAnthropic, NewId()), 1)
	if failed := world.askIn(t, t.Context(), testProviderKeyOpus, session); !testLimitedUseWaits(failed, ProviderKeyAnthropic, session) {
		t.Fatalf("a yes for something else: %+v", failed)
	}
	if world.sent(testProviderKeyAnthropicHost) != sent {
		t.Fatal("a call was sent before the yes")
	}
	world.acks.acknowledge(limitedUseYesId(ProviderKeyAnthropic, session), 1)
	for _, runId := range []Id{session, child, session} {
		if failed := world.askIn(t, t.Context(), testProviderKeyOpus, runId); failed != nil {
			t.Fatalf("after the yes: %v", failed)
		}
	}
	if world.sent(testProviderKeyAnthropicHost) != sent+3 {
		t.Errorf("%d calls after the yes, want 3", world.sent(testProviderKeyAnthropicHost)-sent)
	}
	if failed := world.askIn(t, t.Context(), testProviderKeyOpus, fork); !testLimitedUseWaits(failed, ProviderKeyAnthropic, fork) {
		t.Errorf("a copy of the session: %+v", failed)
	}
}

// What no yes opens answers service_model, though every yes there can be was given: a company the signed line doesn't
// name, no policy, an address of the person's own, a mark of a newer build, a scheduled program, and a sidecar that reads
// only its network's acknowledgments.
func TestLimitedUseKeyStaysRefused(t *testing.T) {
	for name, test := range map[string]struct {
		model  string
		change func(world *testProviderKeyCallWorld, runId Id)
		ctx    func(ctx context.Context) context.Context
	}{
		"a company nobody named": {model: testProviderKeyOpus, change: func(world *testProviderKeyCallWorld, runId Id) {
			world.policy.policy.Direct.LimitedUse = []string{"key:openai", "anthropickey-claude-opus-5-5"}
		}},
		"no policy": {model: testProviderKeyOpus, change: func(world *testProviderKeyCallWorld, runId Id) {
			world.policy.policyErr = errors.New("no policy is held")
		}},
		"an address": {model: testProviderKeyQwen},
		"a newer build's mark": {model: testProviderKeyOpus, change: func(world *testProviderKeyCallWorld, runId Id) {
			world.marks.mark(runId, "mark_of_a_newer_build")
		}},
		"the network's yes": {model: testProviderKeyOpus, change: func(world *testProviderKeyCallWorld, runId Id) {
			world.acks.scope = InferAcknowledgmentNetwork
		}},
		"a scheduled program": {model: testProviderKeyOpus, ctx: func(ctx context.Context) context.Context {
			return context.WithValue(ctx, approvalScheduleContextKey{}, &programScheduledRun{})
		}},
	} {
		world := newTestLimitedUseKeyWorld(t)
		runId := NewId()
		world.marks.mark(runId, inferMarkLimitedUse)
		for _, provider := range []string{ProviderKeyAnthropic, ProviderKeyCustom} {
			world.acks.acknowledge(limitedUseYesId(provider, runId), 1)
		}
		catalog, err := world.router.catalogForModel(t.Context(), test.model)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resolution, err := catalog.Resolve(test.model, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if test.change != nil {
			test.change(world, runId)
		}
		ctx := t.Context()
		if test.ctx != nil {
			ctx = test.ctx(ctx)
		}
		checker := world.router.checker.(*inferSourceChecker)
		call := &InferCall{Name: resolution.Name, Entry: resolution.Entry, Request: &InferRequest{Model: test.model, RunId: &runId}}
		policy, err := world.policy.PolicyCurrent()
		if err != nil {
			policy = nil
		}
		err = checker.checkMarks(ctx, call, policy)
		if err == nil {
			err = checker.checkLimitedUseYes(ctx, call, policy)
		}
		if err == nil || InferErrorCodeOf(err) != InferErrorServiceModel || inferErrorOf(err).DisclosureId != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// One company's key and its plan are two things: in the same session, after the person's yes to the key, the key's call
// passes and the plan's is refused, whatever the signed line names.
func TestLimitedUseKeysYesOpensNoPlan(t *testing.T) {
	for plan, provider := range map[string]string{PlanIdChatGpt: ProviderKeyOpenAi, PlanIdGrok: ProviderKeyXai} {
		world := newTestLimitedUseKeyWorld(t)
		session := NewId()
		world.marks.mark(session, inferMarkLimitedUse)
		policy, err := world.policy.PolicyCurrent()
		if err != nil {
			t.Fatal(err)
		}
		policy.Direct.LimitedUse = append(policy.Direct.LimitedUse, providerKeyDisclosurePrefix+ProviderKeyXai, plan+"-plain", providerKeyDisclosurePrefix+plan)
		world.acks.acknowledge(limitedUseYesId(provider, session), 1)
		checker := world.router.checker.(*inferSourceChecker)
		check := func(entry *InferCatalogEntry) error {
			call := &InferCall{Name: entry.Provider + "-plain", Entry: entry, Request: &InferRequest{Model: entry.Provider + "-plain", RunId: &session}}
			if err := checker.checkMarks(t.Context(), call, policy); err != nil {
				return err
			}
			return checker.checkLimitedUseYes(t.Context(), call, policy)
		}
		key := &InferCatalogEntry{Kind: InferCatalogKindKey, Provider: provider + "key", Model: "plain", Key: &InferKeyModel{Provider: provider}}
		if err := check(key); err != nil {
			t.Fatalf("%s's key after the yes: %v", provider, err)
		}
		if err := check(&InferCatalogEntry{Kind: InferCatalogKindPlan, Provider: plan, Model: "plain"}); InferErrorCodeOf(err) != InferErrorServiceModel {
			t.Errorf("the %s plan after the yes to %s's key: %v", plan, provider, err)
		}
	}
}

// The text for OpenAI, and that of its key, say that some customers' content may train the systems that detect abuse, and
// no text says that a company never trains on anything.
func TestLimitedUseYesTextOfOpenAi(t *testing.T) {
	registry := newTestDisclosureRegistry(t, &testDisclosureSource{})
	for _, id := range []string{limitedUseYesId(ProviderKeyOpenAi, NewId()), "key:" + ProviderKeyOpenAi} {
		disclosure, err := registry.Disclosure(id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		whole := strings.Join(disclosure.Text("").Exposed, "\n")
		if !strings.Contains(whole, "doesn't train its models on what the API gets unless you opt in, but may use some customers' content to train the systems that detect abuse") {
			t.Errorf("%s: %s", id, whole)
		}
	}
}

// Another harness's call through the gateway asks no one: it needs the yes for every marked session its process may
// speak for, and none covers a run of another network.
func TestLimitedUseKeyThroughTheGateway(t *testing.T) {
	world := newTestLimitedUseKeyWorld(t)
	first, second := NewId(), NewId()
	world.marks.bindings["h"] = []string{inferMarkLimitedUse}
	world.marks.bindingSessions = map[string][]Id{"h": {first, second}}
	ask := func() *InferError {
		t.Helper()
		request := testProviderKeyAsk()
		request.Model, request.Binding = testProviderKeyOpus, &InferBinding{Handle: "h"}
		request.gatewayKey = func(*ProviderKeyEntry) bool { return true }
		events, err := world.router.Infer(t.Context(), request)
		if err != nil {
			return inferErrorOf(err)
		}
		all := testInferDrain(t, events)
		return all[len(all)-1].Error
	}
	for _, session := range []Id{first, second} {
		if failed := ask(); !testLimitedUseWaits(failed, ProviderKeyAnthropic, session) {
			t.Fatalf("before the yes: %+v", failed)
		}
		world.acks.acknowledge(limitedUseYesId(ProviderKeyAnthropic, session), 1)
	}
	if failed := ask(); failed != nil {
		t.Fatalf("after both: %v", failed)
	}
	for name, sessions := range map[string][]Id{"another network's run": {first, {}}, "a union that names none": nil} {
		world.marks.bindingSessions["h"] = sessions
		if failed := ask(); failed == nil || failed.Code != InferErrorServiceModel {
			t.Errorf("%s: %+v", name, failed)
		}
	}
	if len(world.asker.asked()) != 0 || world.sent(testProviderKeyAnthropicHost) != 1 {
		t.Errorf("asked %d times, sent %d calls", len(world.asker.asked()), world.sent(testProviderKeyAnthropicHost))
	}
}

// The yes is the person's own confirmed act on an approval-capable device: never an agent's, MCP's, an automatic
// approval's or a read-only device's, and never for the company's text, which names no session. A new one drops those of
// sessions long over and keeps every other acknowledgment.
func TestLimitedUseYesOnlyByPerson(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	session := NewId()
	id := limitedUseYesId(ProviderKeyAnthropic, session)
	for name, args := range map[string]*ComputeDisclosureAckArgs{
		"MCP":                {Id: id, Version: 1, Origin: SidecarActMcp},
		"a hook":             {Id: id, Version: 1, Origin: SidecarActHook},
		"an unconfirmed act": {Id: id, Version: 1, Origin: SidecarActUnconfirmed},
		"an agent's shell":   {Id: id, Version: 1, Origin: SidecarActConfirmed, HarnessAncestor: true},
	} {
		if err := world.acks.Ack(t.Context(), args); !errors.Is(err, ErrDisclosureAckRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	readOnly := world.acksOf(t, world.config.storeOf(t, world.config.readOnly))
	if err := readOnly.Ack(t.Context(), testDisclosureConfirmed(id, 1)); !errors.Is(err, ErrDisclosureAckRefused) {
		t.Errorf("a read-only device: %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("limited:anthropic", 1)); !errors.Is(err, ErrComputeDisclosureNotCarried) {
		t.Errorf("a yes for no session: %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed(id, 2)); !errors.Is(err, ErrDisclosureChanged) {
		t.Errorf("another version: %v", err)
	}
	if world.config.vault.writeCount != 0 {
		t.Fatalf("a refused act wrote %d times", world.config.vault.writeCount)
	}
	if computeNetworkDisclosureCovers(ComputeDisclosureId{Family: ComputeDisclosureFamilyLimitedUse, Slug: strings.TrimPrefix(id, limitedUseYesPrefix)}) || !computeDisclosurePersonal(id) {
		t.Error("a network's acknowledgment stands for a person's yes")
	}

	old, recent := session, session
	copy(old[:6], testLimitedUseMillisBytes(limitedUseYesSessionMillis(session)-(limitedUseYesKeep+time.Hour).Milliseconds()))
	copy(recent[:6], testLimitedUseMillisBytes(limitedUseYesSessionMillis(session)-(limitedUseYesKeep-time.Hour).Milliseconds()))
	oldId, recentId := limitedUseYesId(ProviderKeyOpenAi, old), limitedUseYesId(ProviderKeyAnthropic, recent)
	for _, heldId := range []string{"inference:engy", oldId, recentId, id} {
		if err := world.acks.Ack(t.Context(), testDisclosureConfirmed(heldId, 1)); err != nil {
			t.Fatalf("%s: %v", heldId, err)
		}
	}
	read, err := world.acks.Read(t.Context())
	if err != nil || len(read.Versions) != 3 || read.Versions[oldId] != 0 || read.Versions[recentId] != 1 || read.Versions[id] != 1 || read.Versions["inference:engy"] != 1 {
		t.Errorf("held %v, %v", read, err)
	}
}

// millis as an id's first six bytes.
func testLimitedUseMillisBytes(millis int64) []byte {
	return []byte{byte(millis >> 40), byte(millis >> 32), byte(millis >> 24), byte(millis >> 16), byte(millis >> 8), byte(millis)}
}

// The text a person reads: found by the yes's whole id, with no policy too, in no list, naming the company, the calendar
// and the one session, whatever the company. A policy's newer text for the company stands in its place.
func TestLimitedUseYesText(t *testing.T) {
	source := &testDisclosureSource{}
	registry := newTestDisclosureRegistry(t, source)
	session := NewId()
	for _, definition := range providerKeyDefinitions {
		id := limitedUseYesId(definition.Id, session)
		disclosure, err := registry.Disclosure(id)
		if definition.Id == ProviderKeyCustom { // whoever runs the address, whom nobody can name
			if !errors.Is(err, ErrComputeDisclosureIdInvalid) {
				t.Errorf("an address has a text: %v", err)
			}
			continue
		}
		if err != nil || disclosure.Id.String() != id || disclosure.Entry.Id != id || !disclosure.Asks || disclosure.Label != ComputeLabelNone {
			t.Fatalf("%s: %+v, %v", definition.Id, disclosure, err)
		}
		text := disclosure.Text("")
		whole := strings.Join(slices.Concat(text.Exposed, text.Private), "\n")
		if !strings.Contains(text.Summary, definition.Name) || !strings.Contains(text.Summary, "Google calendar") || !strings.Contains(whole, "this session and "+definition.Name+" alone") {
			t.Errorf("%s: %+v", definition.Id, text)
		}
		if view, err := registry.View(id, ""); err != nil || view.Id != id || view.AsksText == "" {
			t.Errorf("%s: the view %+v, %v", definition.Id, view, err)
		}
		shown := ComputeDisclosureShown{Id: id, Version: disclosure.Version(), Revision: disclosure.Revision(), Locale: text.Locale}
		if _, err := registry.checkShown(shown); err != nil {
			t.Errorf("%s: the text as an app shows it: %v", definition.Id, err)
		}
		if entry := computeDisclosureEntryOf(nil, id); entry == nil || entry.Id != id || entry.Version != disclosure.Version() {
			t.Errorf("%s: the call's check reads %+v", definition.Id, entry)
		}
	}
	id := limitedUseYesId(ProviderKeyAnthropic, session)
	policy := testDisclosurePolicy(t)
	newer := *limitedUseYesDisclosures[0]
	newer.Version = 2
	policy.Disclosures = append(slices.Clone(policy.Disclosures), &newer)
	source.policy = policy
	if disclosure, err := registry.Disclosure(id); err != nil || disclosure.Version() != 2 || computeDisclosureEntryOf(policy, id).Version != 2 {
		t.Errorf("the policy's newer text: %+v, %v", disclosure, err)
	}
	list, err := registry.List("")
	if err != nil || slices.ContainsFunc(list.Disclosures, func(view *ComputeDisclosureView) bool { return strings.HasPrefix(view.Id, limitedUseYesPrefix) }) {
		t.Errorf("a list holds a session's yes: %v", err)
	}
}

// The policy's line names companies, never an address.
func TestLimitedUseKeyLine(t *testing.T) {
	policy := testInferCheckPolicy()
	if policy.LimitedUseKey(ProviderKeyAnthropic) || (*ComputePolicy)(nil).LimitedUseKey(ProviderKeyAnthropic) {
		t.Error("a company nobody named")
	}
	policy.Direct.LimitedUse = append(policy.Direct.LimitedUse, "key:anthropic", "key:custom")
	if !policy.LimitedUseKey(ProviderKeyAnthropic) || policy.LimitedUseKey(ProviderKeyCustom) || policy.LimitedUseKey(ProviderKeyOpenAi) {
		t.Error("the line's companies")
	}
}
