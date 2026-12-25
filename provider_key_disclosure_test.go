//go:build !ios_extension && !sidecar_http && !js

// The disclosures of a person's own provider keys (DESIGN-THIRD-PASS §56.9; OWN-13): their texts against the design's,
// what stands with no compute policy and beside a policy's own, whose acknowledgment counts, and that no key is sent or
// saved before it.

package sidecar

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// The design writes one provider's text whole and, for the others, what each says of its own. This build's are those.
func TestProviderKeyDisclosureTexts(t *testing.T) {
	data, err := os.ReadFile("DESIGN-COMPUTE.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(data), "\n### 56.9 ")
	if !found {
		t.Fatal("the design has no §56.9")
	}
	section, _, _ = strings.Cut(section, "\n### ")
	_, fence, found := strings.Cut(section, "```text\n")
	fence, _, closed := strings.Cut(fence, "```")
	if !found || !closed {
		t.Fatal("§56.9 has no text")
	}
	texts, _ := testDisclosureDesignParse(t, fence)
	want := texts["key:anthropic"]
	got := providerKeyDisclosureOf(nil, "key:anthropic", DefaultComputeDisclosureSettings()).Locales[0]
	if want == nil || got.Summary != want.summary || !slices.Equal(got.Exposed, want.exposed) || !slices.Equal(got.Private, want.private) {
		t.Errorf("Anthropic's text is not the design's:\n%+v\n%+v", got, want)
	}
	if len(providerKeyDisclosures) != len(providerKeyDefinitions) {
		t.Fatalf("%d texts for %d providers", len(providerKeyDisclosures), len(providerKeyDefinitions))
	}
	registry := newTestDisclosureRegistry(t, &testDisclosureSource{})
	for index, definition := range providerKeyDefinitions {
		words := providerKeyDisclosureWordings[index]
		if words.provider != definition.Id {
			t.Fatalf("the words at %d are %s's, not %s's", index, words.provider, definition.Id)
		}
		// a plain mark of the sentence the design's table gives it, and of its summary
		if definition.Id != ProviderKeyAnthropic && (!strings.Contains(section, `| "`+words.read+`" |`) || !strings.Contains(section, `"`+words.summary+`"`)) {
			t.Errorf("%s: the design's table doesn't hold its words", definition.Id)
		}
		disclosure, err := registry.Disclosure(definition.DisclosureId())
		if err != nil || !disclosure.Asks || disclosure.Label != ComputeLabelNone || disclosure.PolicyVersion != 0 {
			t.Fatalf("%s: %+v, %v", definition.Id, disclosure, err)
		}
		text := disclosure.Text("de")
		if !strings.Contains(text.Exposed[0], words.read) || !strings.Contains(text.Exposed[3], words.end) || len(text.Exposed) != len(got.Exposed) {
			t.Errorf("%s: %q", definition.Id, text.Exposed)
		}
		if definition.Name != "" && !strings.Contains(text.Summary, definition.Name) {
			t.Errorf("%s: its summary doesn't name it", definition.Id)
		}
	}
}

// With no policy a key's text is there and no other is, in no list. A policy's entry stands in its place only where it is
// newer and has a form a surface shows, and the calls' check reads the same one as the registry.
func TestProviderKeyDisclosureBesideAPolicy(t *testing.T) {
	source := &testDisclosureSource{}
	registry := newTestDisclosureRegistry(t, source)
	if _, err := registry.Disclosure("plan:chatgpt"); !errors.Is(err, ErrComputeDisclosurePolicyUnavailable) {
		t.Errorf("a plan's with no policy: %v", err)
	}
	if _, err := registry.List(""); !errors.Is(err, ErrComputeDisclosurePolicyUnavailable) {
		t.Errorf("the list with no policy: %v", err)
	}
	if _, err := registry.Disclosure("key:mistral"); !errors.Is(err, ErrComputeDisclosureIdInvalid) {
		t.Errorf("a provider no build lists: %v", err)
	}
	const id = "key:openai"
	shipped := providerKeyDisclosureOf(nil, id, DefaultComputeDisclosureSettings())
	entry := func(version uint32, revision uint32, summary string) *ComputePolicyDisclosure {
		return &ComputePolicyDisclosure{Id: id, Version: version, Revision: revision, GraceDays: 14, SinceMs: providerKeyDisclosureSinceMs,
			Locales: []*ComputePolicyDisclosureText{{Locale: "en", Summary: summary, Exposed: []string{"one"}, Private: []string{"two"}}}}
	}
	for _, test := range []struct {
		name    string
		carried []*ComputePolicyDisclosure
		taken   bool
	}{
		{name: "none"},
		{name: "the same", carried: []*ComputePolicyDisclosure{entry(1, 0, "The policy's words.")}},
		{name: "a newer revision", carried: []*ComputePolicyDisclosure{entry(1, 1, "The policy's words.")}, taken: true},
		{name: "a newer version", carried: []*ComputePolicyDisclosure{entry(2, 0, "The policy's words.")}, taken: true},
		{name: "an unfilled form", carried: []*ComputePolicyDisclosure{entry(2, 0, "Uses <provider>.")}},
		{name: "no summary", carried: []*ComputePolicyDisclosure{entry(2, 0, " ")}},
	} {
		policy := testDisclosurePolicy(t)
		listed := len(policy.Disclosures)
		policy.Disclosures = append(policy.Disclosures, test.carried...)
		source.policy = policy
		disclosure, err := registry.Disclosure(id)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if taken := disclosure.Entry != shipped; taken != test.taken || taken && disclosure.PolicyVersion != policy.Version {
			t.Errorf("%s: version %d.%d of policy %d", test.name, disclosure.Version(), disclosure.Revision(), disclosure.PolicyVersion)
		}
		if read := computeDisclosureEntryOf(policy, id); read != disclosure.Entry {
			t.Errorf("%s: a call's check reads another text", test.name)
		}
		if line := inferDisclosureLine(policy, id); line != disclosure.Entry.Locales[0].Summary {
			t.Errorf("%s: a picker's row reads %q", test.name, line)
		}
		if list, err := registry.List(""); err != nil || len(list.Disclosures) != listed {
			t.Errorf("%s: a key's text is in the policy's list: %d, %v", test.name, len(list.Disclosures), err)
		}
	}
}

// Before a key is connected its text is acknowledged by the person's own act, with no policy too: never by a program, a
// version they were not shown or their network. A newer version of a policy asks again.
func TestProviderKeyDisclosureAcknowledged(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	policy := world.source.policy
	world.source.policy = nil
	anthropic, openAi := ProviderKeyDefinitionOf(ProviderKeyAnthropic), ProviderKeyDefinitionOf(ProviderKeyOpenAi)
	required := &DisclosureRequiredError{}
	if err := anthropic.acknowledged(t.Context(), world.check); !errors.As(err, &required) || required.Id != "key:anthropic" ||
		required.Version != 1 || !strings.HasPrefix(required.Summary, "Uses your own Anthropic API key") {
		t.Fatalf("before any yes: %v", err)
	}
	for name, args := range map[string]*ComputeDisclosureAckArgs{
		"a tool":            {Id: "key:anthropic", Version: 1, Origin: SidecarActMcp},
		"an unconfirmed":    {Id: "key:anthropic", Version: 1, Origin: SidecarActUnconfirmed},
		"an agent's parent": {Id: "key:anthropic", Version: 1, Origin: SidecarActConfirmed, HarnessAncestor: true},
	} {
		if err := world.acks.Ack(t.Context(), args); !errors.Is(err, ErrDisclosureAckRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("key:anthropic", 2)); !errors.Is(err, ErrDisclosureChanged) {
		t.Errorf("a version nobody was shown: %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("key:anthropic", 1)); err != nil {
		t.Fatal(err)
	}
	if err := anthropic.acknowledged(t.Context(), world.check); err != nil {
		t.Errorf("after the yes: %v", err)
	}
	if err := openAi.acknowledged(t.Context(), world.check); !errors.Is(err, ErrDisclosureRequired) {
		t.Errorf("one provider's yes stands for another: %v", err)
	}
	// the app's sheet names what it showed, down to the revision and the locale
	shown := ComputeDisclosureShown{Id: "key:openai", Version: 1, Locale: "en"}
	if _, err := world.registry.checkShown(shown); err != nil {
		t.Errorf("the text a sheet showed with no policy: %v", err)
	}
	shown.Revision = 1
	if _, err := world.registry.checkShown(shown); !errors.Is(err, ErrDisclosureChanged) {
		t.Errorf("other words than were shown: %v", err)
	}

	world.source.policy = testDisclosurePolicyCopy(policy)
	world.source.policy.Disclosures = append(slices.Clone(policy.Disclosures), &ComputePolicyDisclosure{Id: "key:anthropic", Version: 2,
		SinceMs: world.clock.Now().UnixMilli(), Locales: []*ComputePolicyDisclosureText{{Locale: "en", Summary: "It changed."}}})
	if err := anthropic.acknowledged(t.Context(), world.check); !errors.As(err, &required) || required.Version != 2 {
		t.Errorf("a policy's newer version: %v", err)
	}

	tagged := world.acksOf(t, world.config.storeOf(t, world.config.tagged))
	check, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{Registry: world.registry, Acks: tagged,
		Network: testDisclosureNetworkAcks{"key:anthropic": 2, "key:openai": 1}, Now: world.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := openAi.acknowledged(t.Context(), check); !errors.Is(err, ErrProviderKeyDisclosureNotPersonal) {
		t.Errorf("a network's yes: %v", err)
	}
}

// Before each call the person attached to the run is asked for the key's text, with no policy too. An unattended run, a
// gateway's call and a sidecar under its network's acknowledgments are refused, and nobody is asked.
func TestProviderKeyCallWaitsForDisclosure(t *testing.T) {
	const model, id = "anthropickey-claude-opus-5-5-high", "key:anthropic"
	runId := NewId()
	call := func(request *InferRequest) *InferCall {
		return &InferCall{Request: request, Name: model,
			Entry: &InferCatalogEntry{Provider: "anthropickey", Model: "claude-opus-5-5", Kind: InferCatalogKindDirect, Label: ComputeLabelNone}}
	}
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.asker.attached[runId] = true
		world.asker.answer = func(ask *InferDisclosureAsk) (bool, error) {
			world.acks.acknowledge(ask.DisclosureId, ask.DisclosureVersion)
			return true, nil
		}
	})
	checker := newInferSourceChecker(DefaultInferSettings(), world.sources, nil)
	gateway := testInferRunRequest(model, runId)
	gateway.Binding = &InferBinding{GrantId: NewId(), Handle: "codex-1"}
	for _, request := range []*InferRequest{testInferRunRequest(model, NewId()), testInferRequest(model, ""), gateway} {
		refused := testInferErrorOf(t, checker.checkDisclosureOf(t.Context(), call(request), nil, id), InferErrorDisclosureRequired)
		if refused.DisclosureId != id || refused.DisclosureVersion != 1 {
			t.Errorf("refused as %+v", refused)
		}
	}
	if asks := world.asker.asked(); len(asks) != 0 {
		t.Fatalf("asked %+v", asks)
	}
	if err := checker.checkDisclosureOf(t.Context(), call(testInferRunRequest(model, runId)), nil, id); err != nil {
		t.Fatalf("the attached person's yes: %v", err)
	}
	if asks := world.asker.asked(); len(asks) != 1 || asks[0].DisclosureId != id || asks[0].DisclosureVersion != 1 {
		t.Fatalf("asked %+v", asks)
	}

	world = newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.acks.scope = InferAcknowledgmentNetwork
		world.acks.versions[id] = 1
		world.asker.attached[runId] = true
		world.asker.answer = func(ask *InferDisclosureAsk) (bool, error) {
			t.Error("asked under a network's acknowledgments")
			return true, nil
		}
	})
	checker = newInferSourceChecker(DefaultInferSettings(), world.sources, nil)
	refused := testInferErrorOf(t, checker.checkDisclosureOf(t.Context(), call(testInferRunRequest(model, runId)), nil, id), InferErrorDisclosureRequired)
	if strings.Contains(refused.Message, "--network") || !strings.Contains(refused.Message, "person's own devices") {
		t.Errorf("a network's: %q", refused.Message)
	}
	// any other id still needs its policy
	testInferErrorOf(t, checker.checkDisclosureOf(t.Context(), call(testInferRunRequest(model, runId)), nil, "plan:chatgpt"), InferErrorModelRefused)
}

// A key whose provider is taken away, or whose text the person has not said yes to, is neither checked nor saved: no
// name is looked up, nothing is sent and no repo is made. The key that stands stays, and can still be removed.
func TestProviderKeyNotSentBeforeAYes(t *testing.T) {
	online := newTestProviderKeyNet(t)
	online.serve(testProviderKeyAnthropicHost, testProviderKeyAnthropicList)
	refusal := error(nil)
	_, _, desktop, _ := newTestProviderKeyWorld(t, &testProviderKeyDeviceArgs{net: online,
		admit: func(ctx context.Context, definition *ProviderKeyDefinition) error {
			if definition.Id != ProviderKeyAnthropic {
				t.Errorf("asked about %s", definition.Id)
			}
			return refusal
		}})
	for _, refusal = range []error{&DisclosureRequiredError{Id: "key:anthropic", Version: 1}, ErrProviderKeyOff} {
		if _, err := desktop.keys.CheckTyped(t.Context(), testProviderKeySave(testProviderKeyCanary)); !errors.Is(err, refusal) {
			t.Errorf("checked: %v", err)
		}
		if _, err := desktop.keys.Save(t.Context(), testProviderKeySave(testProviderKeyCanary)); !errors.Is(err, refusal) {
			t.Errorf("saved: %v", err)
		}
	}
	entries, err := desktop.keys.List(t.Context())
	if dialed := online.dialed(); err != nil || len(dialed) != 0 || len(entries) != 0 {
		t.Fatalf("dialed %q, %d keys, %v", dialed, len(entries), err)
	}
	refusal = nil
	entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
	if _, err := desktop.keys.CheckSaved(t.Context(), entry.RepoId); err != nil {
		t.Fatalf("a check after the yes: %v", err)
	}
	asked := len(online.requests(testProviderKeyAnthropicHost))
	refusal = ErrProviderKeyOff
	if _, err := desktop.keys.CheckSaved(t.Context(), entry.RepoId); !errors.Is(err, ErrProviderKeyOff) || len(online.requests(testProviderKeyAnthropicHost)) != asked {
		t.Errorf("a provider taken away was asked: %v", err)
	}
	if err := desktop.keys.Remove(t.Context(), entry.Slug, true); err != nil {
		t.Errorf("removing the key of a provider taken away: %v", err)
	}
	// a store that isn't told refuses
	store, err := newProviderKeyStore(&providerKeyStoreArgs{Sealer: desktop.sealer, Repos: desktop.repos, Egress: online.egress})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckTyped(t.Context(), testProviderKeySave(testProviderKeyCanary)); !errors.Is(err, ErrProviderKeyUnadmitted) {
		t.Errorf("a store that knows no rule: %v", err)
	}
}
