//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The tiers' page as a signed policy carries it, in English and German.
func testModelTiersPage(version uint32) *ComputePolicyDisclosure {
	text := func(locale string, title string) *ComputePolicyDisclosureText {
		return &ComputePolicyDisclosureText{Locale: locale, Summary: title,
			Private: []string{locale + " enterprise"}, Exposed: []string{locale + " light", locale + " not private", locale + " what a model reads"}}
	}
	return &ComputePolicyDisclosure{Id: ComputeDisclosureIdModelTiers, Version: version, GraceDays: 14, SinceMs: testInferDisclosureSince.UnixMilli(),
		Locales: []*ComputePolicyDisclosureText{text("en", "Who can read your work"), text("de", "Wer deine Arbeit lesen kann")}}
}

// testInferCheckPolicy with the page and a line for each company: Tinfoil's and the person's own Google Cloud may be
// Enterprise privacy, Chutes, Cathedral and Brave Privacy light, everything else is Not private.
func testModelTiersPolicy() *ComputePolicy {
	policy := testInferCheckPolicy()
	add := func(id string, tier ModelTier, name string) {
		if policy.Disclosure(id) == nil && !strings.HasPrefix(id, "key:") {
			policy.Disclosures = append(policy.Disclosures, &ComputePolicyDisclosure{Id: id, Version: 1})
		}
		policy.Tiers = append(policy.Tiers, &ComputePolicyTier{Id: id, Tier: tier, Name: name, SinceMs: testInferDisclosureSince.UnixMilli()})
	}
	add("inference:local", ModelTierEnterprise, "Local models")
	add("inference:tinfoil", ModelTierEnterprise, "Tinfoil")
	add("enclave:gcp", ModelTierEnterprise, "Google Cloud")
	add("inference:chutes", ModelTierLight, "Chutes")
	add("enclave:cathedral", ModelTierLight, "Cathedral")
	add("inference:engy", ModelTierNotPrivate, "engy")
	add("plan:chatgpt", ModelTierNotPrivate, "ChatGPT")
	add("harness:claude", ModelTierNotPrivate, "Claude Code")
	add("search:brave", ModelTierLight, "Brave")
	add("search:parallel", ModelTierNotPrivate, "Parallel")
	add("key:custom", ModelTierNotPrivate, "Provider keys")
	policy.Disclosures = append(policy.Disclosures, testModelTiersPage(1))
	return policy
}

// PMT-1: a pill is the signed policy's line, lowered by what this device checked, and nothing a provider or a server
// says of itself raises it.
func TestModelTiersOnePill(t *testing.T) {
	policy := testModelTiersPolicy()
	if err := policy.checkTiers(DefaultAttestSettings()); err != nil {
		t.Fatal(err)
	}
	vouched := testModelTiersPolicy()
	vouched.Custody = []*ComputePolicyCustody{{Provider: "tinfoil", Registry: "registry.example"}, {Provider: "chutes", Registry: "registry.example"}}
	claims := testInferRemoteEntry("chutes", "qwen3.8-27b-tee", ComputeLabelA2, InferEffortHigh)
	claims.Remote = &InferRemoteModel{Holder: inferTeeCustodian, RegionClaim: "Frankfurt"}
	for _, c := range []struct {
		name   string
		policy *ComputePolicy
		entry  *InferCatalogEntry
		want   ModelTier
	}{
		{name: "a model on the device", policy: policy, entry: &InferCatalogEntry{Kind: InferCatalogKindLocal, Label: ComputeLabelLocal}, want: ModelTierEnterprise},
		{name: "measured code, no custody record", policy: policy, entry: testInferRemoteEntry("tinfoil", "gpt-oss-120b", ComputeLabelA1, InferEffortHigh), want: ModelTierLight},
		{name: "measured code and custody", policy: vouched, entry: testInferRemoteEntry("tinfoil", "gpt-oss-120b", ComputeLabelA1, InferEffortHigh), want: ModelTierEnterprise},
		{name: "custody without measured code", policy: vouched, entry: testInferRemoteEntry("chutes", "qwen3.8-27b-tee", ComputeLabelAp, InferEffortHigh), want: ModelTierLight},
		{name: "a catalog that claims a holder and A2", policy: policy, entry: claims, want: ModelTierLight},
		{name: "a model the policy doesn't list", policy: policy, entry: testInferRemoteEntry("chutes", "kimi-k3-tee", ComputeLabelAp, InferEffortHigh), want: ModelTierNotPrivate},
		{name: "a direct provider", policy: policy, entry: testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh), want: ModelTierNotPrivate},
		{name: "a plan", policy: policy, entry: &InferCatalogEntry{Kind: InferCatalogKindPlan, Provider: "chatgpt"}, want: ModelTierNotPrivate},
		{name: "a key", policy: policy, entry: &InferCatalogEntry{Kind: InferCatalogKindKey, Provider: "anthropic"}, want: ModelTierNotPrivate},
		{name: "no policy", policy: nil, entry: testInferRemoteEntry("tinfoil", "gpt-oss-120b", ComputeLabelA1, InferEffortHigh), want: ModelTierNotPrivate},
		{name: "no model", policy: policy, entry: nil, want: ModelTierNotPrivate},
	} {
		if got := modelTierOf(c.policy, c.entry); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		provider string
		label    ComputeLabel
		want     ModelTier
	}{
		{provider: "gcp", label: ComputeLabelA1, want: ModelTierEnterprise},
		{provider: "gcp", label: ComputeLabelAp, want: ModelTierLight},
		{provider: "gcp", label: ComputeLabelNone, want: ModelTierLight},
		{provider: "cathedral", label: "", want: ModelTierLight},
		{provider: "cathedral", label: ComputeLabelA1, want: ModelTierLight},
		{provider: "somebody", label: ComputeLabelA2, want: ModelTierNotPrivate},
	} {
		if got := enclaveTierOf(policy, c.provider, c.label); got != c.want {
			t.Errorf("an enclave of %s at %q: %q, want %q", c.provider, c.label, got, c.want)
		}
	}
	unlisted, early := testModelTiersPolicy(), testInferCheckPolicy()
	unlisted.Tiers = slices.DeleteFunc(unlisted.Tiers, func(line *ComputePolicyTier) bool { return line.Id == "search:brave" })
	for _, c := range []struct {
		name   string
		policy *ComputePolicy
		engine string
		want   ModelTier
	}{
		{name: "Brave, by the owner's word (1557)", policy: policy, engine: WebSearchEngineBrave, want: ModelTierLight},
		{name: "Parallel", policy: policy, engine: WebSearchEngineParallel, want: ModelTierNotPrivate},
		{name: "an engine nobody knows", policy: policy, engine: "other", want: ModelTierNotPrivate},
		{name: "Brave without its line", policy: unlisted, engine: WebSearchEngineBrave, want: ModelTierNotPrivate},
		{name: "Brave before the page", policy: early, engine: WebSearchEngineBrave, want: ModelTierNotPrivate},
		{name: "Brave without a policy", policy: nil, engine: WebSearchEngineBrave, want: ModelTierNotPrivate},
	} {
		if got := c.policy.SearchTier(c.engine); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// a policy that promises what its kind can't show is refused whole
	for name, change := range map[string]func(*ComputePolicy){
		"a direct provider above Not private": func(p *ComputePolicy) { p.tierLine("inference:engy").Tier = ModelTierLight },
		"a plan above Not private":            func(p *ComputePolicy) { p.tierLine("plan:chatgpt").Tier = ModelTierEnterprise },
		"Parallel above Not private":          func(p *ComputePolicy) { p.tierLine("search:parallel").Tier = ModelTierLight },
		"Brave above Privacy light":           func(p *ComputePolicy) { p.tierLine("search:brave").Tier = ModelTierEnterprise },
		"an unknown tier":                     func(p *ComputePolicy) { p.tierLine("inference:chutes").Tier = "best" },
		"a company twice":                     func(p *ComputePolicy) { p.Tiers = append(p.Tiers, p.Tiers[0]) },
		"a company without a disclosure":      func(p *ComputePolicy) { p.tierLine("inference:chutes").Id = "inference:nobody" },
		"no page":                             func(p *ComputePolicy) { p.Disclosures = p.Disclosures[:len(p.Disclosures)-1] },
		"a page without lines":                func(p *ComputePolicy) { p.Tiers = nil },
		"a page without the third meaning":    func(p *ComputePolicy) { p.tiersPage().Locales[1].Exposed = []string{"light", "note"} },
	} {
		changed := testModelTiersPolicy()
		change(changed)
		if err := changed.checkTiers(DefaultAttestSettings()); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// PMT-1: every row that a person sees has one of the three pills, and a pair has the lower of its two.
func TestModelTiersEveryRowHasAPill(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) { world.policy.policy = testModelTiersPolicy() })
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	listing := inferModelsListingOf(catalog, nil, world.policy.policy, nil, nil)
	if len(listing.Entries) == 0 {
		t.Fatal("no model is listed")
	}
	for _, entry := range listing.Entries {
		if !entry.Tier.Valid() {
			t.Errorf("%s has the pill %q", entry.Name, entry.Tier)
		}
	}
	light, open := &InferModelsEntry{Tier: ModelTierLight}, &InferModelsEntry{Tier: ModelTierNotPrivate}
	if inferPickerTier(light, nil) != ModelTierLight || inferPickerTier(light, open) != ModelTierNotPrivate || inferPickerTier(open, light) != ModelTierNotPrivate {
		t.Error("a pair doesn't show the lower pill")
	}
}

// The remote models of testModelTiersPolicy, one a tier: Tinfoil's with a custody record, Chutes' and engy's.
func testModelTiersModels() map[ModelTier]string {
	return map[ModelTier]string{
		ModelTierEnterprise: "tinfoil-gpt-oss-120b-high", ModelTierLight: "chutes-qwen3.8-27b-tee-high", ModelTierNotPrivate: "engy-glm-5.2-off",
	}
}

// A check world whose policy has the page and a custody record of Tinfoil's, so each tier has a remote model.
func newTestModelTiersWorld(t *testing.T, change func(world *testInferCheckWorld)) *testInferCheckWorld {
	t.Helper()
	return newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.policy = testModelTiersPolicy()
		world.policy.policy.Custody = []*ComputePolicyCustody{{Provider: "tinfoil", Registry: "registry.example"}}
		if change != nil {
			change(world)
		}
	})
}

// PMT-2: before the page is accepted no remote model is reached, protected ones included, and each refusal names the
// page; a local model never brings it up. One acceptance covers them all, and nothing asks again.
func TestModelTiersPageOnceBeforeAnythingLeaves(t *testing.T) {
	world := newTestModelTiersWorld(t, nil)
	for tier, model := range testModelTiersModels() {
		refused := testInferErrorOf(t, world.infer(t, testInferRequest(model, "")), InferErrorDisclosureRequired)
		if refused.DisclosureId != ComputeDisclosureIdModelTiers || refused.DisclosureVersion != 1 {
			t.Errorf("%s waits for %s version %d", tier, refused.DisclosureId, refused.DisclosureVersion)
		}
	}
	if world.dispatched() != 0 {
		t.Fatal("a remote model was reached before the page was accepted")
	}
	if err := world.infer(t, testInferRequest("local-gemma-4-e4b-off", "")); err != nil {
		t.Fatalf("a local model waits: %v", err)
	}
	// an older acceptance of a provider's own text is not the page's (Q-PMT-5)
	world.acks.acknowledge("inference:engy", 2)
	testInferErrorOf(t, world.infer(t, testInferRequest("engy-glm-5.2-off", "")), InferErrorDisclosureRequired)

	runId := NewId()
	world.asker.attached[runId] = true
	world.asker.answer = func(ask *InferDisclosureAsk) (bool, error) {
		world.acks.acknowledge(ask.DisclosureId, ask.DisclosureVersion)
		return true, nil
	}
	for _, model := range testModelTiersModels() {
		if err := world.infer(t, testInferRunRequest(model, runId)); err != nil {
			t.Errorf("%s after the page: %v", model, err)
		}
	}
	if asks := world.asker.asked(); len(asks) != 1 || asks[0].DisclosureId != ComputeDisclosureIdModelTiers {
		t.Fatalf("asked %d times", len(asks))
	}
}

// PMT-2: a plan and a key ask nothing of their own at a call, and still need the text the person accepted as they
// connected it, at any version; the network's acceptance never stands for it.
func TestModelTiersPlanTextStaysWithItsSignIn(t *testing.T) {
	world := newTestModelTiersWorld(t, nil)
	checker := newInferSourceChecker(world.settings, world.sources, nil)
	policy := world.policy.policy
	policy.Disclosure("plan:chatgpt").Version = 3
	call := &InferCall{Name: "chatgpt-model", Entry: &InferCatalogEntry{Kind: InferCatalogKindPlan, Provider: "chatgpt", Label: ComputeLabelNone}, Request: testInferRequest("chatgpt-model", "")}
	world.acks.acknowledge(ComputeDisclosureIdModelTiers, 1)
	refused := testInferErrorOf(t, checker.checkDisclosure(t.Context(), call, policy), InferErrorDisclosureRequired)
	if refused.DisclosureId != "plan:chatgpt" {
		t.Fatalf("a plan nobody connected waits for %s", refused.DisclosureId)
	}
	world.acks.acknowledge("plan:chatgpt", 1)
	if err := checker.checkDisclosure(t.Context(), call, policy); err != nil {
		t.Fatalf("a newer text of a connected plan asked at a call: %v", err)
	}
	world.acks.scope = InferAcknowledgmentNetwork
	testInferErrorOf(t, checker.checkDisclosure(t.Context(), call, policy), InferErrorDisclosureRequired)
}

// Every set of switches a person or a network may have, none left out.
func testModelTiersSets() [][]ModelTier {
	sets := [][]ModelTier{}
	for bits := 1; bits < 1<<len(ModelTiersAll()); bits++ {
		set := []ModelTier{}
		for i, tier := range ModelTiersAll() {
			if bits&(1<<i) != 0 {
				set = append(set, tier)
			}
		}
		sets = append(sets, set)
	}
	return sets
}

// PMT-3 and PMT-4: for each set of switches of the person and of the network, a model runs only where both have its tier
// on, a refused one is refused before anything is sent, and it is refused by tier. A network's switch that is off is
// named as the network's.
func TestModelTiersOffMeansOff(t *testing.T) {
	models := testModelTiersModels()
	models["local"] = "local-gemma-4-e4b-off"
	for _, person := range testModelTiersSets() {
		for _, network := range testModelTiersSets() {
			world := newTestModelTiersWorld(t, func(world *testInferCheckWorld) {
				world.key.read.Key.Tiers = person
				world.block.network.Tiers = network
				world.acks.versions[ComputeDisclosureIdModelTiers] = 1
			})
			for tier, model := range models {
				if tier == "local" {
					tier = ModelTierEnterprise
				}
				before := world.dispatched()
				err := world.infer(t, testInferRequest(model, ""))
				if slices.Contains(person, tier) && slices.Contains(network, tier) {
					if err != nil || world.dispatched() != before+1 {
						t.Errorf("person %v, network %v: %s: %v", person, network, model, err)
					}
					continue
				}
				refused := testInferErrorOf(t, err, InferErrorModelRefused)
				if refused.Reason != string(ComputeModelRuleTier) || world.dispatched() != before {
					t.Errorf("person %v, network %v: %s refused as %q", person, network, model, refused.Reason)
				}
				if strings.Contains(refused.Message, "your network") == slices.Contains(network, tier) {
					t.Errorf("person %v, network %v: %q names the wrong switch", person, network, refused.Message)
				}
			}
		}
	}
}

// PMT-3: a switch that goes off while a run is under way refuses its next call, and one that goes off while the page is
// asked refuses the call that asked.
func TestModelTiersOffStopsARun(t *testing.T) {
	world := newTestModelTiersWorld(t, func(world *testInferCheckWorld) { world.acks.versions[ComputeDisclosureIdModelTiers] = 1 })
	runId := NewId()
	if err := world.infer(t, testInferRunRequest("engy-glm-5.2-off", runId)); err != nil {
		t.Fatal(err)
	}
	world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Tiers: []ModelTier{ModelTierEnterprise, ModelTierLight}}}
	refused := testInferErrorOf(t, world.infer(t, testInferRunRequest("engy-glm-5.2-off", runId)), InferErrorModelRefused)
	if refused.Reason != string(ComputeModelRuleTier) || world.dispatched() != 1 {
		t.Fatalf("the next call: %+v, %d sent", refused, world.dispatched())
	}

	asked := newTestModelTiersWorld(t, func(world *testInferCheckWorld) {
		world.asker.attached[runId] = true
		world.asker.answer = func(ask *InferDisclosureAsk) (bool, error) {
			world.acks.acknowledge(ask.DisclosureId, ask.DisclosureVersion)
			world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Tiers: []ModelTier{ModelTierEnterprise}}}
			return true, nil
		}
	})
	testInferErrorOf(t, asked.infer(t, testInferRunRequest("engy-glm-5.2-off", runId)), InferErrorModelRefused)
	if asked.dispatched() != 0 {
		t.Fatal("a tier turned off on the page was used")
	}
}

// PMT-3: no run moves to another tier by itself (D-PMT-6). A company of another pill is no alternate for a model, though the
// person named it, both tiers are on and the hardware's label is the same; and where the model's tier is off, no alternate
// answers in its place.
func TestModelTiersAlternateKeepsItsTier(t *testing.T) {
	const primaryName, otherName = "tinfoil-gpt-oss-120b-high", "chutes-gpt-oss-120b-high"
	alternates := map[string][]string{primaryName: {otherName}}
	world := newTestModelTiersWorld(t, func(world *testInferCheckWorld) {
		policy := world.policy.policy
		policy.Custody = append(policy.Custody, &ComputePolicyCustody{Provider: "chutes", Registry: "registry.example"})
		chutes := policy.Providers[slices.IndexFunc(policy.Providers, func(line *ComputePolicyProvider) bool { return line.Id == "chutes" })]
		chutes.Label = ComputeLabelA1
		chutes.Models = append(chutes.Models, &ComputePolicyModel{Model: "gpt-oss-120b", ProviderModelId: "gpt-oss"})
		world.acks.versions[ComputeDisclosureIdModelTiers] = 1
		world.key.read.Key.Alternates = alternates
	})
	// both rows as the device's catalog joins them with the signed policy, from which alone each has its pill
	policy := world.policy.policy
	policy.signature = []byte("fixture")
	catalog := world.router.remoteCatalog.(*testInferRemoteCatalog)
	catalog.entries = nil
	for _, provider := range []string{"tinfoil", "chutes"} {
		policy.Provider(provider).Profiles = []*ComputePolicyProfile{{Id: provider + "-profile", ExpiresMs: policy.NotAfterMs}}
		row := &InferCatalogAnswerEntry{Entry: testInferRemoteEntry(provider, "gpt-oss-120b", ComputeLabelA1, InferEffortLow, InferEffortHigh)}
		joined := inferJoinCatalogEntry(row, policy, world.policy.now)
		if joined == nil || joined.Unavailable != "" {
			t.Fatalf("the row of %s under the policy: %+v", provider, joined)
		}
		catalog.entries = append(catalog.entries, joined)
	}
	primary, err := world.router.brokerCatalog(t.Context()).Resolve(primaryName, "")
	if err != nil {
		t.Fatal(err)
	}
	if other, err := world.router.brokerCatalog(t.Context()).Resolve(otherName, ""); err != nil || other.Entry.Label != primary.Entry.Label ||
		primary.Entry.modelTier() != ModelTierEnterprise || other.Entry.modelTier() != ModelTierLight {
		t.Fatalf("the two companies: %+v and %+v, %v", primary, other, err)
	}
	if route := world.router.nextAlternate(t.Context(), primary, nil); route != nil {
		t.Errorf("%s answers for %s, which has another pill", route.Name, primaryName)
	}
	// nothing but the pill kept it out
	world.policy.policy.tierLine("inference:chutes").Tier = ModelTierEnterprise
	if route := world.router.nextAlternate(t.Context(), primary, nil); route == nil || route.Name != otherName {
		t.Fatalf("the alternate of the same tier is %+v", route)
	}
	world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Alternates: alternates, Tiers: []ModelTier{ModelTierLight, ModelTierNotPrivate}}}
	if route := world.router.nextAlternate(t.Context(), primary, nil); route != nil {
		t.Errorf("%s answers where the tier is off", route.Name)
	}
	refused := testInferErrorOf(t, world.infer(t, testInferRequest(primaryName, "")), InferErrorModelRefused)
	if refused.Reason != string(ComputeModelRuleTier) || world.dispatched() != 0 {
		t.Errorf("a model whose tier is off: %+v, %d sent", refused, world.dispatched())
	}
}

// PMT-3: each search engine goes by its own pill, whoever has a tier off (owner decision 1557): Brave answers with Not
// private off and Parallel is left out, whatever the person chose; Parallel alone with Privacy light off; and none with
// both off. A search that nobody may answer is refused before anything is asked or sent, and the agent is told whose
// decision it is and not to try again.
func TestModelTiersOffStopsWebSearch(t *testing.T) {
	line := &WebSearchPolicyLine{Engines: []*WebSearchPolicyEngine{{Engine: WebSearchEngineBrave, Tier: ModelTierLight}, {Engine: WebSearchEngineParallel, Tier: ModelTierNotPrivate}}}
	tiers := map[string]ModelTier{WebSearchEngineBrave: ModelTierLight, WebSearchEngineParallel: ModelTierNotPrivate}
	for _, on := range testModelTiersSets() {
		for _, chosen := range []string{"", WebSearchEngineBrave, WebSearchEngineParallel} {
			want, wantOff := []string{}, []string{}
			for _, engine := range WebSearchEngines {
				switch {
				case chosen != "" && chosen != engine:
				case slices.Contains(on, tiers[engine]):
					want = append(want, engine)
				default:
					wantOff = append(wantOff, engine)
				}
			}
			for whose, gate := range map[string]*ComputeModelGate{
				"the person's":  NewComputeModelGate(nil, &HarnessModelsKeyRead{Key: &HarnessModelsKey{Tiers: on}}, nil),
				"the network's": NewComputeModelGate(&ComputeNetworkModels{Floor: ComputeLabelNone, Providers: []string{"*"}, Tiers: on}, nil, nil),
			} {
				tool := &WebSearchTool{network: &testWebSearchNetwork{search: &ComputeSearchPolicy{Enabled: true, chosen: chosen, allowsTier: gate.AllowsSearch}}}
				may, err := tool.checkNetwork(t.Context(), line, "fast", "")
				if len(want) == 0 {
					if WebSearchErrorCode(err) != WebSearchCodeSearchOff || !errors.Is(err, ErrComputeModelRefused) || !strings.Contains(err.Error(), "Don't try again") {
						t.Errorf("%s tiers %v, chosen %q: refused as %v", whose, on, chosen, err)
					}
				} else if err != nil || !slices.Equal(may.engines, want) || !slices.Equal(may.tierOff, wantOff) {
					t.Errorf("%s tiers %v, chosen %q: %+v, %v; want %v without %v", whose, on, chosen, may, err, want, wantOff)
				}
				for engine, tier := range tiers {
					if (tool.allowsTier(t.Context(), tier) == nil) != slices.Contains(on, tier) {
						t.Errorf("%s tiers %v: right before it's asked, %s is taken as another", whose, on, engine)
					}
				}
			}
		}
	}
	// tee_only is Not private off, so Brave goes on
	gate := NewComputeModelGate(nil, &HarnessModelsKeyRead{Key: &HarnessModelsKey{TeeOnly: true}}, nil)
	tool := &WebSearchTool{network: &testWebSearchNetwork{search: &ComputeSearchPolicy{Enabled: true, allowsTier: gate.AllowsSearch}}}
	if may, err := tool.checkNetwork(t.Context(), line, "fast", ""); err != nil || !slices.Equal(may.engines, []string{WebSearchEngineBrave}) {
		t.Errorf("under tee_only: %+v, %v", may, err)
	}
	// a Team's floor counts as Not private off, whatever its tiers say, and the agent is told that it is the Team's
	for _, floor := range []ComputeLabel{ComputeLabelAp, ComputeLabelA1, ComputeLabelA2} {
		gate := NewComputeModelGate(&ComputeNetworkModels{Floor: floor, Providers: []string{"*"}}, &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}, nil)
		tool := &WebSearchTool{network: &testWebSearchNetwork{search: &ComputeSearchPolicy{Enabled: true, allowsTier: gate.AllowsSearch}}}
		if may, err := tool.checkNetwork(t.Context(), line, "fast", ""); err != nil || !slices.Equal(may.engines, []string{WebSearchEngineBrave}) || !slices.Equal(may.tierOff, []string{WebSearchEngineParallel}) {
			t.Errorf("under a floor of %s: %+v, %v", floor, may, err)
		}
		tool = &WebSearchTool{network: &testWebSearchNetwork{search: &ComputeSearchPolicy{Enabled: true, chosen: WebSearchEngineParallel, allowsTier: gate.AllowsSearch}}}
		if _, err := tool.checkNetwork(t.Context(), line, "fast", ""); WebSearchErrorCode(err) != WebSearchCodeSearchOff || !strings.Contains(err.Error(), "your network lets nothing that is Not private read your work") {
			t.Errorf("under a floor of %s, Parallel chosen: %v", floor, err)
		}
	}
	// settings that don't read let nobody read a search
	tool = &WebSearchTool{network: &testWebSearchNetwork{search: &ComputeSearchPolicy{Enabled: true, refused: ErrHarnessConfigUnreadable}}}
	if _, err := tool.checkNetwork(t.Context(), line, "fast", ""); WebSearchErrorCode(err) != WebSearchCodeSearchOff || !errors.Is(err, ErrHarnessConfigUnreadable) {
		t.Errorf("under unread settings: %v", err)
	}
	if tool.allowsTier(t.Context(), ModelTierLight) == nil {
		t.Error("unread settings let an engine be asked")
	}
}

// PMT-3: no enclave is reviewed, launched or started where its tier is off, or before the page is accepted, and the
// review carries the pill where it stands.
func TestModelTiersOffStopsAnEnclave(t *testing.T) {
	test := newTestEnclaveLaunch(t, true)
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1", Role: "agents"}
	check := test.launch.check
	test.launch.check = func(ctx context.Context, id string, label string) (*ComputeDisclosureVerdict, error) {
		return nil, &ComputeModelRefusedError{Rule: ComputeModelRuleTier, Reason: "Privacy light is off in your model settings"}
	}
	if review, err := test.launch.Plan(t.Context(), spec); review != nil || !errors.Is(err, ErrComputeModelRefused) {
		t.Fatalf("a tier that is off: %+v, %v", review, err)
	}
	page := &ComputeDisclosureVerdict{Id: ComputeDisclosureIdModelTiers, Version: 4, Asks: true, Scope: ComputeDisclosureScopePerson, Askable: true}
	verdict := test.verdict
	verdict.Covered, verdict.Acknowledged, verdict.Page, verdict.tier = false, 0, page, ModelTierLight
	test.launch.check = func(ctx context.Context, id string, label string) (*ComputeDisclosureVerdict, error) {
		return &verdict, nil
	}
	var required *DisclosureRequiredError
	if review, err := test.launch.Plan(t.Context(), spec); review != nil || !errors.As(err, &required) || required.Id != ComputeDisclosureIdModelTiers || required.Version != 4 {
		t.Fatalf("before the page: %+v, %v", review, err)
	}
	accepted := test.verdict
	accepted.Page, accepted.tier = page, ModelTierLight
	test.launch.check = func(ctx context.Context, id string, label string) (*ComputeDisclosureVerdict, error) {
		return &accepted, nil
	}
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil || review.Tier != ModelTierLight || review.NeedsDisclosure {
		t.Fatalf("after the page: %+v, %v", review, err)
	}
	// turned off between the review and the start
	test.launch.check = func(ctx context.Context, id string, label string) (*ComputeDisclosureVerdict, error) {
		return nil, &ComputeModelRefusedError{Rule: ComputeModelRuleTier, Reason: "off"}
	}
	if err := test.launch.recheck(t.Context(), spec, *review); !errors.Is(err, ErrComputeModelRefused) {
		t.Fatalf("a launch after the tier went off: %v", err)
	}
	test.launch.check = check
	other := errors.New("another refusal")
	if enclaveTierRefusalOr(ErrHarnessRpcRefused, other) != other || !errors.Is(enclaveTierRefusalOr(&ComputeModelRefusedError{Rule: ComputeModelRuleTier}, other), ErrComputeModelRefused) ||
		!errors.Is(enclaveTierRefusalOr(required, other), ErrDisclosureRequired) {
		t.Fatal("a way into an enclave hides why it is refused")
	}
}

// PMT-4: the network's tiers reach the broker in the signed rows, in one order, absent where every one is on; a word no
// reader knows allows nothing. The exception for the EEA and the UK stays its Owner's word whatever the switches say.
func TestModelTiersNetworkLimit(t *testing.T) {
	block := testComputeBlockParsed(t, `{"compute":{"tiers":["light","enterprise"]}}`)
	if rows := aclTierRows(block.Tiers); !slices.Equal(rows, []string{"enterprise", "light"}) {
		t.Fatalf("rows %v", rows)
	}
	if aclTierRows(nil) != nil || aclTierRows(ModelTiersAll()) != nil || ComputeRowsTiers(nil) != nil {
		t.Fatal("every tier on isn't left out")
	}
	if tiers := ComputeRowsTiers(&protocol.AclComputeRows{Tiers: []string{"later"}}); tiers == nil || len(tiers) != 0 {
		t.Fatalf("an unknown word reads %v", tiers)
	}
	if !cathedralPolicyAllows(&protocol.AclComputeRows{}, "cpu-2") || cathedralPolicyAllows(&protocol.AclComputeRows{Tiers: []string{"enterprise", "not_private"}}, "cpu-2") {
		t.Fatal("the broker's create rule doesn't follow Privacy light")
	}
	for _, source := range []string{`{"compute":{"tiers":[]}}`, `{"compute":{"tiers":["best"]}}`, `{"compute":{"tiers":["light","light"]}}`} {
		if _, err := ParseAclPolicy([]byte(source)); err == nil {
			t.Errorf("%s was saved", source)
		}
	}
	network := NewComputePolicyView(block, true).NetworkModels()
	if gate := NewComputeModelGate(network, nil, nil); gate.AllowsTier(ModelTierNotPrivate) == nil || gate.AllowsTier(ModelTierLight) != nil {
		t.Fatal("a member turned on what the network has off")
	}
	if reason := inferTeePlacementOf(network, nil).refusal(nil); !strings.Contains(reason, "anonymous_eu") {
		t.Fatalf("Privacy light on lets an unnamed holder through in the EEA: %q", reason)
	}
}

// PMT-5: tee_only reads as Not private off, on every surface and for the gate, and the first change of the switches takes
// its place. A network that said anonymous_private false keeps private runs from unnamed holders until its tiers are
// set.
func TestModelTiersOldSettingsCarryOver(t *testing.T) {
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	key, _, err := ParseHarnessModelsKey(json.RawMessage(`{"tee_only":true}`), true, settings, infer)
	if err != nil {
		t.Fatal(err)
	}
	private := []ModelTier{ModelTierEnterprise, ModelTierLight}
	if !slices.Equal(key.TiersOn(), private) {
		t.Fatalf("tee_only reads %v", key.TiersOn())
	}
	if shown := InferModelsSettingsOf(key, &HarnessModelsKeyRead{Key: key}); !slices.Equal(shown.Tiers, private) || !shown.TeeOnly {
		t.Fatalf("shown %v", shown.Tiers)
	}
	if NewComputeModelGate(nil, &HarnessModelsKeyRead{Key: key}, infer).AllowsTier(ModelTierNotPrivate) == nil {
		t.Fatal("the gate lets Not private through under tee_only")
	}
	all := ModelTiersAll()
	if err := (&InferModelsChange{Tiers: &all}).Apply(key); err != nil || key.TeeOnly || !slices.Equal(key.TiersOn(), all) {
		t.Fatalf("the switch turned on: %+v, %v", key, err)
	}
	none := []ModelTier{}
	if err := (&InferModelsChange{Tiers: &none}).Apply(key); err == nil {
		t.Fatal("every tier was turned off")
	}
	older := NewComputePolicyView(testComputeBlockParsed(t, `{"compute":{"anonymous_private":false}}`), true).NetworkModels()
	older.outsideEuAndUk = true
	placement := inferTeePlacementOf(older, nil)
	if placement.refusal(nil) != "" {
		t.Fatal("a run without private data is refused")
	}
	if placement.private = true; placement.refusal(nil) == "" {
		t.Fatal("a private run reached a machine whose holder isn't named")
	}
	seen := NewComputePolicyView(testComputeBlockParsed(t, `{"compute":{"anonymous_private":false,"tiers":["enterprise","light"]}}`), true).NetworkModels()
	if seen.PrivateNamedOnly {
		t.Fatal("the older word still holds after the tiers were set")
	}
}

// The page is the signed policy's words and companies, with the person's and the network's switches: three tiers in
// order, a row for each company whether its tier is on or not, and a mark on one that joined since it was last opened.
func TestModelTiersPageRead(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	policy := testModelTiersPolicy()
	world.source.policy = policy
	component := &computeDisclosureComponent{sidecar: &Sidecar{log: NewNoopLogger()}, settings: world.registry.Settings(), registry: world.registry,
		acks: world.acks, marks: world.marks, check: world.check}
	world.marks.clock = world.clock
	network := DefaultComputeNetworkModels()
	network.Tiers = []ModelTier{ModelTierEnterprise, ModelTierLight}
	read := &HarnessModelsKeyRead{Key: &HarnessModelsKey{Tiers: []ModelTier{ModelTierLight, ModelTierNotPrivate}}}
	page, err := component.tiersPage("de", network, read, ModelTiersAcceptedByPerson, 0)
	if err != nil {
		t.Fatal(err)
	}
	if page.Accepted || page.AcceptedBy != "" || !page.CanAccept || !page.CanSet || page.Title != "Wer deine Arbeit lesen kann" || page.Note != "de what a model reads" ||
		page.Text.Id != ComputeDisclosureIdModelTiers || page.Text.Version != 1 || page.Text.Locale != "de" || len(page.Tiers) != 3 {
		t.Fatalf("page %+v, text %+v", page, page.Text)
	}
	count := 0
	for i, want := range []struct {
		text              string
		on, used, teamOff bool
		companies         []string
	}{
		{text: "de enterprise", on: false, used: false, teamOff: false, companies: []string{"own_device Local models", "model Tinfoil", "own_cloud Google Cloud"}},
		{text: "de light", on: true, used: true, teamOff: false, companies: []string{"model Chutes", "enclave Cathedral", "search Brave"}},
		{text: "de not private", on: true, used: false, teamOff: true, companies: []string{"model engy", "plan ChatGPT", "harness Claude Code", "search Parallel", "key Provider keys"}},
	} {
		state, companies := page.Tiers[i], []string{}
		for _, company := range state.Companies {
			companies = append(companies, company.Kind+" "+company.Name)
			if (company.OffRule != "") != (company.DisclosureId == "inference:chutes") {
				t.Errorf("%s: off rule %q", company.Name, company.OffRule)
			}
		}
		count += len(companies)
		if state.Tier != ModelTiersAll()[i] || state.Text != want.text || state.On != want.on || state.Used != want.used || state.NetworkOff != want.teamOff || !slices.Equal(companies, want.companies) {
			t.Errorf("tier %d: %+v, companies %v", i, state, companies)
		}
	}
	if count != len(policy.Tiers) {
		t.Errorf("%d companies of %d", count, len(policy.Tiers))
	}
	if page, err = component.tiersPage("en", network, read, ModelTiersAcceptedBySponsor, 1); err != nil || !page.Accepted || page.AcceptedBy != ModelTiersAcceptedBySponsor || page.CanAccept || page.CanSet {
		t.Fatalf("a sponsor's page: %+v, %v", page, err)
	}
	// a company that joins after the page was opened is new until it is opened again
	if err := world.marks.opened(ComputeDisclosureIdModelTiers, 1, nil); err != nil {
		t.Fatal(err)
	}
	policy.tierLine("inference:engy").SinceMs = world.clock.Now().Add(time.Hour).UnixMilli()
	policy.tierLine("inference:chutes").SinceMs = world.clock.Now().Add(-time.Hour).UnixMilli()
	if page, err = component.tiersPage("en", network, read, ModelTiersAcceptedByPerson, 1); err != nil || !page.Tiers[2].Companies[0].New || page.Tiers[1].Companies[0].New {
		t.Fatalf("the new marks: %v", err)
	}
	// unread settings use none
	if page, err = component.tiersPage("en", network, &HarnessModelsKeyRead{Unreadable: true}, ModelTiersAcceptedByPerson, 1); err != nil || page.Tiers[1].On || page.Tiers[1].Used {
		t.Fatalf("settings that don't read: %v", err)
	}
	// a policy from before the page has none, and its providers ask as they did
	world.source.policy = testDisclosurePolicy(t)
	if _, err := component.tiersPage("en", network, read, ModelTiersAcceptedByPerson, 0); !errors.Is(err, ErrComputeDisclosureNotCarried) {
		t.Fatalf("without the page: %v", err)
	}
}
