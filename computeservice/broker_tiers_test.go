// The privacy tiers at the broker (DESIGN-COMPUTE §59): the network's switches over a protected model, and the pills and
// words of the public answer.
package computeservice

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// A signed policy with the page and a line for each company.
func testBrokerTiersPolicy() *sidecar.ComputePolicy {
	policy := &sidecar.ComputePolicy{
		Version:   1,
		Providers: []*sidecar.ComputePolicyProvider{{Id: "chutes", Label: sidecar.ComputeLabelAp, Models: []*sidecar.ComputePolicyModel{{Model: "chutes-test-model-27b", ProviderModelId: "chute-test-0001"}}}},
	}
	for id, tier := range map[string]sidecar.ModelTier{
		"inference:chutes": sidecar.ModelTierLight, "inference:engy": sidecar.ModelTierNotPrivate, "search:parallel": sidecar.ModelTierNotPrivate,
		"search:brave":      sidecar.ModelTierLight,
		"enclave:cathedral": sidecar.ModelTierLight, "enclave:gcp": sidecar.ModelTierEnterprise,
	} {
		policy.Disclosures = append(policy.Disclosures, &sidecar.ComputePolicyDisclosure{Id: id, Version: 1})
		policy.Tiers = append(policy.Tiers, &sidecar.ComputePolicyTier{Id: id, Tier: tier, Name: "name of " + id, SinceMs: time.Unix(1_790_000_000, 0).UnixMilli()})
	}
	policy.Disclosures = append(policy.Disclosures, &sidecar.ComputePolicyDisclosure{Id: sidecar.ComputeDisclosureIdModelTiers, Version: 2, Locales: []*sidecar.ComputePolicyDisclosureText{
		{Locale: "en", Summary: "title", Private: []string{"enterprise"}, Exposed: []string{"light", "not private", "note"}},
	}})
	return policy
}

// PMT-4: the broker holds a protected model to the network's switches itself, so a changed app gets no further than an
// honest one. No switches allow it, a set without its tier or with an unknown word doesn't.
func TestComputeTeeAdmissionFollowsTheNetworksTiers(t *testing.T) {
	policy := testBrokerTiersPolicy()
	name := &sidecar.InferModelName{Provider: "chutes", Model: "chutes-test-model-27b"}
	for _, c := range []struct {
		name    string
		tiers   []string
		allowed bool
	}{
		{"no switches", nil, true},
		{"light on", []string{"enterprise", "light"}, true},
		{"enterprise alone", []string{"enterprise"}, false},
		{"light off", []string{"enterprise", "not_private"}, false},
		{"a word of a later release", []string{"later"}, false},
	} {
		rows := &protocol.AclComputeRows{Providers: []string{"*"}, Tiers: c.tiers}
		err := computeTeeNetworkAllows(rows, policy, name, "chutes-chutes-test-model-27b-low", sidecar.ComputeLabelAp)
		if (err == nil) != c.allowed {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// a model the policy doesn't list is Not private, whatever its catalog row says of its hardware
	rows := &protocol.AclComputeRows{Providers: []string{"*"}, Tiers: []string{"enterprise", "light"}}
	if computeTeeNetworkAllows(rows, policy, &sidecar.InferModelName{Provider: "chutes", Model: "another"}, "chutes-another-low", sidecar.ComputeLabelAp) == nil {
		t.Error("a model outside the signed policy was let through as Privacy light")
	}
}

// PMT-1: ur.io's rows take their pills from the signed policy, and none without its page.
func TestComputePriceListShowsThePolicysTiers(t *testing.T) {
	list := func(policy *sidecar.ComputePolicy) *model.ComputePriceList {
		t.Helper()
		list, err := model.ComputePriceListOf(&model.ComputePriceListArgs{
			Catalog: &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{{
				Provider: "chutes", Model: "chutes-test-model-27b", ProviderModelId: "chute-test-0001",
				Kind:                   protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
				InputNanoUsdPerMillion: 12_000_000, CachedInputNanoUsdPerMillion: 2_000_000, OutputNanoUsdPerMillion: 18_000_000,
			}}},
			Policy:        policy,
			SearchNanoUsd: map[string]int64{sidecar.WebSearchEngineBrave: 6_000_000, sidecar.WebSearchEngineParallel: 12_000_000},
		})
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	shown := list(testBrokerTiersPolicy())
	if len(shown.Models) != 1 || shown.Models[0].Tier != sidecar.ModelTierLight || shown.SearchTier != sidecar.ModelTierNotPrivate {
		t.Fatalf("rows %+v, a search %q", shown.Models, shown.SearchTier)
	}
	if len(shown.Searches) != 2 || shown.Searches[0].Tier != sidecar.ModelTierLight || shown.Searches[1].Tier != sidecar.ModelTierNotPrivate {
		t.Fatalf("each engine's pill: %+v", shown.Searches)
	}
	public := shown.PrivacyTiers
	if public == nil || public.Version != 2 || len(public.Locales) != 1 || len(public.Providers) != 6 {
		t.Fatalf("the page's words and companies: %+v", public)
	}
	for _, provider := range public.Providers {
		if !provider.Tier.Valid() || provider.Name == "" || provider.Kind == "" {
			t.Errorf("company %+v", provider)
		}
	}
	older := testBrokerTiersPolicy()
	older.Tiers, older.Disclosures = nil, nil
	if list := list(older); list.Models[0].Tier != "" || list.SearchTier != "" || list.Searches[0].Tier != "" || list.PrivacyTiers != nil {
		t.Fatalf("a policy without the page shows pills: %+v", list)
	}
}
