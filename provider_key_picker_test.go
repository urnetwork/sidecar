//go:build !ios_extension && !sidecar_http && !js

// A person's own keys in the picker and under a run's cap, which no page build has.

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The picker's group of keys stands after the plans and before the providers paid out of the balance, says whose key
// pays and what it costs, and nothing in it is recommended, tagged or put beside another as a mentor.
func TestProviderKeyPickerGroup(t *testing.T) {
	const worker, mentor = "chutes-qwen3.8-27b-tee-high", "chatgpt-gpt-6.2-sol-high"
	settings, infer := DefaultProviderKeySettings(), DefaultInferSettings()
	price := &ProviderKeyPrice{InputNanoUsdPerMillion: 4_000_000_000, OutputNanoUsdPerMillion: 20_000_000_000}
	base, err := newInferCatalog(nil, nil, "", infer)
	if err != nil {
		t.Fatal(err)
	}
	catalog := providerKeyJoin(base, []*ProviderKeyEntry{
		testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey", testProviderKeyModel("claude-opus-5-5", price)),
		testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyCustom, Label: "work", Address: "https://models.acme-hosting.example.com/v1"}, "workkey", testProviderKeyModel("qwen3-8-27b", nil)),
	}, "", settings)
	listing := InferModelsListingOf(catalog, nil, nil, nil)
	if len(listing.Entries) != 2 || listing.Recommended != "" || listing.Entries[0].Signed || listing.Entries[0].Key == nil || listing.Entries[0].Key.Price == nil {
		t.Fatalf("the listing %+v", listing.Entries)
	}
	listing.Entries = append(listing.Entries,
		&InferModelsEntry{Name: worker, Provider: "chutes", Kind: InferCatalogKindTee, Signed: true},
		&InferModelsEntry{Name: mentor, Provider: "chatgpt", Kind: InferCatalogKindPlan, Signed: true},
		&InferModelsEntry{Name: "engy-glm-5.2-high", Provider: "engy", Kind: InferCatalogKindDirect})
	view, err := BuildInferPicker(listing, testPickerTable(t, worker, mentor), PickerFiles, true, "")
	if err != nil {
		t.Fatal(err)
	}
	groups := []string{}
	for _, row := range view.Rows {
		if !slices.Contains(groups, row.Group) {
			groups = append(groups, row.Group)
		}
	}
	if want := []string{"In verified hardware", "Your plans", "Your keys", "Providers that see your work"}; !slices.Equal(groups, want) {
		t.Errorf("the groups %v, want %v", groups, want)
	}
	for id, want := range map[string][2]string{
		"anthropickey-claude-opus-5-5-high": {"Anthropic sees it", "On your Anthropic key · $4 in / $20 out per M"},
		"workkey-qwen3-8-27b-high":          {"models.acme-hosting.example.com sees it", `On your "work" key · price unknown`},
	} {
		row := view.Entry(id)
		if row == nil || row.Privacy != want[0] || row.Price != want[1] || row.Tag.Display != "" || row.Tag.Recommended || row.SuggestedMentor != nil || slices.Contains(view.Recommendations, id) {
			t.Errorf("%s: %+v", id, row)
		}
	}
}

// A run's cap counts a key's calls at their price, the turn's line says whose key pays, and the run's cost body, which a
// Team may read, never holds one.
func TestProviderKeyRunCapAndRecord(t *testing.T) {
	price := testProviderKeyPrice(2_000_000_000)
	entry := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey", testProviderKeyModel("claude-opus-5-5", price)).
		catalogEntries(DefaultProviderKeySettings(), DefaultInferSettings())[0]
	budgets := &sidecarRunBudgets{}
	// 200,000 tokens in and 32,000 out at $2 a million
	if worst, priced := budgets.WorstCase(entry); !priced || worst != 464_000_000 || !harnessRunBudgetBinds(entry) {
		t.Errorf("the worst case %d, %v", worst, priced)
	}
	if billing := harnessMeterBilling(entry); billing != harnessMeterKey {
		t.Errorf("billing %q", billing)
	}
	meter := &HarnessTurnMeter{Turn: 2, ContextWindow: 200_000, RunNanoUsd: 1_840_000_000, Billing: harnessMeterKey, BudgetLeft: &HarnessMeterBudget{Period: "run", NanoUsd: 8_160_000_000}}
	if text := meter.PersonText(); !strings.Contains(text, "| about $1.84, on your key | budget left $8.16 (run) |") {
		t.Errorf("the line %q", text)
	}
	raw, err := json.Marshal(meter)
	if err != nil || harnessReadTurnMeter(raw) == nil {
		t.Errorf("a recorded meter of a key doesn't read: %v", err)
	}

	started := time.Date(2027, time.March, 1, 12, 0, 0, 0, time.UTC)
	call := &InferCall{Entry: entry, Effort: InferEffortHigh, Name: entry.Name(InferEffortHigh)}
	body, err := InferModelCall(&InferModelCallArgs{Call: call, Usage: &InferUsage{InputTokens: 100, OutputTokens: 20, ChargeNanoUsd: 240_001}, CatalogVersion: 7, StartedAt: started})
	if err != nil {
		t.Fatal(err)
	}
	if body.GetRoute() != RecordModelCallRouteKey || body.GetReportedMicroUsd() != 241 || body.GetCatalogVersion() != 0 || body.GetExit() != string(ModelEgressDevice) || body.GetTier() != "" {
		t.Errorf("the receipt %v", body)
	}
	cost := &RecordRunCost{}
	cost.AddCall(body, nil)
	if len(cost.Usage) != 0 {
		t.Errorf("a key's call in the run's cost body: %v", cost.Usage)
	}
	for name, body := range map[string]*protocol.ModelCallBody{
		"a key's route at another provider": {Model: "m", Provider: "engy", Route: RecordModelCallRouteKey},
		"another route at a key":            {Model: "m", Provider: "anthropickey", Route: RecordModelCallRouteDirect},
		"a broker's catalog":                {Model: "m", Provider: "anthropickey", Route: RecordModelCallRouteKey, CatalogVersion: 2},
	} {
		if err := RecordBodyValidate(RecordKindModelCall, body); err == nil {
			t.Errorf("%s passes", name)
		}
	}

	entry.Key.Price = nil
	if _, priced := budgets.WorstCase(entry); priced || harnessMeterBilling(entry) != harnessMeterKeyUnpriced {
		t.Error("an unknown price counts as one")
	}
	meter.Billing, meter.BudgetLeft = harnessMeterKeyUnpriced, nil
	if text := meter.PersonText(); !strings.Contains(text, "| on your key, price unknown |") || strings.Contains(text, "$") {
		t.Errorf("the line without a price %q", text)
	}
}
