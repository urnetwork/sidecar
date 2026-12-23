//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A stored key as the store lists it, its models priced as given.
func testProviderKeyListed(source *ProviderKeySource, slug string, models ...*ProviderKeyModel) *ProviderKeyEntry {
	return &ProviderKeyEntry{RepoId: NewId(), Slug: slug, Source: source, State: ProviderKeyStateActive, Generation: 3,
		Choices: &ProviderKeyChoices{LimitNanoUsd: 20_000_000_000, Models: models}}
}

// The rows of an Anthropic key and of an address: the names say that a key pays, the price is what the person's choices
// hold, and an unknown one is null in JSON and never a zero.
func TestProviderKeyCatalogRows(t *testing.T) {
	settings, infer := DefaultProviderKeySettings(), DefaultInferSettings()
	priced := testProviderKeyModel("claude-opus-5-5", &ProviderKeyPrice{InputNanoUsdPerMillion: 4_000_000_000, OutputNanoUsdPerMillion: 20_000_000_000, Source: ProviderKeyPriceTable})
	unpriced := testProviderKeyModel("qwen3-8-27b", nil)
	unpriced.Window, unpriced.WindowAssumed, unpriced.MaxOutput, unpriced.Efforts = 32_768, true, 0, nil
	anthropic := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey", priced)
	address := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyCustom, Label: "work", Address: "https://models.acme-hosting.com/v1"}, "workkey", unpriced)
	catalog, err := newInferCatalog([]*InferCatalogEntry{testInferRemoteEntry("engy", "claude-opus-5-5", ComputeLabelNone, InferEffortHigh)}, nil, "", infer)
	if err != nil {
		t.Fatal(err)
	}
	catalog = providerKeyJoin(catalog, []*ProviderKeyEntry{anthropic, address}, "", settings)
	resolved, err := catalog.Resolve("anthropickey-claude-opus-5-5-high", "")
	if err != nil {
		t.Fatal(err)
	}
	entry := resolved.Entry
	if entry.Kind != InferCatalogKindKey || entry.Label != ComputeLabelNone || entry.DefaultEffort != InferEffortHigh || entry.DisclosureId() != "key:anthropic" ||
		entry.Remote != nil || entry.key.repoId != anthropic.RepoId || entry.key.generation != 3 || entry.key.modelId != "claude-opus-5-5" ||
		entry.Key.Name != "your Anthropic key" || entry.Key.Reader != "Anthropic" {
		t.Errorf("the key's entry %+v, %+v, %+v", entry, entry.Key, entry.key)
	}
	resolved, err = catalog.Resolve("workkey-qwen3-8-27b-off", "")
	if err != nil {
		t.Fatal(err)
	}
	entry = resolved.Entry
	if entry.DisclosureId() != "key:custom" || entry.Key.Reader != "models.acme-hosting.com" || !entry.Key.WindowAssumed || entry.ContextWindow != 32_768 ||
		entry.MaxOutput <= 0 || entry.ContextWindow < entry.MaxOutput {
		t.Errorf("the address's entry %+v, %+v", entry, entry.Key)
	}
	raw, err := json.Marshal(entry)
	if err != nil || !strings.Contains(string(raw), `"price":null`) || strings.Contains(string(raw), address.RepoId.String()) || strings.Contains(string(raw), "https://") {
		t.Errorf("an unknown price, or the binding, in %s: %v", raw, err)
	}
	if entry := catalog.nameEntries["engy-claude-opus-5-5-high"]; entry == nil || entry.Kind != InferCatalogKindDirect {
		t.Errorf("the same model from the balance: %+v", entry)
	}

	// nothing of a key whose source doesn't count, and one slug alone where one is asked for
	address.TypeAgain = true
	if rows := address.catalogEntries(settings, infer); len(rows) != 0 {
		t.Errorf("a key that has to be typed again has %d rows", len(rows))
	}
	address.TypeAgain = false
	base, err := newInferCatalog(nil, nil, "", infer)
	if err != nil {
		t.Fatal(err)
	}
	if one := providerKeyJoin(base, []*ProviderKeyEntry{anthropic, address}, "workkey", settings); len(one.entries) != 1 || one.entries[0].Provider != "workkey" {
		t.Errorf("%d rows for one slug", len(one.entries))
	}
	// of two keys for one slug the store's first counts
	second := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey", testProviderKeyModel("claude-haiku-5", nil))
	if one := providerKeyJoin(base, []*ProviderKeyEntry{anthropic, second}, "", settings); len(one.entries) != 1 || one.entries[0].key.repoId != anthropic.RepoId {
		t.Errorf("two keys for one slug: %d rows", len(one.entries))
	}
}

// No list from outside the person's store makes a key's row, and no other kind may take a name that says a key pays.
func TestProviderKeyCatalogRefusesOthers(t *testing.T) {
	infer := DefaultInferSettings()
	entry := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey", testProviderKeyModel("claude-opus-5-5", nil)).
		catalogEntries(DefaultProviderKeySettings(), infer)[0]
	if _, err := NewInferCatalog([]*InferCatalogEntry{entry}, infer); !errors.Is(err, ErrInferCatalogInvalid) {
		t.Errorf("a key's row from outside: %v", err)
	}
	named := testInferRemoteEntry("anthropickey", "claude-opus-5-5", ComputeLabelNone, InferEffortHigh)
	if _, err := NewInferCatalog([]*InferCatalogEntry{named}, infer); !errors.Is(err, ErrInferCatalogInvalid) {
		t.Errorf("a broker's row named as a key: %v", err)
	}
	for name, change := range map[string]func(entry *InferCatalogEntry){
		"another kind":           func(entry *InferCatalogEntry) { entry.Kind = InferCatalogKindDirect },
		"another slug":           func(entry *InferCatalogEntry) { entry.Provider = "engy" },
		"no binding":             func(entry *InferCatalogEntry) { entry.key = nil },
		"nothing said of it":     func(entry *InferCatalogEntry) { entry.Key = nil },
		"a TEE's label":          func(entry *InferCatalogEntry) { entry.Label = ComputeLabelA1 },
		"a TEE's mark in a name": func(entry *InferCatalogEntry) { entry.Model += "-tee" },
		"a broker's prices":      func(entry *InferCatalogEntry) { entry.Remote = &InferRemoteModel{ProviderModelId: "x"} },
	} {
		changed := entry.clone()
		if fault := changed.fault(infer); fault != "" {
			t.Fatalf("the unchanged row: %s", fault)
		}
		change(changed)
		if changed.fault(infer) == "" {
			t.Errorf("a row with %s passes", name)
		}
	}
}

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
		testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyCustom, Label: "work", Address: "https://models.acme-hosting.com/v1"}, "workkey", testProviderKeyModel("qwen3-8-27b", nil)),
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
		"workkey-qwen3-8-27b-high":          {"models.acme-hosting.com sees it", `On your "work" key · price unknown`},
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
	if text := meter.Text(); !strings.Contains(text, "| about $1.84, on your key | budget left $8.16 (run) |") {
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
	if text := meter.Text(); !strings.Contains(text, "| on your key, price unknown |") || strings.Contains(text, "$") {
		t.Errorf("the line without a price %q", text)
	}
}

// A provider of the same model paid out of the balance is no alternate of a key's model, nor the other way round, while
// two of the balance's are each other's.
func TestProviderKeyNoAlternates(t *testing.T) {
	keys := []*ProviderKeyEntry{testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey", testProviderKeyModel("glm-5.2", nil))}
	base, err := newInferCatalog([]*InferCatalogEntry{
		testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh),
		testInferRemoteEntry("deepinfra", "glm-5.2", ComputeLabelNone, InferEffortHigh),
	}, nil, "", DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	const key, engy, other = "anthropickey-glm-5.2-high", "engy-glm-5.2-high", "deepinfra-glm-5.2-high"
	catalog := providerKeyJoin(base, keys, "", DefaultProviderKeySettings())
	if _, err := inferAlternateCall(catalog, engy, other); err != nil {
		t.Fatalf("two providers of the balance: %v", err)
	}
	for _, pair := range [][2]string{{key, engy}, {engy, key}} {
		if _, err := inferAlternateCall(catalog, pair[0], pair[1]); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("%s beside %s: %v", pair[1], pair[0], err)
		}
	}
}
