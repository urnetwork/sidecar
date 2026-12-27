//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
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
	address := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyCustom, Label: "work", Address: "https://models.acme-hosting.example.com/v1"}, "workkey", unpriced)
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
	if entry.DisclosureId() != "key:custom" || entry.Key.Reader != "models.acme-hosting.example.com" || !entry.Key.WindowAssumed || entry.ContextWindow != 32_768 ||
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
