//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
	"testing"
	"time"
)

// Each id becomes a name that says nothing its provider doesn't, that no picked model has and that never changes one of
// theirs; all of them stand in one catalog.
func TestProviderKeyPickNames(t *testing.T) {
	settings, now := DefaultProviderKeySettings(), time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	picked := []*ProviderKeyModel{}
	for _, test := range []struct{ id, name string }{
		{id: "qwen/qwen3.8-27b", name: "qwen3-8-27b"},
		// the same model of another maker, and one that differs only by a sign
		{id: "other/Qwen3.8-27b", name: "other-qwen3-8-27b"},
		{id: "other-qwen3.8:27b", name: "other-qwen3-8-27b-2"},
		// no key's model is in a TEE
		{id: "lab/secure-tee", name: "secure"},
		// glm at effort high would be a second reading of glm-high
		{id: "glm", name: "glm"},
		{id: "lab/glm-high", name: "lab-glm-high"},
		{id: "@cf/lab/model_v2", name: "lab-model-v2"},
	} {
		model, err := PickProviderKeyModel(ProviderKeyCustom, &ProviderKeyListed{Id: test.id, Fit: ProviderKeyFitUnknown}, picked, now, settings)
		if err != nil {
			t.Fatalf("%s: %v", test.id, err)
		}
		if model.Name != test.name || model.Id != test.id {
			t.Errorf("%s is named %s, want %s", test.id, model.Name, test.name)
		}
		if model.Window != 32_768 || !model.WindowAssumed || model.Price != nil {
			t.Errorf("%s: a window of %d and the price %+v, though nobody said", test.id, model.Window, model.Price)
		}
		picked = append(picked, model)
	}
	base, err := newInferCatalog(nil, nil, "", DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	entry := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyCustom, Label: "work", Address: "https://models.acme-hosting.example.com/v1"}, "workkey", picked...)
	if catalog := base.withKeyRows(entry.catalogEntries(settings, base.settings)); catalog == nil || len(catalog.entries) != len(picked) {
		t.Errorf("the picked models don't stand in one catalog: %+v", catalog)
	}
	for name, listed := range map[string]*ProviderKeyListed{
		"no tools":       {Id: "embedder", Fit: ProviderKeyFitNo},
		"picked already": {Id: "glm", Fit: ProviderKeyFitYes},
		"no letters":     {Id: "//", Fit: ProviderKeyFitYes},
		"nothing left":   {Id: "tee", Fit: ProviderKeyFitYes},
		"a quote":        {Id: `x"y`, Fit: ProviderKeyFitYes},
	} {
		if model, err := PickProviderKeyModel(ProviderKeyCustom, listed, picked, now, settings); err == nil {
			t.Errorf("%s is picked as %s", name, model.Name)
		}
	}
}

// A row whose name is taken takes no other row with it.
func TestProviderKeyJoinLeavesOneOut(t *testing.T) {
	base, err := newInferCatalog(nil, nil, "", DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	clash := testProviderKeyModel("glm-2", nil)
	clash.Name = "glm"
	entry := testProviderKeyListed(&ProviderKeySource{Provider: ProviderKeyAnthropic}, "anthropickey", testProviderKeyModel("glm", nil), clash, testProviderKeyModel("other", nil))
	ids := []string{}
	for _, row := range providerKeyJoin(base, []*ProviderKeyEntry{entry}, "", DefaultProviderKeySettings()).entries {
		ids = append(ids, row.key.modelId)
	}
	if want := []string{"glm", "other"}; !slices.Equal(ids, want) {
		t.Errorf("the rows that joined: %v, want %v", ids, want)
	}
}

// A new key has the lab's newest models ticked, whole and priced; OpenRouter and an address have none.
func TestProviderKeyDefaultModels(t *testing.T) {
	settings, now := DefaultProviderKeySettings(), time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	for _, provider := range []string{ProviderKeyAnthropic, ProviderKeyOpenAi, ProviderKeyGemini, ProviderKeyXai} {
		models := providerKeyDefaultModels(provider, now, settings)
		if len(models) == 0 {
			t.Errorf("%s has no model ticked", provider)
		}
		ids := map[string]bool{}
		for _, model := range models {
			if ids[model.Id] || model.Price == nil || model.WindowAssumed || len(model.Efforts) == 0 || model.Adaptive != (provider == ProviderKeyAnthropic) {
				t.Errorf("%s: %s twice, or with something assumed: %+v", provider, model.Id, model)
			}
			ids[model.Id] = true
		}
	}
	for _, provider := range []string{ProviderKeyOpenRouter, ProviderKeyCustom} {
		if models := providerKeyDefaultModels(provider, now, settings); len(models) != 0 {
			t.Errorf("%s has %d models ticked", provider, len(models))
		}
	}
	// a price that changes on a day is the one of that day
	gemini := func(day time.Time) int64 {
		return providerKeyDefaultModels(ProviderKeyGemini, day, settings)[0].Price.CacheWriteNanoUsdPerMillion
	}
	if before, after := gemini(now), gemini(time.Date(2027, time.January, 12, 0, 0, 0, 0, time.UTC)); before == after {
		t.Errorf("the price of 2027-01-12 is the one before it: %d", before)
	}
}
