package model

// The one price list (DESIGN-COMPUTE §48.12 as entry 23 amends it on 2026-12-16; D-TIER-24, D-TIER-34, D-TIER-35,
// D-TIER-37; TIER-20's rounding, blend and order): §48.12's 16-model table of 2026-12-16 is this file's fixture, a test
// catalog read from it, never the code's data.

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One row of §48.12's expanded table, per 10 million tokens in nano-USD, with the provider's id the test catalog
// gives it.
type testPriceListRow struct {
	name            string
	providerModelId string
	model           string
	input           int64
	cached          int64
	blended         int64
	output          int64
	community       bool
}

// Dollars per 10 million tokens, in nano-USD.
func testPriceListUsd(dollars float64) int64 {
	return int64(math.Round(dollars * 1e9))
}

// §48.12's 16 private models as the 2026-12-16 table lists them, in its order (by blended input). The ids are the test
// catalog's: the design gives names and prices, not ids.
func testPriceListTable() []*testPriceListRow {
	row := func(name string, model string, input float64, cached float64, blended float64, output float64, community bool) *testPriceListRow {
		return &testPriceListRow{
			name:            name,
			providerModelId: "test/" + model,
			model:           model,
			input:           testPriceListUsd(input),
			cached:          testPriceListUsd(cached),
			blended:         testPriceListUsd(blended),
			output:          testPriceListUsd(output),
			community:       community,
		}
	}
	return []*testPriceListRow{
		row("Qwen4 35B A3B", "qwen4-35b-a3b-tee", 0.35, 0.02, 0.06, 2.10, false),
		row("Gemma 4 26B A4B", "gemma-4-26b-a4b-tee", 0.39, 0.11, 0.14, 1.41, false),
		row("Inkling 2 Mini", "inkling-2-mini-tee", 0.29, 0.14, 0.16, 1.16, false),
		row("Qwen3.8 27B", "qwen3.8-27b-tee", 0.72, 0.20, 0.26, 15.00, false),
		row("Qwen3.8 27B Uncensored", "qwen3.8-27b-uncensored", 0.72, 0.36, 0.40, 18.00, true),
		row("Qwen3.5 27B", "qwen3.5-27b-tee", 2.16, 0.54, 0.71, 18.00, false),
		row("Gemma 4 31B Turbo", "gemma-4-31b-turbo-tee", 1.44, 0.85, 0.91, 4.44, false),
		row("DeepSeek V4.1 Flash 1214", "deepseek-v4.1-flash-1214-tee", 4.20, 0.59, 0.96, 16.80, false),
		row("DeepSeek V4.1 Flash 1017 Uncensored", "deepseek-v4.1-flash-1017-uncensored", 4.20, 0.59, 0.96, 16.80, true),
		row("GLM-5.3 Flash Uncensored", "glm-5.3-flash-uncensored", 1.98, 0.92, 1.03, 6.60, true),
		row("Qwen3.6 27B", "qwen3.6-27b-tee", 2.99, 1.14, 1.33, 29.16, false),
		row("Amazon Ergo", "amazon-ergo-tee", 10.20, 0.35, 1.34, 31.80, false),
		row("Gemma 4 31B Heretic", "gemma-4-31b-it-heretic", 4.80, 2.40, 2.64, 14.40, true),
		row("GLM-5.2", "glm-5.2-tee", 15.00, 1.50, 2.85, 47.40, false),
		row("GLM-5.1", "glm-5.1-tee", 11.28, 2.05, 2.98, 35.40, false),
		row("Kimi K3", "kimi-k3-tee", 22.20, 1.69, 3.75, 114.00, false),
	}
}

// A catalog version holding rows as TEE models of chutes, in reverse so the list's order is its own, at their prices
// a million, beside a direct model the list leaves out.
func testPriceListCatalog(rows []*testPriceListRow) *protocol.InferCatalogAnswer {
	answer := &protocol.InferCatalogAnswer{Version: 7, PublishedMs: 1_765_843_200_000}
	for i := len(rows) - 1; 0 <= i; i -= 1 {
		row := rows[i]
		answer.Models = append(answer.Models, &protocol.InferCatalogModel{
			Provider:                     "chutes",
			Model:                        row.model,
			Kind:                         protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
			Label:                        "AP",
			ProviderModelId:              row.providerModelId,
			InputNanoUsdPerMillion:       row.input / 10,
			CachedInputNanoUsdPerMillion: row.cached / 10,
			OutputNanoUsdPerMillion:      row.output / 10,
			ServingCodeUnmeasured:        true,
			ContextWindow:                128 * 1024,
			MaxOutput:                    16 * 1024,
			DefaultEffort:                "off",
			Efforts:                      []string{"off"},
			Modalities:                   []string{"text"},
			License:                      "test",
		})
	}
	answer.Models = append(answer.Models, &protocol.InferCatalogModel{
		Provider:                     "saygm",
		Model:                        "frontier-direct",
		Kind:                         protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT,
		Label:                        "none",
		ProviderModelId:              "frontier-direct",
		InputNanoUsdPerMillion:       1,
		CachedInputNanoUsdPerMillion: 1,
		OutputNanoUsdPerMillion:      1,
	})
	return answer
}

// The fixture's community builds, by the provider's id.
func testPriceListCommunity(rows []*testPriceListRow) func(provider string, providerModelId string) bool {
	community := map[string]bool{}
	for _, row := range rows {
		if row.community {
			community[row.providerModelId] = true
		}
	}
	return func(provider string, providerModelId string) bool {
		return provider == "chutes" && community[providerModelId]
	}
}

// All 16 models, read from the catalog, listed by blended input in §48.12's order with its four prices and the four
// community builds marked; each at 90% projected; the direct model left out; each cached price the catalog's own (Amazon
// Ergo's is 3% of its input, Gemma 4 31B Turbo's 59%), never a fixed share of input.
func TestComputePriceListFollowsTheTable(t *testing.T) {
	rows := testPriceListTable()
	list, err := ComputePriceListOf(&ComputePriceListArgs{
		Catalog:        testPriceListCatalog(rows),
		SearchNanoUsd:  12_000_000,
		CommunityBuild: testPriceListCommunity(rows),
	})
	if err != nil {
		t.Fatal(err)
	}
	if list.CatalogVersion != 7 || list.PublishedTimeMs != 1_765_843_200_000 || list.TokenCount != 10_000_000 ||
		list.MarkupNumerator != 6 || list.MarkupDenominator != 5 || list.SearchNanoUsd != 12_000_000 {
		t.Fatalf("the list's header: %+v", list)
	}
	if len(list.Models) != len(rows) {
		t.Fatalf("%d models, want the table's %d (the direct model left out)", len(list.Models), len(rows))
	}
	communityCount := 0
	for i, row := range rows {
		got := list.Models[i]
		if got.Provider != "chutes" || got.Model != row.model || got.ProviderModelId != row.providerModelId {
			t.Errorf("row %d: %s/%s, want %s (%s)", i, got.Provider, got.Model, row.model, row.name)
			continue
		}
		if got.InputNanoUsd != row.input || got.CachedNanoUsd != row.cached || got.BlendedInputNanoUsd != row.blended ||
			got.OutputNanoUsd != row.output {
			t.Errorf("%s: input %d cached %d blended %d output %d, want %d %d %d %d", row.name, got.InputNanoUsd,
				got.CachedNanoUsd, got.BlendedInputNanoUsd, got.OutputNanoUsd, row.input, row.cached, row.blended, row.output)
		}
		if got.CacheUseBasisPoints != 9_000 || got.CacheUseMeasured {
			t.Errorf("%s: cache use %d measured %t, want 90%% projected", row.name, got.CacheUseBasisPoints, got.CacheUseMeasured)
		}
		if got.CommunityBuild != row.community {
			t.Errorf("%s: community build %t", row.name, got.CommunityBuild)
		}
		if got.CommunityBuild {
			communityCount += 1
		}
	}
	if communityCount != 4 {
		t.Errorf("%d community builds, want 4", communityCount)
	}
	// each cached price is the catalog's own, never derived from input: Amazon Ergo's is 3% of its input
	ergo := list.Models[11]
	if ergo.Model != "amazon-ergo-tee" || ergo.CachedNanoUsd != testPriceListUsd(0.35) || ergo.InputNanoUsd != testPriceListUsd(10.20) {
		t.Errorf("Amazon Ergo: %+v", ergo)
	}
}

// Blended input rounds up to the cent per 10 million, exactly: §48.12's worked rows, an exact one, the two ends of h,
// and every refusal.
func TestComputePriceListBlendRoundsUpToTheCent(t *testing.T) {
	cent := int64(10_000_000)
	type vector struct {
		input    float64
		cached   float64
		cacheUse int64
		blended  float64
	}
	for _, v := range []vector{
		// Qwen3.8 27B: 0.072 + 0.180 = 0.252, up to 0.26
		{input: 0.72, cached: 0.20, cacheUse: 9_000, blended: 0.26},
		// Kimi K3: 2.220 + 1.521 = 3.741, up to 3.75
		{input: 22.20, cached: 1.69, cacheUse: 9_000, blended: 3.75},
		// Gemma 4 31B Heretic: 0.48 + 2.16 = 2.64 exactly
		{input: 4.80, cached: 2.40, cacheUse: 9_000, blended: 2.64},
		// no cache use is input; all of it is cached
		{input: 0.72, cached: 0.20, cacheUse: 0, blended: 0.72},
		{input: 0.72, cached: 0.20, cacheUse: 10_000, blended: 0.20},
		// a measured 87.34%: 0.091152 + 0.17468 = 0.265832, up to 0.27
		{input: 0.72, cached: 0.20, cacheUse: 8_734, blended: 0.27},
		// free stays free
		{input: 0, cached: 0, cacheUse: 9_000, blended: 0},
	} {
		blended, ok := ComputePriceListBlend(testPriceListUsd(v.input), testPriceListUsd(v.cached), v.cacheUse, cent)
		if !ok || blended != testPriceListUsd(v.blended) {
			t.Errorf("%.2f, %.2f at %d: %d %t, want %d", v.input, v.cached, v.cacheUse, blended, ok, testPriceListUsd(v.blended))
		}
		if ok && blended%cent != 0 {
			t.Errorf("%.2f, %.2f at %d: %d is no whole cent", v.input, v.cached, v.cacheUse, blended)
		}
	}
	for label, refused := range map[string][4]int64{
		"a negative input":         {-1, 0, 9_000, cent},
		"a negative cached price":  {0, -1, 9_000, cent},
		"a negative cache use":     {1, 1, -1, cent},
		"cache use past the whole": {1, 1, 10_001, cent},
		"no step":                  {1, 1, 9_000, 0},
		"past int64":               {math.MaxInt64, math.MaxInt64, 5_000, 1<<62 + 1},
	} {
		if _, ok := ComputePriceListBlend(refused[0], refused[1], refused[2], refused[3]); ok {
			t.Errorf("%s: blended", label)
		}
	}
}

// Once the bench measures a model's cache use, its blend follows it and the list says measured; a figure outside 0 to
// 10,000 counts as none; and the order follows the blend.
func TestComputePriceListMeasuredCacheUseMovesTheBlend(t *testing.T) {
	rows := testPriceListTable()
	measured := map[string]int64{
		// Kimi K3 at 99%: 0.222 + 1.6731 = 1.8951, up to 1.90, between Amazon Ergo and Gemma 4 31B Heretic
		"kimi-k3-tee": 9_900,
		// a figure no bench gives
		"glm-5.1-tee": 12_000,
	}
	list, err := ComputePriceListOf(&ComputePriceListArgs{
		Catalog: testPriceListCatalog(rows),
		CacheUse: func(provider string, model string) (int64, bool) {
			basisPoints, found := measured[model]
			return basisPoints, found && provider == "chutes"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, model := range list.Models {
		if 0 < i && model.BlendedInputNanoUsd < list.Models[i-1].BlendedInputNanoUsd {
			t.Errorf("row %d is out of blended order", i)
		}
		switch model.Model {
		case "kimi-k3-tee":
			if !model.CacheUseMeasured || model.CacheUseBasisPoints != 9_900 || model.BlendedInputNanoUsd != testPriceListUsd(1.90) {
				t.Errorf("Kimi K3: %+v", model)
			}
		case "glm-5.1-tee":
			if model.CacheUseMeasured || model.CacheUseBasisPoints != 9_000 || model.BlendedInputNanoUsd != testPriceListUsd(2.98) {
				t.Errorf("GLM-5.1 took a figure outside the whole: %+v", model)
			}
		default:
			if model.CacheUseMeasured {
				t.Errorf("%s measured", model.Model)
			}
		}
	}
	if last := list.Models[len(list.Models)-1]; last.Model != "glm-5.1-tee" {
		t.Errorf("the dearest by blend is %s, want GLM-5.1 once Kimi K3 is measured", last.Model)
	}
}

// The enclave rows: each CPU shape at its cheapest verified offer times 1.20, rounded up to $0.001 an hour, then a day
// and about a month (730 hours): §48.12's four rows; a dearer seller, a GPU machine and an unpriced offer left out; no
// row for a shape nobody offers.
func TestComputePriceListEnclavesAtTheCheapestOffer(t *testing.T) {
	offers := []*ComputePriceListShapeOffer{
		{Provider: "cathedral", ShapeId: "cpu-4", HourNanoUsd: 40_000_000},
		{Provider: "hippius", ShapeId: "cpu-2", HourNanoUsd: 50_000_000},
		{Provider: "cathedral", ShapeId: "cpu-2", HourNanoUsd: 20_000_000},
		{Provider: "cathedral", ShapeId: "cpu-2s", HourNanoUsd: 10_000_000},
		{Provider: "cathedral", ShapeId: "cpu-1", HourNanoUsd: 5_000_000},
		{Provider: "lium", ShapeId: "gpu-1", Gpu: true, HourNanoUsd: 2_000_000_000},
		{Provider: "hippius", ShapeId: "cpu-8", HourNanoUsd: 0},
		nil,
	}
	list, err := ComputePriceListOf(&ComputePriceListArgs{Catalog: &protocol.InferCatalogAnswer{Version: 1}, Shapes: offers})
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		shape string
		hour  float64
		day   float64
		month float64
	}
	wants := []want{
		{shape: "cpu-1", hour: 0.006, day: 0.144, month: 4.38},
		{shape: "cpu-2s", hour: 0.012, day: 0.288, month: 8.76},
		{shape: "cpu-2", hour: 0.024, day: 0.576, month: 17.52},
		{shape: "cpu-4", hour: 0.048, day: 1.152, month: 35.04},
	}
	if len(list.Enclaves) != len(wants) {
		t.Fatalf("%d enclave rows, want %d: %+v", len(list.Enclaves), len(wants), list.Enclaves)
	}
	for i, w := range wants {
		got := list.Enclaves[i]
		if got.ShapeId != w.shape || got.Provider != "cathedral" || got.HourNanoUsd != testPriceListUsd(w.hour) ||
			got.DayNanoUsd != testPriceListUsd(w.day) || got.MonthNanoUsd != testPriceListUsd(w.month) {
			t.Errorf("row %d: %+v, want %+v", i, got, w)
		}
	}

	// before the smallest shapes are offered (tier-month-reserve-shapes), their rows are absent, not invented
	list, err = ComputePriceListOf(&ComputePriceListArgs{Catalog: &protocol.InferCatalogAnswer{Version: 1}, Shapes: offers[:3]})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Enclaves) != 2 || list.Enclaves[0].ShapeId != "cpu-2" || list.Enclaves[1].ShapeId != "cpu-4" {
		t.Errorf("rows without cpu-1 and cpu-2s offered: %+v", list.Enclaves)
	}
	if len(list.Models) != 0 || list.SearchNanoUsd != 0 {
		t.Errorf("a catalog with no models or search listed some: %+v", list)
	}
}

// The defaults are §48.12's figures, and what cannot draw a list refuses it.
func TestComputePriceListSettingsAndRefusals(t *testing.T) {
	settings := DefaultComputePriceListSettings()
	if settings.TokenCount != 10_000_000 || settings.ProjectedCacheUseBasisPoints != 9_000 || settings.BlendStepNanoUsd != 10_000_000 ||
		settings.Day != 24*time.Hour || settings.Month != 730*time.Hour {
		t.Fatalf("defaults %+v", settings)
	}
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	catalog := &protocol.InferCatalogAnswer{Version: 1}
	broken := func(change func(*ComputePriceListSettings)) *ComputePriceListSettings {
		copied := *DefaultComputePriceListSettings()
		change(&copied)
		return &copied
	}
	brokenLedger := func(change func(*ComputeLedgerSettings)) *ComputeLedgerSettings {
		ledger := DefaultComputeLedgerSettings()
		change(ledger)
		return ledger
	}
	for label, args := range map[string]*ComputePriceListArgs{
		"no args":             nil,
		"no catalog":          {},
		"a part of a million": {Catalog: catalog, Settings: broken(func(s *ComputePriceListSettings) { s.TokenCount = 1_500_000 })},
		"no tokens":           {Catalog: catalog, Settings: broken(func(s *ComputePriceListSettings) { s.TokenCount = 0 })},
		"a projection past the whole": {Catalog: catalog,
			Settings: broken(func(s *ComputePriceListSettings) { s.ProjectedCacheUseBasisPoints = 10_001 })},
		"no blend step":     {Catalog: catalog, Settings: broken(func(s *ComputePriceListSettings) { s.BlendStepNanoUsd = 0 })},
		"a part of an hour": {Catalog: catalog, Settings: broken(func(s *ComputePriceListSettings) { s.Day = 90 * time.Minute })},
		"no markup":         {Catalog: catalog, Ledger: brokenLedger(func(l *ComputeLedgerSettings) { l.MarkupDenominator = 0 })},
		"no hour step":      {Catalog: catalog, Ledger: brokenLedger(func(l *ComputeLedgerSettings) { l.HourPriceStepNanoUsd = 0 })},
	} {
		if _, err := ComputePriceListOf(args); !errors.Is(err, ErrComputePriceList) {
			t.Errorf("%s: %v", label, err)
		}
	}
}
