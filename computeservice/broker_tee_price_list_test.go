// QD-2078 ties the comparison and the private relay to one synthetic catalog version.
package computeservice

import (
	"testing"

	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// Vary both sources of the displayed cache share. Only changing the authenticated counts changes
// what the broker charges at the admitted prices. This provider prices cache writes as fresh input.
func TestComputeTeePriceListBlendLeavesSettlementAtAdmittedPrices(t *testing.T) {
	for _, test := range []struct {
		name          string
		projected     int64
		measured      int64
		blendNanoUsd  int64
		cachedTokens  uint64
		chargeNanoUsd int64
	}{
		{"projected 90 percent", 9_000, 0, 30_000_000, 20, 1_180},
		{"projected 50 percent", 5_000, 0, 70_000_000, 20, 1_180},
		{"measured 80 percent", 9_000, 8_000, 40_000_000, 20, 1_180},
		{"measured 20 percent", 9_000, 2_000, 100_000_000, 20, 1_180},
		{"more cache reads", 9_000, 2_000, 100_000_000, 40, 980},
	} {
		t.Run(test.name, func(t *testing.T) {
			relay := newTestTeeRelay(t)
			request := relay.terms.request
			entry := &protocol.InferCatalogModel{
				Provider: "chutes", Model: request.model, ProviderModelId: relay.terms.route.modelId,
				Kind:                   protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
				InputNanoUsdPerMillion: 12_000_000, CachedInputNanoUsdPerMillion: 2_000_000,
				OutputNanoUsdPerMillion: 18_000_000,
			}
			settings := model.DefaultComputePriceListSettings()
			settings.ProjectedCacheUseBasisPoints = test.projected
			args := &model.ComputePriceListArgs{
				Catalog:  &protocol.InferCatalogAnswer{Version: request.catalogVersion, Models: []*protocol.InferCatalogModel{entry}},
				Settings: settings,
			}
			if test.measured != 0 {
				args.CacheUse = func(provider string, name string) (int64, bool) {
					return test.measured, provider == entry.Provider && name == entry.Model
				}
			}
			list, err := model.ComputePriceListOf(args)
			if err != nil || list.CatalogVersion != request.catalogVersion || len(list.Models) != 1 {
				t.Fatalf("price list for the admitted catalog = %v, %v", list, err)
			}
			price := list.Models[0]
			if price.BlendedInputNanoUsd != test.blendNanoUsd || price.CacheUseMeasured != (test.measured != 0) ||
				price.InputNanoUsd != 120_000_000 || price.CachedNanoUsd != 20_000_000 || price.OutputNanoUsd != 180_000_000 {
				t.Fatalf("unexpected comparison per ten million tokens %+v", price)
			}

			relay.terms.inputPrice = entry.InputNanoUsdPerMillion
			relay.terms.cachedPrice = entry.CachedInputNanoUsdPerMillion
			relay.terms.outputPrice = entry.OutputNanoUsdPerMillion
			relay.prepare(t)
			relay.editRecord = func(record *computeTeeRecord) {
				record.usage.CachedInputTokens = test.cachedTokens
				record.usage.CacheWriteTokens = 8
			}
			// The relay reports 100 input tokens including reads and writes, plus 10 output tokens.
			charge, err := relay.run(t)
			if err != nil || charge == nil || charge.chargeNanoUsd != test.chargeNanoUsd || charge.usage.CacheWriteTokens != 8 {
				t.Fatalf("settled %+v, %v, want %d nano-USD with eight writes", charge, err, test.chargeNanoUsd)
			}
		})
	}
}
