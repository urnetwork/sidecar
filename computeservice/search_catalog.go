// The catalog's search section (DESIGN-COMPUTE §6.3's search ids, §21.8, D-SRCH-6; SRCH-M13-07): web search's part of
// each catalog version, built by INFER's section registry (computeCatalogRegisterSection) beside the models, under the
// name the device's reader takes (websearch_policy.go). One entry an engine and kind, search/brave/context and
// search/parallel/<mode> for each of §21.6's four modes, each at its engine's price times the compute markup, rounded up
// to the search step (§9.6): $0.006 at Brave's $0.005, and $0.012 at Parallel's $0.01, the same in every mode. The device
// holds an offer to its kind's price, and the broker's admission holds the authorization's amount to the version's
// lowest price of the engine the request names (search_admit.go), so the version a request names bounds what it may pay.
//
// The engines' prices are ComputeSearchSettings.GatewayAmounts at their defaults: INFER's section builder takes the
// hour's catalogs and the ledger's price rule, and no search settings, so a price change within an engine's ceiling is a
// release until the section's arguments carry them (reported). A listed engine is searched only once the signed policy
// names it and its own gate admitted it (search_engines.go): the device and the broker refuse without either.

package computeservice

import (
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The section's name in a catalog version, the device reader's: an identifier.
const ComputeSearchCatalogSectionName = "search"

// The section joins every version's build.
func init() {
	computeCatalogRegisterSection(ComputeSearchCatalogSectionName, func(ctx context.Context, args *ComputeCatalogSectionArgs) ([]byte, error) {
		return computeSearchCatalogSection(args.Ledger, DefaultComputeSearchSettings())
	})
}

// A search's retail price for amount, the asset's units: amount at the asset's unit times the markup, rounded up to the
// search step (§21.8).
func computeSearchRetailNanoUsd(ledger *model.ComputeLedgerSettings, settings *ComputeSearchSettings, amount uint64) (int64, error) {
	unit := settings.webSearch().AssetUnitNanoUsd
	if amount == 0 || unit <= 0 || uint64(1<<62)/uint64(unit) < amount {
		return 0, fmt.Errorf("compute search: an amount of %d units does not price", amount)
	}
	return model.ComputeRetailPrice(ledger, model.ComputePriceClassSearch, int64(amount)*unit)
}

// The kinds each engine sells, as the device's adapter names them.
var computeSearchCatalogKinds = map[string][]string{
	sidecar.WebSearchEngineBrave:    {sidecar.WebSearchKindContext},
	sidecar.WebSearchEngineParallel: sidecar.WebSearchModes,
}

// The section's bytes: each engine's kinds at its price, the default engine first (see the file header).
func computeSearchCatalogSection(ledger *model.ComputeLedgerSettings, settings *ComputeSearchSettings) ([]byte, error) {
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	section := &protocol.WebSearchCatalogSection{}
	for _, engine := range sidecar.WebSearchEngines {
		amount, sold := settings.GatewayAmounts[engine]
		if !sold {
			continue
		}
		price, err := computeSearchRetailNanoUsd(ledger, settings, amount)
		if err != nil {
			return nil, err
		}
		for _, kind := range computeSearchCatalogKinds[engine] {
			section.Entries = append(section.Entries, &protocol.WebSearchCatalogEntry{
				Engine:           engine,
				Mode:             kind,
				NanoUsdPerSearch: price,
			})
		}
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(section)
}

// A version without a search section, or one that lists no priced entry.
var errComputeSearchCatalogNone = errors.New("compute search: the catalog version lists no search")

// The lowest price the version's section lists for each engine it sells, which an admission's amount on that engine
// times the markup may not pass: errComputeSearchCatalogNone where it lists none.
func computeSearchCatalogPrices(answer *protocol.InferCatalogAnswer) (map[string]int64, error) {
	for _, section := range answer.GetSections() {
		if section.GetName() != ComputeSearchCatalogSectionName {
			continue
		}
		parsed := &protocol.WebSearchCatalogSection{}
		if err := proto.Unmarshal(section.GetBody(), parsed); err != nil {
			return nil, errComputeSearchCatalogNone
		}
		prices := map[string]int64{}
		for _, entry := range parsed.GetEntries() {
			engine, price := entry.GetEngine(), entry.GetNanoUsdPerSearch()
			if _, _, known := computeSearchProviderOf(engine); !known || price <= 0 {
				continue
			}
			if lowest, listed := prices[engine]; !listed || price < lowest {
				prices[engine] = price
			}
		}
		if len(prices) == 0 {
			return nil, errComputeSearchCatalogNone
		}
		return prices, nil
	}
	return nil, errComputeSearchCatalogNone
}
