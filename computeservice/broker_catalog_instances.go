// E7 per model (DESIGN-COMPUTE §4.3, §4.7): a TEE model its provider runs on fewer than
// ComputeBrokerSettings.CatalogModelMinInstanceCount instances stays in the catalog, marked unavailable with that
// reason, and takes no new work; the rest of its provider's models are untouched. The count is the provider's own, from
// the hourly catalog read (§9.6), which also stands for G-PROV-any's count each 90 days. The published version is the
// mark's only record: a read that counts nothing, or a provider whose read failed, keeps what the version before it
// said, and a read that counts enough again takes the mark away.
//
// While a listed model is marked, the job's gauge pages (server/monitor's compute-model-instances-low).
//
// An hour that changes a mark alone publishes as a prune does, so it never puts the day's rebuild off. The functions
// hold no state.

package computeservice

import (
	"github.com/urnetwork/sidecar/protocol"
)

// The gauge the monitor's compute-model-instances-low reads (server/monitor's SIGNALS.md §33.2), by provider slug.
const computeCatalogUnavailableMetric = "urnetwork_compute_models_unavailable"

// What a model's row says of new work after a read that offers it as providerModel: the mark standing where the read
// does not count its instances. A direct model is held to N1-N5, which ask no count.
func computeCatalogInstances(kind protocol.InferCatalogModelKind, providerModel *ComputeProviderModel, stood protocol.InferCatalogUnavailable, minInstanceCount int64) protocol.InferCatalogUnavailable {
	switch {
	case kind != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE:
		return protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_UNSPECIFIED
	case !providerModel.CapacityKnown:
		return stood
	case providerModel.Capacity < minInstanceCount:
		return protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_FEW_INSTANCES
	}
	return protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_UNSPECIFIED
}

// The mark standing holds for provider's model modelId, unspecified where it lists none.
func computeCatalogStoodUnavailable(standing *protocol.InferCatalogAnswer, provider ComputeProviderId, modelId string) protocol.InferCatalogUnavailable {
	for _, catalogModel := range standing.GetModels() {
		if catalogModel.GetProvider() == string(provider) && catalogModel.GetProviderModelId() == modelId {
			return catalogModel.GetUnavailable()
		}
	}
	return protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_UNSPECIFIED
}

// What an hour's prune took out as it changed catalogModel's mark: the model's new work, or the mark.
func computeCatalogInstancesChange(catalogModel *protocol.InferCatalogModel) string {
	name := catalogModel.GetProvider() + "-" + catalogModel.GetModel()
	if catalogModel.GetUnavailable() == protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_UNSPECIFIED {
		return name + "'s mark: enough instances serve it again"
	}
	return "new work for " + name + ": too few instances serve it"
}

// Gauges how many of each inference provider's listed models take no new work in published, which the monitor pages
// while there is one, and logs each one standing did not mark. A provider that lists none reads 0, so its page closes.
func (self *ComputeProviderPricesJob) publishUnavailable(standing *protocol.InferCatalogAnswer, published *protocol.InferCatalogAnswer) {
	counts := map[ComputeProviderId]int{}
	for _, catalogModel := range published.GetModels() {
		unavailable := catalogModel.GetUnavailable()
		if unavailable == protocol.InferCatalogUnavailable_INFER_CATALOG_UNAVAILABLE_UNSPECIFIED {
			continue
		}
		provider := ComputeProviderId(catalogModel.GetProvider())
		counts[provider] += 1
		if computeCatalogStoodUnavailable(standing, provider, catalogModel.GetProviderModelId()) != unavailable {
			self.log.Errorf("[compute] %s-%s is listed unavailable: its provider runs too few instances of it (E7)", provider, catalogModel.GetModel())
		}
	}
	if self.unavailable == nil {
		return
	}
	for _, provider := range ComputeProviderIds() {
		if kind, _ := ComputeProviderKindOf(provider); kind == ComputeProviderKindInference {
			self.unavailable.Set(float64(counts[provider]), string(provider))
		}
	}
}
