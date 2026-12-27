// The search engines a broker admits searches for (DESIGN-COMPUTE §21.3, §21.5, decision 1498): Brave, the default, and
// Parallel, each paid by itself. Each is a provider of its own in compute_provider, so its searches carry its code in
// the ledger, and its own gate's result opens and closes it alone:
//
//	open    its row reads gated: a pass of its gate was recorded (`sidecarctl compute provider gate <env> brave
//	        --gate=G-SRCH-brave --result=pass --by=<name>`)
//	closed  any other status, among them a failed gate and a suspension. Its searches answer search_off with the reason
//	        engine, nothing held, and the device's next engine takes over. Every other refusal ends the search
//
// The rows are read through the provider registry, so a change reaches every broker within the registry's status age.
// Rows that don't read answer capacity: which engines are open isn't known then, so none is asked.

package computeservice

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// capacity's reason where the engines' rows don't read.
const ComputeSearchCapacityReasonGate = "gate"

// The provider engine is, by its name in the signed line; false for a name that is no search provider here.
func computeSearchProviderOf(engine string) (ComputeProviderId, ComputeProviderCode, bool) {
	spec := computeProviderSpecOf(ComputeProviderId(engine))
	if spec == nil || spec.kind != ComputeProviderKindSearch {
		return "", ComputeProviderCodeNone, false
	}
	return spec.id, spec.code, true
}

// Whether code is a search engine's, whose searches the devices' authorizations pay and the treasury never does.
func computeProviderCodeIsSearch(code ComputeProviderCode) bool {
	id, known := ComputeProviderIdOf(code)
	if !known {
		return false
	}
	kind, _ := ComputeProviderKindOf(id)
	return kind == ComputeProviderKindSearch
}

// One engine closed to searches here, which alone lets the device's next engine take over.
func computeSearchEngineClosed() *ComputeRefusal {
	return &ComputeRefusal{Code: ComputeRefusalSearchOff, Reason: sidecar.WebSearchReasonEngine}
}

// The providers' statuses: the test's, else the registry's.
func (self *ComputeSearchAdmission) providerStatuses(ctx context.Context) (map[ComputeProviderId]ComputeProviderStatus, error) {
	if test := self.engine.deps.testSearch; test != nil && test.providers != nil {
		return test.providers(ctx)
	}
	return self.engine.providers.currentStatuses(ctx)
}

// Refuses a search on engine while its gate hasn't admitted it (see the file header); nil where it is open.
func (self *ComputeSearchAdmission) checkEngine(ctx context.Context, engine string) *ComputeRefusal {
	id, _, known := computeSearchProviderOf(engine)
	if !known {
		return computeSearchEngineClosed()
	}
	statuses, err := self.providerStatuses(ctx)
	if err != nil {
		return self.capacity(ComputeSearchCapacityReasonGate)
	}
	if statuses[id] != ComputeProviderStatusGated {
		return computeSearchEngineClosed()
	}
	return nil
}
