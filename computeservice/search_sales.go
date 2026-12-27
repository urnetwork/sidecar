// Whether a network can spend credit on web search now (C§21.9; DESIGN-COMPUTE §9.5, Q-BAL-13), by the checks an
// authorization passes before its claim (search_admit.go): the admissions' store, the signer, the signed policy's search
// line, the catalog's price, and what the network's rules and one of its devices' allow. That the network hasn't accepted
// the web search clause closes nothing while the clause is published: an Owner or Admin accepts it with the first search,
// and on a day when web search alone is open no network could buy the credit for that search otherwise. An agent can't accept
// it, so credit that is paid for by x402 isn't sold on this answer (controller.ComputeX402SalesRefusal).

package computeservice

import (
	"github.com/urnetwork/sidecar/protocol"
)

// The service's name among those that can spend credit.
const ComputeSalesWebSearch = "web_search"

func init() {
	registerComputeSales(ComputeSalesWebSearch, computeSearchSales)
}

// See the file header.
func computeSearchSales(question *computeSalesQuestion) computeSalesVerdict {
	engine := question.engine
	admission := engine.search
	caller := question.caller()
	if caller == nil {
		return computeSalesClosed("no_device")
	}
	if reason := question.guarded(ComputeRouteSearchAuthorize, caller); reason != "" {
		return computeSalesClosed(reason)
	}
	if refusal := engine.paymentPause(question.ctx); refusal != nil {
		return computeSalesRefused(refusal)
	}
	if !admission.admissionsSafe(question.ctx) {
		return computeSalesRefused(admission.capacity(ComputeSearchCapacityReasonAdmissions))
	}
	if admission.signer == nil {
		return computeSalesRefused(admission.capacity(ComputeSearchCapacityReasonSigner))
	}
	line, until, refusal := admission.policyLine()
	if refusal != nil {
		return computeSalesRefused(refusal)
	}
	versions, err := engine.catalog.newest(question.ctx, 0)
	if err != nil {
		return computeSalesClosed("catalog_unread")
	}
	if len(versions) == 0 {
		return computeSalesClosed("no_catalog")
	}
	// the offer a device makes from that policy and that catalog at an engine's price: one engine that takes it, and
	// whose privacy tier the network has on, is enough
	offer := &protocol.ComputeSearchAuthorizeRequest{Asset: line.Asset[:], Network: line.Network}
	refusal = computeSearchEngineClosed()
	engines := []string{}
	for _, entry := range line.Engines {
		offered := admission.checkOffer(question.ctx, offer, &computeSearchParsed{
			engine: entry.Engine, amount: admission.settings.GatewayAmounts[entry.Engine], catalogVersion: versions[0].Version,
		})
		if offered != nil {
			refusal = offered
			continue
		}
		engines = append(engines, entry.Engine)
	}
	if len(engines) == 0 {
		return computeSalesRefused(refusal)
	}
	refusal = nil
	for caller := range question.callers {
		_, _, refusal = admission.checkCaller(question.ctx, caller, engines, engine.clock.Now())
		if refusal == nil || refusal.Reason == ComputeSearchOffReasonClause && admission.ledger().ClausePublished() {
			return computeSalesOpenUntil(until)
		}
		if refusal.Reason != ComputeSearchOffReasonQuery {
			// the network's, whichever device asks
			break
		}
	}
	if refusal == nil {
		return computeSalesClosed("no_device")
	}
	return computeSalesRefused(refusal)
}
