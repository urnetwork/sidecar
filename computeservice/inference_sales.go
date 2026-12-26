// Whether a network can spend credit on a remote model now (C§6.3; DESIGN-COMPUTE §9.5, Q-BAL-13), by the checks a call
// passes: for a model in a TEE prepare's and the call's (broker_tee_install.go's authorize, under the seller's gate, its
// quote and what its account holds), for a direct model the authorization's steps up to its nonce and its hold
// (broker_authorize.go). One priced model of the current catalog that the network's own rules let through is enough.

package computeservice

import (
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The service's name among those that can spend credit.
const ComputeSalesInference = "inference"

func init() {
	registerComputeSales(ComputeSalesInference, computeInferenceSales)
}

// See the file header.
func computeInferenceSales(question *computeSalesQuestion) computeSalesVerdict {
	caller := question.caller()
	if caller == nil {
		return computeSalesClosed("no_device")
	}
	engine := question.engine
	if refusal := engine.paymentPause(question.ctx); refusal != nil {
		return computeSalesRefused(refusal)
	}
	versions, err := engine.catalog.newest(question.ctx, 0)
	if err != nil {
		return computeSalesClosed("catalog_unread")
	}
	if len(versions) == 0 {
		return computeSalesClosed("no_catalog")
	}
	reasons := []string{}
	for _, path := range []struct {
		name  string
		sales func(*computeSalesQuestion, *ComputeCaller, *ComputeCatalogVersion) computeSalesVerdict
	}{{name: "direct", sales: computeDirectSales}, {name: "tee", sales: computeTeeSales}} {
		verdict := path.sales(question, caller, versions[0])
		if verdict.reason == "" {
			return verdict
		}
		reasons = append(reasons, path.name+" "+verdict.reason)
	}
	return computeSalesClosed(strings.Join(reasons, ", "))
}

// The full name of a catalog row at its default effort, as a device's call names it; false for a row whose name does
// not read.
func computeSalesModel(row *protocol.InferCatalogModel) (*sidecar.InferModelName, string, bool) {
	model := (&sidecar.InferModelName{Provider: row.GetProvider(), Model: row.GetModel(), Effort: sidecar.InferEffort(row.GetDefaultEffort())}).String()
	name, err := sidecar.InferParseModelName(model, sidecar.DefaultInferSettings())
	return name, model, err == nil && !name.IsAlias()
}

// Whether a direct model serves caller's network now.
func computeDirectSales(question *computeSalesQuestion, caller *ComputeCaller, version *ComputeCatalogVersion) computeSalesVerdict {
	engine := question.engine
	for _, route := range []string{ComputeRouteInferAuthorize, ComputeRouteInferSettle} {
		if reason := question.guarded(route, caller); reason != "" {
			return computeSalesClosed(reason)
		}
	}
	var policy *sidecar.ComputePolicy
	if engine.deps.Policy != nil {
		policy = engine.deps.Policy()
	}
	if policy == nil {
		return computeSalesClosed("policy")
	}
	if _, err := engine.direct.keys.current(); err != nil {
		return computeSalesClosed("settlement_key")
	}
	verdict := computeSalesClosed("no_model")
	for _, row := range version.Answer.GetModels() {
		if row.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT {
			continue
		}
		name, model, ok := computeSalesModel(row)
		if !ok {
			continue
		}
		offer, refusal := engine.direct.offer(question.ctx, caller, policy, version, name, model)
		if refusal == nil {
			_, refusal = engine.direct.holdOf(question.ctx, caller.NetworkId, version, offer)
		}
		if refusal == nil {
			return computeSalesOpenUntil(policy.NotAfter())
		}
		verdict = computeSalesRefused(refusal)
	}
	return verdict
}

// Whether a model in a TEE serves caller's network now.
func computeTeeSales(question *computeSalesQuestion, caller *ComputeCaller, version *ComputeCatalogVersion) computeSalesVerdict {
	engine := question.engine
	for _, route := range []string{ComputeRouteInferPrepare, ComputeRouteInfer} {
		if reason := question.guarded(route, caller); reason != "" {
			return computeSalesClosed(reason)
		}
	}
	rows, ok := engine.direct.rows(caller)
	if !ok {
		return computeSalesClosed("rules_unread")
	}
	view := computeCatalogReadPolicyView(question.ctx, engine.deps.Policy, engine.catalog.teeEligibility(), engine.clock.Now)
	if view.verified == nil {
		return computeSalesClosed("policy")
	}
	verdict := computeSalesClosed("no_model")
	askedCount := 0
	for _, row := range version.Answer.GetModels() {
		if row.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
			continue
		}
		name, model, ok := computeSalesModel(row)
		if !ok {
			continue
		}
		// what memory alone refuses, so the seller is asked only about models the network may use
		if view.refusal(row) != "" {
			verdict = computeSalesClosed("policy_or_gate")
			continue
		}
		if computeTeeNetworkAllows(rows, view.verified, name, model, sidecar.ComputeLabel(row.GetLabel())) != nil {
			verdict = computeSalesClosed("network_rules")
			continue
		}
		if engine.salesSettings().TeeModelMaxCount <= askedCount {
			break
		}
		askedCount += 1
		request := computeTeeRequest{networkId: caller.NetworkId, sidecarId: caller.SidecarId, requestId: sidecar.NewId(),
			model: model, catalogVersion: version.Version}
		broker := engine.teeRouteBroker(question.ctx, caller, request)
		if broker == nil {
			verdict = computeSalesClosed("seller")
			continue
		}
		terms, ok := broker.authorized(question.ctx, request)
		if !ok {
			verdict = computeSalesClosed("refused")
			continue
		}
		if !engine.sales.funded(question.ctx, broker.account, terms.reserveUnits) {
			verdict = computeSalesClosed("account")
			continue
		}
		return computeSalesOpenUntil(computeSalesEarlier(terms.until, view.verified.NotAfter()))
	}
	return verdict
}

// The earlier of two times.
func computeSalesEarlier(first time.Time, second time.Time) time.Time {
	if second.Before(first) {
		return second
	}
	return first
}
