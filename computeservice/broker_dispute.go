// POST compute/v1/infer/dispute (DESIGN-COMPUTE §6.7, D-BAL-11, compute-8; R-INFER-6; INFER-M12-06): a device's
// charge_mismatch, a claim the broker holds the charge for review on, never a refund.
//
//  1. the request whole: a 16-byte request id, a provider this build knows, a charge id of 16 bytes or none, and two
//     sides' usage numbers within int64 (invalid, reason request). An agents' enclave names a charge of its own alone
//     (§9.7), booked by then or not: another sidecar's is refused the same way;
//  2. computeDisputeCount: BAL's ComputeDispute (controller/compute_dispute.go) stores it once by its request id in
//     compute_dispute, compute-8's fields alone, which holds its charge for GAMMA's review of held charges (§10.7);
//     counts the network's disputes, at most the ledger settings' 10 a UTC day, the rest refused rate_limited until the
//     next UTC day; and counts the provider's disputes and the networks they came from that day, which the monitor's
//     providers family reads. Past the page's rule, disputes from at least 3 networks over 0.5% of the provider's
//     requests in the UTC day, the broker raises the page's signal (alarm dispute_page), and a person reviews the held
//     charges and the canary's results;
//  3. the answer: whether this delivery recorded the dispute.
//
// Disputes alone never change the catalog (§6.7): nothing here publishes a version, suspends a provider or flags a
// network, so a few modified clients cannot remove the only remote provider. The route's log line carries no request
// id: a dispute's ids live in its row alone (IC-13). Safe for concurrent use: BAL's transaction under the network's
// fence is the serialization.

package computeservice

import (
	"context"
	"errors"
	"math"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// BAL's disputes (§6.7, D-BAL-11; BAL-M12-14): controller.ComputeDispute over an Env, or a test's. Safe for concurrent
// use.
type ComputeDisputeLedger interface {
	Dispute(ctx context.Context, request *controller.ComputeDisputeRequest) (*controller.ComputeDisputeAnswer, error)
}

// BAL's disputes over an Env.
type envComputeDisputeLedger struct {
	env      operator.Env
	settings *model.ComputeLedgerSettings
}

// See ComputeDisputeLedger.
func (self *envComputeDisputeLedger) Dispute(ctx context.Context, request *controller.ComputeDisputeRequest) (*controller.ComputeDisputeAnswer, error) {
	return controller.ComputeDispute(self.env, ctx, self.settings, request)
}

// Registers the route.
func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteInferDispute: serveComputeInferDispute,
	})
}

// The ledger's disputes: the deps', else BAL's over the engine's Env, read at use since the Env may be the process's
// global one.
func (self *ComputeEngine) disputeLedger() ComputeDisputeLedger {
	if self.deps.DisputeLedger != nil {
		return self.deps.DisputeLedger
	}
	return &envComputeDisputeLedger{env: self.Env(), settings: self.brokerSettings().ledger()}
}

// A usage's numbers as the ledger's units, false where one is past int64 or its longer-lived cache writes pass its
// writes.
func computeDisputeUnits(usage *protocol.InferDisputeUsage) (model.ComputeUnits, bool) {
	counts := []uint64{usage.GetInputTokens(), usage.GetOutputTokens(), usage.GetCachedTokens(), usage.GetSearches(),
		usage.GetCacheWriteTokens(), usage.GetCacheWriteLongTokens()}
	for _, count := range counts {
		if math.MaxInt64 < count {
			return model.ComputeUnits{}, false
		}
	}
	units := model.ComputeUnits{
		InputTokens:  int64(usage.GetInputTokens()),
		OutputTokens: int64(usage.GetOutputTokens()),
		CachedTokens: int64(usage.GetCachedTokens()),
		// cache writes by lifetime (DESIGN-SECOND-PASS.md entry 25 §50.11, QD-1884)
		CacheWriteTokens:     int64(usage.GetCacheWriteTokens()),
		CacheWriteLongTokens: int64(usage.GetCacheWriteLongTokens()),
		Searches:             int64(usage.GetSearches()),
	}
	// more longer-lived writes than writes is no usage
	return units, units.Valid()
}

// The request whole as BAL takes it, or invalid naming request.
func computeDisputeParse(parsed *protocol.InferDispute, networkId sidecar.Id) (*controller.ComputeDisputeRequest, *ComputeRefusal) {
	invalid := &ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidRequest}
	requestId, err := sidecar.IdFromBytes(parsed.GetRequestId())
	if err != nil {
		return nil, invalid
	}
	providerCode, known := ComputeProviderCodeOf(ComputeProviderId(parsed.GetProvider()))
	if !known {
		return nil, invalid
	}
	deviceUnits, ok := computeDisputeUnits(parsed.GetDeviceUsage())
	if !ok {
		return nil, invalid
	}
	providerUnits, ok := computeDisputeUnits(parsed.GetProviderUsage())
	if !ok {
		return nil, invalid
	}
	request := &controller.ComputeDisputeRequest{
		NetworkId:     networkId,
		RequestId:     requestId,
		Provider:      int16(providerCode),
		DeviceUnits:   deviceUnits,
		ProviderUnits: providerUnits,
	}
	if 0 < len(parsed.GetChargeId()) {
		chargeId, err := sidecar.IdFromBytes(parsed.GetChargeId())
		if err != nil {
			return nil, invalid
		}
		request.ChargeId = &chargeId
	}
	return request, nil
}

// The broker's count of one dispute (§6.7): BAL's record and counts, and the page's signal where this dispute, recorded
// now, finds the provider's day past the page's rule.
func (self *ComputeEngine) computeDisputeCount(ctx context.Context, request *controller.ComputeDisputeRequest) (*controller.ComputeDisputeAnswer, error) {
	answer, err := self.disputeLedger().Dispute(ctx, request)
	if err != nil {
		return nil, err
	}
	if answer.Refusal == "" && answer.Recorded && answer.Paging {
		provider, _ := ComputeProviderIdOf(ComputeProviderCode(request.Provider))
		self.alarm("dispute_page", "disputes from %d networks passed the page's share of %s's %d requests today: review its held charges and the canary's results",
			answer.ProviderNetworks, provider, answer.ProviderRequests)
	}
	return answer, nil
}

// POST /v1/infer/dispute. See the file header.
func serveComputeInferDispute(request *ComputeRequest) {
	engine := request.Engine()
	caller := request.Caller
	if caller == nil {
		request.Unavailable()
		return
	}
	parsed := &protocol.InferDispute{}
	if !request.ReadMessage(parsed) {
		return
	}
	dispute, refusal := computeDisputeParse(parsed, caller.NetworkId)
	if refusal != nil {
		request.Refuse(refusal)
		return
	}
	if caller.EnclaveIncarnation && dispute.ChargeId != nil {
		// an enclave has charges of its own alone to dispute, never another sidecar's of its sponsor's network. Its
		// dispute may come after compute_settle booked the charge and deleted the operation's row
		own, err := engine.direct.ledger().ChargedTo(request.Ctx, caller.NetworkId, *dispute.ChargeId, caller.SidecarId)
		if err != nil {
			request.Unavailable()
			return
		}
		if !own {
			request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidRequest})
			return
		}
	}
	answer, err := engine.computeDisputeCount(request.Ctx, dispute)
	switch {
	case errors.Is(err, controller.ErrComputeRefundArgs):
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalInvalid, Reason: ComputeDirectInvalidRequest})
		return
	case err != nil:
		request.Unavailable()
		return
	case answer.Refusal == controller.ComputeDisputeRefusalLimit:
		// the network's day of disputes is spent: asked again at the next UTC day
		now := request.Now().UTC()
		nextDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
		request.Refuse(&ComputeRefusal{Code: ComputeRefusalRateLimited, Reason: string(controller.ComputeDisputeRefusalLimit), RetryAfter: nextDay.Sub(now)})
		return
	case answer.Refusal != "":
		request.Unavailable()
		return
	}
	request.Reply(&protocol.InferDisputeAnswer{Recorded: answer.Recorded})
}
