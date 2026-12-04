// Direct calls in the ledger (DESIGN-COMPUTE §9.7's direct row and Budgets as caps, §9.11's mismatch row, §6.6's
// direct path; D-BAL-5, D-BAL-9, D-BAL-15, R-BAL-8, IC-6; Q-BAL-14 by CO-42; BAL-M12-21; Q-BAL-16 by the owner,
// QD-1678, which replaced QD-1260's (b)): the calls the broker's direct authorization and its settlements make, beside
// the handoff compute_ledger.go keeps.
//
//	ComputeDirectHold      a direct call's admission: ComputeDirectAllowed, then ComputeHold on the direct path, which
//	                       holds the declared model's worst case against the balance (CO-42), reserves in every
//	                       applicable budget the provider's costliest worst case or the smallest room a budget has left
//	                       where that still covers the declared worst case, and admits only under the exposure rule,
//	                       all in the network's one script (model.computeHoldDirectScript), then commits the row
//	                       before anything is signed. One hold per authorization: a retry is a new admission
//	ComputeDirectAllowed   whether a network's direct calls may be admitted: refused while a review finds a mismatch
//	                       the network's, or while two mismatches no review dismissed fall within the settings' 30 days
//	                       of each other, never its enclaves or TEE calls, which never ask (§9.11)
//	ComputeDirectMismatch  the network flagged for a served model other than the declared entry, beyond its aliases
//	                       (§6.6): recorded once a call in compute_direct_mismatch, answering whether its direct calls
//	                       are now refused
//	ComputeDirectReview    an operator's review of a mismatch: the network's, which refuses its direct calls, or
//	                       dismissed, the provider's substitution, which counts nowhere
//	ComputeDirectJudge     how a receipt's served model reads against the declared entry: declared (its id, an alias
//	                       or a prefixed form recorded at the provider's gate), the provider's substitution (an id it
//	                       listed only after the call's admission) or a mismatch
//	ComputeDirectSettle    a direct call's settlement whole: ComputeSettle on the direct path, then the served model
//	                       judged and a mismatch recorded, answering the charge, the provider's whole charge, and
//	                       whether the network's direct calls are now refused
//
// Settling a direct call is ComputeSettle on the direct path (INFER's receipt or usage lookup, compute_direct_settle):
// the outcome's amount is the provider's whole charge at the call's catalog version's prices of the model served, or
// outside the catalog its own charge times the markup, and the network is charged all of it (Q-BAL-16 by the owner,
// QD-1678): where it runs past the call's budget reservation, the overrun is charged past the budget's room, counted to
// every budget the call reserved in and to every spend figure, and URnetwork absorbs nothing, the charge row's
// absorbed_nano_usd kept zero for the record's shape. A charge that takes the balance under the floor is booked as any
// charge is, and the states suspend the network by the floor's rule (§9.9). ComputeDirectSettle adds the served model's
// judgment for a caller that brings the provider's ids. A call whose lookup cannot answer stays open, pending and never
// charged, and compute_op_recover releases it at no charge at 24 hours (BAL-M12-04). Where the provider enforces a
// bound the broker signs, the broker asks the declared worst case as the costliest, so the reservation is the declared
// worst case and nothing runs short.
//
// A price or alias counts from the point the broker read it: a call is held, reserved and charged by the catalog
// version and price read its row records, which a later read never changes, and a receipt naming an id the provider
// listed after the call's admission is the provider's substitution (ComputeDirectJudge), never the network's.
//
// The mismatch record is compute_direct_mismatch, under compute-1 by the owner's answer QD-1476
// (model/compute_hold_direct.go): its refusal is what bounds a lying device over time, so the direct hold's shortfall
// bound is the settings' DirectExposureNanoUsd (computeHoldShortfallMax), the network's exposure: its open direct calls
// run at most that past their reservations, which the network is charged, and, the second mismatch within the window
// refusing the network, a device's lies at most twice that in the window (§9.7). The row names the network for a
// review; no alarm does (IC-13). A row is kept the settings' DirectMismatchRetention and deleted with its network
// (ComputeCloseNetwork, compute_rollup_day).
//
// Each function takes the Env first (owner decision 594). Safe for concurrent use: the network's script, the rows'
// conditional moves and the mismatch record's key are the serialization.

package controller

import (
	"context"
	"fmt"
	"slices"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// One direct call's admission (§6.6's step 2, §9.7's direct row).
type ComputeDirectHoldRequest struct {
	NetworkId operator.Id
	// The device's request id, the operation's subject.
	RequestId operator.Id
	SidecarId operator.Id
	AgentId   *operator.Id
	// The member it counts to: an untagged sidecar's, or a tagged sidecar's or enclave's sponsor; nil for none.
	MemberId *operator.Id
	// The model, <provider>-<model>, the catalog version that priced it, the provider's code and the price read the
	// broker had at the admission, which the row records so the call is charged as it was admitted.
	CatalogId      string
	CatalogVersion int64
	Provider       int16
	PriceRead      int64
	// The declared model's worst case at the version's prices, which the balance holds (CO-42).
	DeclaredNanoUsd int64
	// The provider's costliest worst case over its whole model list as the broker last read it, at least the declared
	// one: the most a reservation takes and what the exposure rule counts the open call at. A provider that enforces a
	// bound the broker signs is asked the declared worst case here, its bound's.
	CostliestNanoUsd int64
	// The budget lines the call is checked and reserved against.
	Lines []*model.ComputeBudgetLine
	// What resolves every row's lines where the network's projection is lost and this call rebuilds it; nil leaves it.
	Budgets ComputeBudgetLines
	// The provider's capacity check; nil admits.
	Capacity ComputeProviderCapacity
}

// The handoff's request for a direct call.
func (self *ComputeDirectHoldRequest) holdRequest() *ComputeHoldRequest {
	catalogId := self.CatalogId
	catalogVersion := self.CatalogVersion
	priceRead := self.PriceRead
	return &ComputeHoldRequest{
		NetworkId:      self.NetworkId,
		Kind:           model.ComputeChargeKindInference,
		Path:           model.ComputeHoldPathDirect,
		SubjectRef:     self.RequestId,
		SidecarId:      self.SidecarId,
		AgentId:        self.AgentId,
		MemberId:       self.MemberId,
		CatalogId:      &catalogId,
		CatalogVersion: &catalogVersion,
		Provider:       self.Provider,
		PriceRead:      &priceRead,
		HoldNanoUsd:    self.DeclaredNanoUsd,
		ReserveNanoUsd: self.CostliestNanoUsd,
		Lines:          self.Lines,
		Budgets:        self.Budgets,
		Capacity:       self.Capacity,
	}
}

// Admits one direct call (see the file header): checked whole before any store, then refused with reason mismatch
// where the network's direct calls are refused, else held by ComputeHold's direct path. A refusal is an answer, never
// an error; an error means the ledger could not say, and the caller signs nothing.
func ComputeDirectHold(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeDirectHoldRequest) (*ComputeHoldAnswer, error) {
	holdRequest := request.holdRequest()
	if err := computeHoldCheck(settings, holdRequest); err != nil {
		return nil, err
	}
	allowed, err := ComputeDirectAllowed(env, ctx, settings, request.NetworkId)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return &ComputeHoldAnswer{Refusal: &ComputeRefusal{Reason: ComputeRefusalMismatch}}, nil
	}
	return ComputeHold(env, ctx, settings, holdRequest)
}

// Whether networkId's direct calls may be admitted (§9.11): false while a review finds a mismatch the network's, or
// while two mismatches no review dismissed fall within the settings' DirectMismatchWindow of each other. The broker asks
// this for direct calls alone, so a refusal never touches a network's enclaves or TEE calls. An error means the record
// could not say, and the caller admits nothing.
func ComputeDirectAllowed(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id) (bool, error) {
	var zero operator.Id
	if networkId == zero {
		return false, fmt.Errorf("%w: no network", ErrComputeLedgerArgs)
	}
	refused, err := model.ComputeDirectRefused(env, ctx, networkId, settings.DirectMismatchWindow)
	if err != nil {
		return false, err
	}
	return !refused, nil
}

// One served model the broker found other than the declared entry, beyond its recorded aliases (§6.6): what
// ComputeDirectMismatch records toward the network.
type ComputeDirectMismatchReport struct {
	NetworkId operator.Id
	// The call's operation key, its charge's id.
	OpKey    operator.Id
	Provider int16
	// The catalog id the call was admitted for and the provider's own id of the model its receipt named.
	CatalogId     string
	ServedModelId string
	// When the receipt or the lookup told it; kept to the minute.
	Time time.Time
}

// What recording a mismatch came to.
type ComputeDirectMismatchAnswer struct {
	// The report's call was recorded now; false for a call recorded before, as a receipt delivered twice.
	Recorded bool
	// The network's direct calls are refused now (ComputeDirectAllowed), this mismatch the second in the window or a
	// review standing.
	Refused bool
}

// Flags report's network for a mismatch (§6.6, §9.11), once a call, and answers whether its direct calls are refused
// now. The broker alarms on every mismatch it reports, naming its provider and no network (IC-13): the row this keeps
// is where a review finds the network, the call and both models.
func ComputeDirectMismatch(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, report *ComputeDirectMismatchReport) (*ComputeDirectMismatchAnswer, error) {
	recorded, err := model.ComputeDirectMismatchInsert(env, ctx, settings, &model.ComputeDirectMismatchRow{
		OpKey:        report.OpKey,
		NetworkId:    report.NetworkId,
		Provider:     report.Provider,
		CatalogId:    report.CatalogId,
		ServedModel:  report.ServedModelId,
		MismatchTime: report.Time,
	})
	if err != nil {
		return nil, err
	}
	allowed, err := ComputeDirectAllowed(env, ctx, settings, report.NetworkId)
	if err != nil {
		return nil, err
	}
	return &ComputeDirectMismatchAnswer{Recorded: recorded, Refused: !allowed}, nil
}

// An operator's review of opKey's mismatch (§9.11), its reference a ticket's id: whether the network's direct calls are
// refused after it. A review that dismisses the mismatches that refused a network admits its direct calls again.
// `sidecarctl`'s command for it is OPS's and not built; until it is, an operator reviews by this call alone.
func ComputeDirectReview(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, opKey operator.Id, review model.ComputeDirectMismatchReview, ref string) (bool, error) {
	clock, err := env.Clock()
	if err != nil {
		return false, err
	}
	reviewed, err := model.ComputeDirectMismatchReviewSet(env, ctx, settings, opKey, review, ref, clock.Now())
	if err != nil {
		return false, err
	}
	allowed, err := ComputeDirectAllowed(env, ctx, settings, reviewed.NetworkId)
	if err != nil {
		return false, err
	}
	return !allowed, nil
}

// How a direct call's served model reads against its declared entry (§6.6, §9.7, §9.11).
type ComputeDirectServed int

const (
	// The declared entry's own id, or one the provider maps to it, an alias or a prefixed form recorded at its gate:
	// no mismatch.
	ComputeDirectServedDeclared ComputeDirectServed = 1
	// An id the provider listed only after the call's admission: its substitution, never the network's mismatch.
	ComputeDirectServedSubstitution ComputeDirectServed = 2
	// Any other id: a mismatch that counts toward the network (ComputeDirectMismatch).
	ComputeDirectServedMismatch ComputeDirectServed = 3
)

// Judges servedModelId (see ComputeDirectServed): declaredModelIds are every id the provider maps to the declared
// entry as of the call's price read, its aliases and prefixed forms among them, and listedModelIds the provider's whole
// list as of that read. An id outside both is the network's mismatch, as is one outside the declared ids where no list
// was read, since only a list read at the admission shows the provider added it later; a review can dismiss either.
func ComputeDirectJudge(servedModelId string, declaredModelIds []string, listedModelIds []string) ComputeDirectServed {
	if slices.Contains(declaredModelIds, servedModelId) {
		return ComputeDirectServedDeclared
	}
	if 0 < len(listedModelIds) && !slices.Contains(listedModelIds, servedModelId) {
		return ComputeDirectServedSubstitution
	}
	return ComputeDirectServedMismatch
}

// One direct call's settlement whole (see the file header).
type ComputeDirectSettleRequest struct {
	NetworkId operator.Id
	OpKey     operator.Id
	// The provider's usage and its whole charge at the call's catalog version's prices of the model served, or outside
	// the catalog its own charge times the markup, which the network is charged whole; the cost; the end and settle
	// times. Nothing absorbed: an outcome naming an absorbed amount is refused (QD-1678).
	Outcome *ComputeOutcome
	// The provider's code, the catalog id the call was admitted for and the provider's id of the model its receipt or
	// usage record named.
	Provider      int16
	CatalogId     string
	ServedModelId string
	// What ComputeDirectJudge reads, as of the call's price read: the ids the provider maps to the declared entry and
	// its whole list.
	DeclaredModelIds []string
	ListedModelIds   []string
	// Where the hold is gone from the projection, the lines its charge counts to.
	Budgets ComputeBudgetLines
}

// What a direct call's settlement came to.
type ComputeDirectSettleAnswer struct {
	State ComputeSettleState
	// For settled and repeat: what the network was charged, the provider's whole charge as its row holds it, past the
	// call's budget reservation where it ran over (QD-1678), which the call's usage event shows (§7.6).
	ChargedNanoUsd int64
	// The served model's judgment.
	Served ComputeDirectServed
	// For a mismatch: whether this call's mismatch is recorded (now or by an earlier delivery), and whether the
	// network's direct calls are refused now.
	MismatchRecorded bool
	Refused          bool
}

// Settles a direct call and judges what its provider served (see the file header): the settlement first, since the
// charge stands whatever the judgment; a mismatch is recorded only for a row that settled, now or before, so a
// released or vanished call flags nothing. An error after the settlement committed leaves it committed: a repeat of
// the request finds the row settled and judges again.
func ComputeDirectSettle(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, request *ComputeDirectSettleRequest) (*ComputeDirectSettleAnswer, error) {
	settled, err := ComputeSettle(env, ctx, settings, &ComputeSettleRequest{
		NetworkId: request.NetworkId,
		OpKey:     request.OpKey,
		Path:      model.ComputeHoldPathDirect,
		Outcome:   request.Outcome,
		Budgets:   request.Budgets,
	})
	if err != nil {
		return nil, err
	}
	answer := &ComputeDirectSettleAnswer{
		State:  settled.State,
		Served: ComputeDirectJudge(request.ServedModelId, request.DeclaredModelIds, request.ListedModelIds),
	}
	if settled.Outcome != nil {
		answer.ChargedNanoUsd = settled.Outcome.AmountNanoUsd
	}
	if answer.Served != ComputeDirectServedMismatch || (settled.State != ComputeSettleSettled && settled.State != ComputeSettleRepeat) {
		return answer, nil
	}
	mismatch, err := ComputeDirectMismatch(env, ctx, settings, &ComputeDirectMismatchReport{
		NetworkId:     request.NetworkId,
		OpKey:         request.OpKey,
		Provider:      request.Provider,
		CatalogId:     request.CatalogId,
		ServedModelId: request.ServedModelId,
		Time:          request.Outcome.EndTime,
	})
	if err != nil {
		return nil, err
	}
	answer.MismatchRecorded = true
	answer.Refused = mismatch.Refused
	return answer, nil
}
