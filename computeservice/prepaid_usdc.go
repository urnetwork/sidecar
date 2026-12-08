// Provider-side capacity and reconciliation for a prepaid USDC account. These checks consume observations already
// normalized by the account and billing authorities. The caller owns external reads, funding and ledger changes.

package computeservice

import (
	"errors"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// A count in the configured account's USDC unit. The account authority supplies the unit identity and scale.
// Balance, reservations, credits and usage compare in that unit.
type computeUsdcUnits int64

// Opaque identifiers from the deployment's account configuration. The account id must distinguish environments.
// The unit id must change if the authoritative meaning of one account unit changes.
type computeUsdcAccountRef struct {
	provider  ComputeProviderId
	accountId string
	unitId    string
}

// Whether the account and its unit are named for a provider this build knows.
func (self computeUsdcAccountRef) valid() bool {
	_, known := ComputeProviderCodeOf(self.provider)
	return known && strings.TrimSpace(self.accountId) != "" && strings.TrimSpace(self.unitId) != ""
}

// A balance returned for exactly one configured account, in its declared unit.
type computeUsdcBalance struct {
	account    computeUsdcAccountRef
	units      computeUsdcUnits
	observedAt time.Time
}

// Reservations and served costs still missing from this balance. The caller reads this with the balance in the same
// transaction as the new reservation. Moving a request from held to served replaces its hold, and served costs stay
// in exposure until a balance observation is known to include them.
type computeUsdcExposure struct {
	account          computeUsdcAccountRef
	heldUnits        computeUsdcUnits
	unreflectedUnits computeUsdcUnits
}

var (
	errComputeUsdcInput              = errors.New("compute usdc: invalid account or capacity input")
	errComputeUsdcBalanceUnavailable = errors.New("compute usdc: no current account balance")
	errComputeUsdcCapacity           = errors.New("compute usdc: insufficient account balance")
)

// Checks a reservation in the account's units against a fresh read. The caller owns the reservation, its request key,
// and any retry timing. Subtract separately so even very large exposures cannot wrap into capacity.
func computeUsdcCheckCapacity(now time.Time, maxBalanceAge time.Duration, account computeUsdcAccountRef,
	balance *computeUsdcBalance, exposure computeUsdcExposure, requestedUnits computeUsdcUnits) error {
	if !account.valid() || exposure.account != account || requestedUnits < 0 || exposure.heldUnits < 0 ||
		exposure.unreflectedUnits < 0 || now.IsZero() || maxBalanceAge <= 0 {
		return errComputeUsdcInput
	}
	if balance == nil {
		return errComputeUsdcBalanceUnavailable
	}
	if balance.account != account || balance.units < 0 || balance.observedAt.IsZero() || balance.observedAt.After(now) {
		return errComputeUsdcInput
	}
	if maxBalanceAge <= now.Sub(balance.observedAt) {
		return errComputeUsdcBalanceUnavailable
	}

	available := max(0, balance.units-exposure.heldUnits)
	available = max(0, available-exposure.unreflectedUnits)
	if available < requestedUnits {
		return errComputeUsdcCapacity
	}
	return nil
}

// The reference an operator records and the account authority matches. Rail ids are opaque and separate from the
// account's unit id. A reference may be reused by a different rail or account.
type computeUsdcFundingRef struct {
	account   computeUsdcAccountRef
	railId    string
	reference string
}

// A payment the operator recorded as sent.
type computeUsdcFundingRecord struct {
	key computeUsdcFundingRef
	// The expected amount the provider account will receive, in the authority's account units.
	expectedCreditUnits computeUsdcUnits
	paidAt              time.Time
}

// An observed provider-account credit. The funding authority is responsible for verifying its provenance.
type computeUsdcFundingCredit struct {
	key        computeUsdcFundingRef
	units      computeUsdcUnits
	creditedAt time.Time
}

// Matches one observed credit to the recorded payment and its full expected account credit.
// Funding affects capacity only through a fresh balance.
func computeUsdcFundingCreditMatches(now time.Time, payment computeUsdcFundingRecord, credit *computeUsdcFundingCredit) bool {
	return credit != nil && payment.key.account.valid() && strings.TrimSpace(payment.key.railId) != "" &&
		strings.TrimSpace(payment.key.reference) != "" && credit.key == payment.key &&
		payment.expectedCreditUnits > 0 && credit.units == payment.expectedCreditUnits &&
		!now.IsZero() && !payment.paidAt.IsZero() && !credit.creditedAt.IsZero() &&
		!credit.creditedAt.Before(payment.paidAt) && !credit.creditedAt.After(now)
}

// The broker request and the provider's request id linked by the serving path.
type computeUsdcRequestRef struct {
	account computeUsdcAccountRef
	// The account authority's billing scope. Use a shared scope wherever provider request ids share a namespace.
	railId            string
	requestId         operator.Id
	providerRequestId string
}

// The unique provider billing identity. A unit change leaves this identity intact.
type computeUsdcBillingKey struct {
	provider          ComputeProviderId
	accountId         string
	railId            string
	providerRequestId string
}

// Keys the claim independently of the amount's unit.
func (self computeUsdcRequestRef) billingKey() computeUsdcBillingKey {
	return computeUsdcBillingKey{
		provider:          self.account.provider,
		accountId:         self.account.accountId,
		railId:            self.railId,
		providerRequestId: self.providerRequestId,
	}
}

// The broker's expected cost in the account's USDC unit, from the account's applicable pricing contract.
type computeUsdcRequestCharge struct {
	key   computeUsdcRequestRef
	units computeUsdcUnits
}

// A provider usage record after the billing authority linked it to the broker request and normalized its cost.
type computeUsdcRequestUsage struct {
	key   computeUsdcRequestRef
	state ComputeUsageState
	units computeUsdcUnits
}

// What one request's comparison establishes. The caller uses a match to reconcile exposure by the same request key.
type computeUsdcReconcileResult int

const (
	computeUsdcReconcileMismatch computeUsdcReconcileResult = iota
	computeUsdcReconcileMissing
	computeUsdcReconcilePending
	computeUsdcReconcileMatched
	computeUsdcReconcileUnavailable
)

// Compares accounts, request ids and the completed cost. billingRequest returns the broker request that claimed the
// provider billing id, or its zero value for an unclaimed id. The caller runs this lookup and inserts the unique
// claim in the same durable transaction as posting the usage and replacing the hold.
func computeUsdcReconcileRequest(charge computeUsdcRequestCharge, usage *computeUsdcRequestUsage,
	billingRequest func(computeUsdcBillingKey) (operator.Id, error)) computeUsdcReconcileResult {
	if !charge.key.account.valid() || charge.key.requestId == (operator.Id{}) ||
		strings.TrimSpace(charge.key.railId) == "" || strings.TrimSpace(charge.key.providerRequestId) == "" ||
		charge.units < 0 {
		return computeUsdcReconcileMismatch
	}
	if usage == nil {
		return computeUsdcReconcileMissing
	}
	if usage.key != charge.key {
		return computeUsdcReconcileMismatch
	}
	switch usage.state {
	case ComputeUsageUnknown:
		return computeUsdcReconcileMissing
	case ComputeUsageInProgress:
		return computeUsdcReconcilePending
	case ComputeUsageFinished:
		if usage.units != charge.units {
			return computeUsdcReconcileMismatch
		}
	default:
		return computeUsdcReconcileMismatch
	}
	if billingRequest == nil {
		return computeUsdcReconcileUnavailable
	}
	claimedBy, err := billingRequest(charge.key.billingKey())
	if err != nil {
		return computeUsdcReconcileUnavailable
	}
	if claimedBy != (operator.Id{}) && claimedBy != charge.key.requestId {
		return computeUsdcReconcileMismatch
	}
	return computeUsdcReconcileMatched
}
