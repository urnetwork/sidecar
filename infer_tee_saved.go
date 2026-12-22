//go:build !ios_extension && !sidecar_http

// D-TEE-10, T7. A posted saving is the difference on the same settled
// units, never a projection of what a future job might use.
package sidecar

import (
	"math"
	"math/big"
)

// A final local settlement for one successful scheduled dispatch. No
// contested, aggregated or unconfirmed usage is a settlement. The
// original price is the independently checked quote at the due time.
type inferTeeWaitReceipt struct {
	request  Id
	charge   Id
	offer    inferTeeOffer
	original inferTeeOffer
	usage    InferUsage
}

// The broker rounds up once per whole call, at prices per million.
func (self inferTeeEstimate) billed(tier InferOfferTier) (uint64, bool) {
	total := self.price(tier)
	if total == nil {
		return 0, false
	}
	const unit = 1_000_000
	total.Add(total, big.NewInt(unit-1))
	total.Div(total, big.NewInt(unit))
	if !total.IsUint64() || total.Uint64() > math.MaxInt64 {
		return 0, false
	}
	return total.Uint64(), true
}

// Require a separately verified paid charge. A cache-write premium,
// credit, refund or fallback cannot be mistaken for a waiting discount.
func (self *inferTeeWaitReceipt) savings(offer, original inferTeeOffer) uint64 {
	if self == nil || self.request == (Id{}) || self.offer != offer || self.original != original ||
		original.provider != offer.provider || offer.provider == "" || original.name != offer.name || offer.name == "" || offer.weights == "" || offer.weights != original.weights ||
		!offer.verified || !original.verified || !offer.allowed || !original.allowed || offer.excluded || original.excluded ||
		original.tier.Name != inferTierInteractive || offer.tier.Name != inferTierInteractive && offer.tier.Name != inferTierBatch {
		return 0
	}
	usage := self.usage
	if usage.ChargeNanoUsd == 0 || usage.ProviderChargeNanoUsd != usage.ChargeNanoUsd || usage.CoveredNanoUsd != 0 ||
		usage.CacheWriteTokens != 0 || usage.CacheWriteLongTokens != 0 {
		return 0
	}
	actual := inferTeeEstimate{input: usage.InputTokens, cached: usage.CachedTokens, output: usage.OutputTokens}
	paid, ok := actual.billed(offer.tier)
	if !ok || paid != usage.ChargeNanoUsd {
		return 0
	}
	atOnce, ok := actual.billed(original.tier)
	if !ok || atOnce <= paid {
		return 0
	}
	return atOnce - paid
}

// Hand only a confirmed positive amount to the local spend reader,
// keyed by the settled request for the spend reader to deduplicate.
func (self *inferTeeScheduleStep) recordSaving(offer, original inferTeeOffer, capture *inferTeeWaitCapture) {
	if self.agent != nil {
		if capture != nil {
			capture.publish()
		}
		return
	}
	if self.settled == nil || self.saved == nil {
		return
	}
	receipt := self.settled()
	if amount := receipt.savings(offer, original); amount != 0 {
		self.saved(receipt.request, amount)
	}
}
