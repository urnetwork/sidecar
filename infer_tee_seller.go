//go:build !ios_extension && !sidecar_http

// A run's seller choice, after verification and before the first token.
// Only prices checked directly against their sellers may move that choice.
package sidecar

import (
	"context"
	"crypto/ed25519"
	"math"
	"math/big"
	"slices"
	"time"
)

// A bench and seller comparison for §6.6.1. The gate and evidence are
// device results, never fields read from an offer in the remote catalog.
type inferTeeOffer struct {
	name     string
	provider string
	// The model's name in the catalog, without its seller or effort.
	model   string
	weights string
	// The holder the signed policy names. It can rule an offer out, and never proves custody.
	holder   string
	label    ComputeLabel
	custody  *inferTeeCustody
	verified bool
	allowed  bool
	excluded bool
	bench    string
	score    int
	latency  time.Duration
	tier     InferOfferTier
	start    time.Time
	duration time.Duration
}

// Holds for a run with a measured prefix or an estimate from the bench.
// All prices are in nanoUSD per million tokens and compared as integers.
type inferTeeEstimate struct {
	input, cached, output uint64
}

// The same token mix applies to both offers. Preserve ratios exactly,
// even at prices whose products overflow a single machine word.
func (self inferTeeEstimate) price(tier InferOfferTier) *big.Int {
	if self.input == 0 || self.cached > self.input || tier.InputNanoUsdPerMillion < 0 || tier.OutputNanoUsdPerMillion < 0 || tier.CachedInputNanoUsdPerMillion < 0 {
		return nil
	}
	var result, term big.Int
	add := func(count uint64, rate int64) {
		term.SetUint64(count)
		result.Add(&result, term.Mul(&term, big.NewInt(rate)))
	}
	add(self.input-self.cached, tier.InputNanoUsdPerMillion)
	add(self.cached, tier.CachedInputNanoUsdPerMillion)
	add(self.output, tier.OutputNanoUsdPerMillion)
	return &result
}

// A genuine match between the advertised price and the one the
// seller signed or returned through the policy-pinned tunnel. The caller
// supplies the verified read. No such source means no steering.
type inferTeeSellerPrice func(context.Context, inferTeeOffer) (InferOfferTier, error)

// One decision per run. Last-run totals are required to offer a discount
// for a schedule. No deadline or a running step disables delayed starts.
type inferTeeSellerChoice struct {
	settings    *InferTeeSettings
	anySeller   bool
	attended    bool
	cheapestBy  bool
	independent bool
	behind      bool
	now         time.Time
	deadline    time.Time
	estimate    inferTeeEstimate
	sellerPrice inferTeeSellerPrice
	mismatch    func(string)
}

// Check the provider, score, weights, current permissions and kind of
// task. A seller's custody claim has no part in this test.
func (self *inferTeeSellerChoice) equivalent(picked, candidate inferTeeOffer) bool {
	if !candidate.verified || !candidate.allowed || candidate.excluded ||
		candidate.name == "" || candidate.provider == "" || candidate.weights == "" || candidate.weights != picked.weights ||
		!candidate.label.Meets(ComputeLabelAp) || !candidate.label.Meets(picked.label) || candidate.label == ComputeLabelLocal ||
		picked.holder == inferTeeCustodian && candidate.holder != inferTeeCustodian ||
		picked.custody != nil && candidate.custody == nil || candidate.custody != nil && !clockBeforeEnd(self.now, candidate.custody.expires) {
		return false
	}
	if candidate.provider != picked.provider || candidate.name != picked.name {
		if !self.anySeller || picked.bench == "" || candidate.bench != picked.bench || picked.score < 0 || picked.score > 100 || candidate.score < 0 || candidate.score > 100 || candidate.score+self.settings.BenchMarginPoints < picked.score || picked.score+self.settings.BenchMarginPoints < candidate.score {
			return false
		}
	}
	if self.attended && candidate.latency <= 0 {
		return false
	}
	delayed := candidate.start.After(self.now)
	switch candidate.tier.Name {
	case inferTierBatch:
		if candidate.tier.WindowSeconds <= 0 || candidate.tier.WindowSeconds > int64((time.Duration(math.MaxInt64))/time.Second) {
			return false
		}
	case inferTierInteractive:
		if candidate.tier.WindowSeconds != 0 {
			return false
		}
	default:
		return false
	}
	if !delayed && candidate.tier.Name == inferTierInteractive {
		return true
	}
	if !self.cheapestBy || !self.independent || self.behind || self.deadline.IsZero() || candidate.duration <= 0 {
		return false
	}
	bound := max(candidate.duration, time.Duration(candidate.tier.WindowSeconds)*time.Second)
	start := self.now
	if delayed {
		start = candidate.start
	}
	return !start.Add(bound).After(self.deadline)
}

// Recheck both prices, since overpricing the original would also move
// the run. Refuse the whole move on a mismatch or unavailable authority.
func (self *inferTeeSellerChoice) choose(ctx context.Context, picked inferTeeOffer, offers []inferTeeOffer) inferTeeOffer {
	if self.settings == nil || self.sellerPrice == nil || !self.equivalent(picked, picked) || self.settings.MinimumSavingPercent < 0 || self.settings.MinimumSavingPercent > 100 {
		return picked
	}
	baseline := self.estimate.price(picked.tier)
	if baseline == nil || baseline.Sign() == 0 {
		return picked
	}
	fastest := picked.latency
	eligible := make([]inferTeeOffer, 0, len(offers))
	for _, offer := range offers {
		if self.equivalent(picked, offer) {
			eligible = append(eligible, offer)
			fastest = min(fastest, offer.latency)
		}
	}
	best := picked
	price := baseline
	for _, offer := range eligible {
		if self.attended && offer.latency-fastest > self.settings.AttendedLatencyMargin {
			continue
		}
		candidate := self.estimate.price(offer.tier)
		if candidate == nil || candidate.Cmp(price) >= 0 {
			continue
		}
		best, price = offer, candidate
	}
	if price == baseline || new(big.Int).Mul(price, big.NewInt(100)).Cmp(new(big.Int).Mul(baseline, big.NewInt(int64(100-self.settings.MinimumSavingPercent)))) > 0 {
		return picked
	}
	for _, offer := range []inferTeeOffer{picked, best} {
		direct, err := self.sellerPrice(ctx, offer)
		if err != nil || ctx.Err() != nil {
			return picked
		}
		if direct != offer.tier {
			if self.mismatch != nil {
				self.mismatch(offer.provider)
			}
			return picked
		}
	}
	return best
}

// The member can opt in only by canonical name and never by glob.
func (self *harnessModelsLimits) checkAnySeller(names []string) error {
	if len(names) > self.settings.AllowMaxCount {
		return ErrModelsKeyInvalid
	}
	for index, name := range names {
		parsed, err := InferParseModelName(name, self.infer)
		if err != nil || parsed.Effort == "" || parsed.Provider == "local" || slices.Contains(names[:index], name) {
			return ErrModelsKeyInvalid
		}
	}
	return nil
}

// Strict reader-first eligibility. Transports still use their own
// publication gate, independent of the new seller fields.
func (self *ComputePolicyBuilder) checkSellerPublication(policy *ComputePolicy) error {
	if !self.settings.SellerPolicySignable {
		for _, row := range policy.Tcb.Snp.MinFirmware {
			if row.Microcode != 0 || row.Mitigations != 0 {
				return computePolicyBuildError(errComputePolicyBuildFormat, "SNP floors before the reader release")
			}
		}
		for _, provider := range policy.Providers {
			if slices.ContainsFunc(provider.Profiles, func(p *ComputePolicyProfile) bool { return p.ServiceTd != "" || p.hasGpuFloor() }) || provider.Holder != "" || provider.PriceList != nil || provider.PriceKey != "" || slices.ContainsFunc(provider.Models, func(model *ComputePolicyModel) bool {
				return model.Weights != "" || model.BenchTasks != "" || model.BenchScore != nil
			}) {
				return computePolicyBuildError(errComputePolicyBuildFormat, "seller policy before every release can read it (SellerPolicySignable)")
			}
		}
	}
	return nil
}

// Absence of a price source permits no seller comparison. A holder
// declaration does not itself satisfy a private mark or residency.
func (self *ComputePolicyProvider) checkSeller(settings *AttestSettings) error {
	if self.Holder != "" && self.Holder != inferTeeAnonymous && self.Holder != inferTeeCustodian {
		return computePolicyFormatError("invalid seller holder")
	}
	if self.PriceKey != "" && (self.PriceList != nil || !computePolicyHex(self.PriceKey, ed25519.PublicKeySize)) {
		return computePolicyFormatError("invalid seller price source")
	}
	if self.PriceList != nil {
		return self.PriceList.check("price_list", false, settings)
	}
	return nil
}

// A picker can offer the opt-in only if there is another seller for
// these exact weights. Signing and dispatch enforce the additional
// benchmark, price, custody and spending checks independently.
func inferTeeMultipleSellers(entry *InferCatalogEntry, policy *ComputePolicy) bool {
	if policy == nil || entry == nil || entry.Kind != InferCatalogKindTee || entry.Remote == nil ||
		entry.Unavailable != "" || entry.Remote.Weights == "" {
		return false
	}
	provider := policy.Provider(entry.Provider)
	if provider == nil {
		return false
	}
	model := provider.Model(entry.Model)
	if model == nil || model.Weights != entry.Remote.Weights || model.ProviderModelId != entry.Remote.ProviderModelId {
		return false
	}
	for _, seller := range policy.Providers {
		if seller.Id == provider.Id || !seller.Label.Meets(provider.Label) {
			continue
		}
		for _, offer := range seller.Models {
			if offer.Weights == model.Weights {
				return true
			}
		}
	}
	return false
}
