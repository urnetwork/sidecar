// The treasury's tunables (DESIGN-COMPUTE §10.2, §10.4, §10.6; QD-702; GAMMA-M12-01): every number the payments frame
// reads, each a field set only by DefaultGammaTreasurySettings. Since the owner's simplification of 2026-12-02 there is
// no float, no deposit buffer and no account kept between bounds by a job (QD-1636, QD-1637): one page fires when a
// provider's account holds under a few days of its forecast, and an operator tops it up to a target, by gamma's top-up
// for a provider that takes gamma and by card, TAO or USDC for one that does not, recording what was paid. So the
// settings are the forecast's window, the page's and the target's days, the checks the top-up's mint makes on the
// chain's price feed and its simulation, and the bounds of what the treasury reads and records. The chain's own limits
// (the feed's 300 blocks, a mint's 0.1 gamma) are settings fields whose defaults are the chain's values (QD-702).
//
// The page and the target come in two pairs, one for each way compute_gamma.yml pays a provider (QD-1776). URnetwork's
// account at a provider paid in gamma answers to one chain key, K_P, whose thief could spend all it holds (§10.5), so
// that account pages under 3 days of its forecast and is topped up to 7, about a week at stake. A provider paid by hand
// keeps a prepaid account no chain key controls, which pages under 5 days and is topped up to 14. Bounds answers the
// pair a method names and refuses every other method: a provider compute_gamma.yml gives no method has neither pair,
// and never borrows the longer one.
//
// A settings value is read, never changed, once a caller holds it: a caller changes its own copy first.

package computeservice

import (
	"fmt"
	"math"
	"time"
)

// The treasury's tunables. See the file header.
type GammaTreasurySettings struct {
	// How many whole UTC days before today a provider's trailing mean daily cost reads (§10.4): 7.
	ForecastTrailingDayCount int
	// The balance check's page for a provider paid in gamma (GAMMA-M12-10, QD-1776): its account holding less than
	// this much of its forecast pages, 3 days, time enough to run gamma's top-up (GAMMA-M12-07) after a weekend.
	GammaPageUnder time.Duration
	// What gamma's top-up raises such an account to (QD-1776): 7 days of its forecast, half a manual provider's
	// target, so a stolen K_P can spend about a week there; at a steady forecast an operator tops it up about every 4
	// days. It must pass GammaPageUnder.
	GammaTopUpTo time.Duration
	// The balance check's page for a provider paid by hand, by card, TAO or USDC into a prepaid account no chain key
	// controls (GAMMA-M12-10, QD-1637, QD-1776): 5 days, time enough for a person to pay after a weekend.
	ManualPageUnder time.Duration
	// What an operator's payment raises such an account to (GAMMA-M12-12, QD-1776): 14 days of its forecast, so at a
	// steady forecast an operator pays it about every 9 days. It must pass ManualPageUnder.
	ManualTopUpTo time.Duration
	// The most price impact a top-up's mint may take, in basis points of what its TAO buys at the feed's accepted
	// price: 100, 1% (§10.4). Past it the mint is refused, or split by the operator.
	MintImpactMaxBasisPoints int64
	// The oldest TAO/USD feed a mint is made on, in blocks: 300, the chain's own bound (§10.2). A spend takes no price.
	PriceFeedMaxAgeBlocks uint64
	// The least gamma a mint gives, in units: 0.1 gamma, the chain's own bound (§10.2).
	MintMinUnits uint64
	// The largest compute_gamma.yml the treasury reads, in bytes: 64 KiB, room for every provider many times over.
	ConfigMaxByteCount int
	// The most providers compute_gamma.yml lists: 64, past every provider this build knows.
	ConfigProviderMaxCount int
	// The largest whole-dollar floor compute_gamma.yml may set a provider: $1,000,000 a day, so a typo of many digits
	// is refused rather than paging every hour.
	FloorMaxUsd int64
	// How much of a provider's day_max_usd the open calls of one network may hold where compute_gamma.yml does not say,
	// in percent: 5 (owner decision 1266).
	NetworkOpenPercent int64
	// The longest reference, operator name or reason a recorded payment or a top-up's step holds, in bytes: 1024. A
	// longer one is refused, never cut.
	RecordTextMaxByteCount int
	// Both clear signatures must be this recent (QD-1739).
	ClearWindow time.Duration
	// Maximum attempts in a wallet watch pass before an unreadable-chain page.
	ChainWatchAttempts int
}

// The defaults, the only place one is set.
func DefaultGammaTreasurySettings() *GammaTreasurySettings {
	return &GammaTreasurySettings{
		ForecastTrailingDayCount: 7,
		GammaPageUnder:           3 * 24 * time.Hour,
		GammaTopUpTo:             7 * 24 * time.Hour,
		ManualPageUnder:          5 * 24 * time.Hour,
		ManualTopUpTo:            14 * 24 * time.Hour,
		MintImpactMaxBasisPoints: 100,
		PriceFeedMaxAgeBlocks:    300,
		MintMinUnits:             100_000_000,
		ConfigMaxByteCount:       64 * 1024,
		ConfigProviderMaxCount:   64,
		FloorMaxUsd:              1_000_000,
		NetworkOpenPercent:       5,
		RecordTextMaxByteCount:   1024,
		ClearWindow:              24 * time.Hour,
		ChainWatchAttempts:       3,
	}
}

// An error for settings no treasury could run under: a bound that is not positive, or a top-up's target no further
// than its own page, gamma's or the manual one.
func (self *GammaTreasurySettings) Validate() error {
	if self.ChainWatchAttempts <= 0 || self.ClearWindow <= 0 || self.ForecastTrailingDayCount <= 0 || self.GammaPageUnder <= 0 || self.GammaTopUpTo <= 0 || self.ManualPageUnder <= 0 ||
		self.ManualTopUpTo <= 0 || self.MintImpactMaxBasisPoints <= 0 || self.PriceFeedMaxAgeBlocks == 0 ||
		self.MintMinUnits == 0 || self.ConfigMaxByteCount <= 0 || self.ConfigProviderMaxCount <= 0 || self.FloorMaxUsd <= 0 ||
		self.RecordTextMaxByteCount <= 0 {
		return fmt.Errorf("compute treasury: every window, threshold and bound must be positive")
	}
	if self.GammaTopUpTo <= self.GammaPageUnder {
		return fmt.Errorf("compute treasury: a gamma provider's top-up target, %s, must pass its page's %s", self.GammaTopUpTo, self.GammaPageUnder)
	}
	if self.ManualTopUpTo <= self.ManualPageUnder {
		return fmt.Errorf("compute treasury: a manual provider's top-up target, %s, must pass its page's %s", self.ManualTopUpTo, self.ManualPageUnder)
	}
	if self.NetworkOpenPercent < 1 || 100 < self.NetworkOpenPercent {
		return fmt.Errorf("compute treasury: a network's share of a day, %d percent, is not from 1 to 100", self.NetworkOpenPercent)
	}
	if math.MaxInt64/int64(GammaUnitsPerGamma) < self.FloorMaxUsd {
		return fmt.Errorf("compute treasury: a floor of $%d a day is past what nano-USD counts", self.FloorMaxUsd)
	}
	return nil
}

// The page and the target of a provider paid by method (QD-1776): gamma's pair for gamma, the manual pair for a
// prepaid account paid by hand (ComputeProviderPaymentApiKey). An error for every other method, a provider given none
// among them, as compute_gamma.yml's parser refuses a method it does not know: no method borrows another's pair.
func (self *GammaTreasurySettings) Bounds(method ComputeProviderPaymentMethod) (pageUnder time.Duration, topUpTo time.Duration, err error) {
	switch method {
	case ComputeProviderPaymentGamma:
		return self.GammaPageUnder, self.GammaTopUpTo, nil
	case ComputeProviderPaymentApiKey:
		return self.ManualPageUnder, self.ManualTopUpTo, nil
	case ComputeProviderPaymentNone:
		return 0, 0, fmt.Errorf("%w: a provider it gives no method has no page or target", ErrGammaTreasuryConfig)
	}
	return 0, 0, fmt.Errorf("%w: %s is neither gamma nor manual, so it names no page or target", ErrGammaTreasuryConfig, method)
}
