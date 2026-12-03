// The treasury's tunables (DESIGN-COMPUTE §10.2, §10.4, §10.6; QD-702; GAMMA-M12-01): every number the payments frame
// reads, each a field set only by DefaultGammaTreasurySettings. Since the owner's simplification of 2026-12-02 there is
// no float, no deposit buffer and no account kept between bounds by a job (QD-1636, QD-1637): one page fires when a
// provider's account holds under a few days of its forecast, and an operator tops it up to a target, by gamma's top-up
// for a provider that takes gamma and by card, TAO or USDC for one that does not, recording what was paid. So the
// settings are the forecast's window, the page's and the target's days, the checks the top-up's mint makes on the
// chain's price feed and its simulation, and the bounds of what the treasury reads and records. The chain's own limits
// (the feed's 300 blocks, a mint's 0.1 gamma) are settings fields whose defaults are the chain's values (QD-702).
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
	// The balance check's page (GAMMA-M12-10, QD-1637): a provider's account holding less than this much of its
	// forecast pages, 5 days, time enough for a person to pay by card or to run gamma's top-up after a weekend.
	PageUnder time.Duration
	// What a top-up raises an account to: 14 days of its forecast, so a provider is paid about twice a month. It must
	// pass PageUnder.
	TopUpTo time.Duration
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
	// The longest reference, operator name or reason a recorded payment or a top-up's step holds, in bytes: 1024. A
	// longer one is refused, never cut.
	RecordTextMaxByteCount int
}

// The defaults, the only place one is set.
func DefaultGammaTreasurySettings() *GammaTreasurySettings {
	return &GammaTreasurySettings{
		ForecastTrailingDayCount: 7,
		PageUnder:                5 * 24 * time.Hour,
		TopUpTo:                  14 * 24 * time.Hour,
		MintImpactMaxBasisPoints: 100,
		PriceFeedMaxAgeBlocks:    300,
		MintMinUnits:             100_000_000,
		ConfigMaxByteCount:       64 * 1024,
		ConfigProviderMaxCount:   64,
		FloorMaxUsd:              1_000_000,
		RecordTextMaxByteCount:   1024,
	}
}

// An error for settings no treasury could run under: a bound that is not positive, or a top-up's target no further
// than its page.
func (self *GammaTreasurySettings) Validate() error {
	if self.ForecastTrailingDayCount <= 0 || self.PageUnder <= 0 || self.TopUpTo <= 0 || self.MintImpactMaxBasisPoints <= 0 ||
		self.PriceFeedMaxAgeBlocks == 0 || self.MintMinUnits == 0 || self.ConfigMaxByteCount <= 0 ||
		self.ConfigProviderMaxCount <= 0 || self.FloorMaxUsd <= 0 || self.RecordTextMaxByteCount <= 0 {
		return fmt.Errorf("compute treasury: every window, threshold and bound must be positive")
	}
	if self.TopUpTo <= self.PageUnder {
		return fmt.Errorf("compute treasury: a top-up's target, %s, must pass the page's %s", self.TopUpTo, self.PageUnder)
	}
	if math.MaxInt64/int64(GammaUnitsPerGamma) < self.FloorMaxUsd {
		return fmt.Errorf("compute treasury: a floor of $%d a day is past what nano-USD counts", self.FloorMaxUsd)
	}
	return nil
}
