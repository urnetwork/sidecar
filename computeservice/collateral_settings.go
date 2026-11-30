// The collateral cache's tunables (DESIGN-COMPUTE §5.7; ATTEST-M14-04; QD-702): every bound the cache reads, each set
// only by DefaultComputeCollateralSettings. The format's own limits and the vendors' urls are the root's
// (sidecar.AttestSettings' Collateral fields), which these settings carry, so the cache asks a vendor the very url a
// device's own fetch asks and both hold an item to one bound.

package computeservice

import (
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// The cache's tunables.
type ComputeCollateralSettings struct {
	// The format both ends read: the vendors' urls and an item's bounds. nil: sidecar.DefaultAttestSettings.
	Attest *sidecar.AttestSettings
	// How long one vendor fetch may take, its answer read whole: 30 s, a reading (§5.7: one takes 0.2-0.6 s).
	VendorFetchTimeout time.Duration
	// The longest an item is kept, whatever its own end says: 30 days, a reading, Intel's TCB info's own life by
	// §5.7's inference; an item that names no end of its own, a RIM, is kept this long. An item past its own end is
	// answered once and kept not at all.
	ItemMaxLifetime time.Duration
	// At most VendorFetchMaxCount vendor fetches per vendor in any VendorFetchWindow, by this broker: 600 a minute, a
	// reading, so a flood of distinct items, which a route with no credential lets anyone ask for, cannot spend
	// URnetwork's standing with a vendor; past it a miss answers 503 with the time until the window frees.
	VendorFetchWindow   time.Duration
	VendorFetchMaxCount int
	// Retry-After on a vendor that did not answer or answered an error: 30 s, a reading.
	VendorRetryAfter time.Duration
}

// The defaults.
func DefaultComputeCollateralSettings() *ComputeCollateralSettings {
	return &ComputeCollateralSettings{
		Attest:              sidecar.DefaultAttestSettings(),
		VendorFetchTimeout:  30 * time.Second,
		ItemMaxLifetime:     30 * 24 * time.Hour,
		VendorFetchWindow:   time.Minute,
		VendorFetchMaxCount: 600,
		VendorRetryAfter:    30 * time.Second,
	}
}

// The format's settings, the defaults where none are set.
func (self *ComputeCollateralSettings) attest() *sidecar.AttestSettings {
	if self.Attest == nil {
		return sidecar.DefaultAttestSettings()
	}
	return self.Attest
}

// An error for settings no cache could serve under: a bound that is not positive.
func (self *ComputeCollateralSettings) Validate() error {
	switch {
	case self.VendorFetchTimeout <= 0 || self.ItemMaxLifetime <= 0 || self.VendorRetryAfter <= 0:
		return fmt.Errorf("compute collateral: a timeout or lifetime is not positive")
	case self.VendorFetchWindow <= 0 || self.VendorFetchMaxCount <= 0:
		return fmt.Errorf("compute collateral: the vendor fetch rate is not positive")
	case self.attest().CollateralItemMaxByteCount <= 0 || self.attest().CollateralHeaderMaxByteCount <= 0:
		return fmt.Errorf("compute collateral: an item's bound is not positive")
	}
	return nil
}
