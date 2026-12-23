// The tunables of a device's admission by a pre-approved auth key's bundle (identity_bundle.go), on every leg, as
// SidecarSettings is.

package sidecar

import "time"

// How a device admits itself by a pre-approved auth key's bundle.
type SidecarBundleSettings struct {
	// The most pages of the log read before the admission is signed: 64, a follow's (ConfigClientSettings.
	// MaxPagesPerFollow). A longer log refuses the enrollment. Must be positive.
	LogPageCount int
	// How long reading that log may take: 60 s, a follow's. Must be positive.
	LogTimeout time.Duration
	// How long an enrollment tries to post its admission before it leaves the rest to the device's next generation: 60 s,
	// after a wait of PostRetryInterval, 1 s, doubling, between two tries. Both must be positive.
	PostTimeout       time.Duration
	PostRetryInterval time.Duration
	// How long a Community device holds the signing seed, in memory alone, for its join to verify the store the key
	// names: 10 min, about 20 tries of a join, after which the seed is erased and a person admits the device. Must be
	// positive.
	StoreTimeout time.Duration
}

// The values in the settings' comments.
func DefaultSidecarBundleSettings() *SidecarBundleSettings {
	return &SidecarBundleSettings{
		LogPageCount:      64,
		LogTimeout:        60 * time.Second,
		PostTimeout:       60 * time.Second,
		PostRetryInterval: 1 * time.Second,
		StoreTimeout:      10 * time.Minute,
	}
}
