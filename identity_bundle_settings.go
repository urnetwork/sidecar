// The tunables of a device's admission by a pre-approved auth key's bundle (identity_bundle.go), on every leg, as
// SidecarSettings is.

package sidecar

import "time"

// How a device admits itself by a pre-approved auth key's bundle.
type SidecarBundleSettings struct {
	// The most pages of the log read before the admission is signed: 64, a follow's (ConfigClientSettings.
	// MaxPagesPerFollow). A longer log refuses the enrollment. Must be positive.
	LogPageCount int
	// How long reading that log may take, a read api did not answer asked again: 20 s, so that with PostTimeout the
	// enrollment ends inside a local request's bound (SidecarLocalSettings.RequestTimeout). Must be positive.
	LogTimeout time.Duration
	// How long an enrollment waits for the log's answer to its admission before it leaves the rest to the running
	// device, which posts the same bytes until the log answers: 5 s. Must be positive.
	PostTimeout time.Duration
	// The wait between two tries of either: 1 s, doubling up to RetryMaxInterval, 1 min. Both must be positive.
	RetryInterval    time.Duration
	RetryMaxInterval time.Duration
	// How long an enrollment that failed tries to remove the client it minted, which it does although its caller is
	// gone: 10 s. Must be positive.
	AbandonTimeout time.Duration
	// How long a Community device holds the signing seed, in memory alone, for its join to verify the store the key
	// names: 10 min, about 20 tries of a join, after which the seed is erased and a person admits the device. Must be
	// positive.
	StoreTimeout time.Duration
}

// The values in the settings' comments.
func DefaultSidecarBundleSettings() *SidecarBundleSettings {
	return &SidecarBundleSettings{
		LogPageCount:     64,
		LogTimeout:       20 * time.Second,
		PostTimeout:      5 * time.Second,
		RetryInterval:    1 * time.Second,
		RetryMaxInterval: 1 * time.Minute,
		AbandonTimeout:   10 * time.Second,
		StoreTimeout:     10 * time.Minute,
	}
}
