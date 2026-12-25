// The tunables of a device's enrollment by an auth key (identity_enroll_again.go) and of its admission by a pre-approved
// key's bundle (identity_bundle.go), on every leg, as SidecarSettings is.

package sidecar

import "time"

// How a device enrolls by an auth key, and admits itself by a pre-approved one's bundle.
type SidecarBundleSettings struct {
	// How long a first enrollment goes on asking its mint and its bind again, both together, while api does not answer:
	// 10 s, four tries at the waits below. The key's use is spent at the mint, so an enrollment that gave up at the
	// first dropped connection left the device out for good. Must be positive.
	AskTimeout time.Duration
	// The most pages of the log read before the admission is signed: 64, a follow's (ConfigClientSettings.
	// MaxPagesPerFollow). A longer log refuses the enrollment. Must be positive.
	LogPageCount int
	// How long reading that log may take, a read api did not answer asked again: 20 s, so that with PostTimeout the
	// enrollment ends inside a local request's bound (SidecarLocalSettings.RequestTimeout). Must be positive.
	LogTimeout time.Duration
	// How long an enrollment waits for the log's answer to its admission before it leaves the rest to the running
	// device, which posts the same bytes until the log answers: 5 s. Must be positive.
	PostTimeout time.Duration
	// The wait between two tries of any of these: 1 s, doubling up to RetryMaxInterval, 1 min. Both must be positive.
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
		AskTimeout:       10 * time.Second,
		LogPageCount:     64,
		LogTimeout:       20 * time.Second,
		PostTimeout:      5 * time.Second,
		RetryInterval:    1 * time.Second,
		RetryMaxInterval: 1 * time.Minute,
		AbandonTimeout:   10 * time.Second,
		StoreTimeout:     10 * time.Minute,
	}
}
