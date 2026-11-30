// SearchSignerEngine's settings (DESIGN-COMPUTE §14.2's Search signer row, §14.5; CSRV-M13-01; QD-702): what the
// block that serves the signer reads beyond the signer's own limits. The signer's limits, the four jobs' intervals
// among them (SettleInterval, ListsFetchInterval, WatchInterval and FloatInterval), stay SearchSignerSettings', which
// these carry rather than copy. Identifiers (the vault file's name, the route paths, the job names, the lock's name,
// the TLS version) stay constants in their files.

package searchsigner

import (
	"errors"
	"time"
)

// The engine's tunables.
type SearchSignerEngineSettings struct {
	// The signer's own (SRCH-M13-03 to -06): its rate, caps, bounds and the four jobs' intervals. nil:
	// DefaultSearchSignerSettings, signing off.
	Signer *SearchSignerSettings

	// The block's mTLS vault file (searchsigner-server.yml): at most ServerFileMaxByteCount, 64 KiB, room for a
	// certificate chain, its key and the broker's CA several times over.
	ServerFileMaxByteCount int

	// The HTTPS listener's bounds. ReadHeaderTimeout, 10 s, bounds the TLS handshake as well as the request's
	// header, so a client that opens a connection and never finishes the handshake holds it no longer; ReadTimeout,
	// 30 s, a request whole, the signer's largest body being a batch of answers within the signer's
	// RequestMaxByteCount; WriteTimeout, 30 s, an answer; IdleTimeout, 2 minutes, a kept-alive connection between the
	// broker's calls. MaxHeaderByteCount, 16 KiB, a request's header block: the broker sends a handful of headers.
	// Each must be positive.
	ReadHeaderTimeout  time.Duration
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	IdleTimeout        time.Duration
	MaxHeaderByteCount int

	// How long the drain waits for the requests and job passes in flight, 30 s, after which Close ends them. Must
	// be positive.
	DrainTimeout time.Duration

	// One ask of whether the signer's database is at MG-S1's head, which readiness makes until it is: 5 s. Must be
	// positive.
	SchemaCheckTimeout time.Duration

	// The jobs' runner (§14.5's four signer jobs, one host at a time): a host that does not hold the jobs' lock
	// tries it every JobLeaderRetryInterval, 10 s, so a failover's second host takes the jobs within that of the
	// first host's lock ending; the holder asks its lock's session to answer every JobLeaderCheckInterval, 5 s, and
	// ends its passes when it does not; one pass runs at most JobPassTimeout, 5 minutes, past which its context ends,
	// so a stuck pass never holds a host's turn; and the lock is released within JobUnlockTimeout, 15 s, even after
	// the block's context has ended. Each must be positive.
	JobLeaderRetryInterval time.Duration
	JobLeaderCheckInterval time.Duration
	JobPassTimeout         time.Duration
	JobUnlockTimeout       time.Duration
}

// The defaults, the only place one is set.
func DefaultSearchSignerEngineSettings() *SearchSignerEngineSettings {
	return &SearchSignerEngineSettings{
		Signer: DefaultSearchSignerSettings(),

		ServerFileMaxByteCount: 64 * 1024,

		ReadHeaderTimeout:  10 * time.Second,
		ReadTimeout:        30 * time.Second,
		WriteTimeout:       30 * time.Second,
		IdleTimeout:        2 * time.Minute,
		MaxHeaderByteCount: 16 * 1024,

		DrainTimeout: 30 * time.Second,

		SchemaCheckTimeout: 5 * time.Second,

		JobLeaderRetryInterval: 10 * time.Second,
		JobLeaderCheckInterval: 5 * time.Second,
		JobPassTimeout:         5 * time.Minute,
		JobUnlockTimeout:       15 * time.Second,
	}
}

// The signer's own settings, the defaults where none are set.
func (self *SearchSignerEngineSettings) signer() *SearchSignerSettings {
	if self.Signer == nil {
		return DefaultSearchSignerSettings()
	}
	return self.Signer
}

// An error for settings no engine could serve under: a bound or interval that is not positive, or signer settings
// that do not validate.
func (self *SearchSignerEngineSettings) Validate() error {
	switch {
	case self.ServerFileMaxByteCount <= 0:
		return errors.New("searchsigner engine: the mTLS file's bound is positive")
	case self.ReadHeaderTimeout <= 0 || self.ReadTimeout <= 0 || self.WriteTimeout <= 0 || self.IdleTimeout <= 0 || self.MaxHeaderByteCount <= 0:
		return errors.New("searchsigner engine: the listener's bounds are positive")
	case self.DrainTimeout <= 0 || self.SchemaCheckTimeout <= 0:
		return errors.New("searchsigner engine: the drain's and the schema check's bounds are positive")
	case self.JobLeaderRetryInterval <= 0 || self.JobLeaderCheckInterval <= 0 || self.JobPassTimeout <= 0 || self.JobUnlockTimeout <= 0:
		return errors.New("searchsigner engine: the jobs' cadences and bounds are positive")
	}
	signer := self.signer()
	switch {
	case signer.SettleInterval <= 0 || signer.WatchInterval <= 0 || signer.ListsFetchInterval <= 0 || signer.FloatInterval <= 0:
		return errors.New("searchsigner engine: each job's interval is positive")
	}
	return signer.Validate()
}
