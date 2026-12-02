// The evidence tunnel's tunables (DESIGN-COMPUTE §5.7; ATTEST-M14-03; QD-702): every bound the broker's relay reads, each
// set only by DefaultComputeTunnelSettings. The tunnel's one wire limit, the longest message either end sends, is the
// root's (sidecar.AttestSettings' TunnelMessageMaxByteCount), which these settings carry so the device and the broker
// read it at one default.

package computeservice

import (
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// The tunnel's tunables.
type ComputeTunnelSettings struct {
	// The tunnel's wire, which the device reads at the same defaults: TunnelMessageMaxByteCount, the longest message
	// the broker reads from the device and writes to it. nil: sidecar.DefaultAttestSettings.
	Attest *sidecar.AttestSettings
	// The providers' evidence hosts a sidecar may open a tunnel to, each host:port as sidecar.ParseAttestTunnelTarget
	// writes it: api.chutes.ai:443 first (§5.7), and NVIDIA's NRAS, which the device posts GPU evidence to and reads
	// NRAS's keys from (ATTEST-M15-01, Q-ATTEST-2 (a)), so NVIDIA sees URnetwork's address. Hosts are settings, not code;
	// the root's AttestSettings name the same hosts' urls. An enclave's setup address is never listed here:
	// ComputeTunnelAllowlist gives those.
	EvidenceHosts []string
	// §5.7's bound: at most OpenMaxCount tunnels opened for one sidecar in any OpenWindow, 20 a minute, enough to check
	// each instance of a model, so no one device spends the rest's share of a provider's limit for URnetwork's
	// address. It is held in this broker's memory, as compute-5 keeps the tunnel, so each broker instance holds a
	// sidecar to it apart. Non-positive values refuse every tunnel.
	OpenWindow   time.Duration
	OpenMaxCount int
	// The most tunnels this broker holds open at once, across every sidecar: 4096, a reading, a few hundred kilobytes of
	// buffers each at most. Past it a tunnel is refused unavailable.
	ConcurrentMaxCount int
	// How long dialing the far end may take, every address it resolved to included: 10 s, a reading.
	DialTimeout time.Duration
	// How long the WebSocket upgrade's answer may take to write: 10 s, a reading.
	UpgradeTimeout time.Duration
	// The longest a tunnel stays open: 10 minutes, compute-5's ("relayed within 10 minutes"), the attesting state's own
	// timeout (§11.6). The tunnel closes then, whatever is in flight.
	MaxDuration time.Duration
	// How long a tunnel may carry no byte either way before it closes: 2 minutes, a reading.
	IdleTimeout time.Duration
	// The most bytes one read of the far end takes, each sent to the device as one message: 16 KiB, a reading, a TLS
	// record's most, under the message bound.
	ReadByteCount int
	// How often a tunnel to an enclave's setup address asks the allowlist again, closing once its entry no longer
	// stands, its incarnation past attesting: 10 s, a reading.
	SetupRecheckInterval time.Duration
	// The histograms' buckets: bytes one tunnel carried each way, and its seconds open.
	ByteCountBuckets []float64
	SecondsBuckets   []float64
}

// The defaults.
func DefaultComputeTunnelSettings() *ComputeTunnelSettings {
	return &ComputeTunnelSettings{
		Attest:               sidecar.DefaultAttestSettings(),
		EvidenceHosts:        []string{"api.chutes.ai:443", "nras.attestation.nvidia.com:443"},
		OpenWindow:           time.Minute,
		OpenMaxCount:         20,
		ConcurrentMaxCount:   4096,
		DialTimeout:          10 * time.Second,
		UpgradeTimeout:       10 * time.Second,
		MaxDuration:          10 * time.Minute,
		IdleTimeout:          2 * time.Minute,
		ReadByteCount:        16 * 1024,
		SetupRecheckInterval: 10 * time.Second,
		ByteCountBuckets:     []float64{1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20, 64 << 20},
		SecondsBuckets:       []float64{0.1, 0.5, 1, 2, 5, 10, 30, 60, 120, 300, 600},
	}
}

// The wire's settings, the defaults where none are set.
func (self *ComputeTunnelSettings) attest() *sidecar.AttestSettings {
	if self.Attest == nil {
		return sidecar.DefaultAttestSettings()
	}
	return self.Attest
}

// An error for settings no relay could run under: a bound that is not positive, a read past the message bound, or an
// evidence host that is no target.
func (self *ComputeTunnelSettings) Validate() error {
	switch {
	case self.OpenWindow <= 0 || self.OpenMaxCount <= 0:
		return fmt.Errorf("compute tunnel: the open rate is not positive")
	case self.ConcurrentMaxCount <= 0:
		return fmt.Errorf("compute tunnel: the open tunnels' bound is not positive")
	case self.DialTimeout <= 0 || self.UpgradeTimeout <= 0 || self.MaxDuration <= 0 || self.IdleTimeout <= 0 ||
		self.SetupRecheckInterval <= 0:
		return fmt.Errorf("compute tunnel: a timeout or interval is not positive")
	case self.ReadByteCount <= 0 || self.attest().TunnelMessageMaxByteCount < self.ReadByteCount:
		return fmt.Errorf("compute tunnel: a read of %d bytes does not fit a message", self.ReadByteCount)
	}
	for _, host := range self.EvidenceHosts {
		target, err := sidecar.ParseAttestTunnelTarget(host)
		if err != nil || target.String() != host {
			return fmt.Errorf("compute tunnel: an evidence host that is no canonical host:port")
		}
	}
	return nil
}
