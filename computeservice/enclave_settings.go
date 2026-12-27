// Settings for the broker's ownership and maintenance of enclave lifecycles. Device and broker use
// the same state timeouts and tier limits.
package computeservice

import (
	"time"

	"github.com/urnetwork/sidecar"
)

// The broker's settings. A non-positive bound or a renewal interval at least as long as the
// lease's lifetime makes the orchestrator refuse construction.
type EnclaveOrchestratorSettings struct {
	Enclave *sidecar.EnclaveSettings
	// Renew §14.2's ownership lease every 10 seconds. A vanished owner expires after 30.
	LeaseRenewInterval time.Duration
	LeaseLifetime      time.Duration
	// Bounds a provider operation, including one that holds a fence while dispatching a delete.
	ProviderTimeout time.Duration
	// Retain the events of a removed enclave for 90 days. Sweep at most 128 enclaves in one pass.
	RemovedRetention time.Duration
	SweepMaxCount    int
	// Poll the private primary for due stop intents and for a held network's rooms, also following a broker restart.
	BalanceStopInterval time.Duration
	// Between two passes over every room under way, running or not yet gone: its timeout, the provider's own word on it,
	// and a destruction left unfinished. Each pass takes at most SweepMaxCount and goes on from there.
	UpkeepInterval time.Duration
	// The most times a keeper starts the network's indexer enclave again within the window: 2 in any 7 days.
	IndexerKeeperStartMaxCount int
	IndexerKeeperStartWindow   time.Duration
}

// Defaults for the broker, with the device settings' state and quota bounds.
func DefaultEnclaveOrchestratorSettings() *EnclaveOrchestratorSettings {
	return &EnclaveOrchestratorSettings{
		Enclave:             sidecar.DefaultEnclaveSettings(),
		LeaseRenewInterval:  10 * time.Second,
		LeaseLifetime:       30 * time.Second,
		ProviderTimeout:     30 * time.Second,
		RemovedRetention:    90 * 24 * time.Hour,
		SweepMaxCount:       128,
		BalanceStopInterval: time.Second,
		UpkeepInterval:      30 * time.Second,

		IndexerKeeperStartMaxCount: 2,
		IndexerKeeperStartWindow:   7 * 24 * time.Hour,
	}
}
