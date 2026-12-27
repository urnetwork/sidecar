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
	// How often a batch of removed enclaves past their retention is erased: 1 hour, so 128 a pass keep up with 3,072
	// removed enclaves a day.
	SweepInterval time.Duration
	// Poll the private primary for due stop intents and for a held network's rooms, also following a broker restart.
	BalanceStopInterval time.Duration
	// The most times a keeper starts the network's indexer enclave again within the window: 2 in any 7 days.
	IndexerKeeperStartMaxCount int
	IndexerKeeperStartWindow   time.Duration
	// How often every room is reviewed that no request will finish: 1 minute, a tenth of the shortest state timeout. A
	// room its provider lost is charged at most this long past the loss.
	ReviewInterval time.Duration
	// How often the provider's list of rooms is compared with the incarnations that own them (§10.5): 1 minute.
	RoomListInterval time.Duration
	// How long after a create with no answer a list without its room proves that it made none, and how long a room may
	// stand in the list owned by nobody before it pages: 10 minutes, twenty times a create's own bound, so neither a
	// create on its way nor one the provider carries out late is mistaken.
	LostRoomWait time.Duration
	// How long a room that ran is kept after its stop while its admission stands, so its incarnation reads the stop and
	// signs its own revocation (§11.11, QD-1808): the minute between two of its reads and the 30 seconds it may take to
	// sign. Zero destroys it at once.
	StopGrace time.Duration
	// How far apart a running room's own reads are kept as the time it was last heard from (§11.11): half the minute
	// between two of them, so each of a room's regular reads counts and a burst writes one row. Zero keeps every read.
	SeenInterval time.Duration
}

// Defaults for the broker, with the device settings' state and quota bounds.
func DefaultEnclaveOrchestratorSettings() *EnclaveOrchestratorSettings {
	guest := sidecar.DefaultEnclaveDaemonSettings()
	return &EnclaveOrchestratorSettings{
		Enclave:             sidecar.DefaultEnclaveSettings(),
		LeaseRenewInterval:  10 * time.Second,
		LeaseLifetime:       30 * time.Second,
		ProviderTimeout:     30 * time.Second,
		RemovedRetention:    90 * 24 * time.Hour,
		SweepMaxCount:       128,
		SweepInterval:       time.Hour,
		BalanceStopInterval: time.Second,
		ReviewInterval:      time.Minute,
		RoomListInterval:    time.Minute,
		LostRoomWait:        10 * time.Minute,
		StopGrace:           guest.LivenessInterval + guest.StopTimeout,
		SeenInterval:        guest.LivenessInterval / 2,

		IndexerKeeperStartMaxCount: 2,
		IndexerKeeperStartWindow:   7 * 24 * time.Hour,
	}
}
