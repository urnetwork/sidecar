//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held store's ServiceHost.Gates (§19.11's gates as a local store has them; §11.13.1's runs and work rows). A
// holder reads no config/<env>/sidecar.yml: it serves one store, its network's, which its person chose to hold, so
// its gates are fixed for that store and its settings, and every gate the engines ask of that is not evs's or gkm's
// stays closed, as a host that set none answers it.
//
//	evs, gkm   enabled for the store's network alone, writes on: the holder serves its store whenever its service
//	           runs, and a network it does not hold is admitted by neither
//	format 2   §11.6's format 2 for the store's network, and v1's purge and drop modes, from the settings: off and
//	           observe until the owner turns them on (a reading, STORAGE-814.md section 7), as the hosted file has them
//	reseed     on while an inbound migration runs into the store (BeginInbound): a migration's destination takes the
//	           source's history through evs's and gkm's re-seed mode, for repos placed arriving under its id
//	           (§11.13.1's copy row; §11.12's Migration), and nothing else turns it on, since a holder's site loss is
//	           recovered by the same migration from an export, its OS backup or devices' copies (D-EVS-81)
//	the rest   no switch on but those the settings name; the first cluster for new repos, the local backend's one
//	           metadata cluster; nothing drained; sockets' control rate and the edge network unset; no file cluster
//	           entry, since the local backend's settle and HDD figures are its own (storage-backend)
//
// The barriers storage_gates.inbound.begin and .end, each .before and .after, sit around re-seed turning on and off,
// keyed by the migration's id. Safe for concurrent use; no method does I/O.

package sidecar

import (
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// The store gates' tunables.
type StorageGatesSettings struct {
	// Whether the store's pushes may carry format 2 (§11.6): off until the owner turns it on.
	Format2 bool
	// v1's purge mode for the store: observe until the owner turns it on.
	Format2Purge Format2Mode
	// v1's drop mode for the store: observe until the owner turns it on.
	Format2Drop Format2Mode
	// §19.11's switches on for the store, by name: none, since a holder's engines read none.
	Switches []string
	// What a caller a closed gate refused waits before asking again: 60 s, a hosted host's reread interval, since a
	// held store's gates change only with its settings.
	RetryAfter time.Duration
}

// The defaults: format 2 off, both modes observe, no switch.
func DefaultStorageGatesSettings() *StorageGatesSettings {
	return &StorageGatesSettings{
		Format2:      false,
		Format2Purge: Format2Observe,
		Format2Drop:  Format2Observe,
		Switches:     []string{},
		RetryAfter:   60 * time.Second,
	}
}

// A held store's gates from its storage settings: the defaults, with format 2 as the settings have it. settings nil
// gives the defaults.
func StorageGatesSettingsOf(settings *SidecarStorageSettings) *StorageGatesSettings {
	gates := DefaultStorageGatesSettings()
	if settings != nil {
		gates.Format2 = settings.Format2
	}
	return gates
}

// See the file header.
type StorageGates struct {
	networkId Id
	settings  *StorageGatesSettings
	service   ServiceGate
	format2   Format2Gate

	stateLock sync.Mutex
	// each inbound migration running, by id, with how many began under it and have not ended
	inboundMigrationCounts map[Id]int
}

var _ ServiceGates = (*StorageGates)(nil)

// The gates of the store of networkId. settings may be nil for the defaults.
func NewStorageGates(networkId Id, settings *StorageGatesSettings) *StorageGates {
	if settings == nil {
		settings = DefaultStorageGatesSettings()
	}
	networkIds := []connect.Id{connect.Id(networkId)}
	return &StorageGates{
		networkId: networkId,
		settings:  settings,
		service:   NewServiceGate(true, true, networkIds, 0),
		format2: NewFormat2Gate(
			NewServiceGate(settings.Format2, true, networkIds, 0),
			string(settings.Format2Purge),
			string(settings.Format2Drop),
		),
		inboundMigrationCounts: map[Id]int{},
	}
}

// evs's and gkm's gate, for the store's network with writes on; every other service's closed.
func (self *StorageGates) Service(service string) ServiceGate {
	switch service {
	case ServiceGateEvs, ServiceGateGkm:
		return self.service
	}
	return ServiceGate{}
}

// Format 2 and its modes, as the settings set them.
func (self *StorageGates) Format2() Format2Gate {
	return self.format2
}

// Whether the settings name the switch.
func (self *StorageGates) Switch(name string) bool {
	return slices.Contains(self.settings.Switches, name)
}

// The first cluster: the local backend's one metadata cluster.
func (self *StorageGates) PlaceNew() string {
	return ""
}

// Whether an inbound migration runs into the store.
func (self *StorageGates) Reseed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < len(self.inboundMigrationCounts)
}

// None.
func (self *StorageGates) Drained() []string {
	return nil
}

// Unset, so the engine keeps its own.
func (self *StorageGates) SocketsControlQps() (float64, int, bool) {
	return 0, 0, false
}

// Unset.
func (self *StorageGates) UrnetworkEdge() (connect.Id, bool) {
	return connect.Id{}, false
}

// No entry: the local backend's settle and HDD figures are its own.
func (self *StorageGates) FileCluster(clusterId string) FileClusterGate {
	return FileClusterGate{}
}

// The settings' wait.
func (self *StorageGates) RetryAfter() time.Duration {
	return self.settings.RetryAfter
}

// Marks migrationId running into the store, which turns Reseed on until every end returned for it has been called.
// end may be called more than once; only its first call counts.
func (self *StorageGates) BeginInbound(migrationId Id) (end func()) {
	barrierKey := migrationId.String()
	testHookBarrier("storage_gates.inbound.begin.before", barrierKey)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.inboundMigrationCounts[migrationId] += 1
	}()
	testHookBarrier("storage_gates.inbound.begin.after", barrierKey)
	ended := false
	return func() {
		testHookBarrier("storage_gates.inbound.end.before", barrierKey)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if ended {
				return
			}
			ended = true
			self.inboundMigrationCounts[migrationId] -= 1
			if self.inboundMigrationCounts[migrationId] <= 0 {
				delete(self.inboundMigrationCounts, migrationId)
			}
		}()
		testHookBarrier("storage_gates.inbound.end.after", barrierKey)
	}
}

// The inbound migrations running, sorted.
func (self *StorageGates) InboundMigrations() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	migrationIds := make([]Id, 0, len(self.inboundMigrationCounts))
	for migrationId := range self.inboundMigrationCounts {
		migrationIds = append(migrationIds, migrationId)
	}
	slices.SortFunc(migrationIds, Id.Cmp)
	return migrationIds
}
