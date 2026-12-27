// The device's storage mode and the limits it is decided by (§5.4's Storage; §20.5; owner decision 816):
//
//	StorageLimits   api's last answer to GET /sidecar/limits, cached with no I/O: storage-host's StorageLimitsSource,
//	                which a held store's quota reads. The storage component asks again each
//	                Storage.Device.LimitsRefreshInterval while a generation runs (runStorageLimits)
//	StorageMode     hosted on a compute plan and Team; on Community and Pro network while the network has a store
//	                indexer and island while it has none (storageLimitsStoreLocal). With no answer yet, as at an
//	                offline start, the mode storage.state kept from the last one; with none kept, hosted, since no
//	                store of this device's is known
//
// Every Community rule is conditioned on where the store is (the handoff's rule): a network whose store is hosted reads
// hosted whatever else holds. Since entry 23 (DESIGN-SECOND-PASS.md §48.11's "Who stores where", D-TIER-11; DESIGN §20.7
// as its Appendix D item 50 amends it) Pro keeps its store local under owner decision 816's rules, as Community does,
// and only a compute plan and a Team keep the hosted store: storageLimitsStoreTier reads a local Pro network as
// Community for every such rule.
// The store indexer, a standing IndexerSet's store designation in the verified config (ConfigState.StoreIndexer), makes
// the mode network only once this device's join to it verifies, which storage-network-store answers from M5 through
// setStorageHolderSource; until a source is set, a Community network reads island.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// The limits cache.
type storageLimitsCache struct {
	// guarded by sidecarStorageDevice.stateLock
	limits    *QuotaLimits
	networkId *Id
	// when limits came
	limitsTime time.Time
	// who holds the network store while the network has a store indexer: its sidecar_id and config device name, and
	// false while there is none; nil before storage-network-store sets it
	holderSource func() (*Id, string, bool)
}

// What a tier reads as (§20.5).
const (
	storageTierCommunity = "free"
	storageTierPro       = "pro"
	storageTierTeam      = "team"
)

// The limit key of the hosted store's storage, whose answer on Pro says where the store is (storageLimitsStoreLocal).
const storageLimitsHostedKey = "storage"

// Whether a network with these limits of api's keeps its own storage, its current store and its log on its own devices,
// and whether they say: what every rule owner decision 816 wrote for Community's storage asks. A gate host with no
// Postgres asks it here, so it judges a network as the network's own devices do.
func QuotaLimitsKeepOwnStorage(limits *QuotaLimits) (own bool, known bool) {
	return storageLimitsStoreLocal(limits)
}

// Whether limits put the network's current store on its own devices, local islands or a store indexer's network
// store, and whether they say (see the file header): api says it outright (QuotaLimits.StorageHosted). An answer that
// does not say it is an api's before that field, and is read as it always was: Community's store is local and a Team's
// hosted, and a compute plan's network, which api names pro as it names Pro's, is told apart by `storage`: 0, no hosted
// quota, where the store is local, and none or a limit where the hosted store is the network's. A pro answer that leaves
// `storage` out, an api before entry 23's, reads hosted as Pro did.
func storageLimitsStoreLocal(limits *QuotaLimits) (local bool, known bool) {
	if limits == nil {
		return false, false
	}
	if limits.StorageHosted != nil {
		return !*limits.StorageHosted, true
	}
	switch limits.Tier {
	case storageTierCommunity:
		return true, true
	case storageTierTeam:
		return false, true
	case storageTierPro:
		storage, ok := limits.Limits[storageLimitsHostedKey]
		return ok && storage == 0, true
	default:
		return false, false
	}
}

// Where limits put the network's current store, for an app that asks with no Sidecar (the page that deletes an account):
// hosted, or island for one on the network's own devices, whichever of them holds it. "" while limits don't say.
func StorageModeOfLimits(limits *QuotaLimits) StorageMode {
	switch local, known := storageLimitsStoreLocal(limits); {
	case !known:
		return ""
	case local:
		return StorageModeIsland
	default:
		return StorageModeHosted
	}
}

// Whether this build offers the move of a network's own storage to our servers (storage_move_run.go). One that holds no
// storage itself, such as ur.io's page, then names the device that has it (StorageMoves.Look).
var storageMovesToHosted bool

// What limits say of the network's storage with our servers, for a page. A network that pays nothing has room there for
// its settings alone, which nobody is shown.
func (self *SidecarStorageState) readHosted(limits *QuotaLimits) {
	local, known := storageLimitsStoreLocal(limits)
	switch {
	case !known, limits.Tier == storageTierCommunity:
	case local:
		self.CanMoveToHosted = limits.StorageMoveOpen && storageMovesToHosted
	default:
		self.HostedBytes, self.IncludedBytes = limits.StoredByteCount, max(0, limits.StorageIncluded)
	}
}

// Whether something of the network is with our servers and neither a plan nor credit pays for it, so they take no new
// file or mail of it (server's networkStorageUnpaidSql): api then answers that nothing is included.
func storageLimitsUnpaid(limits *QuotaLimits) bool {
	return limits != nil && limits.Tier == storageTierCommunity && limits.StorageHosted != nil && *limits.StorageHosted &&
		limits.StorageIncluded == 0 && 0 < limits.StoredByteCount
}

// The tier as the store's rules read it: Community's for any network whose store is local (storageLimitsStoreLocal),
// so each rule owner decision 816 gave Community binds a local Pro network too; else the tier api named, and Pro's for a
// hosted network api names free, a compute plan's whose payment is retried past Pro's grace. "" for nil.
func storageLimitsStoreTier(limits *QuotaLimits) string {
	if limits == nil {
		return ""
	}
	local, known := storageLimitsStoreLocal(limits)
	switch {
	case known && local:
		return storageTierCommunity
	case known && limits.Tier == storageTierCommunity:
		return storageTierPro
	}
	return limits.Tier
}

// api's last answer, with no I/O, and false while it has answered nothing (StorageLimitsSource). The caller does not
// change it.
func (self *Sidecar) StorageLimits() (*QuotaLimits, bool) {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	return self.storage.limits.limits, self.storage.limits.limits != nil
}

// Whether api says that the network's payments came from outside the EEA and the UK (QuotaLimits.BilledOutsideEeaUk;
// DESIGN-COMPUTE.md §59.6). False while nothing says so: before the first answer, on an answer for another network or
// one older than Storage.Device.LimitsBilledMaxAge, and from an api that does not know the field.
func (self *Sidecar) billedOutsideEuAndUk() bool {
	maxAge := DefaultSidecarStorageSettings().Device.LimitsBilledMaxAge
	if storage := self.settings.Storage; storage != nil && storage.Device != nil && 0 < storage.Device.LimitsBilledMaxAge {
		maxAge = storage.Device.LimitsBilledMaxAge
	}
	networkId := self.enrolledNetworkId()
	now := self.clock.Now()
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	cache := &self.storage.limits
	if networkId == nil || cache.networkId == nil || *cache.networkId != *networkId {
		return false
	}
	return cache.limits != nil && cache.limits.BilledOutsideEeaUk && now.Sub(cache.limitsTime) < maxAge
}

// Keeps limits as api's newest answer, the mode it gives in storage.state, and announces the change.
func (self *Sidecar) setStorageLimits(limits *QuotaLimits) {
	self.setNetworkStorageLimits(self.enrolledNetworkId(), limits)
}

// Keeps an answer under the enrollment that requested it.
func (self *Sidecar) setNetworkStorageLimits(networkId *Id, limits *QuotaLimits) {
	if limits == nil {
		return
	}
	self.storage.stateLock.Lock()
	self.storage.limits.limits = limits
	self.storage.limits.networkId = networkId
	self.storage.limits.limitsTime = self.clock.Now()
	self.storage.stateLock.Unlock()
	mode, holderId, holderName := self.knownStorageModeAndHolder()
	if mode == "" {
		self.StorageChanged()
		return
	}
	if err := self.updateStorageStateRecordFor(networkId, func(record *StorageStateRecord) {
		// Older records have only the last-known store. Keep that selection before replacing the recorded tier.
		if record.StoreInUse == nil {
			previous := &storageStateStoreRef{
				Mode: StorageMode(record.LastMode), HolderId: record.LastHolderId, Name: record.LastHolder,
			}
			if previous.valid() {
				record.StoreInUse = previous
			}
		}
		record.LastMode = string(mode)
		record.LastHolderId = holderId
		record.LastHolder = holderName
	}); err != nil && !errors.Is(err, errStorageStateNoNetwork) {
		self.log.Warningf("[storage]the last mode was not kept: %s", err)
	}
	self.StorageChanged()
}

// Sets who holds the network store (storage-network-store's seam, once a join verifies): nil reads no store indexer.
func (self *Sidecar) setStorageHolderSource(source func() (*Id, string, bool)) {
	self.storage.stateLock.Lock()
	self.storage.limits.holderSource = source
	self.storage.stateLock.Unlock()
	self.StorageChanged()
}

// Asks api for the limits now, keeping its answer.
func (self *Sidecar) refreshStorageLimits(ctx context.Context, api *SidecarApi) error {
	if api == nil {
		return errors.New("storage limits: no api")
	}
	networkId := self.enrolledNetworkId()
	limits, err := api.Limits(ctx)
	if err != nil {
		return err
	}
	if current := self.enrolledNetworkId(); networkId == nil || current == nil || *current != *networkId {
		return errStorageStateNoNetwork
	}
	self.setNetworkStorageLimits(networkId, limits)
	return nil
}

// The refresh interval.
func (self *Sidecar) storageLimitsRefreshInterval() time.Duration {
	if storage := self.settings.Storage; storage != nil && storage.Device != nil && 0 < storage.Device.LimitsRefreshInterval {
		return storage.Device.LimitsRefreshInterval
	}
	return DefaultSidecarStorageSettings().Device.LimitsRefreshInterval
}

// Asks api at once and then each refresh interval, until ctx ends, calling after, if any, once each answer is kept. A
// failed ask keeps the last answer.
func (self *Sidecar) runStorageLimits(ctx context.Context, api *SidecarApi, after func()) {
	for {
		if err := self.refreshStorageLimits(ctx, api); err != nil && ctx.Err() == nil {
			self.log.Infof("[storage]limits not refreshed: %s", err)
		} else if err == nil && after != nil {
			after()
		}
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.storageLimitsRefreshInterval()):
		}
	}
}

// The device's storage mode (see the file's comment).
func (self *Sidecar) StorageMode() StorageMode {
	mode, _, _ := self.storageModeAndHolder()
	return mode
}

// The mode, and the holder's sidecar_id and config device name outside hosted.
func (self *Sidecar) storageModeAndHolder() (StorageMode, *Id, string) {
	mode, holderId, holderName := self.knownStorageModeAndHolder()
	if mode == "" {
		return StorageModeHosted, nil, ""
	}
	return mode, holderId, holderName
}

// The paired bridge's storage mode. An unknown mode stays empty so the bridge can distinguish it from hosted.
func (self *Sidecar) PairedBridgeStorageMode() StorageMode {
	mode, _, _ := self.knownStorageModeAndHolder()
	return mode
}

// Reads current tier evidence and the last saved mode before the first limits answer.
func (self *Sidecar) knownStorageModeAndHolder() (StorageMode, *Id, string) {
	return self.storageModeForNetwork(nil)
}

// With a required network, use only an answer obtained for this enrollment. The mode saved
// for offline display cannot authorize a new pairing or a paired device's admission.
func (self *Sidecar) storageModeForNetwork(required *Id) (StorageMode, *Id, string) {
	networkId := self.enrolledNetworkId()
	self.storage.stateLock.Lock()
	limits := self.storage.limits.limits
	limitsNetwork := self.storage.limits.networkId
	holderSource := self.storage.limits.holderSource
	self.storage.stateLock.Unlock()
	if limitsNetwork != nil && (networkId == nil || *limitsNetwork != *networkId) {
		limits = nil
	}
	if required != nil && (*required == (Id{}) || limits == nil || limitsNetwork == nil || *limitsNetwork != *required) {
		return "", nil, ""
	}
	if limits == nil {
		record, err := self.storageStateRecord()
		if err != nil {
			return "", nil, ""
		}
		mode := StorageMode(record.LastMode)
		switch mode {
		case StorageModeHosted:
			return mode, nil, ""
		case StorageModeIsland, StorageModeNetwork:
			return mode, record.LastHolderId, record.LastHolder
		default:
			return "", nil, ""
		}
	}
	switch local, known := storageLimitsStoreLocal(limits); {
	case !known:
		return "", nil, ""
	case !local:
		return StorageModeHosted, nil, ""
	}
	if holderSource != nil {
		if holderId, holderName, ok := holderSource(); ok && holderId != nil {
			id := *holderId
			return StorageModeNetwork, &id, holderName
		}
	}
	identity := self.currentIdentity()
	if identity == nil {
		return StorageModeIsland, nil, ""
	}
	id := identity.SidecarId
	// Route selection runs while following the config log. It only needs the local holder's identity.
	return StorageModeIsland, &id, ""
}
