// The device's storage mode and the limits it is decided by (§5.4's Storage; §20.5; owner decision 816):
//
//	StorageLimits   api's last answer to GET /sidecar/limits, cached with no I/O: storage-host's StorageLimitsSource,
//	                which a held store's quota reads. The storage component asks again each
//	                Storage.Device.LimitsRefreshInterval while a generation runs (runStorageLimits), and at once where
//	                the network's storage went elsewhere than the last answer says (followStorageLimits)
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
// setStorageHolderSource; until a source is set, as the storage component opens, a Community network reads island.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The limits cache.
type storageLimitsCache struct {
	// guarded by sidecarStorageDevice.stateLock
	limits    *QuotaLimits
	networkId *Id
	// when limits came
	limitsTime time.Time
	// the reason api gave with that answer's grace, "" for none (SidecarStorageState.GraceReason)
	graceReason string
	// whether it offers the move of the network's storage to our servers (sidecarLimitsAnswer.StorageOffered)
	offered bool
	// who holds the network store while the network has a store indexer: its sidecar_id and config device name, and
	// false while there is none; nil before storage-network-store sets it
	holderSource func() (*Id, string, bool)
	// closed once the storage component's first ask ended, answered or not; nil on a host with no such component
	firstAsk chan struct{}
	// closed and replaced at each answer kept, nil while nobody watches (watchStorageTier)
	answered chan struct{}
	// when the component last asked, and what has it ask before its interval ends (StorageViewed); nil where none asks
	askedTime time.Time
	viewed    chan struct{}
	// where the network's storage went while the answer doesn't say so yet, nil for nothing known (followStorageLimits)
	follow *storageLimitsFollow
	// closed and replaced at each new follow, nil while nobody waits (watchStorageFollow)
	followed chan struct{}
}

// What api is asked again for: an answer that puts the network's store with our servers, or on its own devices.
type storageLimitsFollow struct {
	hosted bool
	// the wait before the next ask, doubled at each
	wait time.Duration
	// when the component last asked, and what has it ask before its interval ends (StorageViewed); nil where none asks
	askedTime time.Time
	viewed    chan struct{}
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

// Whether the network's store is its own devices' only until its log is back: it went home from our servers, whose plan
// keeps it there again by now (QuotaStorageRuleReleased).
func storageLimitsLogAwaited(limits *QuotaLimits) bool {
	local, known := storageLimitsStoreLocal(limits)
	return known && local && limits.StorageRule == QuotaStorageRuleReleased
}

// Whether limits leave the network's log with its own devices, so that our servers take none that comes, and whether they
// say.
func storageLimitsLeaveLog(limits *QuotaLimits) (leave bool, known bool) {
	local, known := storageLimitsStoreLocal(limits)
	return local && !storageLimitsLogAwaited(limits), known
}

// Whether our servers wait for the network's log (storageLimitsLogAwaited), as they last answered.
func (self *Sidecar) storageLogAwaited() bool {
	limits, _ := self.StorageLimits()
	return storageLimitsLogAwaited(limits)
}

// Asks our servers where the store is, once this device brought back the log that they waited for: the next answer would
// come a whole interval later.
func (self *Sidecar) storageLogCameBack(ctx context.Context) {
	if !self.storageLogAwaited() {
		return
	}
	if err := self.refreshStorageLimits(ctx, self.sidecarApi); err != nil && ctx.Err() == nil {
		self.log.Infof("[storage]the log is back, and the limits were not refreshed: %s", err)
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
//
// offered is api's word beside the limits that the plan has storage there which the network does not use yet: an open move
// alone, which a Team's begins before it is paid, is no offer.
func (self *SidecarStorageState) readHosted(limits *QuotaLimits, offered bool) {
	if limits != nil {
		self.CanMoveHome, self.PlanEnd = limits.StorageHomeOpen, limits.PlanEnd
	}
	local, known := storageLimitsStoreLocal(limits)
	switch {
	case !known, limits.Tier == storageTierCommunity:
	case local:
		self.CanMoveToHosted = offered && limits.StorageMoveOpen && storageMovesToHosted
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

// The reason api gave with its newest answer's grace, "" for none.
func (self *Sidecar) storageGraceReason() string {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	return self.storage.limits.graceReason
}

// Whether api offered the move of the network's storage to our servers with its newest answer.
func (self *Sidecar) storageOffered() bool {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	return self.storage.limits.offered
}

// Keeps an answer that names no reason for its grace and offers no move.
func (self *Sidecar) setNetworkStorageLimits(networkId *Id, limits *QuotaLimits) {
	self.setNetworkStorageAnswer(networkId, limits, "", false)
}

// Keeps an answer under the enrollment that requested it.
func (self *Sidecar) setNetworkStorageAnswer(networkId *Id, limits *QuotaLimits, graceReason string, offered bool) {
	if limits == nil {
		return
	}
	self.storage.stateLock.Lock()
	self.storage.limits.limits = limits
	self.storage.limits.networkId = networkId
	self.storage.limits.limitsTime = self.clock.Now()
	self.storage.limits.graceReason = graceReason
	self.storage.limits.offered = offered
	if self.storage.limits.answered != nil {
		close(self.storage.limits.answered)
		self.storage.limits.answered = nil
	}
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

// The tier api last named for this device's network, "" while it named none, and what closes at its next answer.
func (self *Sidecar) watchStorageTier() (string, <-chan struct{}) {
	networkId := self.enrolledNetworkId()
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	cache := &self.storage.limits
	if cache.answered == nil {
		cache.answered = make(chan struct{})
	}
	if cache.limits == nil || cache.networkId == nil || networkId == nil || *cache.networkId != *networkId {
		return "", cache.answered
	}
	return cache.limits.Tier, cache.answered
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
	answer, err := api.limitsAnswer(ctx)
	if err != nil {
		return err
	}
	if current := self.enrolledNetworkId(); networkId == nil || current == nil || *current != *networkId {
		return errStorageStateNoNetwork
	}
	self.setNetworkStorageAnswer(networkId, &answer.QuotaLimits, answer.GraceReason, answer.StorageOffered)
	// by the mode that these limits give
	self.letIns.restored(answer.RestoredSinceMs)
	self.noteRestoredSince(answer.RestoredSinceMs)
	return nil
}

// Says that a storage component asks api for the limits at each generation, so learnStorageMode waits for its first ask.
func (self *Sidecar) expectStorageLimits() {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	if self.storage.limits.firstAsk == nil {
		self.storage.limits.firstAsk = make(chan struct{})
	}
}

// The component's ask ended.
func (self *Sidecar) storageLimitsAsked() {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	if self.storage.limits.firstAsk == nil {
		return
	}
	select {
	case <-self.storage.limits.firstAsk:
	default:
		close(self.storage.limits.firstAsk)
	}
}

// Returns once an answer or a record says the mode: the storage component's first ask, or this one's own where that
// failed or no component asks. StorageMode reads hosted until then, and what a first device makes for its network must
// not go to api on that word: a Community network's Genesis is its island's.
func (self *Sidecar) learnStorageMode(ctx context.Context) error {
	known := func() bool {
		mode, _, _ := self.knownStorageModeAndHolder()
		return mode != ""
	}
	if known() {
		return nil
	}
	firstAsk := func() chan struct{} {
		self.storage.stateLock.Lock()
		defer self.storage.stateLock.Unlock()
		return self.storage.limits.firstAsk
	}()
	if firstAsk != nil {
		select {
		case <-firstAsk:
		case <-ctx.Done():
			return ctx.Err()
		}
		if known() {
			return nil
		}
	}
	if err := self.refreshStorageLimits(ctx, self.sidecarApi); err != nil {
		return fmt.Errorf("where the network keeps its store is not known yet: %w", err)
	}
	return nil
}

// The refresh interval.
func (self *Sidecar) storageLimitsRefreshInterval() time.Duration {
	if storage := self.settings.Storage; storage != nil && storage.Device != nil && 0 < storage.Device.LimitsRefreshInterval {
		return storage.Device.LimitsRefreshInterval
	}
	return DefaultSidecarStorageSettings().Device.LimitsRefreshInterval
}

// The first wait before api is asked again where its answer doesn't follow the network's storage yet.
func (self *Sidecar) storageLimitsFollowInterval() time.Duration {
	if storage := self.settings.Storage; storage != nil && storage.Device != nil && 0 < storage.Device.LimitsFollowInterval {
		return storage.Device.LimitsFollowInterval
	}
	return DefaultSidecarStorageSettings().Device.LimitsFollowInterval
}

// Has api asked for the limits again, at once and then at waits that double up to the refresh interval, until its answer
// puts the network's store with our servers, for hosted, or on its own devices. For a move that ended here, and for a
// store's answer that the storage left it. Where the storage is changes with the move and not with the plan (owner
// decision 1188), so the last answer names the store it left, for as long as the refresh takes; and an api host may still
// answer from what it read some seconds before the move. A word of a store chooses nothing here: api's answer does.
func (self *Sidecar) followStorageLimits(hosted bool) {
	wait := self.storageLimitsFollowInterval()
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	cache := &self.storage.limits
	if cache.follows(hosted) || cache.follow != nil && cache.follow.hosted == hosted {
		return
	}
	cache.follow = &storageLimitsFollow{hosted: hosted, wait: wait}
	if cache.followed != nil {
		close(cache.followed)
		cache.followed = nil
	}
}

// Whether the last answer puts the network's store with our servers, for hosted, or on its own devices. Under
// sidecarStorageDevice.stateLock.
func (self *storageLimitsCache) follows(hosted bool) bool {
	local, known := storageLimitsStoreLocal(self.limits)
	return known && local != hosted
}

// What closes at the next follow.
func (self *Sidecar) watchStorageFollow() <-chan struct{} {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	cache := &self.storage.limits
	if cache.followed == nil {
		cache.followed = make(chan struct{})
	}
	return cache.followed
}

// The wait before api is asked for the limits again: the refresh interval, and less while its answer doesn't follow the
// storage. A follow whose waits have grown to the refresh interval ends, and the refresh goes on alone.
func (self *Sidecar) nextStorageLimitsAsk() time.Duration {
	interval := self.storageLimitsRefreshInterval()
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	cache := &self.storage.limits
	if cache.follow == nil {
		return interval
	}
	wait := cache.follow.wait
	if cache.follows(cache.follow.hosted) || interval <= wait {
		cache.follow = nil
		return interval
	}
	cache.follow.wait = 2 * wait
	return wait
}

// The wait before a held store that did not open is tried again.
func (self *Sidecar) storageOpenRetryInterval() time.Duration {
	if storage := self.settings.Storage; storage != nil && storage.Device != nil && 0 < storage.Device.OpenRetryInterval {
		return storage.Device.OpenRetryInterval
	}
	return DefaultSidecarStorageSettings().Device.OpenRetryInterval
}

// Asks api at once and then each refresh interval, until ctx ends, calling after, if any, once each answer is kept. A
// failed ask keeps the last answer. The follower's first use, a join and others ask too (learnStorageMode,
// storageJoinPass): where this ask failed, the next answer that one of them has kept counts as this one's, or a new
// network's first device would learn that it holds an island and leave its store closed until the next refresh. Storage
// that went elsewhere has it asked sooner (followStorageLimits).
func (self *Sidecar) runStorageLimits(ctx context.Context, api *SidecarApi, after func()) {
	kept := func() {
		if after != nil {
			after()
		}
	}
	for {
		viewed := self.storageLimitsAsking()
		// watched from before the ask, so an answer kept while it fails is not missed
		_, answered := self.watchStorageTier()
		followed := self.watchStorageFollow()
		err := self.refreshStorageLimits(ctx, api)
		self.storageLimitsAsked()
		if err == nil {
			answered = nil
			kept()
		} else if ctx.Err() == nil {
			self.log.Infof("[storage]limits not refreshed: %s", err)
		}
		next := self.clock.After(self.nextStorageLimitsAsk())
		for waits := true; waits; {
			select {
			case <-ctx.Done():
				return
			case <-next:
				waits = false
			case <-followed:
				waits = false
			case <-viewed:
				waits = false
			case <-answered:
				answered = nil
				// select takes any of its ready cases at random: an answer taken as the generation ended is the next one's
				if ctx.Err() == nil {
					kept()
				}
			}
		}
	}
}

// The component asks now. Answers what a page's look sends to.
func (self *Sidecar) storageLimitsAsking() <-chan struct{} {
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	cache := &self.storage.limits
	cache.askedTime = self.clock.Now()
	if cache.viewed == nil {
		cache.viewed = make(chan struct{}, 1)
	}
	return cache.viewed
}

// Somebody looks at the storage now, whose hosted size api alone counts: the component asks for the limits again where it
// asked longer than LimitsViewedInterval ago. No I/O here; the answer is told as a storage event.
func (self *Sidecar) StorageViewed() {
	interval := DefaultSidecarStorageSettings().Device.LimitsViewedInterval
	if storage := self.settings.Storage; storage != nil && storage.Device != nil && 0 < storage.Device.LimitsViewedInterval {
		interval = storage.Device.LimitsViewedInterval
	}
	self.storage.stateLock.Lock()
	defer self.storage.stateLock.Unlock()
	cache := &self.storage.limits
	if cache.viewed == nil || self.clock.Now().Sub(cache.askedTime) < interval {
		return
	}
	select {
	case cache.viewed <- struct{}{}:
	default:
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
			// the last answer can be older than the designation that made this island the network's store in place, or
			// than a join: the store in use, kept since, says which local store it is
			if kept := record.StoreInUse; mode == StorageModeIsland && kept != nil && kept.Mode == StorageModeNetwork && kept.HolderId != nil {
				identity := self.currentIdentity()
				left := record.StoreLeft && identity != nil && *kept.HolderId == identity.SidecarId
				if !left {
					id := *kept.HolderId
					return StorageModeNetwork, &id, kept.Name
				}
			}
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

// Whether api lets the network's storage leave our servers for a device of its own, whatever its plan is. False until
// this device heard it.
func (self *Sidecar) storageGoesHome() bool {
	limits, ok := self.StorageLimits()
	return ok && limits != nil && limits.StorageHomeOpen
}
