package evsservice

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// Settings for evs and its maintenance jobs on a holder.
type LocalEvsHostSettings struct {
	Engine                *EvsSettings
	Gate                  *sidecar.AclGateSettings
	Quota                 *QuotaGateSettings
	Usage                 *sidecar.QuotaUsageBatcherSettings
	Purger                *PurgerSettings
	Jobs                  *LocalEvsJobSettings
	Receipts              *UploadReceiptSettings
	ReceiptRotationMonths int
}

// Uses the holder's memory setting to size evs's reusable caches.
func LocalEvsSettings(memoryByteCount int64) *LocalEvsHostSettings {
	settings := DefaultEvsSettings()
	cacheByteCount := max(0, memoryByteCount) / 4
	settings.RecordCacheByteCount = min(settings.RecordCacheByteCount, cacheByteCount)
	settings.ChangedPathsCacheByteCount = min(settings.ChangedPathsCacheByteCount, cacheByteCount)
	settings.LogPageCacheByteCount = min(settings.LogPageCacheByteCount, cacheByteCount)
	cacheCount := int(min(cacheByteCount/int64(settings.PriceBlockByteCount)/6, int64(math.MaxInt)))
	settings.Place.CacheCount = min(settings.Place.CacheCount, cacheCount)
	settings.RepoCacheCount = min(settings.RepoCacheCount, cacheCount)
	settings.OverlayCacheCount = min(settings.OverlayCacheCount, cacheCount)
	settings.FoldRefStateCount = min(settings.FoldRefStateCount, cacheCount)
	settings.GenerationCacheCount = min(settings.GenerationCacheCount, cacheCount)
	settings.GroupFormCacheCount = min(settings.GroupFormCacheCount, cacheCount)
	gate := sidecar.DefaultAclGateSettings()
	gate.LoadConcurrency = 1
	gate.UnloadedCount = 1
	// it reads this device's own disk, and the first load of a new store fails, since gkm asks before there is a log:
	// the network's start and its log's first append wait for this pause (storage_service.go's follow)
	gate.FailureBackoff = 250 * time.Millisecond
	if memoryByteCount > 0 {
		gate.ByteBudget = min(gate.ByteBudget, memoryByteCount)
	}
	quota := DefaultQuotaGateSettings()
	quota.OverLimitEveryCheck = true
	purger := DefaultPurgerSettings()
	// a person's app or daemon that closes doesn't wait for the readers' allowance: what isn't due yet is the sweep's, which
	// a held store runs at each open (registerJobs), and what is due is on this device's own disk
	purger.DrainTimeout = 1 * time.Second
	return &LocalEvsHostSettings{
		Engine: settings, Gate: gate, Quota: quota,
		Usage: sidecar.DefaultQuotaUsageBatcherSettings(), Purger: purger,
		Jobs: DefaultLocalEvsJobSettings(), Receipts: DefaultUploadReceiptSettings(), ReceiptRotationMonths: 1,
	}
}

// Services supplied by the holder without linking either peer engine or a hosted block.
type LocalEvsDeps struct {
	Revocations  EvsRevocationReader
	ShredGroup   func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error
	DropVerifier DropVerifier
	// nil is the host's
	Log sidecar.Logger
	// The store's network, whose Owner's consented devices may export it (store_objects.go); the zero id lets none.
	NetworkId sidecar.Id
	// Takes the store's snapshot for the device exporting it (EvsEngineDeps.StoreHold); nil keeps none.
	StoreHold func(ctx context.Context) (StoreSnapshotHold, error)
}

// The engine and the per-store services it owns.
type LocalEvs struct {
	*EvsEngine
	gate          *sidecar.AclGateCache
	stopWatch     func()
	stopDropWatch func()
	quota         *QuotaGate
	usage         *UsageBatcher
	purger        *Purger
	closeOnce     sync.Once
}

var _ sidecar.HttpEngine = (*LocalEvs)(nil)

// Starts the holder's engine and registers its maintenance jobs. The caller owns the shared host and task queue.
func NewLocalEvs(ctx context.Context, host *sidecar.ServiceHost, settings *LocalEvsHostSettings, deps LocalEvsDeps) (*LocalEvs, error) {
	if host == nil || host.Blobs == nil || host.Redis == nil || host.Quota == nil || host.Budget == nil || host.Tasks == nil || host.Metrics == nil || host.Gates == nil {
		return nil, errors.New("local evs needs a store, soft state, quota, write order, tasks, metrics, and gates")
	}
	if settings == nil {
		settings = LocalEvsSettings(sidecar.DefaultStorageMemorySettings().MemoryByteCount)
	}
	if settings.Engine == nil || settings.Jobs == nil || settings.Receipts == nil || settings.ReceiptRotationMonths <= 0 {
		return nil, errors.New("local evs needs engine, job, and receipt rotation settings")
	}
	if err := settings.Engine.Validate(); err != nil {
		return nil, err
	}
	if deps.Revocations == nil || deps.ShredGroup == nil || settings.Engine.InstanceFormat == sidecar.EvsRepoFormat2 && deps.DropVerifier == nil {
		return nil, errors.New("local evs needs state revocations, group shredding, and a verifier for format 2 drops")
	}
	if deps.Log == nil {
		deps.Log = host.Log
	}
	localHost := *host
	localHost.Quota = localUsageQuota{Quota: host.Quota}
	host = &localHost
	clock := host.ClockOrReal()
	receipts := newLocalReceiptKeys(settings)
	if _, ok := receipts.issuing(clock.Now()); !ok {
		return nil, errors.New("local evs could not create a receipt key")
	}
	gateSettings := sidecar.StorageAclGateSettings(settings.Gate)
	self := &LocalEvs{gate: sidecar.NewAclGateCache(ctx, sidecar.NewAclGateDirectSource(host.Redis, host.Blobs, gateSettings), clock, gateSettings)}
	fail := func(err error) (*LocalEvs, error) {
		self.Close()
		return nil, err
	}
	var err error
	self.stopWatch, err = self.gate.Watch(host.Redis)
	if err != nil {
		return fail(err)
	}
	quotaSettings := settings.Quota
	if quotaSettings == nil {
		quotaSettings = DefaultQuotaGateSettings()
	}
	localQuotaSettings := *quotaSettings
	localQuotaSettings.OverLimitEveryCheck = true
	self.quota, err = NewQuotaGate(ctx, host, &localQuotaSettings)
	if err != nil {
		return fail(err)
	}
	self.usage, err = NewUsageBatcher(ctx, host, settings.Usage)
	if err != nil {
		return fail(err)
	}
	authState := NewAclEvsAuthState(self.gate, deps.Revocations)
	engineDeps := &EvsEngineDeps{
		AuthState: authState,
		Log:       deps.Log,
		Uploads:   &EvsUploadDeps{Keys: receipts, Quota: self.quota, Usage: self.usage, Settings: settings.Receipts},
		GateViews: NewAclGateViews(self.gate),
		StoreHold: deps.StoreHold,

		HeldByDevice: true,
	}
	if deps.NetworkId != (sidecar.Id{}) {
		engineDeps.StoreReader = NewStoreReader(self.gate, deps.NetworkId, clock)
	}
	self.EvsEngine, err = NewEvsEngine(ctx, host, settings.Engine, engineDeps)
	if err != nil {
		return fail(err)
	}
	self.purger, err = NewPurger(ctx, host, &PurgerDeps{
		Format2: self.format2, Newest: self.PurgeNewest(), Holds: self.holds,
		Usage: self.usage, Settings: settings.Purger, Log: deps.Log,
	})
	if err != nil {
		return fail(err)
	}
	// Only the store probe runs before this constructor returns. Requests can use the sink once it is installed.
	engineDeps.Purge = self.purger
	if err := self.registerJobs(ctx, host, settings.Jobs, deps, authState); err != nil {
		return fail(err)
	}
	return self, nil
}

// Shares the verified gate with gkm for the same store.
func (self *LocalEvs) GateCache() *sidecar.AclGateCache {
	return self.gate
}

// Drains requests, and the purges that are due, before the holder closes. The next open's sweep takes the others.
func (self *LocalEvs) Drain() {
	self.EvsEngine.Drain()
	self.purger.Drain()
}

// Ends evs, its watch, and its per-store services.
func (self *LocalEvs) Close() {
	self.closeOnce.Do(func() {
		if self.EvsEngine != nil {
			self.EvsEngine.Close()
		}
		if self.stopDropWatch != nil {
			self.stopDropWatch()
		}
		if self.purger != nil {
			self.purger.Close()
		}
		if self.usage != nil {
			self.usage.Close()
		}
		if self.quota != nil {
			self.quota.Close()
		}
		if self.stopWatch != nil {
			self.stopWatch()
		}
		self.gate.CloseAndWait()
	})
}

// Store usage is counted by the holder. This usage producer has no remote reporting path.
type localUsageQuota struct {
	sidecar.Quota
}

func (self localUsageQuota) ReportUsage(ctx context.Context, batch *sidecar.UsageBatch) error {
	return nil
}

// Receipt keys drawn for one process. The prior key expires after the rotation overlap.
type localReceiptKeys struct {
	months  int
	overlap time.Duration

	stateLock     sync.Mutex
	current       *ReceiptKey
	previous      *ReceiptKey
	rotateAt      time.Time
	previousUntil time.Time
}

// Starts a process-local keyring with the holder's rotation policy.
func newLocalReceiptKeys(settings *LocalEvsHostSettings) *ReceiptKeys {
	return &ReceiptKeys{
		settings: settings.Receipts,
		local:    &localReceiptKeys{months: settings.ReceiptRotationMonths, overlap: settings.Receipts.KeyRetainAfterRotation},
	}
}

// Returns the current and previous keys at now, rotating them when the next calendar month arrives.
func (self *localReceiptKeys) at(now time.Time) (current *ReceiptKey, previous *ReceiptKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current == nil || !now.Before(self.rotateAt) {
		material := make([]byte, receiptKeyIdByteCount+receiptKeyByteCount)
		if _, err := rand.Read(material); err != nil {
			return nil, nil
		}
		key := material[receiptKeyIdByteCount:]
		testHookSecret("evs_receipt_key", key)
		keyId := binary.BigEndian.Uint32(material[:receiptKeyIdByteCount])
		for keyId == 0 || self.current != nil && keyId == self.current.KeyId {
			keyId += 1
		}
		self.previous = self.current
		self.previousUntil = self.rotateAt.Add(self.overlap)
		self.current = &ReceiptKey{KeyId: keyId, Key: key, IssueFrom: now}
		year, month, _ := now.UTC().Date()
		self.rotateAt = time.Date(year, month+time.Month(self.months), 1, 0, 0, 0, 0, time.UTC)
	}
	if !now.Before(self.previousUntil) {
		self.previous = nil
	}
	return self.current, self.previous
}
