//go:build !sidecar_http && !ios_extension

// A held store's cap and its disk's reserve (§11.13.1's cap and refusal rows, D-EVS-75, D-QUOTA-16, §20.7's local
// stores row; owner decision 816): the StorageCapSource StorageQuota reads, so evs refuses payload at the cap or within
// the reserve as at §20.7's storage limit and passes everything that row accepts.
//
//	bytes     the store's files' sizes, the backend's own count (StorageBackend.ByteCount), which it sums on each write
//	          and delete; a nightly walk (StorageCapRecountTaskName, a local task on the store's StorageTasks)
//	          recounts them (StorageBackend.CountBytes), so a count that drifted, or one not yet whole after an open,
//	          is set right by the next walk
//	cap       StorageCapSettings.CapByteCount, the device's Storage.CapByteCount with the person's storage.state
//	          choice over it, and SetCap, `ur storage cap <size>|none` and the app's SetCap; 0 or less is none, the
//	          default: the store is bounded only by its disk. SetCap deletes nothing: a cap below the store's bytes
//	          refuses new payload from the next decision on, and none lifts it as at once
//	reserve   Storage.ReserveByteCount (1 GiB) against the disk's free space, sampled by SampleDisk every
//	          DiskSampleInterval (Run), less the bytes the store's writes added since that sample, so a burst of writes
//	          between samples meets the reserve by the store's own count. What a recount finds was on the disk when it
//	          was sampled and is no growth. A sample that fails leaves the disk unknown,
//	          which refuses as within the reserve until a sample succeeds: a check that cannot be made fails closed
//	refusal   CapRefusal, with no I/O: QuotaRefusal{store_cap, cap, bytes, upgrade false} at or past the cap (a write
//	          that would reach it exactly has landed; the next is refused), else {store_disk, reserve, the disk's
//	          estimated used bytes, upgrade false} within the reserve; answered by evs as 403 QUOTA_LIMIT
//	          (storage-plan-cap-status-code, QD-1534). On an iPhone or iPad the second says only that the store takes no
//	          more than it holds (storageDiskStaysHere). What passes is evs's QuotaRefusesAtLimit: maintenance (DELETE,
//	          CONSUME, ERASE, BASE, PATH_EPOCH), a CUT, a DROP with no upload and its cancel, config and mailcfg, the
//	          log, deletions, a migration's reads and frees; an erasure's CLOSURE and its ?closure=1 uploads pass within
//	          the rekey bound, StorageQuota counting no allowance or pacing for a held store
//	tier      local stores only, Community's and Pro's (storageLimitsStoreLocal; DESIGN-SECOND-PASS.md §48.11's "Who
//	          stores where"): while the network's limits (StorageLimitsSource) say its store is hosted, a compute plan's
//	          or a Team's, nothing is refused here; while api has answered nothing yet, the person's own cap and the
//	          disk still bind, since a held store is a local one
//	status    Status feeds §5.4's SidecarStorageState: StoreBytes, CapBytes, DiskBytes, FreeBytes and Full
//
// Nothing here reaches api or counts toward its stored bytes: a held store sends no usage (D-QUOTA-15), and its refusal
// lives only in its own StorageQuota's over-limit list. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The nightly recount's job name on a held store's StorageTasks.
const StorageCapRecountTaskName = "storage.cap_recount"

// Whether what this device reads of its disk's space stays on it: on an iPhone or iPad, where Apple's reasons for reading
// it (85F4.1, E174.1) allow neither the figures nor anything that follows from them to be sent to another device. Such a
// store names its disk in none of its answers to a peer.
const storageDiskStaysHere = sidecarSettingsLeg == sidecarLegIos

// What a cap reads of its store: *StorageBackend.
type StorageCapStore interface {
	// The bytes of every object's file, and whether they are all counted.
	ByteCount() (byteCount int64, isCounted bool)
	// What writes added since the open, less what deletes freed, which no count sets.
	GrownByteCount() int64
	// Counts them anew and answers the sum.
	CountBytes(ctx context.Context) (int64, error)
	// The disk the store is on.
	DiskSpace() (*StorageDiskSpace, error)
}

var _ StorageCapStore = (*StorageBackend)(nil)

// A held store's cap and reserve settings (§5.4's Storage, D-CORE-24). Every limit is a field (QD-702).
type StorageCapSettings struct {
	// The cap, Storage.CapByteCount with storage.state's choice over it: 0 or less is none, the default.
	CapByteCount int64
	// Storage.ReserveByteCount, 1 GiB: payload is refused while the disk's free space is under it. 0 or less keeps no
	// reserve, the disk's own ENOSPC the only bound.
	ReserveByteCount int64
	// How often Run samples the disk's free space: 1 min. Positive.
	DiskSampleInterval time.Duration
	// How long after a recount the next is scheduled: 24 h, the nightly walk. Positive.
	RecountInterval time.Duration
	// The longest one recount may run: 1 h.
	RecountMaxTime time.Duration
}

// The defaults.
func DefaultStorageCapSettings() *StorageCapSettings {
	return &StorageCapSettings{
		CapByteCount:       0,
		ReserveByteCount:   1024 * 1024 * 1024,
		DiskSampleInterval: time.Minute,
		RecountInterval:    24 * time.Hour,
		RecountMaxTime:     time.Hour,
	}
}

// What NewStorageCap takes.
type StorageCapArgs struct {
	// The store, required.
	Store StorageCapStore
	// Time, nil for real time.
	Clock Clock
	// The network's limits, for the tier; nil binds the cap whatever the tier, as on a store api never answered for.
	Limits StorageLimitsSource
	// nil for the defaults.
	Settings *StorageCapSettings
}

// What a cap says of its store (§5.4's SidecarStorageState's storage fields).
type StorageCapStatus struct {
	StoreBytes int64
	// 0: none.
	CapBytes int64
	// The disk's size and its free space as last sampled, less what writes added since; 0 and 0 while unknown.
	DiskBytes int64
	FreeBytes int64
	// Whether payload is refused now, at the cap or within the reserve ("Storage full on <device>").
	Full bool
}

// See the file header.
type StorageCap struct {
	store    StorageCapStore
	clock    Clock
	limits   StorageLimitsSource
	settings StorageCapSettings
	// storageDiskStaysHere, but in a test
	diskStaysHere bool

	stateLock    sync.Mutex
	capByteCount int64
	// the last good sample, and the store's growth as it was taken; isSampled false while none has succeeded since the
	// last failure
	isSampled            bool
	disk                 StorageDiskSpace
	sampleGrownByteCount int64
	// when the last sample was taken, and its error, nil after a good one
	sampleTime      time.Time
	lastSampleError error
}

var _ StorageCapSource = (*StorageCap)(nil)

// A cap over args.Store, its disk sampled once now.
func NewStorageCap(args *StorageCapArgs) (*StorageCap, error) {
	if args == nil || args.Store == nil {
		return nil, errors.New("storage cap: no store")
	}
	settings := DefaultStorageCapSettings()
	if args.Settings != nil {
		settings = args.Settings
	}
	if settings.DiskSampleInterval <= 0 || settings.RecountInterval <= 0 {
		return nil, errors.New("storage cap: a non-positive interval")
	}
	self := &StorageCap{
		store:        args.Store,
		clock:        clockOrReal(args.Clock),
		limits:       args.Limits,
		settings:     *settings,
		capByteCount: max(0, settings.CapByteCount),

		diskStaysHere: storageDiskStaysHere,
	}
	// a failed first sample leaves the disk unknown, which refuses until the next
	_ = self.SampleDisk()
	return self, nil
}

// Sets the cap, 0 or less for none. Deletes nothing; the next decision reads it.
func (self *StorageCap) SetCap(byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.capByteCount = max(0, byteCount)
}

// The cap, 0 for none.
func (self *StorageCap) Cap() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.capByteCount
}

// Samples the disk's free space now. An error leaves the disk unknown, refusing as within the reserve.
func (self *StorageCap) SampleDisk() error {
	// before the disk, so a write between the two is counted twice and never missed
	grownByteCount := self.store.GrownByteCount()
	disk, err := self.store.DiskSpace()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sampleTime = self.clock.Now()
	if err != nil || disk == nil {
		if err == nil {
			err = errors.New("storage cap: no disk space")
		}
		self.isSampled = false
		self.lastSampleError = err
		return err
	}
	self.isSampled = true
	self.lastSampleError = nil
	self.disk = *disk
	self.sampleGrownByteCount = grownByteCount
	return nil
}

// Samples the disk every DiskSampleInterval until ctx ends.
func (self *StorageCap) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.settings.DiskSampleInterval):
		}
		_ = self.SampleDisk()
	}
}

// Recounts the store's bytes: the nightly walk's run. Its args are unused.
func (self *StorageCap) Recount(ctx context.Context, args []byte) error {
	_, err := self.store.CountBytes(ctx)
	return err
}

// Registers the nightly recount on tasks and schedules its first run at once; each run schedules the next a
// RecountInterval later under the same once key, so a restart's open starts the chain again.
func (self *StorageCap) RegisterRecount(ctx context.Context, tasks Tasks) error {
	tasks.Register(StorageCapRecountTaskName, func(runCtx context.Context, args []byte) error {
		if err := self.Recount(runCtx, args); err != nil {
			return err
		}
		return self.scheduleRecount(runCtx, tasks, self.clock.Now().Add(self.settings.RecountInterval))
	})
	return self.scheduleRecount(ctx, tasks, time.Time{})
}

// Schedules one run of the recount at runAt, the zero time for at once, under the task's once key and within
// RecountMaxTime.
func (self *StorageCap) scheduleRecount(ctx context.Context, tasks Tasks, runAt time.Time) error {
	return tasks.Schedule(ctx, &TaskRequest{
		Name:    StorageCapRecountTaskName,
		OnceKey: StorageCapRecountTaskName,
		RunAt:   runAt,
		MaxTime: self.settings.RecountMaxTime,
	})
}

// Whether the cap binds: not while api says the network's store is hosted, a compute plan's or a Team's.
func (self *StorageCap) binds() bool {
	if self.limits == nil {
		return true
	}
	limits, ok := self.limits.StorageLimits()
	if !ok || limits == nil || limits.Tier == "" {
		return true
	}
	local, _ := storageLimitsStoreLocal(limits)
	return local
}

// The store's bytes and their completeness from one read, and the disk estimated from the last sample.
func (self *StorageCap) stateWithLock() (storeBytes int64, counted bool, capBytes int64, disk StorageDiskSpace, diskKnown bool) {
	storeBytes, counted = self.store.ByteCount()
	capBytes = self.capByteCount
	if !self.isSampled {
		return storeBytes, counted, capBytes, StorageDiskSpace{}, false
	}
	disk = self.disk
	if grown := self.store.GrownByteCount() - self.sampleGrownByteCount; 0 < grown {
		disk.FreeByteCount = max(0, disk.FreeByteCount-grown)
	}
	return storeBytes, counted, capBytes, disk, true
}

// See StorageCapSource and the file header.
func (self *StorageCap) CapRefusal() *QuotaRefusal {
	if !self.binds() {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refusalWithLock()
}

// Each admission decision takes its own fresh count.
func (self *StorageCap) refusalWithLock() *QuotaRefusal {
	storeBytes, _, capBytes, disk, diskKnown := self.stateWithLock()
	return self.refusalForStateWithLock(storeBytes, capBytes, disk, diskKnown)
}

// The cap takes precedence over a disk below reserve or unknown.
func (self *StorageCap) refusalForStateWithLock(storeBytes, capBytes int64, disk StorageDiskSpace, diskKnown bool) *QuotaRefusal {
	if 0 < capBytes && capBytes <= storeBytes {
		return &QuotaRefusal{LimitKey: QuotaLimitKeyStoreCap, Limit: capBytes, Used: storeBytes}
	}
	reserve := self.settings.ReserveByteCount
	if reserve <= 0 {
		return nil
	}
	if diskKnown && reserve <= disk.FreeByteCount {
		return nil
	}
	if self.diskStaysHere {
		// a peer's refused push hears this too
		return &QuotaRefusal{LimitKey: QuotaLimitKeyStoreCap, Limit: max(0, storeBytes), Used: max(0, storeBytes)}
	}
	if !diskKnown {
		return &QuotaRefusal{LimitKey: QuotaLimitKeyStoreDisk, Limit: reserve}
	}
	return &QuotaRefusal{LimitKey: QuotaLimitKeyStoreDisk, Limit: reserve, Used: max(0, disk.ByteCount-disk.FreeByteCount)}
}

// Whether payload is refused now.
func (self *StorageCap) Full() bool {
	return self.CapRefusal() != nil
}

// See StorageCapStatus.
func (self *StorageCap) Status() *StorageCapStatus {
	status, _ := self.statusWithCount()
	return status
}

// A recount can finish between reads. Derive Full and the completeness flag from the same count as StoreBytes.
func (self *StorageCap) statusWithCount() (*StorageCapStatus, bool) {
	binds := self.binds()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	storeBytes, counted, capBytes, disk, diskKnown := self.stateWithLock()
	return &StorageCapStatus{
		StoreBytes: storeBytes,
		CapBytes:   capBytes,
		DiskBytes:  disk.ByteCount,
		FreeBytes:  disk.FreeByteCount,
		Full:       binds && self.refusalForStateWithLock(storeBytes, capBytes, disk, diskKnown) != nil,
	}, counted
}
