// §5.9's storage.state: the person's storage choices for one network, sealed at net/<network_id>/storage/storage.state
// under the class "storage", which no file class takes (sidecar_component.go's reserved names). It holds the person's
// cap (storage.cap), cache choice (storage.cache), the phone's backup switch, and the last mode and holder api's limits
// gave, which an offline start reads (StorageMode).
// The confirmed store in use is kept separately so a tier change cannot change the store after a restart. So is the mark of
// this device's own store's merge into the hosted store (storage_merge_home.go), which says whether the store may take
// writes.
//
// A file that is not there reads as no choice made. A file that fails to open or to decode reads Failed, never Absent:
// nothing is written over it, and the component holds no store on it, so a fault cannot drop a person's cap.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The directory, its class, and the file.
const (
	storageStateDirectoryName = "storage"
	storageStateClass         = "storage"
	storageStateFileName      = "storage.state"
	storageStateVersion       = 1
	// A storage.state is a few hundred bytes: one past this is not one.
	storageStateMaxByteCount = 64 * 1024
)

// The cache choices (storage.cache {bytes|none|default}).
const (
	// The settings' CacheByteCount.
	StorageCacheDefault = "default"
	// Unbounded.
	StorageCacheNone = "none"
	// CacheByteCount bytes.
	StorageCacheBytes = "bytes"
)

// No network to keep a storage.state for: not enrolled, or a Sidecar with no instance.
var errStorageStateNoNetwork = errors.New("storage.state: no network")

// What storage.state holds.
type StorageStateRecord struct {
	Version int `json:"version"`
	// The person set a cap: CapByteCount, 0 being none (storage.cap none). False: the settings' CapByteCount.
	CapSet       bool  `json:"cap_set,omitempty"`
	CapByteCount int64 `json:"cap_byte_count,omitempty"`
	// "", default: the settings' CacheByteCount; none: unbounded; bytes: CacheByteCount.
	Cache          string `json:"cache,omitempty"`
	CacheByteCount int64  `json:"cache_byte_count,omitempty"`
	// The phone's backup switch: nil keeps the settings' OsBackup.
	Backup *bool `json:"backup,omitempty"`
	// The mode and holder the newest limits gave, for an offline start.
	LastMode     string `json:"last_mode,omitempty"`
	LastHolderId *Id    `json:"last_holder_id,omitempty"`
	LastHolder   string `json:"last_holder,omitempty"`
	// The store's holder as the config last named it, for a person to read while no config head is held.
	NamedHolder *storageStateHolderName `json:"named_holder,omitempty"`
	// The store selected for this device's clients, independently of the mode and holder the network now names.
	StoreInUse *storageStateStoreRef `json:"store_in_use,omitempty"`
	// Named switches are blocked while this device's durable migration is open or paused.
	StoreMoveOpen bool `json:"store_move_open,omitempty"`
	// What this device did and saw of its own store's merge into the hosted store (storage_merge_home.go), nil for none.
	StoreMerge *storageMergeMark `json:"store_merge,omitempty"`
	// The Genesis of this device's own store that takes no new repo any more (storage_service_new_repos.go).
	NewReposAtHosted []byte `json:"new_repos_at_hosted,omitempty"`
	// The store of this device's own that an open move down is bringing the network's store into, from the move's claim
	// until its clients switch: it stays open whatever the tier names meanwhile (storage_migrate_whole_down.go).
	StoreArriving *storageStateStoreRef `json:"store_arriving,omitempty"`
	// The store that the person's own choice brings the network's storage into on this device, from their yes to the end
	// of the move or its taking back (storage_home_mover.go), and whether this device holds the network's store by such a
	// choice, which an app or a browser does by no other (owner decision 1593).
	StoreHome *storageStateStoreRef `json:"store_home,omitempty"`
	StoreHere bool                  `json:"store_here,omitempty"`
	// The store an export brought back to this device, from before its first object: beside the store in use until its
	// log admits this device, and the one in use from then on, at a directory of its own (storage_restore.go).
	StoreRestored *storageStateRestored `json:"store_restored,omitempty"`
	// The Genesis digest of each store that arrived here whole from another device, whose directory is its own for good,
	// beside the island this device founded (storage_migrate_whole_across.go).
	StoresBeside [][]byte `json:"stores_beside,omitempty"`
	// Each island this device began of its own once the network's store left it, the newest last, in a directory drawn
	// before its Genesis was made (storage_leave.go).
	StoresOwn []storageStateOwnStore `json:"stores_own,omitempty"`
	// The network store this device held went whole to the device its log names: it stays open to give what is left of
	// it and to say where it went, and it is no store in use (storage_migrate_whole_across.go).
	StoreLeft bool `json:"store_left,omitempty"`
	// One that this device gave went on here, since its new place was lost: storage.copies says what is still brought to it
	// (storage_take_left.go).
	StoreTakenAgain bool `json:"store_taken_again,omitempty"`
	// The network store in use is this device's own island, become it in place for another device to take over
	// (storage_give_island.go). An app's or a browser's opens its store by it before its log is read.
	IslandGiven bool `json:"island_given,omitempty"`
	// The network store of another device's that this device's clients left for the hosted one while it moves up, until
	// that move is over (storage_follow.go).
	StoreFollowed *storageStateStoreRef `json:"store_followed,omitempty"`
	// When that store's holder last told of its move, or this device began to follow it, Unix milliseconds.
	StoreFollowedHeardMs int64 `json:"store_followed_heard_ms,omitempty"`
	// The network store whose move up is known to be over, so that a repo it never brought up has nobody look for the store
	// again (storage_follow.go).
	StoreFollowOver *storageStateStoreRef `json:"store_follow_over,omitempty"`
	// Whether a repo that this device made may be in the network store that moves up: its clients left that store for the
	// hosted one, or the hosted store had a repo move down there. False for a device that joined while the store moved up;
	// nil where neither was kept (storage_follow.go's own row).
	NetworkStoreUsed *bool `json:"network_store_used,omitempty"`
	// The stores of this network that this device's clients left for the one of a device, the newest last, until nothing of
	// its member's is left there (storage_own_part.go).
	StoresLeft []storageStateStoreLeft `json:"stores_left,omitempty"`
	// The tags of the enclaves that this device saw the log name as the storage's holder, and the log's last position before
	// which it can have missed one (enclave_store_leave_held.go).
	EnclavesHeld     []Id   `json:"enclaves_held,omitempty"`
	EnclavesUnseenAt uint64 `json:"enclaves_unseen_at,omitempty"`
	// The network store this device held and moved up whole, and when its own clients left it: until MovedAnswerTime later it
	// answers the Owner's other devices how that move ended (storage_follow.go).
	StoreMovedUp *storageStateMovedUp `json:"store_moved_up,omitempty"`
	// The hosted log this device's clients still use was seen to stop with the plan, so a plan that comes back needs an
	// Owner's device to hand it back to api (storage_log_handback.go).
	HostedLogStopped bool `json:"hosted_log_stopped,omitempty"`
	// The tip of the hosted log under which this device stopped the config repo to hand the log back, from before that
	// stop until the repo was opened again (storage_log_handback.go).
	HostedLogClaim *storageStatePin `json:"hosted_log_claim,omitempty"`
	// The entries of the hosted log, from the first and before the end, that this device has asked for since it saw the log
	// stop, as those another device may have stopped the config repo under and never opened it.
	HostedLogClaimsFrom uint64 `json:"hosted_log_claims_from,omitempty"`
	HostedLogClaimsEnd  uint64 `json:"hosted_log_claims_end,omitempty"`
}

// An entry of a network's log, by its number and its chain's link.
type storageStatePin struct {
	Version uint64 `json:"version"`
	Chain   []byte `json:"chain"`
}

// pin as storage.state keeps it.
func newStorageStatePin(pin *bridge.AuthPin) *storageStatePin {
	return &storageStatePin{Version: pin.GetVersion(), Chain: bytes.Clone(pin.GetChain())}
}

// The entry as the log names it.
func (self *storageStatePin) pin() *bridge.AuthPin {
	return &bridge.AuthPin{Version: self.Version, Chain: bytes.Clone(self.Chain)}
}

// A store that this device's clients left for another one of the same network, and when.
type storageStateStoreLeft struct {
	Store  storageStateStoreRef `json:"store"`
	LeftMs int64                `json:"left_ms"`
}

// A holder's device name. It stands apart from the store refs, which are compared by their names: a name learned or
// changed is no other store.
type storageStateHolderName struct {
	SidecarId Id     `json:"sidecar_id"`
	Name      string `json:"name"`
}

// An island begun beside the store this device founded at its first use.
type storageStateOwnStore struct {
	// What names its directory, as a Genesis's digest names a store's that arrived here: 32 random bytes.
	Directory []byte `json:"directory"`
	// Its Genesis digest, empty until this device made it.
	GenesisSha256 []byte `json:"genesis_sha256,omitempty"`
	// The Genesis digest of the network store that left this device, whose unfinished merges come here instead.
	LeftSha256 []byte `json:"left_sha256,omitempty"`
	// This device held that store before it went to another: it opens as a source, whose jobs free what went.
	LeftHeld bool `json:"left_held,omitempty"`
	// It is no island: this device's full copy of the network's store, which took the lost holder's place
	// (storage_take_over.go).
	Copied bool `json:"copied,omitempty"`
}

// The island of this device's own whose Genesis is still to be made, nil for none.
func (self *StorageStateRecord) ownStoreBegun() *storageStateOwnStore {
	if self == nil || len(self.StoresOwn) == 0 || len(self.StoresOwn[len(self.StoresOwn)-1].GenesisSha256) != 0 {
		return nil
	}
	return &self.StoresOwn[len(self.StoresOwn)-1]
}

// Whether the store of genesisSha256 is an island this device began once a store left it (storage_leave.go), under
// whichever name its person has it now.
func (self *StorageStateRecord) beganOwnStore(genesisSha256 []byte) bool {
	return self != nil && len(genesisSha256) == sha256.Size && slices.ContainsFunc(self.StoresOwn, func(own storageStateOwnStore) bool {
		return !own.Copied && bytes.Equal(own.GenesisSha256, genesisSha256)
	})
}

// The store an export brought back, as storage.state keeps it, from before its first object for as long as the store
// stands: its Genesis names its directory (storage_component_restored.go).
type storageStateRestored struct {
	// The recovery's id, the same at every run of the restore.
	RecoveryId Id `json:"recovery_id"`
	ExportId   Id `json:"export_id"`
	// When the export was taken, by its manifest.
	ExportTimeMs  int64  `json:"export_time_ms"`
	GenesisSha256 []byte `json:"genesis_sha256"`
	// Every object of the export stands, so the store opens.
	Restored bool `json:"restored,omitempty"`
	// The person's words filed this device's admission in the store's log.
	Filed bool `json:"filed,omitempty"`
	// That log admits this device, so the words typed again open the store (storage_restore_merge.go). Only a store
	// that merges keeps it: one that takes the island's place is in use from then on.
	Admitted bool `json:"admitted,omitempty"`
	// Its repos move into the store in use, the network's, rather than the store taking that one's place
	// (storage_restore_merge.go).
	Merge bool `json:"merge,omitempty"`
}

// Whether the record is one.
func (self *storageStateRestored) valid() bool {
	return self.RecoveryId != (Id{}) && self.ExportId != (Id{}) && len(self.GenesisSha256) == sha256.Size
}

// What the restored store waits for and when its export was taken; "" for none, and for the store in use.
func (self *StorageStateRecord) restoredStatus() (string, time.Time) {
	restored := self.StoreRestored
	if restored == nil || self.StoreInUse != nil && bytes.Equal(self.StoreInUse.GenesisSha256, restored.GenesisSha256) {
		return "", time.Time{}
	}
	at := time.UnixMilli(restored.ExportTimeMs)
	switch {
	case !restored.Restored:
		return StorageRestoredUnfinished, at
	case !restored.Filed || restored.Admitted:
		return StorageRestoredWords, at
	}
	return StorageRestoredWindow, at
}

// A copy, nil for none.
func (self *storageStateRestored) clone() *storageStateRestored {
	if self == nil {
		return nil
	}
	restored := *self
	restored.GenesisSha256 = bytes.Clone(self.GenesisSha256)
	return &restored
}

// The sealed representation of one selected store, shared with the leg that compiles without store handles.
type storageStateStoreRef struct {
	Mode          StorageMode `json:"mode"`
	HolderId      *Id         `json:"holder_id,omitempty"`
	GenesisSha256 []byte      `json:"genesis_sha256,omitempty"`
	Name          string      `json:"name,omitempty"`
}

// A record may keep a local store before the follower has read its Genesis, but its holder is already known.
func (self *storageStateStoreRef) valid() bool {
	if len(self.GenesisSha256) != 0 && len(self.GenesisSha256) != sha256.Size {
		return false
	}
	switch self.Mode {
	case StorageModeHosted:
		return self.HolderId == nil
	case StorageModeIsland, StorageModeNetwork:
		return self.HolderId != nil && *self.HolderId != (Id{})
	default:
		return false
	}
}

// Whether this device, on the hosted store now, is known to have used no network store before it. A build before
// NetworkStoreUsed kept the store left alone.
func (self *StorageStateRecord) usedNoNetworkStore() bool {
	if self.NetworkStoreUsed != nil {
		return !*self.NetworkStoreUsed
	}
	return self.StoreFollowed == nil && self.StoreFollowOver == nil
}

// A copy.
func (self *StorageStateRecord) clone() *StorageStateRecord {
	record := *self
	if self.LastHolderId != nil {
		id := *self.LastHolderId
		record.LastHolderId = &id
	}
	if self.NamedHolder != nil {
		named := *self.NamedHolder
		record.NamedHolder = &named
	}
	if self.Backup != nil {
		backup := *self.Backup
		record.Backup = &backup
	}
	record.StoreInUse = self.StoreInUse.clone()
	record.StoreArriving = self.StoreArriving.clone()
	record.StoreHome = self.StoreHome.clone()
	record.StoreFollowed = self.StoreFollowed.clone()
	record.StoreFollowOver = self.StoreFollowOver.clone()
	if self.NetworkStoreUsed != nil {
		used := *self.NetworkStoreUsed
		record.NetworkStoreUsed = &used
	}
	record.StoreMovedUp = self.StoreMovedUp.clone()
	record.StoresLeft = nil
	for _, left := range self.StoresLeft {
		record.StoresLeft = append(record.StoresLeft, storageStateStoreLeft{Store: *left.Store.clone(), LeftMs: left.LeftMs})
	}
	record.EnclavesHeld = slices.Clone(self.EnclavesHeld)
	record.StoreRestored = self.StoreRestored.clone()
	if self.HostedLogClaim != nil {
		record.HostedLogClaim = newStorageStatePin(self.HostedLogClaim.pin())
	}
	record.StoresBeside = nil
	for _, genesisSha256 := range self.StoresBeside {
		record.StoresBeside = append(record.StoresBeside, bytes.Clone(genesisSha256))
	}
	record.StoresOwn = nil
	for _, own := range self.StoresOwn {
		record.StoresOwn = append(record.StoresOwn, storageStateOwnStore{
			Directory: bytes.Clone(own.Directory), GenesisSha256: bytes.Clone(own.GenesisSha256), LeftSha256: bytes.Clone(own.LeftSha256),
			LeftHeld: own.LeftHeld, Copied: own.Copied,
		})
	}
	if self.StoreMerge != nil {
		record.StoreMerge = self.StoreMerge.clone()
	}
	record.NewReposAtHosted = bytes.Clone(self.NewReposAtHosted)
	return &record
}

// Notes what the store in use, previous until now, becoming inUse says of an island given to another device: given where
// the island becomes the network's store in place and its log does not name this device. It is over once the store is an
// island again or another one is in use.
func (self *StorageStateRecord) noteIslandGiven(previous storageStateStoreRef, inUse storageStateStoreRef, given bool) {
	inPlace := previous.HolderId != nil && inUse.HolderId != nil && *previous.HolderId == *inUse.HolderId
	if !inPlace || inUse.Mode != StorageModeNetwork {
		if self.IslandGiven && inPlace && inUse.Mode == StorageModeIsland {
			// the mode last read is the network's: a start before api answers again would take the island for that store
			holderId := *inUse.HolderId
			self.LastMode, self.LastHolderId, self.LastHolder = string(StorageModeIsland), &holderId, ""
		}
		self.IslandGiven = false
		return
	}
	if previous.Mode == StorageModeIsland {
		self.IslandGiven = given
	}
}

// A copy, nil for none.
func (self *storageStateStoreRef) clone() *storageStateStoreRef {
	if self == nil {
		return nil
	}
	ref := *self
	if ref.HolderId != nil {
		holderId := *ref.HolderId
		ref.HolderId = &holderId
	}
	ref.GenesisSha256 = bytes.Clone(ref.GenesisSha256)
	return &ref
}

// The cap in force: the person's, else settings'. 0 is none.
func (self *StorageStateRecord) capByteCount(settings *SidecarStorageSettings) int64 {
	if self.CapSet {
		return self.CapByteCount
	}
	return settings.CapByteCount
}

// The cache cap in force: the person's, else settings'. 0 is unbounded.
func (self *StorageStateRecord) cacheByteCount(settings *SidecarStorageSettings) int64 {
	switch self.Cache {
	case StorageCacheNone:
		return 0
	case StorageCacheBytes:
		return self.CacheByteCount
	default:
		return settings.CacheByteCount
	}
}

// The cache of the record, by network.
type storageStateCache struct {
	// guarded by sidecarStorageDevice.stateLock
	networkId *Id
	record    *StorageStateRecord
}

// Reads storage.state from store: an empty record where none is there, ErrSidecarStoreFailed where it fails to open
// or decode.
func readStorageStateRecord(store SidecarStore) (*StorageStateRecord, error) {
	reader, err := store.Open(storageStateFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &StorageStateRecord{Version: storageStateVersion}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: storage.state: %w", ErrSidecarStoreFailed, err)
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, storageStateMaxByteCount+1))
	if err != nil {
		return nil, fmt.Errorf("%w: storage.state: %w", ErrSidecarStoreFailed, err)
	}
	if storageStateMaxByteCount < len(content) {
		return nil, fmt.Errorf("%w: storage.state is too long", ErrSidecarStoreFailed)
	}
	record := &StorageStateRecord{}
	if err := json.Unmarshal(content, record); err != nil || record.Version != storageStateVersion ||
		(record.StoreInUse != nil && !record.StoreInUse.valid()) || (record.StoreMerge != nil && !record.StoreMerge.valid()) ||
		(len(record.NewReposAtHosted) != 0 && len(record.NewReposAtHosted) != sha256.Size) ||
		(record.StoreFollowed != nil && !record.StoreFollowed.valid()) || (record.StoreFollowOver != nil && !record.StoreFollowOver.valid()) ||
		(record.StoreMovedUp != nil && !record.StoreMovedUp.Store.valid()) || (record.StoreRestored != nil && !record.StoreRestored.valid()) ||
		slices.ContainsFunc(record.StoresLeft, func(left storageStateStoreLeft) bool { return !left.Store.valid() }) ||
		slices.ContainsFunc(record.StoresBeside, func(genesisSha256 []byte) bool { return len(genesisSha256) != sha256.Size }) ||
		slices.ContainsFunc(record.StoresOwn, func(own storageStateOwnStore) bool {
			return len(own.Directory) != sha256.Size || len(own.GenesisSha256) != 0 && len(own.GenesisSha256) != sha256.Size
		}) {
		return nil, fmt.Errorf("%w: storage.state does not decode", ErrSidecarStoreFailed)
	}
	return record, nil
}

// Writes record to store, durably.
func writeStorageStateRecord(store SidecarStore, record *StorageStateRecord) error {
	record.Version = storageStateVersion
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := store.Create(storageStateFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// The network's storage directory, and the network.
func (self *Sidecar) storageStateStore() (SidecarStore, Id, error) {
	networkId := self.enrolledNetworkId()
	if networkId == nil || self.instance == nil {
		return nil, Id{}, errStorageStateNoNetwork
	}
	store, err := self.instance.Store(networkId).Directory(storageStateDirectoryName, storageStateClass)
	if err != nil {
		return nil, Id{}, err
	}
	return store, *networkId, nil
}

// The network's storage.state, a copy: from memory once read, else from the store. See readStorageStateRecord.
func (self *Sidecar) storageStateRecord() (*StorageStateRecord, error) {
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return nil, err
	}
	device := &self.storage
	device.stateLock.Lock()
	cached := device.record
	device.stateLock.Unlock()
	if cached.record != nil && cached.networkId != nil && *cached.networkId == networkId {
		return cached.record.clone(), nil
	}
	record, err := readStorageStateRecord(store)
	if err != nil {
		return nil, err
	}
	device.stateLock.Lock()
	defer device.stateLock.Unlock()
	if cached := device.record; cached.record != nil && cached.networkId != nil && *cached.networkId == networkId {
		return cached.record.clone(), nil
	}
	device.record = storageStateCache{networkId: &networkId, record: record.clone()}
	return record, nil
}

// Changes the network's storage.state by change, writing it before the copy in memory moves. A record that reads Failed
// is never written over.
func (self *Sidecar) updateStorageStateRecord(change func(record *StorageStateRecord)) error {
	return self.updateStorageStateRecordFor(nil, change)
}

// Applies an update only to the storage directory of the expected enrollment, or to the active one for a nil id.
func (self *Sidecar) updateStorageStateRecordFor(expected *Id, change func(record *StorageStateRecord)) error {
	self.storage.recordLock.Lock()
	defer self.storage.recordLock.Unlock()
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return err
	}
	if expected != nil && networkId != *expected {
		return errStorageStateNoNetwork
	}
	var record *StorageStateRecord
	if expected == nil {
		record, err = self.storageStateRecord()
	} else {
		record, err = readStorageStateRecord(store)
	}
	if err != nil {
		return err
	}
	change(record)
	if err := writeStorageStateRecord(store, record); err != nil {
		return err
	}
	self.storage.stateLock.Lock()
	self.storage.record = storageStateCache{networkId: &networkId, record: record.clone()}
	self.storage.stateLock.Unlock()
	return nil
}

// Forgets the copy in memory, so the next read opens the file: at a lock, whose next unlock may find another.
func (self *Sidecar) forgetStorageStateRecord() {
	self.storage.stateLock.Lock()
	self.storage.record = storageStateCache{}
	self.storage.stateLock.Unlock()
}

// The cache cap in force on this device now: the person's, else settings'. 0 is unbounded.
func (self *Sidecar) storageCacheCap() (int64, error) {
	record, err := self.storageStateRecord()
	if err != nil {
		return 0, err
	}
	return record.cacheByteCount(self.storageSettings()), nil
}

// The phone's backup switch: the person's, else settings'.
func (self *Sidecar) storageBackupOn() bool {
	settings := self.storageSettings()
	record, err := self.storageStateRecord()
	if err != nil {
		return false
	}
	if record.Backup != nil {
		return *record.Backup
	}
	return settings.OsBackup
}

// §5.4's Storage settings, the defaults where none are set.
func (self *Sidecar) storageSettings() *SidecarStorageSettings {
	if self.settings != nil && self.settings.Storage != nil {
		return self.settings.Storage
	}
	return DefaultSidecarStorageSettings()
}

// A network store that moved up from this device to the hosted store.
type storageStateMovedUp struct {
	Store storageStateStoreRef `json:"store"`
	// When this device's clients took the hosted store, Unix milliseconds.
	TimeMs int64 `json:"time_ms"`
	// The time of the log's newest entry as this device first saw to its answers after that, which api's clock gave: what
	// TimeMs is held to where this device's own clock turns out to have been ahead (storage_follow.go's answers row).
	LogTimeMs int64 `json:"log_time_ms,omitempty"`
}

// A copy, nil for none.
func (self *storageStateMovedUp) clone() *storageStateMovedUp {
	if self == nil {
		return nil
	}
	return &storageStateMovedUp{Store: *self.Store.clone(), TimeMs: self.TimeMs, LogTimeMs: self.LogTimeMs}
}
