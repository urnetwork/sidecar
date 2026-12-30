//go:build !ios_extension

// When the store a device's clients use changes (STORAGE-814 T43; D-EVS-80, D-TEAM-37; §11.13.1's join and move rows,
// §7.9's handoff row). Current is where the network's content belongs, which the tier and the store's signed
// designation give (StorageMode); InUse is the store this device's clients use (sidecar_store_handle.go). InUse moves
// from one store to another only:
//
//	join      CompleteStoreJoin, once the device's admission to the network store and the store's signed designation
//	          verified and the person compared the safety number over the store's Genesis (storage-network-store's
//	          join): InUse becomes the network store Current names, dialed under that Genesis. Until then the device
//	          keeps using its island. An island joins the hosted store's log the same way (completeHostedStoreJoin)
//	move      CompleteStoreMove, at the end of a move this device runs (BeginStoreMove): InUse becomes Current. While
//	          the move is open nothing else moves InUse
//	moved     FollowStoreMoved, where the store in use answered 409 MOVED (evs, naming the destination's mode) or 409
//	          local_store_moved (the log, naming the destination's holder): InUse becomes Current only where Current
//	          is another store than the one in use and agrees with every part the answer names. The answer is a
//	          claim of the store that gave it, so it chooses nothing: a device follows it only to the store its tier
//	          or the store's designation names, and an answer naming any other store is refused
//	          (ErrStorageMoveUnnamed). A listing of evs/store is a hint that never sets Current (§11.13.1's join
//	          row), so a holder a listing alone claims is never followed
//
// A re-read of Current alone (RefreshCurrentStore, which every CurrentStore runs) moves InUse between no two stores.
// What it may change is storageRefreshMoves': the first read; the first known mode, where InUse was taken as hosted
// for want of an answer; and a new name, mode or Genesis of the holder already in use, which is that device's store
// still. So a designation, an upgrade, a downgrade or a lapse changes Current at once and InUse only at its join or
// its move's end, and a device keeps using the store its content is in (D-EVS-80's "keep using their local stores").
//
// After a removal to one device the other devices hold islands again (§7.9's handoff row): the old holder's
// local_store_moved names the device that took the store, which is not the island Current names for them, so
// FollowStoreMoved refuses it and their switch is the removal's own completion (storage-moves).
//
// storage.state keeps the last selected InUse separately from the network's latest mode and holder.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A join or a moved answer that names no store this device may switch to: Current, which the tier and the
	// store's signed designation give, is still the store in use, or is another store than the one named.
	ErrStorageMoveUnnamed = errors.New("storage: neither the tier nor the designation names that store")
	// A move this device runs is open (BeginStoreMove): InUse moves at its completion, not before.
	ErrStorageMoveOpen = errors.New("storage: a move this device runs is open")
)

// Why the tracker is asked to move InUse.
type storageSwitchReason int

const (
	// Current was read again: InUse moves only where storageRefreshMoves lets a refresh move it.
	storageSwitchRefresh storageSwitchReason = iota
	// A join verified, or a moved answer named Current: InUse becomes Current unless a move this device runs is open.
	storageSwitchNamed
	// The move this device runs ended: InUse becomes Current.
	storageSwitchComplete
	// The follower read the Genesis of the store in use from its log (SetCurrentStoreGenesis): a refresh, whose
	// Genesis is Current's only where Current names the store in use, and else the store in use's alone.
	storageSwitchGenesis
)

// Whether InUse may become current for reason: moving is whether a move this device runs is open, and provisional
// whether InUse was taken while the mode was not known.
func storageSwitchAllowed(inUse StorageStoreRef, current StorageStoreRef, reason storageSwitchReason, moving bool, provisional bool) bool {
	switch reason {
	case storageSwitchComplete:
		return true
	case storageSwitchNamed:
		return !moving
	default:
		return !moving && storageRefreshMoves(inUse, current, provisional)
	}
}

// Tells the revocation check where the network's log is: with the store this device's clients use, as the tracker holds it
// or the record kept it from before a restart. Nothing is refreshed, since the check runs while the generation ends.
func init() {
	sidecarLogHeldLocally = func(sidecar *Sidecar) bool {
		tracker := sidecar.storeTracker()
		tracker.stateLock.Lock()
		inUse, known := tracker.inUse, tracker.initialized && !tracker.provisional
		tracker.stateLock.Unlock()
		if !known {
			record, err := sidecar.storageStateRecord()
			if err != nil || record.StoreInUse == nil {
				return false
			}
			inUse = StorageStoreRef{Mode: record.StoreInUse.Mode}
		}
		return !storageRefHosted(inUse)
	}
}

// Whether ref is the hosted store, which a mode not read yet reads as too.
func storageRefHosted(ref StorageStoreRef) bool {
	return ref.Mode == StorageModeHosted || ref.Mode == ""
}

// What a re-read of Current alone may change of InUse (the file header): never the store, but for an InUse that was
// no statement of where the content is.
func storageRefreshMoves(inUse StorageStoreRef, current StorageStoreRef, provisional bool) bool {
	if provisional {
		// hosted for want of an answer: the first known mode is the device's first read of it
		return true
	}
	if storageRefHosted(inUse) || storageRefHosted(current) {
		// hosted is one store; between it and a local store lies an upgrade's or a downgrade's migration
		return storageRefHosted(inUse) && storageRefHosted(current)
	}
	if inUse.HolderId == nil {
		// no holder was known: the device had no identity yet, and so had used no store
		return true
	}
	// the holder in use under a new name, mode or Genesis
	return current.HolderId != nil && *current.HolderId == *inUse.HolderId
}

// Whether two refs name one store, whatever its name or the Genesis the device has read of it: hosted, or the same
// holder's.
func storageSameStore(left StorageStoreRef, right StorageStoreRef) bool {
	if storageRefHosted(left) || storageRefHosted(right) {
		return storageRefHosted(left) && storageRefHosted(right)
	}
	return left.HolderId != nil && right.HolderId != nil && *left.HolderId == *right.HolderId
}

// What a moved answer claims of where the store went (the file header's moved row). A claim names a mode, a holder
// or both, and one that names neither is followed nowhere.
type StorageMoveClaim struct {
	// The destination's mode, "" where the answer names none. evs's 409 MOVED names it (moved_to).
	Mode StorageMode
	// The destination's holder, nil where the answer is of a kind that names none. The log's 409 local_store_moved
	// names it, with the zero id where its destination is no device: the hosted store, which api holds.
	HolderId *Id
}

// The store mode evs names by mode, "" for one it does not know.
func storageModeOfEvs(mode protocol.EvsStoreMode) StorageMode {
	switch mode {
	case protocol.EvsStoreMode_EVS_STORE_HOSTED:
		return StorageModeHosted
	case protocol.EvsStoreMode_EVS_STORE_NETWORK:
		return StorageModeNetwork
	case protocol.EvsStoreMode_EVS_STORE_ISLAND:
		return StorageModeIsland
	}
	return ""
}

// The claim err carries, where err is evs's 409 MOVED or the log's 409 local_store_moved, from the evs client or the
// log's client (*EvsError, *StorageLogMovedError); false for any other error.
func StorageMoveClaimOf(err error) (StorageMoveClaim, bool) {
	if evsError, ok := EvsErrorOf(err); ok && evsError.Status == http.StatusConflict &&
		evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED {
		return StorageMoveClaim{Mode: storageModeOfEvs(evsError.MovedTo)}, true
	}
	var moved *StorageLogMovedError
	if errors.As(err, &moved) {
		holderId := moved.Holder
		return StorageMoveClaim{HolderId: &holderId}, true
	}
	return StorageMoveClaim{}, false
}

// Whether the answer says that the storage went to our servers, or to a device, and whether it says either.
func (self StorageMoveClaim) hosted() (hosted bool, named bool) {
	switch {
	case self.Mode != "":
		return self.Mode == StorageModeHosted, true
	case self.HolderId != nil:
		// the zero id stands for the hosted store, which has no holder
		return *self.HolderId == Id{}, true
	}
	return false, false
}

// Follows a moved answer of the store in use (the file header's moved row): re-reads Current, and makes it InUse
// where it is another store than the one in use and agrees with claim, telling the listeners. The answer is InUse
// after the call. ErrStorageMoveUnnamed where neither the tier nor the designation names such a store yet, which the
// caller may ask again once it has read the limits or the log: the limits are asked for again where they say otherwise.
// ErrStorageMoveOpen while a move this device runs is open.
func (self *Sidecar) FollowStoreMoved(claim StorageMoveClaim) (StorageStoreRef, error) {
	return self.followStoreMoved(nil, claim)
}

// Checks the selection that received the refusal and the current authority under the same notification lock.
func (self *Sidecar) followStoreMoved(sourceSelection *uint64, claim StorageMoveClaim) (StorageStoreRef, error) {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	known := self.storageModeKnown()
	current := self.currentStoreRef()
	var inUse StorageStoreRef
	if sourceSelection == nil {
		var err error
		inUse, _, err = tracker.moveWithNotifyLock(&current, nil, storageSwitchRefresh, known)
		if err != nil {
			return inUse, err
		}
		current = self.currentStoreRef()
	} else {
		var active bool
		inUse, active = tracker.activeSelection(*sourceSelection, false)
		if !active {
			return inUse, fmt.Errorf("%w: the response came from an earlier store selection", ErrStorageMoveUnnamed)
		}
	}
	if hosted, named := claim.hosted(); named && known && hosted != storageRefHosted(current) {
		self.followStorageLimits(hosted)
	}
	if !known || storageSameStore(inUse, current) {
		return inUse, fmt.Errorf("%w: the store in use is the one they name", ErrStorageMoveUnnamed)
	}
	if claim.Mode == "" && claim.HolderId == nil {
		return inUse, fmt.Errorf("%w: the answer names no store", ErrStorageMoveUnnamed)
	}
	currentMode := current.Mode
	if currentMode == "" {
		currentMode = StorageModeHosted
	}
	if claim.Mode != "" && claim.Mode != currentMode {
		return inUse, fmt.Errorf("%w: the answer names a %s store", ErrStorageMoveUnnamed, claim.Mode)
	}
	if claim.HolderId != nil {
		// the hosted store has no holder, which the zero id stands for where the log's answer names none: an answer
		// naming a device follows to no hosted store, and one naming none to no device's
		named := *claim.HolderId
		if storageRefHosted(current) {
			if named != (Id{}) {
				return inUse, fmt.Errorf("%w: the answer names a holder, the tier the hosted store", ErrStorageMoveUnnamed)
			}
		} else if current.HolderId == nil || *current.HolderId != named {
			return inUse, fmt.Errorf("%w: the answer names another holder", ErrStorageMoveUnnamed)
		}
	}
	var genesis []byte
	if sourceSelection != nil {
		// The new store must get its own Genesis. A remote whole move can carry it forward only when the
		// source's verified log names the new holder as the store indexer.
		genesis = []byte{}
		if current.Mode == StorageModeNetwork {
			genesis = self.verifiedMovedStoreGenesis(inUse, current)
			if genesis == nil {
				return inUse, fmt.Errorf("%w: the named network store has no verified continuation", ErrStorageMoveUnnamed)
			}
		}
	}
	inUse, atCurrent, err := tracker.moveWithNotifyLock(&current, genesis, storageSwitchNamed, known)
	if err != nil {
		return inUse, err
	}
	if !atCurrent {
		return inUse, ErrStorageMoveOpen
	}
	return inUse, nil
}

// The verified active store lineage, where its signed designation names the destination's holder.
func (self *Sidecar) verifiedMovedStoreGenesis(source StorageStoreRef, destination StorageStoreRef) []byte {
	if len(source.GenesisSha256) != sha256.Size || destination.HolderId == nil {
		return nil
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return nil
	}
	state := follower.VerifiedState()
	if state == nil || !bytes.Equal(source.GenesisSha256, state.genesisChain[:]) {
		return nil
	}
	indexer, ok := state.StoreIndexer()
	if !ok || indexer.SidecarId != *destination.HolderId {
		return nil
	}
	return source.GenesisSha256
}

// Completes a verified migration to the mode, holder and Genesis in its durable handoff. The tier or designation
// must still name that destination, but for a store that moved down whole into this device (StoreArriving). A failed check or durable write leaves the current selection in use.
func (self *Sidecar) CompleteStoreMoveTo(expected StorageStoreRef) (StorageStoreRef, error) {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	known := self.storageModeKnown()
	current := self.currentStoreRef()
	target := storageStateStoreRef(expected)
	if record, err := self.storageStateRecord(); err == nil && record.StoreMoveOpen && record.StoreArriving != nil &&
		storageSameStore(StorageStoreRef(*record.StoreArriving), expected) {
		// the store arrived here whole, its hosted copies freed, whatever the tier names since
		current, known = StorageStoreRef(*record.StoreArriving).clone(), true
	}
	if !known || !target.valid() || len(expected.GenesisSha256) != sha256.Size || current.Mode != expected.Mode ||
		!storageSameStore(current, expected) {
		if hosted := storageRefHosted(expected); known && target.valid() && hosted != storageRefHosted(current) {
			// the tier names the store that the storage left, or api says so no more
			self.followStorageLimits(hosted)
		}
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		return tracker.inUse.clone(), fmt.Errorf("%w: the migration destination no longer agrees with Current", ErrStorageMoveUnnamed)
	}
	inUse, _, err := tracker.moveWithNotifyLock(&current, expected.GenesisSha256, storageSwitchComplete, known)
	return inUse, err
}

// A join verified (the file header's join row): InUse becomes the network store Current names, dialed under
// genesisSha256, the SHA-256 of the store's Signed Genesis that the join held the listing's store_genesis and the
// safety number to. The answer is InUse after the call. ErrStorageMoveUnnamed where no network store is designated,
// or the digest is not one; ErrStorageMoveOpen while a move this device runs is open.
func (self *Sidecar) CompleteStoreJoin(genesisSha256 []byte) (StorageStoreRef, error) {
	return self.completeStoreJoin(genesisSha256, nil)
}

// Completes a verified join only if holderId still names the designated holder. A nil holderId uses Current.
func (self *Sidecar) completeStoreJoin(genesisSha256 []byte, holderId *Id) (StorageStoreRef, error) {
	return self.completeJoin(genesisSha256, "the designated network store", func(current StorageStoreRef) bool {
		return current.Mode == StorageModeNetwork && current.HolderId != nil && (holderId == nil || *holderId == *current.HolderId)
	})
}

// An island's join to the hosted store's log verified (storage_join_hosted.go): InUse becomes the hosted store under
// genesisSha256 only while the tier still names it.
func (self *Sidecar) completeHostedStoreJoin(genesisSha256 []byte) (StorageStoreRef, error) {
	return self.completeJoin(genesisSha256, "the hosted store", storageRefHosted)
}

// Moves InUse to Current under genesisSha256 where named holds of it; store says in words what a join needs.
func (self *Sidecar) completeJoin(genesisSha256 []byte, store string, named func(current StorageStoreRef) bool) (StorageStoreRef, error) {
	tracker := self.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()

	known := self.storageModeKnown()
	current := self.currentStoreRef()
	if len(genesisSha256) != sha256.Size || !known || !named(current) {
		inUse, _, err := tracker.moveWithNotifyLock(&current, nil, storageSwitchRefresh, known)
		if err != nil {
			return inUse, err
		}
		return inUse, fmt.Errorf("%w: a join needs %s and its Genesis", ErrStorageMoveUnnamed, store)
	}
	inUse, atCurrent, err := tracker.moveWithNotifyLock(&current, genesisSha256, storageSwitchNamed, known)
	if err != nil {
		return inUse, err
	}
	if !atCurrent {
		return inUse, ErrStorageMoveOpen
	}
	return inUse, nil
}
