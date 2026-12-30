//go:build !sidecar_http && !ios_extension

// The end of a move into an enclave that nobody can look at any more (owner decision 1620). The enclave's cloud shuts the
// person out, and they say that the computer is gone. Their word proves nothing: the machine may run on, and a yes that was
// signed for its restart may still open its disk, whose log would then go on beside this one. So it ends the hold on the
// network's log only once no such yes counts any more, and only with the sign-ins that the yes was given to ended:
//
//	opened  the device that moves the storage writes down each start that a yes is signed for, before it is signed, and until
//	        when the last one counts (allow)
//	asked   until then the word is refused with that time, and the stack's record stays, so that it can be given again
//	ended   every such start's client is removed at our servers, which have to have said so. A disk that did open serves
//	        nobody then, and nobody follows its log
//	over    the device that moves the storage judges the time again by its own clock, and that each start it allowed was
//	        ended, and its log goes on
//	proven  an enclave that has proven its restart is told apart by the log: where that is still held here nothing has moved,
//	        and it goes on once that start's client is removed too. Where it went over, the storage was in it
//
// Nothing is lost by it: no folder is copied before the enclave has proven its restart. What a move had closed by then opens
// again by a yes of its own (storage_take_left.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How long a signed yes is taken to count, from when it was allowed. One ends 10 minutes after it is signed
// (enclaveStoreReopenLifetime); the rest is for clocks that differ.
const enclaveOpeningTime = time.Hour

// Our servers didn't say that the enclave's client is gone, so its disk's log could still be followed.
var errEnclaveClientStands = errors.New("storage: our servers haven't ended the enclave's sign-in")

// One start of an enclave that a yes is about to be signed for.
type StorageEnclaveOpening struct {
	StartId    Id    `json:"start_id"`
	NotAfterMs int64 `json:"not_after_ms"`
}

// Gives the hooks for an enclave that is lost: until when it can still open, and ending the move once that has passed.
func init() {
	enclaveStoreOpensUntil = enclavePushOpensUntil
	enclaveStoreLost = enclavePushLost
}

// Until when an enclave that nobody can look at could still open the storage's disk, zero for one that no move goes into.
func enclavePushOpensUntil(ctx context.Context, sidecar *Sidecar, enclaveId Id) (time.Time, error) {
	migration, _, err := sidecar.pushInto(ctx, EnclaveIdTagAtom(enclaveId))
	if err != nil || migration == nil {
		return time.Time{}, err
	}
	return migration.pushedInto().opensUntil(migration.Home.Committed), nil
}

// Ends the move into an enclave that is lost, and notes that its computer is gone.
func enclavePushLost(ctx context.Context, sidecar *Sidecar, enclaveId Id) error {
	tagId := EnclaveIdTagAtom(enclaveId)
	if err := sidecar.losePush(ctx, tagId); err != nil {
		return err
	}
	return sidecar.noteEnclaveGone(tagId)
}

// Writes down that a yes for opening may be signed from now on.
func (self *SidecarMigrationEnclave) allow(opening *StorageEnclaveOpening, now time.Time) {
	self.Allowed = true
	if !slices.Contains(self.OpenIds, opening.StartId) {
		self.OpenIds = append(self.OpenIds, opening.StartId)
	}
	self.OpenUntilMs = max(self.OpenUntilMs, now.Add(enclaveOpeningTime).UnixMilli(), opening.NotAfterMs)
}

// Until when a signed yes may open the enclave's disk, zero for none and for a move that is proven, which has nothing to
// take back.
func (self *SidecarMigrationEnclave) opensUntil(committed bool) time.Time {
	if self == nil || !self.Allowed || self.ProvenId != nil || committed {
		return time.Time{}
	}
	return time.UnixMilli(self.OpenUntilMs)
}

// Each start that a yes was given for, and the one that proved itself, which is one of them as a rule. Each once.
func (self *SidecarMigrationEnclave) startIds() []Id {
	startIds := slices.Clone(self.OpenIds)
	if self.ProvenId != nil && !slices.Contains(startIds, *self.ProvenId) {
		startIds = append(startIds, *self.ProvenId)
	}
	return startIds
}

// Whether nothing of the enclave can count any more, with the sign-ins of the starts endedIds ended.
func (self *SidecarMigrationEnclave) isLost(endedIds []Id, now time.Time) bool {
	stands := slices.ContainsFunc(self.startIds(), func(startId Id) bool { return !slices.Contains(endedIds, startId) })
	return !stands && !now.Before(self.opensUntil(false))
}

// Whether the network's log went over from sequencer to the enclave that migration goes into, whose restart is proven. One
// that has an entry of the enclave's, and was cut off before it was stopped, goes over now, with the rest of them from the
// move's record: its hold can't be taken back (ErrConfigHeldPast).
func (self *Sidecar) pushedLogWentOver(ctx context.Context, sequencer *ConfigSequencer, networkId Id, migration *SidecarMigration) (bool, error) {
	held, err := sequencer.HeldFor(ctx, networkId)
	if err != nil {
		return false, err
	}
	if held == nil || held.MigrationId != migration.MigrationId {
		return true, nil
	}
	provenId := migration.pushedInto().ProvenId
	if provenId == nil {
		return false, nil
	}
	state, err := sequencer.State(ctx, networkId)
	if err != nil || state == nil {
		return false, errors.Join(ErrStorageStoreUnreachable, err)
	}
	var run *ConfigAdoptedRun
	if indexer, named := state.StoreIndexer(); !named || indexer.SidecarId != *provenId {
		tail := migration.pushedInto().Tail
		if tail == nil || equalConfigAdoptionPin(held.Tip, state.Pin()) {
			return false, nil
		}
		if run, err = self.enclaveTailRun(ctx, sequencer, networkId, state, tail); err != nil {
			return false, err
		}
	}
	return true, sequencer.MoveHeld(ctx, networkId, migration.MigrationId, *provenId, run)
}

// Ends the hold for the enclave of tagId by the person's word that it is gone (the file header). Nothing where no move into
// it waits. ErrStorageEnclaveOpens while a signed yes may still open its disk.
func (self *Sidecar) losePush(ctx context.Context, tagId Id) error {
	migration, _, err := self.pushInto(ctx, tagId)
	if err != nil || migration == nil {
		return err
	}
	enclave := migration.pushedInto()
	if self.clock.Now().Before(enclave.opensUntil(migration.Home.Committed)) {
		return ErrStorageEnclaveOpens
	}
	if enclave.ProvenId != nil || migration.Home.Committed {
		// Only the device with the log knows whether that went over: it refuses while it is held there, since no start is said
		// to have ended. Where it went over the enclave has the storage: who goes on with it, and the end of that start's
		// sign-in, are the yes of a page of their own
		if err := self.actOnPush(ctx, tagId, &StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveLost}); !errors.Is(err, ErrStorageEnclaveOpens) {
			return err
		}
	}
	startIds := enclave.startIds()
	if err := self.endSignIns(ctx, startIds, nil); err != nil {
		return err
	}
	// each of them is named, or the log stays held for good (isLost)
	return self.actOnPush(ctx, tagId, &StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveLost, EndedIds: startIds})
}

// Has our servers end the sign-ins of startIds, and take the device that succession names as the one that goes on with the
// storage of one of them, nil for none.
func (self *Sidecar) endSignIns(ctx context.Context, startIds []Id, succession *storageSuccession) error {
	if end := self.storageCopies().endSignIns; end != nil {
		return end(ctx, startIds, succession)
	}
	return self.endEnclaveStarts(ctx, startIds, succession)
}

// Removes the clients of an enclave's starts at our servers, by a removal that this device signs and gives to them alone:
// the network's log knows none of these starts, whose own log admitted them. Nil only once our servers have none of them.
// One that they left unanswered goes again by itself, with no word of succession. Those after the one that succession names go
// only once our servers took that one: where another device has the storage, they stay signed in.
func (self *Sidecar) endEnclaveStarts(ctx context.Context, startIds []Id, succession *storageSuccession) error {
	if len(startIds) == 0 {
		return nil
	}
	act, signed, err := self.signSignInEnds(ctx, startIds)
	if err != nil {
		return err
	}
	removes, err := act.pendingRemoves(signed)
	if err != nil {
		return err
	}
	if len(removes) != len(startIds) {
		return fmt.Errorf("%w: they were not asked", errEnclaveClientStands)
	}
	after := []*sidecarPendingRemove{}
	if succession != nil {
		if i := slices.Index(startIds, succession.HolderId); 0 <= i {
			removes[i].storageTo = &succession.SuccessorId
			removes, after = removes[:i+1], removes[i+1:]
		}
	}
	if err := self.endSignedSignIns(ctx, removes); err != nil {
		return err
	}
	return self.endSignedSignIns(ctx, after)
}

// Keeps the signed removals, posts them once, and answers nil where our servers have none of their devices signed in after it.
func (self *Sidecar) endSignedSignIns(ctx context.Context, removes []*sidecarPendingRemove) error {
	if err := self.keepPendingRemoves(removes); err != nil {
		return err
	}
	if left, err := self.postRemoves(ctx, removes); 0 < left {
		self.retryPendingRemoves()
		return errors.Join(errEnclaveClientStands, err)
	}
	for _, remove := range removes {
		if err := remove.signInEnded(); err != nil {
			return err
		}
	}
	return nil
}

// Signs the removal of each of startIds, in their order, as this device's act. Nothing is kept or sent.
func (self *Sidecar) signSignInEnds(ctx context.Context, startIds []Id) (*sidecarAct, []*sidecarPendingStatement, error) {
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return nil, nil, err
	}
	for _, startId := range startIds {
		if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			SidecarId: startId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		}); err != nil {
			return nil, nil, err
		}
	}
	check, _ := ctx.Value(enclavePresenceKey{}).(SidecarPresenceCheck)
	held, err := act.Hold(ctx, check)
	if err != nil {
		return nil, nil, err
	}
	return act, held.signedStatements, nil
}

// Nil where our servers' answer to remove says that nothing is signed in as its device any more. storageSuccessorError where they
// refused it for the device that went on with the storage before.
func (self *sidecarPendingRemove) signInEnded() error {
	if self.refusal != nil && self.refusal.Code == sidecarRemoveStorageTaken && self.refusal.SuccessorId != nil {
		return &storageSuccessorError{SuccessorId: *self.refusal.SuccessorId}
	}
	// one that they leave to the log that they hold ended nothing yet
	if !self.answered || self.leavesSignedIn() || self.refusal != nil && self.refusal.Code == sidecarRemoveNotLocal {
		return fmt.Errorf("%w: they refused it", errEnclaveClientStands)
	}
	return nil
}
