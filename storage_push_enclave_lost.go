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

func init() {
	enclaveStoreOpensUntil = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (time.Time, error) {
		migration, _, err := sidecar.pushInto(ctx, EnclaveIdTagAtom(enclaveId))
		if err != nil || migration == nil {
			return time.Time{}, err
		}
		return migration.pushedInto().opensUntil(migration.Home.Committed), nil
	}
	enclaveStoreLost = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error {
		tagId := EnclaveIdTagAtom(enclaveId)
		if err := sidecar.losePush(ctx, tagId); err != nil {
			return err
		}
		return sidecar.noteEnclaveGone(tagId)
	}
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

// Whether nothing of the enclave can count any more, with the sign-ins of the starts endedIds ended.
func (self *SidecarMigrationEnclave) isLost(endedIds []Id, now time.Time) bool {
	stands := slices.ContainsFunc(self.OpenIds, func(startId Id) bool { return !slices.Contains(endedIds, startId) }) ||
		self.ProvenId != nil && !slices.Contains(endedIds, *self.ProvenId)
	return !stands && !now.Before(self.opensUntil(false))
}

// Ends the hold for the enclave of tagId by the person's word that it is gone (the file header). Nothing where no move into
// it waits. ErrStorageEnclaveOpens while a signed yes may still open its disk.
func (self *Sidecar) losePush(ctx context.Context, tagId Id) error {
	migration, _, err := self.pushInto(ctx, tagId)
	if err != nil || migration == nil {
		return err
	}
	enclave, endedIds := migration.pushedInto(), []Id{}
	if until := enclave.opensUntil(migration.Home.Committed); !until.IsZero() {
		if self.clock.Now().Before(until) {
			return ErrStorageEnclaveOpens
		}
		if err := self.endEnclaveStarts(ctx, enclave.OpenIds); err != nil {
			return err
		}
		endedIds = enclave.OpenIds
	} else if enclave.ProvenId != nil {
		sequencer, networkId, err := self.pushedLog()
		if err != nil {
			return err
		}
		held, err := sequencer.HeldFor(ctx, networkId)
		if err != nil {
			return err
		}
		if held == nil || held.MigrationId != migration.MigrationId {
			// it has the storage: who goes on with it, and that start's end, are the yes of a page of their own
			return nil
		}
		// the start that proved itself was given a yes before, as a rule
		startIds := slices.Clone(enclave.OpenIds)
		if !slices.Contains(startIds, *enclave.ProvenId) {
			startIds = append(startIds, *enclave.ProvenId)
		}
		if err := self.endEnclaveStarts(ctx, startIds); err != nil {
			return err
		}
		endedIds = startIds
	}
	return self.actOnPush(ctx, tagId, &StorageMigrateDriverRequest{Method: StorageMigrateDriverEnclaveLost, EndedIds: endedIds})
}

// Removes the clients of an enclave's starts at our servers, by a removal that this device signs and gives to them alone:
// the network's log knows none of these starts, whose own log admitted them. Nil only once our servers have none of them.
// One that they left unanswered goes again by itself.
func (self *Sidecar) endEnclaveStarts(ctx context.Context, startIds []Id) error {
	if len(startIds) == 0 {
		return nil
	}
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	for _, startId := range startIds {
		if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			SidecarId: startId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		}); err != nil {
			return err
		}
	}
	check, _ := ctx.Value(enclavePresenceKey{}).(SidecarPresenceCheck)
	held, err := act.Hold(ctx, check)
	if err != nil {
		return err
	}
	removes, err := act.keepRemovesAtApi(held.signedStatements)
	if err != nil {
		return err
	}
	if len(removes) != len(startIds) {
		return fmt.Errorf("%w: they were not asked", errEnclaveClientStands)
	}
	if left, err := self.postRemoves(ctx, removes); 0 < left {
		self.retryPendingRemoves()
		return errors.Join(errEnclaveClientStands, err)
	}
	for _, remove := range removes {
		if !remove.answered || remove.leavesSignedIn() {
			return fmt.Errorf("%w: they refused it", errEnclaveClientStands)
		}
	}
	return nil
}
