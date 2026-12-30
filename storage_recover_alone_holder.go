//go:build !sidecar_http && !ios_extension

// A restored store is the network's only one (storage_recover_alone_act.go). The export of a storage that came home, or
// went from one of the person's devices to another, names in its log the device that had it, and that one may come back:
//
//	online      the restore looks whether another device serves this network's log now, before it writes anything and again
//	            before it ends. Where one does, the storage isn't lost, and has all that came after the export: this device is
//	            to be let in there instead. It doesn't matter whether the export knows that device, since the storage may have
//	            moved on after it. A person who doesn't have it any more signs it out at our servers first, from any sign-in
//	            of theirs. A list that doesn't read stops the end and not the beginning, whose store is locked
//	signed out  where the log names a holder, or named one that was removed since, the end first has our servers end the
//	            sign-in of each device that the export brought, any of which may have had a copy: the holder's first, with this
//	            device as the one that goes on. Where another has the storage by now, one that the export knows as well as one
//	            that it doesn't, nobody is signed out and the person is asked about it (storage_holder_other.go), but for one
//	            whose clients are gone: the storage there is newer than the export. Nothing is removed before they say
//	            so, and the store stays locked until the last one is. A device that came by ur login can end nobody's sign-in,
//	            and hears of the device that has the storage by now all the same: there the person does it with their own, and
//	            our servers say that the clients of that device are gone
//	back        signed out, the old holder reaches nobody. This device never follows its log, which ends before its own
//	            (storageJoinList)
//
// Our servers' old copy of the log is no third one: they stopped it as the storage went home, and take it on again only from
// a log that holds its last entry.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
)

var (
	// Another device serves the network's storage now.
	ErrStorageRecoverElsewhere = errors.New("storage: another device has the network's storage online")
	// Our servers haven't said that the devices of the export are signed out, or which devices are online.
	ErrStorageRecoverSignedIn = errors.New("storage: the export's devices are not known to be signed out")
)

// ErrStorageRecoverElsewhere while another device serves the log that began with genesisSha256 and its clients stand at our
// servers. Any other error is no answer.
func (self *Sidecar) checkStorageAloneOnline(ctx context.Context, networkId Id, genesisSha256 []byte) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	_, device := self.storageJoinSettings()
	ctx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	listing, release, err := self.storageJoinListedApart(ctx, networkId, identity.SidecarId)
	if err != nil {
		return err
	}
	defer release()
	for holderId, listed := range listing.entries {
		if !bytes.Equal(listed.genesis[:], genesisSha256) {
			continue
		}
		if gone, err := self.sidecarClientsGone(ctx, holderId); err == nil && gone {
			// its registration only hasn't run out yet
			continue
		}
		return ErrStorageRecoverElsewhere
	}
	return nil
}

// Makes sure that nobody else can serve the log that state, the restored one's, goes on from, before anybody is removed from
// it: the file header's online and signed out rows.
func (self *Sidecar) endStorageAloneHolder(ctx context.Context, state *ConfigState, identity *SidecarIdentity, check SidecarPresenceCheck) error {
	// a program with no sockets lists no store, and reaches none
	if self.socketComponent() != nil || self.storageJoinListSet() {
		if err := self.checkStorageAloneOnline(ctx, identity.NetworkId, state.GenesisSha256()); errors.Is(err, ErrStorageRecoverElsewhere) {
			return err
		} else if err != nil {
			return fmt.Errorf("%w: %w", ErrStorageRecoverSignedIn, err)
		}
	}
	holder, named := state.lastStoreIndexer()
	if !named || holder.SidecarId == identity.SidecarId {
		return nil
	}
	// the holder first, with this device as the one that goes on: where another did before, the others stay signed in, and it
	// may be one of them
	holderId := storageHolderSignIns(state, holder.SidecarId)[0]
	signInIds := []Id{holderId}
	for _, otherId := range state.SidecarIds() {
		// one whose admission is over counts too, since our servers don't go by that
		if otherId != identity.SidecarId && otherId != holderId && state.SidecarRow(otherId).GetRevokedAt() == 0 {
			signInIds = append(signInIds, otherId)
		}
	}
	self.setStorageOtherHolder(nil)
	ctx = context.WithValue(ctx, enclavePresenceKey{}, check)
	succession := &storageSuccession{HolderId: holderId, SuccessorId: identity.SidecarId}
	err := self.endSignIns(ctx, signInIds, succession)
	for taken, count := (*storageSuccessorError)(nil), 0; errors.As(err, &taken); count += 1 {
		if out, outErr := self.storageAloneSignedOut(ctx, taken.SuccessorId); outErr != nil || !out || count == storageOtherHolderEndCount {
			if taken.SuccessorId == identity.SidecarId {
				return ErrStorageRecoverElsewhere
			}
			// also one that the export names: this device's list of devices ends none before the restore does
			self.askStorageOtherHolder(ctx, taken.SuccessorId)
			return ErrStorageRecoverOtherHolder
		}
		// the person removed it at ur.io, as they were told: its removal is still to be signed
		if endErr := self.endSignIns(ctx, []Id{taken.SuccessorId}, nil); errors.Is(endErr, errEnclaveClientStands) {
			return fmt.Errorf("%w: %w", ErrStorageRecoverSignedIn, endErr)
		} else if endErr != nil {
			return endErr
		}
		err = self.endSignIns(ctx, signInIds, succession)
	}
	if !errors.Is(err, errEnclaveClientStands) {
		return err
	}
	for _, otherId := range signInIds {
		if out, outErr := self.storageAloneSignedOut(ctx, otherId); outErr != nil || !out {
			return fmt.Errorf("%w: %w", ErrStorageRecoverSignedIn, errors.Join(err, outErr))
		}
	}
	return nil
}

// Whether our servers say that nothing is signed in as sidecarId: its clients are gone, or they know no such device.
func (self *Sidecar) storageAloneSignedOut(ctx context.Context, sidecarId Id) (bool, error) {
	if self.sidecarApi == nil {
		return false, errors.New("no api to ask")
	}
	record, err := self.sidecarApi.GetIdentity(ctx, sidecarId, 0)
	var refusal *SidecarApiError
	if errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return record.ClientsGone, nil
}
