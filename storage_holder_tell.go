//go:build !sidecar_http && !ios_extension

// Our servers know which device has the network's own storage (owner decision 1661). A full copy that was off while the
// storage moved has a log that names the device from before. Its Owner's yes to a copy in the place of the lost holder
// (storage_take_over.go) would else make a second holder that nothing brings together with the first:
//
//	naming   before the log names another device, our servers have the one that has the storage, so a copy that takes the named
//	         one for the holder is refused too, while the storage hasn't moved yet. Nothing is named while they don't answer
//	over     before the log of the device that had it stops for the new one, our servers have the new one. While they don't
//	         answer, the move waits, and that device goes on with the storage
//	enclave  before what opens an enclave's disk is handed over, our servers have that start, with the enclave's tag, so that a
//	         later start goes on from it. That is also the end of a move into an enclave
//	home     our servers write it themselves as they let go of a storage of theirs (POST /network/config/release)
//	back     a move that is given back, taken back, or whose enclave is gone names the device that goes on with the storage
//	proven   where our servers have another device than the one whose log this device reads as it is written, a move ended
//	         halfway before, and they get that one first. They take none that was signed out, as one that was replaced is
//
// Nobody is signed out by it, and saying the same again changes nothing.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

var (
	// our servers didn't answer, or don't know yet that this device was let in: it is asked again
	errStorageHolderUntold = errors.New("storage: our servers didn't take which device has the storage yet")
	// our servers don't take it from this device, or not for that one
	errStorageHolderRefused = errors.New("storage: our servers refuse this device as the storage's")
)

const (
	storageHolderUntoldWords = "our servers have to know which device has the network's storage before it moves, and they didn't answer. Try again once this device is online"
	// they did answer, and what they miss is another device's word, which goes to them once that device is on
	storageHolderNotLetInWords  = "our servers don't know yet that one of your devices let this device in, so they don't take its word for which device has the storage. Nothing changed: the storage stays where it is. Turn your other devices on and try again in a minute"
	storageHolderElsewhereWords = "%s has the network's storage by now"
)

// Which device has the storage from now on, EnclaveTagId the tag of the enclave whose start it is, and the devices and
// enclaves that it may come from.
type storageHolderTell struct {
	HolderId     Id
	EnclaveTagId *Id
	From         []Id
}

// Our servers have another device than the ones that the storage was to come from.
type storageHolderElsewhereError struct {
	HolderId Id
	refusal  *StorageRefusalError
}

// The refusal's words.
func (self *storageHolderElsewhereError) Error() string { return self.refusal.Error() }

// The refusal with the device's name, and the one without.
func (self *storageHolderElsewhereError) Unwrap() []error {
	return []error{self.refusal, errStorageHolderRefused}
}

// Installs what goes before a removal on a build that moves the storage (storeHolderBefore).
func init() {
	storeHolderBefore = (*Sidecar).storageHolderBefore
}

// Whether this device has servers of ours to tell: none in a test without them.
func (self *Sidecar) tellsStorageHolder() bool {
	return self.sidecarApi != nil || self.storageCopies().tellHolder != nil
}

// Says it once. A *storageHolderElsewhereError where another device has the storage, errStorageHolderUntold where our servers
// are to be asked again, and errStorageHolderRefused for any other refusal.
func (self *Sidecar) tellStorageHolder(ctx context.Context, tell *storageHolderTell) error {
	if !self.tellsStorageHolder() || tell.HolderId == (Id{}) {
		return nil
	}
	err := self.postStorageHolder(ctx, tell)
	if err == nil {
		return nil
	}
	refusal := (*SidecarApiError)(nil)
	switch {
	case errors.Is(err, ErrSidecarSignRefused), errors.Is(err, ErrSidecarSignReadOnly):
		return fmt.Errorf("%w: %w", errStorageHolderRefused, err)
	case !sidecarRemoveAnswered(err), errors.As(err, &refusal) && refusal.Code == SidecarLetInCodeNotLetIn:
		self.log.Infof("[storage]our servers don't have which device has the storage yet: %s", err)
		words := storageHolderUntoldWords
		if refusal != nil && refusal.Code == SidecarLetInCodeNotLetIn {
			words = storageHolderNotLetInWords
		}
		return fmt.Errorf("%w: %w", errStorageHolderUntold, &StorageRefusalError{Code: StorageRefusalRefused, Message: words})
	case refusal.Code == sidecarRemoveStorageTaken && refusal.SuccessorId != nil:
		name := self.storageHolderConfigName(*refusal.SuccessorId)
		if name == "" {
			name = "another device"
		}
		return &storageHolderElsewhereError{HolderId: *refusal.SuccessorId, refusal: &StorageRefusalError{
			Code: StorageRefusalRefused, Message: fmt.Sprintf(storageHolderElsewhereWords, name),
		}}
	}
	self.log.Infof("[storage]our servers refuse which device has the storage: %s", err)
	return fmt.Errorf("%w: %s", errStorageHolderRefused, refusal.Code)
}

// Signs and posts it, with what they judge this device by ahead of it.
func (self *Sidecar) postStorageHolder(ctx context.Context, tell *storageHolderTell) error {
	if post := self.storageCopies().tellHolder; post != nil {
		return post(ctx, tell)
	}
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	signed, err := self.signStorageHolder(identity.NetworkId, &StorageHolderNamed{HolderId: tell.HolderId, EnclaveId: tell.EnclaveTagId})
	if err != nil {
		return err
	}
	self.letInsNow(ctx)
	return self.sidecarApi.StorageHolder(ctx, signed, tell.From)
}

// Before the log names subjectId in the place of the device whose store this one uses: that device is our servers' holder, if
// they have none.
func (self *Sidecar) storageHolderBefore(ctx context.Context, subjectId Id) error {
	inUse, initialized := self.storageJoinInUse()
	identity := self.currentIdentity()
	if !initialized || identity == nil {
		return nil
	}
	holderId := storageMigrateHolder(inUse)
	switch inUse.Mode {
	case StorageModeNetwork:
	case StorageModeIsland:
		if holderId == (Id{}) {
			holderId = identity.SidecarId
		}
	default:
		// our servers', which write who takes it home
		return nil
	}
	if holderId == subjectId {
		return nil
	}
	return self.keepStorageHolder(ctx, holderId)
}

// Has our servers know that holderId has the storage, from any of from, which a move that didn't end may have named. Where they
// have another device it stays that one, and only an answer that is missing is an error.
func (self *Sidecar) keepStorageHolder(ctx context.Context, holderId Id, from ...Id) error {
	if err := self.tellStorageHolder(ctx, &storageHolderTell{HolderId: holderId, From: from}); err != nil && !errors.Is(err, errStorageHolderRefused) {
		return err
	}
	return nil
}

// keepStorageHolder for the device that has the storage as migration is taken back.
func (self *Sidecar) keepCancelledHolder(ctx context.Context, migration *SidecarMigration) error {
	from := []Id{}
	if migration.Destination != nil && migration.Destination.HolderId != nil {
		from = append(from, *migration.Destination.HolderId)
	}
	if migration.Home != nil && migration.Home.Enclave != nil {
		from = append(from, migration.Home.Enclave.TagId)
	}
	return self.keepStorageHolder(ctx, self.storageHolderNow(storageMigrateHolder(migration.Source)), from...)
}

// keepStorageHolder for the device whose move into the enclave of tagId ended, with the storage still there. Nothing where it had
// arrived in the enclave.
func (self *Sidecar) keepPushedHolder(ctx context.Context, tagId Id) error {
	if !self.tellsStorageHolder() {
		return nil
	}
	migration, _, err := self.pushInto(ctx, tagId)
	if err != nil || migration == nil || !migration.pushedInto().Stopped {
		return err
	}
	return self.keepStorageHolder(ctx, storageMigrateHolder(migration.Source), tagId)
}

// Has our servers write tell's device in the place of writerId, whose log stops for it once they have. The caller has read that
// log from writerId, which writes it, so where they have another one still a move didn't end, and they get writerId first.
func (self *Sidecar) passStorageHolder(ctx context.Context, tell *storageHolderTell, writerId Id) error {
	passed := *tell
	passed.From = append(passed.From[:len(passed.From):len(passed.From)], writerId)
	err := self.tellStorageHolder(ctx, &passed)
	elsewhere := (*storageHolderElsewhereError)(nil)
	if !errors.As(err, &elsewhere) {
		return err
	}
	if writerErr := self.tellStorageHolder(ctx, &storageHolderTell{HolderId: writerId, From: []Id{elsewhere.HolderId}}); writerErr != nil {
		if errors.Is(writerErr, errStorageHolderUntold) {
			return writerErr
		}
		// writerId was signed out: the other one replaced it
		return err
	}
	return self.tellStorageHolder(ctx, &passed)
}

// Has our servers write the start startId of enclaveId as the one with the storage, before its disk can open. priorId is the
// start that the disk's log names; in a move into the enclave the storage is still at the device whose log is held for it.
func (self *Sidecar) tellEnclaveStart(ctx context.Context, enclaveId Id, startId Id, priorId Id) error {
	if !self.tellsStorageHolder() {
		return nil
	}
	tagId := EnclaveIdTagAtom(enclaveId)
	tell := &storageHolderTell{HolderId: startId, EnclaveTagId: &tagId, From: []Id{priorId, tagId}}
	migration, _, err := self.pushInto(ctx, tagId)
	if err != nil {
		return err
	}
	self.setStorageOtherHolder(nil)
	if migration != nil && migration.pushedInto().ProvenId == nil && !migration.Home.Committed {
		err = self.passStorageHolder(ctx, tell, storageMigrateHolder(migration.Source))
	} else {
		err = self.tellStorageHolder(ctx, tell)
	}
	if elsewhere := (*storageHolderElsewhereError)(nil); errors.As(err, &elsewhere) && self.noteStorageOtherHolder(ctx, nil, elsewhere.HolderId) {
		// the person is asked about it, and this start goes on after their word (storage_holder_other.go)
		return fmt.Errorf("%w: %w", errStorageHolderRefused, errStorageOtherHolder)
	}
	return err
}
