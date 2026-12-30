//go:build !sidecar_http && !ios_extension

// Our servers have a device as the one with the network's storage that this device's log doesn't name, and refuse by it
// (storage_holder_tell.go; owner decision 1661): the storage moved there after the log, the copy or the export here was read. A
// restore asks about one that its export knows too (storage_recover_alone_holder.go).
// Where that device is lost too, nobody could end it, since a removal in the list of devices goes by the log.
//
//	told   the refusal keeps the device as our servers name it, by its own name, or its id, and since when it is in the network.
//	       The storage's state has it on every page, until the next try or until it is ended
//	word   the person says of that very device that it is lost too (StorageCopiesActHolderLost). This device signs its removal by
//	       that id, with the presence that a removal asks for, and our servers sign it out for good. No other id is taken, an
//	       agent never says it, and nothing does so by itself
//	again  then the same call goes again. What was saved only on that device stays there
//	gone   a restore asks nothing more where that device's clients are gone at our servers: the person was told to remove it at
//	       ur.io, and did. Our servers themselves never take a device without clients for a lost one, since those of a device
//	       that rests for 30 days are gone too
//
// The other way round, a device that our servers were told of and that is removed before it had the storage leaves them with
// nobody. Whoever signed its removal names the device whose storage it uses then.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// How long a refusal waits to hear the name of the device that it is by.
const storageOtherHolderReadTimeout = 10 * time.Second

// How many devices in a row a restore ends that the person removed at ur.io before.
const storageOtherHolderEndCount = 8

var (
	// Our servers have another device as the storage's holder, which this device's log doesn't name.
	errStorageOtherHolder = &StorageRefusalError{Code: StorageRefusalOtherHolder, Message: "our servers know another device as the one with your network's storage, and this device doesn't know it, so nothing changed"}
	// ErrStorageRecoverElsewhere, by a device that the restored log doesn't name.
	ErrStorageRecoverOtherHolder = fmt.Errorf("%w: a device that the export doesn't name for it", ErrStorageRecoverElsewhere)

	errStorageOtherHolderChanged = &StorageRefusalError{Code: StorageRefusalRefused, Message: "our servers know another device as the one with your network's storage by now, so nothing changed: try again"}
)

// The device that our servers refused by.
type storageOtherHolder struct {
	HolderId Id
	// as the device named itself, "" for one without a name, and since when it is in the network, 0 where that isn't known
	Name    string
	SinceMs int64
}

// The refusal by such a device.
type storageOtherHolderError struct {
	HolderId Id
}

// The refusal's words, with no name.
func (self *storageOtherHolderError) Error() string { return errStorageOtherHolder.Message }

// The refusal, and that another device goes on with the storage.
func (self *storageOtherHolderError) Unwrap() []error {
	return []error{errStorageOtherHolder, errStorageTakenAlready}
}

// Installs what follows a removal on a build that moves the storage (storeHolderAfterRemoval).
func init() {
	storeHolderAfterRemoval = (*Sidecar).keepHolderAfterRemoval
}

// Keeps holderId for the person's word where state doesn't name it as a standing device, nil for the log that this device
// reads. Whether it does: the person removes any other in the list of devices.
func (self *Sidecar) noteStorageOtherHolder(ctx context.Context, state *ConfigState, holderId Id) bool {
	if identity := self.currentIdentity(); identity == nil || identity.SidecarId == holderId {
		return false
	}
	if state == nil {
		var err error
		if state, err = self.verifiedConfigState(); err != nil {
			return false
		}
	}
	if row := state.SidecarRow(holderId); row != nil && row.GetRevokedAt() == 0 {
		return false
	}
	self.askStorageOtherHolder(ctx, holderId)
	return true
}

// Keeps holderId for the person's word, by the name that our servers know.
func (self *Sidecar) askStorageOtherHolder(ctx context.Context, holderId Id) {
	other := &storageOtherHolder{HolderId: holderId}
	if self.sidecarApi != nil {
		readCtx, cancel := context.WithTimeout(ctx, storageOtherHolderReadTimeout)
		defer cancel()
		if record, err := self.sidecarApi.GetIdentity(readCtx, holderId, 0); err != nil {
			self.log.Infof("[storage]the name of the device that our servers have as the storage's did not read: %s", err)
		} else {
			other.Name = sidecarClaimText(record.DeviceName, sidecarAdmissionNameCharacterCount)
			for _, signed := range append(slices.Clone(record.Bindings), record.Binding) {
				if binding, err := VerifySidecarIdentityBinding(signed); err == nil && binding.SidecarId == holderId &&
					(other.SinceMs == 0 || binding.IssuedAt.UnixMilli() < other.SinceMs) {
					other.SinceMs = binding.IssuedAt.UnixMilli()
				}
			}
		}
	}
	self.setStorageOtherHolder(other)
}

// Our servers didn't end this device's sign-in after the person's yes. Names it, since it has the newer storage, and says where
// the person removes it with their own sign-in.
func (self *storageOtherHolder) standsError() error {
	name := self.Name
	if name == "" {
		name = fmt.Sprintf("a device without a name (%s)", self.HolderId.String()[:8])
	}
	return errors.Join(&StorageRefusalError{
		Code: StorageRefusalOtherHolderStands,
		Message: "our servers didn't let this device sign out " + name + ", which has your newer storage, so nothing changed. " +
			"Remove it from your devices at ur.io, then do the same again here",
	}, ErrStorageRecoverSignedIn)
}

// Has every page show other, nil for none.
func (self *Sidecar) setStorageOtherHolder(other *storageOtherHolder) {
	copies := self.storageCopies()
	changed := func() bool {
		copies.stateLock.Lock()
		defer copies.stateLock.Unlock()
		changed := (copies.otherHolder == nil) != (other == nil) || other != nil && *copies.otherHolder != *other
		copies.otherHolder = other
		return changed
	}()
	if changed {
		self.StorageChanged()
	}
}

// The device that is kept for the person's word, nil for none.
func (self *Sidecar) storageOtherHolderKept() *storageOtherHolder {
	copies := self.storageCopies()
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	return copies.otherHolder
}

// The person's word that the device which our servers refused by is lost too: signs it out for good. Nothing for any other id. The
// caller sends what was refused again.
func (self *Sidecar) endStorageOtherHolder(ctx context.Context, holderId Id, check SidecarPresenceCheck) error {
	other, identity := self.storageOtherHolderKept(), self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	if other == nil || other.HolderId != holderId || holderId == identity.SidecarId {
		return errStorageOtherHolderChanged
	}
	// for a restore's own store our servers judge the signer alone, as they do of every removal
	if inUse, network := self.storageCopiesOf(); network {
		state, err := self.verifiedConfigState()
		if err != nil {
			return err
		}
		if !storageJoinStateOf(state, inUse) || !state.OwnersConsentedDevice(identity.SidecarId, self.clock.Now()) {
			return errStorageCopiesOwner
		}
	}
	err := self.endSignIns(context.WithValue(ctx, enclavePresenceKey{}, check), []Id{holderId}, nil)
	if errors.Is(err, errEnclaveClientStands) {
		self.log.Infof("[storage]the device that our servers have as the storage's was not signed out: %s", err)
		return other.standsError()
	}
	if err != nil {
		return err
	}
	self.setStorageOtherHolder(nil)
	return nil
}

// Has our servers know that the device whose storage this one uses has it, once they took the removal of removedId, which this
// device signed. Nothing where the log never named removedId for the storage, so that they heard nothing of it.
func (self *Sidecar) keepHolderAfterRemoval(ctx context.Context, removedId Id) {
	if !self.tellsStorageHolder() {
		return
	}
	state, err := self.verifiedConfigState()
	if err != nil || !state.storeWasNamed(removedId) {
		return
	}
	inUse, initialized := self.storageJoinInUse()
	identity := self.currentIdentity()
	if !initialized || identity == nil {
		return
	}
	holderId := storageMigrateHolder(inUse)
	switch {
	case inUse.Mode == StorageModeIsland && holderId == (Id{}):
		holderId = identity.SidecarId
	case inUse.Mode != StorageModeIsland && inUse.Mode != StorageModeNetwork:
		return
	}
	if holderId == removedId || holderId == (Id{}) {
		return
	}
	if err := self.keepStorageHolder(ctx, holderId); err != nil {
		self.storageCopies().holderRetry.start(self, self.settings.pendingRemoveRetryInterval(), func(ctx context.Context) (bool, error) {
			err := self.keepStorageHolder(ctx, holderId)
			return err != nil, err
		})
	}
}
