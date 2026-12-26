//go:build !ios_extension && !sidecar_http && !js

// A removal that keeps the removed device's notes and settings, where the person says so (models_member_carry.go). They
// are read while the device stands, when the person is asked; what they were shown is what is kept, and it is written
// once this device's state holds the removal (identity_revoke_answer.go). Neither holds the removal up. A device removed
// as compromised leaves nothing behind.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// The member's files a removal would leave changed, nil for one it doesn't.
type deviceRevokeFiles struct {
	memory *memberFileCarry
	config *memberFileCarry
}

// Reads what a removed device wrote of memory and settings in the member's config.
func (self *Sidecar) revokeFiles(ctx context.Context, deviceId Id) (*deviceRevokeFiles, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	files := &deviceRevokeFiles{}
	place, missing, err := store.place()
	if err != nil || missing != nil {
		return files, err
	}
	if files.memory, err = store.readCarry(ctx, place, harnessMemoryPath, deviceId); err != nil {
		return nil, err
	}
	if files.config, err = store.readCarry(ctx, place, MemberHarnessConfigPath, deviceId); err != nil {
		return nil, err
	}
	return files, nil
}

// What the person is asked to keep before planId's removal, nil where there is nothing to ask. The files as they are now
// are those RevokeDeviceKeeping keeps.
func (self *Sidecar) DeviceRevokeKeep(ctx context.Context, planId Id) (*DeviceRevokeKeep, error) {
	preview := self.revokePreview(planId)
	if preview == nil {
		return nil, &DeviceRevokeError{Code: DeviceRevokeCodeStale}
	}
	if preview.plan.Reason == DeviceRevokeCompromise {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, self.vaultReadTimeout())
	defer cancel()
	files, err := self.revokeFiles(ctx, preview.plan.SidecarId)
	if err != nil || files.memory == nil && files.config == nil {
		self.showRevokeFiles(preview, nil)
		return nil, err
	}
	self.showRevokeFiles(preview, files)
	keep := &DeviceRevokeKeep{}
	if files.memory != nil {
		keep.MemoryMillis = files.memory.read.TimeMillis
	}
	if files.config != nil {
		keep.ConfigMillis = files.config.read.TimeMillis
	}
	return keep, nil
}

// What DeviceRevokeKeep last showed the person of the plan's device, nil for nothing.
func (self *Sidecar) shownRevokeFiles(preview *deviceRevokeDerivation) *deviceRevokeFiles {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	return preview.shown
}

// Remembers which files the person was shown.
func (self *Sidecar) showRevokeFiles(preview *deviceRevokeDerivation, files *deviceRevokeFiles) {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	preview.shown = files
}

// RevokeDevicePlan, keeping what DeviceRevokeKeep showed of planId's device: what the person was not shown is not kept.
// Kept says what came of it, and an error is the removal's own.
func (self *Sidecar) RevokeDeviceKeeping(ctx context.Context, planId Id, revokeKeyIds [][]byte, origin SidecarActOrigin, check SidecarPresenceCheck) (*DeviceRevocation, error) {
	return self.revokeDeviceKeeping(ctx, planId, &DeviceRevokeChoice{RevokeKeyIds: revokeKeyIds, Keep: true}, origin, check)
}

// See RevokeDeviceKeeping.
func (self *Sidecar) revokeDeviceKeeping(ctx context.Context, planId Id, choice *DeviceRevokeChoice, origin SidecarActOrigin, check SidecarPresenceCheck) (*DeviceRevocation, error) {
	if preview := self.revokePreview(planId); preview != nil {
		defer self.holdRevokeAnswer(preview.plan.SidecarId)()
	}
	revocation, err := self.revokeDevicePlan(ctx, planId, choice, origin, check)
	if revocation == nil {
		return nil, err
	}
	revocation.Kept = &DeviceRevokeKept{}
	settleCtx, cancel := context.WithTimeout(ctx, self.vaultReadTimeout())
	defer cancel()
	if authority, ok := self.authority().(*ConfigAuthority); ok && revocation.Entry != nil {
		// a state that is late leaves it to the loop
		authority.client.WaitFor(settleCtx, revocation.Entry.GetVersion())
	}
	kept, _, settleErr := self.revokeAnswers().settle(settleCtx, revocation.SidecarId)
	if settleErr != nil {
		self.log.Warningf("[identity]what was to be kept of removed device %s: %s", revocation.SidecarId, settleErr)
		// the loop looks at it again, and a page says that it is being saved until then
		revocation.Kept.Saving = true
	}
	if kept != nil {
		revocation.Kept = kept
	}
	if revocation.Kept.Saving {
		self.noteRevokeAnswer(deviceRevokeAnswerRetry)
	}
	return revocation, err
}

// Writes files as this device's own, its state holding the removal.
func (self *Sidecar) keepRevokeFiles(ctx context.Context, files *deviceRevokeFiles) *DeviceRevokeKept {
	kept := &DeviceRevokeKept{Memory: files.memory == nil, Config: files.config == nil}
	if !kept.Memory {
		err := self.keepRevokedNotes(ctx, files.memory)
		if kept.Memory = err == nil; err != nil {
			self.log.Warningf("[identity]the removed device's notes were not kept yet: %s", err)
		}
	}
	if !kept.Config {
		setAgain, err := self.keepRevokedSettings(ctx, files.config)
		if kept.Config, kept.SetAgain = err == nil, setAgain; err != nil {
			self.log.Warningf("[identity]the removed device's settings were not kept yet: %s", err)
		}
	}
	return kept
}

// A file that another device wrote over holds what is to be kept already.
var errMemberFileCarried = errors.New("another device wrote over it")

// Writes back the notes that are kept from a removed device.
func (self *Sidecar) keepRevokedNotes(ctx context.Context, carry *memberFileCarry) error {
	storage, err := self.memoryStore()
	if err != nil {
		return err
	}
	return storage.carry(ctx, carry)
}

// The device's notes written as this one's.
func (self *harnessMemoryStore) carry(ctx context.Context, carry *memberFileCarry) error {
	write := self.write
	carried := *self
	carried.write = func(ctx context.Context, storage *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
		return write(ctx, storage, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
			if overtaken, err := carry.overtaken(read); err != nil {
				return nil, err
			} else if overtaken {
				return nil, errMemberFileCarried
			}
			return change(read)
		})
	}
	if _, err := carried.update(ctx, carry.notes); err != nil && !errors.Is(err, errMemberFileCarried) {
		return err
	}
	return nil
}

// Writes back the settings kept from a removed device and says which have to be set again.
func (self *Sidecar) keepRevokedSettings(ctx context.Context, carry *memberFileCarry) ([]string, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	var setAgain []string
	_, err = store.Update(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, carry.change(&setAgain))
	return setAgain, err
}

// The change that carries the settings, which leaves in setAgain what it doesn't carry.
func (self *memberFileCarry) change(setAgain *[]string) MemberHarnessConfigChange {
	return func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		*setAgain = nil
		if overtaken, err := self.overtaken(read); err != nil || overtaken {
			return nil, err
		}
		edits, wider := self.settings(read)
		*setAgain = slices.Clone(wider)
		return edits, nil
	}
}
