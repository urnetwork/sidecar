//go:build ios_extension || sidecar_http || js

// These legs write none of the member's files, so a removal here keeps nothing of the removed device's.

package sidecar

import "context"

// This build reads no files of a removed device.
type deviceRevokeFiles struct{}

// What a person said about a removed device's files.
type deviceRevokeAnswer struct {
	After       uint64
	UntilMillis int64
	StatementId []byte
	Word        bool
}

// This build keeps no answer.
func (self *Sidecar) keepRevokeAnswer(preview *deviceRevokeDerivation, isKept bool, answer *deviceRevokeAnswer) {
}

// There is no answer to drop.
func (self *Sidecar) dropRevokeAnswer(deviceId Id) {
}

// There is nothing to carry out.
func (self *Sidecar) stepRevokeAnswers(ctx context.Context) {
}

// No answer waits for a removal.
func (self *Sidecar) noteRevokeEntry(entry *SidecarAuthorityEntry) {
}

// No removal is still saving files.
func (self *Sidecar) DeviceRevokesSaving() ([]Id, error) {
	return nil, nil
}

// No removal has files that weren't kept.
func (self *Sidecar) DeviceRevokesNotKept() ([]Id, error) {
	return nil, nil
}

// Nothing to ask.
func (self *Sidecar) DeviceRevokeKeep(ctx context.Context, planId Id) (*DeviceRevokeKeep, error) {
	return nil, nil
}

// RevokeDevicePlan, with nothing kept.
func (self *Sidecar) RevokeDeviceKeeping(ctx context.Context, planId Id, revokeKeyIds [][]byte, origin SidecarActOrigin, check SidecarPresenceCheck) (*DeviceRevocation, error) {
	return self.revokeDeviceKeeping(ctx, planId, &DeviceRevokeChoice{RevokeKeyIds: revokeKeyIds, Keep: true}, origin, check)
}

// See RevokeDeviceKeeping.
func (self *Sidecar) revokeDeviceKeeping(ctx context.Context, planId Id, choice *DeviceRevokeChoice, origin SidecarActOrigin, check SidecarPresenceCheck) (*DeviceRevocation, error) {
	revocation, err := self.revokeDevicePlan(ctx, planId, choice, origin, check)
	if revocation != nil {
		revocation.Kept = &DeviceRevokeKept{}
	}
	return revocation, err
}
