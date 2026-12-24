//go:build ios_extension || sidecar_http || js

// These legs write none of the member's files, so a removal here keeps nothing of the removed device's.

package sidecar

import "context"

type deviceRevokeFiles struct{}

type deviceRevokeAnswer struct {
	After       uint64
	UntilMillis int64
	StatementId []byte
	Word        bool
}

func (self *Sidecar) keepRevokeAnswer(preview *deviceRevokeDerivation, isKept bool, answer *deviceRevokeAnswer) {
}

func (self *Sidecar) dropRevokeAnswer(deviceId Id) {
}

func (self *Sidecar) stepRevokeAnswers(ctx context.Context) {
}

func (self *Sidecar) DeviceRevokesSaving() ([]Id, error) {
	return nil, nil
}

func (self *Sidecar) DeviceRevokesNotKept() ([]Id, error) {
	return nil, nil
}

// Nothing to ask.
func (self *Sidecar) DeviceRevokeKeep(ctx context.Context, planId Id) (*DeviceRevokeKeep, error) {
	return nil, nil
}

// RevokeDevicePlan, with nothing kept.
func (self *Sidecar) RevokeDeviceKeeping(ctx context.Context, planId Id, revokeKeyIds [][]byte, origin SidecarActOrigin, check SidecarPresenceCheck) (*DeviceRevocation, error) {
	revocation, err := self.RevokeDevicePlan(ctx, planId, revokeKeyIds, origin, check)
	if revocation != nil {
		revocation.Kept = &DeviceRevokeKept{}
	}
	return revocation, err
}
