//go:build !ios_extension && !sidecar_http

// What a launch leaves when it ends anywhere before running (DESIGN-COMPUTE §11.7's "A launch cut off", §11.4). Its
// steps are never resumed. What it left is closed instead, by the launching device while it can and otherwise by the
// sponsor's next daemon pass:
//
//	an admitted guest whose room ended      revoked, since a destroyed machine cannot revoke itself
//	an earlier incarnation still admitted   revoked before the next one is admitted
//	a room that runs and is charged, whose settings the device had no time to write   its settings and record are
//	                                        finished, so that it can be stopped
//
// None of these starts, admits or approves anything.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The sidecars still admitted as an incarnation of the enclave, oldest first.
func (self *EnclaveProvisioner) standing(enclaveId Id) ([]Id, error) {
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	if state == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	tagId := EnclaveIdTagAtom(enclaveId)
	return slices.DeleteFunc(state.EnclaveIncarnations(tagId), func(sidecarId Id) bool {
		admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(sidecarId))
		return !ok || admission.EnclaveTagId != tagId
	}), nil
}

// Revokes every incarnation of the enclave still admitted. Only for one whose rooms have all ended: the broker makes an
// incarnation's room only once the one before it is destroyed, so what still stands then is an identity no machine of
// this enclave holds. effectKey is the start's own.
func (self *EnclaveProvisioner) revokeStanding(ctx context.Context, enclaveId Id, effectKey string) error {
	standing, err := self.standing(enclaveId)
	if err != nil || len(standing) == 0 {
		return err
	}
	if self.revoke == nil {
		return ErrEnclaveSettingsUnavailable
	}
	key, err := base64.RawURLEncoding.DecodeString(effectKey)
	if err != nil {
		return ErrEnclaveSettingsInvalid
	}
	for _, sidecarId := range standing {
		if err := self.revoke(ctx, EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: sidecarId}, key); err != nil {
			return err
		}
	}
	if standing, err = self.standing(enclaveId); err != nil {
		return err
	}
	if len(standing) != 0 {
		return ErrEnclaveRemovalPending
	}
	return nil
}

// Whether the broker's view is of the newest incarnation file names, by its number and its B.
func enclaveViewsNewest(file *EnclaveSettingsFile, view *protocol.EnclaveView) bool {
	last := file.Incarnations[len(file.Incarnations)-1]
	hash := EnclaveBootstrapSha256(last.Bootstrap)
	return view != nil && bytes.Equal(view.GetEnclaveId(), file.EnclaveId.Bytes()) && view.GetIncarnation() == last.Incarnation &&
		bytes.Equal(view.GetBootstrapSha256(), hash[:])
}

// The saved settings of an enclave whose rooms this provisioner makes, nil for any other.
func (self *EnclaveProvisioner) ownRoom(ctx context.Context, enclaveId Id) (*EnclaveSettingsRead, error) {
	read, err := self.store.Read(ctx, enclaveId)
	if err != nil {
		return nil, err
	}
	if file := read.File; file == nil || len(file.Incarnations) == 0 || file.Provider != EnclaveProviderCathedral || file.Label != "" {
		return nil, nil
	}
	return read, nil
}

// Finishes a launch cut off between the broker's word that the enclave runs and its settings saying so. The device had
// checked the role itself (step 8, EnclaveStepJoined), and the broker shows that same incarnation running, which only
// that device's report could make it, so the settings and the record say it runs. Changes nothing in any other case.
func (self *EnclaveProvisioner) finish(ctx context.Context, enclaveId Id) error {
	read, err := self.ownRoom(ctx, enclaveId)
	if err != nil || read == nil {
		return err
	}
	last := read.File.Incarnations[len(read.File.Incarnations)-1]
	if last.Step != EnclaveStepJoined {
		return nil
	}
	target, bootstrap, err := enclaveAdmittedTarget(read.File, self.store.settings)
	if err != nil {
		return err
	}
	view, err := self.client.Get(ctx, enclaveId)
	if err != nil {
		return err
	}
	if !enclaveViewsNewest(read.File, view) || view.GetState() != protocol.EnclaveState_ENCLAVE_STATE_RUNNING {
		return nil
	}
	if !enclaveHousekeepCurrent(ctx) {
		return ErrSidecarGateDenied
	}
	last.Step, last.StepMs = EnclaveStepRunning, self.device.clock.Now().UnixMilli()
	if _, err := self.store.Write(ctx, read, read.File); err != nil {
		return err
	}
	indexer := bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	return self.recorder.Running(ctx, target, EnclaveReadiness{HarnessServing: !indexer, CardsTakenOver: !indexer, MailReceiverUp: indexer, SearchUp: indexer})
}

// Revokes the newest incarnation where the broker says that its room ended and it is still admitted: one stopped as it
// should be revoked itself first, and one that failed could not (§11.4). A broker that does not answer, or holds no
// such enclave, says nothing here, so its silence never ends an enclave.
func (self *EnclaveProvisioner) revokeEnded(ctx context.Context, enclaveId Id) error {
	standing, err := self.standing(enclaveId)
	if err != nil || len(standing) == 0 {
		return err
	}
	read, err := self.ownRoom(ctx, enclaveId)
	if err != nil || read == nil {
		return err
	}
	last := read.File.Incarnations[len(read.File.Incarnations)-1]
	if last.SidecarId == nil || !slices.Contains(standing, *last.SidecarId) {
		return nil
	}
	view, err := self.client.Get(ctx, enclaveId)
	if err != nil {
		return err
	}
	if !enclaveViewsNewest(read.File, view) {
		return nil
	}
	switch view.GetState() {
	case protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_FAILED, protocol.EnclaveState_ENCLAVE_STATE_DELETED:
	default:
		return nil
	}
	if !enclaveHousekeepCurrent(ctx) {
		return ErrSidecarGateDenied
	}
	return self.revokeStanding(ctx, enclaveId, last.EffectKey)
}

// Ends what a launch that failed past its room's proof leaves: the room, which no other device may finish, and the
// admission of its guest. A launch still waited for, one whose readiness the broker may have taken already, and one
// whose person or connection left are not ended here: the broker ends their rooms at their own timeouts, and revokeEnded
// or finish does the rest.
func (self *enclaveAttempt) abandon(ctx context.Context, cause error) {
	if self.reported || ctx.Err() != nil || errors.Is(cause, ErrEnclaveLaunchPending) {
		return
	}
	p := self.host
	if _, err := p.client.endRoom(ctx, self.review.EnclaveId, self.review.Incarnation, false); err != nil {
		// its guest keeps the admission until the room is seen ended
		p.device.log.Infof("[enclave]the room of a failed launch was not ended: %v", err)
		return
	}
	if err := p.revokeStanding(ctx, self.review.EnclaveId, self.state.EffectKey); err != nil {
		p.device.log.Infof("[enclave]the guest of a failed launch was not revoked: %v", err)
	}
}
