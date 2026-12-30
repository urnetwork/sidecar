//go:build !ios_extension && !sidecar_http

// What a launch leaves when it ends anywhere before running (DESIGN-COMPUTE §11.7's "A launch cut off", §11.4). Its
// steps are never resumed. What it left is closed instead, by the launching device while it can and otherwise by the
// sponsor's next daemon pass:
//
//	an admitted guest whose room ended      revoked, since a destroyed machine cannot revoke itself
//	an earlier incarnation still admitted   revoked before the next one is admitted
//	a start that failed past its admission  saved as one that let nothing in, once its guest is revoked, so that the
//	                                        enclave can be started again
//	a guest admitted after its removal      revoked, by the removal's own entry in the member's record
//	a room that runs and is charged, whose settings the device had no time to write   its settings and record are
//	                                        finished, so that it can be stopped
//	a running step whose record was never made   recorded, where the member's record holds none and the room still runs
//
// None of these starts, admits or approves anything.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"time"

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
	return enclaveStanding(state, enclaveId), nil
}

// The sidecars that state still admits as an incarnation of the enclave, oldest first.
func enclaveStanding(state *ConfigState, enclaveId Id) []Id {
	tagId := EnclaveIdTagAtom(enclaveId)
	return slices.DeleteFunc(state.EnclaveIncarnations(tagId), func(sidecarId Id) bool {
		admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(sidecarId))
		return !ok || admission.EnclaveTagId != tagId
	})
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
	return self.revokeEach(ctx, enclaveId, standing, key)
}

// Revokes standing, every incarnation of the enclave still admitted, and requires that none is left.
func (self *EnclaveProvisioner) revokeEach(ctx context.Context, enclaveId Id, standing []Id, key []byte) error {
	for _, sidecarId := range standing {
		if err := self.revoke(ctx, EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: sidecarId}, key); err != nil {
			return err
		}
	}
	standing, err := self.standing(enclaveId)
	if err != nil {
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
// that device's report could make it, so the settings and the record say it runs. One whose settings say so already
// lacks at most its record (finishRecord). Changes nothing in any other case.
func (self *EnclaveProvisioner) finish(ctx context.Context, enclaveId Id) error {
	read, err := self.ownRoom(ctx, enclaveId)
	if err != nil || read == nil {
		return err
	}
	last := read.File.Incarnations[len(read.File.Incarnations)-1]
	if last.Step == EnclaveStepRunning {
		return self.finishRecord(ctx, read)
	}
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
	return self.recordRunning(ctx, target, enclaveReadinessOf(bootstrap))
}

// The readiness that the device which reported an enclave of bootstrap's role had checked.
func enclaveReadinessOf(bootstrap *protocol.EnclaveBootstrap) EnclaveReadiness {
	indexer := bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	return EnclaveReadiness{HarnessServing: !indexer, CardsTakenOver: !indexer, MailReceiverUp: indexer, SearchUp: indexer}
}

// Writes target's running record, and remembers it, since a read of the record may not show its spooled entry yet.
func (self *EnclaveProvisioner) recordRunning(ctx context.Context, target EnclaveLifecycleTarget, ready EnclaveReadiness) error {
	if err := self.recorder.Running(ctx, target, ready); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.setRunningRecordWithLock(enclaveStopKey{enclaveId: target.EnclaveId, incarnation: target.Incarnation}, true)
	return nil
}

// Remembers whether key's incarnation has its running record. The caller holds stateLock.
func (self *EnclaveProvisioner) setRunningRecordWithLock(key enclaveStopKey, seen bool) {
	if self.runningRecords == nil {
		self.runningRecords = map[enclaveStopKey]bool{}
	}
	self.runningRecords[key] = seen
}

// Makes the running record of the newest incarnation, whose settings say that it runs, where its device ended or its
// append failed between the two (§11.12: each transition is a record entry). The settings say nothing of the record, so
// the member's own is read, once in this process for each incarnation, and nothing is written while an entry there does
// not read, which may be the one. The step is saved again first, so that of two devices' passes one makes the record.
//
// A person's stop or removal passes here too and never waits on it: only a daemon's pass answers its error.
func (self *EnclaveProvisioner) finishRecord(ctx context.Context, read *EnclaveSettingsRead) error {
	last := read.File.Incarnations[len(read.File.Incarnations)-1]
	key := enclaveStopKey{enclaveId: read.File.EnclaveId, incarnation: last.Incarnation}
	now := self.device.clock.Now()
	if self.stops == nil || now.Before(time.UnixMilli(last.StepMs).Add(self.store.settings.RunningRecordWait)) {
		return nil
	}
	claimed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, held := self.runningRecords[key]; held {
			return false
		}
		self.setRunningRecordWithLock(key, false)
		return true
	}()
	if !claimed {
		return nil
	}
	seen, err := self.recordMissing(ctx, read, now)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if seen {
			self.setRunningRecordWithLock(key, true)
		} else {
			delete(self.runningRecords, key)
		}
	}()
	if _, pass := ctx.Value(enclaveHousekeepKey{}).(*enclaveHousekeepProof); err != nil && !pass {
		self.device.log.Warningf("[enclave]a missing running record was not made: %v", err)
		return nil
	}
	return err
}

// finishRecord's look and its write: whether the incarnation needs no further look in this process.
func (self *EnclaveProvisioner) recordMissing(ctx context.Context, read *EnclaveSettingsRead, now time.Time) (bool, error) {
	last := read.File.Incarnations[len(read.File.Incarnations)-1]
	entries, _, err := self.stops.Entries(ctx)
	if err != nil {
		return false, err
	}
	recorded, unread := enclaveRecorded(entries, enclaveRecordRunning, read.File.EnclaveId, last.Incarnation, time.UnixMilli(last.StepMs))
	if recorded || unread {
		return recorded, nil
	}
	target, bootstrap, err := enclaveKeeperTarget(read.File, self.store.settings)
	if err != nil {
		return false, err
	}
	view, err := self.client.Get(ctx, read.File.EnclaveId)
	if err != nil {
		return false, err
	}
	if !enclaveViewsNewest(read.File, view) {
		return false, nil
	}
	if view.GetState() != protocol.EnclaveState_ENCLAVE_STATE_RUNNING {
		// it ended, and an entry now would say that it runs again
		return true, nil
	}
	if !enclaveHousekeepCurrent(ctx) {
		return false, ErrSidecarGateDenied
	}
	last.StepMs = now.UnixMilli()
	if _, err := self.store.Write(ctx, read, read.File); err != nil {
		if errors.Is(err, ErrEnclaveSettingsConflict) {
			// another device's pass makes it, or the enclave moved on: the next pass looks again
			return false, nil
		}
		return false, err
	}
	if err := self.recorder.Running(ctx, target, enclaveReadinessOf(bootstrap)); err != nil {
		return false, err
	}
	return true, nil
}

// Whether the member's record holds event of the incarnation, and whether an enclave entry written since then does not
// read, so may hold it. Any writer's counts: the device that launched it may have left the network since, and nothing
// acts on the entry.
func enclaveRecorded(entries []*RecordReadEntry, event uint32, enclaveId Id, incarnation uint64, since time.Time) (recorded bool, unread bool) {
	for _, entry := range entries {
		if !entry.matchesKind([]RecordKind{RecordKindEnclave}) {
			continue
		}
		body := enclaveEntryBodyOf(entry)
		if body == nil {
			unread = unread || !time.UnixMilli(entry.Header.Header.GetTimeMillis()).Before(since)
			continue
		}
		if body.GetEvent() == event && bytes.Equal(body.GetEnclaveId(), enclaveId.Bytes()) && body.GetIncarnation() == incarnation {
			return true, false
		}
	}
	return false, unread
}

// Revokes the newest incarnation where the broker says that its room ended and it is still admitted: one stopped as it
// should be revoked itself first, and one that failed could not (§11.4). One that never ran is then settled
// (settleFailed). A broker that does not answer, or holds no such enclave, says nothing here, so its silence never ends
// an enclave.
func (self *EnclaveProvisioner) revokeEnded(ctx context.Context, enclaveId Id) error {
	standing, err := self.standing(enclaveId)
	if err != nil {
		return err
	}
	read, err := self.ownRoom(ctx, enclaveId)
	if err != nil || read == nil {
		return err
	}
	last, unsettled := read.File.Incarnations[len(read.File.Incarnations)-1], enclaveUnsettled(read.File)
	stands := last.SidecarId != nil && slices.Contains(standing, *last.SidecarId)
	if !stands && !unsettled {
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
	if stands {
		if err := self.revokeStanding(ctx, enclaveId, last.EffectKey); err != nil {
			return err
		}
	}
	// past step 8 the broker may have taken the report, and then only a room that its seller lost ends as failed
	if !unsettled || EnclaveStepJoined <= last.Step &&
		(view.GetState() != protocol.EnclaveState_ENCLAVE_STATE_FAILED || view.GetFailure() == EnclaveFailureLost) {
		return nil
	}
	return self.settleFailed(ctx, read)
}

// Saves that the newest start of read let nothing in, once its room has ended before it ran and its guest is revoked:
// the enclave is then as it was before that start, which its person or its keeper makes again (enclaveStandingTarget,
// §11.10). One whose guest the config doesn't show revoked is left as it is, since a yes to it may still be on its way.
func (self *EnclaveProvisioner) settleFailed(ctx context.Context, read *EnclaveSettingsRead) error {
	if !enclaveUnsettled(read.File) || len(read.PassedOver) != 0 {
		return nil
	}
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return err
	}
	if state == nil {
		return ErrEnclaveSettingsUnavailable
	}
	last := read.File.Incarnations[len(read.File.Incarnations)-1]
	if state.SidecarRow(*last.SidecarId).GetRevokedAt() == 0 {
		return nil
	}
	last.Step, last.SidecarId = min(last.Step, EnclaveStepVerified), nil
	_, err = self.store.Write(ctx, read, read.File)
	return err
}

// Writes target's removal to the member's record, once: one asked for again after this step finds its entry.
func (self *EnclaveProvisioner) recordRemoval(ctx context.Context, target EnclaveLifecycleTarget, approvalId Id) error {
	if self.stops != nil {
		// a record that does not read here takes a second entry rather than none
		if entries, own, err := self.stops.Entries(ctx); err == nil && slices.Contains(enclaveRecordedRemovals(entries, own), target.EnclaveId) {
			return nil
		}
	}
	return self.recorder.Removed(ctx, target, approvalId)
}

// The admission of sidecarId where it is an incarnation the member of identity's device manages: their own agents'
// enclave's or the network's indexer's, revoked or not. Nil for any other sidecar.
func enclaveManagedAdmission(state *ConfigState, identity *SidecarIdentity, sidecarId Id) *ConfigEnclaveAdmission {
	if identity == nil || state == nil || state.NetworkId() != identity.NetworkId {
		return nil
	}
	memberId, member := configRowMember(state.SidecarRow(identity.SidecarId))
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(sidecarId))
	if !member || !ok || admission.Agents && admission.MemberId != memberId {
		return nil
	}
	return admission
}

// Revokes the guests admitted to an agents' enclave after its person removed it. Where self_admit is off another
// person's cosign admits a guest, and one that came after the removal finds its machine gone and its settings erased,
// which every other pass goes by. So the removal's own entry names the enclave, and its settings must be erased besides.
// kept are the enclaves whose settings stand.
func (self *EnclaveProvisioner) revokeRemoved(ctx context.Context, kept []Id) error {
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return err
	}
	if state == nil {
		return ErrEnclaveSettingsUnavailable
	}
	identity, tagIds := self.device.currentIdentity(), map[Id]bool{}
	for _, sidecarId := range state.SidecarIds() {
		admission := enclaveManagedAdmission(state, identity, sidecarId)
		if admission != nil && admission.Agents && state.SidecarRow(sidecarId).GetRevokedAt() == 0 {
			tagIds[admission.EnclaveTagId] = true
		}
	}
	for _, enclaveId := range kept {
		delete(tagIds, EnclaveIdTagAtom(enclaveId))
	}
	if len(tagIds) == 0 {
		// no guest stands whose settings are gone, so the record is not read
		return nil
	}
	if self.stops == nil || self.revoke == nil {
		return ErrEnclaveSettingsUnavailable
	}
	entries, own, err := self.stops.Entries(ctx)
	if err != nil {
		return err
	}
	var first error
	for _, enclaveId := range enclaveRecordedRemovals(entries, own) {
		if !tagIds[EnclaveIdTagAtom(enclaveId)] {
			continue
		}
		if err := self.revokeErased(ctx, enclaveId); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Revokes every guest of an enclave whose removal its person recorded and whose settings are gone, or were never written:
// one of the person's own cloud has none before its first guest is admitted. One whose settings are read again is left
// alone.
func (self *EnclaveProvisioner) revokeErased(ctx context.Context, enclaveId Id) error {
	read, err := self.store.Read(ctx, enclaveId)
	if err != nil {
		return err
	}
	if read.File != nil {
		return nil
	}
	standing, err := self.standing(enclaveId)
	if err != nil || len(standing) == 0 {
		return err
	}
	if !enclaveHousekeepCurrent(ctx) {
		return ErrSidecarGateDenied
	}
	// the settings held the effect's key, and each revocation is this device's own signed act
	return self.revokeEach(ctx, enclaveId, standing, nil)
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
		return
	}
	read, err := self.unchanged(ctx)
	if err == nil {
		err = p.settleFailed(ctx, read)
	}
	if err != nil {
		p.device.log.Infof("[enclave]a failed launch was not settled, which the next pass does: %v", err)
	}
}
