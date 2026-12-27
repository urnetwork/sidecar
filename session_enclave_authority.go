//go:build !ios_extension && !sidecar_http

// An admitted successor needs two independent signed facts (§§11.7,
// 11.12 and 24.7). A LOST revocation alone could be a missing device.
// Only an observed provider loss can account for the prior machine.
package sidecar

import (
	"bytes"
	"context"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Rebuild the same subject after waiting for the lease and again at
// publication. No broker operation or new admission is available here.
type sessionEnclaveAdmissionPair struct {
	Previous EnclaveLifecycleTarget
	Current  EnclaveLifecycleTarget
	Provider string
	Member   Id
	Device   Id
	Effect   string
	Loss     Id
}

// The authenticated start must name either a person's exact bootstrap
// or the currently designated keeper's own bootstrap.
func sessionEnclaveRestart(file *EnclaveSettingsFile, device Id) bool {
	if device == (Id{}) || file == nil || file.Role != "agents" || len(file.Incarnations) < 2 {
		return false
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	old := file.Incarnations[len(file.Incarnations)-2]
	if last == nil || old == nil || last.SidecarId == nil || old.SidecarId == nil ||
		*last.SidecarId == (Id{}) || *old.SidecarId == (Id{}) || *last.SidecarId == *old.SidecarId ||
		old.Step != EnclaveStepRunning || last.Step < EnclaveStepAdmitted || last.Step > EnclaveStepRunning ||
		old.Incarnation == 0 || last.Incarnation <= old.Incarnation || last.Incarnation-old.Incarnation != 1 {
		return false
	}
	for _, mode := range []uint32{EnclaveStartPerson, EnclaveStartKeeper} {
		key, err := EnclaveStartEffectKey(mode, last.Bootstrap)
		if err == nil && enclaveWireKey(key[:]) == last.EffectKey {
			return mode == EnclaveStartPerson || file.Keeper != nil && *file.Keeper == device
		}
	}
	return false
}

// Require actual admission signers, revocation order and the same
// agents' tag. An overlapping replacement does not supply this proof.
func (self sessionEnclaveAdmissionPair) admissions(old, current *bridge.SidecarRow) bool {
	before, ok := ConfigRowEnclaveAdmission(old)
	after, next := ConfigRowEnclaveAdmission(current)
	return ok && next && before.Agents && *before == *after && before.MemberId == self.Member &&
		before.EnclaveTagId == EnclaveIdTagAtom(self.Current.EnclaveId) &&
		bytes.Equal(old.GetSidecarId(), self.Previous.SidecarId.Bytes()) &&
		bytes.Equal(current.GetSidecarId(), self.Current.SidecarId.Bytes()) &&
		old.GetAdmittedAt() > 0 && old.GetRevokedAt() > old.GetAdmittedAt() &&
		old.GetRevokeReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST &&
		current.GetAdmittedAt() > old.GetRevokedAt() && current.GetRevokedAt() == 0 &&
		slices.ContainsFunc(current.GetAdmissionSigners(), func(signer []byte) bool {
			return bytes.Equal(signer, self.Device.Bytes())
		})
}

// Copy the observations with the completeness bit under the same lock.
// A stream still waiting on a pin might contain a conflicting stop.
func (self *RecordReader) enclaveObservations(vault Id) []*RecordReadEntry {
	entries, _ := self.enclaveEntriesWhole(vault)
	return entries
}

// The same entries, and whether the log was read whole: a vault that holds none is not one that did not read.
func (self *RecordReader) enclaveEntriesWhole(vault Id) ([]*RecordReadEntry, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[vault]
	if log == nil || !log.complete {
		return nil, false
	}
	var entries []*RecordReadEntry
	for _, entry := range log.shownWithLock() {
		if entry.matchesKind([]RecordKind{RecordKindEnclave}) {
			entries = append(entries, entry.clone())
		}
	}
	return entries, true
}

// Independent sponsor devices can observe the same loss before either
// revokes the machine. Verify all witnesses, then compare the least
// signed ID on each read. No observation grants a second lease. One
// from a writer whose right was not judged is no witness of a loss, but
// its stop still refuses one (record_unchecked.go).
func (self sessionEnclaveAdmissionPair) observedLoss(entries []*RecordReadEntry, vault Id, writer func(Id) bool) (Id, bool) {
	expected := &protocol.EnclaveEntryBody{
		EnclaveId: self.Previous.EnclaveId.Bytes(), Incarnation: self.Previous.Incarnation,
		SidecarId: self.Previous.SidecarId.Bytes(), Role: uint32(protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS),
		Provider: self.Provider, Event: enclaveRecordLost, Cause: enclaveRecordLoss,
	}
	witnesses := make(map[Id]Id)
	var loss Id
	for _, entry := range entries {
		if entry.Right != RecordEntryRightJudged {
			var body protocol.EnclaveEntryBody
			if entry.State.BodyAway() || proto.Unmarshal(entry.Body, &body) == nil && body.Event == enclaveRecordStop &&
				bytes.Equal(body.EnclaveId, expected.EnclaveId) && body.Incarnation == expected.Incarnation {
				return Id{}, false
			}
			continue
		}
		if !entry.matchesKind([]RecordKind{RecordKindEnclave}) || entry.LogId != vault ||
			entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric || len(entry.Body) == 0 || entry.Flagged {
			return Id{}, false
		}
		var body protocol.EnclaveEntryBody
		if proto.Unmarshal(entry.Body, &body) != nil || RecordBodyValidate(RecordKindEnclave, &body) != nil {
			return Id{}, false
		}
		if !bytes.Equal(body.EnclaveId, expected.EnclaveId) || body.Incarnation != expected.Incarnation {
			continue
		}
		if body.Event == enclaveRecordStop {
			return Id{}, false
		}
		if body.Event != enclaveRecordLost {
			continue
		}
		header := entry.Header.Header
		device, err := IdFromBytes(header.GetWriterSidecarId())
		if err != nil || device == (Id{}) || !writer(device) || entry.EntryId == (Id{}) ||
			!bytes.Equal(header.GetLogId(), vault.Bytes()) || RecordSource(header.GetSource()) != RecordSourceObserved ||
			!bytes.Equal(header.GetEntryId(), entry.EntryId.Bytes()) || !proto.Equal(&body, expected) {
			return Id{}, false
		}
		if prior, ok := witnesses[entry.EntryId]; ok && prior != device {
			return Id{}, false
		}
		witnesses[entry.EntryId] = device
		if loss == (Id{}) || entry.EntryId.Cmp(loss) < 0 {
			loss = entry.EntryId
		}
	}
	return loss, loss != (Id{})
}

// The measured role checks its identity, boot bytes, sponsor settings
// and applied egress. Compare its settings read with a fresh vault head.
func (self *sessionEnclaveSuccessor) admission(ctx context.Context) (sessionEnclaveAdmissionPair, error) {
	var none sessionEnclaveAdmissionPair
	view, err := self.role.crossingView(ctx)
	vault := self.vault
	if err != nil || !view.valid() || view.owner != self.owner || view.guest != vault.device ||
		view.read == nil || view.read.File == nil || view.read.vaultId != vault.repo.RepoId() ||
		view.read.Version == 0 || len(view.read.PassedOver) != 0 || !vault.current(true) {
		return none, ErrSessionClaimUnavailable
	}
	settings := self.owner.settings.Enclave
	file := view.read.File
	target, bootstrap, err := enclaveAdmittedTarget(file, settings)
	if err != nil || target.SidecarId != vault.device || target.EnclaveId != Id(view.enclave.EnclaveId) ||
		target.Incarnation != view.enclave.Incarnation || !bytes.Equal(bootstrap.GetNetworkId(), vault.repo.Client().NetworkId().Bytes()) {
		return none, ErrSessionClaimUnavailable
	}
	device, err := IdFromBytes(bootstrap.GetSidecarId())
	if err != nil || !sessionEnclaveRestart(file, device) {
		return none, ErrSessionClaimUnavailable
	}
	old := file.Incarnations[len(file.Incarnations)-2]
	pair := sessionEnclaveAdmissionPair{
		Previous: EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: *old.SidecarId, Incarnation: old.Incarnation},
		Current:  target, Member: view.sponsor, Device: device, Provider: file.Provider,
		Effect: file.Incarnations[len(file.Incarnations)-1].EffectKey,
	}
	buffer := &harnessConfigBuffer{maxByteCount: settings.SettingsFileMaxByteCount}
	info, err := vault.repo.ReadHead(ctx, &EvsReadArgs{Path: EnclaveSettingsPath(file.EnclaveId),
		Fresh: true, NoWait: true, MaxByteCount: int64(settings.SettingsFileMaxByteCount)}, buffer)
	if err != nil || info == nil || info.Offline != nil || info.Drop != nil || info.IgnoredAbove != 0 ||
		info.RuleState != "" || info.Version != view.read.Version || info.SignerSidecarId != view.read.WriterSidecarId {
		return none, ErrSessionClaimUnavailable
	}
	reader := self.continues.reader.record.reader
	if err := reader.Sync(ctx, view.read.vaultId); err != nil {
		return none, err
	}
	if _, err := reader.FetchBodies(ctx, view.read.vaultId, func(entry *RecordReadEntry) bool {
		return entry.Kind() == RecordKindEnclave
	}); err != nil {
		return none, err
	}
	entries := reader.enclaveObservations(view.read.vaultId)
	state, err := self.owner.verifiedConfigState()
	if err != nil || state == nil || state.NetworkId() != vault.repo.Client().NetworkId() ||
		!pair.admissions(state.SidecarRow(pair.Previous.SidecarId), state.SidecarRow(target.SidecarId)) ||
		!slices.Equal(state.EnclaveIncarnations(EnclaveIdTagAtom(target.EnclaveId)), []Id{vault.device}) {
		return none, ErrSessionClaimUnavailable
	}
	authority, err := NewMemberHarnessConfigAuthority(state)
	if err != nil {
		return none, err
	}
	acl, err := state.Acl()
	if err != nil || acl == nil || !proto.Equal(acl.Pin(), view.pin) || acl.Suspended(view.sponsor) {
		return none, ErrSessionClaimUnavailable
	}
	current := func(id Id) bool {
		_, live := state.standingSidecar(id, max(state.TimeMs(), self.owner.clock.Now().UnixMilli()))
		return live && !acl.Suspended(id) && authority.ConfigWriter(id, view.sponsor) &&
			authority.ApprovalCapable(id) && acl.ConfigSigner(id, view.sponsor)
	}
	loss, ok := pair.observedLoss(entries, view.read.vaultId, current)
	if !ok || !current(device) || !authority.ConfigWriter(info.SignerSidecarId, view.sponsor) ||
		!vault.current(true) || ctx.Err() != nil {
		return none, ErrSessionClaimUnavailable
	}
	pair.Loss = loss
	return pair, nil
}
