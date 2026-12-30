//go:build !ios_extension && !sidecar_http

// A device's local enclave history (§11.12). Construct kind 57 from the
// verified current file and typed events. Setup data and free-form run names
// are never inputs to the record body. A stop keeps only run id and taint.

package sidecar

import (
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The event and cause numbers defined by EnclaveEntryBody in record.proto.
const (
	enclaveRecordRunning uint32 = 2
	enclaveRecordStop    uint32 = 3
	enclaveRecordLost    uint32 = 6
	enclaveRecordRemove  uint32 = 7
	enclaveRecordPerson  uint32 = 1
	enclaveRecordBalance uint32 = 3
	enclaveRecordLoss    uint32 = 4
)

// A local writer over the sponsor's settings and the ordinary record writer.
// The writer handles vault routing, ordering and spooling.
type EnclaveRecorder struct {
	Store  *EnclaveSettingsStore
	Append func(draft *RecordDraft) ([]*RecordEntryRef, error)
}

// Use the device's already bound writer. The typed body is a vault action,
// distinct from the record projection's prose coordination entries. A device's source stands before it joins a network
// (DESIGN-COMPUTE §11.7's "The device's source"), so each entry takes the record as it is filed: it is refused while the
// device is in no network, and is the network's that the device is in by then.
func (self *Sidecar) EnclaveRecorder(store *EnclaveSettingsStore) (*EnclaveRecorder, error) {
	if store == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	if _, err := self.Record(); err != nil && !errors.Is(err, ErrSidecarStoreLocked) {
		return nil, err
	}
	return &EnclaveRecorder{Store: store, Append: func(draft *RecordDraft) ([]*RecordEntryRef, error) {
		record, err := self.Record()
		if err != nil {
			return nil, err
		}
		return record.writer.Append(draft)
	}}, nil
}

// Resolve the exact saved subject before writing. Replacements cannot
// inherit a previous incarnation's health or stop.
func (self *EnclaveRecorder) current(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveSettingsFile, *protocol.EnclaveEntryBody, error) {
	return self.saved(ctx, target, enclaveKeeperTarget)
}

// The settings of target's enclave and an entry's fields from them, where subject reads target out of them.
func (self *EnclaveRecorder) saved(ctx context.Context, target EnclaveLifecycleTarget,
	subject func(*EnclaveSettingsFile, *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error)) (*EnclaveSettingsFile, *protocol.EnclaveEntryBody, error) {
	if self == nil || self.Store == nil || self.Append == nil {
		return nil, nil, ErrEnclaveSettingsUnavailable
	}
	place, err := self.Store.place()
	if err != nil {
		return nil, nil, err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, nil, ErrEnclaveSettingsWriter
	}
	read, err := self.Store.readAt(ctx, place, target.EnclaveId)
	if err != nil {
		return nil, nil, err
	}
	actual, bootstrap, err := subject(read.File, self.Store.settings)
	if err != nil {
		return nil, nil, err
	}
	if actual != target {
		return nil, nil, ErrEnclaveSettingsConflict
	}
	return read.File, &protocol.EnclaveEntryBody{
		EnclaveId: target.EnclaveId.Bytes(), Incarnation: target.Incarnation,
		SidecarId: target.SidecarId.Bytes(), Role: uint32(bootstrap.GetRole()), Provider: read.File.Provider,
	}, nil
}

// Validate before calling the writer, including on a capture that will be spooled.
func (self *EnclaveRecorder) write(ctx context.Context, body *protocol.EnclaveEntryBody, runId *Id) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := RecordBodyValidate(RecordKindEnclave, body); err != nil {
		return err
	}
	_, err := self.Append(&RecordDraft{
		Kind: RecordKindEnclave, Source: RecordSourceObserved, RunId: runId, NoSession: runId == nil, Body: body,
	})
	return err
}

// A loss and a balance suspension remain distinguishable from a person or
// a run asking to stop. A run can never stop the network's mail indexer.
func (self *EnclaveRecorder) Stop(ctx context.Context, target EnclaveLifecycleTarget, reason EnclaveStopRecord) error {
	// an incarnation that was admitted and never said that it runs may run all the same, and be stopped or lost
	file, body, err := self.saved(ctx, target, enclaveAdmittedTarget)
	if err != nil {
		return err
	}
	if reason.Cause != EnclaveStopRun && reason != (EnclaveStopRecord{Cause: reason.Cause}) {
		return ErrSidecarActionInvalid
	}
	body.Event = enclaveRecordStop
	var runId *Id
	switch reason.Cause {
	case EnclaveStopPerson:
		body.Cause = enclaveRecordPerson
	case EnclaveStopRun:
		if file.Role != "agents" || reason.RunId == (Id{}) {
			return ErrSidecarActionInvalid
		}
		body.Cause = recordEnclaveCauseRun
		body.CauseRunId = reason.RunId.Bytes()
		body.CauseRunTainted = reason.Tainted
		runId = &reason.RunId
	case EnclaveStopBalance:
		body.Cause = enclaveRecordBalance
	case EnclaveStopLoss:
		body.Event, body.Cause = enclaveRecordLost, enclaveRecordLoss
	default:
		return ErrSidecarActionInvalid
	}
	return self.write(ctx, body, runId)
}

// A running record follows the approving device's own role checks. The
// dedicated room has no per-enclave evidence. Its provider and absent
// attestation convey that fact without manufacturing an attestation.
func (self *EnclaveRecorder) Running(ctx context.Context, target EnclaveLifecycleTarget, ready EnclaveReadiness) error {
	file, body, err := self.current(ctx, target)
	if err != nil {
		return err
	}
	state := file.Incarnation(target.Incarnation)
	if state == nil || state.Step != EnclaveStepRunning || !ready.RoleReady(protocol.EnclaveRole(body.Role)) {
		return errors.New("enclave role is not ready for a running record")
	}
	attestation, err := state.AttestationResult()
	if err != nil {
		return err
	}
	if file.Provider == EnclaveProviderCathedral {
		if file.Label != "" || attestation != nil {
			return ErrEnclaveSettingsConflict
		}
	} else if attestation == nil || attestation.GetProvider() != file.Provider ||
		attestation.GetLabel() == "" || attestation.GetLabel() != file.Label || !enclaveNoUnknownFields(attestation) {
		return ErrEnclaveSettingsConflict
	}
	body.Event, body.Attestation = enclaveRecordRunning, attestation
	return self.write(ctx, body, nil)
}

// The person's removal of the enclave, its last entry, under the kind 22 decision approvalId, zero where the wizard's own
// confirmation removed it. Written while its settings still say what it was, and what a removed enclave is known by from
// then on (EnclaveProvisioner.revokeRemoved). One that never had a guest admitted names no sidecar.
func (self *EnclaveRecorder) Removed(ctx context.Context, target EnclaveLifecycleTarget, approvalId Id) error {
	_, body, err := self.saved(ctx, target, enclaveRemovalSubject)
	if err != nil {
		return err
	}
	if target.SidecarId == target.EnclaveId {
		body.SidecarId = nil
	}
	if approvalId != (Id{}) {
		body.ApprovalId = approvalId.Bytes()
	}
	body.Event, body.Cause = enclaveRecordRemove, enclaveRecordPerson
	return self.write(ctx, body, nil)
}

// The person's removal of an own-cloud enclave whose first guest's admission was asked for and has not come: no settings
// hold it yet, so the entry's fields are its stack's. One admitted later is known by this entry alone.
func (self *EnclaveRecorder) RemovedUnadmitted(ctx context.Context, target EnclaveLifecycleTarget, role protocol.EnclaveRole, provider string) error {
	if self == nil || self.Store == nil || self.Append == nil {
		return ErrEnclaveSettingsUnavailable
	}
	place, err := self.Store.place()
	if err != nil {
		return err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return ErrEnclaveSettingsWriter
	}
	return self.write(ctx, &protocol.EnclaveEntryBody{
		EnclaveId: target.EnclaveId.Bytes(), Incarnation: target.Incarnation, SidecarId: target.SidecarId.Bytes(),
		Role: uint32(role), Provider: provider, Event: enclaveRecordRemove, Cause: enclaveRecordPerson,
	}, nil)
}

// The enclaves whose removal one of the member's ordinary devices recorded. An enclave's agents write to the same vault
// and never say so.
func enclaveRecordedRemovals(entries []*RecordReadEntry, own func(writer Id) bool) []Id {
	removed := []Id{}
	for _, entry := range entries {
		if !entry.matchesKind([]RecordKind{RecordKindEnclave}) || entry.Flagged {
			continue
		}
		body := enclaveEntryBodyOf(entry)
		if body == nil || body.GetEvent() != enclaveRecordRemove {
			continue
		}
		writer, err := IdFromBytes(entry.Header.Header.GetWriterSidecarId())
		if err != nil || !own(writer) {
			continue
		}
		enclaveId, err := IdFromBytes(body.GetEnclaveId())
		if err == nil && !slices.Contains(removed, enclaveId) {
			removed = append(removed, enclaveId)
		}
	}
	return removed
}
