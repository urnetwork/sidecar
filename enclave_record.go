//go:build !ios_extension && !sidecar_http

// A device's local enclave history (§11.12). Construct kind 57 from the
// verified current file and typed events. Setup data and free-form run names
// are never inputs to the record body. A stop keeps only run id and taint.

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// The event and cause numbers defined by EnclaveEntryBody in record.proto.
const (
	enclaveRecordRunning uint32 = 2
	enclaveRecordStop    uint32 = 3
	enclaveRecordLost    uint32 = 6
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
// distinct from the record projection's prose coordination entries.
func (self *Sidecar) EnclaveRecorder(store *EnclaveSettingsStore) (*EnclaveRecorder, error) {
	if store == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	return &EnclaveRecorder{Store: store, Append: record.writer.Append}, nil
}

// Resolve the exact saved subject before writing. Replacements cannot
// inherit a previous incarnation's health or stop.
func (self *EnclaveRecorder) current(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveSettingsFile, *protocol.EnclaveEntryBody, error) {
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
	actual, bootstrap, err := enclaveAdmittedTarget(read.File, self.Store.settings)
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
	file, body, err := self.current(ctx, target)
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

// The enclave entries of the vault's log in order, and whether the reader holds the whole log. A stream still waiting on
// a pin could hold another stop, so entries of a part tell nothing about a cause.
func (self *RecordReader) enclaveRecords(vaultId Id) ([]*RecordReadEntry, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[vaultId]
	if log == nil || !log.complete {
		return nil, false
	}
	entries := []*RecordReadEntry{}
	for _, entry := range log.ordered {
		if entry.matchesKind([]RecordKind{RecordKindEnclave}) {
			entries = append(entries, entry.clone())
		}
	}
	return entries, true
}
