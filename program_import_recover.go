//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a change to an import left behind when its device went away in the middle of it, which that device's next look
// takes up (§43.7, §43.16). Every such change holds the device's one turn from the person's decision to its end, so what
// lies half done while the turn is free is nobody's any more:
//
//	a setup that did not end               its enclave stops, and what of it reached the vault is erased
//	an update that was signed              the enclave it replaced stops, and its snapshot is erased
//	a removal whose enclave is gone        its snapshot is erased, and its record says so
//	an import signed without its receipt   the receipt is written, from the room's own record
//	an enclave set up and never signed     its machine stops, and it keeps its snapshot: its record may still arrive
//
// None of these starts, installs or approves anything, and each asks for nothing its person did not decide already.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The enclaves a device made for imports, as its own rooms keep them. A source without it leaves nothing to take up.
type programImportKeptRooms interface {
	// Every room this device reserved in this network.
	importRooms() ([]*programImportRoomRecord, error)
	// Stops the room's machine, or its start. A room that has ended already is no failure.
	importStop(ctx context.Context, enclaveId Id) error
	// Ends a setup that did not: its machine stops and the vault loses what reached it.
	importAbandon(ctx context.Context, enclaveId Id) error
	// Drops the local files of snapshots on their way to the vault. Only while no setup runs.
	importSweep() error
}

var _ programImportKeptRooms = (*ProgramImportRooms)(nil)

// What a room's own record and the person's signed record leave to do.
type programImportLeft int

const (
	programImportLeftNothing programImportLeft = iota
	// Its setup did not end.
	programImportLeftSetup
	// It was set up, and no signed record names it: an update replaced it, or it was never signed.
	programImportLeftUnnamed
	// Its signed record names it, and this device has no receipt it can use.
	programImportLeftReceipt
)

// What is left to do with a room, whose row is that of the installed import in it, nil for none.
func (self *programImportRoomRecord) left(row *ProgramImportProgress) programImportLeft {
	switch {
	case row != nil && row.installedEntryId != (Id{}):
		return programImportLeftNothing
	case row != nil && (self.Phase == "ready" || self.Phase == "erased"):
		return programImportLeftReceipt
	case row == nil && (self.Phase == "" || self.Phase == "rollback"):
		return programImportLeftSetup
	case row == nil && self.Phase == "ready":
		return programImportLeftUnnamed
	}
	return programImportLeftNothing
}

// See programImportKeptRooms. A record that does not read holds back no other.
func (self *ProgramImportRooms) importRooms() ([]*programImportRoomRecord, error) {
	store, err := self.records()
	if err != nil {
		return nil, err
	}
	entries, err := store.List("")
	if err != nil {
		return nil, err
	}
	var records []*programImportRoomRecord
	var failures []error
	for _, entry := range entries {
		enclaveId, err := ParseId(entry.Name)
		if err != nil {
			continue
		}
		record, err := self.record(enclaveId)
		if err == nil {
			records = append(records, record)
		} else if !errors.Is(err, ErrProgramImportChanged) {
			failures = append(failures, err)
		}
	}
	return records, errors.Join(failures...)
}

// See programImportKeptRooms.
func (self *ProgramImportRooms) importSweep() error {
	store, err := self.records()
	if err != nil {
		return err
	}
	entries, err := store.List("")
	if err != nil {
		return err
	}
	var failures []error
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name, programImportHeldSnapshot) {
			failures = append(failures, store.Remove(entry.Name))
		}
	}
	return errors.Join(failures...)
}

// See programImportKeptRooms.
func (self *ProgramImportRooms) importStop(ctx context.Context, enclaveId Id) error {
	self.unbind(enclaveId)
	return self.args.stop(ctx, enclaveId)
}

// See programImportKeptRooms.
func (self *ProgramImportRooms) importAbandon(ctx context.Context, enclaveId Id) error {
	record, err := self.record(enclaveId)
	if err != nil {
		return err
	}
	if record.Phase != "" && record.Phase != "rollback" {
		return ErrProgramImportChanged
	}
	return self.abandon(ctx, record)
}

// Stops the machine of an enclave that holds no import, or ends its start, wherever its launch was cut off. An answer
// without an error says that it has ended or that its provider took the stop.
func stopImportRoom(ctx context.Context, lifecycle *EnclaveLifecycle, enclaveId Id) error {
	if lifecycle == nil || lifecycle.Store == nil || lifecycle.Keeper == nil {
		return ErrProgramImportUnavailable
	}
	if lifecycle.finish != nil {
		// it may have come up as its device went away, and only an enclave that is known to run can be stopped
		if err := lifecycle.finish(ctx, enclaveId); err != nil {
			return err
		}
	}
	read, err := lifecycle.Store.Read(ctx, enclaveId)
	if err != nil {
		return err
	}
	if read.File == nil {
		// it never came so far as its settings, or it was removed
		return nil
	}
	if _, _, err := enclaveKeeperTarget(read.File, lifecycle.Store.settings); err == nil {
		card, err := lifecycle.Keeper.Card(ctx, enclaveId)
		if err != nil {
			return err
		}
		switch card.view.GetState() {
		case protocol.EnclaveState_ENCLAVE_STATE_STOPPING, protocol.EnclaveState_ENCLAVE_STATE_STOPPED,
			protocol.EnclaveState_ENCLAVE_STATE_FAILED, protocol.EnclaveState_ENCLAVE_STATE_DELETING, protocol.EnclaveState_ENCLAVE_STATE_DELETED:
			return nil
		case protocol.EnclaveState_ENCLAVE_STATE_RUNNING:
			return lifecycle.stopReviewed(ctx, card.Target, card, EnclaveStopRecord{Cause: EnclaveStopPerson}, nil)
		}
		// it may still come up, so a later look asks again
		return ErrProgramImportUnavailable
	} else if !errors.Is(err, ErrEnclaveSettingsUnavailable) {
		return err
	}
	target, _, err := enclaveRemovalSubject(read.File, lifecycle.Store.settings)
	if err != nil {
		return err
	}
	if lifecycle.Status == nil || lifecycle.RequestStop == nil {
		return ErrProgramImportUnavailable
	}
	status, err := lifecycle.Status(ctx, target)
	if err != nil {
		return err
	}
	if !status.Known {
		return ErrProgramImportUnavailable
	}
	if !status.Starting {
		return nil
	}
	return lifecycle.RequestStop(ctx, target)
}

// The rooms with something left to do, and what. One whose record does not read holds back no other: its error comes
// with them.
func (self *programImportOwner) leftRooms(rooms programImportKeptRooms, items []*ProgramImportProgress) (map[*programImportRoomRecord]programImportLeft, error) {
	records, err := rooms.importRooms()
	rows := map[string]*ProgramImportProgress{}
	for _, item := range items {
		rows[item.Reference.Enclave] = item
	}
	leftovers := map[*programImportRoomRecord]programImportLeft{}
	for _, record := range records {
		if record.MemberId != self.scope.memberId || record.VaultId != self.scope.vaultId {
			// another person's, who signs in here too
			continue
		}
		if left := record.left(rows[record.EnclaveId.String()]); left != programImportLeftNothing && !self.live.halted(record.EnclaveId) {
			leftovers[record] = left
		}
	}
	return leftovers, err
}

// Takes up what a change to an import left when this device went away in the middle of it, each room for at most
// timeout. items is every import of the person's. Does nothing while another change of an import is under way.
func (self *programImportOwner) recoverImports(ctx context.Context, items []*ProgramImportProgress, timeout time.Duration) error {
	rooms, ok := self.provider.source.(programImportKeptRooms)
	if !ok {
		return nil
	}
	leftovers, unread := self.leftRooms(rooms, items)
	if open, err := self.openSetups(); err != nil || len(leftovers)+len(open) == 0 {
		return errors.Join(unread, err)
	}
	if !self.live.mutation.TryLock() {
		return nil
	}
	defer self.live.mutation.Unlock()
	// what was left while another change was under way was that change's
	items, err := self.ListImports(ctx)
	if err != nil {
		return err
	}
	leftovers, unread = self.leftRooms(rooms, items)
	failures := []error{unread, rooms.importSweep()}
	for record, left := range leftovers {
		failures = append(failures, func() error {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return self.recoverRoom(ctx, rooms, items, record, left)
		}())
	}
	return errors.Join(append(failures, self.settleSetups(items))...)
}

// Settles one enclave by what was left of its import: a setup cut off is undone, one its record names gets its receipt
// again, and one no record names is stopped.
func (self *programImportOwner) recoverRoom(ctx context.Context, rooms programImportKeptRooms, items []*ProgramImportProgress, record *programImportRoomRecord, left programImportLeft) error {
	switch left {
	case programImportLeftSetup:
		return rooms.importAbandon(ctx, record.EnclaveId)
	case programImportLeftReceipt:
		i := slices.IndexFunc(items, func(item *ProgramImportProgress) bool { return item.Reference.Enclave == record.EnclaveId.String() })
		return self.recoverInstalled(ctx, record, items[i].Reference)
	case programImportLeftUnnamed:
		replaced, known, err := self.replacedRoom(ctx, items, record.EnclaveId)
		if err != nil {
			return err
		}
		if err := rooms.importStop(ctx, record.EnclaveId); err != nil {
			return err
		}
		if replaced {
			snapshot, ok := agentxSha256(record.Snapshot)
			if !ok {
				return ErrProgramImportChanged
			}
			return self.provider.importErase(ctx, EnclaveLifecycleTarget{EnclaveId: record.EnclaveId}, snapshot)
		}
		if known {
			// once is enough: a person who starts it again under Enclaves means to
			self.live.halt(record.EnclaveId)
		}
	}
	return nil
}

// Whether an update of one of items replaced the import in the enclave, and whether every one of items could say so.
func (self *programImportOwner) replacedRoom(ctx context.Context, items []*ProgramImportProgress, enclaveId Id) (bool, bool, error) {
	known := true
	for _, item := range items {
		if item.installedEntryId == (Id{}) {
			known = false
			continue
		}
		install, err := self.installation(ctx, item.installedEntryId, Id{}, ProgramSha256{})
		if err != nil {
			return false, false, err
		}
		if install.enclaveIds[enclaveId] {
			return item.Reference.Enclave != enclaveId.String(), true, nil
		}
	}
	return false, known, nil
}

// An import that this device installed and holds no usable receipt of: a removal its person approved was cut off, or the
// receipt was never written. Any other is left as it is, unavailable.
func (self *programImportOwner) recoverInstalled(ctx context.Context, record *programImportRoomRecord, reference *ProgramImportReference) error {
	version, err := self.settings.importVersion(ctx, reference)
	if err != nil || version == nil || version.WriterSidecarId != self.deviceId {
		return err
	}
	receipt, err := importReceiptFor(self.member.LocalStore(), self.networkId, self.deviceId, self.scope, version)
	if err != nil {
		return err
	}
	removed, err := receipt.removal(reference)
	if err != nil {
		return err
	}
	if removed == nil {
		if err := self.currentVersion(ctx, version); err != nil {
			return err
		}
		return receipt.rewrite(record, reference)
	}
	lifecycle, err := self.member.EnclaveLifecycle()
	if err != nil || lifecycle == nil || lifecycle.Store == nil {
		return ErrProgramImportUnavailable
	}
	if gone, err := importEnclaveRemoved(ctx, lifecycle, record.EnclaveId); err != nil || !gone {
		return err
	}
	if record.Phase != "erased" {
		snapshot, ok := agentxSha256(record.Snapshot)
		if !ok {
			return ErrProgramImportChanged
		}
		if err := self.provider.importErase(ctx, EnclaveLifecycleTarget{EnclaveId: record.EnclaveId}, snapshot); err != nil {
			return err
		}
	}
	return self.replaceImport(ctx, version, &ProgramImportProgress{Phase: "removed", Reference: removed})
}

// Whether the enclave was removed to its end: its settings go only once its room was seen gone and its cards retired.
func importEnclaveRemoved(ctx context.Context, lifecycle *EnclaveLifecycle, enclaveId Id) (bool, error) {
	read, err := lifecycle.Store.Read(ctx, enclaveId)
	if err != nil {
		return false, err
	}
	return read.File == nil && read.Version != 0, nil
}

// The removal of exactly this version that its person approved and this device began, nil for none. A marker that does
// not read, or is of anything else, is an error: it blocks the version for good.
func (self *programImportReceipt) removal(reference *ProgramImportReference) (*ProgramImportReference, error) {
	mark, err := self.read(self.key+".removed", sha256.Size)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	removed := reference.removal()
	digest, err := removed.reviewIdentity()
	if err != nil || !bytes.Equal(mark, digest[:]) {
		return nil, ErrProgramImportChanged
	}
	return removed, nil
}

// Writes the receipt that the device did not come to after its record was signed, from what the room's setup left. One
// that is there, damaged or not, is never written over.
func (self *programImportReceipt) rewrite(record *programImportRoomRecord, reference *ProgramImportReference) error {
	if _, err := self.read(self.key, len(ProgramSha256{})+len(Id{})); !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	seal, ok := agentxSha256(record.Seal)
	if !ok || record.Phase != "ready" || record.Name != reference.Name || record.EnclaveId.String() != reference.Enclave || record.Snapshot != reference.Snapshot {
		return ErrProgramImportChanged
	}
	return self.save(seal, record.BillingAgentId)
}

// Whether this device stopped the enclave of an import that no signed record names.
func (self *programImportLiveRegistry) halted(enclaveId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.haltedEnclaveIds[enclaveId]
}

// Notes that this process stopped an enclave no signed record names.
func (self *programImportLiveRegistry) halt(enclaveId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.haltedEnclaveIds == nil {
		self.haltedEnclaveIds = map[Id]bool{}
	}
	self.haltedEnclaveIds[enclaveId] = true
}
