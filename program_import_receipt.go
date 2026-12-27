//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// QD-2215. A local setup result cannot authorize an import. It can
// confirm the seal and billing agent for one verified vault entry.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
)

// A separate opaque file per signed version avoids carrying a mutable
// name, a source location, or the contents of any installed file.
type programImportReceipt struct {
	store     SidecarStore
	key       string
	programId Id
	entryId   Id
}

// Include the enrollment in the filename as well as the sealed store's
// network scope. An updated version must acquire a fresh receipt.
func importReceiptFor(local SidecarStore, network, device Id, scope programVaultScope, version *ProgramVersion) (*programImportReceipt, error) {
	if local == nil || network == (Id{}) || device == (Id{}) || scope.memberId == (Id{}) || scope.vaultId == (Id{}) ||
		version == nil || version.Source != RecordSourceApprover || version.EntryId == (Id{}) ||
		version.WriterSidecarId != device || version.Program == nil || version.Program.Id == (Id{}) ||
		version.Program.Kind != ProgramKindImport || !version.Program.Import.installed() || version.Program.Import.Removed {
		return nil, ErrProgramImportChanged
	}
	digest, err := version.Program.Import.reviewIdentity()
	if err != nil {
		return nil, err
	}
	binding := struct {
		Network   Id
		Device    Id
		Member    Id
		Vault     Id
		Program   Id
		Entry     Id
		Reference ProgramSha256
	}{Network: network, Device: device, Member: scope.memberId, Vault: scope.vaultId, Program: version.Program.Id, Entry: version.EntryId, Reference: digest}
	raw, err := programCanonicalJson(binding)
	if err != nil {
		return nil, err
	}
	dir, err := local.Directory("program-import", "program-import")
	if err != nil {
		return nil, err
	}
	key := ProgramSha256(sha256.Sum256(raw))
	return &programImportReceipt{store: dir, key: key.String(), programId: binding.Program, entryId: binding.Entry}, nil
}

// Read through EOF. Reject truncated, extended, unauthenticated or stale
// data before exposing any portion of a configuration or charge binding.
func (self *programImportReceipt) read(name string, size int) ([]byte, error) {
	f, err := self.store.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, int64(size+1)))
	if err != nil || len(body) != size {
		return nil, ErrSidecarStoreFailed
	}
	return body, nil
}

// Refuse an existing receipt, including a damaged one. The enrollment's
// mutation lock is held across preparation, append and publication.
func (self *programImportReceipt) add(name string, body []byte) error {
	if _, err := self.read(name, len(body)); !errors.Is(err, ErrSidecarStoreAbsent) {
		return ErrProgramImportChanged
	}
	out, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer out.Close()
	n, err := out.Write(body)
	if err != nil {
		return err
	}
	if n != len(body) {
		return io.ErrShortWrite
	}
	if err := out.Commit(); err != nil {
		return err
	}
	stored, err := self.read(name, len(body))
	if err != nil || !bytes.Equal(stored, body) {
		return ErrSidecarStoreFailed
	}
	return nil
}

// The removal marker never grants authority. Its existence, even if
// reading it fails, blocks all further use of this version.
func (self *programImportReceipt) unblocked() error {
	if _, err := self.read(self.key+".removed", sha256.Size); !errors.Is(err, ErrSidecarStoreAbsent) {
		return ErrProgramImportChanged
	}
	return nil
}

// Store only the authenticated installation seal and its unique subject.
func (self *programImportReceipt) save(seal ProgramSha256, agent Id) error {
	if seal == (ProgramSha256{}) || agent == (Id{}) || agent == self.programId || agent == self.entryId {
		return ErrProgramImportChanged
	}
	if err := self.unblocked(); err != nil {
		return err
	}
	return self.add(self.key, append(seal[:], agent[:]...))
}

// A global signed definition on another member device does not convey a
// usable local installation. A tombstone must also survive a full restart.
func (self *programImportReceipt) recover() (ProgramSha256, Id, error) {
	var seal ProgramSha256
	var agent Id
	if err := self.unblocked(); err != nil {
		return seal, agent, err
	}
	data, err := self.read(self.key, len(seal)+len(agent))
	if err != nil {
		return seal, agent, err
	}
	copy(seal[:], data[:len(seal)])
	copy(agent[:], data[len(seal):])
	if seal == (ProgramSha256{}) || agent == (Id{}) || agent == self.programId || agent == self.entryId {
		return ProgramSha256{}, Id{}, ErrProgramImportChanged
	}
	if err := self.unblocked(); err != nil {
		return ProgramSha256{}, Id{}, err
	}
	return seal, agent, nil
}

// Compare the entire installed definition with the latest committed entry.
// Neither a journal-only write nor a same-name replacement is proof.
func (self *programImportOwner) currentVersion(ctx context.Context, version *ProgramVersion) error {
	return self.currentVersionIn(ctx, version, nil)
}

// currentVersion against view, a snapshot of the synced record this step took with nothing but local work since, else
// against one it takes now.
func (self *programImportOwner) currentVersionIn(ctx context.Context, version *ProgramVersion, view *ProgramDefinitionSnapshot) error {
	if err := self.current(ctx); err != nil {
		return err
	}
	if version == nil || version.Program == nil || version.Program.Import == nil || version.Source != RecordSourceApprover ||
		version.WriterSidecarId != self.deviceId || version.Program.Kind != ProgramKindImport || version.EntryId == (Id{}) {
		return ErrProgramImportChanged
	}
	pending, err := self.store.pendingJournal(self.scope.vaultId)
	if err != nil {
		return err
	}
	for _, entry := range pending.entries {
		if entry.isProgram && (entry.program == nil || entry.program.version == nil || entry.program.version.Program == nil || entry.program.version.Program.Id == version.Program.Id) {
			return ErrProgramVersionConflict
		}
	}
	var current *ProgramVersion
	if view == nil {
		current, err = self.settings.importVersion(ctx, version.Program.Import)
	} else if view.Cursor.scope != self.scope {
		return ErrProgramImportChanged
	} else {
		current, err = version.Program.Import.versionIn(view)
	}
	if err != nil {
		return err
	}
	if current == nil || current.EntryId != version.EntryId || current.WriterSidecarId != self.deviceId || current.Program.Id != version.Program.Id {
		return ErrProgramImportChanged
	}
	return self.current(ctx)
}

// Callers must still compare provider evidence, membership, live state
// and the current authenticated budget before permitting an operation.
func (self *programImportOwner) importReceipt(ctx context.Context, version *ProgramVersion) (*ProgramImportProgress, error) {
	return self.importReceiptIn(ctx, version, nil)
}

// importReceipt for a version taken from view just now: the check before the receipt is read rests on view, whose sync
// is this step's own, and the check after it syncs the record again, as every one does.
func (self *programImportOwner) importReceiptIn(ctx context.Context, version *ProgramVersion, view *ProgramDefinitionSnapshot) (*ProgramImportProgress, error) {
	if err := self.currentVersionIn(ctx, version, view); err != nil {
		return nil, err
	}
	receipt, err := importReceiptFor(self.member.LocalStore(), self.networkId, self.deviceId, self.scope, version)
	if err != nil {
		return nil, err
	}
	seal, agent, err := receipt.recover()
	if err != nil {
		return nil, err
	}
	if err := self.currentVersion(ctx, version); err != nil {
		return nil, err
	}
	return &ProgramImportProgress{Reference: version.Program.Import.clone(), Phase: "ready", Seal: seal, programId: receipt.programId,
		installedEntryId: receipt.entryId, billingAgentId: agent}, nil
}

// Called under the approved kind 22 effect, after verification but before
// the first irreversible action. No retry is authorized by this marker.
func (self *programImportOwner) stageImportRemoval(ctx context.Context, entryId Id, before, removed *ProgramImportReference) error {
	if err := self.current(ctx); err != nil {
		return err
	}
	if !validImportTransition(before, removed) || !removed.Removed {
		return ErrProgramImportChanged
	}
	version, err := self.settings.importVersion(ctx, before)
	if err != nil || version == nil || version.EntryId != entryId {
		return ErrProgramImportChanged
	}
	if _, err := self.importReceipt(ctx, version); err != nil {
		return err
	}
	mark, err := removed.reviewIdentity()
	if err != nil {
		return err
	}
	receipt, err := importReceiptFor(self.member.LocalStore(), self.networkId, self.deviceId, self.scope, version)
	if err != nil {
		return err
	}
	if err := receipt.add(receipt.key+".removed", mark[:]); err != nil {
		return err
	}
	return self.currentVersion(ctx, version)
}
