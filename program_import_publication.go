//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A current vault entry and an independent local receipt are both
// required for use. Neither a preview nor a cached listing can publish.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// Only one device transaction can attempt setup, replacement or removal
// through these settings. The writer separately checks the signed history.
// A removal or a replacement during another change is refused, since what its person reviewed may no longer hold; see
// reserveNewImport for a new import.
func (self *programImportOwner) reserveImport(ctx context.Context, previous *ProgramImportReference) (context.Context, func(), error) {
	if err := self.current(ctx); err != nil {
		return nil, nil, err
	}
	if vault, ok := recordProgramVault(self.store.record.writer.auth(), self.deviceId); !ok || vault != self.scope.vaultId {
		return nil, nil, ErrProgramImportUnavailable
	}
	if !self.live.mutation.TryLock() {
		return nil, nil, ErrProgramImportChanged
	}
	release := self.live.mutation.Unlock
	if previous != nil {
		version, err := self.settings.importVersion(ctx, previous)
		if err != nil {
			release()
			return nil, nil, err
		}
		state, err := self.importReceipt(ctx, version)
		if err != nil {
			release()
			return nil, nil, err
		}
		ctx = programImportBillingContext(ctx, state.billingAgentId)
	}
	return ctx, release, nil
}

// The turn of a new import, which waits for a change under way and is given up while its person decides, so two imports
// asked for together both wait on the phone (§43.17; IMP-18). Its name, notices and prices are checked under the turn
// again after the decision, by checkImportApproval.
func (self *programImportOwner) reserveNewImport(ctx context.Context) (context.Context, func(), error) {
	if err := self.current(ctx); err != nil {
		return nil, nil, err
	}
	if vault, ok := recordProgramVault(self.store.record.writer.auth(), self.deviceId); !ok || vault != self.scope.vaultId {
		return nil, nil, ErrProgramImportUnavailable
	}
	turn := &programImportTurn{mutation: &self.live.mutation}
	if err := turn.take(ctx); err != nil {
		return nil, nil, err
	}
	if err := self.current(ctx); err != nil {
		turn.release()
		return nil, nil, err
	}
	return context.WithValue(ctx, programImportTurnKey{}, turn), turn.release, nil
}

// The confirmed update compares the exact version twice, including
// the original billing subject, before and after the replacement.
func (self *programImportOwner) ReplaceImport(ctx context.Context, previous *ProgramImportReference, install func() (*ProgramImportProgress, error)) error {
	if install == nil {
		return ErrProgramImportChanged
	}
	if err := self.current(ctx); err != nil {
		return err
	}
	selected, err := self.settings.importVersion(ctx, previous)
	if err != nil {
		return err
	}
	prior, err := self.importReceipt(ctx, selected)
	if err != nil {
		return err
	}
	// Read while its entry still holds: a published update makes the enclave it replaces nobody's import.
	replaced, err := self.importFacts(ctx, prior, self.importClock().Now().UTC().Format("2006-01"))
	if err != nil {
		return err
	}
	state, err := install()
	if err != nil {
		return err
	}
	if state == nil || state.programId != prior.programId || state.billingAgentId != prior.billingAgentId ||
		state.installedEntryId == prior.installedEntryId || !validImportTransition(previous, state.Reference) {
		return ErrProgramImportChanged
	}
	if err := self.SaveImport(ctx, state); err != nil {
		return err
	}
	if err := replaced.retire(ctx, self.provider.importErase); err != nil {
		return errors.Join(ErrProgramImportReplaced, err)
	}
	return nil
}

// Ends the enclave an update replaced, once the update is published: its machine stops, so it costs nothing more, and
// its snapshot is erased, since the new one replaces it (§43.16; IMP-12). The provider answers a stop before its machine
// has gone, and erases no snapshot of a machine that runs, so the erasure waits for the end. The person's one approval of
// the update names no removal, so its settings stay listed as a stopped enclave, theirs to remove.
func (self *programImportFacts) retire(ctx context.Context, erase func(context.Context, EnclaveLifecycleTarget, ProgramSha256) error) error {
	card, err := self.lifecycle.Keeper.Card(ctx, self.target.EnclaveId)
	if err != nil {
		return err
	}
	if card.Target != self.target {
		return ErrProgramImportChanged
	}
	if card.Running {
		if err := self.lifecycle.stopReviewed(ctx, self.target, card, EnclaveStopRecord{Cause: EnclaveStopPerson}, nil); err != nil {
			return err
		}
		if err := self.awaitEnded(ctx); err != nil {
			return err
		}
	}
	return erase(ctx, self.target, self.observation.snapshot)
}

// Blocks until the enclave's machine has gone, ReplacedEndTimeout at most.
func (self *programImportFacts) awaitEnded(ctx context.Context) error {
	keeper := self.lifecycle.Keeper
	settings := keeper.Store.settings
	timeout := keeper.Clock.After(settings.ReplacedEndTimeout)
	for {
		seen, err := keeper.Observe(ctx, self.target)
		if err != nil {
			return err
		}
		switch seen.View.GetState() {
		case protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_DELETED, protocol.EnclaveState_ENCLAVE_STATE_FAILED:
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return ErrEnclaveRemovalPending
		case <-keeper.Clock.After(settings.ReadinessPollInterval):
		}
	}
}

// A provisional lease can be returned only before any append attempt.
// Keep the original refusal even if releasing the lease also failed.
func (self *programImportOwner) abandonImport(ctx context.Context, state *ProgramImportProgress, failure *error) {
	if *failure == nil || state == nil || state.installedEntryId != (Id{}) || state.rollback == nil {
		return
	}
	if cleanup := self.rollbackImport(ctx, state); cleanup != nil {
		*failure = errors.Join(*failure, cleanup)
	}
}

// Only the typed Get path can append a new reference. Refuse an
// already-installed name before writing a second local subject.
func (self *programImportOwner) saveNewImport(ctx context.Context, state *ProgramImportProgress) (failure error) {
	defer self.abandonImport(ctx, state, &failure)
	if state == nil || state.programId == (Id{}) || state.Reference == nil || !state.Reference.installed() ||
		state.Reference.Fields.UpdateOf != "" || state.Reference.Removed {
		return ErrProgramImportChanged
	}
	program, err := state.definition(state.programId, self.settings)
	if err != nil {
		return err
	}
	return self.publishImport(ctx, nil, program, state)
}

// A replacement keeps its program id and budget. The removal callback
// already holds the exact reviewed authorization and must have staged
// the predecessor-specific tombstone before deleting anything.
func (self *programImportOwner) replaceImport(ctx context.Context, previous *ProgramVersion, state *ProgramImportProgress) (failure error) {
	defer self.abandonImport(ctx, state, &failure)
	if err := self.currentVersion(ctx, previous); err != nil {
		return err
	}
	next, err := self.store.importReplacement(previous, state)
	if err != nil {
		return err
	}
	if next.Import.Removed {
		key, err := importReceiptFor(self.member.LocalStore(), self.networkId, self.deviceId, self.scope, previous)
		if err != nil {
			return err
		}
		proof, err := key.read(key.key+".removed", sha256.Size)
		if err != nil {
			return err
		}
		digest, err := next.Import.reviewIdentity()
		if err != nil || !bytes.Equal(proof, digest[:]) {
			return ErrProgramImportChanged
		}
	} else {
		prior, err := self.importReceipt(ctx, previous)
		if err != nil || prior.billingAgentId != state.billingAgentId {
			return ErrProgramImportChanged
		}
	}
	state.programId = next.Id
	return self.publishImport(ctx, previous, next, state)
}

// The signed append is the boundary for cleanup. A failure after it
// never retries setup, reuses an approval or deletes a committed import.
func (self *programImportOwner) publishImport(ctx context.Context, previous *ProgramVersion, next *Program, state *ProgramImportProgress) error {
	if err := self.current(ctx); err != nil {
		return err
	}
	if next == nil || next.Id == (Id{}) || state == nil || state.installedEntryId != (Id{}) || !next.Import.installed() {
		return ErrProgramImportChanged
	}
	if !next.Import.Removed && (state.Seal == (ProgramSha256{}) || state.billingAgentId == (Id{}) || state.billingAgentId == next.Id) {
		return ErrProgramImportChanged
	}
	args := &ProgramPutArgs{Program: next, Source: RecordSourceApprover, Confirmed: true, NoPending: true, expectedScope: &self.scope, save: HarnessSaveProgram}
	if previous != nil {
		args.Replaces = &previous.EntryId
	}
	entry, err := self.store.put(ctx, args, func(vault Id) error {
		if vault != self.scope.vaultId {
			return ErrProgramImportChanged
		}
		if err := self.current(ctx); err != nil {
			return err
		}
		// appendAtHead is next. A failed write may already have
		// signed the entry, so no later result can return the lease.
		state.rollback = nil
		return nil
	})
	if err != nil {
		return err
	}
	if entry == nil || entry.EntryId == (Id{}) || entry.LogId != self.scope.vaultId || entry.Spooled {
		return ErrProgramImportChanged
	}
	state.installedEntryId = entry.EntryId
	if err := self.current(ctx); err != nil {
		return err
	}
	if !next.Import.Removed {
		version := &ProgramVersion{EntryId: entry.EntryId, Program: next, Source: RecordSourceApprover, WriterSidecarId: self.deviceId}
		key, err := importReceiptFor(self.member.LocalStore(), self.networkId, self.deviceId, self.scope, version)
		if err != nil {
			return err
		}
		if err := key.save(state.Seal, state.billingAgentId); err != nil {
			return err
		}
	}
	if err := self.store.record.Land(ctx, []*RecordEntryRef{entry}); err != nil {
		return err
	}
	if err := self.current(ctx); err != nil {
		return err
	}
	version, err := self.store.Get(ctx, next.Id)
	if err != nil {
		return err
	}
	if version == nil || version.EntryId != entry.EntryId || version.WriterSidecarId != self.deviceId ||
		version.Program == nil || version.Program.Kind != ProgramKindImport || version.Source != RecordSourceApprover ||
		!version.Program.Import.installed() || version.Program.Import.Removed != next.Import.Removed {
		return ErrProgramImportChanged
	}
	if next.Import.Removed {
		return self.current(ctx)
	}
	if err := self.SaveImport(ctx, state); err != nil {
		return err
	}
	return self.bindImportRuntime(ctx, state.Reference.clone())
}

// Confirm a published setup. Receipt creation occurs solely under the
// private writer's transaction and never from caller-provided state.
func (self *programImportOwner) SaveImport(ctx context.Context, state *ProgramImportProgress) error {
	if err := self.current(ctx); err != nil {
		return err
	}
	if state == nil || state.Phase != "ready" || state.installedEntryId == (Id{}) || state.programId == (Id{}) {
		return ErrProgramImportChanged
	}
	version, err := self.settings.importVersion(ctx, state.Reference)
	if err != nil {
		return err
	}
	record, err := self.importReceipt(ctx, version)
	if err != nil {
		return err
	}
	if record.programId != state.programId || record.installedEntryId != state.installedEntryId || record.billingAgentId != state.billingAgentId || record.Seal != state.Seal {
		return ErrProgramImportChanged
	}
	return self.current(ctx)
}

// The newest record of that name whose person removed it, nil where none was. It names no enclave and no snapshot.
func (self *programImportOwner) removedImport(ctx context.Context, name string) (*ProgramImportReference, error) {
	view, err := self.DefinitionSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	newest, err := removedImportVersion(view.Versions, name)
	if err != nil || newest == nil {
		return nil, err
	}
	return newest.Program.Import.clone(), nil
}

// A name can be got and removed more than once. The later removal is the one the person means.
func removedImportVersion(versions []*ProgramVersion, name string) (*ProgramVersion, error) {
	var newest *ProgramVersion
	for _, version := range versions {
		if version == nil || version.Program == nil {
			return nil, ErrProgramImportChanged
		}
		ref := version.Program.Import
		if version.Program.Kind != ProgramKindImport || ref == nil || !ref.Removed || ref.Name != name {
			continue
		}
		if version.Source != RecordSourceApprover || !ref.installed() || version.EntryId == (Id{}) {
			return nil, ErrProgramImportChanged
		}
		if newest == nil || cmp.Or(cmp.Compare(newest.PushTimeMillis, version.PushTimeMillis),
			bytes.Compare(newest.EntryId.Bytes(), version.EntryId.Bytes())) < 0 {
			newest = version
		}
	}
	return newest, nil
}

// Preserve signed references and local withdrawal notices on another
// enrolled reader, without any local provider, setup or action claims.
func (self *programImportOwner) ListImports(ctx context.Context) ([]*ProgramImportProgress, error) {
	// each receipt is held to the record as it stood when the list was begun, and the store is asked again at the end
	look, end := withinRecordSyncOnce(ctx)
	defer end()
	view, err := self.DefinitionSnapshot(look)
	if err != nil {
		return nil, err
	}
	var entries []*ProgramImportProgress
	names := map[string]bool{}
	for _, version := range view.Versions {
		if version == nil || version.Program == nil {
			return nil, ErrProgramImportChanged
		}
		if version.Program.Kind != ProgramKindImport {
			continue
		}
		ref := version.Program.Import
		if version.Source != RecordSourceApprover || !ref.installed() || version.EntryId == (Id{}) {
			return nil, ErrProgramImportChanged
		}
		if ref.Removed {
			continue
		}
		if names[ref.Name] {
			return nil, ErrProgramImportChanged
		}
		names[ref.Name] = true
		row := &ProgramImportProgress{Phase: "unavailable", Reference: ref.clone()}
		if version.WriterSidecarId == self.deviceId {
			if current, err := self.importReceipt(look, version); err == nil {
				row = current
			}
		}
		entries = append(entries, row)
	}
	latest, err := self.DefinitionSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	// another program of the person's may have changed, or an import been published
	if len(latest.Versions) != len(view.Versions) {
		return nil, importMoved("the person's imports", nil)
	}
	for i, v := range latest.Versions {
		if v == nil || v.EntryId != view.Versions[i].EntryId {
			return nil, importMoved("the person's imports", nil)
		}
	}
	return entries, nil
}
