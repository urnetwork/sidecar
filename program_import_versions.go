//go:build !ios_extension && !sidecar_http

// Get creates a program. Update and Remove replace the approved program
// version without granting trust, rewriting a run or closing a thread.
package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"
)

// A snapshot can be shared by two devices. The signed program, source and
// exact setup identity must still match the member's current version.
func (self *ProgramSettings) importVersion(ctx context.Context, ref *ProgramImportReference) (*ProgramVersion, error) {
	if self == nil || ref == nil || ref.Removed || !ref.installed() {
		return nil, ErrProgramImportChanged
	}
	// Outside the personal program service, the host can exercise its own
	// detached install path with no writer or access to a member's vault.
	if self.importStore == nil {
		return nil, nil
	}
	view, err := self.importStore.DefinitionSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	var result *ProgramVersion
	for _, version := range view.Versions {
		p := version.Program
		if p.Kind != ProgramKindImport || p.Name != ref.Name || p.Import == nil || p.Import.Removed {
			continue
		}
		if result != nil || version.Source != RecordSourceApprover || p.Import.Enclave != ref.Enclave || p.Import.Snapshot != ref.Snapshot ||
			!proto.Equal(p.Import.detail(), ref.detail()) {
			return nil, ErrProgramImportChanged
		}
		result = version
	}
	if result == nil {
		return nil, ErrProgramImportChanged
	}
	return result, nil
}

// A removed version never returns to service through an old approval. A
// replacement can change its expected settings only on a different pin.
func validImportTransition(previous, current *ProgramImportReference) bool {
	if !previous.installed() || previous.Removed || !current.installed() || previous.Name != current.Name ||
		previous.Fields.Source != current.Fields.Source || previous.Fields.Ref != current.Fields.Ref ||
		(previous.Fields.Featured == nil) != (current.Fields.Featured == nil) {
		return false
	}
	if current.Removed {
		return proto.Equal(previous.detail(), current.detail())
	}
	return current.Enclave != previous.Enclave && current.Fields.UpdateOf == previous.Fields.Commit && current.Fields.Commit != previous.Fields.Commit
}

// Use the same sealed direct journal as Get. The writer rechecks the
// selected predecessor inside its write lock, including unpushed edits.
func (self *ProgramStore) replaceImport(ctx context.Context, previous *ProgramVersion, state *ProgramImportProgress) error {
	if previous == nil || previous.EntryId == (Id{}) || previous.Program == nil || previous.Program.Kind != ProgramKindImport ||
		state == nil || !validImportTransition(previous.Program.Import, state.Reference) {
		return ErrProgramImportChanged
	}
	next := previous.Program.clone()
	if state.Reference.Removed {
		next.Import = state.Reference.clone()
	} else {
		fresh, err := state.definition(previous.Program.Id, &self.settings)
		if err != nil {
			return err
		}
		next.Import = fresh.Import
		next.Entry = fresh.Entry
		next.Agents = fresh.Agents
	}
	_, err := self.putProgramVersion(ctx, &ProgramPutArgs{Program: next, Replaces: &previous.EntryId, Source: RecordSourceApprover, Confirmed: true, NoPending: true})
	if err != nil {
		return err
	}
	state.programId = next.Id
	return nil
}
