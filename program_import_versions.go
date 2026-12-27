//go:build !ios_extension && !sidecar_http

// Get creates a program. Update and Remove replace the approved program
// version without granting trust, rewriting a run or closing a thread.
package sidecar

import (
	"context"
	"crypto/sha256"
	"strings"

	"google.golang.org/protobuf/proto"
)

// The personal service binds these operations to the enrolled member.
// No store is present in ordinary settings or in a running import.
type programImportStore interface {
	DefinitionSnapshot(ctx context.Context) (*ProgramDefinitionSnapshot, error)
	saveNewImport(ctx context.Context, state *ProgramImportProgress) error
	replaceImport(ctx context.Context, previous *ProgramVersion, state *ProgramImportProgress) error
}

// An installed name identifies exactly one current import. The member
// may reuse a name after a verified removal, on a new independent setup.
func checkNewImportName(versions []*ProgramVersion, name string) error {
	if name == "" {
		return ErrProgramImportChanged
	}
	for _, version := range versions {
		if version == nil || version.Program == nil {
			return ErrProgramImportChanged
		}
		p := version.Program
		if !strings.EqualFold(p.Name, name) {
			continue
		}
		if p.Kind != ProgramKindImport || !p.Import.installed() || !p.Import.Removed || p.Import.Name != p.Name ||
			version.Source != RecordSourceApprover || version.EntryId == (Id{}) {
			return ErrProgramImportChanged
		}
	}
	return nil
}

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
	return ref.versionIn(view)
}

// The member's current version of the import, as view shows it.
func (ref *ProgramImportReference) versionIn(view *ProgramDefinitionSnapshot) (*ProgramVersion, error) {
	if view == nil || ref == nil || ref.Removed || !ref.installed() {
		return nil, ErrProgramImportChanged
	}
	var result *ProgramVersion
	for _, version := range view.Versions {
		if version == nil || version.Program == nil {
			return nil, ErrProgramImportChanged
		}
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

// Whether current sets the import of previous up again (§43.7): the same commit with every choice the same, so nothing
// the person approved changes but the enclave and the snapshot made in it.
func importSetupAgain(previous, current *ProgramImportReference) bool {
	before, after := previous.detail(), current.detail()
	if before == nil || after == nil || before.Import == nil || after.Import == nil || after.Import.UpdateOf != before.Import.Commit {
		return false
	}
	before.Import.UpdateOf, after.Import.UpdateOf = "", ""
	return proto.Equal(before, after)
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
	return current.Enclave != previous.Enclave && current.Fields.UpdateOf == previous.Fields.Commit &&
		(current.Fields.Commit != previous.Fields.Commit || importSetupAgain(previous, current))
}

// Use the same sealed direct journal as Get. The writer rechecks the
// selected predecessor inside its write lock, including unpushed edits.
func (self *ProgramStore) replaceImport(ctx context.Context, previous *ProgramVersion, state *ProgramImportProgress) error {
	next, err := self.importReplacement(previous, state)
	if err != nil {
		return err
	}
	_, err = self.putProgramVersion(ctx, &ProgramPutArgs{Program: next, Replaces: &previous.EntryId, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveProgram})
	if err != nil {
		return err
	}
	state.programId = next.Id
	return nil
}

// The same predecessor and approved definition apply to journal-only
// writes and the enrolled personal service.
func (self *ProgramStore) importReplacement(previous *ProgramVersion, state *ProgramImportProgress) (*Program, error) {
	if previous == nil || previous.EntryId == (Id{}) || previous.Program == nil || previous.Program.Kind != ProgramKindImport ||
		state == nil || !validImportTransition(previous.Program.Import, state.Reference) {
		return nil, ErrProgramImportChanged
	}
	next := previous.Program.clone()
	if state.Reference.Removed {
		next.Import = state.Reference.clone()
	} else {
		fresh, err := state.definition(previous.Program.Id, &self.settings)
		if err != nil {
			return nil, err
		}
		next.Import = fresh.Import
		next.Entry = fresh.Entry
		next.Agents = fresh.Agents
	}
	return next, nil
}

// Compare deterministic field bytes, never protobuf's internal cache or a
// JSON number rounded by transport. The approved detail includes the name
// and entire settings message. The remaining coordinates stay local.
func (self *ProgramImportReference) reviewIdentity() (ProgramSha256, error) {
	if self == nil || self.Fields == nil {
		return ProgramSha256{}, ErrProgramImportChanged
	}
	detail, err := (proto.MarshalOptions{Deterministic: true}).Marshal(self.detail())
	if err != nil {
		return ProgramSha256{}, ErrProgramImportChanged
	}
	raw, err := programCanonicalJson(struct {
		Detail   []byte `json:"detail"`
		Task     string `json:"task"`
		Enclave  string `json:"enclave"`
		Snapshot string `json:"snapshot"`
		Removed  bool   `json:"removed"`
	}{Detail: detail, Task: self.Task, Enclave: self.Enclave, Snapshot: self.Snapshot, Removed: self.Removed})
	if err != nil {
		return ProgramSha256{}, err
	}
	return sha256.Sum256(raw), nil
}
