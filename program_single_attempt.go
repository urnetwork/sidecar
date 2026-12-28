//go:build !ios_extension && !sidecar_http

// A switch on the program card controls eligibility for measured attempts (§31.11).
// The execution gates, mentor, trust and member defaults remain independent.
package sidecar

import (
	"context"
	"slices"

	"google.golang.org/protobuf/proto"
)

// Change only the reviewed entry agent and confirm the resulting
// version through a fresh signed read. A lost response never causes an automatic retry.
func (self *ProgramList) SetSingleAttempt(ctx context.Context, id Id, version Id, singleAttempt bool, confirmed bool) (*ProgramPick, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if id == (Id{}) || version == (Id{}) {
		return nil, ErrProgramInvalid
	}
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	store := self.sources.AttemptStore
	if store == nil || self.sources.ValidatePick == nil || self.sources.Put == nil {
		return nil, ErrProgramVaultUnavailable
	}
	reviewed, err := store.definitions(ctx, store.settings.ImportReadTryMaxCount)
	if err != nil {
		return nil, err
	}
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	prior := programVersionIn(reviewed.Versions, id)
	if prior == nil {
		return nil, ErrProgramNotFound
	}
	if prior.EntryId != version {
		return nil, ErrProgramVersionConflict
	}
	pick := programPickOf(prior)
	if pick == nil || pick.Id == "" || *pick.SingleAttempt == singleAttempt {
		return nil, ErrProgramVersionConflict
	}
	program := *prior.Program
	program.Agents = slices.Clone(prior.Program.Agents)
	for i := range program.Agents {
		if program.Agents[i].Spec.Name == program.Entry {
			program.Agents[i].Spec.SingleAttempt = singleAttempt
			break
		}
	}
	// A complete definition compares the name, entry, pairing, trust and other agents
	// as well as the switch. Require the same member and vault on both sides of Put.
	scope := reviewed.Cursor.scope
	read := func(want *Program, entry Id, replaces *Id) (*ProgramVersion, error) {
		snapshot, err := store.definitions(ctx, store.settings.ImportReadTryMaxCount)
		if err != nil {
			return nil, err
		}
		if _, same := snapshot.Cursor.Compare(reviewed.Cursor); !same || self.tagged() {
			return nil, ErrProgramVaultUnavailable
		}
		current := programVersionIn(snapshot.Versions, id)
		if current == nil || current.EntryId != entry {
			return nil, ErrProgramVersionConflict
		}
		expected, err := programBodyOf(want, replaces, &store.settings)
		if err != nil {
			return nil, err
		}
		actual, err := programBodyOf(current.Program, current.Replaces, &store.settings)
		if err != nil {
			return nil, err
		}
		if !proto.Equal(expected, actual) {
			return nil, ErrProgramVersionConflict
		}
		return current, nil
	}
	ref, err := store.put(ctx, &ProgramPutArgs{
		Program: &program, Replaces: &version, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveProgram,
	}, func(vault Id) error {
		if scope.vaultId != vault {
			return ErrProgramVaultUnavailable
		}
		_, err := read(prior.Program, version, prior.Replaces)
		return err
	})
	if err != nil {
		return nil, err
	}
	if ref == nil || ref.EntryId == (Id{}) || ref.EntryId == version || ref.LogId != scope.vaultId || ref.Spooled {
		return nil, ErrProgramVersionConflict
	}
	if err := store.record.Land(ctx, []*RecordEntryRef{ref}); err != nil {
		return nil, err
	}
	saved, err := read(&program, ref.EntryId, &version)
	if err != nil {
		return nil, err
	}
	if saved.Source != RecordSourceApprover || saved.WriterSidecarId != store.record.writer.sidecarId {
		return nil, ErrProgramVersionConflict
	}
	return programPickOf(saved), nil
}
