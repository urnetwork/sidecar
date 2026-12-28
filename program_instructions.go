//go:build !ios_extension && !sidecar_http

// The person's edit of what a program tells one of its agents (DESIGN-COMPUTE §29.13, §41.22). They read the text as
// before Trust (ProgramList.TrustReview) and save theirs over exactly the version they read, as a new version of the
// same program. Everything else stands: its name, its models, its checks and whether it is trusted. A run already going
// keeps the text it started with.
//
// Editing grants nothing. A schedule's approval names the program's bytes, so it is void from the save on, and the next
// occurrence waits until the person approves the program again (§29.10). A template's program reads "changed from" its
// template and is offered updates as a diff alone.
package sidecar

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"
)

// One agent's new instructions over the version the person read.
type ProgramInstructionsChange struct {
	Version Id `json:"version"`
	// "" for the program's entry agent.
	Agent        string `json:"agent,omitempty"`
	Instructions string `json:"instructions"`
}

// What the edit did.
type ProgramInstructionsResult struct {
	ProgramId Id `json:"program_id"`
	// The version that holds the text now.
	Version Id `json:"version"`
	// False where the text was the same already, and nothing was written.
	Changed bool `json:"changed"`
	// The program has a schedule, whose approval this edit voided.
	Reapprove bool `json:"reapprove"`
}

// Saves the change as the person's act. See the file header.
func (self *ProgramList) SetInstructions(ctx context.Context, id Id, change *ProgramInstructionsChange, confirmed bool) (*ProgramInstructionsResult, error) {
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.sources.Put == nil {
		return nil, ErrProgramVaultUnavailable
	}
	if change == nil || change.Version == (Id{}) || !utf8.ValidString(change.Instructions) || strings.ContainsRune(change.Instructions, 0) {
		return nil, ErrProgramInvalid
	}
	if self.settings.InstructionsMaxByteCount < len(change.Instructions) {
		return nil, fmt.Errorf("%w: instructions take at most %d bytes", ErrProgramInvalid, self.settings.InstructionsMaxByteCount)
	}
	version, err := self.trustVersion(ctx, id)
	if err != nil {
		return nil, err
	}
	if version.EntryId != change.Version {
		return nil, ErrProgramTrustChanged
	}
	program := version.Program.clone()
	name := change.Agent
	if name == "" {
		name = program.Entry
	}
	for i := range program.Agents {
		spec := &program.Agents[i].Spec
		if spec.Name != name {
			continue
		}
		if spec.Instructions == change.Instructions {
			return &ProgramInstructionsResult{ProgramId: id, Version: version.EntryId}, nil
		}
		spec.Instructions = change.Instructions
		if err := program.Validate(&self.settings); err != nil {
			return nil, err
		}
		replaces := version.EntryId
		ref, err := self.sources.Put(ctx, &ProgramPutArgs{Program: program, Replaces: &replaces, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveProgram})
		if err != nil {
			return nil, err
		}
		if self.sources.Land != nil {
			// a run started right after this answer reads published versions alone
			if err := self.sources.Land(ctx, []*RecordEntryRef{ref}); err != nil {
				return nil, err
			}
		}
		return &ProgramInstructionsResult{ProgramId: id, Version: ref.EntryId, Changed: true, Reapprove: self.scheduled(ctx, id)}, nil
	}
	return nil, fmt.Errorf("%w: the program has no agent of that name", ErrProgramInvalid)
}

// Whether the program has a schedule that is on, or one that could not be read: the person is told either way.
func (self *ProgramList) scheduled(ctx context.Context, id Id) bool {
	if self.sources.Schedules == nil {
		return false
	}
	schedules, err := self.sources.Schedules(ctx)
	if err != nil {
		return true
	}
	for _, schedule := range schedules {
		if schedule.ProgramId == id && schedule.State != "off" {
			return true
		}
	}
	return false
}
