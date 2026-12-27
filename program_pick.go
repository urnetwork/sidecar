//go:build !ios_extension && !sidecar_http

// Resolve a program’s explicit task and model without inspecting the person’s prompt.
package sidecar

import (
	"context"
	"fmt"
	"slices"
)

// The entry agent's combination on the version displayed in program settings.
// The tag comes from the host picker for this task and id.
type ProgramPick struct {
	Version Id     `json:"version"`
	Task    string `json:"task"`
	Id      string `json:"id"`
	// Present, including false, only when this host can change the attempt setting.
	SingleAttempt *bool `json:"single_attempt,omitempty"`
}

// Return the declared entry model even if a running agent has switched models.
func programPickOf(version *ProgramVersion) *ProgramPick {
	for _, agent := range version.Program.Agents {
		spec := agent.Spec
		if spec.Name != version.Program.Entry {
			continue
		}
		pair := PickerCombination{Worker: spec.Model}
		if spec.Mentor != "" {
			pair.Role, pair.Mentor = "mentor", spec.Mentor
		} else if spec.Fallback != "" {
			pair.Role, pair.Mentor = "fallback", spec.Fallback
		}
		return &ProgramPick{Version: version.EntryId, Task: spec.Task, Id: pair.Id(), SingleAttempt: &spec.SingleAttempt}
	}
	return nil
}

// Change one program's entry agent. Revalidate the offered row against this host
// at commit time and replace only the version the person reviewed. The new
// definition keeps its previous trust and needs its own standing approval.
func (self *ProgramList) SetPick(ctx context.Context, programId Id, pick *ProgramPick, acknowledged bool, confirmed bool) error {
	if !confirmed {
		return ErrProgramConfirmationRequired
	}
	if self.tagged() {
		return ErrProgramTaggedSidecar
	}
	if self.sources.Put == nil || self.sources.ValidatePick == nil {
		return ErrProgramVaultUnavailable
	}
	if pick == nil || pick.SingleAttempt != nil || pick.Version == (Id{}) || PickerTask(pick.Task).Label() == "" {
		return ErrProgramInvalid
	}
	pair, ok := ParsePickerCombination(pick.Id)
	if !ok || pair.Mentor != "" && pick.Task == string(PickerChat) {
		return ErrProgramInvalid
	}
	versions, err := self.sources.Definitions(ctx)
	if err != nil {
		return err
	}
	version := programVersionIn(versions, programId)
	if version == nil {
		return ErrProgramNotFound
	}
	if version.EntryId != pick.Version {
		return fmt.Errorf("%w: the program changed. Open its settings again", ErrProgramInvalid)
	}
	if err := self.sources.ValidatePick(ctx, &InferModelsChange{Picks: map[string]string{pick.Task: pick.Id}, AcknowledgePair: acknowledged}); err != nil {
		return err
	}
	program := *version.Program
	program.Agents = slices.Clone(program.Agents)
	for i := range program.Agents {
		spec := &program.Agents[i].Spec
		if spec.Name != program.Entry {
			continue
		}
		mentor, fallback := "", ""
		switch pair.Role {
		case "mentor":
			mentor = pair.Mentor
		case "fallback":
			fallback = pair.Mentor
		}
		if spec.Task == pick.Task && spec.Model == pair.Worker && spec.Mentor == mentor && spec.Fallback == fallback && (mentor == "" || !acknowledged || spec.MentorLabelAcknowledged) {
			return nil
		}
		spec.Task, spec.Model = pick.Task, pair.Worker
		spec.Mentor, spec.Fallback = mentor, fallback
		spec.MentorLabelAcknowledged = mentor != "" && acknowledged
		replaces := version.EntryId
		ref, err := self.sources.Put(ctx, &ProgramPutArgs{Program: &program, Replaces: &replaces, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveProgram})
		if err != nil || self.sources.Land == nil {
			return err
		}
		// a run reads published versions alone: one started right after this answer would still take the model, and
		// the price, the person just replaced
		return self.sources.Land(ctx, []*RecordEntryRef{ref})
	}
	return ErrProgramInvalid
}
