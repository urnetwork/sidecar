//go:build !ios_extension && !sidecar_http

// A refinement write requires the owner's pinned signing authority. A browser asks for the person's passkey too, whichever
// way it goes: refined runs cost more and may show a provider the work, and plain ones no longer ask before each outward act.
package sidecar

import (
	"context"
	"encoding/json"
)

// Bind both phases to this member's program and approval-capable device, using the same
// signing and enrollment checks as edits to the person's own instructions.
func (self *Sidecar) RefineProgram(ctx context.Context, origin *MemberHarnessConfigUpdateArgs, args *ProgramRefineArgs) (*ProgramRefineView, error) {
	if args == nil || args.Program == (Id{}) {
		return nil, ErrProgramInvalid
	}
	if args.Review != "" {
		if err := checkHarnessConfigConfirmation(origin); err != nil {
			return nil, err
		}
	}
	owner, err := self.harnessInstructionsOwner()
	if err != nil {
		return nil, err
	}
	readCtx, cancel := self.harnessInstructionsOwnerContext(ctx, owner)
	defer cancel()
	config, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	place, defaults, err := config.place()
	if err != nil {
		return nil, err
	}
	if defaults != nil || !owner.scope.owns(place) || !place.authority.ApprovalCapable(place.sidecarId) {
		return nil, ErrHarnessConfigRefused
	}
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	version, err := store.Get(readCtx, args.Program)
	if err != nil {
		return nil, err
	}
	if version == nil || version.Program == nil || version.Program.Id != args.Program {
		return nil, ErrProgramNotFound
	}
	configRead, err := config.readAt(readCtx, place)
	if err != nil {
		return nil, err
	}
	current, err := programRefineRead(configRead, args.Program)
	if err != nil {
		return nil, err
	}
	view := &ProgramRefineView{Program: args.Program, Enabled: current != nil}
	choice, err := self.programRefineChoice(readCtx, version.Program, args, view)
	if err != nil {
		return nil, err
	}
	if err := self.withHarnessInstructionsBinding(readCtx, owner, nil); err != nil {
		return nil, err
	}
	if args.Review == "" {
		view.Review, err = view.review(configRead, version.EntryId, choice)
		return view, err
	}
	if err := self.writeProgramRefinement(readCtx, owner, config, place, view, version.Program.Name, version.EntryId, choice, args.Review); err != nil {
		return nil, err
	}
	view.Enabled = choice != nil
	return view, nil
}

// Writes the reviewed choice for the program's version entry through the owner's guard.
func (self *Sidecar) writeProgramRefinement(ctx context.Context, owner *harnessInstructionsOwner, config *MemberHarnessConfig, place *memberHarnessConfigPlace,
	view *ProgramRefineView, name string, entry Id, choice *programRefinement, review string) error {
	saving, err := view.saving(name, entry, choice)
	if err != nil {
		return err
	}
	_, err = self.writeHarnessMemberFile(ctx, owner, config, place, MemberHarnessConfigPath, saving, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return view.edit(read, entry, choice, review)
	})
	return err
}

// What a browser's passkey confirms: the program and its version, and the model with what its provider could see, or that
// its runs are refined no longer.
func (self *ProgramRefineView) saving(name string, entry Id, choice *programRefinement) (*harnessSaving, error) {
	content, err := json.Marshal([]any{self.Program, entry, choice, self.Disclosure})
	if err != nil {
		return nil, err
	}
	return &harnessSaving{save: HarnessSaveProgramRefine, content: content, facts: harnessSaveFact(func(facts *harnessSaveFacts) {
		if choice == nil {
			facts.part(HarnessSaveWordRefineOff, "each run of the program is refined no longer").name(ApprovalLineProgram, name)
			return
		}
		facts.part(HarnessSaveWordRefineOn, "each run of the program is refined").name(ApprovalLineProgram, name)
		facts.model(ApprovalLineModel, choice.Model, "")
		if self.Disclosure != "" {
			facts.whole(ApprovalLineDisclosure, self.Disclosure)
		}
	})}, nil
}
