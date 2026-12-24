//go:build !ios_extension && !sidecar_http && !js

// A refinement write requires the native owner's pinned signing authority.
package sidecar

import "context"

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
	_, err = self.writeHarnessMemberFile(readCtx, owner, config, place, MemberHarnessConfigPath, nil, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return view.edit(read, version.EntryId, choice, args.Review)
	})
	if err != nil {
		return nil, err
	}
	view.Enabled = choice != nil
	return view, nil
}
