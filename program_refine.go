//go:build !ios_extension && !sidecar_http

// Refined runs (§31.14.1) belong to the program owner's member vault. No manifest, imported
// program, schedule, or model can provide this setting. Both native clients use the same preview.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// A preview can be acted on only while the program, model and owner's vault still match.
var ErrProgramRefineChanged = errors.New("the program or its refining model changed. Review the current cost and disclosure again")

// A request without a review asks what this would change. A review applies that exact choice.
type ProgramRefineArgs struct {
	Program Id     `json:"program"`
	On      bool   `json:"on"`
	Model   string `json:"model,omitempty"`
	Review  string `json:"review,omitempty"`
}

// What to show before the owner confirms and the state immediately after a successful write.
type ProgramRefineView struct {
	Program    Id           `json:"program"`
	Enabled    bool         `json:"enabled"`
	Model      string       `json:"model,omitempty"`
	Label      ComputeLabel `json:"label,omitempty"`
	Disclosure string       `json:"disclosure,omitempty"`
	Cost       string       `json:"cost,omitempty"`
	Approval   string       `json:"approval,omitempty"`
	Review     string       `json:"review,omitempty"`
}

// The chosen effort and provider pin, kept outside the exported program.
type programRefinement struct {
	Model           string       `json:"model"`
	Label           ComputeLabel `json:"label"`
	ProviderModelId string       `json:"providerModelId,omitempty"`
}

// A new program id, including a fresh import, has no such key.
func programRefinePath(id Id) []string {
	return []string{"programs", id.String(), "refine"}
}

// Never take a preference from an unreadable or partially verified config.
func programRefineRead(config *MemberHarnessConfigRead, id Id) (*programRefinement, error) {
	if config == nil || config.Gap != "" {
		return nil, ErrHarnessConfigUnavailable
	}
	data, ok := config.Key(programRefinePath(id)...)
	if !ok {
		return nil, nil
	}
	held := &programRefinement{}
	if json.Unmarshal(data, held) != nil || held.Model == "" {
		return nil, ErrHarnessConfigShape
	}
	return held, nil
}

// Keep consent tied to the canonical effort and to the actual model behind a provider's name.
func programRefinePin(selection *InferCatalogResolution) programRefinement {
	pin := programRefinement{Model: selection.Name, Label: selection.Entry.Label}
	if selection.Entry.Remote != nil {
		pin.ProviderModelId = selection.Entry.Remote.ProviderModelId
	}
	return pin
}

// Hash the exact wording, version, current choice and selected model. The digest is a stale
// preview check. The owner's confirmation and the authority of the signer are checked separately.
func (self *ProgramRefineView) review(config *MemberHarnessConfigRead, entry Id, choice *programRefinement) (string, error) {
	current, err := programRefineRead(config, self.Program)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal([]any{config.VaultId, entry, current, choice, self})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// An off request never needs access to a previously selected model or a working provider.
func (self *Sidecar) programRefineChoice(ctx context.Context, program *Program, args *ProgramRefineArgs, view *ProgramRefineView) (*programRefinement, error) {
	if !args.On {
		if args.Model != "" {
			return nil, ErrProgramInvalid
		}
		return nil, nil
	}
	model := args.Model
	if model == "" {
		for _, agent := range program.Agents {
			if agent.Spec.Name == program.Entry {
				model = agent.Spec.Model
				break
			}
		}
	}
	harness, err := self.Harness()
	if err != nil {
		return nil, err
	}
	selection, err := harness.modelEntry(ctx, model)
	if err != nil {
		return nil, err
	}
	chosen := programRefinePin(selection)
	view.Model, view.Label = chosen.Model, chosen.Label
	if view.Label != ComputeLabelLocal {
		registry, err := self.ComputeDisclosureRegistry()
		if err != nil {
			return nil, err
		}
		view.Disclosure, err = registry.Line(selection.Entry.DisclosureId(), "")
		if err != nil || view.Disclosure == "" {
			return nil, ErrProgramRefineChanged
		}
	}
	view.Cost = "About 6 to 8 times a run's tokens and three runs' wait, not measured for this model."
	view.Approval = "A refined run asks you before every outward action. A scheduled run waits for your approval."
	return &chosen, nil
}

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
	_, err = self.writeHarnessMemberFile(readCtx, owner, config, place, MemberHarnessConfigPath, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return view.edit(read, version.EntryId, choice, args.Review)
	})
	if err != nil {
		return nil, err
	}
	view.Enabled = choice != nil
	return view, nil
}

// Recheck the read used to submit even on a concurrent store retry. Keep sibling preferences.
func (self *ProgramRefineView) edit(read *MemberHarnessConfigRead, entry Id, choice *programRefinement, review string) ([]*MemberHarnessConfigEdit, error) {
	expected, err := self.review(read, entry, choice)
	if err != nil {
		return nil, err
	}
	if expected != review {
		return nil, ErrProgramRefineChanged
	}
	edit := &MemberHarnessConfigEdit{Path: programRefinePath(self.Program)}
	if choice != nil {
		edit.Value, err = json.Marshal(choice)
		if err != nil {
			return nil, err
		}
	}
	return []*MemberHarnessConfigEdit{edit}, nil
}

// Read only the verified owner preference. A plain program has no key, including after import.
func (self *Sidecar) programRefineSetting(ctx context.Context, id Id) (*programRefinement, error) {
	config, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	read, err := config.Read(ctx)
	if err != nil {
		return nil, err
	}
	return programRefineRead(read, id)
}

// An enabled program never silently moves to a different label, provider pin or effort.
func (self *Sidecar) programRefiningModel(ctx context.Context, id Id, harness *Harness) (*InferCatalogResolution, error) {
	choice, err := self.programRefineSetting(ctx, id)
	if err != nil || choice == nil {
		return nil, err
	}
	selection, err := harness.modelEntry(ctx, choice.Model)
	if err != nil {
		return nil, err
	}
	if programRefinePin(selection) != *choice {
		return nil, ErrProgramRefineChanged
	}
	if err := harness.router.Check(ctx, &InferRequest{Model: choice.Model}); err != nil {
		return nil, fmt.Errorf("refining model: %w", err)
	}
	return selection, nil
}
