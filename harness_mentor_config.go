//go:build !ios_extension && !sidecar_http

// A member's mentor choices are separate from standing instructions. A
// program's choice belongs in its signed manifest. An arbitrary agent name
// can never override that manifest.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The act is the person's alone: confirmed on /dev/tty or in an app's UI, with no harness process among the
// caller's ancestors.
var ErrHarnessPersonOnly = errors.New("this is the person's own act, from a terminal or the app with no harness process among its ancestors")

// The confirmed command. An empty scope selects the member's default.
type HarnessMentorParams struct {
	Read             bool   `json:"read,omitempty"`
	Network          string `json:"network,omitempty"`
	Model            string `json:"model"`
	Agent            string `json:"agent,omitempty"`
	Program          string `json:"program,omitempty"`
	AcknowledgeLabel bool   `json:"acknowledge_label,omitempty"`
}

// The keys in the member's harness config.
const (
	harnessDefaultMentorKey = "default_mentor"
	harnessAgentMentorsKey  = "agent_mentors"
)

// Only a model and a separately confirmed change of label can be persisted.
type harnessMentorChoice struct {
	Model            string `json:"model"`
	AcknowledgeLabel bool   `json:"acknowledge_label,omitempty"`
}

// Read together with the person's instructions on one verified snapshot.
type harnessMentorSettings struct {
	model  string
	agents map[string]harnessMentorChoice
}

// The member's choices as their config has them, empty where they made none. A
// file or a key that does not read is an error, not a person with no mentor.
func readHarnessMentors(config *MemberHarnessConfigRead) (*harnessMentorSettings, error) {
	if config == nil || config.Source == MemberHarnessConfigSourceUnreadable {
		return nil, ErrHarnessConfigUnreadable
	}
	settings := &harnessMentorSettings{}
	if raw, ok := config.Key(harnessDefaultMentorKey); ok {
		if json.Unmarshal(raw, &settings.model) != nil {
			return nil, ErrHarnessConfigUnreadable
		}
	}
	if raw, ok := config.Key(harnessAgentMentorsKey); ok {
		if json.Unmarshal(raw, &settings.agents) != nil {
			return nil, ErrHarnessConfigUnreadable
		}
	}
	return settings, nil
}

// Ignores malformed optional settings. A damaged key never opts a person in.
func harnessMentorFromConfig(config *MemberHarnessConfigRead) *harnessMentorSettings {
	settings, err := readHarnessMentors(config)
	if err != nil || settings.model == "" && len(settings.agents) == 0 {
		return nil
	}
	return settings
}

// Apply a member's choice to an owned copy. A default can pair a cheaper
// worker only within its current privacy label. Never reinterpret an existing
// program, a launched child's identity or a caller's explicit choice.
func (self *Harness) mentorForStart(ctx context.Context, spec *HarnessAgentSpec, worker *InferCatalogResolution, settings *harnessMentorSettings) *HarnessAgentSpec {
	if settings == nil || spec.picked || spec.Fallback != "" || spec.Mentor != "" || spec.Parent != nil || spec.Program != nil {
		return spec
	}
	owned := *spec
	if choice, ok := settings.agents[spec.Name]; ok && spec.Name != "" {
		if choice.Model != "none" {
			owned.Mentor = choice.Model
			owned.MentorLabelAcknowledged = choice.AcknowledgeLabel
		}
		return &owned
	}
	if settings.model == "" || settings.model == "none" {
		return spec
	}
	mentor, err := self.modelEntry(ctx, settings.model)
	if err != nil || mentor.Name == worker.Name || harnessMentorElsewhere(mentor, worker) || mentor.Entry.Remote == nil {
		return spec
	}
	price := mentor.Entry.Remote
	if local := worker.Entry.Remote; local != nil {
		if local.InputNanoUsdPerMillion > price.InputNanoUsdPerMillion || local.OutputNanoUsdPerMillion > price.OutputNanoUsdPerMillion ||
			local.InputNanoUsdPerMillion == price.InputNanoUsdPerMillion && local.OutputNanoUsdPerMillion == price.OutputNanoUsdPerMillion {
			return spec
		}
	}
	owned.Mentor = mentor.Name
	return &owned
}

// Update an agent or default without changing other settings. The vault
// checks the confirmed origin, ancestry, writer rights and current version.
func (self *Sidecar) saveHarnessMentor(ctx context.Context, harness *Harness, params *HarnessMentorParams) error {
	if params.Model == "" || params.Agent != "" && params.Program != "" || params.Agent == "" && params.Program == "" && params.AcknowledgeLabel {
		return ErrHarnessSpecInvalid
	}
	choice := harnessMentorChoice{Model: params.Model, AcknowledgeLabel: params.AcknowledgeLabel}
	if params.Model != "none" {
		mentor, err := harness.modelEntry(ctx, params.Model)
		if err != nil {
			return err
		}
		choice.Model = mentor.Name
	}
	if params.Program != "" {
		return self.saveProgramMentor(ctx, harness, params.Program, choice)
	}
	if params.Agent != "" {
		if _, err := ParseAgentName(params.Agent, DefaultSkillSettings()); err != nil {
			return err
		}
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return err
	}
	content, err := json.Marshal(map[string]any{"agent": params.Agent, "choice": choice})
	if err != nil {
		return err
	}
	// without a mentor an agent sends less, so taking one away asks nothing
	saving := &harnessSaving{save: HarnessSaveMentor, content: content, needed: func(*MemberHarnessConfigRead) bool { return choice.Model != "none" },
		facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.agent(params.Agent).model(HarnessSaveFactMentor, choice.Model, "")
		})}
	_, err = store.Update(ctx, (&MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}).of(saving), func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		edit := &MemberHarnessConfigEdit{Path: []string{harnessDefaultMentorKey}}
		if params.Agent != "" {
			edit.Path = []string{harnessAgentMentorsKey, params.Agent}
			data, err := json.Marshal(choice)
			if err != nil {
				return nil, err
			}
			edit.Value = data
		} else if choice.Model != "none" {
			data, err := json.Marshal(choice.Model)
			if err != nil {
				return nil, err
			}
			edit.Value = data
		}
		return []*MemberHarnessConfigEdit{edit}, nil
	})
	if err == nil && params.Agent != "" {
		harness.switchMentor(ctx, params.Agent, choice.Model)
	}
	return err
}

// Version a uniquely named program. Replacing its entry's pairing changes
// the manifest digest and requires a fresh standing approval.
func (self *Sidecar) saveProgramMentor(ctx context.Context, harness *Harness, name string, choice harnessMentorChoice) error {
	store, err := self.ProgramStore()
	if err != nil {
		return err
	}
	versions, err := store.List(ctx)
	if err != nil {
		return err
	}
	var found *ProgramVersion
	for _, version := range versions {
		if version.Program.Name == name || ToolIdNames(name, version.Program.Id) {
			if found != nil {
				return fmt.Errorf("%w: ambiguous program, use its id", ErrProgramInvalid)
			}
			found = version
		}
	}
	if found == nil || strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: unknown program", ErrProgramInvalid)
	}
	program := found.Program.clone()
	for i := range program.Agents {
		spec := &program.Agents[i].Spec
		if spec.Name != program.Entry {
			continue
		}
		spec.Mentor = ""
		spec.MentorLabelAcknowledged = false
		if choice.Model != "none" {
			worker, err := harness.modelEntry(ctx, spec.Model)
			if err != nil {
				return err
			}
			spec.Mentor = choice.Model
			spec.MentorLabelAcknowledged = choice.AcknowledgeLabel
			if err := harness.addMentor(ctx, spec, worker, &harnessToolSet{}, ""); err != nil {
				return err
			}
		}
	}
	return store.PutLanded(ctx, &ProgramPutArgs{Program: program, Replaces: &found.EntryId, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveMentor})
}

// Shared by the SDK and native daemon on their respective host legs.
const HarnessDaemonMethodMentor = "harness.mentor"

// A private view of member settings. Program-specific choices stay in the
// signed program definition and never appear in these defaults.
type HarnessMentors struct {
	Default string            `json:"default,omitempty"`
	Agents  map[string]string `json:"agents"`
}

// Read only the member's mentor names, withholding unrelated configuration.
func (self *Sidecar) HarnessMentors(ctx context.Context) (*HarnessMentors, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	read, err := store.Read(ctx)
	if err != nil {
		return nil, err
	}
	settings, err := readHarnessMentors(read)
	if err != nil {
		return nil, err
	}
	view := &HarnessMentors{Default: settings.model, Agents: map[string]string{}}
	for name, choice := range settings.agents {
		view.Agents[name] = choice.Model
	}
	return view, nil
}

// The app's explicit action uses the same host catalog and approval
// boundaries as the person's command on the daemon.
func (self *Sidecar) SetHarnessMentor(ctx context.Context, params *HarnessMentorParams, confirmed bool) error {
	if !confirmed {
		return ErrHarnessPersonOnly
	}
	if params == nil || params.Read || params.Network != "" {
		return ErrHarnessSpecInvalid
	}
	harness, err := self.Harness()
	if err != nil {
		return err
	}
	return self.saveHarnessMentor(ctx, harness, params)
}
