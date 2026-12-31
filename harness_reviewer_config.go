//go:build !ios_extension && !sidecar_http

// The member's confirmed switch. Neither an agent's arguments nor an
// imported manifest can acknowledge a disclosure for this device.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"strings"
)

// The config keys are unrelated to the mentor and the picker's combinations.
const (
	harnessDefaultReviewerKey   = "default_reviewer"
	harnessAgentReviewersKey    = "agent_reviewers"
	HarnessDaemonMethodReviewer = "harness.reviewer"
)

// The edit is private to an app or a confirmed terminal outside a run.
var ErrHarnessReviewPersonOnly = errors.New("only the person may set an independent reviewer")

// The acknowledged disclosure stays on this member's device. A changed
// version or owner cannot inherit a person's earlier approval.
type HarnessReviewDisclosure struct {
	Model   string `json:"model"`
	Id      string `json:"id"`
	Version uint32 `json:"version"`
	Label   string `json:"label"`
}

// Preserve a missing choice separately from an explicit off switch.
func (self *HarnessReviewer) clone() *HarnessReviewer {
	if self == nil {
		return nil
	}
	copy := *self
	return &copy
}

// The caller can safely change a cloned program without altering its source.
func (self *HarnessReviewDisclosure) clone() *HarnessReviewDisclosure {
	if self == nil {
		return nil
	}
	copy := *self
	return &copy
}

// A default or off switch cannot carry disclosure authority.
func harnessReviewChoiceValid(choice *HarnessReviewer, disclosure *HarnessReviewDisclosure) bool {
	if choice == nil || choice.Model == "auto" {
		return disclosure == nil
	}
	name, err := InferParseModelName(choice.Model, DefaultInferSettings())
	if err != nil || name.String() != choice.Model || ProgramPlanModel(choice.Model) {
		return false
	}
	return disclosure == nil || choice.On && disclosure.Model == choice.Model && disclosure.Id == inferDisclosurePrefix+name.Provider &&
		disclosure.Version > 0 && programStandingLabelKnown(disclosure.Label)
}

// Only a signed approver-origin definition may supply a program override.
func (self *Program) hasReviewerChoice() bool {
	for _, agent := range self.Agents {
		if agent.Spec.Reviewer != nil || agent.Spec.ReviewerDisclosure != nil {
			return true
		}
	}
	return false
}

// Only the scope named in the command is changed. Inspection and update are
// bound to the member, policy, price and current config or program version.
type HarnessReviewerParams struct {
	Network  string `json:"network,omitempty"`
	Read     bool   `json:"read,omitempty"`
	Inspect  bool   `json:"inspect,omitempty"`
	Template bool   `json:"template,omitempty"`
	Model    string `json:"model,omitempty"`
	Agent    string `json:"agent,omitempty"`
	Program  string `json:"program,omitempty"`
	Quote    string `json:"quote,omitempty"`
}

// One verified preference with the named provider's acknowledgment.
type harnessReviewChoice struct {
	PlanBinding string                   `json:"plan_binding,omitempty"`
	Reviewer    HarnessReviewer          `json:"reviewer"`
	Disclosure  *HarnessReviewDisclosure `json:"disclosure,omitempty"`
}

// A member's settings snapshot. A malformed present key blocks review
// startup instead of silently disabling it or choosing somebody else.
type harnessReviewSettings struct {
	defaultChoice harnessReviewChoice
	agents        map[string]harnessReviewChoice
	// reads the settings from the vault, where these are the copy that this device keeps, and nil where the vault gave them
	now func(ctx context.Context) (*harnessReviewSettings, error)
}

// Current member's choices. No other part of the config is returned.
type HarnessReviewers struct {
	Default HarnessReviewer            `json:"default"`
	Agents  map[string]HarnessReviewer `json:"agents"`
}

// Read a consistent pair of config values. Reject unknown and duplicate
// keys, noncanonical booleans, absent fields and ambiguous null choices.
func harnessReviewersFromConfig(config *MemberHarnessConfigRead) (*harnessReviewSettings, error) {
	if config == nil || config.Source == MemberHarnessConfigSourceUnreadable {
		return nil, ErrHarnessConfigUnreadable
	}
	settings := &harnessReviewSettings{defaultChoice: harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: true}}, agents: map[string]harnessReviewChoice{}}
	decode := func(raw []byte, value any) bool {
		if jsonv2.Unmarshal(raw, value, jsonv2.RejectUnknownMembers(true)) != nil {
			return false
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return false
		}
		want, err := CanonicalJson(encoded)
		if err != nil {
			return false
		}
		got, err := CanonicalJson(raw)
		return err == nil && string(got) == string(want)
	}
	if raw, ok := config.Key(harnessDefaultReviewerKey); ok {
		if !decode(raw, &settings.defaultChoice) || !settings.defaultChoice.valid() {
			return nil, ErrHarnessConfigUnreadable
		}
	}
	if raw, ok := config.Key(harnessAgentReviewersKey); ok {
		if !decode(raw, &settings.agents) || settings.agents == nil {
			return nil, ErrHarnessConfigUnreadable
		}
		for name, choice := range settings.agents {
			if _, err := ParseAgentName(name, DefaultSkillSettings()); err != nil || !choice.valid() {
				return nil, ErrHarnessConfigUnreadable
			}
		}
	}
	return settings, nil
}

// Read the verified member's independent review switches.
func (self *Sidecar) HarnessReviewers(ctx context.Context) (*HarnessReviewers, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	config, err := store.Read(ctx)
	if err != nil {
		return nil, err
	}
	settings, err := harnessReviewersFromConfig(config)
	if err != nil {
		return nil, err
	}
	return settings.view(), nil
}

// The login proof stays inside the member's settings.
func (self *harnessReviewSettings) view() *HarnessReviewers {
	view := &HarnessReviewers{Default: self.defaultChoice.Reviewer, Agents: map[string]HarnessReviewer{}}
	for name, choice := range self.agents {
		view.Agents[name] = choice.Reviewer
	}
	return view
}

// The rendered cost and current disclosure belong to this one edit. A
// named model uses its full name even when the caller supplied an alias.
type HarnessReviewerPreview struct {
	Template         bool                     `json:"template,omitempty"`
	Choice           HarnessReviewer          `json:"choice"`
	Summary          string                   `json:"summary"`
	Quote            string                   `json:"quote"`
	WorstCaseNanoUsd uint64                   `json:"worst_case_nano_usd"`
	Disclosure       *HarnessReviewDisclosure `json:"disclosure,omitempty"`
	// The pill of a reviewer the person names; none for auto, which never goes below the workers' own.
	Tier ModelTier `json:"tier,omitempty"`
	// The model Auto takes now for the open agent or the program named, and whether it shares the worker's family
	// because no other is allowed. Empty for a scope that names no worker yet.
	Auto       string `json:"auto,omitempty"`
	SameFamily bool   `json:"same_family,omitempty"`
}

// The reviewer sheet: the model, and for Auto the one it takes now, before the person turns it on.
func (self *HarnessReviewerPreview) sheet(where, cost string) string {
	choice := self.Choice.Model
	if self.Auto != "" {
		choice += ", now " + self.Auto + ","
	}
	if self.SameFamily {
		cost = programReviewerSameFamilyText + " " + cost
	}
	return fmt.Sprintf("Use %s for independent review before delivery for %s? Only the task, the result and the evidence. Never the conversation. %s", choice, where, cost)
}

// Resolves Auto as the scope's next run would, so the person reads the model before turning it on (§49.10). False
// where the scope names no worker yet, or none can check it now: the sheet then names Auto alone.
func (self *Sidecar) reviewerAuto(ctx context.Context, edit *harnessReviewerEdit) (string, bool, uint64, bool) {
	harness, err := self.Harness()
	if err != nil {
		return "", false, 0, false
	}
	auto := HarnessReviewer{Model: "auto", On: true}
	if edit.program != nil {
		program := edit.program.Program.clone()
		names := make([]string, 0, len(program.Agents))
		for _, agent := range program.Agents {
			names = append(names, agent.Spec.Model)
		}
		for i := range program.Agents {
			spec := &program.Agents[i].Spec
			if spec.Name != program.Entry {
				continue
			}
			spec.Reviewer, spec.ReviewerDisclosure = &auto, nil
			card, err := self.programReviewer(ctx, harness, spec, names)
			return card.Model, card.SameFamily, card.WorstCaseNanoUsd, err == nil && card.Model != ""
		}
		return "", false, 0, false
	}
	agent := harness.personAgent(edit.Params.Agent)
	if agent == nil {
		return "", false, 0, false
	}
	pick, err := harness.selectDeliveryReviewer(ctx, agent.spec, []string{agent.currentModel()}, agent.run, &harnessReviewChoice{Reviewer: auto}, nil, true)
	if err != nil {
		return "", false, 0, false
	}
	worst := uint64(0)
	if harnessRunBudgetBinds(pick.selection.Entry) {
		if harness.runBudgets == nil {
			return "", false, 0, false
		}
		held, ok := harness.runBudgets.WorstCase(pick.selection.Entry)
		if !ok || held > math.MaxUint64/2 {
			return "", false, 0, false
		}
		worst = held
	}
	return pick.selection.Name, pick.sameFamily, worst, true
}

// The person's own open agent of this name, nil for none.
func (self *Harness) personAgent(name string) *harnessAgent {
	if name == "" {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, agent := range self.agents {
		if agent.cardName() == name && agent.parent == nil && agent.run != nil && !agent.isClosed() {
			return agent
		}
	}
	return nil
}

// Internal state behind the preview. None of these ids are accepted from
// the caller. The expected predecessor is checked again by both stores.
type harnessReviewerEdit struct {
	Params       HarnessReviewerParams
	View         HarnessReviewerPreview
	Vault        Id
	Version      uint64
	ProgramEntry Id
	Serving      string
	config       *MemberHarnessConfig
	program      *ProgramVersion
}

// The reviewer's price on its sheet: one check, and the two a run holds.
func harnessReviewCostText(worst uint64) string {
	return fmt.Sprintf("Up to %s a check. The run holds %s at its start.", approvalComputeUsd(worst), approvalComputeUsd(2*worst))
}

// Match a program once, with no first-name-wins fallback on ambiguity.
func (self *Sidecar) reviewProgram(ctx context.Context, name string) (*ProgramVersion, error) {
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	versions, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	var found *ProgramVersion
	for _, version := range versions {
		if version.Program.Name == name || ToolIdNames(name, version.Program.Id) {
			if found != nil {
				return nil, fmt.Errorf("%w: select the program by id", ErrProgramInvalid)
			}
			found = version
		}
	}
	if found == nil {
		return nil, ErrProgramNotFound
	}
	return found, nil
}

// Read the model and price from the same checked catalog as the run. The
// reviewed quote includes the provider's current signed disclosure text.
func (self *Sidecar) reviewerEdit(ctx context.Context, params *HarnessReviewerParams) (*harnessReviewerEdit, error) {
	if params == nil || params.Read || params.Network != "" || params.Model == "" || params.Agent != "" && params.Program != "" {
		return nil, ErrHarnessSpecInvalid
	}
	if params.Template && (!params.Inspect || params.Agent != "" || params.Program != "" || params.Quote != "") {
		return nil, ErrHarnessSpecInvalid
	}
	edit := &harnessReviewerEdit{Params: *params}
	edit.Params.Inspect = false
	edit.Params.Quote = ""
	where := "unattended runs"
	if params.Template {
		where = "the proposed program"
		edit.View.Template = true
	}
	if params.Program != "" {
		found, err := self.reviewProgram(ctx, params.Program)
		if err != nil {
			return nil, err
		}
		edit.program = found
		edit.ProgramEntry = found.EntryId
		where = fmt.Sprintf("program %q", found.Program.Name)
	} else {
		if params.Agent != "" {
			if _, err := ParseAgentName(params.Agent, DefaultSkillSettings()); err != nil {
				return nil, err
			}
			where = fmt.Sprintf("new runs of agent %q", params.Agent)
		}
		store, err := self.MemberHarnessConfig()
		if err != nil {
			return nil, err
		}
		read, err := store.Read(ctx)
		if err != nil {
			return nil, err
		}
		if _, err := harnessReviewersFromConfig(read); err != nil {
			return nil, err
		}
		if read.VaultId == (Id{}) {
			return nil, ErrHarnessConfigUnreadable
		}
		edit.config = store
		edit.Vault = read.VaultId
		edit.Version = read.Version
	}
	view := &edit.View
	view.Choice = HarnessReviewer{On: params.Model != "none", Model: "auto"}
	view.Summary = "Turn off independent review for " + where + "?"
	disclosure := ""
	if view.Choice.On {
		cost := "Two checks are held from the run budget at the selected model's price."
		if params.Model != "auto" {
			harness, err := self.Harness()
			if err != nil {
				return nil, err
			}
			model, err := harness.modelEntry(ctx, params.Model)
			if err != nil {
				return nil, err
			}
			if harnessReviewPrivacy(model) == 0 {
				return nil, ErrHarnessReviewUnavailable
			}
			view.Choice.Model = model.Name
			view.Tier = model.Entry.modelTier()
			if model.Entry.Kind == InferCatalogKindKey {
				// a person's own key reviews nothing yet
				return nil, ErrHarnessReviewUnavailable
			}
			if model.Entry.Kind == InferCatalogKindPlan {
				if harness.router == nil || model.Alias || params.Template || params.Program != "" || !planLoginIdKnown(model.Entry.Provider) {
					return nil, ErrHarnessReviewUnavailable
				}
				_, edit.Serving = model.Entry.planReviewFamily(self.inferCurrentPolicy())
				if edit.Serving == "" {
					return nil, ErrHarnessReviewUnavailable
				}
				if err := harness.router.Check(inferCheckWithoutAsking(ctx), &InferRequest{Model: model.Name}); err != nil {
					return nil, err
				}
			}
			if model.Entry.Remote != nil {
				edit.Serving = model.Entry.Remote.ProviderModelId
			}
			if harnessRunBudgetBinds(model.Entry) {
				if harness.runBudgets == nil {
					return nil, ErrHarnessReviewUnavailable
				}
				worst, ok := harness.runBudgets.WorstCase(model.Entry)
				if !ok || worst > math.MaxUint64/2 {
					return nil, ErrHarnessReviewUnavailable
				}
				view.WorstCaseNanoUsd = worst
			}
			cost = harnessReviewCostText(view.WorstCaseNanoUsd)
			if model.Entry.Kind != InferCatalogKindLocal {
				registry, err := self.ComputeDisclosureRegistry()
				if err != nil {
					return nil, err
				}
				id := model.Entry.DisclosureId()
				current, err := registry.Disclosure(id)
				if err != nil || current.Label != model.Entry.Label || current.Version() == 0 {
					return nil, ErrHarnessReviewUnavailable
				}
				view.Disclosure = &HarnessReviewDisclosure{Model: model.Name, Id: id, Label: string(current.Label), Version: current.Version()}
				disclosure = ApprovalPrintable(current.Text("en").Summary)
				if strings.TrimSpace(disclosure) == "" {
					return nil, ErrHarnessReviewUnavailable
				}
			}
		}
		if view.Choice.Model == "auto" && !params.Template {
			if model, same, worst, ok := self.reviewerAuto(ctx, edit); ok {
				view.Auto, view.SameFamily, view.WorstCaseNanoUsd = model, same, worst
				cost = harnessReviewCostText(worst)
			}
		}
		view.Summary = view.sheet(where, cost)
		if disclosure != "" {
			view.Summary += " " + disclosure
		}
	}
	quote, err := edit.quote()
	if err != nil {
		return nil, err
	}
	view.Quote = quote
	return edit, nil
}

// The program with the person's choice on its entry agent. An installed
// template is sealed over its agents, so one that still matched its install
// is sealed again: this switch is a change its person confirmed. A template
// anything else had changed keeps the seal it no longer matches.
func (self *harnessReviewerEdit) reviewed() *Program {
	held := self.program.Program
	program := held.clone()
	for i := range program.Agents {
		spec := &program.Agents[i].Spec
		if spec.Name != program.Entry {
			continue
		}
		spec.Reviewer = self.View.Choice.clone()
		spec.ReviewerDisclosure = self.View.Disclosure.clone()
	}
	if held.Template != nil && held.matchesTemplateOrigin() {
		program.Template.Selection.Original = program.templateOrigin()
	}
	return program
}

// Bind the private serving identity without returning it to the caller.
func (self harnessReviewerEdit) quote() (string, error) {
	self.View.Quote = ""
	raw, err := json.Marshal(self)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:]), nil
}

// Return a quote only. The daemon and local callers both recheck it.
func (self *Sidecar) HarnessReviewerPreview(ctx context.Context, params *HarnessReviewerParams) (*HarnessReviewerPreview, error) {
	edit, err := self.reviewerEdit(ctx, params)
	if err != nil {
		return nil, err
	}
	return &edit.View, nil
}

// Obtain a member-bound quote for a proposed program. The template
// installer replays it when preparing the signed definition. This quote
// cannot be used to change a setting or an existing program.
func (self *Sidecar) HarnessReviewerTemplatePreview(ctx context.Context, model string) (*HarnessReviewerPreview, error) {
	return self.HarnessReviewerPreview(ctx, &HarnessReviewerParams{Model: model, Inspect: true, Template: true})
}

// Apply just the reviewed switch. Re-read the source after confirmation so
// replacing a program, price, member or model invalidates the pending edit.
func (self *Sidecar) SetHarnessReviewer(ctx context.Context, params *HarnessReviewerParams, confirmed bool) error {
	if !confirmed {
		return ErrHarnessReviewPersonOnly
	}
	if params == nil || params.Template || params.Inspect || params.Quote == "" {
		return ErrHarnessSpecInvalid
	}
	edit, err := self.reviewerEdit(ctx, params)
	if err != nil {
		return err
	}
	if edit.View.Quote != params.Quote {
		return ErrHarnessReviewAcknowledgment
	}
	accepts := ""
	if edit.View.Disclosure != nil {
		accepts = harnessSaveProvider(edit.View.Disclosure.Id)
	}
	if edit.program != nil {
		store, err := self.ProgramStore()
		if err != nil {
			return err
		}
		return store.PutLanded(ctx, &ProgramPutArgs{Program: edit.reviewed(), Source: RecordSourceApprover, Confirmed: true, NoPending: true, Replaces: &edit.ProgramEntry,
			save: HarnessSaveReviewer, accepts: accepts})
	}
	choice := harnessReviewChoice{Reviewer: edit.View.Choice, Disclosure: edit.View.Disclosure}
	if ProgramPlanModel(choice.Reviewer.Model) {
		choice.PlanBinding = edit.Serving
	}
	if !choice.valid() {
		return ErrHarnessReviewUnavailable
	}
	data, err := json.Marshal(choice)
	if err != nil {
		return err
	}
	content, err := json.Marshal(map[string]any{"agent": params.Agent, "choice": choice})
	if err != nil {
		return err
	}
	saving := &harnessSaving{save: HarnessSaveReviewer, accepts: accepts, content: content,
		facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.agent(params.Agent).reviewerChoice(choice.Reviewer)
			if accepts != "" {
				facts.name(ApprovalLineProvider, accepts)
			}
		})}
	_, err = edit.config.Update(ctx, (&MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}).of(saving), func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if read == nil || read.VaultId != edit.Vault || read.Version != edit.Version || read.Source == MemberHarnessConfigSourceUnreadable {
			return nil, ErrHarnessReviewAcknowledgment
		}
		path := []string{harnessDefaultReviewerKey}
		if params.Agent != "" {
			path = []string{harnessAgentReviewersKey, params.Agent}
		}
		return []*MemberHarnessConfigEdit{{Path: path, Value: data}}, nil
	})
	return err
}
