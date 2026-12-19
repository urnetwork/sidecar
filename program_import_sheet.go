//go:build !ios_extension && !sidecar_http

// The import's review sheet (DESIGN-COMPUTE §29.9, DESIGN-UI.md's T17; PROG-M13-10), made from a file every reader check
// has passed (program_import.go). The sheet is display alone: the file's own text as it wrote it, which the app and ur
// render sanitized, never as instructions. It carries no agent's instructions, no input prompt, no history byte, no
// budget id and no review capability beyond its own id. Each agent's checks are those a run of it will meet
// (Harness.programAgentCheck, PROG-M13-05), made without starting anything and with nothing of the file sent but a
// model's name:
//
//	profile  the program runs here in the local profile: an agent the file gives the enclave profile runs local, and
//	         each tool the file names that the local profile lacks is dropped and listed. An agent left with none of
//	         the tools it named is refused (ErrProgramImportTools), since an empty list would take the profile's whole
//	         set
//	model    checked as the router will check it (§6.4): a refused model is marked, and the sheet offers the models the
//	         router allows now, one of which the person picks for that agent before Import completes; an
//	         unacknowledged disclosure, or more tools than the model's budget holds, is shown with its code, and the
//	         run asks again
//	budget   each period capped by the person's ceilings on an agent's own budget (Sidecar.programRunCeilings), a run's
//	         by the day's; where the ceilings do not read, the file's budget is dropped, leaving the agent under the
//	         person's own. A file's budget id never carries: a capped budget takes a new id of the importer's
//	schedule shown as the file names it and arriving off: Import writes no schedule
//	history  what the file carries stays in the file: its size is shown, marked untrusted, and nothing of it is read

package sidecar

import (
	"cmp"
	"context"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"
)

// An agent names only tools the local profile lacks: imported with none, it would take the profile's whole set.
var ErrProgramImportTools = errors.New("import_tools: an agent names only tools this device's profile lacks")

// One agent on the sheet.
type ProgramImportSheetAgent struct {
	Name  string `json:"name"`
	Role  string `json:"role"`
	Model string `json:"model"`
	// The router refuses the model: Import needs one of the sheet's models for this agent.
	ModelRefused bool `json:"model_refused"`
	// The archive suggests a personal plan. Its agent needs an explicit model choice here.
	PlanChoice bool `json:"plan_choice,omitempty"`
	// What the agent's checks answer, "" where it passes: model_refused, disclosure_required or tool_refused
	// (ProgramRunRefused codes), with the router's or the tool set's words.
	Check        string `json:"check,omitempty"`
	CheckMessage string `json:"check_message,omitempty"`
	// disclosure_required's disclosure and version, which the person acknowledges before a run.
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	// The profile the file gives the agent, and the one it runs in here.
	FileProfile HarnessProfile `json:"file_profile"`
	Profile     HarnessProfile `json:"profile"`
	// The tools it gets: those the file names that the profile has, or, where the file names none, the profile's set.
	Tools []string `json:"tools"`
	// The file named no tools, so the agent takes the profile's set.
	ProfileTools bool `json:"profile_tools"`
	// The tools the file names that the profile lacks, dropped.
	DroppedTools []string `json:"dropped_tools"`
	// The file's budget, and what Import writes: each period capped by the person's ceilings. Nil for none.
	FileBudget *ProgramImportSheetBudget `json:"file_budget,omitempty"`
	Budget     *ProgramImportSheetBudget `json:"budget,omitempty"`
	// The ceilings lowered a period of the file's budget, or, not reading, dropped it.
	BudgetCapped bool `json:"budget_capped"`
}

// An agent's budget on the sheet, in nano-USD; 0 for none on that period.
type ProgramImportSheetBudget struct {
	DayNanoUsd   uint64 `json:"day_nano_usd"`
	MonthNanoUsd uint64 `json:"month_nano_usd"`
	RunNanoUsd   uint64 `json:"run_nano_usd"`
}

// The schedule a file names, which arrives off.
type ProgramImportSchedule struct {
	// As the file words them; "" where the file's are not plain text.
	Trigger string `json:"trigger"`
	Runner  string `json:"runner"`
	// Always true: Import writes no schedule (§29.9).
	Off bool `json:"off"`
}

// The history a file carries, which stays in the file (QD-1645).
type ProgramImportHistory struct {
	InFile bool `json:"in_file"`
	// Its sessions' and files' bytes.
	ByteCount int64 `json:"byte_count"`
	// Always false: Import brings the manifest alone.
	Imported bool `json:"imported"`
	// Always true: what came from elsewhere is untrusted whatever the person trusts.
	Untrusted bool `json:"untrusted"`
}

// The review sheet (T17) carries no instruction text. An ordinary sheet
// offers model choices. A shared import goes to its own review (T56).
type ProgramImportReview struct {
	// A shared enclave import opens the verified T56 review. No ordinary
	// review id is issued and only the recipient's separate Get can install it.
	*ProgramPackReview
	TemplateOrigin string `json:"template_origin,omitempty"`
	// Random and single use until Expires. Empty for a pack review.
	ReviewId string `json:"review_id"`
	// The file's SHA-256, lowercase hex: the imported program's Source.
	Sha256 string `json:"sha256"`
	// The kind the file says the program was where it came from; it imports as imported.
	FileKind    ProgramKind               `json:"file_kind"`
	Name        string                    `json:"name"`
	Description string                    `json:"description"`
	Entry       string                    `json:"entry"`
	Agents      []ProgramImportSheetAgent `json:"agents"`
	// Models the router allows now, for each agent whose model it refuses; empty where none is refused.
	Models   []string               `json:"models"`
	Schedule *ProgramImportSchedule `json:"schedule,omitempty"`
	History  ProgramImportHistory   `json:"history"`
	// Always false: the import's runs start tainted until the person trusts it.
	Trusted bool      `json:"trusted"`
	Expires time.Time `json:"expires"`
}

// A copy no caller's edit reaches the held sheet through.
func (self *ProgramImportReview) clone() *ProgramImportReview {
	copied := *self
	copied.Agents = make([]ProgramImportSheetAgent, len(self.Agents))
	for i, agent := range self.Agents {
		agent.Tools, agent.DroppedTools = slices.Clone(agent.Tools), slices.Clone(agent.DroppedTools)
		if agent.FileBudget != nil {
			budget := *agent.FileBudget
			agent.FileBudget = &budget
		}
		if agent.Budget != nil {
			budget := *agent.Budget
			agent.Budget = &budget
		}
		copied.Agents[i] = agent
	}
	copied.Models = slices.Clone(self.Models)
	if self.Schedule != nil {
		schedule := *self.Schedule
		copied.Schedule = &schedule
	}
	return &copied
}

// Whether choices fit the sheet: a model the sheet offers for each agent whose model is refused, and none for another.
func (self *ProgramImportReview) fits(choices *ProgramImportChoices) error {
	refused := map[string]bool{}
	for _, agent := range self.Agents {
		refused[agent.Name] = agent.ModelRefused
	}
	for name, model := range choices.Models {
		isRefused, known := refused[name]
		if !known || !isRefused {
			return fmt.Errorf("%w: agent %s's model is not refused, so it takes no choice", ErrProgramImportModelChoice,
				HarnessSanitizeLine(name))
		}
		if !slices.Contains(self.Models, model) {
			return fmt.Errorf("%w: agent %s's choice is not one the sheet offers", ErrProgramImportModelChoice, HarnessSanitizeLine(name))
		}
	}
	for _, agent := range self.Agents {
		if _, chosen := choices.Models[agent.Name]; agent.ModelRefused && !chosen {
			return fmt.Errorf("%w: agent %s's model is refused here: pick one of the sheet's models", ErrProgramImportModelChoice,
				HarnessSanitizeLine(agent.Name))
		}
	}
	return nil
}

// Counts the file's text a sheet carries against the bound.
type programImportText struct {
	remaining int
}

// Takes values' bytes, refusing the file once the sheet would pass its bound.
func (self *programImportText) take(values ...string) error {
	for _, value := range values {
		self.remaining -= len(value)
	}
	if self.remaining < 0 {
		return agentxRefusal("archive sheet size")
	}
	return nil
}

// The program Import would write, before its id and the person's choices, and its sheet (see the file header).
func (self *ProgramImport) sheet(ctx context.Context, archive *agentxArchive) (*Program, *ProgramImportReview, error) {
	harness, err := self.sources.harness()
	if err != nil {
		return nil, nil, err
	}
	if harness == nil || harness.tools == nil || harness.router == nil {
		return nil, nil, errProgramImportUnavailable
	}
	definition := archive.definition
	text := &programImportText{remaining: self.limits.sheetMaxByteCount}
	if err := text.take(definition.Name, definition.Description, definition.Entry); err != nil {
		return nil, nil, err
	}
	sheet := &ProgramImportReview{
		TemplateOrigin: definition.templateProvenance(), Sha256: hex.EncodeToString(archive.sourceSha256[:]), FileKind: definition.Kind, Name: definition.Name,
		Description: definition.Description, Entry: definition.Entry, Agents: []ProgramImportSheetAgent{}, Models: []string{},
		History: ProgramImportHistory{Untrusted: true},
	}
	if archive.historyByteCount != nil {
		sheet.History.InFile, sheet.History.ByteCount = true, *archive.historyByteCount
	}
	if archive.schedule != nil {
		sheet.Schedule = &ProgramImportSchedule{Off: true}
		// display alone: the reader checked it is a JSON object, and nothing of it is written
		var schedule agentxPreparedSchedule
		if jsonv2.Unmarshal(archive.schedule, &schedule) == nil &&
			programPlainText(schedule.Trigger, false) && programPlainText(schedule.Runner, false) {
			if err := text.take(schedule.Trigger, schedule.Runner); err != nil {
				return nil, nil, err
			}
			sheet.Schedule.Trigger, sheet.Schedule.Runner = schedule.Trigger, schedule.Runner
		}
	}
	program := definition.clone()
	// A shared manifest is untrusted. Only the member may change review on
	// this device, and no prior device's disclosure comes with a file.
	for i := range program.Agents {
		program.Agents[i].Spec.Reviewer = nil
		program.Agents[i].Spec.ReviewerDisclosure = nil
	}
	ceilings := &programImportCeilings{read: self.sources.ceilings}
	refused := false
	for i := range program.Agents {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		agent := &program.Agents[i]
		spec := &agent.Spec
		if err := text.take(spec.Name, agent.Role, spec.Model); err != nil {
			return nil, nil, err
		}
		row := ProgramImportSheetAgent{
			Name: spec.Name, Role: agent.Role, Model: spec.Model, FileProfile: cmp.Or(spec.Profile, HarnessProfileLocal),
			Profile: HarnessProfileLocal, Tools: []string{}, DroppedTools: []string{},
		}
		if program.Template != nil {
			row.Profile = HarnessProfileEnclave
		}
		spec.Profile = row.Profile
		spec.Parent, spec.Program = nil, nil
		if len(spec.Tools) == 0 {
			row.ProfileTools = true
			row.Tools = append(row.Tools, harness.tools.Names(row.Profile)...)
			if err := text.take(row.Tools...); err != nil {
				return nil, nil, err
			}
		} else {
			kept := []string{}
			for _, name := range spec.Tools {
				if err := text.take(name); err != nil {
					return nil, nil, err
				}
				_, _, ok := harness.tools.Tool(name, row.Profile)
				// The phone cannot build the Linux container's file tools. An
				// exact release still carries their reviewed names. The runner
				// checks its own enclave registry before it starts the agent.
				if program.Template != nil && (name == "read" || name == "write" || name == "bash") {
					ok = true
				}
				if ok && !slices.Contains(kept, name) {
					kept = append(kept, name)
				} else if !ok {
					row.DroppedTools = append(row.DroppedTools, name)
				}
			}
			if len(kept) == 0 {
				return nil, nil, fmt.Errorf("%w: agent %s", ErrProgramImportTools, HarnessSanitizeLine(spec.Name))
			}
			spec.Tools = kept
			row.Tools = slices.Clone(kept)
		}
		if err := self.capBudget(ctx, spec, &row, ceilings); err != nil {
			return nil, nil, err
		}
		checked := *spec
		checked.Tools = slices.Clone(spec.Tools)
		if program.Template != nil {
			if err := harness.router.Check(ctx, &InferRequest{Model: spec.Model}); err != nil {
				row.ModelRefused, refused = true, true
				row.Check = ProgramRunRefusedModel
			}
		} else if err := harness.programAgentCheck(ctx, &checked); err != nil {
			refusal := &ProgramRunRefusedError{}
			if !errors.As(err, &refusal) {
				return nil, nil, err
			}
			row.Check, row.CheckMessage = refusal.Code, refusal.Message
			row.DisclosureId, row.DisclosureVersion = refusal.DisclosureId, refusal.DisclosureVersion
			if err := text.take(row.CheckMessage, row.DisclosureId); err != nil {
				return nil, nil, err
			}
			if refusal.Code == ProgramRunRefusedModel {
				row.ModelRefused, refused = true, true
			}
		}
		if ProgramPlanModel(spec.Model) {
			row.PlanChoice = true
			row.ModelRefused, refused = true, true
		}
		sheet.Agents = append(sheet.Agents, row)
	}
	if refused {
		if err := self.offerModels(ctx, harness, sheet, text); err != nil {
			return nil, nil, err
		}
	}
	return program, sheet, nil
}

// The models the router allows now, for the person to pick from for a refused agent, at most modelMaxCount.
func (self *ProgramImport) offerModels(ctx context.Context, harness *Harness, sheet *ProgramImportReview, text *programImportText) error {
	catalog, err := harness.router.Catalog(ctx)
	if err != nil {
		return err
	}
	if catalog == nil {
		return errProgramImportUnavailable
	}
	for _, entry := range catalog.Entries() {
		if entry.Unavailable != "" {
			continue
		}
		for _, name := range entry.Names() {
			if err := ctx.Err(); err != nil {
				return err
			}
			if self.limits.modelMaxCount <= len(sheet.Models) {
				return nil
			}
			if slices.Contains(sheet.Models, name) || harness.router.Check(ctx, &InferRequest{Model: name}) != nil {
				continue
			}
			if err := text.take(name); err != nil {
				return err
			}
			sheet.Models = append(sheet.Models, name)
		}
	}
	return nil
}

// The person's ceilings, read once where an agent asks a budget of its own.
type programImportCeilings struct {
	read     func(ctx context.Context) (*ProgramRunCeilings, error)
	done     bool
	ceilings *ProgramRunCeilings
}

// The ceilings, nil where they do not read.
func (self *programImportCeilings) get(ctx context.Context) *ProgramRunCeilings {
	if !self.done {
		self.done = true
		if self.read != nil {
			if ceilings, err := self.read(ctx); err == nil {
				self.ceilings = ceilings
			}
		}
	}
	return self.ceilings
}

// Caps spec's budget by the person's ceilings, a run's by the day's, as a run's check holds it (ProgramRun.check), and
// drops the file's budget id; where the ceilings do not read, the budget is dropped (see the file header).
func (self *ProgramImport) capBudget(ctx context.Context, spec *HarnessAgentSpec, row *ProgramImportSheetAgent,
	ceilings *programImportCeilings) error {
	asked := spec.Budget
	spec.Budget = nil
	if asked == nil || asked.DayNanoUsd == 0 && asked.MonthNanoUsd == 0 && asked.RunNanoUsd == 0 {
		return nil
	}
	row.FileBudget = &ProgramImportSheetBudget{DayNanoUsd: asked.DayNanoUsd, MonthNanoUsd: asked.MonthNanoUsd, RunNanoUsd: asked.RunNanoUsd}
	limit := ceilings.get(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	if limit == nil {
		row.BudgetCapped = true
		return nil
	}
	capTo := func(value uint64, ceiling uint64) uint64 {
		if ceiling != 0 && ceiling < value {
			return ceiling
		}
		return value
	}
	capped := &ProgramImportSheetBudget{
		DayNanoUsd:   capTo(asked.DayNanoUsd, limit.DayNanoUsd),
		MonthNanoUsd: capTo(asked.MonthNanoUsd, limit.MonthNanoUsd),
		RunNanoUsd:   capTo(asked.RunNanoUsd, limit.DayNanoUsd),
	}
	row.Budget = capped
	row.BudgetCapped = *capped != *row.FileBudget
	// the importer's own id, never the file's
	spec.Budget = &HarnessBudget{Id: NewId(), DayNanoUsd: capped.DayNanoUsd, MonthNanoUsd: capped.MonthNanoUsd,
		RunNanoUsd: capped.RunNanoUsd}
	return nil
}
