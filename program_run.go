//go:build !ios_extension && !sidecar_http

// Running a program (DESIGN-COMPUTE §29.4, §29.9, R-PROG-11, D-PROG-5; PROG-M13-05): Run again starts a new run from
// the program's newest manifest in the member's vault, never from its history.
//
//	inputs    each of the manifest's inputs is asked of the person, and what they give is their own, never untrusted
//	          data: the sdk's Run takes them as JSON, ur program run as --input <name>=<value>, a file input as the
//	          text its caller read, a date as YYYY-MM-DD. One missing, unknown or invalid, or past
//	          ProgramSettings.RunInputMaxByteCount, is refused before anything starts (input_refused)
//	checks    before any agent starts, every agent of the manifest passes the checks it will meet: its profile, which a
//	          local Harness serves as local alone; its model through the router's Check (§6.4), refused as a launch
//	          refuses one (model_refused for the rules', a service model's or an unverified TEE's refusal,
//	          disclosure_required for an unacknowledged disclosure, which no attached person can answer before the run
//	          exists); its tools within that profile and its model's tool budget (tool_refused); and its budget within
//	          the person's ceilings, the tightest day and month caps an agent of this device spends under (§16.4's device
//	          check, CACL-M12-05; budget_limit). One refusal fails the run, naming the agent and why
//	          (ProgramRunRefusedError). An attended run can meet a transient check such as a balance at the next call.
//	          A scheduled run stops on any model eligibility error before starting an agent.
//	start     the entry agent starts on its spec with the program's id, so its run's root and its card name the program
//	          (§29.5) and every agent it launches takes it; its instructions open its context after the sidecar skill,
//	          and its first prompt carries the verified redacted task, the person's inputs or a start line where it asks for
//	          none. The entry launches the others as its instructions direct (§7.9)
//	trust     an untrusted program's run starts tainted: untrusted_program is written ahead through RunStore.Taint when
//	          the run opens, before its first node is journaled or a prompt reaches the model, so every outward action
//	          asks as a tainted run's does (§7.8, I-9) and every child it launches starts tainted. Trusting the program
//	          changes later runs only
//	run       a run is its entry agent's: the list's runs and spend come from it and its children (program_list.go)
//	refused   a remote run needs a verified agents host, a manifest that fails Validate never starts, and
//	          a legacy program with no starting prompt, entry instructions or inputs still has nothing to run
//	support   the programs component's codes: run_started naming the entry agent's run, and run_refused with no field
//
// The person's act: the daemon's program.run under PROG-M13-04's rule, ur program run and the sdk's Run; no Harness or
// MCP tool reaches it (D-PROG-2). Safe for concurrent use: a ProgramRun holds no state of its own.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// An untrusted program's run, tainted from its start (§29.9, D-PROG-5): a caller's code, as record_run.go allows.
const RunTaintUntrustedProgram RunTaintReason = "untrusted_program"

// A run's refusal codes.
const (
	// An input the manifest asks for is missing, one it does not ask for was given, or one does not read as its kind.
	ProgramRunRefusedInput = "input_refused"
	// The entry agent has no instructions and the program asks for no input.
	ProgramRunRefusedNothing = "nothing_to_run"
	// An agent's profile is one this Harness does not run.
	ProgramRunRefusedProfile = "profile_refused"
	// The router refuses an agent's model: the floor, the provider list, the person's allow, a service model or an
	// unverified TEE.
	ProgramRunRefusedModel = "model_refused"
	// An agent's model has a disclosure the person has not acknowledged.
	ProgramRunRefusedDisclosure = "disclosure_required"
	// An agent names a tool outside its profile, or more than its model's tool budget holds.
	ProgramRunRefusedTools = "tool_refused"
	// An agent's budget asks more than the person's ceilings, or the ceilings do not read.
	ProgramRunRefusedBudget = "budget_limit"
)

// A run in an enclave's Harness (§29.12, `ur program run --enclave`): PROG-M14-01's.
var ErrProgramRunNotBuilt = errors.New("not_built: running a program in an enclave is not built in this release")

// The first prompt of a run whose program asks for no input: the entry agent's instructions say what to do.
const programRunStartText = "Run the program as your instructions describe."

// A run refused before any agent started: the agent of the manifest, or the input, it names, its code and why.
type ProgramRunRefusedError struct {
	// The manifest's agent the refusal names, "" for none.
	Agent string `json:"agent,omitempty"`
	// The input the refusal names, "" for none.
	Input   string `json:"input,omitempty"`
	Code    string `json:"code"`
	Message string `json:"message"`
	// disclosure_required's disclosure and version.
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	// The refusal under it, where one is: the router's *InferError, the tool set's error.
	Err error `json:"-"`
}

// The code, what it names and why.
func (self *ProgramRunRefusedError) Error() string {
	switch {
	case self.Agent != "":
		return fmt.Sprintf("%s: agent %s: %s", self.Code, self.Agent, self.Message)
	case self.Input != "":
		return fmt.Sprintf("%s: input %s: %s", self.Code, self.Input, self.Message)
	}
	return fmt.Sprintf("%s: %s", self.Code, self.Message)
}

// The refusal under it.
func (self *ProgramRunRefusedError) Unwrap() error {
	return self.Err
}

// What a run starts with.
type ProgramRunArgs struct {
	// An explicit manual-run override. Input file text never sets this.
	Deadline time.Time
	Program  Id
	// Each of the manifest's inputs by name, the person's own: a file input's text as its caller read it, a date as
	// YYYY-MM-DD.
	Inputs map[string]string
	// An enclave to run in, by name. An empty name selects this host.
	Enclave string
	// The caller's word that the person acts: the daemon's rule, or an app's UI.
	Confirmed bool
	// A daemon request keeps the exact attended caller, process and
	// hosted enrollment until dispatch. In-process UI calls have none.
	enclaveCaller func(context.Context) bool
	enclaveHost   *Sidecar
	// The one runner an installed template has, which the link's far end must be.
	enclaveRunner Id
	// The daemon's: called with the entry agent once it has started, before its first prompt, to open its view so ur
	// harness follows the run from its start (Harness.OpenView, which only the daemon's leg builds). Nil opens nothing.
	started func(harness *Harness, agent Id)
	// The admitted receiving host checks the exact binding again before opening and prompting the entry.
	recheck func(context.Context) error
}

// The exact terminal-safe name used by the local review, the daemon
// and the SDK. No path or selector can be supplied in place of a name.
func ValidProgramEnclaveTarget(name string) bool {
	return enclaveLaunchWord(name) && name != "." && name != ".." && !strings.ContainsAny(name, "/\\:\uFFFD")
}

// Preserve both the person's confirmation and the daemon's independent
// transport witness. A program action cannot have a Harness caller.
func (self *ProgramRunArgs) enclaveAuthorized(ctx context.Context) bool {
	_, agent := HarnessCallFromContext(ctx)
	return self != nil && self.Confirmed && !agent && ctx.Err() == nil && ValidProgramEnclaveTarget(self.Enclave) &&
		(self.enclaveCaller == nil || self.enclaveCaller(ctx))
}

// A run as it started.
type ProgramRunResult struct {
	Program Id `json:"program"`
	// The entry agent: its id, its registered name, its run and the model it runs on.
	Agent Id     `json:"agent"`
	Name  string `json:"name"`
	Run   Id     `json:"run"`
	Model string `json:"model"`
	// The run started tainted: the program is not trusted.
	Tainted bool `json:"tainted"`
	// An installed template's run, which its enclave claimed under this schedule. Its checks come first and an agent
	// only where they ask for one, so none of the agent's fields is set.
	Schedule *Id `json:"schedule,omitempty"`
	// The enclave a template's run was claimed in.
	Enclave string `json:"enclave,omitempty"`
}

// The person's ceilings on an agent's own budget on this device: the tightest caps an agent's calls spend under, in
// nano-USD, 0 where nothing caps that period.
type ProgramRunCeilings struct {
	DayNanoUsd   uint64
	MonthNanoUsd uint64
}

// Only the verified native transport can open a named remote entry.
type programEnclaveLauncher interface {
	runProgramInEnclave(context.Context, *ProgramVersion, *ProgramRunArgs) (*ProgramRunResult, error)
	// A person's Run of a template they installed, in the enclave its schedule names.
	runTemplateInEnclave(context.Context, *ProgramVersion, *ProgramRunArgs) (*ProgramRunResult, error)
}

// What a ProgramRun reads and starts on.
type ProgramRunSources struct {
	// Resolves only the owner's private preference. A manifest has no field for it.
	refinement func(context.Context, Id, *Harness) (*InferCatalogResolution, error)
	enclave    programEnclaveLauncher
	// Required: the member's newest definition of a program, ErrProgramNotFound where they have none.
	Program func(ctx context.Context, id Id) (*ProgramVersion, error)
	// Required: this device's Harness, which runs the entry agent and the checks.
	Harness func() (*Harness, error)
	// The person's ceilings, read where an agent of the manifest asks a budget of its own. Nil reads none, so such an
	// agent is refused.
	Ceilings func(ctx context.Context) (*ProgramRunCeilings, error)
	// Nil writes nothing.
	SupportLog SupportLogWriter
}

// Starts runs of the person's programs over its sources: see the file header.
type ProgramRun struct {
	sources  ProgramRunSources
	settings ProgramSettings
	log      SupportLogWriter
}

// A ProgramRun over sources. Program and Harness are required.
func NewProgramRun(sources *ProgramRunSources, settings *ProgramSettings) (*ProgramRun, error) {
	if sources == nil || sources.Program == nil || sources.Harness == nil {
		return nil, fmt.Errorf("%w: a run needs the member's definitions and a Harness", ErrProgramVaultUnavailable)
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	return &ProgramRun{sources: *sources, settings: *settings, log: SupportLogOrNone(sources.SupportLog)}, nil
}

// Starts a run of the program from its manifest with the person's inputs, as the file header says: the entry agent
// started and prompted, or the refusal, nothing having started. ErrProgramNotFound for a program the member has no
// definition of.
func (self *ProgramRun) Start(ctx context.Context, args *ProgramRunArgs) (*ProgramRunResult, error) {
	result, err := self.start(ctx, args)
	if err != nil {
		var refused *ProgramRunRefusedError
		if errors.As(err, &refused) || errors.Is(err, ErrProgramRunNotBuilt) {
			self.log.Event(SupportLogCodeProgramsRunRefused)
		}
		return nil, err
	}
	self.log.Event(SupportLogCodeProgramsRunStarted, SupportLogFieldRun(result.Run.Bytes()))
	return result, nil
}

// Start's work.
func (self *ProgramRun) start(ctx context.Context, args *ProgramRunArgs) (*ProgramRunResult, error) {
	if args == nil || args.Program == (Id{}) {
		return nil, fmt.Errorf("%w: missing program id", ErrProgramInvalid)
	}
	if !args.Confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	// The enclave entry binds the signed program window. It has no
	// field for a separate personal override on this launch.
	if args.Enclave != "" && !args.Deadline.IsZero() {
		return nil, fmt.Errorf("%w: a manual deadline cannot be sent to an enclave", ErrProgramInvalid)
	}
	if args.Enclave != "" && self.sources.enclave == nil {
		return nil, ErrProgramRunNotBuilt
	}
	version, err := self.sources.Program(ctx, args.Program)
	if err != nil {
		return nil, err
	}
	if version == nil || version.Program == nil || version.Program.Id != args.Program {
		return nil, ErrProgramNotFound
	}
	program := version.Program
	if program.Kind == ProgramKindImport {
		return nil, ErrProgramRunNotBuilt
	}
	if program.Kind == ProgramKindTemplate || program.Template != nil {
		// A template uses the checked worktree and a fresh signed runner
		// claim. Never send its instructions through an ordinary prompt.
		// Only a person's own Run reaches that runner (QD-2149), and only
		// from a device: no schedule, receiving host or input selects it.
		origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
		if self.sources.enclave == nil || origin != nil || args.recheck != nil || len(args.Inputs) != 0 || !args.Deadline.IsZero() {
			return nil, ErrProgramTemplateUnavailable
		}
		return self.sources.enclave.runTemplateInEnclave(ctx, version, args)
	}
	if err := checkProgramPlans(program); err != nil {
		return nil, err
	}
	scheduled, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if scheduled != nil {
		digest, err := ProgramManifestSha256(program)
		if err != nil || !program.Trusted || program.Id != scheduled.program || version.EntryId != scheduled.version ||
			ProgramSha256(digest) != scheduled.manifest || len(args.Inputs) != 0 {
			return nil, ErrProgramScheduleRefused
		}
	}
	// a manifest that fails Validate never starts
	if err := program.Validate(&self.settings); err != nil {
		return nil, err
	}
	prompt, err := self.firstPrompt(program, args.Inputs)
	if err != nil {
		return nil, err
	}
	var entry *ProgramAgent
	for i := range program.Agents {
		if program.Agents[i].Spec.Name == program.Entry {
			entry = &program.Agents[i]
		}
	}
	if entry == nil {
		return nil, fmt.Errorf("%w: entry names no agent", ErrProgramInvalid)
	}
	if strings.TrimSpace(entry.Spec.Instructions) == "" && len(program.Inputs) == 0 && program.startingPrompt == "" {
		return nil, &ProgramRunRefusedError{Agent: entry.Spec.Name, Code: ProgramRunRefusedNothing,
			Message: "the entry agent has no instructions and the program asks for no input, so a run has nothing to start on"}
	}
	if args.Enclave != "" {
		if scheduled != nil || args.recheck != nil || version.EntryId == (Id{}) || !args.enclaveAuthorized(ctx) {
			return nil, ErrProgramConfirmationRequired
		}
		for _, agent := range program.Agents {
			if agent.Spec.Profile != "" && agent.Spec.Profile != HarnessProfileEnclave {
				return nil, &ProgramRunRefusedError{Agent: agent.Spec.Name, Code: ProgramRunRefusedProfile,
					Message: "a local profile cannot run on the selected enclave"}
			}
		}
		return self.sources.enclave.runProgramInEnclave(ctx, version, args)
	}
	harness, err := self.sources.Harness()
	if err != nil {
		return nil, err
	}
	if err := self.check(ctx, harness, program); err != nil {
		return nil, err
	}
	spec := entry.Spec
	spec.programStart = true
	spec.programWindow = program.Deadline
	spec.programItemWindow = program.ItemDeadline
	spec.continuousProgram = program.DeclaredWork != nil && program.DeclaredWork.OpenEnded
	if !args.Deadline.IsZero() {
		if spec.continuousProgram || !harness.clock.Now().Before(args.Deadline) || args.Deadline.Year() > 9999 {
			return nil, fmt.Errorf("%w: choose a future deadline for a finite run", ErrProgramInvalid)
		}
		spec.Deadline = args.Deadline
	}
	spec.Tools = slices.Clone(entry.Spec.Tools)
	if budget := entry.Spec.Budget; budget != nil {
		copied := *budget
		spec.Budget = &copied
	}
	programId := program.Id
	spec.Program = &programId
	// The authenticated entry's original tools precede any caller or child selection (QD-2024).
	start := &harnessAgentStart{programVersion: version.EntryId, programPlans: programPlanModels(program), programWork: programStartingWork(program.DeclaredWork),
		programQuestionTimeout: program.QuestionTimeout,
		programWorkApproved:    program.Kind == ProgramKindPrompt && program.Trusted, restrictedProgram: program.Trusted && version.EntryId != (Id{}) &&
			version.WriterSidecarId != (Id{}) && len(entry.Spec.Tools) > 0 && !slices.Contains(entry.Spec.Tools, AgentToolWorkPlan)}
	if self.sources.refinement != nil {
		start.refinement, err = self.sources.refinement(ctx, program.Id, harness)
		if err != nil {
			return nil, err
		}
	}
	start.review.goal = program.Description
	for _, worker := range program.Agents {
		start.review.workers = append(start.review.workers, worker.Spec.Model)
	}
	if !program.Trusted {
		// written ahead when the run opens, before its first node or any prompt reaches the model
		start.taintReasons = []RunTaintReason{RunTaintUntrustedProgram}
	}
	if scheduled != nil {
		if err := scheduled.checkWindow(ctx); err != nil {
			return nil, err
		}
	}
	if args.recheck != nil {
		if err := args.recheck(ctx); err != nil {
			return nil, err
		}
	}
	agent, err := harness.startAgent(ctx, &spec, start)
	if err != nil {
		if errors.Is(err, ErrHarnessToolBudget) || errors.Is(err, ErrHarnessToolOutsideProfile) {
			return nil, &ProgramRunRefusedError{Agent: entry.Spec.Name, Code: ProgramRunRefusedTools, Message: err.Error(), Err: err}
		}
		return nil, err
	}
	if args.started != nil {
		args.started(harness, agent.Id())
	}
	if args.recheck != nil {
		if err := args.recheck(ctx); err != nil {
			agent.Close()
			return nil, err
		}
	}
	origin := HarnessPersonOrigin()
	if scheduled != nil {
		if err := scheduled.checkWindow(ctx); err != nil {
			agent.Close()
			return nil, err
		}
		origin = &HarnessOrigin{Kind: HarnessOriginSchedule, schedule: scheduled}
	}
	if err := agent.PromptAs(ctx, origin, prompt, nil); err != nil {
		agent.Close()
		return nil, err
	}
	return &ProgramRunResult{Program: program.Id, Agent: agent.Id(), Name: agent.Name(), Run: agent.Run().Id(),
		Model: agent.currentModel(), Tainted: agent.Run().Tainted()}, nil
}

// The run's first prompt from the person's inputs, each checked against the manifest's: every one given, none it does
// not ask for, each within RunInputMaxByteCount and read as its kind.
func (self *ProgramRun) firstPrompt(program *Program, inputs map[string]string) (string, error) {
	refuse := func(name string, message string) error {
		return &ProgramRunRefusedError{Input: name, Code: ProgramRunRefusedInput, Message: message}
	}
	asked := map[string]bool{}
	for _, input := range program.Inputs {
		asked[input.Name] = true
	}
	given := []string{}
	for name := range inputs {
		given = append(given, name)
	}
	slices.Sort(given)
	for _, name := range given {
		if !asked[name] {
			return "", refuse(name, "the program asks for no input of that name")
		}
	}
	if len(program.Inputs) == 0 {
		if program.startingPrompt != "" {
			return program.startingPrompt, nil
		}
		return programRunStartText, nil
	}
	lines := []string{"The run's inputs, as the person gave them:", ""}
	for _, input := range program.Inputs {
		value, ok := inputs[input.Name]
		if !ok || strings.TrimSpace(value) == "" {
			return "", refuse(input.Name, "missing: "+input.Prompt)
		}
		if self.settings.RunInputMaxByteCount < len(value) {
			return "", refuse(input.Name, fmt.Sprintf("longer than %d bytes", max(self.settings.RunInputMaxByteCount, 0)))
		}
		if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return "", refuse(input.Name, "not text")
		}
		switch input.Kind {
		case ProgramInputDate:
			if _, err := time.Parse(time.DateOnly, value); err != nil {
				return "", refuse(input.Name, "not a date as YYYY-MM-DD")
			}
		case ProgramInputText:
			if !programPlainText(value, true) {
				return "", refuse(input.Name, "holds control characters")
			}
		}
		label := input.Name + " (" + input.Kind + "):"
		if strings.ContainsAny(value, "\r\n") || input.Kind == ProgramInputFile {
			lines = append(lines, label, value, "")
		} else {
			lines = append(lines, label+" "+value, "")
		}
	}
	return strings.TrimSuffix(strings.Join(lines, "\n"), "\n"), nil
}

// Every agent of the manifest against the checks it will meet, in the manifest's order: the first refusal, nil where
// all pass. The ceilings are read once, where an agent asks a budget of its own.
func (self *ProgramRun) check(ctx context.Context, harness *Harness, program *Program) error {
	var ceilings *ProgramRunCeilings
	var ceilingsErr error
	ceilingsRead := false
	for _, agent := range program.Agents {
		spec := agent.Spec
		if err := harness.programAgentCheck(ctx, &spec); err != nil {
			return err
		}
		budget := spec.Budget
		if budget == nil || budget.DayNanoUsd == 0 && budget.MonthNanoUsd == 0 && budget.RunNanoUsd == 0 {
			continue
		}
		if !ceilingsRead {
			ceilingsRead = true
			if self.sources.Ceilings == nil {
				ceilingsErr = errors.New("no ceilings are read here")
			} else {
				ceilings, ceilingsErr = self.sources.Ceilings(ctx)
			}
		}
		if ceilingsErr != nil || ceilings == nil {
			return &ProgramRunRefusedError{Agent: spec.Name, Code: ProgramRunRefusedBudget,
				Message: "the person's ceilings do not read, so no agent budget passes them", Err: ceilingsErr}
		}
		over := func(asked uint64, ceiling uint64) bool {
			return asked != 0 && ceiling != 0 && ceiling < asked
		}
		// a run's budget is held to the day's, as a grant's is (ComputeBudgetClampGrant)
		if over(budget.DayNanoUsd, ceilings.DayNanoUsd) || over(budget.RunNanoUsd, ceilings.DayNanoUsd) ||
			over(budget.MonthNanoUsd, ceilings.MonthNanoUsd) {
			return &ProgramRunRefusedError{Agent: spec.Name, Code: ProgramRunRefusedBudget,
				Message: "the agent's budget asks more than the person's ceilings allow an agent"}
		}
	}
	return ctx.Err()
}

// The checks spec meets when it starts or is launched, made without starting it: its profile, its model through the
// router's Check, and its tools within its profile and its model's tool budget. A refusal is a *ProgramRunRefusedError;
// any other error is this Harness's own (no skill, closed).
func (self *Harness) programAgentCheck(ctx context.Context, spec *HarnessAgentSpec) error {
	refuse := func(code string, message string, err error) *ProgramRunRefusedError {
		return &ProgramRunRefusedError{Agent: spec.Name, Code: code, Message: message, Err: err}
	}
	// The same profile check governs the entry and each prospective child.
	// An empty profile takes the receiving Harness's own environment.
	profile, err := self.agentProfile(spec.Profile)
	if err != nil {
		return refuse(ProgramRunRefusedProfile, fmt.Sprintf("profile %s is unavailable in this Harness", spec.Profile), err)
	}
	if self.skill == nil {
		return ErrHarnessSkillUnavailable
	}
	scheduled, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if scheduled != nil && scheduled.models[spec.Name] != spec.Model {
		return ErrProgramScheduleRefused
	}
	ctx = scheduled.modelContext(ctx, spec.Model)
	err = self.router.Check(ctx, &InferRequest{Model: spec.Model})
	if scheduled != nil {
		if stop := scheduledPlanError(spec.Model, err); stop != nil {
			return stop
		}
	}
	inferError := &InferError{}
	if err != nil && errors.As(err, &inferError) {
		switch inferError.Code {
		case InferErrorModelRefused, InferErrorServiceModel, InferErrorTeeUnverified:
			return refuse(ProgramRunRefusedModel, fmt.Sprintf("%s: %s", spec.Model, inferError.Message), err)
		case InferErrorDisclosureRequired:
			refused := refuse(ProgramRunRefusedDisclosure,
				fmt.Sprintf("%s: the model's disclosure is not acknowledged: acknowledge it, or pick another model", spec.Model), err)
			refused.DisclosureId, refused.DisclosureVersion = inferError.DisclosureId, inferError.DisclosureVersion
			return refused
		case InferErrorCanceled:
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
	}
	// Only an attended run can recover from an inconclusive model
	// check at the next prompt. An unattended one must stop here.
	if scheduled != nil && err != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return refuse(ProgramRunRefusedModel, "The selected model is unavailable for this scheduled run. Check its access and limits.", err)
	}
	resolution, err := self.modelEntry(ctx, spec.Model)
	if err != nil {
		return refuse(ProgramRunRefusedModel, fmt.Sprintf("%s: the catalog does not name the model", spec.Model), err)
	}
	skillText, err := self.skill.Text(profile)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessSkillUnavailable, err)
	}
	strength, controls := self.selectionStrength(resolution), self.selectedSettings(resolution)
	skillText = self.withThreadGuidance(strength, controls, skillText)
	if _, err := scheduled.toolSet(self.settings.parallelFor(controls), self.tools, strength, controls.TypedTools.enabled(false), profile,
		scheduled.ceiling(spec.Tools), skillText, harnessToolBudget(self.settings, resolution.Entry)); err != nil {
		if errors.Is(err, ErrHarnessToolBudget) || errors.Is(err, ErrHarnessToolOutsideProfile) {
			return refuse(ProgramRunRefusedTools, err.Error(), err)
		}
		return err
	}
	return nil
}

// This device's runs of the member's programs: its vault's definitions, its Harness and its budgets' ceilings.
func (self *Sidecar) ProgramRun() (*ProgramRun, error) {
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	launcher, _ := any(self).(programEnclaveLauncher)
	return NewProgramRun(&ProgramRunSources{
		enclave: launcher,
		Program: func(ctx context.Context, id Id) (*ProgramVersion, error) {
			origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
			if origin == nil {
				return store.Get(ctx, id)
			}
			if origin.runner != self || origin.program != id {
				return nil, ErrProgramScheduleRefused
			}
			// Only this invocation reads the verified runner's program.
			view := *store
			view.scheduleReader = store.record.writer.sidecarId
			return view.Get(ctx, id)
		},
		refinement: self.programRefiningModel,
		Harness:    self.Harness,
		Ceilings:   self.programCeilingsSource(),
		SupportLog: self.settings.SupportLog,
	}, self.settings.Program)
}
