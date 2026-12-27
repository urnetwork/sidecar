//go:build !ios_extension && !sidecar_http && !js

// PROG-M13-05 in the Harness (DESIGN-COMPUTE §29.4, §29.9, D-PROG-5): a run starts from the manifest with the person's
// inputs and never from the history; each input is asked and checked; every agent passes its checks before any starts;
// an untrusted program's run starts tainted, its first outward action asking as a tainted run's does; a trusted one's
// starts clean; and a run in an enclave is not built.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A router that notes, at each call, whether the run the call names was tainted when it reached the model.
type testProgramRunRouter struct {
	*harnessScriptedRouter
	runs *RunStore

	stateLock     sync.Mutex
	taintedAtCall []bool
}

func (self *testProgramRunRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	if request.RunId != nil {
		tainted := self.runs.Tainted(*request.RunId)
		self.stateLock.Lock()
		self.taintedAtCall = append(self.taintedAtCall, tainted)
		self.stateLock.Unlock()
	}
	return self.harnessScriptedRouter.Infer(ctx, request)
}

// The taint each call's run had as it reached the model.
func (self *testProgramRunRouter) tainted() []bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.taintedAtCall)
}

// One run test's world: a Harness over the scripted router with a gate and the requester's approvals, the program's
// newest version, the person's ceilings and the events the Harness emits.
type testProgramRunWorld struct {
	*harnessTestWorld
	router      *testProgramRunRouter
	gate        *harnessTestGate
	approvals   *harnessTestApprovals
	events      chan *HarnessEvent
	program     *Program
	ceilings    *ProgramRunCeilings
	ceilingsErr error
	reads       int
	run         *ProgramRun
}

// A world running program, under settings (the defaults where nil).
func newTestProgramRunWorld(t *testing.T, program *Program, settings *ProgramSettings) *testProgramRunWorld {
	t.Helper()
	return newTestProgramRunWorldWithTools(t, program, settings, nil)
}

// The same world, whose agents hold tools.
func newTestProgramRunWorldWithTools(t *testing.T, program *Program, settings *ProgramSettings, tools map[string]*HarnessToolSpec) *testProgramRunWorld {
	t.Helper()
	scripted := newHarnessScriptedRouter(t)
	router := &testProgramRunRouter{harnessScriptedRouter: scripted}
	approvals := newHarnessTestApprovals()
	gate := &harnessTestGate{approvals: approvals, approvalId: NewId(), presented: make(chan struct{}, 64)}
	world := &testProgramRunWorld{router: router, gate: gate, approvals: approvals, events: make(chan *HarnessEvent, 4096),
		program: program, ceilings: &ProgramRunCeilings{DayNanoUsd: 5_000_000_000, MonthNanoUsd: 50_000_000_000}}
	world.harnessTestWorld = newHarnessTestWorld(t, scripted, tools, &HarnessArgs{Router: router, Gate: gate, Approvals: approvals,
		Observer: func(agentId Id, event *HarnessEvent) {
			select {
			case world.events <- event:
			default:
			}
		}})
	router.runs, gate.runs = world.runs, world.runs
	run, err := NewProgramRun(&ProgramRunSources{
		Program: func(ctx context.Context, id Id) (*ProgramVersion, error) {
			world.reads += 1
			if world.program == nil || id != world.program.Id {
				return nil, ErrProgramNotFound
			}
			copied := *world.program
			return &ProgramVersion{Program: &copied, EntryId: NewId(), Source: RecordSourceApprover}, nil
		},
		Harness: func() (*Harness, error) { return world.harness, nil },
		Ceilings: func(ctx context.Context) (*ProgramRunCeilings, error) {
			return world.ceilings, world.ceilingsErr
		},
	}, settings)
	if err != nil {
		t.Fatal(err)
	}
	world.run = run
	return world
}

// A program of two agents, its entry lead, asking a goal and a week.
// The synthetic signer explicitly chose one worker for these runs. The
// scripted router has no independent reviewer or associated price quote.
func testRunProgram(trusted bool) *Program {
	return &Program{
		Id: NewId(), Kind: ProgramKindImported, Name: "Weekly report", Entry: "lead", Trusted: trusted, Source: "synthetic",
		Agents: []ProgramAgent{
			{Spec: HarnessAgentSpec{Name: "lead", Model: harnessTestModel, Profile: HarnessProfileLocal,
				Reviewer:     &HarnessReviewer{On: false, Model: "auto"},
				Instructions: "Write the weekly report the goal asks for, and launch checker to read it."}, Role: "Writes the report"},
			{Spec: HarnessAgentSpec{Name: "checker", Model: harnessTestModel, Profile: HarnessProfileLocal,
				Instructions: "Check the report's figures."}, Role: "Checks it"},
		},
		Edges: []ProgramEdge{{From: "lead", To: "checker", Kind: ProgramEdgeLaunches}},
		Inputs: []ProgramInput{
			{Name: "goal", Kind: ProgramInputText, Prompt: "What should the report cover?"},
			{Name: "week", Kind: ProgramInputDate, Prompt: "Which week does it cover?"},
		},
	}
}

// The inputs testRunProgram asks for.
func testRunInputs() map[string]string {
	return map[string]string{"goal": "Sales in the north region", "week": "2026-12-14"}
}

// Starts a run as the person, failing t on an error.
func (self *testProgramRunWorld) start(t *testing.T, inputs map[string]string) *ProgramRunResult {
	t.Helper()
	result, err := self.run.Start(context.Background(), &ProgramRunArgs{Program: self.program.Id, Inputs: inputs, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// The open agent of id, waited idle.
func (self *testProgramRunWorld) idle(t *testing.T, id Id) HarnessAgent {
	t.Helper()
	agent, ok := self.harness.Agent(id)
	if !ok {
		t.Fatalf("no agent %s is open", id)
	}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	return agent
}

// Fails t unless nothing was registered, no run was opened and no model was called.
func (self *testProgramRunWorld) nothingStarted(t *testing.T, label string) {
	t.Helper()
	self.skill.stateLock.Lock()
	registrations := len(self.skill.registrations)
	self.skill.stateLock.Unlock()
	if registrations != 0 || len(self.harness.Agents()) != 0 || len(self.router.made()) != 0 {
		t.Fatalf("%s: %d registrations, %d agents, %d calls", label, registrations, len(self.harness.Agents()), len(self.router.made()))
	}
}

// Presents an alias_create action as the run's first outward action and answers the evidence its approval_pending
// names; the action waits for a decision until the test ends it.
func (self *testProgramRunWorld) firstSendEvidence(t *testing.T, agent HarnessAgent) []string {
	t.Helper()
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	request := &HarnessAuthorizeRequest{Kind: SidecarActionAliasCreate, Action: stored, PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Summary: "make the alias", Effect: &harnessTestEffect{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		agent.Run().Authorize(ctx, request)
	}()
	defer func() {
		cancel()
		<-done
	}()
	guard := time.After(testScaled(60 * time.Second))
	for {
		select {
		case event := <-self.events:
			if event.Type != HarnessEventApprovalPending {
				continue
			}
			evidence := []string{}
			event.Decode("evidence", &evidence)
			return evidence
		case <-guard:
			t.Fatal("the run's first outward action raised no approval_pending")
			return nil
		}
	}
}

// Run again starts a new run from the manifest: the entry agent on its spec with the program's id, its instructions
// in its context and the person's inputs as its first prompt, the run's root naming the program, and nothing of an
// earlier run's history in what the model reads.
func TestProgramRunFromManifestNotHistory(t *testing.T) {
	program := testRunProgram(true)
	world := newTestProgramRunWorld(t, program, nil)
	// an earlier run of the program, whose history holds a line the new run must never read
	world.router.script(harnessTextCall("Last week's figures."), harnessTextCall("This week's report."))
	earlier := world.agent(t, &HarnessAgentSpec{Name: "lead", Instructions: "Old instructions.", Program: &program.Id, Reviewer: &HarnessReviewer{On: false, Model: "auto"}})
	testProgramPrompt(t, earlier, "HISTORY-MARKER: last week's private figures")
	earlier.Close()

	result := world.start(t, testRunInputs())
	agent := world.idle(t, result.Agent)
	if result.Program != program.Id || result.Name != "lead" || result.Run == earlier.Run().Id() ||
		result.Run != agent.Run().Id() || result.Model != harnessTestModel || result.Tainted {
		t.Fatalf("the run as it started: %+v", result)
	}
	spec := agent.(*harnessAgent).spec
	if spec.Program == nil || *spec.Program != program.Id || spec.Parent != nil ||
		spec.Instructions != program.Agents[0].Spec.Instructions {
		t.Fatalf("the entry agent's spec: %+v", spec)
	}
	testProgramRootOnly(t, world.harnessTestWorld, result.Run, &program.Id)
	if registration := testProgramRegistrationOf(world.harnessTestWorld, "lead"); registration == nil ||
		registration.Program == nil || *registration.Program != program.Id || registration.RunId != result.Run {
		t.Fatalf("the entry agent registered %+v", registration)
	}
	var request *InferRequest
	for _, made := range world.router.made() {
		if made.RunId != nil && *made.RunId == result.Run {
			request = made
		}
	}
	if request == nil || len(request.Messages) < 2 {
		t.Fatalf("the new run called the model with %+v", request)
	}
	system, prompt := request.Messages[0].Text(), request.Messages[len(request.Messages)-1].Text()
	// the manifest's instructions open the agent's first message, after the shared head (entry 25 §50.4, D-CACHE-5)
	if strings.Contains(system, program.Agents[0].Spec.Instructions) || strings.Contains(system, "Old instructions.") ||
		request.Messages[1].Role != InferRoleUser || request.Messages[1].Text() != program.Agents[0].Spec.Instructions {
		t.Fatalf("the system message: %q, then %q", system, request.Messages[1].Text())
	}
	if !strings.Contains(prompt, "goal (text): Sales in the north region") || !strings.Contains(prompt, "week (date): 2026-12-14") {
		t.Fatalf("the first prompt: %q", prompt)
	}
	for _, message := range request.Messages {
		if strings.Contains(message.Text(), "HISTORY-MARKER") || strings.Contains(message.Text(), "Last week's figures.") {
			t.Fatalf("the run read the history: %q", message.Text())
		}
	}
}

// Each input the manifest asks for is the person's to give, and one missing, unknown, of the wrong kind or too long is
// refused, naming it, before anything starts.
func TestProgramRunAsksEachInput(t *testing.T) {
	settings := DefaultProgramSettings()
	settings.RunInputMaxByteCount = 64
	world := newTestProgramRunWorld(t, testRunProgram(true), settings)
	with := func(name string, value string) map[string]string {
		inputs := testRunInputs()
		inputs[name] = value
		return inputs
	}
	without := testRunInputs()
	delete(without, "week")
	for _, c := range []struct {
		label  string
		inputs map[string]string
		input  string
	}{
		{label: "no inputs", inputs: nil, input: "goal"},
		{label: "a missing date", inputs: without, input: "week"},
		{label: "a blank goal", inputs: with("goal", "  \n"), input: "goal"},
		{label: "an unknown input", inputs: with("audience", "the board"), input: "audience"},
		{label: "a date that is not one", inputs: with("week", "next week"), input: "week"},
		{label: "a date out of range", inputs: with("week", "2026-02-30"), input: "week"},
		{label: "a text with a control", inputs: with("goal", "sales\x1b[2J"), input: "goal"},
		{label: "a text not UTF-8", inputs: with("goal", "sales\xff"), input: "goal"},
		{label: "a text too long", inputs: with("goal", strings.Repeat("x", 65)), input: "goal"},
	} {
		_, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: world.program.Id, Inputs: c.inputs, Confirmed: true})
		refused := &ProgramRunRefusedError{}
		if !errors.As(err, &refused) || refused.Code != ProgramRunRefusedInput || refused.Input != c.input || refused.Agent != "" {
			t.Errorf("%s: %v", c.label, err)
		}
	}
	world.nothingStarted(t, "refused inputs")
	// the missing input's refusal carries what the person is asked
	_, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: world.program.Id, Inputs: without, Confirmed: true})
	if err == nil || !strings.Contains(err.Error(), "Which week does it cover?") {
		t.Fatalf("a missing input's refusal: %v", err)
	}
	// a file input is its text, kept whole on lines of its own
	program := testRunProgram(true)
	program.Inputs = append(program.Inputs, ProgramInput{Name: "notes", Kind: ProgramInputFile, Prompt: "Attach the notes."})
	world.program = program
	world.router.script(harnessTextCall("Done."))
	inputs := testRunInputs()
	inputs["notes"] = "north: 12\nsouth: 9"
	result := world.start(t, inputs)
	world.idle(t, result.Agent)
	requests := world.router.made()
	if len(requests) != 1 {
		t.Fatalf("expected one program request, got %d", len(requests))
	}
	request := requests[0]
	if prompt := request.Messages[len(request.Messages)-1].Text(); !strings.Contains(prompt, "notes (file):\nnorth: 12\nsouth: 9") {
		t.Fatalf("the first prompt with a file: %q", prompt)
	}
}

// Every agent of the manifest passes the checks it will meet before any starts: a model the router refuses, an
// unacknowledged disclosure, a tool outside the profile, a profile this Harness does not run and a budget past the
// person's ceilings each fail the run, naming the agent, with nothing registered, opened or called.
func TestProgramRunChecksEveryAgentFirst(t *testing.T) {
	const refusedModel = "engy-refused-1-high"
	for _, c := range []struct {
		label string
		edit  func(world *testProgramRunWorld, checker *ProgramAgent)
		code  string
	}{
		{label: "a refused model", code: ProgramRunRefusedModel, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Model = refusedModel
			world.router.check = func(request *InferRequest) error {
				if request.Model == refusedModel {
					return &InferError{Code: InferErrorModelRefused, Model: refusedModel, Message: "the floor refuses it"}
				}
				return nil
			}
		}},
		{label: "a model the catalog does not name", code: ProgramRunRefusedModel, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Model = refusedModel
		}},
		{label: "an unacknowledged disclosure", code: ProgramRunRefusedDisclosure, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Model = refusedModel
			world.router.check = func(request *InferRequest) error {
				if request.Model != refusedModel {
					return nil
				}
				return &InferError{Code: InferErrorDisclosureRequired, Model: request.Model, DisclosureId: "none-provider",
					DisclosureVersion: 2, Message: "acknowledge first"}
			}
		}},
		{label: "a tool outside the profile", code: ProgramRunRefusedTools, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Tools = []string{"no_such_tool"}
		}},
		{label: "the enclave profile", code: ProgramRunRefusedProfile, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Profile = HarnessProfileEnclave
		}},
		{label: "a day budget past the ceiling", code: ProgramRunRefusedBudget, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Budget = &HarnessBudget{Id: NewId(), DayNanoUsd: 6_000_000_000}
		}},
		{label: "a run budget past the day's ceiling", code: ProgramRunRefusedBudget, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Budget = &HarnessBudget{Id: NewId(), RunNanoUsd: 6_000_000_000}
		}},
		{label: "a month budget past the ceiling", code: ProgramRunRefusedBudget, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Budget = &HarnessBudget{Id: NewId(), MonthNanoUsd: 51_000_000_000}
		}},
		{label: "ceilings that do not read", code: ProgramRunRefusedBudget, edit: func(world *testProgramRunWorld, checker *ProgramAgent) {
			checker.Spec.Budget = &HarnessBudget{Id: NewId(), DayNanoUsd: 1_000_000_000}
			world.ceilings, world.ceilingsErr = nil, ErrComputePolicyUnread
		}},
	} {
		program := testRunProgram(true)
		world := newTestProgramRunWorld(t, program, nil)
		c.edit(world, &program.Agents[1])
		_, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: program.Id, Inputs: testRunInputs(), Confirmed: true})
		refused := &ProgramRunRefusedError{}
		if !errors.As(err, &refused) || refused.Code != c.code || refused.Agent != "checker" {
			t.Errorf("%s: %v", c.label, err)
			continue
		}
		if c.code == ProgramRunRefusedDisclosure && (refused.DisclosureId != "none-provider" || refused.DisclosureVersion != 2) {
			t.Errorf("%s names disclosure %q version %d", c.label, refused.DisclosureId, refused.DisclosureVersion)
		}
		world.nothingStarted(t, c.label)
	}
	// a budget within the ceilings passes, and the run starts
	program := testRunProgram(true)
	program.Agents[1].Spec.Budget = &HarnessBudget{Id: NewId(), DayNanoUsd: 5_000_000_000, MonthNanoUsd: 50_000_000_000,
		RunNanoUsd: 1_000_000_000}
	world := newTestProgramRunWorld(t, program, nil)
	world.router.script(harnessTextCall("Done."))
	world.idle(t, world.start(t, testRunInputs()).Agent)
}

// An untrusted program's run starts tainted, untrusted_program written ahead before its first node and its first call,
// so its first outward action asks as a tainted run's does, on a device or presence decision alone.
func TestUntrustedProgramRunStartsTainted(t *testing.T) {
	program := testRunProgram(false)
	world := newTestProgramRunWorld(t, program, nil)
	world.router.script(harnessTextCall("Drafted."))
	result := world.start(t, testRunInputs())
	agent := world.idle(t, result.Agent)
	if !result.Tainted || !agent.Run().Tainted() || !slices.Contains(agent.Run().TaintReasons(), RunTaintUntrustedProgram) {
		t.Fatalf("the run started %+v with reasons %v", result, agent.Run().TaintReasons())
	}
	run, err := world.runs.Get(result.Run)
	if err != nil || !run.Tainted || !slices.Contains(run.TaintReasons, RunTaintUntrustedProgram) {
		t.Fatalf("the run's file: %+v, %v", run, err)
	}
	nodes := testProgramRunNodes(world.harnessTestWorld, result.Run)
	if len(nodes) == 0 || !nodes[0].Tainted {
		t.Fatal("the run's first node was journaled untainted")
	}
	if tainted := world.router.tainted(); len(tainted) == 0 || !tainted[0] {
		t.Fatalf("the first call reached the model with the run tainted %v", tainted)
	}
	if evidence := world.firstSendEvidence(t, agent); !slices.Equal(evidence, []string{"device", "presence"}) {
		t.Fatalf("an untrusted program's first send takes %v", evidence)
	}
}

// A trusted program's run starts clean: no taint, and its first outward action asks as a clean run's does.
func TestTrustedProgramRunStartsClean(t *testing.T) {
	program := testRunProgram(true)
	world := newTestProgramRunWorld(t, program, nil)
	world.router.script(harnessTextCall("Drafted."))
	result := world.start(t, testRunInputs())
	agent := world.idle(t, result.Agent)
	if result.Tainted || agent.Run().Tainted() || len(agent.Run().TaintReasons()) != 0 {
		t.Fatalf("a trusted program's run started tainted: %v", agent.Run().TaintReasons())
	}
	if nodes := testProgramRunNodes(world.harnessTestWorld, result.Run); len(nodes) == 0 || nodes[0].Tainted {
		t.Fatal("the run's first node was journaled tainted")
	}
	if tainted := world.router.tainted(); len(tainted) == 0 || tainted[0] {
		t.Fatalf("the first call reached the model with the run tainted %v", tainted)
	}
	if evidence := world.firstSendEvidence(t, agent); !slices.Equal(evidence, []string{"device", "presence", "harness"}) {
		t.Fatalf("a trusted program's first send takes %v", evidence)
	}
}

// A confirmed call cannot silently drop the person's requested deadline.
func TestProgramRunEnclaveRefusesUncarriedDeadline(t *testing.T) {
	world := newTestProgramRunWorld(t, testRunProgram(true), nil)
	_, err := world.run.Start(t.Context(), &ProgramRunArgs{
		Program: world.program.Id, Inputs: testRunInputs(), Enclave: "build-box", Confirmed: true,
		Deadline: time.Date(2030, 5, 2, 19, 0, 0, 0, time.UTC),
	})
	if !errors.Is(err, ErrProgramInvalid) || world.reads != 0 {
		t.Fatalf("mixed start read %d versions, returned %v", world.reads, err)
	}
	world.nothingStarted(t, "a manual deadline on a remote target")
}

// On a device that opens no enclave, a run in one is refused before the program is read, with nothing started.
func TestProgramRunNoEnclaveHere(t *testing.T) {
	world := newTestProgramRunWorld(t, testRunProgram(true), nil)
	_, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: world.program.Id, Inputs: testRunInputs(),
		Enclave: "build-box", Confirmed: true})
	refused := &ProgramRunRefusedError{}
	if !errors.As(err, &refused) || refused.Code != ProgramRunRefusedPlace || refused.Place != "build-box" {
		t.Fatalf("a run in an enclave: %v", err)
	}
	if world.reads != 0 {
		t.Fatal("the program was read for a run that has no place")
	}
	world.nothingStarted(t, "a run in an enclave")
}

// What cannot start does not: an unconfirmed run, a program the member has none of, a manifest that fails Validate,
// and an entry with no instructions in a program that asks for no input.
func TestProgramRunRefusesWhatCannotStart(t *testing.T) {
	world := newTestProgramRunWorld(t, testRunProgram(true), nil)
	if _, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: world.program.Id, Inputs: testRunInputs()}); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("an unconfirmed run: %v", err)
	}
	if _, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: NewId(), Confirmed: true}); !errors.Is(err, ErrProgramNotFound) {
		t.Fatalf("an unknown program: %v", err)
	}
	invalid := testRunProgram(true)
	invalid.Entry = "nobody"
	world.program = invalid
	if _, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: invalid.Id, Inputs: testRunInputs(), Confirmed: true}); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("an invalid manifest: %v", err)
	}
	empty := testRunProgram(true)
	empty.Kind, empty.Inputs, empty.Agents[0].Spec.Instructions = ProgramKindPrompt, nil, ""
	world.program = empty
	_, err := world.run.Start(context.Background(), &ProgramRunArgs{Program: empty.Id, Confirmed: true})
	refused := &ProgramRunRefusedError{}
	if !errors.As(err, &refused) || refused.Code != ProgramRunRefusedNothing || refused.Agent != "lead" {
		t.Fatalf("a run with nothing to start on: %v", err)
	}
	world.nothingStarted(t, "runs that cannot start")
	// with instructions and no input, the run starts on the start line
	empty.Agents[0].Spec.Instructions = "Summarize yesterday's mail."
	world.router.script(harnessTextCall("Done."))
	result := world.start(t, nil)
	world.idle(t, result.Agent)
	requests := world.router.made()
	if len(requests) != 1 {
		t.Fatalf("expected one program request, got %d", len(requests))
	}
	request := requests[0]
	if prompt := request.Messages[len(request.Messages)-1].Text(); prompt != programRunStartText {
		t.Fatalf("the start line: %q", prompt)
	}
}

// Replaying a prompt must preserve the recorded trust of the original definition.
func TestProgramRunStartingPromptKeepsOriginalTrust(t *testing.T) {
	for _, trusted := range []bool{true, false} {
		program := testRunProgram(trusted)
		program.Kind, program.Inputs, program.Agents[0].Spec.Instructions = ProgramKindPrompt, nil, ""
		program.startingPrompt = "Prepare the summary.\nInclude every date."
		world := newTestProgramRunWorld(t, program, nil)
		world.router.script(harnessTextCall("Drafted."))
		result := world.start(t, nil)
		agent := world.idle(t, result.Agent)
		if result.Tainted == trusted || agent.Run().Tainted() == trusted {
			t.Fatal("replay changed trust")
		}
		calls := world.router.made()
		if len(calls) != 1 || len(calls[0].Messages) < 2 {
			t.Fatal("expected one call with an entry prompt")
		}
		prompt := calls[0].Messages[len(calls[0].Messages)-1]
		if prompt.Role != InferRoleUser || prompt.Text() != program.startingPrompt {
			t.Fatal("the entry did not receive the signed starting prompt")
		}
	}
}

// Without the personal program switch, default review is mandatory.
// The unattended default for launched agents cannot waive this check.
func TestProgramRunRequiresIndependentReviewer(t *testing.T) {
	program := testRunProgram(true)
	program.Agents[0].Spec.Reviewer = nil
	world := newTestProgramRunWorld(t, program, nil)
	world.router.script(harnessTextCall("Should not be sent."))
	result := world.start(t, testRunInputs())
	world.idle(t, result.Agent)
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	for {
		select {
		case event := <-world.events:
			if event.Type != HarnessEventAgentSettled {
				continue
			}
			if harnessStopReason(event) != HarnessStopCheckFailed || len(world.router.made()) != 0 {
				t.Fatal("a program missing its required reviewer reached a worker or reported success")
			}
			return
		case <-ctx.Done():
			t.Fatal("the missing reviewer did not settle the run")
		}
	}
}

// K-95, §33.5. A question of a program's attended run waits as long as the program says, before the device's own setting,
// for the entry agent and for each agent it launches.
func TestProgramRunQuestionTimeout(t *testing.T) {
	const timeout = 45 * time.Minute
	program := testRunProgram(true)
	program.QuestionTimeout = timeout
	world := newTestProgramRunWorldWithTools(t, program, nil, testHarnessAskTools())
	world.router.script(harnessTextCall("Ready."), harnessToolsCall([3]string{"ask", HarnessToolAskPerson, testHarnessAskArguments}),
		harnessTextCall("I wait for your answer."), harnessTextCall("Went with text."))
	agent := world.idle(t, world.start(t, testRunInputs()).Agent)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Which way do I get it?")
	events := log.until(t, HarnessEventQuestion)
	asked := events[len(events)-1].Question()
	if !asked.Attended || !asked.Deadline.Equal(asked.AskedAt.Add(timeout)) {
		t.Fatalf("the program's question waits until %s from %s", asked.Deadline, asked.AskedAt)
	}
	log.until(t, HarnessEventAgentSettled)
	world.clock.Advance(timeout)
	events = log.until(t, HarnessEventQuestionAnswered)
	if answer := events[len(events)-1].QuestionAnswered(); answer.Id != asked.Id || answer.Source != HarnessQuestionTimeout {
		t.Fatalf("the question ended as %+v", answer)
	}

	child, err := world.harness.Launch(t.Context(), agent.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultHarnessSettings()
	settings.QuestionTimeout = time.Hour
	launched := child.(*harnessAgent).programQuestionTimeout
	if wait := (harnessQuestionTurn{programTimeout: launched}).timeout(settings); wait != timeout {
		t.Fatalf("a child's question waits %v", wait)
	}
	if wait := (harnessQuestionTurn{}).timeout(settings); wait != time.Hour {
		t.Fatalf("a question of no program waits %v", wait)
	}
}
