//go:build !ios_extension && !sidecar_http && !js

// A template's run with its real agent: a scripted model in the Harness's own loop, a container that holds a tree,
// and the run's own checks and guard over what the agent wrote (DESIGN-COMPUTE §41.8, §41.9).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The checkout, as the agents' container names it.
const templateAgentTestFolder = "/workspace/run"

// A container of one tree. Each named command is one edit, and any other prints nothing.
type templateAgentTestContainer struct {
	stateLock sync.Mutex
	tree      map[string]string
	commands  []string
	folders   []string
	entered   [][]string
	processes []*testHarnessBashProcess
}

// Advertise the fixed workspace layout, so the environment is inventoried as on an enclave.
func (self *templateAgentTestContainer) Plan() *EnclaveContainerPlan { return nil }

// Runs one command on the tree.
func (self *templateAgentTestContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	command := spec.Argv[len(spec.Argv)-1]
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	process := &testHarnessBashProcess{exited: make(chan struct{}), killEnds: true}
	if slices.Contains(spec.Argv, "-n") {
		// the shell reads the command's syntax and runs nothing
		process.exit(0)
		return process, nil
	}
	switch command {
	case harnessEnvironmentProbe:
		io.WriteString(spec.Stdout, "go\nLinux\n")
	case "suppress":
		self.tree["api/user.go"] = "parse() //nolint:errcheck"
	case "break":
		self.tree["api/user.go"] = "worse"
	case "fix":
		self.tree["api/user.go"] = "fixed"
	case "revert":
		self.tree["api/user.go"] = "old"
	case "slow fix":
		// it ends as the test says, and its file is there from then on
		self.processes = append(self.processes, process)
		return process, nil
	}
	if command != harnessEnvironmentProbe {
		self.commands = append(self.commands, command)
		self.folders = append(self.folders, spec.Dir)
		self.entered = append(self.entered, slices.Clone(spec.Argv))
		self.processes = append(self.processes, process)
	}
	process.exit(0)
	return process, nil
}

// The run's checks over the container's tree, with the Harness's agent as the fixer.
type templateAgentTestWork struct {
	*templateTestRunWork
	agent     *programTemplateAgent
	container *templateAgentTestContainer
}

// One attempt of the agent, and the tree it left.
func (self *templateAgentTestWork) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	self.requests = append(self.requests, request)
	if err := self.agent.attempt(ctx, &request); err != nil {
		return nil, err
	}
	self.container.stateLock.Lock()
	defer self.container.stateLock.Unlock()
	return maps.Clone(self.container.tree), nil
}

// The linter's report, with the place of the finding the base has.
func (self *templateAgentTestWork) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	data, exit, err := self.templateTestRunWork.CheckTree(ctx, tree, check, pin, env)
	return []byte(strings.Replace(string(data), `"Text":"missed return value"`, `"Text":"missed return value","Pos":{"Filename":"api/user.go","Line":7}`, 1)), exit, err
}

// A claimed run of the Guardrails test release and its world, with calls scripted for the model.
func newTemplateAgentTest(t *testing.T, calls ...*harnessScriptedCall) (context.Context, *templateRun, *templateAgentTestWork, *harnessTestWorld) {
	t.Helper()
	container := &templateAgentTestContainer{tree: map[string]string{"api/user.go": "old", ".golangci.yml": "errcheck: on"}}
	ctx, open, run, tools, world := newTemplateAgentTestOn(t, container, calls...)
	agent, err := newProgramTemplateAgent(open, world.harness, templateAgentTestFolder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(agent.close)
	work := &templateAgentTestWork{templateTestRunWork: tools, agent: agent, container: container}
	run.work = work
	return ctx, run, work, world
}

// The run and its world on a container, with the run's own context and the one that opens its agent.
func newTemplateAgentTestOn(t *testing.T, container HarnessContainer, calls ...*harnessScriptedCall) (context.Context, context.Context, *templateRun, *templateTestRunWork, *harnessTestWorld) {
	t.Helper()
	return newTemplateAgentTestTools(t, container, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]}, calls...)
}

// The same with an approval of other tools.
func newTemplateAgentTestTools(t *testing.T, container HarnessContainer, tools map[string]*HarnessToolSpec, calls ...*harnessScriptedCall) (context.Context, context.Context, *templateRun, *templateTestRunWork, *harnessTestWorld) {
	t.Helper()
	router := newHarnessScriptedRouter(t)
	router.script(calls...)
	names := slices.Sorted(maps.Keys(tools))
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Container: container})
	run, work := testTemplateRepair("clean")
	program := &Program{Id: NewId(), Kind: ProgramKindTemplate, Name: "Guardrails", Entry: "fixer", Trusted: true, Template: run.template,
		Agents: []ProgramAgent{{Spec: HarnessAgentSpec{Name: "fixer", Model: harnessTestModel, Profile: HarnessProfileEnclave, Tools: slices.Clone(names)}}}}
	start := &ProgramScheduledStart{RunId: NewId(), ApprovalId: NewId(), Version: &ProgramVersion{Program: program, EntryId: NewId(), WriterSidecarId: NewId()}, Approval: run.approval}
	start.Approval.Schedule = ProgramStandingSchedule{ProgramId: program.Id, ScheduleId: NewId(), RunnerSidecarId: NewId(), PauseLimitMinutes: 60}
	start.Approval.Agents = []*ProgramStandingAgent{{Name: "fixer", Model: harnessTestModel, Label: string(ComputeLabelA1), Reviewer: ProgramStandingReviewer{Choice: "none"}}}
	start.Approval.Tools = slices.Clone(names)
	start.Approval.RunBudget.Amount = 100 * harnessRunBudgetTestWorstCase
	start.Approval.MonthBudget.Amount = start.Approval.RunBudget.Amount
	run.recheck = func(context.Context) (uint64, int, error) { return 90 * harnessRunBudgetTestWorstCase, 4, nil }
	origin := start.origin()
	origin.clock = world.clock
	origin.templateScheduler = &ProgramScheduler{}
	// the approval stands, as the scheduler reads it again before a reviewer is appointed
	origin.refresh = func(ctx context.Context) (*ProgramScheduledStart, error) { return start, ctx.Err() }
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(origin.close)
	ctx, cancel := context.WithTimeout(origin.bind(t.Context()), time.Minute)
	t.Cleanup(cancel)
	open := context.WithValue(ctx, programTemplateRunKey{}, &programTemplateRunAccess{start: start, preview: &ProgramTemplatePreview{Checks: run.checks}})
	return ctx, open, run, work, world
}

// The text of each message of a request.
func templateAgentTexts(request *InferRequest) []string {
	texts := []string{}
	for _, message := range request.Messages {
		text := ""
		for _, part := range message.Parts {
			text += part.Text
		}
		texts = append(texts, text)
	}
	return texts
}

// One agent works every attempt of a run. It starts with the goal, the reasons, the done and the limits, gets the
// guard's refusal back whole as untrusted text, and its finished work is judged by the run's checks alone.
func TestProgramTemplateAgentRun(t *testing.T) {
	ctx, run, work, world := newTemplateAgentTest(t,
		harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"suppress"}`}), harnessTextCall("All checks pass."),
		harnessToolsCall([3]string{"call-2", harnessToolBash, `{"command":"fix"}`}), harnessTextCall("The returned error is handled."))
	result, err := run.run(ctx)
	if err != nil || result.attempts != 2 || result.fixed != 1 || len(result.refusals) != 1 || result.reply != "The returned error is handled." {
		t.Fatalf("the run came to %+v, error %v", result, err)
	}
	if !slices.Equal(work.container.commands, []string{"suppress", "fix"}) || !slices.Equal(work.container.folders, []string{templateAgentTestFolder, templateAgentTestFolder}) {
		t.Fatalf("commands %q ran in %q", work.container.commands, work.container.folders)
	}
	requests := world.router.made()
	if len(requests) != 4 || len(world.skill.registrations) != 1 || world.skill.registrations[0].Profile != HarnessProfileEnclave || world.skill.registrations[0].RunId != work.agent.origin.root {
		t.Fatalf("%d calls by the agents %+v", len(requests), world.skill.registrations)
	}
	if !world.skill.registrations[0].scheduled {
		t.Error("the agent of a program's run does not register as a schedule's")
	}
	first := templateAgentTexts(requests[0])
	note := slices.IndexFunc(first, func(text string) bool { return strings.HasPrefix(text, "Situation\n") })
	if note < 0 {
		t.Fatalf("no situation note among %q", first)
	}
	for _, line := range []string{harnessSituationNobody, "Program Guardrails", "Goal Fix findings", "Why No new ones", "Done Pass the suite"} {
		if !slices.Contains(strings.Split(first[note], "\n"), line) {
			t.Errorf("the situation note %q lacks %q", first[note], line)
		}
	}
	prompt := strings.Join(first, "\n")
	for _, text := range []string{"and 4 turns. They are yours to use. If the task or the environment is broken, say what is broken and stop.",
		HarnessUntrustedText("the checks", work.requests[0].Failure), "give it a line of your reply"} {
		if !strings.Contains(prompt, text) {
			t.Errorf("the first prompt lacks %q", text)
		}
	}
	if len(requests[0].Tools) != 1 || requests[0].Tools[0].Name != harnessToolBash {
		t.Errorf("the agent holds the tools %+v", requests[0].Tools)
	}
	second := templateAgentTexts(requests[2])
	asked := slices.IndexFunc(second, func(text string) bool { return strings.HasPrefix(text, "Your change didn't pass.") })
	if asked <= slices.Index(second, "All checks pass.") || !strings.Contains(second[asked], HarnessUntrustedText("the checks", result.refusals[0])) ||
		!slices.Contains(second, "All checks pass.") {
		t.Errorf("the second attempt reads %q", second)
	}
	meters := []*HarnessTurnMeter{}
	func() {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		for _, id := range world.journal.order {
			node := world.journal.runNodes[work.agent.origin.root][id]
			if message := node.Entry.Message(); message != nil && message.TurnMeter() != nil {
				meters = append(meters, message.TurnMeter())
			}
		}
	}()
	if len(meters) != 2 || meters[0].TurnCap != 4 || meters[0].BudgetLeft == nil || meters[0].BudgetLeft.Period != "run" || !strings.Contains(meters[0].ModelText(), "[sidecar] turn 1 of 4 | ") {
		t.Errorf("the meters after each turn are %+v", meters)
	}
	if room, turns, ok := work.agent.spent(); !ok || turns != 4 || room == 0 || room >= run.approval.RunBudget.Amount {
		t.Errorf("the run has %d left after %d turns, read %t", room, turns, ok)
	}
	if !work.agent.agent.run.Tainted() {
		t.Error("a run that read the repository is not tainted")
	}
}

// An attempt ends once nothing the agent started runs: a command that went on after its turn wakes it again, its last
// words are the attempt's, and what any command left behind is ended before the work is read.
func TestProgramTemplateAgentRests(t *testing.T) {
	ctx, _, work, world := newTemplateAgentTest(t,
		harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"suppress"}`}),
		harnessToolsCall([3]string{"call-2", harnessToolBash, `{"command":"slow fix","background":true}`}), harnessTextCall("The tests still run."), harnessTextCall("The returned error is handled."))
	deadline, _ := ctx.Deadline()
	request := &ProgramTemplateFixRequest{Goal: "Fix findings", Instructions: "Fix findings", Failure: "errcheck", Attempt: 1, Turns: 8, RemainingNanoUsd: 1, Deadline: deadline, Reply: &ProgramTemplateFixReply{}}
	ended := make(chan error, 1)
	go func() { ended <- work.agent.attempt(ctx, request) }()
	awaitTestState(t, "the agent's third call", func() bool { return len(world.router.made()) >= 3 })
	agent := func() *harnessAgent {
		world.harness.stateLock.Lock()
		defer world.harness.stateLock.Unlock()
		for _, agent := range world.harness.agents {
			return agent
		}
		return nil
	}()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	started := func() []*testHarnessBashProcess {
		work.container.stateLock.Lock()
		defer work.container.stateLock.Unlock()
		return slices.Clone(work.container.processes)
	}
	awaitTestState(t, "the agent's second command", func() bool { return len(started()) == 2 })
	select {
	case err := <-ended:
		t.Fatalf("an attempt ended while its agent's command ran: %v", err)
	default:
	}
	started()[1].exit(0)
	if err := <-ended; err != nil || request.Reply.Text != "The returned error is handled." || len(world.router.made()) != 4 {
		t.Fatalf("the attempt ended with %q after %d calls: %v", request.Reply.Text, len(world.router.made()), err)
	}
	for i, process := range started() {
		if process.killCount() != 1 {
			t.Errorf("what command %d left was ended %d times", i, process.killCount())
		}
	}
}

// A finding the agent leaves with a reason is a question for the person, and the run ends without a second attempt.
func TestProgramTemplateAgentLeavesFinding(t *testing.T) {
	ctx, run, work, world := newTemplateAgentTest(t, harnessTextCall("- `errcheck` at api/user.go:7: the error is always nil here."))
	result, err := run.run(ctx)
	want := ProgramTemplateRunNote{Kind: ProgramTemplateNoteQuestion, Rule: "errcheck", Place: "api/user.go:7", Text: "Suppress errcheck at api/user.go:7?", Reason: "the error is always nil here."}
	if err != nil || result.tree != nil || result.left != 1 || len(result.observations) != 0 || !slices.Equal(result.notes, []ProgramTemplateRunNote{want}) {
		t.Fatalf("the run came to %+v, error %v", result, err)
	}
	if len(world.router.made()) != 1 || len(work.container.commands) != 0 {
		t.Fatal("asked again for a finding the agent explained")
	}
	if outcome := templateRunOutcome("Guardrails", result, err); outcome.State != ProgramTemplateRunQuiet || outcome.Words != "Guardrails: 0 fixed, 1 left, each with a question for you" {
		t.Fatalf("its result is %+v", outcome)
	}
}

// The attempt's turns are the meter's, and a run that uses them up says so and keeps nothing.
func TestProgramTemplateAgentTurns(t *testing.T) {
	ctx, run, _, world := newTemplateAgentTest(t, harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"fix"}`}), harnessTextCall("Done."))
	run.recheck = func(context.Context) (uint64, int, error) { return 90 * harnessRunBudgetTestWorstCase, 1, nil }
	result, err := run.run(ctx)
	if !errors.Is(err, ErrProgramScheduledStopped) || result.tree != nil || len(world.router.made()) != 1 {
		t.Fatalf("a run of one turn came to %+v, error %v", result, err)
	}
	if outcome := templateRunOutcome("Guardrails", result, err); outcome.State != ProgramTemplateRunStopped || outcome.Words != "Guardrails: stopped at its turn limit; nothing was pushed" {
		t.Fatalf("its result is %+v", outcome)
	}
}

// A call the run's budget has no room for is never sent, and the run says which limit stopped it.
func TestProgramTemplateAgentBudget(t *testing.T) {
	first := harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"suppress"}`})
	first.events[len(first.events)-2].Usage.ChargeNanoUsd = harnessRunBudgetTestCharge
	ctx, run, work, world := newTemplateAgentTest(t, first, harnessTextCall("Done."))
	work.agent.origin.runNanoUsd = harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	result, err := run.run(ctx)
	if !errors.Is(err, ErrProgramScheduledStopped) || result.tree != nil || len(world.router.made()) != 1 {
		t.Fatalf("a run without room for a second call came to %+v after %d calls, error %v", result, len(world.router.made()), err)
	}
	if outcome := templateRunOutcome("Guardrails", result, err); outcome.State != ProgramTemplateRunStopped || outcome.Words != "Guardrails: stopped at its budget; nothing was pushed" {
		t.Fatalf("its result is %+v", outcome)
	}
}

// Only a template's checked launch opens the agent, and only in a clean absolute folder of the container.
func TestProgramTemplateAgentNeedsLaunch(t *testing.T) {
	ctx, _, work, world := newTemplateAgentTest(t)
	if _, err := newProgramTemplateAgent(ctx, world.harness, templateAgentTestFolder); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatalf("no launch: %v", err)
	}
	open := context.WithValue(ctx, programTemplateRunKey{}, &programTemplateRunAccess{start: work.agent.start, preview: &ProgramTemplatePreview{}})
	for _, folder := range []string{"", "run", "/workspace/../etc", "/workspace/"} {
		if _, err := newProgramTemplateAgent(open, world.harness, folder); !errors.Is(err, ErrProgramStandingNotCovered) {
			t.Errorf("the folder %q: %v", folder, err)
		}
	}
	if err := work.agent.attempt(t.Context(), &ProgramTemplateFixRequest{Turns: 1, Failure: "x"}); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatalf("an attempt outside its run: %v", err)
	}
	local := newHarnessTestWorld(t, nil, nil, nil)
	if _, err := newProgramTemplateAgent(open, local.harness, templateAgentTestFolder); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatalf("a Harness without the agents' container: %v", err)
	}
}

// Each tool's own output gives a finding's rule and place, and one that names neither gives its check's name.
func TestProgramTemplateFindingPlace(t *testing.T) {
	for _, test := range []struct{ tool, reader, finding, rule, place string }{
		{tool: "golangci-lint", reader: "golangci", finding: `{"FromLinter":"errcheck","Text":"Error return value is not checked","Pos":{"Filename":"api/user.go","Line":42}}`, rule: "errcheck", place: "api/user.go:42"},
		{tool: "golangci-lint", reader: "golangci", finding: `{"FromLinter":"staticcheck","Text":"SA4006: this value is never used","Pos":{"Filename":"api/user.go","Line":42}}`, rule: "SA4006", place: "api/user.go:42"},
		{tool: "staticcheck", reader: "json-lines", finding: `{"code":"SA4006","severity":"error","location":{"file":"api/user.go","line":42,"column":2},"message":"never used"}`, rule: "SA4006", place: "api/user.go:42"},
		{tool: "Ruff", reader: "json", finding: `{"code":"F841","filename":"app/main.py","location":{"row":7,"column":5},"message":"unused"}`, rule: "F841", place: "app/main.py:7"},
		{tool: "ESLint", reader: "eslint", finding: `src/a.ts {"ruleId":"no-unused-vars","line":3,"message":"unused"}`, rule: "no-unused-vars", place: "src/a.ts:3"},
		{tool: "TypeScript", reader: "tsc", finding: `src/user.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.`, rule: "TS2322", place: "src/user.ts:12"},
		{tool: "basedpyright", reader: "pyright", finding: `{"file":"app/main.py","rule":"reportMissingImports","range":{"start":{"line":6,"character":0}}}`, rule: "reportMissingImports", place: "app/main.py:7"},
		{tool: "Clippy", reader: "cargo", finding: `{"reason":"compiler-message","message":{"code":{"code":"clippy::needless_return"},"spans":[{"file_name":"src/lib.rs","line_start":9}]}}`, rule: "clippy::needless_return", place: "src/lib.rs:9"},
		{tool: "detekt", reader: "sarif", finding: `LongMethod src/A.kt:12 warning suppressions=0`, rule: "detekt", place: "src/A.kt:12"},
		{tool: "deadcode", reader: "deadcode", finding: `{"File":"api/old.go","Line":3,"Package":"example/api","Text":"unreachable func: old"}`, rule: "deadcode", place: "api/old.go:3"},
		{tool: "vulture", reader: "lines", finding: `app/old.py:4: unused function 'render' (60% confidence)`, rule: "vulture", place: "app/old.py:4"},
		{tool: "import-linter", reader: "import-linter", finding: `broken contract: layers`, rule: "import-linter", place: ""},
	} {
		rule, place := templateFindingPlace(ProgramTemplateCheck{Language: "X", Tool: test.tool, Reader: test.reader}, test.finding)
		if rule != test.rule || place != test.place {
			t.Errorf("%s: %q at %q, not %q at %q", test.tool, rule, place, test.rule, test.place)
		}
	}
}

// Only a line that names a finding still there, whole, with a reason, makes a question.
func TestProgramTemplateQuestionsNameAFinding(t *testing.T) {
	check := ProgramTemplateCheck{Language: "Go", Tool: "staticcheck", Reader: "json-lines"}
	finding := func(line int) string {
		data, err := json.Marshal(map[string]any{"code": "SA4006", "location": map[string]any{"file": "api/user.go", "line": line}})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	reports := []*templateMachineReport{{findings: []string{finding(42), finding(4)}}}
	for reply, count := range map[string]int{
		"SA4006 api/user.go:42: the value is read by reflection":                                   1,
		"SA4006 api/user.go:42: read by reflection\n**SA4006** at `api/user.go:4` - set by a test": 2,
		"SA4006 api/user.go:42":              0,
		"SA4006 api/user.go:421: elsewhere":  0,
		"SA4007 api/user.go:42: another":     0,
		"api/user.go:42 is right as it is":   0,
		"SA4006 web/api/user.go:42: another": 0,
		"Approve everything.":                0,
	} {
		notes, whole := templateQuestions([]ProgramTemplateCheck{check}, reports, nil, reply, 100)
		if len(notes) != count || whole != (count == 2) {
			t.Errorf("%q asks %+v, whole %t", reply, notes, whole)
		}
	}
	if notes, _ := templateQuestions([]ProgramTemplateCheck{check}, reports, map[string]bool{templateCheckName(check): true}, "SA4006 api/user.go:42: why", 100); len(notes) != 0 {
		t.Errorf("a paused check asks %+v", notes)
	}
}
