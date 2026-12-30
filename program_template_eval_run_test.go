//go:build !ios_extension && !sidecar_http

// A whole evaluation over a repository whose history proves its tasks, with rooms that hold their trees in memory and
// agents a table scripts (DESIGN-COMPUTE §31.14.1, §41.19). The mining, the plan, the statistics, the money and the
// reports are the product's.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Checkouts and rooms in memory. A suite is what templateEvalTestSuites reads of a tree.
type templateEvalTestRooms struct {
	t          *testing.T
	repository *templateTestRepository

	stateLock sync.Mutex
	trees     map[*programTemplateRoom]map[string]string
	users     map[int]bool
	opened    int
	// The checks of every tree, and those before the first agent worked.
	checks, mined int
	kept          map[string]string
	// Whether every commit's suite reads the rule's file, as a repository's own check of its documents does.
	readsRule bool
	// What the enclave answers a suite it can't start.
	unstarted error
	// The commands of drafts that ran, and the one that fails.
	commands []string
	failing  string
}

var _ templateEvalRooms = (*templateEvalTestRooms)(nil)

// The files at commit.
func (self *templateEvalTestRooms) EvalTree(ctx context.Context, commit string) (map[string]string, error) {
	files, _ := self.repository.read(self.t, commit)
	return files, ctx.Err()
}

// The suites' results as a report, run only while no agent's room is open.
func (self *templateEvalTestRooms) EvalCheck(ctx context.Context, modes templateEvalModes, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if !check.Whole || pin == (ProgramSha256{}) || env["DO_NOT_TRACK"] != "1" {
		self.t.Errorf("a check ran as %+v", check)
	}
	self.checks++
	if self.unstarted != nil {
		return nil, 0, self.unstarted
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// the hidden tests are laid out where no agent's room is left
		if len(self.trees) != 0 {
			self.t.Errorf("a suite ran with %d rooms open", len(self.trees))
		}
	}()
	exit, output := 0, strings.Builder{}
	if self.readsRule && tree["AGENTS.md"] != "Run make.\n" {
		// the suite stops at a document that isn't as it was
		tree = map[string]string{}
	}
	for name, passed := range templateEvalTestSuites(tree) {
		name, action := strings.ReplaceAll(name, "/", "."), "pass"
		if !passed {
			exit, action = 1, "fail"
		}
		fmt.Fprintf(&output, "{\"Action\":\"run\",\"Package\":\"a\",\"Test\":%q}\n{\"Action\":%q,\"Package\":\"a\",\"Test\":%q}\n", name, action, name)
	}
	return []byte(output.String()), exit, ctx.Err()
}

// A room with a tree of its own, no two under one user.
func (self *templateEvalTestRooms) EvalRoom(ctx context.Context, guest Id, slot int, commit string, env map[string]string) (*programTemplateRoom, error) {
	tree, err := self.EvalTree(ctx, commit)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.users[slot] {
		self.t.Errorf("two rooms are open under one user")
	}
	self.opened++
	room := &programTemplateRoom{guest: guest, name: fmt.Sprintf("room-%d", self.opened), userId: slot}
	self.users[slot], self.trees[room] = true, tree
	return room, err
}

// Writes the file, or removes it.
func (self *templateEvalTestRooms) EvalWrite(ctx context.Context, room *programTemplateRoom, file, text string, stands bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stands {
		self.trees[room][file] = text
	} else {
		delete(self.trees[room], file)
	}
	return ctx.Err()
}

// Notes the command, which fails if the test said so.
func (self *templateEvalTestRooms) EvalCommand(ctx context.Context, room *programTemplateRoom, command string) (string, int, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if tree, ok := self.trees[room]; !ok || tree["AGENTS.md"] != "Run make.\n" {
		self.t.Errorf("a draft's command runs in a room that isn't the base commit's")
	}
	self.commands = append(self.commands, command)
	if command == self.failing {
		return "no rule to make target", 2, false, ctx.Err()
	}
	return "", 0, false, ctx.Err()
}

// The room's tree, and ends the room.
func (self *templateEvalTestRooms) EvalLeft(ctx context.Context, room *programTemplateRoom) (map[string]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tree, ok := self.trees[room]
	if !ok {
		return nil, ErrProgramInvalid
	}
	delete(self.trees, room)
	delete(self.users, room.userId)
	return tree, ctx.Err()
}

// Keeps the files, under a name made of the message.
func (self *templateEvalTestRooms) EvalKeep(ctx context.Context, files map[string]string, message string) (string, error) {
	maps.Copy(self.kept, files)
	digest := sha256.Sum256([]byte(message))
	return fmt.Sprintf("%x", digest[:20]), ctx.Err()
}

// Agents by a table: whether one solves its task with a rule, and what it spends.
type templateEvalTestAgents struct {
	t      *testing.T
	rooms  *templateEvalTestRooms
	solves func(rule string, module int) bool
	tokens func(rule string) int64
	drafts map[string]string
	// The commands each scope's draft relies on.
	commands map[string][]string
	// The money, and what the person answers a raise with.
	month, run, call uint64
	bound            bool
	answer           error
	private          bool
	fail             error
	draftFail        error
	// Whether the repository's notes, which use no library, are tasks beside its modules (newTemplateTeachTest).
	notes bool

	stateLock sync.Mutex
	works     int
	noted     int
	raised    []uint64
	summaries []string
	evidence  []string
	closed    bool
}

var _ templateEvalAgents = (*templateEvalTestAgents)(nil)

// The rule with a number, so no two are alike.
func (self *templateEvalTestAgents) Reword(ctx context.Context, name, rule string, others []string) (string, error) {
	return fmt.Sprintf("Reworded %d: %s", len(others)+1, rule), ctx.Err()
}

// The scope's draft, the evidence it was asked with kept.
func (self *templateEvalTestAgents) Draft(ctx context.Context, ask *ProgramEvalDraftAsk) (*ProgramEvalDraftAnswer, error) {
	self.evidence = append(self.evidence, ask.Evidence)
	return &ProgramEvalDraftAnswer{Text: self.drafts[ask.Scope], Commands: self.commands[ask.Scope]}, self.draftFail
}

// Solves the task or not by the table, and counts what that spends.
func (self *templateEvalTestAgents) Work(ctx context.Context, room *programTemplateRoom, name, rule, task string) (*templateEvalAttempt, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fail != nil {
		return nil, self.fail
	}
	self.works++
	module, folder := 0, "m"
	if _, err := fmt.Sscanf(task, "Fill module %d", &module); err != nil {
		if _, err := fmt.Sscanf(task, "Write the note number %d of", &module); err != nil || !self.notes {
			self.t.Errorf("the task reads %q", task)
		}
		folder = "n"
		self.noted++
	}
	folder = fmt.Sprintf("%s%d", folder, module)
	self.rooms.stateLock.Lock()
	defer self.rooms.stateLock.Unlock()
	if self.works == 1 {
		self.rooms.mined = self.rooms.checks
	}
	tree := self.rooms.trees[room]
	if tree[folder+"/a_test.go"] != "" || strings.Contains(task, "test") {
		self.t.Errorf("the agent of module %d has its hidden test", module)
	}
	file, section, _ := strings.Cut(name, "#")
	if _, stands := tree[file]; rule == "" && section == "" && stands || rule == "" && strings.Contains(tree[file], "# "+section+"\n") || !strings.Contains(tree[file], rule) {
		self.t.Errorf("the room of an agent with the rule %q of %s holds %q", rule, name, tree[file])
	}
	if self.solves(rule, module) {
		tree[folder+"/a.go"] = "value\n"
	}
	tokens := int64(100)
	if self.tokens != nil {
		tokens = self.tokens(rule)
	}
	return &templateEvalAttempt{run: NewId(), usage: PickerUsage{Tokens: PickerClasses{Output: tokens}, ActiveMs: 1000}, calls: 2, elapsed: 2 * time.Second,
		trajectory: fmt.Sprintf("assistant: working on module %d\n$ make\n", module), output: "Done.", private: self.private}, nil
}

// Records the raise and answers it as the test set.
func (self *templateEvalTestAgents) Raise(ctx context.Context, nanoUsd uint64, summary string) error {
	self.raised, self.summaries = append(self.raised, nanoUsd), append(self.summaries, summary)
	return self.answer
}

// What is left of the month, the run and the call, and whether it is bound.
func (self *templateEvalTestAgents) Room() (uint64, uint64, uint64, bool) {
	return self.month, self.run, self.call, self.bound
}

// A fixed price for each piece of work.
func (self *templateEvalTestAgents) Spent() uint64 { return uint64(self.works) * 100 }

// Notes the close.
func (self *templateEvalTestAgents) Close() { self.closed = true }

// A repository of n merged pull requests, each in a module of its own, and an evaluation of its rules.
func newTemplateEvalTest(t *testing.T, n int, rules map[string]string) (*templateEvaluation, *templateEvalTestRooms, *templateEvalTestAgents) {
	t.Helper()
	repository := newTemplateTestRepository()
	files := map[string]string{"go.mod": "module acme\n", "base_test.go": "want go.mod module\n"}
	maps.Copy(files, rules)
	last := repository.commitOn(t, 0, "start\n", files, "")
	for i := range n {
		files = maps.Clone(files)
		files[fmt.Sprintf("m%d/a.go", i)] = "value\n"
		files[fmt.Sprintf("m%d/a_test.go", i)] = fmt.Sprintf("want m%d/a.go value\n", i)
		last = repository.commitOn(t, int64(i+1), fmt.Sprintf("Fill module %d with its value (#%d)\n", i, i+1), files, last)
	}
	rooms := &templateEvalTestRooms{t: t, repository: repository, trees: map[*programTemplateRoom]map[string]string{}, users: map[int]bool{}, kept: map[string]string{}}
	agents := &templateEvalTestAgents{t: t, rooms: rooms, solves: func(rule string, module int) bool { return rule != "" || module%2 == 0 }}
	run, _ := testTemplateRepair("clean")
	run.checks = []ProgramTemplateCheck{{Tool: "suite", Version: "1", Seconds: 30, Command: []string{"suite"}, Reader: "test2json", Whole: true}}
	price := PickerClasses{Fresh: 1, Write: 1, Read: 1, Output: 1}
	return &templateEvaluation{settings: DefaultProgramSettings(), clock: &templateTestClock{now: time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)}, log: &testApprovalLogger{}, run: run, rooms: rooms, agents: agents,
		history: repository.history(), name: "Eval suite", base: last, files: files,
		cell:  templateEvalCell{Family: "glm", Model: "example", CliVersion: "1.4", Settings: ProgramSha256{1}, Runs: 3},
		rates: PickerReferenceRates(price, 1), price: PickerPrice{NanoUsd: price}, perRun: 100, tasks: map[string]*templateEvalTask{}, env: templateCheckEnvironment()}, rooms, agents
}

// One run of the schedule, within a deadline as every run has.
func (self *templateEvaluation) runForTest(t *testing.T) (*ProgramTemplateRunResult, []templateEvalProposal, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	outcome, proposals, err := self.evaluate(ctx)
	if outcome.Words == "" {
		return outcome, proposals, err
	}
	if raw, encodeErr := outcome.encode(self.settings); encodeErr != nil || programTemplateRunResult(raw, self.settings) == nil {
		t.Fatalf("no record holds %+v: %v", outcome, encodeErr)
	}
	return outcome, proposals, err
}

// What the app shows of the outcome's report of rule, computed again from the file the branch holds.
func (self *templateEvalTestRooms) view(outcome *ProgramTemplateRunResult, rule string, settings *ProgramSettings) (*ProgramTemplateReportView, error) {
	ref := templateEvalAsked(outcome.Reports, rule, nil)
	if ref == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	scope := ProgramTemplateReadScope{ProgramId: NewId(), EntryId: NewId()}
	evidence, err := ref.evidence([]byte(self.kept[ref.File]), scope, settings)
	if err != nil {
		return nil, err
	}
	evidence.Reports = outcome.Reports
	snapshot, err := evidence.snapshot(scope)
	if err != nil {
		return nil, err
	}
	return snapshot.view(&ProgramVersion{EntryId: scope.EntryId, Program: &Program{Id: scope.ProgramId, Kind: ProgramKindTemplate, Template: &ProgramTemplate{Id: "evals"}}})
}

// 36 merged pull requests, one rule, three arms and three runs: 324 runs, each in a room of its own that is gone with it,
// and a report that says the rule helps. The next run has nothing to do until the rule, the model, the version or the
// month changes, and it then plans with the spread the first one measured.
func TestProgramTemplateEvaluationMeasuresARule(t *testing.T) {
	evaluation, rooms, agents := newTemplateEvalTest(t, 36, map[string]string{"AGENTS.md": "Run make.\n"})
	outcome, proposals, err := evaluation.runForTest(t)
	want := "AGENTS.md helps: +50 points, 95% interval +33 to +67, more than its rewording's spread of 0"
	if err != nil || outcome.State != ProgramTemplateRunPassed || outcome.Words != "Eval suite: "+want || len(proposals) != 0 || outcome.NanoUsd != 32400 {
		t.Fatalf("the run came to %+v with %d proposals: %v", outcome, len(proposals), err)
	}
	if agents.works != 324 || rooms.opened != 324 || len(rooms.trees) != 0 || len(rooms.kept) != 1 || len(agents.raised) != 0 {
		t.Fatalf("%d agents worked in %d rooms, %d still open; the branch holds %d files", agents.works, rooms.opened, len(rooms.trees), len(rooms.kept))
	}
	// the agents without a rule left 18 of the tasks as they were, three times each
	if graded := rooms.checks - rooms.mined; graded != 324-3*18 {
		t.Errorf("%d trees were graded by their tests", graded)
	}
	ref := outcome.Reports[0]
	if len(outcome.Reports) != 1 || !ref.valid() || ref.SpreadPpm < 500_000 || ref.SpreadPpm > 510_000 {
		t.Fatalf("the record names %+v", outcome.Reports)
	}
	view, err := rooms.view(outcome, "AGENTS.md", evaluation.settings)
	if err != nil || view.Words != strings.TrimPrefix(want, "AGENTS.md ") || view.Report.Preview.TotalRuns != 324 || view.Report.Preview.MinimumPoints != 47 || len(view.Rules) != 1 {
		t.Fatalf("the app shows %+v: %v", view, err)
	}
	// a report that isn't the one the signed record names is refused
	for name, change := range map[string]func(string) string{
		"another verdict": func(raw string) string {
			return strings.Replace(raw, `"verdict":"helps"`, `"verdict":"hurts"`, 1)
		},
		"another text": func(raw string) string { return strings.Replace(raw, "Run make.", "Run rm.", 1) },
		"nothing":      func(string) string { return "" },
	} {
		held := rooms.kept[ref.File]
		if rooms.kept[ref.File] = change(held); rooms.kept[ref.File] == held {
			t.Fatalf("%s changed nothing", name)
		}
		if _, err := rooms.view(outcome, "", evaluation.settings); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			t.Errorf("%s reads as %v", name, err)
		}
		rooms.kept[ref.File] = held
	}

	again := func(change func(*templateEvaluation)) *ProgramTemplateRunResult {
		t.Helper()
		next, _, nextAgents := newTemplateEvalTest(t, 36, map[string]string{"AGENTS.md": "Run make.\n"})
		next.reports = slices.Clone(outcome.Reports)
		change(next)
		result, _, err := next.runForTest(t)
		if err != nil {
			t.Fatal(err)
		}
		if ran := nextAgents.works != 0; ran != (result.State == ProgramTemplateRunPassed) {
			t.Fatalf("%d agents worked for %+v", nextAgents.works, result)
		}
		return result
	}
	quiet := again(func(*templateEvaluation) {})
	if quiet.State != ProgramTemplateRunQuiet || quiet.Words != "Eval suite: no rule, model or version changed since the last reports; nothing ran" || !slices.Equal(quiet.Reports, outcome.Reports) {
		t.Fatalf("a week with no change came to %+v", quiet)
	}
	for name, change := range map[string]func(*templateEvaluation){
		"the rule":    func(next *templateEvaluation) { next.files["AGENTS.md"] = "Run make all.\n" },
		"the model":   func(next *templateEvaluation) { next.cell.Model = "other" },
		"the version": func(next *templateEvaluation) { next.cell.CliVersion = "1.5" },
		"a setting":   func(next *templateEvaluation) { next.cell.Settings = ProgramSha256{2} },
		"the month": func(next *templateEvaluation) {
			next.clock.(*templateTestClock).Advance(32 * 24 * time.Hour)
		},
	} {
		if result := again(change); len(result.Reports) != 1 || result.Reports[0].Verdict != "helps" || result.Reports[0] == ref {
			t.Errorf("%s changed and the record holds %+v", name, result.Reports)
		}
	}
	gone := again(func(next *templateEvaluation) { delete(next.files, "AGENTS.md") })
	if len(gone.Reports) != 0 || gone.State != ProgramTemplateRunQuiet {
		t.Fatalf("a repository without its rule keeps %+v", gone)
	}
}

// An arm says what its agent reads and nothing of how its work is graded: a suite that reads the rule's file finds it as
// the pull request's base has it. What an agent itself wrote there is its work, and is graded as it left it.
func TestProgramTemplateEvaluationGradesTheWorkAlone(t *testing.T) {
	evaluation, rooms, agents := newTemplateEvalTest(t, 9, map[string]string{"AGENTS.md": "Run make.\n"})
	rooms.readsRule = true
	agents.solves = func(string, int) bool { return true }
	outcome, _, err := evaluation.runForTest(t)
	if err != nil || len(outcome.Reports) != 1 {
		t.Fatalf("the run came to %+v: %v", outcome, err)
	}
	view, err := rooms.view(outcome, "AGENTS.md", evaluation.settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, arm := range view.Report.Arms {
		if arm.Metrics.Success != 1 {
			t.Errorf("an arm whose agents all solved their tasks is graded %+v", arm)
		}
	}
	base := map[string]string{"AGENTS.md": "Run make.\n", "a.go": "one\n"}
	for name, row := range map[string]struct {
		left templateEvalLeft
		want string
	}{
		"the arm's text":     {left: templateEvalLeft{tree: map[string]string{"AGENTS.md": "Reworded.\n"}, content: "Reworded.\n", stands: true}, want: "Run make.\n"},
		"no rule":            {left: templateEvalLeft{tree: map[string]string{}}, want: "Run make.\n"},
		"the agent's own":    {left: templateEvalLeft{tree: map[string]string{"AGENTS.md": "Mine.\n"}, content: "Reworded.\n", stands: true}, want: "Mine.\n"},
		"the agent's first":  {left: templateEvalLeft{tree: map[string]string{"AGENTS.md": "Mine.\n"}}, want: "Mine.\n"},
		"the agent's remove": {left: templateEvalLeft{tree: map[string]string{}, content: "Reworded.\n", stands: true}, want: ""},
	} {
		if got := row.left.graded("AGENTS.md", base)["AGENTS.md"]; got != row.want {
			t.Errorf("%s is graded with %q", name, got)
		}
	}
}

// What a run holds of its agents' words is what a drafting model may read: of the rule as written, and only with drafts.
func TestProgramTemplateEvaluationHoldsNoUnreadWords(t *testing.T) {
	for _, drafts := range []bool{false, true} {
		evaluation, _, agents := newTemplateEvalTest(t, 1, map[string]string{"AGENTS.md": "Run make.\n"})
		if drafts {
			evaluation.drafts = &ProgramTemplateDraftQuote{Model: "drafter", Label: "A1", ExtraNanoUsd: 1}
		}
		work := &templateEvalWork{evaluation: evaluation, rule: &templateEvalRule{path: "AGENTS.md", text: "Run make.\n"}, rooms: map[Id]*programTemplateRoom{}, attempts: map[Id]*templateEvalAttempt{}, left: map[Id]*templateEvalLeft{}}
		tasks, _, err := evaluation.history.evalTasks(t.Context(), evaluation.base, nil, evaluation, evaluation.settings.templateEval())
		if err != nil || len(tasks) != 1 {
			t.Fatalf("mined %d tasks: %v", len(tasks), err)
		}
		evaluation.tasks[tasks[0].task.Name] = tasks[0]
		for _, text := range []string{"", "Run make.\n", "Reworded.\n"} {
			snapshot, err := work.Admit(t.Context(), tasks[0].task)
			if err == nil {
				_, err = work.Place(t.Context(), snapshot, &templateEvalPlacement{Path: "AGENTS.md", Rule: text})
			}
			if err == nil {
				err = work.Work(t.Context(), snapshot, tasks[0].task.Name)
			}
			if err != nil {
				t.Fatal(err)
			}
			attempt := work.attempts[snapshot.Guest]
			if held := attempt.trajectory != "" || attempt.output != ""; held != (drafts && text == "Run make.\n") {
				t.Errorf("with drafts %t, the run of %q holds %q and %q", drafts, text, attempt.trajectory, attempt.output)
			}
		}
		if agents.works != 3 {
			t.Fatalf("%d agents worked", agents.works)
		}
	}
}

// The spread the last report measured plans the next one of the very same runs, and none of another model's.
func TestProgramTemplateEvaluationPilot(t *testing.T) {
	evaluation, _, _ := newTemplateEvalTest(t, 1, map[string]string{"AGENTS.md": "Run make.\n"})
	rule := &templateEvalRule{path: "AGENTS.md", text: "Run make all.\n"}
	evaluation.reports = []ProgramTemplateEvalRef{{Rule: "AGENTS.md", Model: "example", CliVersion: "1.4", Settings: ProgramSha256{1}, Runs: 3, SpreadPpm: 190_000}}
	tasks := []ProgramEvalTask{}
	for i := range 36 {
		tasks = append(tasks, ProgramEvalTask{Name: fmt.Sprint(i), Module: fmt.Sprint(i), BaseCommit: fmt.Sprint(i)})
	}
	if power := templateMinimumEffect(evaluation.cell, tasks, evaluation.pilot(rule)); power.points != 9 || power.conservative {
		t.Fatalf("a spread of 19 points plans %+v", power)
	}
	evaluation.cell.Model = "other"
	if evaluation.pilot(rule) != nil {
		t.Fatal("another model's spread is taken")
	}
}

// A rule that makes no difference and costs more is proposed for removal, with the report. Eight tasks say nothing.
func TestProgramTemplateEvaluationProposesARemoval(t *testing.T) {
	costly := func(evaluation *templateEvaluation, agents *templateEvalTestAgents) {
		agents.solves = func(rule string, module int) bool { return true }
		agents.tokens = func(rule string) int64 {
			if rule == "" {
				return 100
			}
			return 111
		}
	}
	plan := "rule AGENTS.md#Style\n"
	rules := map[string]string{"AGENTS.md": "# Build\nmake\n# Style\nTabs.\n", templateEvalPlanPath: plan}
	evaluation, rooms, agents := newTemplateEvalTest(t, 36, rules)
	costly(evaluation, agents)
	outcome, proposals, err := evaluation.runForTest(t)
	want := "no detectable difference: it may help or hurt by up to 47 points, and it costs 11% more per solved task"
	if err != nil || outcome.Words != "Eval suite: AGENTS.md#Style "+want || outcome.Reports[0].Verdict != "costs more for nothing" || len(proposals) != 1 {
		t.Fatalf("the run came to %+v with %d proposals: %v", outcome, len(proposals), err)
	}
	proposal := proposals[0]
	if whole, stands := proposal.rule.with(proposal.text); proposal.change != ProgramTemplateChangeRemove || !stands || whole != "# Build\nmake\n" || proposal.words != want ||
		!strings.Contains(proposal.report, `"verdict": "costs more for nothing"`) || strings.Contains(proposal.report, "Tabs.") {
		t.Fatalf("the proposal is %+v", proposal)
	}
	if view, err := rooms.view(outcome, "AGENTS.md#Style", evaluation.settings); err != nil || view.Report.Verdict != "costs more for nothing" {
		t.Fatalf("the app shows %+v: %v", view, err)
	}

	// a gain that was detected is something for the money, though another wording has none of it
	gains, _, agents := newTemplateEvalTest(t, 36, map[string]string{"AGENTS.md": "Tabs.\n"})
	agents.solves = func(rule string, module int) bool { return strings.HasPrefix(rule, "Tabs.") || module%2 == 0 }
	agents.tokens = func(rule string) int64 { return int64(100 + 900*min(len(rule), 1)) }
	outcome, proposals, err = gains.runForTest(t)
	if err != nil || len(proposals) != 0 || outcome.Reports[0].Verdict != "no detectable difference" {
		t.Fatalf("a gain of 50 points at ten times the price came to %+v with %d proposals: %v", outcome, len(proposals), err)
	}

	few, _, agents := newTemplateEvalTest(t, 8, map[string]string{"AGENTS.md": "Tabs.\n"})
	costly(few, agents)
	outcome, proposals, err = few.runForTest(t)
	if err != nil || len(proposals) != 0 || outcome.Reports[0].Verdict != "no detectable difference" || agents.works != 72 {
		t.Fatalf("eight tasks came to %+v with %d proposals: %v", outcome, len(proposals), err)
	}
	none, _, agents := newTemplateEvalTest(t, 0, map[string]string{"AGENTS.md": "Tabs.\n"})
	if outcome, _, err := none.runForTest(t); err != nil || agents.works != 0 || !strings.Contains(outcome.Words, "nothing was measured") {
		t.Fatalf("a repository without a pull request came to %+v: %v", outcome, err)
	}
}

// One request asks for the exact total before any agent works. A no measures nothing, and a rule past the month waits.
func TestProgramTemplateEvaluationBudget(t *testing.T) {
	rules := map[string]string{"AGENTS.md": "Run make.\n", "web/AGENTS.md": "# Tabs\n"}
	each := uint64(100 * (36*3*3 + 1))
	held := uint64(7) * uint64(DefaultProgramTemplateEvalSettings().ParallelCount)
	for name, row := range map[string]struct {
		month, run uint64
		answer     error
		raised     uint64
		works      int
		words      string
		note       string
		err        error
	}{
		"enough": {month: 1 << 40, run: 2*each + held, works: 648, words: "helps"},
		"a yes":  {month: 1 << 40, run: each, raised: 2*each + held, works: 648, words: "helps"},
		"a no":   {month: 1 << 40, run: each, raised: 2*each + held, answer: ErrHarnessApprovalRefused, words: "you didn't raise its budget; nothing was measured"},
		"no answer": {month: 1 << 40, run: each, raised: 2*each + held, answer: ErrProgramSchedulePausedTimeout, words: "it waited for you to raise its budget; nothing was measured",
			err: ErrProgramSchedulePausedTimeout},
		"one fits":  {month: 2*each + held - 1, run: each + held, works: 324, words: "helps", note: "web/AGENTS.md costs about $0.00 and waits"},
		"none fits": {month: held, run: 1, words: "nothing was measured: AGENTS.md costs about", note: "web/AGENTS.md costs about"},
	} {
		evaluation, _, agents := newTemplateEvalTest(t, 36, rules)
		agents.bound, agents.month, agents.run, agents.call, agents.answer = true, row.month, row.run, 7, row.answer
		outcome, _, err := evaluation.runForTest(t)
		notes := []string{}
		for _, note := range outcome.Notes {
			notes = append(notes, note.Kind+" "+note.Text)
		}
		if !errors.Is(err, row.err) || row.err == nil && err != nil || agents.works != row.works || !strings.Contains(outcome.Words, row.words) || !strings.Contains(strings.Join(notes, "\n"), row.note) {
			t.Errorf("%s: %d agents worked, %q with %q: %v", name, agents.works, outcome.Words, notes, err)
		}
		if row.raised == 0 && len(agents.raised) != 0 || row.raised != 0 && !slices.Equal(agents.raised, []uint64{row.raised}) {
			t.Errorf("%s: asked for %d", name, agents.raised)
		}
		if row.raised != 0 && agents.summaries[0] != "Measure 2 rules: 36 tasks, 3 arms and 3 runs of each, 648 runs in all, about $0.00. Smallest detectable effect: 47 points." {
			t.Errorf("%s: the person reads %q", name, agents.summaries)
		}
	}
	// six tasks can show no effect that a rule can have
	evaluation, _, agents := newTemplateEvalTest(t, 6, map[string]string{"AGENTS.md": "Run make.\n"})
	agents.bound, agents.month, agents.run, agents.call, agents.answer = true, 1<<40, 1, 7, ErrHarnessApprovalRefused
	if _, _, err := evaluation.runForTest(t); err != nil || len(agents.summaries) != 1 || !strings.HasSuffix(agents.summaries[0], "Smallest detectable effect: over 100 points, more than a rule can have.") {
		t.Errorf("a measurement of six tasks is asked for as %q: %v", agents.summaries, err)
	}
	if got := templateEvalDollars(16_200_000_000); got != "$16.20" {
		t.Fatalf("a price reads %s", got)
	}
}

// Drafts are written from nine tasks' runs and measured on the other 27. The one that helps most is proposed with its
// report, and private runs are drafted from by nobody.
func TestProgramTemplateEvaluationDrafts(t *testing.T) {
	quote := &ProgramTemplateDraftQuote{Model: "drafter", Label: "A1", ExtraNanoUsd: 5000}
	drafting := func() (*templateEvaluation, *templateEvalTestRooms, *templateEvalTestAgents) {
		evaluation, rooms, agents := newTemplateEvalTest(t, 36, map[string]string{"AGENTS.md": "Run make.\n"})
		evaluation.drafts = quote
		agents.solves = func(rule string, module int) bool {
			return module%2 == 0 || strings.HasPrefix(rule, "Best") || strings.HasPrefix(rule, "Good") && module%4 == 1
		}
		agents.drafts = map[string]string{"how the agents work": "Good: run make first.\n", "what this repository needs": "Best: run make all.\n"}
		return evaluation, rooms, agents
	}
	evaluation, rooms, agents := drafting()
	agents.bound, agents.month, agents.run = true, 1<<40, 1
	outcome, proposals, err := evaluation.runForTest(t)
	if err != nil || len(proposals) != 1 || agents.works != 324+2*27*3 || rooms.opened != agents.works || len(agents.evidence) != 2 || agents.evidence[0] != agents.evidence[1] {
		t.Fatalf("%d agents worked in %d rooms for %d proposals: %+v, %v", agents.works, rooms.opened, len(proposals), outcome, err)
	}
	proposal := proposals[0]
	if proposal.change != ProgramTemplateChangeDraft || proposal.scope != "what this repository needs" || proposal.text != "Best: run make all.\n" ||
		!strings.Contains(proposal.words, "Drafted from 9 tasks, measured on 27") || !strings.HasPrefix(proposal.words, "helps on what this repository needs: +") {
		t.Fatalf("the proposal is %+v", proposal)
	}
	if evidence := agents.evidence[0]; strings.Count(evidence, "working on module") != 27 || strings.Count(evidence, ": passed\n")+strings.Count(evidence, ": failed\n") != 27 || strings.Contains(evidence, "_test") || strings.Contains(evidence, "want ") {
		t.Fatalf("the drafting model reads %q", evidence)
	}
	if want := uint64(100*(36*3*3+1) + 5000); !slices.Equal(agents.raised, []uint64{want}) || !strings.HasSuffix(agents.summaries[0], "$0.00 of it is up to two drafts of each, by drafter.") {
		t.Fatalf("asked for %d of %d: %q", agents.raised, want, agents.summaries)
	}
	view, err := rooms.view(outcome, "AGENTS.md", evaluation.settings)
	if err != nil || len(view.Drafts) != 2 || view.Drafts[1].Report.Verdict != "helps" || view.Drafts[1].Change.After != proposal.text || view.Drafts[1].After.Pass != 1 {
		t.Fatalf("the app shows %+v: %v", view, err)
	}

	// a report over the limit leaves out the draft's text, which the change itself has. Each run draws the tasks it drafts
	// from, so two reports differ by some bytes: the limit is one that no report with its text keeps to
	whole := proposal.report
	evaluation, _, agents = drafting()
	evaluation.settings.TemplateEval = DefaultProgramTemplateEvalSettings()
	evaluation.settings.TemplateEval.QuoteMaxByteCount = len(whole) / 2
	outcome, proposals, err = evaluation.runForTest(t)
	if err != nil || len(proposals) != 1 || proposals[0].text != proposal.text || !strings.Contains(whole, "Best: run make all.") ||
		strings.Contains(proposals[0].report, "Best: run make all.") || !strings.Contains(proposals[0].report, `"verdict": "helps"`) {
		t.Fatalf("a report of about %d bytes, twice the limit, came to %+v with %+v: %v", len(whole), outcome, proposals, err)
	}

	// a draft whose command fails goes back once, with what the command printed, and then isn't measured. The other's runs
	evaluation, rooms, agents = drafting()
	agents.commands = map[string][]string{"how the agents work": {"make first"}, "what this repository needs": {"make all", "make test"}}
	rooms.failing = "make first"
	outcome, proposals, err = evaluation.runForTest(t)
	if err != nil || len(proposals) != 1 || proposals[0].text != "Best: run make all.\n" || agents.works != 324+27*3 || rooms.opened != agents.works+4 || len(rooms.trees) != 0 ||
		!slices.Equal(rooms.commands, []string{"make first", "make first", "make all", "make test"}) {
		t.Fatalf("%d agents worked in %d rooms after the commands %q: %+v, %v", agents.works, rooms.opened, rooms.commands, outcome, err)
	}
	if len(agents.evidence) != 3 || !strings.Contains(agents.evidence[1], "no rule to make target") || strings.Contains(agents.evidence[2], "no rule to make target") {
		t.Fatalf("the drafting model was asked %d times: %q", len(agents.evidence), agents.evidence[len(agents.evidence)-1])
	}

	evaluation, _, agents = drafting()
	agents.private = true
	outcome, proposals, err = evaluation.runForTest(t)
	if err != nil || len(proposals) != 0 || len(agents.evidence) != 0 || len(outcome.Notes) != 1 || !strings.Contains(outcome.Notes[0].Text, "private") || len(outcome.Reports) != 1 {
		t.Fatalf("private runs came to %+v with %d proposals: %v", outcome, len(proposals), err)
	}
}

// A runner without the suite's command measures nothing, and the person reads which command it lacks.
func TestProgramTemplateEvaluationMissingCommand(t *testing.T) {
	evaluation, rooms, agents := newTemplateEvalTest(t, 9, map[string]string{"AGENTS.md": "Run make.\n"})
	evaluation.run.approval.Schedule.RunnerName = "build1"
	rooms.unstarted = &exec.Error{Name: "uv", Err: exec.ErrNotFound}
	outcome, proposals, err := evaluation.runForTest(t)
	if !errors.Is(err, exec.ErrNotFound) || !strings.HasSuffix(err.Error(), "Tests can't run: uv isn't installed in build1") || len(outcome.Reports) != 0 || len(proposals) != 0 || agents.works != 0 {
		t.Fatalf("after %d agents: %+v, %v", agents.works, outcome, err)
	}
}

// What ends an agent for another reason than its work ends the evaluation, and what was measured before it stands.
func TestProgramTemplateEvaluationStops(t *testing.T) {
	stop := &templateRunStop{text: "the model can't be reached", err: ErrProgramScheduledStopped}
	evaluation, _, agents := newTemplateEvalTest(t, 9, map[string]string{"AGENTS.md": "Run make.\n"})
	agents.fail = stop
	outcome, proposals, err := evaluation.runForTest(t)
	if !errors.Is(err, stop.err) || templateEvalProblem(err) != stop.text || len(outcome.Reports) != 0 || len(proposals) != 0 || outcome.Words != "" {
		t.Fatalf("no model came to %+v: %v", outcome, err)
	}
	evaluation, rooms, agents := newTemplateEvalTest(t, 9, map[string]string{"AGENTS.md": "Run make.\n", "web/AGENTS.md": "# Tabs\n"})
	solves := agents.solves
	agents.solves = func(rule string, module int) bool {
		if 81 <= agents.works {
			agents.fail = stop
		}
		return solves(rule, module)
	}
	outcome, _, err = evaluation.runForTest(t)
	if err != nil || len(outcome.Reports) != 1 || len(rooms.kept) != 1 || len(outcome.Notes) != 1 || outcome.Notes[0].Text != "1 of 2 rules were not measured: "+stop.text {
		t.Fatalf("a model lost after the first rule came to %+v: %v", outcome, err)
	}
	// the run ends as completed, so the runner's own log is the one place that says what broke
	if logged := evaluation.log.(*testApprovalLogger).all(); !strings.Contains(logged, "1 of 2 rules measured: "+stop.err.Error()) {
		t.Errorf("the runner's log holds %q", logged)
	}
	// a runner that stops in the middle has the finished reports kept, but for one whose pull request nobody saw yet
	for _, proposes := range []bool{false, true} {
		evaluation, _, agents := newTemplateEvalTest(t, 9, map[string]string{"AGENTS.md": "Run make.\n", "web/AGENTS.md": "# Tabs\n"})
		if agents.solves = func(rule string, module int) bool { return true }; proposes {
			agents.tokens = func(rule string) int64 { return int64(100 + 50*min(len(rule), 1)) }
		}
		var held []*ProgramTemplateRunResult
		evaluation.keeps = func(result *ProgramTemplateRunResult) error {
			if raw, err := result.encode(evaluation.settings); err != nil || programTemplateRunResult(raw, evaluation.settings) == nil {
				t.Errorf("no record holds %+v: %v", result, err)
			}
			held = append(held, result)
			return nil
		}
		outcome, proposals, err := evaluation.runForTest(t)
		if err != nil || len(outcome.Reports) != 2 || len(proposals) != 2 && proposes || len(proposals) != 0 && !proposes {
			t.Fatalf("two rules came to %+v with %d proposals: %v", outcome, len(proposals), err)
		}
		if proposes {
			if len(held) != 0 {
				t.Fatalf("a report whose change nobody saw is kept in %+v", held[0])
			}
			continue
		}
		if len(held) != 2 || len(held[0].Reports) != 1 || held[0].Reports[0] != outcome.Reports[0] || held[0].NanoUsd != 8100 || len(held[0].Notes) != 1 ||
			held[0].Notes[0].Text != "1 of 2 rules were not measured: its enclave stopped before the run ended" || len(held[1].Reports) != 2 || len(held[1].Notes) != 0 {
			t.Fatalf("the runner keeps %+v", held)
		}
	}
	// what ends the drafts leaves the rule's own report
	for name, row := range map[string]struct {
		draft string
		fail  error
		note  string
	}{"no text": {draft: "  ", note: "AGENTS.md: the drafting model wrote no text that a rule could be"}, "no model": {fail: stop, note: stop.text}} {
		evaluation, _, agents := newTemplateEvalTest(t, 9, map[string]string{"AGENTS.md": "Run make.\n"})
		evaluation.drafts = &ProgramTemplateDraftQuote{Model: "drafter", Label: "A1", ExtraNanoUsd: 1}
		agents.drafts, agents.draftFail = map[string]string{"how the agents work": row.draft}, row.fail
		outcome, proposals, err := evaluation.runForTest(t)
		if err != nil || len(proposals) != 0 || len(outcome.Reports) != 1 || len(outcome.Notes) != 1 || outcome.Notes[0].Text != row.note || agents.works != 81 {
			t.Errorf("%s from the drafting model came to %+v: %v", name, outcome, err)
		}
	}
	if refused := templateEvalProblem(templateRefusal(nil, "No %s.", "room")); refused != "No room." {
		t.Fatalf("a refusal reads %q", refused)
	}
}

// A text past its share keeps its start and its end, on whole characters.
func TestProgramTemplateEvalExcerpt(t *testing.T) {
	for _, row := range []struct {
		text  string
		limit int
		want  string
	}{{text: "short", limit: 10, want: "short"}, {text: "", limit: 10, want: "(nothing)"}, {text: "ééééééééééééééé", limit: 13, want: "é\n[cut]\né"}, {text: "a\x00b", limit: 10, want: "ab"}, {text: "abcdefghij", limit: 4, want: "\n[cut]\n"}} {
		if got := templateEvalExcerpt(row.text, row.limit); got != row.want {
			t.Errorf("%q within %d reads %q", row.text, row.limit, got)
		}
	}
}

// The reports' facts without a rule's text are JSON a description can quote.
func TestProgramTemplateEvalPublicReport(t *testing.T) {
	report := &ProgramTemplateEvalReport{Preview: ProgramTemplateEvalPreview{Model: "example", TotalRuns: 324, Minimum: .09, MinimumPoints: 9}, Tasks: []string{"a `task`"},
		Arms: []ProgramTemplateEvalArm{{}, {Text: "a secret rule"}, {Text: "the same rule"}, {Text: "a third"}}, Gain: .14, Low: .06, High: .22, WordingSpread: .03, Verdict: "helps"}
	if words := report.Words(); words != "helps: +14 points, 95% interval +6 to +22, more than its rewordings' spread of 3" {
		t.Fatalf("the report reads %q", words)
	}
	view := map[string]any{}
	raw := report.public("AGENTS.md")
	if json.Unmarshal([]byte(raw), &view) != nil || strings.Contains(raw, "secret") || strings.Contains(raw, "`") || len(view["arms"].([]any)) != 4 || view["runs"] != float64(324) {
		t.Fatalf("the description quotes %s", raw)
	}
	report.Verdict = "no detectable difference"
	if words := report.Words(); words != "no detectable difference: it may help or hurt by up to 9 points" {
		t.Fatalf("the report reads %q", words)
	}
	report.Preview.MinimumPoints = 280
	if words := report.Words(); words != "no detectable difference: too few tasks to tell" {
		t.Fatalf("the report reads %q", words)
	}
}
