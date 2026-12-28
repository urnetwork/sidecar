//go:build !ios_extension && !sidecar_http

// SKO-2, SKO-3, SKO-6 to SKO-9: a skill is judged only by runs that could have opened it, its drafts see what failed and
// nothing of the checks, and a library's first skill is written only where one is needed. No model is called.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A skill of a repository, as its folder has it.
const testEvalSkillText = `---
name: widgets
description: Build and check a widget.
---

# Widgets

Run the widget check before you finish.
Never edit the generated files.
Put a new widget beside the others.
Name it after what it does.
Say which check you ran.
`

const testEvalSkillReworded = `---
name: widgets
description: Build and check a widget.
---

# Widgets

Before finishing, start the check for widgets.
Generated files stay as they are.
New widgets go next to the old ones.
A widget's name says what it is for.
Report the check that was run.
`

// The skill measured on n tasks, each in a module of its own.
func testEvalSkillPlan(t *testing.T, n int) *templateEvalPlan {
	t.Helper()
	plan := &templateEvalPlan{
		preview: ProgramTemplateEvalPreview{Path: ".agents/skills/widgets/SKILL.md", Skill: "widgets", RarelyOpenedBelow: DefaultProgramSettings().EvalRarelyOpenedBelow},
		arms:    []string{"", testEvalSkillText, testEvalSkillReworded}, files: map[string]string{"references/more.md": "More on widgets.\n"}, form: SkillTranscriptCodex,
	}
	cell, pilot := testEvalSkillCell()
	written := testTemplateEvalPlan(t, n, false, "model")
	plan.rates, plan.worker = written.rates, written.worker
	var examples []templateEvalExample
	for _, task := range written.tasks {
		examples = append(examples, templateEvalExample{task: task, manual: true})
	}
	if err := plan.prepare(cell, examples, pilot, .02, 20); err != nil {
		t.Fatal(err)
	}
	return plan
}

func testEvalSkillCell() (templateEvalCell, *templateEvalPilot) {
	cell := templateEvalCell{Family: "checks", Model: "model", CliVersion: "1.0", Settings: ProgramSha256{1}, Runs: 3}
	return cell, &templateEvalPilot{cell: cell, verified: true, taskDeviation: .19}
}

func testEvalVersion() *ProgramVersion {
	return &ProgramVersion{EntryId: NewId(), Program: &Program{Id: NewId(), Kind: ProgramKindTemplate, Template: &ProgramTemplate{Id: "evals"}}}
}

// SKO-2: a skill opened in a few of its runs is rarely opened, and no removal follows. Opened in all of them, it helps.
func TestSko2RarelyOpened(t *testing.T) {
	// 12 tasks, three runs each: 36 runs with the skill
	plan := testEvalSkillPlan(t, 12)
	if !plan.preview.due(ProgramTemplateEvalPreview{Path: plan.preview.Path, RuleSha256: plan.preview.RuleSha256, Model: "model", CliVersion: "1.0"}, time.Unix(1, 0), time.Unix(2, 0)) {
		t.Error("another file of the skill's folder changed, and it isn't measured again")
	}
	for _, c := range []struct {
		mode    string
		opens   int
		silent  int
		verdict string
		rare    bool
	}{
		{mode: "neutral", opens: 1, silent: 0, verdict: templateVerdictRare, rare: true},
		{mode: "cost", opens: 1, silent: 0, verdict: templateVerdictRare, rare: true},
		{mode: "cost", opens: 3, silent: 0, verdict: templateVerdictCosts, rare: false},
		{mode: "neutral", opens: 2, silent: 0, verdict: templateVerdictNone, rare: false},
		{mode: "gain", opens: 3, silent: 0, verdict: templateVerdictHelps, rare: false},
		{mode: "gain", opens: 1, silent: 0, verdict: templateVerdictHelps, rare: true},
		{mode: "harm", opens: 1, silent: 0, verdict: templateVerdictHurts, rare: true},
		// one known run of two opened it, which is half
		{mode: "neutral", opens: 1, silent: 1, verdict: templateVerdictNone, rare: false},
		// nothing known says nothing of openings
		{mode: "neutral", opens: 0, silent: 3, verdict: templateVerdictNone, rare: false},
	} {
		name := fmt.Sprintf("%s, %d opened, %d without a record", c.mode, c.opens, c.silent)
		report, err := plan.evaluate(t.Context(), &testTemplateEvalWorker{mode: c.mode, opens: c.opens, silent: c.silent}, 1<<40, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		openings := report.Arms[1].Openings
		if report.Verdict != c.verdict || report.Arms[0].Openings != nil || openings == nil || openings.Opened != 12*c.opens || openings.NotKnown != 12*c.silent ||
			openings.Known != 36-12*c.silent || openings.rare(plan.preview.RarelyOpenedBelow) != c.rare {
			t.Errorf("%s: %s, openings %+v", name, report.Verdict, openings)
		}
		version := testEvalVersion()
		input := &templateEvalSnapshot{entry: version.EntryId, program: version.Program.Id, plan: plan, report: report}
		view, err := input.view(version)
		if err != nil {
			t.Fatal(name, err)
		}
		if view.Report.Verdict != c.verdict || view.Report.Arms[1].Openings.Opened != openings.Opened {
			t.Errorf("%s: the report lost its openings %+v", name, view.Report.Arms[1].Openings)
		}
		input.removal = &ProgramTemplatePullStatus{Pull: "3", Ci: "pending"}
		if _, err := input.view(version); (err == nil) != (c.verdict == templateVerdictHurts || c.verdict == templateVerdictCosts) {
			t.Errorf("%s: a pull request that removes the skill: %v", name, err)
		}
		input.removal = nil
		openings.Opened++
		if _, err := input.view(version); err == nil {
			t.Errorf("%s: a changed count was shown", name)
		}
	}
	// five of 36, which is what the note measured
	openings := &ProgramSkillOpenings{}
	for i := range 12 {
		openings.add(min(1, max(0, 5-i)), 3, 0)
	}
	if !openings.sum(3, make([]float64, 12)) || openings.Opened != 5 || openings.Known != 36 || !openings.rare(.5) || openings.rare(0) {
		t.Errorf("five of 36: %+v", openings)
	}
	// eight tasks give no verdict, whatever was opened
	small := testEvalSkillPlan(t, 8)
	if report, err := small.evaluate(t.Context(), &testTemplateEvalWorker{mode: "cost"}, 1<<40, nil); err != nil || report.Verdict != templateVerdictNone {
		t.Errorf("eight tasks: %+v, %v", report, err)
	}
	// a rule file has no rate, and a rate for one is refused
	rule := testTemplateEvalPlan(t, 12, false, "model")
	report, err := rule.evaluate(t.Context(), &testTemplateEvalWorker{mode: "neutral"}, 1<<40, nil)
	if err != nil || report.Arms[1].Openings != nil {
		t.Fatal("a rule file's openings", err)
	}
	report.Arms[1].Openings = openings
	version := testEvalVersion()
	if _, err := (&templateEvalSnapshot{entry: version.EntryId, program: version.Program.Id, plan: rule, report: report}).view(version); err == nil {
		t.Error("a rule file was shown with a rate")
	}
}

// SKO-3: a skill is placed whole where the harness looks, never in the prompt, and the arm without can reach no copy.
func TestSko3PlacedNeverPasted(t *testing.T) {
	plan := testEvalSkillPlan(t, 12)
	worker := &testTemplateEvalWorker{mode: "neutral", opens: 3}
	if _, err := plan.evaluate(t.Context(), worker, 1<<40, nil); err != nil {
		t.Fatal(err)
	}
	if len(worker.prompts) != 108 || slices.ContainsFunc(worker.prompts, func(prompt string) bool {
		return !strings.HasPrefix(prompt, "task-") || strings.ContainsAny(prompt, " \n")
	}) {
		t.Fatalf("%d prompts, the first %q", len(worker.prompts), worker.prompts[0])
	}
	for i, placement := range worker.placed {
		if with := 36 <= i; with != (len(placement.Files) == 2) || placement.Rule != "" || with && placement.Files["references/more.md"] == "" {
			t.Fatalf("run %d was given %+v", i, placement)
		}
	}
	for _, mode := range []string{"history", "copy", "twice", "elsewhere"} {
		worker := &testTemplateEvalWorker{mode: mode, opens: 3}
		if report, err := plan.evaluate(t.Context(), worker, 1<<40, nil); report != nil || !errors.Is(err, ErrProgramEvalEvidence) {
			t.Errorf("%s: %v", mode, err)
		}
	}

	// real folders: a copy under another name, one in the home, the person's checks, and a skill of someone else's
	checkout, home := t.TempDir(), t.TempDir()
	other := strings.ReplaceAll(testEvalSkillReworded, "name: widgets", "name: gadgets")
	for name, content := range map[string]string{
		filepath.Join(checkout, ".claude/skills/renamed/SKILL.md"):   testEvalSkillText,
		filepath.Join(checkout, ".agents/skills/widgets/SKILL.md"):   "an older text",
		filepath.Join(checkout, ".agents/skills/widgets/old/old.md"): "old",
		filepath.Join(checkout, templateOwnTasksPath, "a.yaml"):      "task: a\ncheck: b\n",
		filepath.Join(home, ".agents/skills/widgets/SKILL.md"):       testEvalSkillText,
		filepath.Join(checkout, ".claude/skills/verify/SKILL.md"):    "---\nname: verify\n---\n\nVerify it.\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	checkoutRoot, err := os.OpenRoot(checkout)
	if err != nil {
		t.Fatal(err)
	}
	defer checkoutRoot.Close()
	homeRoot, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer homeRoot.Close()
	place := &skillPlace{checkout: checkoutRoot, home: homeRoot, fileByteCount: 1 << 20}
	for _, text := range []string{testEvalSkillText, "", testEvalSkillReworded} {
		placement := plan.placement(text)
		if err := place.put(placement); err != nil {
			t.Fatal(err)
		}
		reach, err := place.reach(placement)
		if err != nil {
			t.Fatal(err)
		}
		if err := reach.check(placement, plan.arms[1:]); err == nil {
			t.Error("a guest that didn't answer for its history was used")
		}
		reach.HistoryRemoved = true
		if err := reach.check(placement, plan.arms[1:]); err != nil {
			t.Errorf("an arm of %d bytes: %v, within reach %+v", len(text), err, reach.Folders)
		}
		data, err := os.ReadFile(filepath.Join(checkout, ".agents/skills/widgets/SKILL.md"))
		if string(data) != text || (err == nil) != (text != "") {
			t.Errorf("an arm of %d bytes left %d on the disk: %v", len(text), len(data), err)
		}
		if _, err := os.Stat(filepath.Join(checkout, templateOwnTasksPath)); !errors.Is(err, os.ErrNotExist) {
			t.Error("the person's checks are in the agent's reach")
		}
		if _, err := os.Stat(filepath.Join(checkout, ".claude/skills/verify/SKILL.md")); err != nil {
			t.Error("another skill was taken away", err)
		}
	}
	// the same text under a name of its own is found
	if err := writePlaced(homeRoot, ".claude/skills/gadgets/SKILL.md", other); err != nil {
		t.Fatal(err)
	}
	placement := plan.placement("")
	if err := place.put(placement); err != nil {
		t.Fatal(err)
	}
	reach, err := place.reach(placement)
	if err != nil {
		t.Fatal(err)
	}
	reach.HistoryRemoved = true
	if err := reach.check(placement, plan.arms[1:]); err == nil {
		t.Error("the arm without could read the skill under another name")
	}
	// a link that leads out of the checkout can't be answered for
	if err := os.Symlink(home, filepath.Join(checkout, ".agents/skills/away")); err != nil {
		t.Fatal(err)
	}
	if _, err := place.reach(placement); err == nil {
		t.Error("a folder that leads out was passed over")
	}
}

// A repository whose two skill folders are one, by a link, holds a placed skill once.
func TestSkillPlacedWhereOneFolderLinksToTheOther(t *testing.T) {
	plan := testEvalSkillPlan(t, 12)
	for _, link := range [][2]string{{".claude/skills", ".agents/skills"}, {".agents/skills", ".claude/skills"}} {
		checkout := t.TempDir()
		for name, content := range map[string]string{"widgets": "an older text", "verify": "---\nname: verify\n---\n\nVerify it.\n"} {
			if err := os.MkdirAll(filepath.Join(checkout, link[1], name), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(checkout, link[1], name, "SKILL.md"), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(checkout, link[0])), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", link[1]), filepath.Join(checkout, link[0])); err != nil {
			t.Fatal(err)
		}
		checkoutRoot, err := os.OpenRoot(checkout)
		if err != nil {
			t.Fatal(err)
		}
		defer checkoutRoot.Close()
		homeRoot, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer homeRoot.Close()
		place := &skillPlace{checkout: checkoutRoot, home: homeRoot, fileByteCount: 1 << 20}
		for _, text := range []string{testEvalSkillText, ""} {
			placement := plan.placement(text)
			if err := place.put(placement); err != nil {
				t.Fatal(err)
			}
			reach, err := place.reach(placement)
			if err != nil {
				t.Fatal(err)
			}
			reach.HistoryRemoved = true
			if err := reach.check(placement, plan.arms[1:]); err != nil {
				t.Errorf("%s as a link, an arm of %d bytes: %v, within reach %+v", link[0], len(text), err, reach.Folders)
			}
			if count := 1 + min(1, len(text)); len(reach.Folders) != count {
				t.Errorf("%s as a link, an arm of %d bytes: %d folders within reach", link[0], len(text), len(reach.Folders))
			}
		}
	}
}

// The practice runs of a skill's drafts, and the sources that give them.
type testEvalPractice struct {
	// By the number of a run, whether it passed, opened the skill and hit its limit.
	passed func(run int) bool
	opened func(run int) SkillOpening
	limit  func(run int) bool
	// The drafting model's answers in turn, and what it was asked.
	answers []ProgramEvalDraftAnswer
	asks    []*ProgramEvalDraftAsk
	// Commands that fail.
	broken   map[string]bool
	commands []string
	library  string
	run      int
	reads    int
}

func (self *testEvalPractice) sources() *ProgramEvalDraftSources {
	return &ProgramEvalDraftSources{
		AdmitSpend: func(context.Context, ProgramEvalDraftPreview) error { return nil },
		AsWritten: func(ctx context.Context, task ProgramEvalTask, index int) (*ProgramEvalTrajectory, error) {
			run := self.run
			self.run++
			row := &ProgramEvalTrajectory{Run: NewId(), Snapshot: testEvalSnapshot(task), Passed: self.passed(run), Read: func(context.Context) (string, string, error) {
				self.reads++
				return fmt.Sprintf("trajectory %d of %s", run, task.Name), "patch", nil
			}}
			if self.opened != nil {
				row.Opening = self.opened(run)
			}
			if self.limit != nil {
				row.LimitHit = self.limit(run)
			}
			return row, nil
		},
		Draft: func(ctx context.Context, ask *ProgramEvalDraftAsk) (*ProgramEvalDraftAnswer, error) {
			self.asks = append(self.asks, ask)
			answer := self.answers[min(len(self.asks), len(self.answers))-1]
			return &answer, nil
		},
		Check: func(ctx context.Context, task ProgramEvalTask, command string) (*ProgramEvalCommand, error) {
			self.commands = append(self.commands, command)
			result := &ProgramEvalCommand{Snapshot: testEvalSnapshot(task), Output: "output of " + command}
			if self.broken[command] {
				result.ExitCode = 2
			}
			return result, nil
		},
		Library: func(context.Context) (string, error) { return self.library, nil },
	}
}

func testEvalSkillRule() ProgramEvalRule {
	return ProgramEvalRule{Path: ".agents/skills/widgets/SKILL.md", Skill: "widgets", Text: testEvalSkillText}
}

func testEvalSkillDescribed(description string) string {
	return strings.Replace(testEvalSkillText, "Build and check a widget.", description, 1)
}

// SKO-6: the drafts' input marks each practice run as passed or failed, opened or not and at its limit, and has nothing
// of a check or of the measuring tasks.
func TestSko6DraftsSeeWhatFailed(t *testing.T) {
	var tasks []ProgramEvalTask
	for i := range 36 {
		tasks = append(tasks, ProgramEvalTask{Name: fmt.Sprintf("task-%02d", i), Module: fmt.Sprintf("module-%d", i), BaseCommit: "base"})
	}
	for name, c := range map[string]struct {
		opened func(run int) SkillOpening
		scopes []string
	}{
		"opened and failed": {opened: func(int) SkillOpening { return SkillOpened }, scopes: []string{programEvalScopeAgents, programEvalScopeRepository}},
		"never opened":      {opened: func(int) SkillOpening { return SkillNotOpened }, scopes: []string{programEvalScopeDescription}},
		// 9 of 27 opened it, and five of these failed
		"rarely opened": {opened: func(run int) SkillOpening {
			if run%3 == 0 {
				return SkillOpened
			}
			return SkillNotOpened
		}, scopes: []string{programEvalScopeDescription, programEvalScopeRepository}},
		// no failure in a run that opened it, which 13 of the 26 known ones did
		"opened and passed": {opened: func(run int) SkillOpening {
			switch {
			case run == 0:
				return SkillOpeningNotKnown
			case run%2 == 0:
				return SkillNotOpened
			}
			return SkillOpened
		}, scopes: nil},
		"nothing known": {opened: func(int) SkillOpening { return SkillOpeningNotKnown }, scopes: nil},
	} {
		plan, err := NewProgramEvalDraftPlan(tasks, testEvalSkillRule(), "scripted", nil)
		if err != nil {
			t.Fatal(err)
		}
		practice := &testEvalPractice{opened: c.opened, limit: func(run int) bool { return run == 4 }, passed: func(run int) bool { return run%2 != 0 },
			answers: []ProgramEvalDraftAnswer{{Text: testEvalSkillDescribed("Anything about widgets.")}, {Text: testEvalSkillReworded}}}
		if _, err := plan.Drafts(t.Context(), practice.sources()); err != nil {
			t.Fatal(name, err)
		}
		var scopes []string
		for _, ask := range practice.asks {
			if !slices.Contains(scopes, ask.Scope) {
				scopes = append(scopes, ask.Scope)
			}
			all := ask.Instructions + ask.Evidence + ask.Rule
			if strings.Count(ask.Evidence, ": failed") != 14 || strings.Count(ask.Evidence, ": passed") != 13 || strings.Count(ask.Evidence, "it ended at its limit") != 1 {
				t.Errorf("%s: runs aren't marked:\n%s", name, ask.Evidence)
			}
			if strings.Index(ask.Evidence, ": passed") < strings.LastIndex(ask.Evidence, ": failed") {
				t.Errorf("%s: a passed run stands before a failed one", name)
			}
			for _, task := range plan.held {
				if strings.Contains(all, task.Name) {
					t.Errorf("%s: %s is measured on and was read", name, task.Name)
				}
			}
		}
		if !slices.Equal(scopes, c.scopes) {
			t.Errorf("%s: drafts on %q, not %q", name, scopes, c.scopes)
		}
	}
	// the evidence has no field for a test, so nothing of one can be given
	row := &ProgramEvalTrajectory{Passed: false, LimitHit: true, Opening: SkillNotOpened}
	if got := row.line(3); got != "Run 3: failed; it didn't open the skill; it ended at its limit" {
		t.Errorf("a run's line: %q", got)
	}
	// a run marked with an opening for a rule file is somebody's mistake
	plan, err := NewProgramEvalDraftPlan(tasks, testEvalRule("Run the checks."), "scripted", nil)
	if err != nil {
		t.Fatal(err)
	}
	mixed := &testEvalPractice{passed: func(int) bool { return false }, opened: func(int) SkillOpening { return SkillOpened }, answers: []ProgramEvalDraftAnswer{{Text: "x"}}}
	if _, err := plan.Drafts(t.Context(), mixed.sources()); !errors.Is(err, ErrProgramEvalEvidence) || mixed.reads != 0 {
		t.Errorf("a rule file's run said it opened a skill: %v", err)
	}
}

// SKO-7: a draft whose command fails goes back once with what happened, and is dropped the second time.
func TestSko7CommandsRunFirst(t *testing.T) {
	var tasks []ProgramEvalTask
	for i := range 36 {
		tasks = append(tasks, ProgramEvalTask{Name: fmt.Sprintf("task-%02d", i), Module: fmt.Sprintf("module-%d", i), BaseCommit: "base"})
	}
	described := testEvalSkillDescribed("Anything about widgets, to build, check or name one.")
	long := testEvalSkillDescribed(strings.Repeat("widgets.", 60))
	for name, c := range map[string]struct {
		answers  []ProgramEvalDraftAnswer
		drafts   int
		dropped  int
		asks     int
		commands int
		fault    string
	}{
		"works":            {answers: []ProgramEvalDraftAnswer{{Text: described, Commands: []string{"make widgets", "make check"}}}, drafts: 1, dropped: 0, asks: 1, commands: 2, fault: ""},
		"works the second": {answers: []ProgramEvalDraftAnswer{{Text: described, Commands: []string{"make broken", "make check"}}, {Text: described, Commands: []string{"make check"}}}, drafts: 1, dropped: 0, asks: 2, commands: 2, fault: "ended with code 2"},
		"fails twice":      {answers: []ProgramEvalDraftAnswer{{Text: described, Commands: []string{"make broken"}}}, drafts: 0, dropped: 1, asks: 2, commands: 2, fault: "ended with code 2"},
		"too long":         {answers: []ProgramEvalDraftAnswer{{Text: long}}, drafts: 0, dropped: 1, asks: 2, commands: 0, fault: "Its description has 480 characters. The most is 300."},
		"changes the text": {answers: []ProgramEvalDraftAnswer{{Text: testEvalSkillReworded}}, drafts: 0, dropped: 1, asks: 2, commands: 0, fault: "It changes more than the description."},
		"no command":       {answers: []ProgramEvalDraftAnswer{{Text: described}}, drafts: 1, dropped: 0, asks: 1, commands: 0, fault: ""},
	} {
		plan, err := NewProgramEvalDraftPlan(tasks, testEvalSkillRule(), "scripted", nil)
		if err != nil {
			t.Fatal(err)
		}
		practice := &testEvalPractice{passed: func(int) bool { return false }, opened: func(int) SkillOpening { return SkillNotOpened }, answers: c.answers, broken: map[string]bool{"make broken": true}}
		drafts, err := plan.Drafts(t.Context(), practice.sources())
		if err != nil || len(drafts) != c.drafts || plan.DroppedCount() != c.dropped || len(practice.asks) != c.asks || len(practice.commands) != c.commands {
			t.Errorf("%s: %d drafts, %d dropped, %d asks, commands %q, %v", name, len(drafts), plan.DroppedCount(), len(practice.asks), practice.commands, err)
			continue
		}
		if last := practice.asks[len(practice.asks)-1]; c.fault != "" && !strings.Contains(last.Evidence, c.fault) {
			t.Errorf("%s: the model wasn't told %q", name, c.fault)
		}
	}
	// commands need someone to run them
	plan, err := NewProgramEvalDraftPlan(tasks, testEvalSkillRule(), "scripted", nil)
	if err != nil {
		t.Fatal(err)
	}
	sources := (&testEvalPractice{passed: func(int) bool { return false }, opened: func(int) SkillOpening { return SkillNotOpened },
		answers: []ProgramEvalDraftAnswer{{Text: described, Commands: []string{"make"}}}}).sources()
	sources.Check = nil
	if _, err := plan.Drafts(t.Context(), sources); !errors.Is(err, ErrProgramEvalEvidence) {
		t.Errorf("a draft's command was taken on its word: %v", err)
	}
}

// The library's skill as a drafting model would write it.
const testTeachSkill = `---
name: widgetkit
description: Work with widgetkit, building or checking a widget.
---

# widgetkit

Open a kit before you use it.
Close it when you are done.
A kit holds one widget at a time.
Check a kit with its own command.
Never copy a kit's files.
`

// A library's plan over n tasks that use it, some of whose practice tasks fail without a skill (testTeachPractice). The
// tasks are drawn at random, so a draw without one is drawn again.
func testTeachPlan(t *testing.T, n int) (*templateTeachPlan, error) {
	t.Helper()
	price := PickerClasses{Fresh: 1, Output: 1}
	cell, pilot := testEvalSkillCell()
	args := &templateTeachArgs{Library: "github.com/acme/widgetkit/v2", LibrarySha256: sha256.Sum256([]byte("the source")), Model: "scripted", DraftNanoUsd: 100,
		Paths: []string{".agents/skills/widgetkit/SKILL.md", ".claude/skills/widgetkit/SKILL.md"}, Form: SkillTranscriptCodex, Cell: cell, Pilot: pilot, RunNanoUsd: 20,
		Rates: PickerReferenceRates(price, 1), Worker: PickerPrice{NanoUsd: price}}
	for i := range n + 3 {
		task := ProgramEvalTask{Name: fmt.Sprintf("task-%d", i), Module: fmt.Sprintf("module-%d", i), BaseCommit: fmt.Sprintf("base-%d", i)}
		args.Examples = append(args.Examples, templateEvalExample{task: task, manual: i%2 == 0, merged: true, failedBefore: true, passedAfter: true, uses: i < n})
	}
	for {
		plan, err := newTemplateTeachPlan(args, nil)
		if err != nil || slices.ContainsFunc(plan.source, func(task ProgramEvalTask) bool { return testTeachTask(task)%2 != 0 }) {
			return plan, err
		}
	}
}

// The number in a task's name.
func testTeachTask(task ProgramEvalTask) int {
	var number int
	fmt.Sscanf(task.Name, "task-%d", &number)
	return number
}

// The practice runs a library's plan was given, as the worker's own grades say.
func testTeachPractice(plan *templateTeachPlan, always bool) *testEvalPractice {
	return &testEvalPractice{library: "the source", answers: []ProgramEvalDraftAnswer{{Text: testTeachSkill, Commands: []string{"make widgets"}}}, passed: func(run int) bool {
		return always || testTeachTask(plan.source[run/3])%2 == 0
	}}
}

// A worker that never fails without a skill either.
type testTeachEasyWorker struct{ testTemplateEvalWorker }

func (self *testTeachEasyWorker) Grade(ctx context.Context, snapshot ProgramEvalSnapshot) (PickerCounts, error) {
	self.task = 0
	return self.testTemplateEvalWorker.Grade(ctx, snapshot)
}

// SKO-8: the runs without a skill come first, one skill is written from what failed, and only one that helps is proposed,
// where it waits. With too few tasks nothing runs.
func TestSko8Teach(t *testing.T) {
	plan, err := testTeachPlan(t, 24)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.source) != 6 || len(plan.eval.tasks) != 18 || plan.eval.preview.TotalRuns != 126 || plan.eval.preview.PriceNanoUsd != 126*20+100 || plan.eval.preview.Skill != "widgetkit" {
		t.Fatalf("24 tasks: %d and %d, %+v", len(plan.source), len(plan.eval.tasks), plan.eval.preview)
	}
	worker, practice, raised := &testTemplateEvalWorker{mode: "gain", opens: 3}, testTeachPractice(plan, false), 0
	report, result, err := plan.teach(t.Context(), worker, practice.sources(), 100, func(ctx context.Context, price uint64) error {
		raised++
		if worker.work != 0 || price != 126*20+100 {
			t.Errorf("asked for %d after %d runs", price, worker.work)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	failed := strings.Count(practice.asks[0].Evidence, ": failed")
	if raised != 1 || worker.work != 126 || len(practice.asks) != 1 || strings.Contains(practice.asks[0].Evidence, ": passed") || failed == 0 || practice.reads != failed ||
		!strings.Contains(practice.asks[0].Evidence, "the source") || len(practice.commands) != 1 || result.state != templateTeachMeasured || report.Verdict != templateVerdictHelps {
		t.Fatalf("raised %d, %d runs, %d asks, %d failed runs, %d read, result %+v, verdict %s", raised, worker.work, len(practice.asks), failed, practice.reads, result, report.Verdict)
	}
	for i, placement := range worker.placed {
		if with := 72 <= i; with != (len(placement.Files) != 0) {
			t.Fatalf("run %d: the runs without a skill didn't come first", i)
		}
	}
	version := testEvalVersion()
	input := &templateEvalSnapshot{entry: version.EntryId, program: version.Program.Id, plan: plan.eval, report: report, teach: result}
	view, err := input.view(version)
	if err != nil || view.Teach == nil || view.Teach.State != templateTeachMeasured || len(view.Teach.DraftedFrom) != 6 || len(view.Teach.Changes) != 2 ||
		view.Teach.Changes[1].Path != ".claude/skills/widgetkit/SKILL.md" || view.Teach.Changes[1].After != testTeachSkill || view.Teach.Addition != nil {
		t.Fatalf("the taught skill's report %+v, %v", view, err)
	}
	result.pull = &ProgramTemplatePullStatus{Pull: "7", Ci: "pending"}
	if view, err := input.view(version); err != nil || view.Teach.Addition == nil || view.Teach.Addition.Pull != "7" {
		t.Fatalf("a helping skill's pull request: %v", err)
	}
	if _, _, err := plan.teach(t.Context(), worker, practice.sources(), 1<<40, nil); err == nil || worker.work != 126 {
		t.Error("the same plan ran twice")
	}

	// one that doesn't help proposes nothing
	plan, _ = testTeachPlan(t, 24)
	report, result, err = plan.teach(t.Context(), &testTemplateEvalWorker{mode: "neutral", opens: 3}, testTeachPractice(plan, false).sources(), 1<<40, nil)
	if err != nil || result.state != templateTeachMeasured || report.Verdict != templateVerdictNone {
		t.Fatalf("no gain: %+v, %v", result, err)
	}
	result.pull = &ProgramTemplatePullStatus{Pull: "8", Ci: "pending"}
	version = testEvalVersion()
	input = &templateEvalSnapshot{entry: version.EntryId, program: version.Program.Id, plan: plan.eval, report: report, teach: result}
	if _, err := input.view(version); err == nil {
		t.Error("a skill that doesn't help was proposed")
	}

	// nothing failed, so nothing is written
	plan, _ = testTeachPlan(t, 24)
	easy, practice := &testTeachEasyWorker{}, testTeachPractice(plan, true)
	report, result, err = plan.teach(t.Context(), easy, practice.sources(), 1<<40, nil)
	if err != nil || result.state != templateTeachNotNeeded || easy.work != 72 || len(practice.asks) != 0 || practice.reads != 0 || len(report.Arms) != 1 || report.Verdict != "" {
		t.Fatalf("no skill was needed: %+v, %d runs, %v", result, easy.work, err)
	}
	version = testEvalVersion()
	input = &templateEvalSnapshot{entry: version.EntryId, program: version.Program.Id, plan: plan.eval, report: report, teach: result}
	if view, err := input.view(version); err != nil || view.Teach.State != templateTeachNotNeeded || len(view.Teach.Changes) != 0 || view.Report.Verdict != "" {
		t.Fatalf("its report: %+v, %v", view, err)
	}

	// a draft that fails its checks twice is dropped, and no run is charged for it
	plan, _ = testTeachPlan(t, 24)
	worker, practice = &testTemplateEvalWorker{mode: "gain", opens: 3}, testTeachPractice(plan, false)
	practice.broken = map[string]bool{"make widgets": true}
	report, result, err = plan.teach(t.Context(), worker, practice.sources(), 1<<40, nil)
	if err != nil || result.state != templateTeachDropped || worker.work != 72 || len(practice.asks) != 2 || len(report.Arms) != 1 {
		t.Fatalf("a dropped draft: %+v, %d runs, %v", result, worker.work, err)
	}

	// eight tasks to measure on would give no verdict
	if few, err := testTeachPlan(t, 10); few != nil || !errors.Is(err, errTemplateTeachFew) {
		t.Errorf("ten tasks: %v", err)
	}
	if enough, err := testTeachPlan(t, 12); err != nil || len(enough.eval.tasks) != 9 {
		t.Errorf("twelve tasks: %v", err)
	}
	// a changed source isn't the one the person was shown
	plan, _ = testTeachPlan(t, 24)
	practice = testTeachPractice(plan, false)
	practice.library = "another source"
	if _, _, err := plan.teach(t.Context(), &testTemplateEvalWorker{mode: "gain", opens: 3}, practice.sources(), 1<<40, nil); !errors.Is(err, ErrProgramEvalEvidence) || len(practice.asks) != 0 {
		t.Errorf("a source that changed: %v", err)
	}
	then := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	previous := plan.eval.preview
	if plan.eval.preview.teachDue(previous, then, then.AddDate(1, 0, 0)) || !plan.eval.preview.teachDue(previous, time.Time{}, then) {
		t.Error("an unchanged library is written for again")
	}
	previous.LibrarySha256 = ProgramSha256{9}
	if plan.eval.preview.teachDue(previous, then, then.AddDate(0, 0, 7)) || !plan.eval.preview.teachDue(previous, then, then.AddDate(0, 1, 0)) {
		t.Error("a changed library's month")
	}
}

// What a person is shown before a library is taught.
func TestSko8TeachPreview(t *testing.T) {
	standing := &ProgramStanding{program: *DefaultProgramSettings()}
	files := map[string]string{"go.mod": "module acme\n", templateOwnTasksPath + "/open.yaml": "task: Open a kit.\ncheck: make open\nlibrary: widgetkit\n",
		templateOwnTasksPath + "/any.yml": "task: Fix the build.\ncheck: make\n", templateOwnTasksPath + "/other.yaml": "task: Other.\ncheck: make\nlibrary: other\n",
		templateOwnTasksPath + "/bad.yaml": "task: No check.\n", templateOwnTasksPath + "/notes.md": "Notes."}
	offer := ProgramTemplateTeachOffer{Library: "widgetkit", Used: true, MinedCount: 22, RunNanoUsd: 200_000_000, DraftNanoUsd: 500_000_000}
	snapshot := &ProgramTemplateRepository{Files: files, TeachOffer: func(string, string) (ProgramTemplateTeachOffer, error) { return offer, nil }}
	teach, err := standing.previewTeach(snapshot, "widgetkit", "scripted", 20_000_000_000)
	if err != nil || teach.Reason != "" || teach.Mined != 22 || teach.Own != 2 || teach.DraftedFrom != 6 || teach.MeasuredOn != 18 || teach.Runs != 126 ||
		teach.NanoUsd != 25_700_000_000 || teach.AsksOverNanoUsd != 20_000_000_000 || !slices.Equal(teach.Paths, []string{".agents/skills/widgetkit/SKILL.md"}) ||
		!slices.Equal(teach.UnreadTasks, []string{templateOwnTasksPath + "/bad.yaml"}) {
		t.Fatalf("24 tasks: %+v, %v", teach, err)
	}
	if teach, err := standing.previewTeach(snapshot, "widgetkit", "scripted", 30_000_000_000); err != nil || teach.AsksOverNanoUsd != 0 {
		t.Errorf("within the budget: %+v, %v", teach, err)
	}
	offer.MinedCount = 8
	if teach, err := standing.previewTeach(snapshot, "widgetkit", "scripted", 20_000_000_000); err != nil || teach.Reason != templateTeachFew || teach.MeasuredOn != 8 || teach.Needed != 9 || teach.Runs != 0 || teach.NanoUsd != 0 {
		t.Errorf("ten tasks: %+v, %v", teach, err)
	}
	offer.Used, offer.MinedCount = false, 0
	if teach, err := standing.previewTeach(snapshot, "widgetkit", "scripted", 20_000_000_000); err != nil || teach.Reason != templateTeachNotUsed {
		t.Errorf("a library nobody uses: %+v, %v", teach, err)
	}
	offer.Used, offer.MinedCount = true, 22
	files[".claude/skills/kits/SKILL.md"] = testTeachSkill
	if teach, err := standing.previewTeach(snapshot, "widgetkit", "scripted", 20_000_000_000); err != nil || teach.Reason != templateTeachHasSkill {
		t.Errorf("a skill that is there: %+v, %v", teach, err)
	}
	delete(files, ".claude/skills/kits/SKILL.md")
	files[".claude/skills/verify/SKILL.md"] = "---\nname: verify\n---\n\nVerify it.\n"
	if teach, err := standing.previewTeach(snapshot, "widgetkit", "scripted", 20_000_000_000); err != nil || !slices.Equal(teach.Paths, []string{".claude/skills/widgetkit/SKILL.md"}) {
		t.Errorf("the repository's own skill folder: %+v, %v", teach, err)
	}
	for library, skill := range map[string]string{"github.com/acme/widgetkit/v2": "widgetkit", "@acme/Widget_Kit": "widget-kit", "kubectl": "kubectl", "make release": "make-release", "sidecar": "use-sidecar", "…": "library"} {
		if got := templateLibrarySkill(library); got != skill || !importSkillName(got) {
			t.Errorf("%s: the skill %q, not %q", library, got, skill)
		}
	}
	for _, c := range []struct {
		template, library, model string
		want                     bool
	}{{template: "evals", library: "", model: "", want: true}, {template: "evals", library: "widgetkit", model: "scripted", want: true}, {template: "evals", library: "widgetkit", model: "", want: false}, {template: "guardrails", library: "widgetkit", model: "scripted", want: false}, {template: "evals", library: " widgetkit", model: "scripted", want: false}} {
		if got := templateLibraryChoiceFits(c.template, c.library, c.model); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// SKO-9: what a report says of openings is in the person's own sealed report. The bench keeps its own and gets none of it.
func TestSko9OpeningsStayPrivate(t *testing.T) {
	plan := testEvalSkillPlan(t, 12)
	report, err := plan.evaluate(t.Context(), &testTemplateEvalWorker{mode: "neutral", opens: 1}, 1<<40, nil)
	if err != nil {
		t.Fatal(err)
	}
	version := testEvalVersion()
	scope := ProgramTemplateReadScope{ProgramId: version.Program.Id, EntryId: version.EntryId}
	evidence := &ProgramTemplateReportEvidence{Scope: scope, Preview: plan.preview, Tasks: plan.tasks, Arms: plan.arms, Files: maps.Clone(plan.files), Form: plan.form, Report: report}
	detail, err := evidence.snapshot(scope)
	if err != nil {
		t.Fatal(err)
	}
	view, err := detail.view(version)
	if err != nil || view.Report.Verdict != templateVerdictRare {
		t.Fatalf("the sealed report: %+v, %v", view, err)
	}
	evidence.Files["references/more.md"] = "changed"
	if _, err := detail.view(version); err != nil {
		t.Error("the report changed with its source", err)
	}
	evidence.Files = nil
	if detail, err := evidence.snapshot(scope); err != nil {
		t.Fatal(err)
	} else if _, err := detail.view(version); err == nil {
		t.Error("a folder that isn't the measured one was shown")
	}
	// what a program's standing carries for a server to read has no word of it
	data, err := json.Marshal(version)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"opening", "opened", "widgets"} {
		if strings.Contains(strings.ToLower(string(data)), word) {
			t.Errorf("the program's version holds %q", word)
		}
	}
	if path.Base(plan.preview.Path) != skillFileName {
		t.Error("not a skill's file")
	}
}
