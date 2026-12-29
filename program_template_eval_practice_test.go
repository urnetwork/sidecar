//go:build !ios_extension && !sidecar_http && !js

// "Practice this skill" as runs of the eval suite (DESIGN-COMPUTE §60.5; SKL-1, SKL-4 to SKL-7 and SKL-9), over a
// repository with one skill and no change that could be a task, with rooms in memory and sessions a table scripts. The
// steps, the gates, the money, the comparison and the reports are the product's.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testPracticePath = ".agents/skills/lanterns/SKILL.md"
	// A word of the skill's text alone, one of its other file's, one of its name and description, and one of a solution.
	testPracticeCanary       = "canary-text-4471"
	testPracticeFolderCanary = "canary-folder-4472"
	testPracticeNameCanary   = "canary-described-4473"
	testPracticeWorkCanary   = "canary-solution-4474"
)

const testPracticeSkill = `---
name: lanterns
description: Light a lamp and log it, canary-described-4473.
---

# Lanterns

Trim the wick first, canary-text-4471.
Log each lamp once.
Never light a lamp that is lit.
`

// How the sessions of one task go, by what falls.
type testPracticeWay struct {
	// Over the files of a task that stands, "" for one the session leaves out.
	leaves map[string]string
	// What the solving session does to the room's tree. Nil lights the lamp.
	solves func(tree map[string]string, lamp string, again bool)
	fault  string
}

// The sessions and the measured agents of a repository whose lamps are lit.
type testPracticeAgents struct {
	*templateEvalTestAgents
	rooms *templateTeachTestRooms
	ways  map[int]testPracticeWay
	// Whether a measured agent lights the lamp of that number, with the skill in its reach or without it.
	lights func(lamp int, with bool) bool
	opens  bool
	// All that the asking sessions could read, the models asked for, the prompts of the solving ones, and how many of
	// each ran.
	read, solving []string
	models        map[string]bool
	asked, solved int
}

var _ templatePracticeAgents = (*testPracticeAgents)(nil)

// The words a person would use for lamp at.
func testPracticeRequest(at int) string { return fmt.Sprintf("Light lamp %d. It is dark.", at) }

// Leaves a task or a solution in the room as the task's way says.
func (self *testPracticeAgents) Session(ctx context.Context, room *programTemplateRoom, model, role, prompt string) (*templateEvalAttempt, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fail != nil {
		return nil, self.fail
	}
	self.models[model] = true
	self.rooms.stateLock.Lock()
	defer self.rooms.stateLock.Unlock()
	tree := self.rooms.trees[room]
	at, count := 0, 0
	if role == templatePracticeAskRole {
		self.asked++
		if _, err := fmt.Sscanf(prompt, "Write one practice task, number %d of %d.", &at, &count); err != nil {
			self.t.Errorf("a session is asked %q", prompt)
		}
		self.read = append(self.read, prompt)
		for _, file := range slices.Sorted(maps.Keys(tree)) {
			self.read = append(self.read, file+"\n"+tree[file])
		}
		lamp := fmt.Sprintf("lamps/%d.txt", at)
		left := map[string]string{templatePracticeRequest: testPracticeRequest(at) + "\n", templatePracticeCheck: "want " + lamp + " lit\n",
			templatePracticeStart + lamp: "dark\n", templatePracticeWrong + lamp: "dim\n"}
		for file, text := range self.ways[at].leaves {
			if left[file] = text; text == "" {
				delete(left, file)
			}
		}
		maps.Copy(tree, left)
		return &templateEvalAttempt{run: NewId()}, nil
	}
	self.solved++
	self.solving = append(self.solving, prompt)
	_, request, _ := strings.Cut(prompt, "\n\nYour task:\n")
	if _, err := fmt.Sscanf(request, "Light lamp %d.", &at); err != nil || role != templatePracticeSolveRole {
		self.t.Errorf("a session of %q solves %q", role, prompt)
	}
	lamp, again := fmt.Sprintf("lamps/%d.txt", at), strings.Contains(prompt, "An earlier try")
	if tree[testPracticePath] != testPracticeSkill || tree[".agents/skills/lanterns/wicks.md"] == "" || tree[lamp] == "" || strings.Contains(prompt, "want ") {
		self.t.Errorf("the session that solves lamp %d has %q", at, slices.Sorted(maps.Keys(tree)))
	}
	for file, text := range tree {
		if strings.HasPrefix(file, ".ur/") || strings.Contains(text, "want lamps") {
			self.t.Errorf("the session that solves lamp %d has %s", at, file)
		}
	}
	if solves := self.ways[at].solves; solves != nil {
		solves(tree, lamp, again)
	} else {
		tree[lamp] = "lit, " + testPracticeWorkCanary + "\n"
	}
	return &templateEvalAttempt{run: NewId()}, nil
}

// The money of the drafting model is the same as the others'.
func (self *testPracticeAgents) SessionRoom(ctx context.Context, model string) (uint64, uint64, uint64, bool, error) {
	self.models[model] = true
	month, run, call, bound := self.Room()
	return month, run, call, bound, ctx.Err()
}

// Lights its task's lamp or not by the table.
func (self *testPracticeAgents) WorkListed(ctx context.Context, room *programTemplateRoom, list, task string) (*templateEvalAttempt, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fail != nil {
		return nil, self.fail
	}
	self.works++
	self.rooms.stateLock.Lock()
	defer self.rooms.stateLock.Unlock()
	tree, at := self.rooms.trees[room], 0
	if _, err := fmt.Sscanf(task, "Light lamp %d.", &at); err != nil {
		self.t.Errorf("the task reads %q", task)
	}
	text, with := tree[testPracticePath]
	if with != strings.Contains(list, "- lanterns: ") || with != (tree[".agents/skills/lanterns/wicks.md"] != "") {
		self.t.Errorf("with the skill %t in its room, an agent is told %q", with, list)
	}
	lamp := fmt.Sprintf("lamps/%d.txt", at)
	if tree[lamp] != "dark\n" {
		self.t.Errorf("lamp %d starts as %q", at, tree[lamp])
	}
	for file, content := range tree {
		if strings.HasPrefix(file, ".ur/") || strings.Contains(content, "want lamps") || strings.Contains(content, testPracticeWorkCanary) {
			self.t.Errorf("the agent of lamp %d has %s", at, file)
		}
	}
	if self.lights(at, with) {
		tree[lamp] = "lit\n"
	}
	file := ""
	if with && self.opens {
		file = testPracticePath
	}
	return &templateEvalAttempt{run: NewId(), usage: PickerUsage{Tokens: PickerClasses{Output: 100}, ActiveMs: 1000}, calls: 2, elapsed: 2 * time.Second,
		record: templateTeachTestRecord(self.t, file, text)}, nil
}

// What the runs of a program with nothing but sessions and agents of this table cost.
func (self *testPracticeAgents) Spent() uint64 {
	return uint64(self.asked+self.solved)*1000 + uint64(self.works)*100
}

// A repository with the skill, copies of it and another skill, and an evaluation that practices it.
func newTestPractice(t *testing.T, more map[string]string, ways map[int]testPracticeWay) (*templateEvaluation, *templateTeachTestRooms, *testPracticeAgents) {
	t.Helper()
	testStandInsOnly(t)
	evaluation, plain, workers := newTemplateEvalTest(t, 0, nil)
	files := map[string]string{"go.mod": "module acme\n", "base_test.go": "want go.mod module\n", testPracticePath: testPracticeSkill,
		".agents/skills/lanterns/wicks.md": "Wicks are short, " + testPracticeFolderCanary + ".\n", ".claude/skills/lamps/SKILL.md": testPracticeSkill,
		"docs/lanterns.md": "<!-- a copy for people -->\n" + testPracticeSkill, ".agents/skills/verify/SKILL.md": "---\nname: verify\ndescription: Verify a change.\n---\n\nVerify it.\n",
		"README.md": "Lamps to light.\n"}
	maps.Copy(files, more)
	evaluation.files = files
	evaluation.base = plain.repository.commitOn(t, 0, "start\n", files, "")
	evaluation.history = plain.repository.history()
	rooms := &templateTeachTestRooms{templateEvalTestRooms: plain}
	agents := &testPracticeAgents{templateEvalTestAgents: workers, rooms: rooms, ways: ways, opens: true, models: map[string]bool{}, lights: func(_ int, with bool) bool { return with }}
	evaluation.rooms, evaluation.agents, evaluation.skill = rooms, agents, "lanterns"
	evaluation.drafts = &ProgramTemplateDraftQuote{Model: "drafter", Label: "A1", ExtraNanoUsd: 5000}
	return evaluation, rooms, agents
}

// The next week's run of the same program after the person merged files, or none.
func (self *templateEvaluation) nextPractice(t *testing.T, rooms *templateTeachTestRooms, outcome *ProgramTemplateRunResult, merged map[string]string, after time.Duration) *templateEvaluation {
	t.Helper()
	next := *self
	next.practiced, next.reports, next.waiting = outcome.Practice.clone(), slices.Clone(outcome.Reports), nil
	next.tasks, next.tree, next.treeAt = map[string]*templateEvalTask{}, nil, ""
	next.clock = &templateTestClock{now: self.clock.Now().Add(after)}
	if len(merged) != 0 {
		next.files = templateOverlay(self.files, merged)
		next.base = rooms.repository.commitOn(t, 7, "Add practice tasks (#1)\n", next.files, self.base)
	}
	return &next
}

// The files that a pull request of proposals adds.
func testPracticeFiles(proposals []templateEvalProposal) map[string]string {
	files := map[string]string{}
	for _, proposal := range proposals {
		files[proposal.rule.path] = proposal.text
	}
	return files
}

// The lines a run notes.
func testPracticeNotes(outcome *ProgramTemplateRunResult) []string {
	notes := []string{}
	for _, note := range outcome.Notes {
		notes = append(notes, note.Text)
	}
	return notes
}

// SKL-4 to SKL-7: of twelve drafted tasks the six that hold are proposed, and nothing is measured or charged for it.
// The asking sessions could read no word of the skill's text, and a task whose check was changed as it was solved is
// gone. The next run measures nothing while they wait.
func TestPracticeDraftsTasks(t *testing.T) {
	leave := func(files map[string]string, fault string) testPracticeWay {
		return testPracticeWay{leaves: files, fault: fault}
	}
	ways := map[int]testPracticeWay{
		// one that goes right the second time, over what the first try left
		3: {solves: func(tree map[string]string, lamp string, again bool) {
			if again && tree[lamp] == "smoking\n" && tree["log.txt"] == "lamp 3\n" {
				tree[lamp] = "lit\n"
			} else {
				tree[lamp], tree["log.txt"] = "smoking\n", "lamp 3\n"
			}
		}},
		7:  {solves: func(tree map[string]string, lamp string, _ bool) { tree[lamp], tree["a:b"] = "lit\n", "x" }, fault: "its solution left files that no check can take"},
		8:  leave(map[string]string{templatePracticeCheck: "want lamps/8.txt dark"}, "its check passes with nothing done"),
		9:  leave(map[string]string{templatePracticeWrong + "lamps/9.txt": "lit twice\n"}, "its check passes a wrong result"),
		10: {solves: func(tree map[string]string, lamp string, _ bool) { tree[lamp] = "dim\n" }, fault: "its solution failed the check twice"},
		// the check runs a test that stands beside the work, and the session writes the test anew
		11: {leaves: map[string]string{templatePracticeStart + "lamps/test_11.py": "dark\n", templatePracticeCheck: "want lamps/test_11.py lit"},
			solves: func(tree map[string]string, _ string, _ bool) { tree["lamps/test_11.py"] = "lit\n" }, fault: "its check was changed while it was solved"},
		12: {solves: func(tree map[string]string, lamp string, _ bool) {
			tree[templateOwnTasksPath+"/lanterns.yaml"] = "task: Light lamp 12.\ncheck: want lamps/12.txt dark\n"
		}, fault: "its check was changed while it was solved"},
	}
	evaluation, rooms, agents := newTestPractice(t, nil, ways)
	outcome, proposals, err := evaluation.runForTest(t)
	if err != nil || outcome.State != ProgramTemplateRunPassed || len(proposals) != 6 || len(rooms.trees) != 0 ||
		outcome.Words != "Eval suite: lanterns: 6 of 12 drafted practice tasks passed every gate and wait for you to merge them; nothing was measured" {
		t.Fatalf("%d proposals, %d rooms are open: %+v, %v", len(proposals), len(rooms.trees), outcome, err)
	}
	// no measuring run was started or paid for, and a task that fell at the first gates had no second session
	if agents.works != 0 || agents.asked != 12 || agents.solved != 10+2 || outcome.NanoUsd != 24*1000 || len(outcome.Reports) != 0 {
		t.Fatalf("%d agents, %d and %d sessions, %d spent", agents.works, agents.asked, agents.solved, outcome.NanoUsd)
	}
	notes := []string{}
	for at := range 12 {
		if fault := ways[at+1].fault; fault != "" {
			notes = append(notes, fmt.Sprintf("drafted task %d of 12 was dropped: %s", at+1, fault))
		}
	}
	if !slices.Equal(testPracticeNotes(outcome), notes) {
		t.Errorf("the run notes %q", testPracticeNotes(outcome))
	}
	// SKL-4
	for _, text := range agents.read {
		if strings.Contains(text, testPracticeCanary) || strings.Contains(text, testPracticeFolderCanary) || strings.Contains(text, "Log each lamp once.") {
			t.Errorf("an asking session could read %q", text)
		}
	}
	if !strings.Contains(agents.read[0], testPracticeNameCanary) || !strings.Contains(agents.read[0], "- verify: Verify a change.") || !slices.Contains(agents.read, "README.md\nLamps to light.\n") {
		t.Errorf("an asking session reads %q", agents.read)
	}
	for i, way := range templatePracticeWays {
		if !strings.Contains(agents.read[0], fmt.Sprintf("%d. %s", i+1, way)) {
			t.Errorf("an asking session isn't told %q", way)
		}
	}
	// the second try is told that the first one failed, and nothing of why
	for _, prompt := range agents.solving {
		if again := strings.HasSuffix(prompt, "\n\nAn earlier try left the folder as it is now. Its result failed the task's check."); again != strings.Contains(prompt, "earlier try") ||
			strings.Contains(prompt, "not done") || !again && !strings.HasSuffix(prompt, "It is dark.") {
			t.Errorf("a solving session reads %q", prompt)
		}
	}
	files := testPracticeFiles(proposals)
	for _, proposal := range proposals {
		tasks, unread := templateOwnTasks(map[string]string{proposal.rule.path: proposal.text})
		if len(tasks) != 1 || len(unread) != 0 || tasks[0].Skill != "lanterns" || len(tasks[0].Files) != 1 || len(tasks[0].Solution) == 0 || proposal.words != tasks[0].Task ||
			!slices.Contains(outcome.Practice.Tasks, ProgramTemplatePracticeTask{File: proposal.rule.path, CheckSha256: tasks[0].sha256()}) {
			t.Errorf("%s reads %q", proposal.rule.path, proposal.text)
		}
	}
	if run := outcome.Practice; run.Skill != "lanterns" || run.Model != "drafter" || run.Asked != 12 || len(run.Tasks) != 6 || len(files) != 6 {
		t.Errorf("the record holds %+v of %d files", run, len(files))
	}

	// SKL-7: until the person merges them they are nothing
	still := func(name string, next *templateEvaluation, words string) {
		t.Helper()
		asked, works := agents.asked, agents.works
		again, more, err := next.runForTest(t)
		if err != nil || len(more) != 0 || agents.asked != asked || agents.works != works || again.State != ProgramTemplateRunQuiet || again.Words != "Eval suite: "+words || again.Practice == nil {
			t.Errorf("%s: %+v with %d proposals: %v", name, again, len(more), err)
		}
	}
	const week = 7 * 24 * time.Hour
	next := evaluation.nextPractice(t, rooms, outcome, nil, 6*week)
	next.waiting = slices.Sorted(maps.Keys(files))
	still("an open pull request", next, "6 practice tasks for lanterns wait for you to merge them; nothing ran")
	still("a closed one", evaluation.nextPractice(t, rooms, outcome, nil, week), "the practice tasks for lanterns from less than a month ago weren't merged; nothing ran")
	// a month later the program asks for others
	if _, _, err := evaluation.nextPractice(t, rooms, outcome, nil, 6*week).runForTest(t); err != nil || agents.asked != 24 || agents.works != 0 {
		t.Errorf("a month later %d sessions were asked: %v", agents.asked, err)
	}
	// the merged ones count, and only what is missing is drafted beside a few more, by sessions that hear what is there
	merged := evaluation.nextPractice(t, rooms, outcome, files, week)
	agents.read = nil
	again, more, err := merged.runForTest(t)
	if err != nil || agents.asked != 24+3+3 || agents.works != 0 || again.Practice.Asked != 6 || again.Practice.Earlier != 6 || len(again.Practice.Tasks) != 6 || len(more) != 0 {
		t.Errorf("with six merged tasks %d sessions were asked: %+v, %v", agents.asked, again.Practice, err)
	}
	// these ask for what is there, so nothing came of them, and the merged ones are no reason to ask every week
	still("a drafting of nothing", merged.nextPractice(t, rooms, again, nil, week), "no practice task for lanterns passed less than a month ago; nothing ran")
	if len(agents.read) == 0 || !strings.Contains(agents.read[0], testPracticeRequest(6)) {
		t.Errorf("a session isn't told what the merged tasks ask for: %q", agents.read)
	}
}

// SKL-9 and SKL-1: the tasks that the sessions wrote tell a skill that helps from one that doesn't and from one that
// nobody opens, each run's opening counted. The tasks that said nothing are counted too. Nothing of it left for a host, and
// every session was the picked model's.
func TestPracticeTellsSkillsApart(t *testing.T) {
	evaluation, rooms, agents := newTestPractice(t, nil, nil)
	drafted, proposals, err := evaluation.runForTest(t)
	if err != nil || len(proposals) != 12 {
		t.Fatalf("%d tasks were drafted: %+v, %v", len(proposals), drafted, err)
	}
	files := testPracticeFiles(proposals)
	for _, c := range []struct {
		name    string
		opens   bool
		lights  func(lamp int, with bool) bool
		verdict string
		words   string
		opened  int
		easy    int
		hard    int
	}{
		{name: "one that helps", opens: true, lights: func(lamp int, with bool) bool { return lamp != 2 && (with || lamp == 1) }, verdict: templateVerdictHelps,
			words: "; every run passed 1 of the 12 tasks without it; no run passed 1 of the 12 tasks with it", opened: 36, easy: 1, hard: 1},
		{name: "one that changes nothing", opens: true, lights: func(lamp int, _ bool) bool { return lamp%2 == 0 }, verdict: templateVerdictNone,
			words: "; every run passed 6 of the 12 tasks without it; no run passed 6 of the 12 tasks with it", opened: 36, easy: 6, hard: 6},
		{name: "one that nobody opens", lights: func(lamp int, _ bool) bool { return lamp%2 == 0 }, verdict: templateVerdictRare,
			words: "rarely opened: in 0 of the 36 runs where that is known", easy: 6, hard: 6},
		{name: "one that hurts", opens: true, lights: func(_ int, with bool) bool { return !with }, verdict: templateVerdictHurts, words: "hurts: -100 points", opened: 36, easy: 12, hard: 12},
	} {
		agents.opens, agents.lights, agents.works = c.opens, c.lights, 0
		next := evaluation.nextPractice(t, rooms, drafted, files, 7*24*time.Hour)
		outcome, changes, err := next.runForTest(t)
		if err != nil || outcome.State != ProgramTemplateRunPassed || agents.works != 12*3*3 || len(outcome.Reports) != 1 || len(rooms.trees) != 0 {
			t.Fatalf("%s: %d agents worked: %+v, %v", c.name, agents.works, outcome, err)
		}
		ref := outcome.Reports[0]
		if !ref.valid() || ref.Rule != testPracticePath || ref.Verdict != c.verdict || !strings.Contains(outcome.Words, c.words) || ref.FolderSha256 == (ProgramSha256{}) {
			t.Errorf("%s: the record names %+v and says %q", c.name, ref, outcome.Words)
		}
		if removed := len(changes) == 1 && changes[0].change == ProgramTemplateChangeRemove; removed != (c.verdict == templateVerdictHurts) || len(changes) > 1 {
			t.Errorf("%s: %d changes are proposed", c.name, len(changes))
		}
		view, err := rooms.view(outcome, testPracticePath, next.settings)
		if err != nil || view.Words != ref.Words || view.Report.TooEasy != c.easy || view.Report.TooHard != c.hard || view.Report.Preview.Skill != "lanterns" || view.Teach != nil {
			t.Fatalf("%s: the app shows %+v: %v", c.name, view, err)
		}
		for i, arm := range view.Report.Arms {
			if (arm.Openings == nil) != (i == 0) || arm.Openings != nil && (arm.Openings.Opened != c.opened || arm.Openings.Known != 36) {
				t.Errorf("%s: arm %d has the openings %+v", c.name, i, arm.Openings)
			}
		}
		// the same skill isn't measured again before something changed, and another file of its folder is a change
		quiet, _, err := next.nextPractice(t, rooms, outcome, nil, 7*24*time.Hour).runForTest(t)
		if err != nil || quiet.State != ProgramTemplateRunQuiet || agents.works != 108 || !slices.Equal(quiet.Reports, outcome.Reports) {
			t.Errorf("%s: a week later %+v: %v", c.name, quiet, err)
		}
		if changed, _, err := next.nextPractice(t, rooms, outcome, map[string]string{".agents/skills/lanterns/wicks.md": "Wicks are long.\n"}, 7*24*time.Hour).runForTest(t); err != nil || agents.works != 216 {
			t.Errorf("%s: another file of the skill changed and %+v: %v", c.name, changed, err)
		}
	}
	// the asking and the solving went to the model the person picked, and to no other
	if !maps.Equal(agents.models, map[string]bool{"drafter": true}) {
		t.Errorf("the sessions were %v's", agents.models)
	}
	// what the reports' branch holds is in the person's repository, and it has nothing but the reports
	for file := range rooms.kept {
		if !strings.HasPrefix(file, templateEvalFolder) {
			t.Errorf("the reports' branch has %s", file)
		}
	}
}

// A merged task counts with the check it was tried with, and while that still refuses nothing done and takes its solution.
func TestPracticeCountsWhatWasTried(t *testing.T) {
	evaluation, rooms, agents := newTestPractice(t, nil, nil)
	drafted, proposals, err := evaluation.runForTest(t)
	if err != nil || len(proposals) != 12 {
		t.Fatalf("%d tasks were drafted: %v", len(proposals), err)
	}
	files := testPracticeFiles(proposals)
	names := slices.Sorted(maps.Keys(files))
	change := func(at int, from, to string) string {
		text := strings.Replace(files[names[at]], from, to, 1)
		if text == files[names[at]] {
			t.Fatalf("%q has no %q", text, from)
		}
		files[names[at]] = text
		return strings.TrimSuffix(strings.TrimPrefix(names[at], templateOwnTasksPath+"/"), ".yaml") + " (your own)"
	}
	moved := change(0, " lit\n", " lit,\n")
	failing := change(1, "lit, "+testPracticeWorkCanary, "dim")
	change(2, " lit\n", " lit,\n")
	own := change(2, "skill: lanterns\n", "")
	files[templateOwnTasksPath+"/other.yaml"] = "task: Other.\ncheck: want go.mod x\nskill: verify\n"
	outcome, _, err := evaluation.nextPractice(t, rooms, drafted, files, 7*24*time.Hour).runForTest(t)
	if err != nil || agents.works != 10*3*3 || len(outcome.Reports) != 1 {
		t.Fatalf("%d agents worked: %+v, %v", agents.works, outcome, err)
	}
	if notes := testPracticeNotes(outcome); !slices.Equal(notes, []string{moved + ": its check isn't the one it was tried with, so it doesn't count; without its skill line it counts as a task of your own",
		failing + ": its check refuses its own solution"}) {
		t.Errorf("the run notes %q", notes)
	}
	view, err := rooms.view(outcome, testPracticePath, evaluation.settings)
	if err != nil || !slices.Contains(view.Report.Tasks, own) {
		t.Errorf("a task whose skill line the person took out isn't among %+v: %v", view, err)
	}
}

// What ends the practice before any session: no skill, no month, a no, and a skill that says nothing. The money of the
// drafting is asked for once and by itself.
func TestPracticeAsksOnce(t *testing.T) {
	for _, c := range []struct {
		name   string
		set    func(*templateEvaluation, *testPracticeAgents)
		words  string
		raised []uint64
	}{
		{name: "no such skill", set: func(evaluation *templateEvaluation, _ *testPracticeAgents) { evaluation.skill = "candles" }, words: "the repository has no skill candles; nothing ran"},
		{name: "a skill without a text", set: func(evaluation *templateEvaluation, _ *testPracticeAgents) {
			evaluation.files = map[string]string{testPracticePath: "---\nname: lanterns\n---\n"}
		}, words: "the skill lanterns has no description, no text or too much of it; nothing ran"},
		{name: "a folder in the way", set: func(evaluation *templateEvaluation, _ *testPracticeAgents) {
			evaluation.files = map[string]string{testPracticePath: testPracticeSkill, templatePracticeCheck: "true\n"}
		}, words: "the repository has files in .ur/practice, where a session leaves its task; nothing ran"},
		{name: "no month", set: func(_ *templateEvaluation, agents *testPracticeAgents) {
			agents.bound, agents.month, agents.run = true, 60_000, 1<<40
		}, words: "no task was drafted: 12 practice tasks for lanterns cost up to $0.00 and wait: this month's budget has $0.00 left"},
		{name: "a no", set: func(_ *templateEvaluation, agents *testPracticeAgents) {
			agents.bound, agents.month, agents.run, agents.answer = true, 1<<40, 1, ErrHarnessApprovalRefused
		}, words: "you didn't raise its budget; no task was drafted", raised: []uint64{12*5000 + 8*7}},
		{name: "a yes", set: func(_ *templateEvaluation, agents *testPracticeAgents) {
			agents.bound, agents.month, agents.run = true, 1<<40, 1
		}, raised: []uint64{12*5000 + 8*7}},
		{name: "room enough", set: func(_ *templateEvaluation, agents *testPracticeAgents) {
			agents.bound, agents.month, agents.run = true, 1<<40, 1<<40
		}},
	} {
		evaluation, _, agents := newTestPractice(t, nil, nil)
		agents.call = 7
		c.set(evaluation, agents)
		outcome, proposals, err := evaluation.runForTest(t)
		if err != nil || !slices.Equal(agents.raised, c.raised) || (c.words != "") != (agents.asked == 0) || (c.words != "") != (len(proposals) == 0) || c.words != "" && outcome.Words != "Eval suite: "+c.words {
			t.Errorf("%s: asked for %d, %d sessions, %+v, %v", c.name, agents.raised, agents.asked, outcome, err)
		}
		if len(agents.summaries) != 0 && agents.summaries[0] != "Practice lanterns: draft 12 tasks with drafter (A1) in at most 36 sessions, for up to $0.00. They wait in a pull request, and no run is measured before you merge them." {
			t.Errorf("%s: the person is asked %q", c.name, agents.summaries)
		}
	}
	// a session that can't go on ends the run, and nothing is proposed
	evaluation, _, agents := newTestPractice(t, nil, nil)
	agents.fail = &templateRunStop{text: "its model is gone", err: ErrProgramScheduledStopped}
	if outcome, proposals, err := evaluation.runForTest(t); !errors.Is(err, ErrProgramScheduledStopped) || len(proposals) != 0 || outcome.Practice != nil {
		t.Errorf("without a model %+v with %d proposals: %v", outcome, len(proposals), err)
	}
	// and so does a room that keeps what should have left it
	evaluation, rooms, agents := newTestPractice(t, nil, nil)
	rooms.keeps = true
	if _, proposals, err := evaluation.runForTest(t); !errors.Is(err, ErrProgramEvalEvidence) || agents.asked != 0 || len(proposals) != 0 {
		t.Errorf("a room that keeps the skill was used by %d sessions: %v", agents.asked, err)
	}
}
