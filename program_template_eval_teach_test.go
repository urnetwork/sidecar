//go:build !ios_extension && !sidecar_http && !js

// A library's first skill as a run of the eval suite (DESIGN-COMPUTE §54.6, INTEGRATION SKO-8), over a repository whose
// history proves its tasks, with rooms in memory and agents a table scripts. The mining, the split, the statistics, the
// money, the reports and the proposal are the product's.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
)

const testTeachPath = ".agents/skills/widgetkit/SKILL.md"

// The rooms of templateEvalTestRooms, whose commands are the ones teaching runs.
type templateTeachTestRooms struct {
	*templateEvalTestRooms
	// What the enclave has of the library.
	installed string
	// Whether what should come out of a room stays there.
	keeps bool
}

// Leaves a file where the test says so.
func (self *templateTeachTestRooms) EvalWrite(ctx context.Context, room *programTemplateRoom, file, text string, stands bool) error {
	if self.keeps && !stands {
		return ctx.Err()
	}
	return self.templateEvalTestRooms.EvalWrite(ctx, room, file, text, stands)
}

// Answers the listing of skills and the reading of a library as the commands themselves would, "want <file> <text>" by the
// room's tree, and any other command as its test says.
func (self *templateTeachTestRooms) EvalCommand(ctx context.Context, room *programTemplateRoom, command string) (string, int, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tree, ok := self.trees[room]
	if !ok {
		self.t.Errorf("%q runs in a room that is gone", command)
	}
	if command == templateSkillsFound() {
		output := strings.Builder{}
		for _, file := range slices.Sorted(maps.Keys(tree)) {
			if folder, _ := templateSkillFolderOf(file); folder != "" {
				digest := sha256.Sum256([]byte(tree[file]))
				fmt.Fprintf(&output, "%s  %s\n", hex.EncodeToString(digest[:]), file)
			} else if strings.HasPrefix(file, templateOwnTasksPath+"/") {
				output.WriteString(file + "\n")
			}
		}
		return output.String(), 0, false, ctx.Err()
	}
	if strings.HasPrefix(command, "set -- 'widgetkit' ") {
		return self.installed, 0, false, ctx.Err()
	}
	self.commands = append(self.commands, command)
	if want, ok := strings.CutPrefix(command, "want "); ok {
		file, text, _ := strings.Cut(want, " ")
		if !strings.Contains(tree[file], text) {
			return "not done", 1, false, ctx.Err()
		}
	}
	if command == self.failing {
		return "no rule to make target", 2, false, ctx.Err()
	}
	return "", 0, false, ctx.Err()
}

// Agents that are told of a repository's skills.
type templateTeachTestAgents struct {
	*templateEvalTestAgents
	rooms *templateTeachTestRooms
	// Whether an agent reads the skill it is told of.
	opens bool
	lists map[string]bool
}

// The record of a run that read a file, "" for none, and then ended.
func templateTeachTestRecord(t *testing.T, file, text string) []byte {
	t.Helper()
	record := ""
	if file != "" {
		answer, err := json.Marshal(text)
		if err != nil {
			t.Error(err)
		}
		record = `{"type":"tool_execution_start","toolCallId":"1","toolName":"bash","args":{"command":"cat ` + file + `"}}` + "\n" +
			`{"type":"tool_execution_end","toolCallId":"1","toolName":"bash","result":{"content":[{"type":"text","text":` + string(answer) + `}]},"isError":false}` + "\n"
	}
	return []byte(record + `{"type":"agent_settled","aborted":false,"stopReason":"` + HarnessStopEnded + `"}` + "\n")
}

// Solves the task or not by the table, where the room and what the agent is told agree.
func (self *templateTeachTestAgents) WorkListed(ctx context.Context, room *programTemplateRoom, list, task string) (*templateEvalAttempt, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fail != nil {
		return nil, self.fail
	}
	self.works++
	self.rooms.stateLock.Lock()
	defer self.rooms.stateLock.Unlock()
	tree := self.rooms.trees[room]
	text, placed := tree[testTeachPath]
	if placed != strings.Contains(list, "- widgetkit: Work with widgetkit, building or checking a widget. ("+testTeachPath+")") || strings.Contains(list, "Open a kit before you use it.") {
		self.t.Errorf("with the skill %t in its room, an agent is told %q", placed, list)
	}
	if !strings.Contains(list, "- verify: Verify a change. (.agents/skills/verify/SKILL.md)") {
		self.t.Errorf("an agent isn't told of the repository's own skill: %q", list)
	}
	self.lists[list] = true
	module := -1
	if task != "Open the kit." {
		if _, err := fmt.Sscanf(task, "Fill module %d", &module); err != nil {
			self.t.Errorf("the task reads %q", task)
		}
	}
	for file, content := range tree {
		if strings.HasPrefix(file, templateOwnTasksPath+"/") || strings.Contains(content, "want kit.go") || file == fmt.Sprintf("m%d/a_test.go", module) {
			self.t.Errorf("the agent of module %d has %s", module, file)
		}
	}
	if self.solves(text, module) {
		if module < 0 {
			tree["kit.go"] = "opened\n"
		} else {
			tree[fmt.Sprintf("m%d/a.go", module)] = "import widgetkit\nvalue\n"
		}
	}
	file := ""
	if placed && self.opens {
		file = testTeachPath
	}
	return &templateEvalAttempt{run: NewId(), usage: PickerUsage{Tokens: PickerClasses{Output: 100}, ActiveMs: 1000}, calls: 2, elapsed: 2 * time.Second,
		trajectory: fmt.Sprintf("assistant: working on module %d\n$ make\n", module), output: "Done.", private: self.private, record: templateTeachTestRecord(self.t, file, text)}, nil
}

// A repository of n merged pull requests that use widgetkit, three that don't, and an evaluation that teaches it. Without
// a skill an agent does the first module alone.
func newTemplateTeachTest(t *testing.T, n int, more map[string]string) (*templateEvaluation, *templateTeachTestRooms, *templateTeachTestAgents) {
	t.Helper()
	evaluation, plain, workers := newTemplateEvalTest(t, 0, nil)
	files := map[string]string{"go.mod": "module acme\n", "base_test.go": "want go.mod module\n", ".agents/skills/verify/SKILL.md": "---\nname: verify\ndescription: Verify a change.\n---\n\nVerify it.\n"}
	maps.Copy(files, more)
	last := plain.repository.commitOn(t, 0, "start\n", files, "")
	add := func(day int, message, folder, text string) {
		files = maps.Clone(files)
		files[folder+"/a.go"], files[folder+"/a_test.go"] = text, "want "+folder+"/a.go value\n"
		last = plain.repository.commitOn(t, int64(day), message, files, last)
	}
	for i := range 3 {
		add(i+1, fmt.Sprintf("Write the note number %d of the widgets (#%d)\n", i, 100+i), fmt.Sprintf("n%d", i), "// widgetkit is not needed here\nvalue\n")
	}
	for i := range n {
		add(i+4, fmt.Sprintf("Fill module %d with its value (#%d)\n", i, i+1), fmt.Sprintf("m%d", i), "import widgetkit\nvalue\n")
	}
	rooms := &templateTeachTestRooms{templateEvalTestRooms: plain, installed: "== README.md ==\nA kit is opened, used and closed.\n"}
	agents := &templateTeachTestAgents{templateEvalTestAgents: workers, rooms: rooms, opens: true, lists: map[string]bool{}}
	agents.solves = func(text string, module int) bool { return text != "" || module == 0 }
	agents.drafts, agents.commands = map[string]string{programEvalScopeLibrary: testTeachSkill}, map[string][]string{programEvalScopeLibrary: {"make widgets"}}
	evaluation.rooms, evaluation.agents, evaluation.history = rooms, agents, plain.repository.history()
	evaluation.base, evaluation.files, evaluation.library = last, files, "widgetkit"
	evaluation.drafts = &ProgramTemplateDraftQuote{Model: "drafter", Label: "A1", ExtraNanoUsd: 5000}
	return evaluation, rooms, agents
}

// 23 merged changes that use the library and one task of the person's own: 126 runs, one request for the money, one skill
// from what failed, and a proposal that adds it, since it helps.
func TestProgramTemplateEvaluationTeaches(t *testing.T) {
	own := map[string]string{templateOwnTasksPath + "/open.yaml": "task: Open the kit.\ncheck: want kit.go opened\nlibrary: widgetkit\n",
		templateOwnTasksPath + "/done.yaml": "task: Name the module.\ncheck: want go.mod module\n", templateOwnTasksPath + "/other.yaml": "task: Other.\ncheck: make\nlibrary: other\n",
		templateOwnTasksPath + "/bad.yaml": "task: No check.\n"}
	evaluation, rooms, agents := newTemplateTeachTest(t, 23, own)
	agents.bound, agents.month, agents.run = true, 1<<40, 1
	outcome, proposals, err := evaluation.runForTest(t)
	if err != nil || outcome.State != ProgramTemplateRunPassed || len(proposals) != 1 || agents.works != 126 || len(rooms.trees) != 0 {
		t.Fatalf("%d agents worked for %d proposals, %d rooms are open: %+v, %v", agents.works, len(proposals), len(rooms.trees), outcome, err)
	}
	if want := uint64(126*100 + 5000); !slices.Equal(agents.raised, []uint64{want}) || !strings.HasPrefix(agents.summaries[0], "Teach widgetkit: 126 runs in all, about ") ||
		!strings.Contains(agents.summaries[0], "written from 6 tasks and measured on the other 18") {
		t.Fatalf("asked for %d of %d: %q", agents.raised, want, agents.summaries)
	}
	notes := []string{}
	for _, note := range outcome.Notes {
		notes = append(notes, note.Text)
	}
	if !slices.Equal(notes, []string{templateOwnTasksPath + "/bad.yaml: not a task, which needs task and check", "done (your own): its check passes before any work, so it can't show a skill's help"}) {
		t.Errorf("the run notes %q", notes)
	}
	if len(agents.evidence) != 1 {
		t.Fatalf("the drafting model is asked %d times", len(agents.evidence))
	}
	if !slices.Contains(rooms.commands, "make widgets") || len(agents.lists) != 2 {
		t.Errorf("the draft's commands ran as %q, and the arms are told %d lists", rooms.commands, len(agents.lists))
	}
	ref := outcome.Reports[0]
	if len(outcome.Reports) != 1 || !ref.valid() || ref.Rule != testTeachPath || ref.Library != "widgetkit" || ref.Teach != templateTeachMeasured || ref.Verdict != templateVerdictHelps ||
		!strings.HasPrefix(outcome.Words, "Eval suite: widgetkit: a skill for it helps: +") || strings.Contains(outcome.Words, "rewording") {
		t.Fatalf("the record names %+v and says %q", outcome.Reports, outcome.Words)
	}
	proposal := proposals[0]
	if proposal.change != ProgramTemplateChangeAdd || proposal.text != testTeachSkill || !slices.Equal(proposal.paths, []string{testTeachPath}) || strings.Contains(proposal.report, "Open a kit before") ||
		!strings.Contains(proposal.report, `"arm": "no skill"`) || proposal.finding().Place != templateEvalPlace(ref.Rule, ref.RuleSha256) {
		t.Fatalf("the proposal is %+v", proposal)
	}
	view, err := rooms.view(outcome, testTeachPath, evaluation.settings)
	if err != nil || view.Teach == nil || view.Teach.State != templateTeachMeasured || len(view.Teach.DraftedFrom) != 6 || len(view.Teach.Changes) != 1 || view.Teach.Changes[0].After != testTeachSkill ||
		view.Words != ref.Words || view.Report.Arms[1].Openings == nil || view.Report.Arms[1].Openings.Opened != 54 {
		t.Fatalf("the app shows %+v: %v", view, err)
	}
	// the drafting model reads the failed runs alone (§54.6): all 18, or 15 where the first module, whose three runs pass
	// without a skill, is among the six tasks that were drawn
	want := 18
	if slices.ContainsFunc(view.Teach.DraftedFrom, func(name string) bool { return strings.Contains(name, " Fill module 0 ") }) {
		want = 15
	}
	evidence := agents.evidence[0]
	if strings.Count(evidence, ": failed\n") != want || strings.Contains(evidence, ": passed") || strings.Contains(evidence, "working on module 0\n") ||
		!strings.Contains(evidence, "A kit is opened, used and closed.") || strings.Contains(evidence, "want ") || strings.Contains(evidence, "_test") {
		t.Fatalf("of the runs of %q the drafting model reads %q", view.Teach.DraftedFrom, evidence)
	}

	// a skill that no agent opens is judged by its openings and not by its text
	evaluation, _, agents = newTemplateTeachTest(t, 24, nil)
	agents.opens = false
	agents.solves = func(_ string, module int) bool { return module == 0 }
	outcome, proposals, err = evaluation.runForTest(t)
	if err != nil || len(proposals) != 0 || outcome.Reports[0].Verdict != templateVerdictRare || outcome.Words != "Eval suite: widgetkit: a skill for it was rarely opened: in 0 of the 54 runs where that is known, too few to judge its text" {
		t.Fatalf("a skill nobody opened came to %+v with %d proposals: %v", outcome, len(proposals), err)
	}
}

// What ends teaching before its measurement: too few tasks, nothing of the library in the enclave, no need, no money, a
// no, and a month that isn't over. Only what was spent is said to be.
func TestProgramTemplateEvaluationTeachesNothing(t *testing.T) {
	for _, c := range []struct {
		name  string
		tasks int
		set   func(*templateEvaluation, *templateTeachTestRooms, *templateTeachTestAgents)
		words string
	}{
		{name: "eleven tasks", tasks: 11},
		{name: "ten tasks", tasks: 10, words: "only 8 tasks that use widgetkit are left to measure on, and it needs 9; no agent ran and nothing was spent"},
		{name: "no source", tasks: 24, set: func(_ *templateEvaluation, rooms *templateTeachTestRooms, _ *templateTeachTestAgents) {
			rooms.installed = " \n"
		}, words: templateLibraryUnread("widgetkit")},
		{name: "no month", tasks: 24, set: func(_ *templateEvaluation, _ *templateTeachTestRooms, agents *templateTeachTestAgents) {
			agents.bound, agents.month, agents.run = true, 100, 1<<40
		}, words: "nothing was measured: a skill for widgetkit costs about $0.00 and waits: this month's budget has $0.00 left"},
		{name: "a no", tasks: 24, set: func(_ *templateEvaluation, _ *templateTeachTestRooms, agents *templateTeachTestAgents) {
			agents.bound, agents.month, agents.run, agents.answer = true, 1<<40, 1, ErrHarnessApprovalRefused
		}, words: "you didn't raise its budget; nothing was measured"},
	} {
		evaluation, rooms, agents := newTemplateTeachTest(t, c.tasks, nil)
		if c.set != nil {
			c.set(evaluation, rooms, agents)
		}
		outcome, proposals, err := evaluation.runForTest(t)
		if c.tasks == 11 {
			// nine are enough
			if err != nil || agents.works != 3*(2+2*9) {
				t.Errorf("%s: %d agents worked, %+v, %v", c.name, agents.works, outcome, err)
			}
			continue
		}
		if err != nil || outcome.State != ProgramTemplateRunQuiet || outcome.Words != "Eval suite: "+c.words || agents.works != 0 || outcome.NanoUsd != 0 || len(outcome.Reports) != 0 || len(proposals) != 0 {
			t.Errorf("%s came to %+v after %d agents: %v", c.name, outcome, agents.works, err)
		}
	}

	// a library the agents know already is written nothing for, and looked at again a month later if its source changed
	evaluation, rooms, agents := newTemplateTeachTest(t, 24, nil)
	agents.solves = func(string, int) bool { return true }
	outcome, proposals, err := evaluation.runForTest(t)
	if err != nil || len(proposals) != 0 || agents.works != 72 || len(agents.evidence) != 0 || outcome.Reports[0].Teach != templateTeachNotNeeded || !outcome.Reports[0].valid() ||
		outcome.Reports[0].Verdict != "" || outcome.Words != "Eval suite: widgetkit: the agents passed every practice task without a skill, so none was written" {
		t.Fatalf("a library that needs no skill came to %+v after %d agents: %v", outcome, agents.works, err)
	}
	if view, err := rooms.view(outcome, testTeachPath, evaluation.settings); err != nil || view.Teach.State != templateTeachNotNeeded || len(view.Teach.Changes) != 0 || view.Report.Verdict != "" || view.Words != outcome.Reports[0].Words {
		t.Fatalf("the app shows %+v: %v", view, err)
	}
	for _, c := range []struct {
		name   string
		after  time.Duration
		source string
		words  string
	}{
		{name: "a week later", after: 7 * 24 * time.Hour, source: "another", words: "Eval suite: widgetkit was tried less than a month ago; nothing ran"},
		{name: "a month later", after: 32 * 24 * time.Hour, words: "Eval suite: neither widgetkit nor the model or version changed since its last report; no agent ran"},
		{name: "a month later with another source", after: 32 * 24 * time.Hour, source: "another"},
	} {
		next, rooms, agents := newTemplateTeachTest(t, 24, nil)
		next.reports = slices.Clone(outcome.Reports)
		next.clock.(*templateTestClock).Advance(c.after)
		if c.source != "" {
			rooms.installed = c.source
		}
		again, _, err := next.runForTest(t)
		if err != nil || c.words != "" && (again.Words != c.words || agents.works != 0 || !slices.Equal(again.Reports, outcome.Reports)) || c.words == "" && agents.works != 126 {
			t.Errorf("%s: %+v after %d agents: %v", c.name, again, agents.works, err)
		}
	}
}

// Nothing is measured in a room that still holds a check of the person's, and private runs stop before the money is gone.
func TestProgramTemplateEvaluationTeachGuards(t *testing.T) {
	evaluation, rooms, agents := newTemplateTeachTest(t, 24, map[string]string{templateOwnTasksPath + "/open.yaml": "task: Open the kit.\ncheck: want kit.go opened\n"})
	rooms.keeps = true
	if outcome, proposals, err := evaluation.runForTest(t); !errors.Is(err, ErrProgramEvalEvidence) || agents.works != 0 || len(outcome.Reports) != 0 || len(proposals) != 0 {
		t.Fatalf("a room with a check in it came to %+v after %d agents: %v", outcome, agents.works, err)
	}
	evaluation, _, agents = newTemplateTeachTest(t, 24, nil)
	agents.private = true
	if outcome, _, err := evaluation.runForTest(t); !errors.Is(err, ErrProgramScheduledStopped) || !strings.HasPrefix(templateEvalProblem(err), "its runs are private") || agents.works != evaluation.settings.templateEval().ParallelCount || len(agents.evidence) != 0 {
		t.Fatalf("private runs came to %+v after %d agents: %v", outcome, agents.works, err)
	}
	// an agent that writes into the skill's folder, or puts a check there, changes nothing that is graded
	work := &templateTeachWork{plan: &templateTeachPlan{eval: &templateEvalPlan{preview: ProgramTemplateEvalPreview{Skill: "widgetkit"}, form: SkillTranscriptHarness}}}
	base := map[string]string{"a.go": "a", templateOwnTasksPath + "/x.yaml": "task: x\ncheck: y\n", ".claude/skills/widgetkit/SKILL.md": testTeachSkill}
	left := map[string]string{"a.go": "a", testTeachPath: "mine", ".agents/skills/widgetkit/more.md": "more", templateOwnTasksPath + "/z.yaml": "task: z\ncheck: true\n"}
	if graded := work.graded(left, base); !maps.Equal(graded, base) {
		t.Errorf("the tree is graded as %q", graded)
	}
}

// Once the skill is merged, the program measures that skill and no other rule of the repository, on the repository's tasks
// as it measures any skill.
func TestProgramTemplateEvaluationTaughtSkill(t *testing.T) {
	evaluation, _, agents := newTemplateTeachTest(t, 24, map[string]string{testTeachPath: testTeachSkill, "AGENTS.md": "Run make.\n"})
	evaluation.drafts = nil
	agents.notes = true
	agents.solves = func(rule string, module int) bool { return true }
	outcome, proposals, err := evaluation.runForTest(t)
	if err != nil || len(proposals) != 0 || len(outcome.Reports) != 1 || outcome.Reports[0].Rule != testTeachPath || outcome.Reports[0].Library != "" || len(agents.lists) != 0 || agents.noted == 0 {
		t.Fatalf("a merged skill came to %+v with %d proposals: %v", outcome, len(proposals), err)
	}
}

// The files of a first skill are one proposal, which a closed pull request refuses and a skill of that name forestalls.
func TestTemplateProposesAFirstSkill(t *testing.T) {
	world := newTemplateTestDelivery(t)
	proposal := templateEvalProposal{rule: &templateEvalRule{path: testTeachPath, text: testTeachSkill}, change: ProgramTemplateChangeAdd, text: testTeachSkill,
		paths: []string{testTeachPath, ".claude/skills/widgetkit/SKILL.md"}, words: "a skill for it helps: +50 points", report: "{\"verdict\": \"helps\"}"}
	first := world.proposeRules(t, []templateEvalProposal{proposal}, nil, nil)
	if first.Changes == nil || first.Changes.Pull != "1" || len(first.Changes.Findings) != 1 {
		t.Fatalf("the run records %+v with %+v", first, first.Changes)
	}
	held, _ := world.repository.read(t, first.Changes.Head)
	asked := world.host.asked[0].proposal
	if held[testTeachPath] != testTeachSkill || held[".claude/skills/widgetkit/SKILL.md"] != testTeachSkill || len(held) != len(world.files)+2 || len(asked.Files) != 2 ||
		!strings.Contains(asked.Body, "- add the skill `"+testTeachPath+"`") {
		t.Fatalf("the branch holds %q and says %s", held, asked.Body)
	}
	if second := world.proposeRules(t, []templateEvalProposal{proposal}, first.Changes, nil); len(world.host.asked) != 1 || second.Changes == nil || second.Changes.Head != first.Changes.Head {
		t.Fatalf("the open one is proposed again: %+v", second.Changes)
	}
	if closed := world.proposeRules(t, []templateEvalProposal{proposal}, nil, map[string]bool{first.Changes.Findings[0].changeKey(): true}); closed.Changes != nil {
		t.Fatalf("a closed one comes back: %+v", closed.Changes)
	}
	world.files[path.Join(skillFolderClaude, "kits", skillFileName)] = testTeachSkill
	world.base = world.repository.commit(t, world.files, world.base)
	if there := world.proposeRules(t, []templateEvalProposal{proposal}, nil, nil); there.Changes != nil {
		t.Fatalf("a second skill of the name is proposed: %+v", there.Changes)
	}
}

// What counts as using a library, what is its own, and what of it a drafting model reads.
func TestTemplateLibraryInARepository(t *testing.T) {
	files := map[string]string{"go.mod": "module acme.example/mono\n\nrequire github.com/acme/widgetkit/v2 v2.1.0\n", "internal/queue/queue.go": "package queue\n", "internal/queue/README.md": "The queue.\n",
		"internal/queue/queue_test.go": "package queue\n", "a/a.go": "import \"acme.example/mono/internal/queue\"\n", "b/b.go": "import kit \"github.com/acme/widgetkit/v2/open\"\n",
		"web/package.json": "{\"name\": \"@acme/web\", \"dependencies\": {\"requests\": \"1\"}}", "web/x.py": "import requests\n", "web/y.py": "# handles requests and answers\n", "scripts/release.sh": "#!/bin/sh\necho\n",
		"ci/go.sh": "set -e\nrelease --now\n", "docs/use.md": "import requests\n"}
	for _, c := range []struct {
		library string
		used    []string
		own     []string
	}{
		{library: "acme.example/mono/internal/queue", used: []string{"a/a.go"}, own: []string{"internal/queue/"}},
		{library: "github.com/acme/widgetkit/v2", used: []string{"b/b.go"}},
		{library: "requests", used: []string{"web/x.py"}},
		{library: "release", used: []string{"ci/go.sh"}, own: []string{"scripts/release.sh"}},
		{library: "@acme/web", own: []string{"web/"}},
		{library: "left-pad"},
	} {
		library, used := newTemplateLibrary(c.library, files), []string{}
		for _, file := range slices.Sorted(maps.Keys(files)) {
			if library.usedBy(file, files[file]) {
				used = append(used, file)
			}
		}
		if !slices.Equal(used, c.used) || !slices.Equal(library.own, c.own) || library.usedIn(files) != (len(c.used) != 0) {
			t.Errorf("%s is used by %q and owns %q", c.library, used, library.own)
		}
		if commit := (&templateHistoryCommit{files: []templateHistoryFile{{path: "z/z.go", before: files["a/a.go"], stood: true}}}); library.changed(commit) != slices.Contains(c.used, "a/a.go") {
			t.Errorf("%s: a change that drops its use counts otherwise", c.library)
		}
	}
	if source := newTemplateLibrary("acme.example/mono/internal/queue", files).source(files, 4096); source != "== internal/queue/README.md ==\nThe queue.\n\n== internal/queue/queue.go ==\npackage queue\n\n" {
		t.Errorf("the source reads %q", source)
	}
	if source := newTemplateLibrary("left-pad", files).source(files, 4096); source != "" {
		t.Errorf("a library that isn't here has the source %q", source)
	}
	if command := templateLibraryCommand("it's", 9); !strings.HasPrefix(command, "set -- 'it'\\''s' 9\n") {
		t.Errorf("the reader starts as %q", command[:40])
	}
	repository := newTemplateTestRepository()
	base, _ := templateEvalTestHistory(t, repository)
	history := repository.history()
	every, err := history.evalCount(t.Context(), base, DefaultProgramTemplateEvalSettings())
	history.only = func(commit *templateHistoryCommit) bool {
		return strings.HasPrefix(commit.message, "Read the second value")
	}
	one, oneErr := history.evalCount(t.Context(), base, DefaultProgramTemplateEvalSettings())
	if err != nil || oneErr != nil || one != 1 || every <= one {
		t.Errorf("%d and %d changes could be tasks: %v, %v", every, one, err, oneErr)
	}
}

// An agent that is told of skills reads their names before its task, and its harness's record says what it opened. A
// first skill is asked for with no rule to improve.
func TestProgramTemplateEvalTeachAgents(t *testing.T) {
	ctx, agents, _, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved,
		harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"fix"}`}), harnessTextCall("The error is handled."), harnessTextCall("```\n"+testTeachSkill+"```"))
	attempt, err := agents.WorkListed(ctx, templateEvalTestRoom(0), "Skills.\n- widgetkit: Work with it. ("+testTeachPath+")", "Handle the error")
	if err != nil || attempt.output != "The error is handled." {
		t.Fatalf("the attempt is %+v: %v", attempt, err)
	}
	transcript := &SkillTranscript{Form: SkillTranscriptHarness, Files: [][]byte{attempt.record}, SkillTexts: map[string]string{"widgetkit": testTeachSkill}}
	if file := transcript.read(attempt.record); file == nil || !file.whole || !file.ended || len(file.calls) != 1 || !file.calls[0].answered || transcript.Opening("widgetkit") != SkillNotOpened {
		t.Fatalf("the record reads %s", attempt.record)
	}
	if texts := templateAgentTexts(world.router.made()[0]); texts[len(texts)-1] != "Skills.\n- widgetkit: Work with it. ("+testTeachPath+")\n\nYour task:\nHandle the error" {
		t.Errorf("the agent reads %q last", texts[len(texts)-1])
	}
	draft, err := agents.Draft(ctx, &ProgramEvalDraftAsk{Model: harnessTestModel, Scope: programEvalScopeLibrary, Instructions: "Write one skill.", Evidence: "the runs"})
	if err != nil || draft.Text != testTeachSkill {
		t.Fatalf("the first skill is %+v: %v", draft, err)
	}
	made := world.router.made()
	if last := strings.Join(templateAgentTexts(made[len(made)-1]), "\n"); strings.Contains(last, "The rule:") || !strings.Contains(last, "Reply with the whole file alone.") {
		t.Errorf("the drafter reads %q", last)
	}
	for _, opening := range []struct {
		file string
		want SkillOpening
	}{{file: testTeachPath, want: SkillOpened}, {want: SkillNotOpened}} {
		transcript.Files = [][]byte{templateTeachTestRecord(t, opening.file, testTeachSkill)}
		if got := transcript.Opening("widgetkit"); got != opening.want {
			t.Errorf("a record of reading %q says %q", opening.file, got)
		}
	}
}
