//go:build !ios_extension && !sidecar_http && !js

// A practice task from its session's files to the repository's, what the person is shown of a practice, its pull request
// and the sessions in the Harness's own loop (DESIGN-COMPUTE §60.5).
package sidecar

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A task as a session leaves it, and the tree it is for.
func testPracticeLeft() (left, base map[string]string) {
	base = map[string]string{"go.mod": "module acme\n", "lamps/old.txt": "dark\n", "lamps/test_old.py": "old\n"}
	left = maps.Clone(base)
	maps.Copy(left, map[string]string{templatePracticeRequest: "Light lamp 1.\nIt is dark.\n", templatePracticeCheck: "#!/bin/bash\nset -e\ngrep -q lit lamps/1.txt\n",
		templatePracticeStart + "lamps/1.txt": "dark\n", templatePracticeStart + "lamps/test_one.py": "assert True\n", templatePracticeStart + "empty.txt": "", templatePracticeWrong + "lamps/1.txt": "dim\n"})
	return left, base
}

// A task keeps its request, its check and its files, and one that lacks any part of them is none.
func TestPracticeTaskIsRead(t *testing.T) {
	settings := DefaultProgramTemplateEvalSettings()
	left, base := testPracticeLeft()
	task, fault := newTemplatePracticeTask("lanterns", left, base, settings)
	if fault != "" || task.request != "Light lamp 1.\nIt is dark." || task.check != "#!/bin/bash\nset -e\ngrep -q lit lamps/1.txt" || len(task.files) != 3 || len(task.wrong) != 1 {
		t.Fatalf("the task is %+v: %s", task, fault)
	}
	for _, c := range []struct {
		name   string
		file   string
		text   string
		change func(settings *ProgramTemplateEvalSettings)
	}{
		{name: "no request", file: templatePracticeRequest, text: " \n"},
		{name: "no check", file: templatePracticeCheck},
		{name: "a check with an escape", file: templatePracticeCheck, text: "true \x1b[2J"},
		{name: "a long request", file: templatePracticeRequest, text: strings.Repeat("x", settings.TaskMaxCharCount+1)},
		{name: "nothing wrong to try", file: templatePracticeWrong + "lamps/1.txt", text: "dark\n"},
		{name: "a skill to start from", file: templatePracticeStart + ".agents/skills/lanterns/SKILL.md", text: "mine"},
		{name: "a rule to start from", file: templatePracticeStart + "web/AGENTS.md", text: "mine"},
		{name: "a task to start from", file: templatePracticeStart + templateOwnTasksPath + "/a.yaml", text: "task: a\ncheck: b\n"},
		{name: "git's own files", file: templatePracticeStart + ".git/config", text: "x"},
		{name: "a file that isn't text", file: templatePracticeStart + "lamps/2.txt", text: "\xff\x00"},
		{name: "a file in a file's place", file: templatePracticeStart + "go.mod/a.txt", text: "x"},
		{name: "a wrong file in a file's place", file: templatePracticeWrong + "lamps", text: "x"},
		{name: "another spelling", file: templatePracticeStart + "Go.mod", text: "x"},
		{name: "too many files", change: func(settings *ProgramTemplateEvalSettings) { settings.PracticeFileMaxCount = 2 }},
		{name: "too many bytes", change: func(settings *ProgramTemplateEvalSettings) { settings.PracticeTaskMaxByteCount = 40 }},
	} {
		left, base := testPracticeLeft()
		if c.file != "" {
			left[c.file] = c.text
		}
		limits := *settings
		if c.change != nil {
			c.change(&limits)
		}
		if task, fault := newTemplatePracticeTask("lanterns", left, base, &limits); task != nil || fault == "" {
			t.Errorf("%s is the task %+v", c.name, task)
		}
	}
}

// The check is its command and the tests it stands with: another one, a test that changed and one that is gone are moves,
// and so is a task's own file. What the work itself changes is none.
func TestPracticeCheckIsFrozen(t *testing.T) {
	left, base := testPracticeLeft()
	task, fault := newTemplatePracticeTask("lanterns", left, base, DefaultProgramTemplateEvalSettings())
	if fault != "" {
		t.Fatal(fault)
	}
	for _, c := range []struct {
		name   string
		change func(tree map[string]string)
		moved  bool
	}{
		{name: "nothing", change: func(map[string]string) {}},
		{name: "the work", change: func(tree map[string]string) { tree["lamps/1.txt"], tree["log.txt"] = "lit\n", "1\n" }},
		{name: "a test of the repository's", change: func(tree map[string]string) { tree["lamps/test_old.py"] = "new\n" }},
		{name: "its test", change: func(tree map[string]string) { tree["lamps/test_one.py"] = "pass\n" }, moved: true},
		{name: "its test gone", change: func(tree map[string]string) { delete(tree, "lamps/test_one.py") }, moved: true},
		{name: "a task", change: func(tree map[string]string) { tree[templateOwnTasksPath+"/x.yaml"] = "task: x\n" }, moved: true},
		{name: "a check", change: func(tree map[string]string) { tree[templatePracticeCheck] = "true\n" }, moved: true},
	} {
		tree := task.start(base)
		c.change(tree)
		if moved := task.moved(tree); moved != c.moved {
			t.Errorf("%s: %t", c.name, moved)
		}
	}
	other := *task
	other.check += " || true"
	if !other.moved(task.start(base)) {
		t.Error("another command is the same check")
	}
}

// A task's file reads back as what was tried, with `skill`, `files` and `solution` beside its request and check. A
// solution has what the work changed, a file it removed among it, and no test that stood before.
func TestPracticeTaskFile(t *testing.T) {
	settings := DefaultProgramTemplateEvalSettings()
	left, base := testPracticeLeft()
	task, fault := newTemplatePracticeTask("lanterns", left, base, settings)
	if fault != "" {
		t.Fatal(fault)
	}
	tree := task.start(base)
	tree["lamps/1.txt"], tree["notes.md"], tree["lamps/test_old.py"] = "lit: \"yes\"\n\ttwo  \n", "  # a\n---\n", "new\n"
	delete(tree, "lamps/old.txt")
	delete(tree, "empty.txt")
	task.solve(tree, base)
	if names := slices.Sorted(maps.Keys(task.solution)); !slices.Equal(names, []string{"empty.txt", "lamps/1.txt", "lamps/old.txt", "notes.md"}) || task.solution["lamps/old.txt"] != nil || task.solution["empty.txt"] != nil {
		t.Fatalf("the solution changes %q", names)
	}
	solved := templateSolved(task.start(base), task.solution)
	if tree["lamps/test_old.py"] = "old\n"; !maps.Equal(solved, tree) {
		t.Errorf("the solution leaves %q", solved)
	}
	name, text, fault := task.file(settings)
	if fault != "" || path.Dir(name) != templateOwnTasksPath || !strings.HasPrefix(path.Base(name), "lanterns-") || !strings.HasPrefix(text, "task: |") {
		t.Fatalf("the file %s is %q: %s", name, text, fault)
	}
	tasks, unread := templateOwnTasks(map[string]string{name: text})
	if len(tasks) != 1 || len(unread) != 0 || tasks[0].File != name || tasks[0].Skill != "lanterns" || tasks[0].sha256() != task.frozen || !maps.Equal(tasks[0].Files, task.files) || len(tasks[0].Solution) != 4 ||
		!tasks[0].countsFor("", "lanterns") || tasks[0].countsFor("", "verify") || tasks[0].countsFor("widgetkit", "") {
		t.Fatalf("the file reads %+v, unread %q", tasks, unread)
	}
	// a check that changed after it was frozen is in no file
	moved := *task
	moved.check = "true"
	if name, _, fault := moved.file(settings); name != "" || fault == "" {
		t.Errorf("a changed check became %s", name)
	}
	limits := *settings
	limits.PracticeTaskMaxLineCount = 5
	if name, _, fault := task.file(&limits); name != "" || fault == "" {
		t.Errorf("a file of too many lines became %s", name)
	}
	for name, text := range map[string]string{
		"a skill and a library":  "task: a\ncheck: b\nskill: lanterns\nlibrary: widgetkit\n",
		"a skill no folder has":  "task: a\ncheck: b\nskill: ../x\n",
		"a file elsewhere":       "task: a\ncheck: b\nfiles:\n  ../x: y\n",
		"a skill among files":    "task: a\ncheck: b\nfiles:\n  .claude/skills/a/SKILL.md: y\n",
		"a solution elsewhere":   "task: a\ncheck: b\nsolution:\n  /etc/x: y\n",
		"a line nobody knows":    "task: a\ncheck: b\nwrong: c\n",
		"a file under a file":    "task: a\ncheck: b\nfiles:\n  a: y\n  a/b: z\n",
		"a file that isn't text": "task: a\ncheck: b\nfiles:\n  a: \"\\0\"\n",
	} {
		if tasks, unread := templateOwnTasks(map[string]string{templateOwnTasksPath + "/x.yaml": text}); len(tasks) != 0 || len(unread) != 1 {
			t.Errorf("%s is the task %+v", name, tasks)
		}
	}
}

// The skill is the repository's first of its name, with the text files of its folder. What holds its text elsewhere is
// found, and another skill isn't.
func TestPracticeSkillOfARepository(t *testing.T) {
	files := map[string]string{testPracticePath: testPracticeSkill, ".agents/skills/lanterns/wicks.md": "Wicks are short.\n", ".agents/skills/lanterns/logo.png": "\x89PNG\x00",
		".claude/skills/renamed/SKILL.md": testPracticeSkill, ".agents/skills/verify/SKILL.md": "---\nname: verify\ndescription: Verify it.\n---\n\nVerify it.\n",
		"docs/all.md": "# Everything\n\n" + testPracticeSkill, "docs/wicks.txt": "Wicks are short.\n", "README.md": "Lamps.\n", ".agents/skills/bare/SKILL.md": "---\nname: bare\n---\n\nText.\n"}
	skill, reason := newTemplatePracticeSkill(files, "lanterns", 1<<16)
	if reason != "" || skill.path != testPracticePath || skill.text != testPracticeSkill || skill.description != "Light a lamp and log it, canary-described-4473." ||
		!maps.Equal(skill.files, map[string]string{"wicks.md": "Wicks are short.\n"}) || !slices.Equal(skill.left, []string{"logo.png"}) {
		t.Fatalf("the skill is %+v: %s", skill, reason)
	}
	if copies := skill.copies(files); !slices.Equal(copies, []string{".agents/skills/lanterns/SKILL.md", ".agents/skills/lanterns/wicks.md", ".claude/skills/renamed/SKILL.md", "docs/all.md", "docs/wicks.txt"}) {
		t.Errorf("its text is held by %q", copies)
	}
	for name, want := range map[string]string{"candles": templatePracticeNoSkill, "bare": templatePracticeUnfit, "": templatePracticeNoSkill} {
		if skill, reason := newTemplatePracticeSkill(files, name, 1<<16); skill != nil || reason != want {
			t.Errorf("%q is the skill %+v: %s", name, skill, reason)
		}
	}
	if skill, reason := newTemplatePracticeSkill(files, "lanterns", 10); skill != nil || reason != templatePracticeUnfit {
		t.Errorf("a skill past the limit is %+v: %s", skill, reason)
	}
	// a rewording that lost what names the skill gets it back
	if text := skill.reworded("Trim it first.\n"); text != "---\nname: lanterns\ndescription: Light a lamp and log it, canary-described-4473.\n---\n\nTrim it first.\n" {
		t.Errorf("the rewording reads %q", text)
	}
	if other := strings.Replace(testPracticeSkill, "Trim the wick", "Cut the wick", 1); skill.reworded(other) != other {
		t.Error("a rewording that is a skill was changed")
	}
	// no asking session reads the skill's own words
	if ask := skill.ask("", nil, 5, 12); strings.Contains(ask, testPracticeCanary) || strings.Contains(ask, "Wicks are short") || !strings.HasPrefix(ask, "Write one practice task, number 6 of 12.") || !strings.Contains(ask, "Start from way 2.") {
		t.Errorf("a session is asked %q", ask)
	}
}

// What a person is shown before a skill is practiced, with the model and its label, and who may choose it.
func TestPracticePreview(t *testing.T) {
	standing := &ProgramStanding{program: *DefaultProgramSettings()}
	files := map[string]string{"go.mod": "", testPracticePath: testPracticeSkill, templateOwnTasksPath + "/a.yaml": "task: Light it.\ncheck: make lit\nskill: lanterns\n",
		templateOwnTasksPath + "/any.yaml": "task: Fix the build.\ncheck: make\n", templateOwnTasksPath + "/kit.yaml": "task: Open a kit.\ncheck: make\nlibrary: widgetkit\n", templateOwnTasksPath + "/bad.yaml": "task: No check.\n"}
	offer := ProgramTemplatePracticeOffer{Skill: "lanterns", MinedCount: 3, RunNanoUsd: 100_000_000, TaskNanoUsd: 600_000_000}
	snapshot := &ProgramTemplateRepository{Files: files, PracticeOffer: func(string, string) (ProgramTemplatePracticeOffer, error) { return offer, nil }}
	practice, err := standing.previewPractice(snapshot, "lanterns", "scripted", 5_000_000_000)
	// four are missing, and three more are drafted
	if err != nil || practice.Reason != "" || practice.Path != testPracticePath || practice.Mined != 3 || practice.Own != 2 || practice.Needed != 9 || practice.Drafts != 7 || practice.Sessions != 21 ||
		practice.DraftNanoUsd != 4_200_000_000 || practice.MeasuredOn != 9 || practice.Runs != 81 || practice.RunNanoUsd != 8_100_000_000 || practice.AsksOverNanoUsd != 5_000_000_000 ||
		!slices.Equal(practice.UnreadTasks, []string{templateOwnTasksPath + "/bad.yaml"}) {
		t.Fatalf("five tasks: %+v, %v", practice, err)
	}
	preview := &ProgramTemplatePreview{Practice: practice, Drafts: &ProgramTemplateDraftQuote{Model: "scripted", Label: "A1", ExtraNanoUsd: 600_000_000}}
	lines := preview.ReviewLines()
	for i, want := range []string{"Practices the skill lanterns: scripted (A1) reads the repository and drafts tasks for it, for up to $0.60 a task.", "Tasks to judge " + testPracticePath + ": 3 from merged pull requests, 2 of your own. It needs 9",
		templateOwnTasksPath + "/bad.yaml isn't a task", "Drafts 7 tasks in at most 21 sessions, for up to $4.20", "The tasks go to .ur/evals/tasks in a pull request. One counts once you merge it.",
		"Then it measures the skill on 9 tasks or more, about $8.10 for 81 runs", "It asks you once before a run spends more than $5.00."} {
		if len(lines) <= i || !strings.HasPrefix(lines[i], want) {
			t.Errorf("line %d of %q isn't %q", i, lines, want)
		}
	}
	offer.MinedCount = 60
	if practice, err := standing.previewPractice(snapshot, "lanterns", "scripted", 1<<62); err != nil || practice.Drafts != 0 || practice.DraftNanoUsd != 0 || practice.MeasuredOn != 42 || practice.AsksOverNanoUsd != 0 ||
		!strings.Contains(strings.Join(practice.lines(), "\n"), "No task is drafted") {
		t.Errorf("enough tasks: %+v, %v", practice, err)
	}
	if practice, err := standing.previewPractice(snapshot, "candles", "scripted", 1); err != nil || practice.Reason != templatePracticeNoSkill || practice.Drafts != 0 || len(practice.lines()) != 1 {
		t.Errorf("no such skill: %+v, %v", practice, err)
	}
	if practice, err := standing.previewPractice(snapshot, "", "scripted", 1); err != nil || practice != nil {
		t.Errorf("no practice: %+v, %v", practice, err)
	}
	offer.Skill = "verify"
	if practice, err := standing.previewPractice(snapshot, "lanterns", "scripted", 1); err == nil {
		t.Errorf("another skill's figures: %+v", practice)
	}
	for _, c := range []struct {
		template, skill, library, model string
		want                            bool
	}{{template: "evals", want: true}, {template: "evals", skill: "lanterns", model: "scripted", want: true}, {template: "evals", skill: "lanterns"}, {template: "guardrails", skill: "lanterns", model: "scripted"},
		{template: "evals", skill: "lanterns", library: "widgetkit", model: "scripted"}, {template: "evals", skill: "Lanterns!", model: "scripted"}, {template: "evals", skill: strings.Repeat("a", 65), model: "scripted"}} {
		if got := templatePracticeChoiceFits(c.template, c.skill, c.library, c.model); got != c.want {
			t.Errorf("%+v: %t", c, got)
		}
	}
	// what one task costs is what is signed, so a merged one changes nothing the person approved
	standing.models, standing.actions = testPracticeModels{}, *DefaultProgramActionSettings()
	offer.Skill, snapshot.DraftQuote = "lanterns", func(model string) (ProgramTemplateDraftQuote, error) {
		return ProgramTemplateDraftQuote{Model: model, Label: string(ComputeLabelA1), ExtraNanoUsd: 1}, nil
	}
	for range 2 {
		quote, err := standing.quoteDrafts(snapshot, "evals", "engy-glm", "", "lanterns")
		if err != nil || quote.ExtraNanoUsd != 600_000_000 {
			t.Fatalf("the quote is %+v: %v", quote, err)
		}
		files[templateOwnTasksPath+"/b.yaml"], offer.MinedCount = "task: Light two.\ncheck: make lit\nskill: lanterns\n", 9
	}
}

// Every model has one label.
type testPracticeModels struct{}

func (testPracticeModels) StandingModel(string) (*ProgramStandingModel, error) {
	return &ProgramStandingModel{Label: ComputeLabelA1}, nil
}

// The tasks are one pull request that the person merges or closes: a file for each, however long they are together, and
// words that say what a merge means.
func TestTemplateProposesPracticeTasks(t *testing.T) {
	world := newTemplateTestDelivery(t)
	proposals := []templateEvalProposal{}
	for i := range 12 {
		text := fmt.Sprintf("task: Light lamp %d.\ncheck: grep -q lit lamps/%d.txt\nskill: lanterns\n%s", i, i, strings.Repeat("# line\n", 60))
		file := fmt.Sprintf("%s/lanterns-%08x.yaml", templateOwnTasksPath, i)
		proposals = append(proposals, templateEvalProposal{rule: &templateEvalRule{path: file, text: text}, change: ProgramTemplateChangePractice, text: text, paths: []string{file}, words: fmt.Sprintf("Light lamp %d.", i)})
	}
	settings := DefaultProgramSettings()
	propose := func(proposals []templateEvalProposal, prior *ProgramTemplateRunDelivery) *ProgramTemplateRunResult {
		t.Helper()
		delivery := world.run()
		delivery.words.name, delivery.words.changes, delivery.prefix, delivery.prior = "Eval suite", true, "ur/evals/", prior.clone()
		delivery.forPractice(settings.templateEval())
		outcome := &ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Practice: &ProgramTemplatePracticeRun{Skill: "lanterns", Model: "drafter", AtMillis: 1, Asked: 12}}
		if err := delivery.measured(t.Context(), &templateDeliverTestWorkspace{repository: world.repository}, proposals, world.files, settings, outcome); err != nil {
			t.Fatal(err)
		}
		if err := (&ProgramScheduledStart{changes: delivery, result: outcome}).finishTemplate(t.Context()); err != nil {
			t.Fatal(err)
		}
		raw, err := outcome.encode(settings)
		if err != nil {
			t.Fatal(err)
		}
		recorded := programTemplateRunResult(raw, settings)
		if recorded == nil {
			t.Fatalf("no record holds %s", raw)
		}
		return recorded
	}
	first := propose(proposals, nil)
	if first.Changes == nil || first.Changes.Pull != "1" || first.Changes.Title != "Eval suite: 12 practice tasks" || len(first.Changes.Findings) != 12 || first.Practice.Asked != 12 {
		t.Fatalf("the run records %+v with %+v", first, first.Changes)
	}
	held, _ := world.repository.read(t, first.Changes.Head)
	body := world.host.asked[0].proposal.Body
	if len(held) != len(world.files)+12 || held[proposals[3].rule.path] != proposals[3].text || !strings.Contains(body, "- add the practice task `"+proposals[3].rule.path+"`: `Light lamp 3.`") ||
		!strings.Contains(body, "A task counts once you merge it") || strings.Contains(body, "## Report") || strings.Contains(body, "whole reports") {
		t.Fatalf("the branch holds %d files and says %s", len(held), body)
	}
	// the files it would add are what the next run waits for, until the person says no
	waiting := &templateDelivery{prior: first.Changes}
	if files := waiting.practiceTasks(); len(files) != 12 || files[3] != proposals[3].rule.path {
		t.Errorf("it waits for %q", files)
	}
	declined := first.Changes.clone()
	declined.Pull, declined.PullHead, declined.Reason = "", "", ProgramTemplateDeliveryDeclined
	if files := (&templateDelivery{prior: declined}).practiceTasks(); len(files) != 0 {
		t.Errorf("after a no it waits for %q", files)
	}
	if second := propose(nil, first.Changes); second.Changes == nil || second.Changes.Head != first.Changes.Head || len(world.host.asked) != 1 {
		t.Fatalf("a run with nothing new records %+v", second.Changes)
	}
	// a file that is there by now is the person's
	world.files[proposals[0].rule.path] = "task: Mine.\ncheck: true\n"
	world.base = world.repository.commit(t, world.files, world.base)
	if there := propose(proposals[:1], nil); there.Changes != nil {
		t.Fatalf("a file of the person's is written over: %+v", there.Changes)
	}
}

// A drafting is kept from run to run beside the reports, and a record no runner writes is none.
func TestPracticeRunIsKept(t *testing.T) {
	settings := DefaultProgramSettings()
	whole := &ProgramTemplatePracticeRun{Skill: "lanterns", Model: "drafter", AtMillis: 7, Asked: 12, Tasks: []ProgramTemplatePracticeTask{{File: templateOwnTasksPath + "/lanterns-1.yaml", CheckSha256: ProgramSha256{1}}}}
	read := func(run *ProgramTemplatePracticeRun) *ProgramTemplateRunResult {
		t.Helper()
		raw, err := (&ProgramTemplateRunResult{State: ProgramTemplateRunPassed, Words: "w", Practice: run}).encode(settings)
		if err != nil {
			t.Fatal(err)
		}
		return programTemplateRunResult(raw, settings)
	}
	if result := read(whole); result == nil || result.Practice.Asked != 12 || !slices.Equal(result.Practice.Tasks, whole.Tasks) {
		t.Fatalf("the record reads %+v", result)
	}
	for name, change := range map[string]func(*ProgramTemplatePracticeRun){
		"no skill":         func(run *ProgramTemplatePracticeRun) { run.Skill = "" },
		"another alphabet": func(run *ProgramTemplatePracticeRun) { run.Skill = "Lanterns" },
		"no model":         func(run *ProgramTemplatePracticeRun) { run.Model = "" },
		"no time":          func(run *ProgramTemplatePracticeRun) { run.AtMillis = 0 },
		"none asked for":   func(run *ProgramTemplatePracticeRun) { run.Asked = 0 },
		"too many earlier": func(run *ProgramTemplatePracticeRun) { run.Earlier = 2 },
		"a file elsewhere": func(run *ProgramTemplatePracticeRun) { run.Tasks[0].File = "AGENTS.md" },
		"no digest":        func(run *ProgramTemplatePracticeRun) { run.Tasks[0].CheckSha256 = ProgramSha256{} },
	} {
		run := whole.clone()
		change(run)
		if result := read(run); result != nil {
			t.Errorf("%s is the record %+v", name, result.Practice)
		}
	}
	if len(whole.Tasks) != 1 || whole.Tasks[0].CheckSha256 != (ProgramSha256{1}) {
		t.Errorf("a copy shares its list: %+v", whole)
	}
}

// A session runs on the model the approval names for drafts and on no other, with bash alone in its room, and reads its
// role and its prompt. Sessions that start together share the run's one first agent.
func TestPracticeSessions(t *testing.T) {
	ctx, agents, container, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved, harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"fix"}`}), harnessTextCall("Done."))
	testStandInsOnly(t)
	attempt, err := agents.Session(ctx, templateEvalTestRoom(0), harnessTestModel, templatePracticeAskRole, "Write one practice task.")
	if err != nil || attempt.output != "Done." || len(container.entered) != 1 || container.entered[0][0] != "unshare" || !slices.Contains(container.entered[0], "--net") {
		t.Fatalf("the attempt is %+v in %q: %v", attempt, container.entered, err)
	}
	made := world.router.made()
	for _, request := range made {
		if request.Model != harnessTestModel || len(request.Tools) != 1 || request.Tools[0].Name != harnessToolBash {
			t.Errorf("a session calls %s with %d tools", request.Model, len(request.Tools))
		}
	}
	read := templateAgentTexts(made[0])
	if read[len(read)-1] != "Write one practice task." || !strings.Contains(strings.Join(read, "\n"), templatePracticeAskRole) || strings.Contains(strings.Join(read, "\n"), "The template's own words.") {
		t.Errorf("the session reads %q", read)
	}
	if agents.Spent() != 1000 {
		t.Errorf("the session was charged %d", agents.Spent())
	}
	if _, err := agents.Session(ctx, templateEvalTestRoom(1), "another-model", templatePracticeAskRole, "Write one practice task."); err == nil || len(world.router.made()) != len(made) {
		t.Errorf("a model the approval doesn't name was called: %v", err)
	}
	if _, _, _, _, err := agents.SessionRoom(ctx, "another-model"); err == nil {
		t.Error("a model the approval doesn't name has a budget")
	}
	if _, _, _, _, err := agents.SessionRoom(ctx, harnessTestModel); err != nil {
		t.Error(err)
	}

	ctx, agents, _, _, _ = newTemplateEvalAgentTest(t, ApprovalStatusApproved)
	writers := make([]*harnessAgent, 8)
	var opens sync.WaitGroup
	for i := range writers {
		opens.Go(func() {
			if err := agents.open(ctx); err != nil {
				t.Error(err)
			}
			writers[i] = agents.writer
		})
	}
	opens.Wait()
	if len(slices.Compact(writers)) != 1 || writers[0] == nil {
		t.Error("sessions that start together have several first agents")
	}
}
