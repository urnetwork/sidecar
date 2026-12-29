//go:build !ios_extension && !sidecar_http

// "Practice this skill" as a scheduled run of the eval suite (DESIGN-COMPUTE §60.5, §41.19). It stands in the place of the
// rules' measurement:
//
//	due      the skill is measured where its folder, the model, sidecar's version or the settings changed, and monthly.
//	         While drafted tasks wait for the person, or were left unmerged less than a month ago, nothing runs
//	tasks    merged changes, proven as every task is, and the person's own from .ur/evals/tasks. A drafted task among them
//	         counts with the check it was tried with, which still refuses nothing done and accepts its solution
//	draft    where they are too few to judge a skill: program_template_practice.go's sessions, each in a room of its own,
//	         and its gates. The month's budget is looked at first, and a total past the run's asks once, kind 21
//	propose  a pull request with the tasks that passed every gate. Nothing is measured before one is merged
//	measure  the suite's plan, with the skill's folder laid where a harness looks for it (program_template_eval_teach.go).
//	         Its price is asked for by itself
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// What practicing asks of the run's agents beside what teaching does.
type templatePracticeAgents interface {
	templateTeachAgents
	// One session of the drafting model in a room, told role and then prompt.
	Session(ctx context.Context, room *programTemplateRoom, model, role, prompt string) (*templateEvalAttempt, error)
	// Room for calls of the drafting model.
	SessionRoom(ctx context.Context, model string) (month, run, call uint64, bound bool, err error)
}

var _ templatePracticeAgents = (*programTemplateEvalAgents)(nil)

// One drafting: its sessions run at the same time, each in a room of its own, and its checks one after the other once
// the sessions beside them have stopped.
type templatePracticeWork struct {
	*templateTeachWork
	agents templatePracticeAgents
	skill  *templatePracticeSkill
	base   *templateTeachBase
	// The base commit's files that hold the skill's text, wherever they are.
	copies []string
	// What the tasks there are for the skill ask for.
	taken []string
}

// Has step work on each of tasks, as many at the same time as the settings allow, each with a room's number of its own.
func (self *templatePracticeWork) each(ctx context.Context, tasks []*templatePracticeTask, step func(ctx context.Context, task *templatePracticeTask, slot int) error) error {
	batch := self.Batch()
	for first := 0; first < len(tasks); first += batch {
		if err := templateEvalBatch(ctx, first, min(first+batch, len(tasks)), func(ctx context.Context, at int) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return step(ctx, tasks[at], at-first)
		}); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Has one session of the drafting model work in a new room on tree, with the skill in it or without a trace of it, and
// answers what it left, nil for files that no repository's checks take. The room is gone by then.
func (self *templatePracticeWork) session(ctx context.Context, slot int, with bool, tree map[string]string, role, prompt string) (map[string]string, error) {
	rooms, plan, commit := self.evaluation.rooms, self.plan.eval, self.evaluation.base
	room, err := rooms.EvalRoom(ctx, NewId(), slot, commit, self.evaluation.env)
	if err != nil {
		return nil, err
	}
	text := ""
	if with {
		text = self.skill.text
	}
	placement := plan.placement(text)
	if err := self.lay(ctx, room, self.base, placement); err != nil {
		return nil, err
	}
	scripts, err := self.evaluation.change(ctx, room, tree, self.evaluation.files)
	if err == nil && scripts != "" {
		_, err = self.ask(ctx, room, scripts)
	}
	if err != nil {
		return nil, err
	}
	if !with {
		for _, file := range self.copies {
			if err := rooms.EvalWrite(ctx, room, file, "", false); err != nil {
				return nil, err
			}
		}
	}
	reach, err := self.reach(ctx, room, self.base, placement)
	if err != nil {
		return nil, err
	}
	if err := reach.check(placement, plan.arms[1:]); err != nil {
		return nil, err
	}
	if _, err := self.agents.Session(ctx, room, self.evaluation.drafts.Model, role, prompt); err != nil {
		return nil, err
	}
	left, err := rooms.EvalLeft(ctx, room)
	var refusal *programTemplateRefusal
	if err != nil && ctx.Err() == nil && (errors.Is(err, ErrProgramInvalid) || errors.As(err, &refusal) && !refusal.passing) {
		return nil, nil
	}
	return left, cmp.Or(err, ctx.Err())
}

// Asks for count tasks, tries them and answers those that passed every gate, with a line for each that fell.
func (self *templatePracticeWork) draft(ctx context.Context, count int) ([]*templatePracticeTask, []string, error) {
	files, limits := self.evaluation.files, self.evaluation.settings.templateEval()
	tasks := []*templatePracticeTask{}
	for range count {
		tasks = append(tasks, &templatePracticeTask{})
	}
	standing := func() []*templatePracticeTask {
		return slices.DeleteFunc(slices.Clone(tasks), func(task *templatePracticeTask) bool { return task.dropped != "" })
	}
	// ask, and freeze what comes
	others := self.base.list(self.plan.eval.placement(""))
	if err := self.each(ctx, tasks, func(ctx context.Context, task *templatePracticeTask, slot int) error {
		left, err := self.session(ctx, slot, false, files, templatePracticeAskRole, self.skill.ask(others, self.taken, slices.Index(tasks, task), count))
		if err != nil {
			return err
		}
		written, fault := newTemplatePracticeTask(self.skill.name, left, files, limits)
		if fault != "" {
			task.dropped = fault
			return nil
		}
		*task = *written
		return nil
	}); err != nil {
		return nil, nil, err
	}
	// the gates that need no solution
	requests := map[string]bool{}
	for _, task := range standing() {
		if requests[task.request] {
			task.dropped = "another one asks for the same"
			continue
		}
		requests[task.request] = true
		start := task.start(files)
		for _, gate := range []struct {
			tree  map[string]string
			words string
		}{{tree: start, words: "its check passes with nothing done"}, {tree: templateOverlay(start, task.wrong), words: "its check passes a wrong result"}} {
			passes, err := self.passes(ctx, task.evalTask(self.evaluation.base), gate.tree, files)
			if err != nil {
				return nil, nil, err
			}
			if passes {
				task.dropped = gate.words
				break
			}
		}
	}
	// solve, twice at most, and the gate that a solution passes
	list := self.base.list(self.plan.eval.placement(self.skill.text))
	for try := range 2 {
		open := slices.DeleteFunc(standing(), func(task *templatePracticeTask) bool { return task.solution != nil })
		if err := self.each(ctx, open, func(ctx context.Context, task *templatePracticeTask, slot int) error {
			tree := task.left
			if tree == nil {
				tree = task.start(files)
			}
			left, err := self.session(ctx, slot, true, tree, templatePracticeSolveRole, self.skill.solveRequest(list, task.request, try != 0))
			task.left = left
			return err
		}); err != nil {
			return nil, nil, err
		}
		for _, task := range open {
			if err := self.solved(ctx, task, try != 0); err != nil {
				return nil, nil, err
			}
		}
	}
	dropped := []string{}
	for i, task := range tasks {
		if task.dropped != "" {
			dropped = append(dropped, fmt.Sprintf("drafted task %d of %d was dropped: %s", i+1, count, task.dropped))
		}
	}
	return standing(), dropped, ctx.Err()
}

// Takes what a solving session left as the task's solution where the check passes it. A failure of the last try drops the
// task, and so does a check that is another one now.
func (self *templatePracticeWork) solved(ctx context.Context, task *templatePracticeTask, last bool) error {
	files, limits := self.evaluation.files, self.evaluation.settings.templateEval()
	if task.left == nil || !templateGuestPaths(task.left) {
		task.dropped = "its solution left files that no check can take"
		return nil
	}
	if task.moved(task.left) {
		task.dropped = "its check was changed while it was solved"
		return nil
	}
	left := self.graded(task.left, files)
	task.solve(left, files)
	passes := false
	if len(task.solution) != 0 && len(task.solution) <= limits.PracticeFileMaxCount {
		// what stands in the file is what is tried
		var err error
		if passes, err = self.passes(ctx, task.evalTask(self.evaluation.base), templateSolved(task.start(files), task.solution), files); err != nil {
			return err
		}
	}
	if passes {
		return nil
	}
	task.solution, task.left = nil, left
	if last {
		task.dropped = "its solution failed the check twice"
	}
	return nil
}

// The rooms of a skill's runs, in both of its arms, on the base commits of tasks.
func (self *templateEvaluation) teachWork(ctx context.Context, rule *templateEvalRule, plan *templateTeachPlan, agents templateTeachAgents, tasks []ProgramEvalTask) (*templateTeachWork, error) {
	work := &templateTeachWork{templateEvalWork: &templateEvalWork{evaluation: self, rule: rule, rooms: map[Id]*programTemplateRoom{}, attempts: map[Id]*templateEvalAttempt{}, left: map[Id]*templateEvalLeft{}},
		plan: plan, agents: agents, bases: map[string]*templateTeachBase{}, tasks: map[Id]*templateEvalTask{}, placements: map[Id]*templateEvalPlacement{}, practiced: map[string][]templateTeachRun{}}
	for _, task := range tasks {
		if work.bases[task.BaseCommit] != nil {
			continue
		}
		files, err := self.EvalTree(ctx, task.BaseCommit)
		if err != nil {
			return nil, err
		}
		work.bases[task.BaseCommit] = newTemplateTeachBase(files, plan.eval.preview.Skill, plan.eval.form)
	}
	return work, nil
}

// The plan's part that says what the skill is, for its runs and for the rooms of its drafting.
func (self *templatePracticeSkill) plan(settings *ProgramSettings) *templateEvalPlan {
	return &templateEvalPlan{preview: ProgramTemplateEvalPreview{Path: self.path, Skill: self.name, RarelyOpenedBelow: settings.EvalRarelyOpenedBelow},
		arms: []string{"", self.text}, files: self.files, form: SkillTranscriptHarness, taskMaxCount: settings.templateEval().TaskMaxCount}
}

// Whether the skill's last report no longer speaks for it.
func (self *templateEvaluation) practiceDue(skill *templatePracticeSkill, now time.Time) bool {
	at := slices.IndexFunc(self.reports, func(report ProgramTemplateEvalRef) bool { return report.Rule == skill.path })
	if at < 0 || self.reports[at].Settings != self.cell.Settings || self.reports[at].Runs != self.cell.Runs {
		return true
	}
	last := &self.reports[at]
	preview := ProgramTemplateEvalPreview{Path: skill.path, RuleSha256: sha256.Sum256([]byte(skill.text)), FolderSha256: templateFolderSha256(skill.files), Model: self.cell.Model, CliVersion: self.cell.CliVersion}
	return preview.due(ProgramTemplateEvalPreview{Path: skill.path, RuleSha256: last.RuleSha256, FolderSha256: last.FolderSha256, Model: last.Model, CliVersion: last.CliVersion}, time.UnixMilli(last.AtMillis), now)
}

// Why no task is drafted or measured now, "" where one may be: the last drafting's tasks still wait for the person, or
// it was less than a month ago and none of them was merged.
func (self *templateEvaluation) practiceWaits(now time.Time) string {
	waiting := slices.DeleteFunc(slices.Clone(self.waiting), func(file string) bool {
		_, merged := self.files[file]
		return merged
	})
	if len(waiting) != 0 {
		return fmt.Sprintf("%d practice tasks for %s wait for you to merge them; nothing ran", len(waiting), self.skill)
	}
	last := self.practiced
	if last == nil || last.Skill != self.skill || !now.Before(time.UnixMilli(last.AtMillis).AddDate(0, 1, 0)) {
		return ""
	}
	newest := last.Tasks[last.Earlier:]
	if slices.ContainsFunc(newest, func(task ProgramTemplatePracticeTask) bool {
		_, merged := self.files[task.File]
		return merged
	}) {
		return ""
	}
	if len(newest) == 0 {
		return fmt.Sprintf("no practice task for %s passed less than a month ago; nothing ran", self.skill)
	}
	return fmt.Sprintf("the practice tasks for %s from less than a month ago weren't merged; nothing ran", self.skill)
}

// Whether the schedule's month holds the drafting of count tasks, after the one request for a total past the run's
// budget. The words say why it waits.
func (self *templateEvaluation) affordPractice(ctx context.Context, agents templatePracticeAgents, count int) (string, error) {
	month, run, call, bound, err := agents.SessionRoom(ctx, self.drafts.Model)
	if err != nil || !bound {
		return "", cmp.Or(err, ctx.Err())
	}
	each := self.drafts.ExtraNanoUsd
	if math.MaxInt64/uint64(count) < each {
		return "", ErrProgramStandingNotCovered
	}
	cost := each * uint64(count)
	// a call holds its worst case while it runs
	total := cost + call*uint64(max(self.settings.templateEval().ParallelCount, 1))
	if month < total {
		return fmt.Sprintf("%d practice tasks for %s cost up to %s and wait: this month's budget has %s left", count, self.skill, templateEvalDollars(cost), templateEvalDollars(month)), nil
	}
	if total <= run {
		return "", ctx.Err()
	}
	return "", self.agents.Raise(ctx, total, fmt.Sprintf("Practice %s: draft %d tasks with %s (%s) in at most %d sessions, for up to %s. They wait in a pull request, and no run is measured before you merge them.",
		self.skill, count, self.drafts.Model, self.drafts.Label, templatePracticeSessionCount*count, templateEvalDollars(cost)))
}

// See the file header. The result's reports and its practice are what the schedule's record holds from here on.
func (self *templateEvaluation) practice(ctx context.Context) (*ProgramTemplateRunResult, []templateEvalProposal, error) {
	outcome := &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet, Practice: self.practiced.clone()}
	say := func(words string) { outcome.Words = self.name + ": " + words }
	note := func(lines ...string) {
		for _, line := range lines {
			outcome.Notes = append(outcome.Notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteUnmeasured, Text: line})
		}
	}
	agents, ok := self.agents.(templatePracticeAgents)
	if !ok || self.drafts == nil || self.history == nil {
		return outcome, nil, ErrProgramStandingNotCovered
	}
	skill, reason := newTemplatePracticeSkill(self.files, self.skill, self.settings.EvalDraftByteCount)
	switch reason {
	case templatePracticeNoSkill:
		say("the repository has no skill " + self.skill + "; nothing ran")
		return outcome, nil, nil
	case templatePracticeUnfit:
		say("the skill " + self.skill + " has no description, no text or too much of it; nothing ran")
		return outcome, nil, nil
	}
	for file := range self.files {
		if strings.HasPrefix(file, templatePracticeFolder+"/") {
			say("the repository has files in " + templatePracticeFolder + ", where a session leaves its task; nothing ran")
			return outcome, nil, nil
		}
	}
	rule := &templateEvalRule{path: skill.path, text: skill.text}
	outcome.Reports = slices.DeleteFunc(slices.Clone(self.reports), func(report ProgramTemplateEvalRef) bool { return report.Rule != rule.name() })
	now := self.clock.Now()
	if !self.practiceDue(skill, now) {
		say("neither the skill " + self.skill + " nor the model or version changed since its last report; nothing ran")
		return outcome, nil, nil
	}
	if waits := self.practiceWaits(now); waits != "" {
		say(waits)
		return outcome, nil, nil
	}
	if err := self.run.verify(ctx); err != nil {
		return outcome, nil, err
	}
	for _, file := range skill.left {
		note(templateDeliveryLine(file, 200) + " isn't text, so the runs of " + self.skill + " go without it")
	}
	mined, _, err := self.history.evalTasks(ctx, self.base, nil, self, self.settings.templateEval())
	if err != nil {
		return outcome, nil, err
	}
	own, left, err := self.ownTasks(ctx)
	note(left...)
	if err != nil {
		return outcome, nil, err
	}
	tasks := slices.Concat(mined, own)
	if count := self.settings.practiceDrafts(len(tasks)); count != 0 {
		return self.draftPractice(ctx, outcome, agents, skill, count, now)
	}
	return self.measurePractice(ctx, outcome, agents, rule, skill, tasks, now)
}

// Why an evaluation that asked for money ended without running, "" for an error that isn't about that.
func templateBudgetWords(err error, undone string) string {
	switch {
	case errors.Is(err, ErrHarnessApprovalRefused):
		return "you didn't raise its budget; " + undone
	case errors.Is(err, ErrProgramSchedulePausedTimeout):
		return "it waited for you to raise its budget; " + undone
	}
	return ""
}

// Drafts count tasks and proposes those that pass every gate.
func (self *templateEvaluation) draftPractice(ctx context.Context, outcome *ProgramTemplateRunResult, agents templatePracticeAgents, skill *templatePracticeSkill, count int, now time.Time) (*ProgramTemplateRunResult, []templateEvalProposal, error) {
	say := func(words string) { outcome.Words = self.name + ": " + words }
	const undone = "no task was drafted"
	waits, err := self.affordPractice(ctx, agents, count)
	if words := templateBudgetWords(err, undone); words != "" {
		say(words)
		if errors.Is(err, ErrHarnessApprovalRefused) {
			err = nil
		}
		return outcome, nil, err
	}
	if err != nil {
		return outcome, nil, err
	}
	if waits != "" {
		say(undone + ": " + waits)
		return outcome, nil, nil
	}
	if _, _, err := self.run.meter(ctx); err != nil {
		return outcome, nil, err
	}
	// the suites fetch what this commit needs into the home that every room gets a copy of
	if _, err := self.EvalSuites(ctx, templateEvalModes{commit: self.base}, self.files); err != nil {
		return outcome, nil, err
	}
	rooms, err := self.teachWork(ctx, &templateEvalRule{path: skill.path, text: skill.text}, &templateTeachPlan{eval: skill.plan(self.settings)}, agents, []ProgramEvalTask{{BaseCommit: self.base}})
	if err != nil {
		return outcome, nil, err
	}
	work := &templatePracticeWork{templateTeachWork: rooms, agents: agents, skill: skill, base: rooms.bases[self.base], copies: skill.copies(self.files)}
	there, _ := templateOwnTasks(self.files)
	for i := range there {
		if there[i].countsFor("", self.skill) {
			work.taken = append(work.taken, there[i].Task)
		}
	}
	drafted, dropped, err := work.draft(ctx, count)
	outcome.NanoUsd = self.agents.Spent()
	if err != nil {
		return outcome, nil, err
	}
	run := &ProgramTemplatePracticeRun{Skill: self.skill, Model: self.drafts.Model, AtMillis: now.UnixMilli(), Asked: count}
	if last := self.practiced; last != nil {
		run.Tasks = slices.DeleteFunc(slices.Clone(last.Tasks), func(task ProgramTemplatePracticeTask) bool {
			_, stands := self.files[task.File]
			return !stands
		})
		run.Earlier = len(run.Tasks)
	}
	proposals := []templateEvalProposal{}
	for _, task := range drafted {
		file, text, fault := task.file(self.settings.templateEval())
		if fault == "" && self.holdsSecret(text) {
			fault = "it holds one of this device's secrets"
		}
		if _, stands := self.files[file]; fault == "" && stands {
			fault = "the repository has it already"
		}
		if fault != "" {
			dropped = append(dropped, "a drafted task was dropped: "+fault)
			continue
		}
		run.Tasks = append(run.Tasks, ProgramTemplatePracticeTask{File: file, CheckSha256: task.frozen})
		proposals = append(proposals, templateEvalProposal{rule: &templateEvalRule{path: file, text: text}, change: ProgramTemplateChangePractice, text: text, paths: []string{file},
			words: strings.Join(strings.Fields(task.request), " ")})
	}
	for _, line := range dropped {
		outcome.Notes = append(outcome.Notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteUnmeasured, Text: line})
	}
	outcome.Practice, outcome.State = run, ProgramTemplateRunPassed
	say(fmt.Sprintf("%s: %d of %d drafted practice tasks passed every gate and wait for you to merge them; nothing was measured", self.skill, len(proposals), count))
	if len(proposals) == 0 {
		outcome.State = ProgramTemplateRunQuiet
		say(fmt.Sprintf("%s: none of %d drafted practice tasks passed every gate; nothing was measured", self.skill, count))
	}
	return outcome, proposals, nil
}

// Whether text holds a secret of this device, which no pull request may take to a host.
func (self *templateEvaluation) holdsSecret(text string) bool {
	if self.secrets == nil {
		return false
	}
	secrets, err := self.secrets()
	return err != nil || SafetySecretHolds(text, secrets)
}

// Measures the skill with and without it on tasks, as the suite does, and what its report says to do.
func (self *templateEvaluation) measurePractice(ctx context.Context, outcome *ProgramTemplateRunResult, agents templatePracticeAgents, rule *templateEvalRule, skill *templatePracticeSkill, tasks []*templateEvalTask, now time.Time) (*ProgramTemplateRunResult, []templateEvalProposal, error) {
	say := func(words string) { outcome.Words = self.name + ": " + words }
	rewordings := templateEvalRules(self.files, self.settings).rewordings
	examples, plain := []templateEvalExample{}, []ProgramEvalTask{}
	for _, task := range tasks {
		self.tasks[task.task.Name] = task
		examples = append(examples, templateEvalExample{task: task.task, merged: true, failedBefore: true, passedAfter: true, manual: task.manual})
		plain = append(plain, task.task)
	}
	// the drafting model has no part in it
	measuring := *self
	measuring.drafts = nil
	due, waits, err := measuring.afford(ctx, []templateEvalRule{*rule}, plain, rewordings)
	switch words := templateBudgetWords(err, "nothing was measured"); {
	case errors.Is(err, ErrHarnessApprovalRefused):
		say(words)
		return outcome, nil, nil
	case err != nil:
		if words != "" {
			say(words)
		}
		return outcome, nil, err
	case len(due) == 0:
		say("nothing was measured: " + waits[0])
		return outcome, nil, nil
	}
	if _, _, err := self.run.meter(ctx); err != nil {
		return outcome, nil, err
	}
	plan := skill.plan(self.settings)
	plan.rates, plan.worker = self.rates, self.price
	for range rewordings {
		text, err := self.agents.Reword(ctx, rule.name(), skill.text, plan.arms[2:])
		if err != nil {
			return outcome, nil, err
		}
		plan.arms = append(plan.arms, skill.reworded(text))
	}
	if err := plan.prepare(self.cell, examples, self.pilot(rule), self.settings.EvalMargin, self.perRun); err != nil {
		return outcome, nil, err
	}
	work, err := self.teachWork(ctx, rule, &templateTeachPlan{eval: plan}, agents, plan.tasks)
	if err != nil {
		return outcome, nil, err
	}
	// the one request for the whole comparison came before
	report, err := plan.evaluate(ctx, work, math.MaxUint64, nil)
	outcome.NanoUsd = self.agents.Spent()
	if err != nil {
		return outcome, nil, err
	}
	stored := &templateEvalStored{Format: templateEvalStoredFormat, Rule: rule.name(), Preview: plan.preview, Tasks: plan.tasks, Arms: plan.arms, Files: plan.files, Form: plan.form, Report: report}
	ref, err := self.keep(ctx, rule, stored, now)
	if err != nil {
		return outcome, nil, err
	}
	outcome.Reports, outcome.State = []ProgramTemplateEvalRef{*ref}, ProgramTemplateRunPassed
	say(self.skill + " " + ref.Words)
	if report.Verdict != templateVerdictHurts && report.Verdict != templateVerdictCosts {
		return outcome, nil, nil
	}
	return outcome, []templateEvalProposal{{rule: rule, change: ProgramTemplateChangeRemove, words: ref.Words, report: report.public(rule.name())}}, nil
}

// A rewording of the skill that is one still: where its front matter no longer names and describes the skill, the
// original's stands above the new text.
func (self *templatePracticeSkill) reworded(text string) string {
	if skillFault(text, self.name, math.MaxInt, math.MaxInt) == "" {
		return text
	}
	head := strings.TrimSuffix(strings.ReplaceAll(self.text, "\r\n", "\n"), skillTextBody(self.text))
	return strings.TrimRight(head, "\n") + "\n\n" + strings.TrimLeft(skillTextBody(text), "\n")
}

// How many tasks said nothing of the skill: those that every run passed without it, and those that none passed with it.
func (self *ProgramTemplateEvalReport) countUntold() {
	self.TooEasy, self.TooHard = 0, 0
	if self.Preview.Skill == "" || len(self.Arms) < 2 {
		return
	}
	for i, mean := range self.Arms[0].TaskMeans {
		if mean == 1 {
			self.TooEasy++
		}
		if !slices.ContainsFunc(self.Arms[1:], func(arm ProgramTemplateEvalArm) bool { return 0 < arm.TaskMeans[i] }) {
			self.TooHard++
		}
	}
}

// The report on a skill in the words a person reads, with the tasks that said nothing of it.
func (self *ProgramTemplateEvalReport) skillWords() string {
	words := self.Words()
	if self.TooEasy != 0 {
		words += fmt.Sprintf("; every run passed %d of the %d tasks without it", self.TooEasy, len(self.Tasks))
	}
	if self.TooHard != 0 {
		words += fmt.Sprintf("; no run passed %d of the %d tasks with it", self.TooHard, len(self.Tasks))
	}
	return words
}

// The files that the program's open pull request would add as practice tasks. One the person declined waits no more.
func (self *templateDelivery) practiceTasks() []string {
	if self == nil || self.prior == nil || self.prior.Pull == "" && self.prior.Reason == ProgramTemplateDeliveryDeclined {
		return nil
	}
	files := []string{}
	for _, finding := range self.prior.Findings {
		if file, _, ok := strings.Cut(finding.Place, " "); ok && finding.Change == ProgramTemplateChangePractice {
			files = append(files, file)
		}
	}
	return files
}

// The device's secrets as the delivery reads them, nil for no delivery.
func (self *templateDelivery) holds() func() (SafetySecretMatcher, error) {
	if self == nil {
		return nil
	}
	return self.secrets
}

// Makes room for a pull request of practice tasks, whose files are longer than a fix's.
func (self *templateDelivery) forPractice(settings *ProgramTemplateEvalSettings) {
	if self == nil {
		return
	}
	limits := *self.settings
	limits.LineMaxCount = max(limits.LineMaxCount, limits.FindingMaxCount*settings.PracticeTaskMaxLineCount)
	self.settings = &limits
}

// Takes one practice task over the branch's tree, unless the repository has a file there by now.
func (self *templateChangesList) practiced(proposal *templateEvalProposal, finding ProgramTemplateDeliveredFinding) bool {
	file := proposal.rule.path
	if _, stands := self.files[file]; stands || !templateOwnTaskFile(file) {
		return false
	}
	self.files[file] = proposal.text
	self.findings = append(self.findings, finding)
	return true
}
