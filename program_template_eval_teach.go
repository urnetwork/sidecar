//go:build !ios_extension && !sidecar_http

// "Teach your agents this library" as a scheduled run of the eval suite (DESIGN-COMPUTE §54.6, §41.19). It stands in the
// place of the rules' measurement until the skill is merged; from then on the program measures that skill, as it does any
// other of a repository, and nothing else:
//
//	due      a library is written for once, and again only a month later where its source, the model or the version changed
//	tasks    merged changes that use the library, each proven as every task is, and the person's own from .ur/evals/tasks,
//	         whose check must fail before any work. With fewer than nine to measure on nothing runs and nothing is spent
//	price    every run and the drafting model's two tries, asked for once where the run's budget doesn't hold it
//	place    the skill's folder, laid where a harness looks for it. The agent is told its name, its description and its
//	         path, as of the repository's other skills, and decides itself whether to read it. The person's checks and any
//	         other copy of the skill are taken out of every arm's room, and the room is read back before an agent starts
//	record   what the agent's harness said of its tools tells whether it opened the skill
//	propose  a pull request that adds the skill where it helps. It waits for the person's tap
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// What teaching asks of the run's agents beside the rules' measurement.
type templateTeachAgents interface {
	// One agent's work on one task in a room, told of the skills there in the words of list, "" for none. Its attempt
	// holds the record of its tools.
	WorkListed(ctx context.Context, room *programTemplateRoom, list, task string) (*templateEvalAttempt, error)
}

var _ templateTeachAgents = (*programTemplateEvalAgents)(nil)

// What an agent is told of a repository's skills before their list, in the way of the harnesses that read .agents/skills.
const templateSkillsLead = "This repository's skills, each a file that covers one kind of work. Where a description fits your task, read its file first."

// What a room without the arm's own files holds, from the task's base commit.
type templateTeachBase struct {
	// The person's tasks, and every copy of the skill that the commit has. They come out of every arm's room.
	hidden []string
	// The other files in the skills' folders, and those skills as an agent is told of them, by name.
	texts  map[string]string
	listed map[string]string
}

// The folder of skills a file is in, with the skill's own folder there, "" for any other file.
func templateSkillFolderOf(file string) (folder, skill string) {
	for _, folder := range skillFolders {
		if rest, ok := strings.CutPrefix(file, folder+"/"); ok {
			if skill, _, deeper := strings.Cut(rest, "/"); deeper {
				return folder, skill
			}
			return folder, ""
		}
	}
	return "", ""
}

// One skill as an agent is told of it.
func templateSkillLine(file, name, text string) string {
	front, _, _ := skillFrontMatter(text)
	description, _ := front["description"].(string)
	return "- " + templateDeliveryLine(name, templateSkillCharCount) + ": " + templateDeliveryLine(strings.Join(strings.Fields(description), " "), 1024) + " (" + file + ")"
}

// Reads what of a commit's files the arms' rooms are told of or go without.
func newTemplateTeachBase(files map[string]string, skill string, form SkillTranscriptForm) *templateTeachBase {
	base := &templateTeachBase{texts: map[string]string{}, listed: map[string]string{}}
	for _, file := range slices.Sorted(maps.Keys(files)) {
		folder, name := templateSkillFolderOf(file)
		switch {
		case strings.HasPrefix(file, templateOwnTasksPath+"/"):
			base.hidden = append(base.hidden, file)
			continue
		case folder == "":
			continue
		}
		own := path.Join(folder, name, skillFileName)
		declared, err := importDeclaredSkill([]byte(files[own]))
		if name == skill || err == nil && declared == skill {
			base.hidden = append(base.hidden, file)
			continue
		}
		base.texts[file] = files[file]
		if file == own && err == nil && folder == skillFolderOf(form) {
			base.listed[declared] = templateSkillLine(file, declared, files[file])
		}
	}
	return base
}

// The skills of a room with the arm's own among them, in their names' order, so its place says nothing. "" for none.
func (self *templateTeachBase) list(placement *templateEvalPlacement) string {
	listed := maps.Clone(self.listed)
	if text, ok := placement.Files[skillFileName]; ok {
		listed[placement.Skill] = templateSkillLine(path.Join(skillFolderOf(placement.Form), placement.Skill, skillFileName), placement.Skill, text)
	}
	if len(listed) == 0 {
		return ""
	}
	lines := []string{templateSkillsLead}
	for _, name := range slices.Sorted(maps.Keys(listed)) {
		lines = append(lines, listed[name])
	}
	return strings.Join(lines, "\n")
}

// One finished run of a practice task, for the drafting model.
type templateTeachRun struct {
	snapshot ProgramEvalSnapshot
	attempt  *templateEvalAttempt
	passed   bool
}

// The runs of a library's plan: templateEvalWork's rooms, with a skill's folder in the place of a rule's file.
type templateTeachWork struct {
	*templateEvalWork
	plan   *templateTeachPlan
	agents templateTeachAgents
	bases  map[string]*templateTeachBase
	// The rooms open together answer one command at a time.
	commandLock sync.Mutex
	// Under templateEvalWork's stateLock.
	tasks      map[Id]*templateEvalTask
	placements map[Id]*templateEvalPlacement
	// The practice tasks' runs in the order they were graded.
	practiced map[string][]templateTeachRun
}

var _ templateEvalBatchWorker = (*templateTeachWork)(nil)

// Opens a room for one run, and keeps whose task it is: several of the person's own have one base commit.
func (self *templateTeachWork) Admit(ctx context.Context, task ProgramEvalTask) (ProgramEvalSnapshot, error) {
	snapshot, err := self.templateEvalWork.Admit(ctx, task)
	if err != nil {
		return snapshot, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tasks[snapshot.Guest] = self.evaluation.tasks[task.Name]
	return snapshot, nil
}

// Takes the checks and every other copy out of the room, lays the arm's skill where the harness looks for one, and
// answers what the room then has.
func (self *templateTeachWork) Place(ctx context.Context, snapshot ProgramEvalSnapshot, placement *templateEvalPlacement) (*templateEvalReach, error) {
	room, task := func() (*programTemplateRoom, *templateEvalTask) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.placements[snapshot.Guest] = placement
		return self.rooms[snapshot.Guest], self.tasks[snapshot.Guest]
	}()
	base := self.bases[snapshot.BaseCommit]
	if room == nil || base == nil || task == nil || placement.Skill == "" || placement.Skill != self.plan.eval.preview.Skill {
		return nil, ErrProgramEvalEvidence
	}
	if err := self.lay(ctx, room, base, placement); err != nil {
		return nil, err
	}
	scripts, err := self.evaluation.change(ctx, room, task.files, nil)
	if err == nil && scripts != "" {
		_, err = self.ask(ctx, room, scripts)
	}
	if err != nil {
		return nil, err
	}
	return self.reach(ctx, room, base, placement)
}

// Takes the person's tasks and every copy of the skill out of the room, and lays the arm's.
func (self *templateTeachWork) lay(ctx context.Context, room *programTemplateRoom, base *templateTeachBase, placement *templateEvalPlacement) error {
	for _, file := range base.hidden {
		if err := self.evaluation.rooms.EvalWrite(ctx, room, file, "", false); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(placement.Files)) {
		file := path.Join(skillFolderOf(placement.Form), placement.Skill, name)
		if err := self.evaluation.rooms.EvalWrite(ctx, room, file, placement.Files[name], true); err != nil {
			return err
		}
	}
	return nil
}

// Lists the files an agent could find a skill in, each with its digest, from the checkout and the home, and then those of
// the person's tasks, of which there may be none.
func templateSkillsFound() string {
	folders := strings.Join(skillFolders, " ")
	return `for at in . "$HOME"; do (cd "$at" && find ` + folders + ` -type f -exec sha256sum {} + 2>/dev/null); done; find ` + templateOwnTasksPath + ` -type f 2>/dev/null; true`
}

// One command in an open room, among those of the rooms open beside it.
func (self *templateTeachWork) ask(ctx context.Context, room *programTemplateRoom, command string) (string, error) {
	self.commandLock.Lock()
	defer self.commandLock.Unlock()
	output, exit, timedOut, err := self.evaluation.rooms.EvalCommand(ctx, room, command)
	if err == nil && (exit != 0 || timedOut) {
		err = ErrProgramEvalEvidence
	}
	return output, err
}

// The skills a room has, read back from it. One that differs from what was laid there, or that this commit doesn't have,
// comes with its own text.
func (self *templateTeachWork) reach(ctx context.Context, room *programTemplateRoom, base *templateTeachBase, placement *templateEvalPlacement) (*templateEvalReach, error) {
	output, err := self.ask(ctx, room, templateSkillsFound())
	if err != nil {
		return nil, err
	}
	known := map[string]string{}
	for _, texts := range []map[string]string{base.texts, placement.Files} {
		for _, text := range texts {
			digest := sha256.Sum256([]byte(text))
			known[hex.EncodeToString(digest[:])] = text
		}
	}
	// a room is a commit's tree without its history
	reach := &templateEvalReach{HistoryRemoved: true}
	at := map[string]int{}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimRight(output, "\n"), "\n") {
		if line == "" {
			continue
		}
		digest, file, _ := strings.Cut(line, " ")
		file = strings.TrimLeft(file, " *")
		folder, skill := templateSkillFolderOf(file)
		if len(digest) != 2*sha256.Size || folder == "" || seen[file] {
			// one of the person's tasks, or a second copy in the home
			return nil, ErrProgramEvalEvidence
		}
		seen[file] = true
		text, ok := known[digest]
		if !ok {
			if text, err = self.ask(ctx, room, "cat -- "+importShellQuote(file)+" 2>/dev/null || cat -- \"$HOME\"/"+importShellQuote(file)); err != nil {
				return nil, err
			}
		}
		key := path.Join(folder, skill)
		if _, ok := at[key]; !ok {
			at[key] = len(reach.Folders)
			reach.Folders = append(reach.Folders, templateSkillFolder{Name: skill, Files: map[string]string{}})
		}
		reach.Folders[at[key]].Files[strings.TrimPrefix(file, key+"/")] = text
	}
	return reach, nil
}

// Whether a skill is written from this task's runs.
func (self *templateTeachWork) practices(task string) bool {
	return slices.ContainsFunc(self.plan.source, func(source ProgramEvalTask) bool { return source.Name == task })
}

// Has an agent work that knows of the room's skills, and takes what it left out of its room, which goes.
func (self *templateTeachWork) Work(ctx context.Context, snapshot ProgramEvalSnapshot, task string) error {
	room, placement := func() (*programTemplateRoom, *templateEvalPlacement) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		room, placement := self.rooms[snapshot.Guest], self.placements[snapshot.Guest]
		delete(self.rooms, snapshot.Guest)
		delete(self.placements, snapshot.Guest)
		return room, placement
	}()
	if room == nil || placement == nil {
		return ErrProgramEvalEvidence
	}
	attempt, err := self.agents.WorkListed(ctx, room, self.bases[snapshot.BaseCommit].list(placement), self.evaluation.tasks[task].text)
	if err != nil {
		return err
	}
	left, err := self.evaluation.rooms.EvalLeft(ctx, room)
	var refusal *programTemplateRefusal
	unread := errors.Is(err, ErrProgramInvalid) || errors.As(err, &refusal) && !refusal.passing
	if err != nil && (!unread || ctx.Err() != nil) {
		return err
	}
	if !self.practices(task) {
		// the drafting model reads the practice runs alone
		attempt.trajectory, attempt.output = "", ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.attempts[snapshot.Guest] = attempt
	if !unread {
		self.left[snapshot.Guest] = &templateEvalLeft{tree: left}
	}
	return nil
}

// See templateEvalWorker. A run whose harness was cut off has none.
func (self *templateTeachWork) Transcript(ctx context.Context, snapshot ProgramEvalSnapshot) (*SkillTranscript, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	attempt := self.attempts[snapshot.Guest]
	if attempt == nil || len(attempt.record) == 0 {
		return nil, ctx.Err()
	}
	record := attempt.record
	attempt.record = nil
	return &SkillTranscript{Form: SkillTranscriptHarness, Files: [][]byte{record}}, ctx.Err()
}

// The tree as it is graded: what the arm laid or hid is as the base commit has it, whatever the agent did there.
func (self *templateTeachWork) graded(tree, base map[string]string) map[string]string {
	skill := self.plan.eval.preview.Skill
	arms := func(file string) bool {
		_, name := templateSkillFolderOf(file)
		return name == skill || strings.HasPrefix(file, templateOwnTasksPath+"/")
	}
	graded := maps.Clone(tree)
	maps.DeleteFunc(graded, func(file, _ string) bool { return arms(file) })
	for _, file := range newTemplateTeachBase(base, skill, self.plan.eval.form).hidden {
		graded[file] = base[file]
	}
	return graded
}

// Grades what the agent left, once every agent of its batch has stopped.
func (self *templateTeachWork) Grade(ctx context.Context, snapshot ProgramEvalSnapshot) (PickerCounts, error) {
	attempt, left, task := self.attempts[snapshot.Guest], self.left[snapshot.Guest], self.tasks[snapshot.Guest]
	delete(self.left, snapshot.Guest)
	delete(self.tasks, snapshot.Guest)
	if attempt == nil || task == nil {
		return PickerCounts{}, ErrProgramEvalEvidence
	}
	practices := self.practices(task.task.Name)
	if practices && attempt.private {
		// a schedule has nobody to take a private run across to another model (§7.8), and the runs to come are no less so
		return PickerCounts{}, &templateRunStop{text: "its runs are private, so no model can write a skill from them; it stopped at the first", err: ErrProgramScheduledStopped}
	}
	counts := PickerCounts{Worker: attempt.usage, ElapsedMs: max(attempt.elapsed.Milliseconds(), 1)}
	// a nil tree is one with more or other files than a repository's checks take
	if left != nil {
		base, err := self.evaluation.EvalTree(ctx, snapshot.BaseCommit)
		if err != nil {
			return PickerCounts{}, err
		}
		// where nothing changed, the task's tests or its check fail as they did
		if tree := self.graded(left.tree, base); !maps.Equal(tree, templateOverlay(base, task.files)) {
			if counts.Passed, err = self.passes(ctx, task, tree, base); err != nil {
				return PickerCounts{}, err
			}
		}
	}
	if counts.Passed {
		counts.Useful = PickerUseful{Tokens: attempt.usage.Tokens, Calls: attempt.calls, ActiveMs: attempt.usage.ActiveMs}
	}
	if practices {
		self.practiced[task.task.Name] = append(self.practiced[task.task.Name], templateTeachRun{snapshot: snapshot, attempt: attempt, passed: counts.Passed})
	}
	return counts, ctx.Err()
}

// Whether a tree does a task: by the merged change's tests, or by the person's own check.
func (self *templateTeachWork) passes(ctx context.Context, task *templateEvalTask, tree, base map[string]string) (bool, error) {
	if task.check == "" {
		return task.grade(ctx, self.evaluation, tree)
	}
	if !templateGuestPaths(tree) {
		return false, nil
	}
	return self.evaluation.checked(ctx, task, tree, base)
}

// Runs a person's own check over tree in a room of its own, which no agent had. The tests that stood before the work, the
// base commit's and those the task starts from, stand as they were, so nobody passes by changing one.
func (self *templateEvaluation) checked(ctx context.Context, task *templateEvalTask, tree, base map[string]string) (bool, error) {
	tests := templateOverlay(base, task.files)
	maps.DeleteFunc(tests, func(file, _ string) bool { return !templateTestFile(file) })
	result, err := self.alone(ctx, task.task.BaseCommit, func(room *programTemplateRoom) error {
		scripts, err := self.change(ctx, room, templateOverlay(tree, tests), base)
		if err == nil && scripts != "" {
			_, _, _, err = self.rooms.EvalCommand(ctx, room, scripts)
		}
		return err
	}, task.check)
	return err == nil && result.ExitCode == 0 && !result.TimedOut, err
}

// Turns a room's files from base into tree, and answers the command that keeps the scripts among them ones that run, ""
// where there is none.
func (self *templateEvaluation) change(ctx context.Context, room *programTemplateRoom, tree, base map[string]string) (string, error) {
	scripts := []string{}
	for _, file := range slices.Sorted(maps.Keys(tree)) {
		if before, stood := base[file]; stood && before == tree[file] {
			continue
		}
		if err := self.rooms.EvalWrite(ctx, room, file, tree[file], true); err != nil {
			return "", err
		}
		if strings.HasPrefix(tree[file], "#!") {
			scripts = append(scripts, importShellQuote("./"+file))
		}
	}
	for _, file := range slices.Sorted(maps.Keys(base)) {
		if _, stands := tree[file]; stands {
			continue
		}
		if err := self.rooms.EvalWrite(ctx, room, file, "", false); err != nil {
			return "", err
		}
	}
	if len(scripts) == 0 {
		return "", nil
	}
	return "chmod +x " + strings.Join(scripts, " "), nil
}

// Runs one command in a room of its own on a commit, once lay has put there what it needs, and ends the room. No other
// room is open then.
func (self *templateEvaluation) alone(ctx context.Context, commit string, lay func(room *programTemplateRoom) error, command string) (*ProgramEvalCommand, error) {
	guest := NewId()
	room, err := self.rooms.EvalRoom(ctx, guest, 0, commit, self.env)
	if err != nil {
		return nil, err
	}
	if lay != nil {
		if err := lay(room); err != nil {
			return nil, err
		}
	}
	output, exit, timedOut, err := self.rooms.EvalCommand(ctx, room, command)
	if err != nil {
		return nil, err
	}
	var refusal *programTemplateRefusal
	if _, err := self.rooms.EvalLeft(ctx, room); ctx.Err() != nil || err != nil && !errors.Is(err, ErrProgramInvalid) && (!errors.As(err, &refusal) || refusal.passing) {
		return nil, cmp.Or(err, ctx.Err())
	}
	snapshot := ProgramEvalSnapshot{Guest: guest, BaseCommit: commit, DependenciesReady: true, RemoteRemoved: true, LaterHistoryRemoved: true, Egress: "none", Tainted: true}
	return &ProgramEvalCommand{Snapshot: snapshot, ExitCode: exit, TimedOut: timedOut, Output: output}, nil
}

// Runs one of the draft's commands on a practice task's base commit. What it prints may go back to the drafting model, so
// the person's checks aren't there either.
func (self *templateTeachWork) command(ctx context.Context, task ProgramEvalTask, command string) (*ProgramEvalCommand, error) {
	base := self.bases[task.BaseCommit]
	if base == nil {
		return nil, ErrProgramEvalEvidence
	}
	return self.evaluation.alone(ctx, task.BaseCommit, func(room *programTemplateRoom) error {
		for _, file := range base.hidden {
			if err := self.evaluation.rooms.EvalWrite(ctx, room, file, "", false); err != nil {
				return err
			}
		}
		return nil
	}, command)
}

// One practice run as the drafting model may read it.
func (self *templateTeachWork) practice(ctx context.Context, task ProgramEvalTask, repeat int) (*ProgramEvalTrajectory, error) {
	runs := self.practiced[task.Name]
	if repeat < 0 || len(runs) <= repeat {
		return nil, ErrProgramEvalEvidence
	}
	run := runs[repeat]
	// the runs share what one request to the drafting model may hold
	share := max(self.evaluation.settings.EvalDraftByteCount/max(len(self.plan.source)*self.plan.eval.preview.Runs, 1), 1)
	return &ProgramEvalTrajectory{Run: run.attempt.run, Snapshot: run.snapshot, Private: run.attempt.private, Passed: run.passed, LimitHit: run.attempt.limitHit, Read: func(context.Context) (string, string, error) {
		return templateEvalExcerpt(run.attempt.trajectory, share), templateEvalExcerpt(run.attempt.output, share), nil
	}}, ctx.Err()
}

// The library's source for the drafting model, "" for one the enclave has nothing of. The repository's own copy comes
// first; the suites have fetched what is installed.
func (self *templateEvaluation) librarySource(ctx context.Context, library *templateLibrary) (string, error) {
	limit := self.settings.EvalDraftByteCount
	source := library.source(self.files, limit)
	if source == "" {
		result, err := self.alone(ctx, self.base, nil, templateLibraryCommand(library.name, limit))
		if err != nil {
			return "", err
		}
		if !result.TimedOut {
			source = result.Output
		}
	}
	if strings.TrimSpace(source) == "" {
		return "", nil
	}
	return templateEvalExcerpt(source, limit), nil
}

// The person's own tasks for the library that is taught or the skill that is practiced, each with a check that fails
// before any work and passes its solution, and what is wrong with the others.
func (self *templateEvaluation) ownTasks(ctx context.Context) ([]*templateEvalTask, []string, error) {
	written, unread := templateOwnTasks(self.files)
	left := []string{}
	for _, file := range unread {
		left = append(left, templateDeliveryLine(file, 200)+": not a task, which needs task and check")
	}
	tasks := []*templateEvalTask{}
	seen := map[string]bool{}
	for i := range written {
		own := &written[i]
		if !own.countsFor(self.library, self.skill) {
			continue
		}
		name := templateDeliveryLine(own.Name, 100) + " (your own)"
		if self.practiced.changed(own.File, own) {
			left = append(left, name+": its check isn't the one it was tried with, so it doesn't count; without its skill line it counts as a task of your own")
			continue
		}
		if seen[name] {
			left = append(left, name+": two of your tasks have this name, so one counts")
			continue
		}
		seen[name] = true
		text := []rune(own.Task)
		tasks = append(tasks, &templateEvalTask{task: ProgramEvalTask{Name: name, Module: path.Join(templateOwnTasksPath, own.Name), BaseCommit: self.base},
			text: string(text[:min(len(text), self.settings.templateEval().TaskMaxCharCount)]), commit: self.base, check: own.Check, files: own.Files, solution: own.Solution, manual: true})
	}
	if len(tasks) == 0 {
		return nil, left, nil
	}
	// the suites fetch what this commit needs into the home that every room gets a copy of
	if _, err := self.EvalSuites(ctx, templateEvalModes{commit: self.base}, self.files); err != nil {
		return nil, left, err
	}
	proven := []*templateEvalTask{}
	for _, task := range tasks {
		start := templateOverlay(self.files, task.files)
		if !templateGuestPaths(start) {
			left = append(left, task.task.Name+": its files can't stand beside the repository's")
			continue
		}
		passes, err := self.checked(ctx, task, start, self.files)
		if err != nil {
			return nil, left, err
		}
		if passes {
			left = append(left, task.task.Name+": its check passes before any work, so it can't show a skill's help")
			continue
		}
		if len(task.solution) != 0 {
			solved := templateSolved(start, task.solution)
			if passes = templateGuestPaths(solved); passes {
				if passes, err = self.checked(ctx, task, solved, self.files); err != nil {
					return nil, left, err
				}
			}
			if !passes {
				left = append(left, task.task.Name+": its check refuses its own solution")
				continue
			}
		}
		proven = append(proven, task)
	}
	return proven, left, nil
}

// The last report on the library's skill at file, nil for none. One from after its merge counts: a skill that was taken
// out again isn't written anew the next day.
func (self *templateEvaluation) taught(file string) *ProgramTemplateEvalRef {
	at := slices.IndexFunc(self.reports, func(report ProgramTemplateEvalRef) bool { return report.Library == self.library || report.Rule == file })
	if at < 0 {
		return nil
	}
	return &self.reports[at]
}

// Whether the schedule's month holds the plan, after the one request for a total past the run's budget. The words say why
// it waits.
func (self *templateEvaluation) affordTeach(ctx context.Context, plan *templateTeachPlan) (string, error) {
	month, run, call, bound := self.agents.Room()
	if !bound {
		return "", ctx.Err()
	}
	preview := &plan.eval.preview
	// a call holds its worst case while it runs
	total := preview.PriceNanoUsd + call*uint64(max(self.settings.templateEval().ParallelCount, 1))
	if month < total {
		return fmt.Sprintf("a skill for %s costs about %s and waits: this month's budget has %s left", self.library, templateEvalDollars(preview.PriceNanoUsd), templateEvalDollars(month)), nil
	}
	if total <= run {
		return "", ctx.Err()
	}
	return "", self.agents.Raise(ctx, total, fmt.Sprintf("Teach %s: %d runs in all, about %s. %s of it is one skill and a second try of it, by %s. It is written from %d tasks and measured on the other %d. Smallest detectable effect: %d points.",
		self.library, preview.TotalRuns, templateEvalDollars(preview.PriceNanoUsd), templateEvalDollars(self.drafts.ExtraNanoUsd), plan.model, len(plan.source), len(plan.eval.tasks), min(preview.MinimumPoints, 100)))
}

// See the file header. The result's reports are what the schedule's record holds from here on.
func (self *templateEvaluation) teach(ctx context.Context, paths []string) (*ProgramTemplateRunResult, []templateEvalProposal, error) {
	outcome := &ProgramTemplateRunResult{State: ProgramTemplateRunQuiet}
	last, now := self.taught(paths[0]), self.clock.Now()
	if last != nil {
		outcome.Reports = []ProgramTemplateEvalRef{*last}
	}
	say := func(words string) { outcome.Words = self.name + ": " + words }
	note := func(lines []string) {
		for _, line := range lines {
			outcome.Notes = append(outcome.Notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteUnmeasured, Text: line})
		}
	}
	agents, ok := self.agents.(templateTeachAgents)
	if !ok || self.drafts == nil || self.history == nil {
		return outcome, nil, ErrProgramStandingNotCovered
	}
	var then time.Time
	var previous ProgramTemplateEvalPreview
	if last != nil {
		then = time.UnixMilli(last.AtMillis)
		previous = ProgramTemplateEvalPreview{Library: self.library, LibrarySha256: last.LibrarySha256, Model: last.Model, CliVersion: last.CliVersion}
		if now.Before(then.AddDate(0, 1, 0)) {
			say(self.library + " was tried less than a month ago; nothing ran")
			return outcome, nil, nil
		}
	}
	if err := self.run.verify(ctx); err != nil {
		return outcome, nil, err
	}
	library := newTemplateLibrary(self.library, self.files)
	history := *self.history
	history.only = library.changed
	mined, _, err := history.evalTasks(ctx, self.base, nil, self, self.settings.templateEval())
	if err != nil {
		return outcome, nil, err
	}
	own, left, err := self.ownTasks(ctx)
	note(left)
	if err != nil {
		return outcome, nil, err
	}
	examples := []templateEvalExample{}
	for _, task := range slices.Concat(mined, own) {
		self.tasks[task.task.Name] = task
		examples = append(examples, templateEvalExample{task: task.task, merged: true, failedBefore: true, passedAfter: true, manual: task.manual, uses: true})
	}
	few := func() {
		_, measured := templateTeachSplit(len(examples))
		say(fmt.Sprintf("only %d tasks that use %s are left to measure on, and it needs %d; no agent ran and nothing was spent", measured, self.library, self.settings.EvalTeachTaskCount))
	}
	if _, measured := templateTeachSplit(len(examples)); measured < self.settings.EvalTeachTaskCount {
		few()
		return outcome, nil, nil
	}
	source, err := self.librarySource(ctx, library)
	if err != nil {
		return outcome, nil, err
	}
	if source == "" {
		say(templateLibraryUnread(self.library))
		return outcome, nil, nil
	}
	rule := &templateEvalRule{path: paths[0]}
	plan, err := newTemplateTeachPlan(&templateTeachArgs{Library: self.library, LibrarySha256: sha256.Sum256([]byte(source)), Model: self.drafts.Model, DraftNanoUsd: self.drafts.ExtraNanoUsd,
		Paths: paths, Form: SkillTranscriptHarness, Cell: self.cell, Examples: examples, Pilot: self.pilot(rule), RunNanoUsd: self.perRun, Rates: self.rates, Worker: self.price}, self.settings)
	if errors.Is(err, errTemplateTeachFew) {
		few()
		return outcome, nil, nil
	}
	if err != nil {
		return outcome, nil, err
	}
	if !plan.eval.preview.teachDue(previous, then, now) {
		say("neither " + self.library + " nor the model or version changed since its last report; no agent ran")
		return outcome, nil, nil
	}
	waits, err := self.affordTeach(ctx, plan)
	switch {
	case errors.Is(err, ErrHarnessApprovalRefused):
		say("you didn't raise its budget; nothing was measured")
		return outcome, nil, nil
	case errors.Is(err, ErrProgramSchedulePausedTimeout):
		say("it waited for you to raise its budget; nothing was measured")
		return outcome, nil, err
	case err != nil:
		return outcome, nil, err
	case waits != "":
		say("nothing was measured: " + waits)
		return outcome, nil, nil
	}
	if _, _, err := self.run.meter(ctx); err != nil {
		return outcome, nil, err
	}
	work, err := self.teachWork(ctx, rule, plan, agents, slices.Concat(plan.source, plan.eval.tasks))
	if err != nil {
		return outcome, nil, err
	}
	// the one request for the whole evaluation came before
	report, result, err := plan.teach(ctx, work, &ProgramEvalDraftSources{AsWritten: work.practice, Draft: self.agents.Draft, Check: work.command,
		Library: func(ctx context.Context) (string, error) { return source, ctx.Err() }}, math.MaxUint64, nil)
	outcome.NanoUsd = self.agents.Spent()
	if err != nil {
		return outcome, nil, err
	}
	stored := &templateEvalStored{Format: templateEvalStoredFormat, Rule: rule.name(), Preview: plan.eval.preview, Tasks: plan.eval.tasks, Arms: plan.eval.arms, Report: report,
		Form: plan.eval.form, Teach: &templateEvalStoredTeach{State: result.state, Source: result.source, Paths: result.paths}}
	ref, err := self.keep(ctx, rule, stored, now)
	if err != nil {
		return outcome, nil, err
	}
	outcome.Reports, outcome.State = []ProgramTemplateEvalRef{*ref}, ProgramTemplateRunPassed
	say(self.library + ": " + ref.Words)
	if result.state != templateTeachMeasured || report.Verdict != templateVerdictHelps {
		return outcome, nil, nil
	}
	return outcome, []templateEvalProposal{{rule: &templateEvalRule{path: paths[0], text: plan.eval.arms[1]}, change: ProgramTemplateChangeAdd, text: plan.eval.arms[1], paths: paths,
		words: ref.Words, report: report.public(rule.name())}}, nil
}

// How a library's first skill came out, in the words a person reads.
func (self *ProgramTemplateEvalReport) teachWords(state string) string {
	switch state {
	case templateTeachNotNeeded:
		return "the agents passed every practice task without a skill, so none was written"
	case templateTeachDropped:
		return "the drafted skill was given up before it was measured, because it or a command in it failed twice"
	}
	words := self.Words()
	switch self.Verdict {
	case templateVerdictHelps, templateVerdictHurts:
		return "a skill for it " + words
	case templateVerdictRare:
		return "a skill for it was " + words
	}
	return "a skill for it made " + words
}

// Once its skill is merged, a library's program measures that skill alone, the first copy of it by its path.
func (self *templateEvalChoice) onlySkill(files map[string]string, skill string, limit int) {
	self.rules, self.left = nil, nil
	for _, file := range slices.Sorted(maps.Keys(files)) {
		folder, name := templateSkillFolderOf(file)
		if folder == "" || path.Base(file) != skillFileName || path.Dir(file) != path.Join(folder, name) {
			continue
		}
		if declared, err := importDeclaredSkill([]byte(files[file])); name != skill && (err != nil || declared != skill) {
			continue
		}
		rule, why := templateEvalRuleOf(files, file, limit)
		if rule != nil {
			self.rules, self.left = []templateEvalRule{*rule}, nil
			return
		}
		if why != "" {
			self.left = append(self.left, templateDeliveryLine(file, 200)+": "+why)
		}
	}
}

// Takes a first skill over the branch's tree, a file in each of the repository's skill folders, unless a skill of that
// name is there by now.
func (self *templateChangesList) added(proposal *templateEvalProposal, finding ProgramTemplateDeliveredFinding) bool {
	if _, reason := templateTeachPaths(self.files, path.Base(path.Dir(proposal.rule.path))); reason != "" || len(proposal.paths) == 0 {
		return false
	}
	for _, file := range proposal.paths {
		self.files[file] = proposal.text
	}
	self.findings = append(self.findings, finding)
	return true
}

// What a measured agent's harness said of its tools, one event a line, as skill_opening.go reads them.
type templateEvalRecord struct {
	stateLock sync.Mutex
	lines     bytes.Buffer
	lost      bool
	settled   chan struct{}
	once      sync.Once
}

// Follows the agent's events from here on. The answer ends that.
func (self *templateEvalRecord) follow(agent *harnessAgent) func() {
	self.settled = make(chan struct{})
	return agent.subscribers.add(self.hear, func() {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.lost = true
		}()
		self.once.Do(func() { close(self.settled) })
	})
}

// Keeps an event that tells of a tool or of the end.
func (self *templateEvalRecord) hear(event *HarnessEvent) {
	switch event.Type {
	case HarnessEventToolExecutionStart, HarnessEventToolExecutionEnd, HarnessEventAgentSettled:
	default:
		return
	}
	line, err := event.Json()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.lost = self.lost || err != nil
		self.lines.Write(line)
		self.lines.WriteByte('\n')
	}()
	if event.Type == HarnessEventAgentSettled {
		self.once.Do(func() { close(self.settled) })
	}
}

// How long the end of a record is waited for once its agent is idle. A record without one says nothing of openings.
const templateEvalRecordTimeout = 10 * time.Second

// The whole record of an agent that is idle, nil where a part of it was lost.
func (self *templateEvalRecord) read(ctx context.Context, clock Clock) []byte {
	select {
	case <-self.settled:
	case <-ctx.Done():
	case <-clockOrReal(clock).After(templateEvalRecordTimeout):
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lost {
		return nil
	}
	return bytes.Clone(self.lines.Bytes())
}
