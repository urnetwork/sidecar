//go:build !ios_extension && !sidecar_http

// An evaluation's place in the run of a template (DESIGN-COMPUTE §41.8, §41.19): the opened run's checkout answers the
// commits, the suites, the rooms and the reports' branch, and the scheduler's checked launch puts them to work. A proof
// of the run's approval, its runner and its enrollment holds for the calls of the next ten seconds, since nothing that
// they do leaves the enclave. What it keeps is proved again, as each check of any template is.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"sync"
	"time"
)

var (
	_ templateEvalRooms            = (*programTemplateNativeRun)(nil)
	_ templateEvalRooms            = (*programTemplateRun)(nil)
	_ templateEvalAgents           = (*programTemplateEvalAgents)(nil)
	_ programTemplateDraftProvider = (*programTemplateNative)(nil)
	_ programTemplateTeachProvider = (*programTemplateNative)(nil)

	_ programTemplatePracticeProvider = (*programTemplateNative)(nil)
)

// One commit of the repository's history as an evaluation read it. Nothing changes it.
type programTemplateEvalTree struct {
	at        string
	modes     *programTemplateTree
	texts     map[string]string
	byteCount int64
}

// The commits an evaluation read last, the newest at the end: together no more than one tree may hold, or the last
// alone. A task's base commit is read by every run on it. Safe for concurrent use.
type programTemplateEvalTrees struct {
	stateLock sync.Mutex
	held      []*programTemplateEvalTree
}

// The commit's tree, by read where it is not held. Those that ask at the same time wait for one reading.
func (self *programTemplateEvalTrees) at(commit string, maxByteCount int64, read func() (*programTemplateEvalTree, error)) (*programTemplateEvalTree, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if i := slices.IndexFunc(self.held, func(tree *programTemplateEvalTree) bool { return tree.at == commit }); 0 <= i {
		tree := self.held[i]
		self.held = append(slices.Delete(self.held, i, i+1), tree)
		return tree, nil
	}
	tree, err := read()
	if err != nil {
		return nil, err
	}
	self.held = append(self.held, tree)
	total := int64(0)
	for i := len(self.held) - 1; 0 <= i; i-- {
		if total += self.held[i].byteCount; maxByteCount < total && i < len(self.held)-1 {
			self.held = slices.Delete(self.held, 0, i+1)
			break
		}
	}
	return tree, nil
}

// The tree with the merged tests' own modes, each a plain file that may be run or not, whatever stood there before.
func (self *programTemplateTree) withTests(tests map[string]bool) *programTemplateTree {
	tree := *self
	tree.entries = maps.Clone(self.entries)
	if tree.entries == nil {
		tree.entries = map[string]EvsGitRawEntry{}
	}
	for name, executable := range tests {
		entry := EvsGitRawEntry{Name: []byte(name), Mode: EvsGitModeFile, CanonMode: EvsGitModeFile}
		if executable {
			entry.Mode, entry.CanonMode = EvsGitModeExecutable, EvsGitModeExecutable
		}
		tree.entries[name] = entry
	}
	return &tree
}

// Reads a commit of the default branch once for the runs on it.
func (self *programTemplateNativeRun) evalAt(ctx context.Context, commit string) (*programTemplateEvalTree, error) {
	if self.closed || self.sandbox == nil || commit == "" {
		return nil, ErrProgramStandingNotCovered
	}
	tree, err := self.evals.at(commit, self.sandbox.settings.TemplateTreeMaxByteCount, func() (*programTemplateEvalTree, error) {
		tree, err := self.native.repositories.tree(ctx, self.place, commit)
		if err != nil {
			return nil, err
		}
		texts, err := self.native.repositories.texts(ctx, self.place, tree, tree.names())
		if err != nil {
			return nil, err
		}
		read := &programTemplateEvalTree{at: commit, modes: tree, texts: texts}
		for name, text := range texts {
			read.byteCount += int64(len(name) + len(text))
		}
		return read, nil
	})
	return tree, cmp.Or(err, ctx.Err())
}

// See templateEvalRooms.
func (self *programTemplateNativeRun) EvalTree(ctx context.Context, commit string) (map[string]string, error) {
	tree, err := self.evalAt(ctx, commit)
	if err != nil {
		return nil, err
	}
	return maps.Clone(tree.texts), nil
}

// See templateEvalRooms.
func (self *programTemplateNativeRun) EvalCheck(ctx context.Context, modes templateEvalModes, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if self.tree == nil {
		return nil, 0, ErrProgramStandingNotCovered
	}
	read, err := self.evalAt(ctx, modes.commit)
	if err != nil {
		return nil, 0, err
	}
	base := self.tree
	self.tree = read.modes.withTests(modes.tests)
	defer func() { self.tree = base }()
	return self.check(ctx, tree, check, pin, env)
}

// See templateEvalRooms. The checkout's home, which a room gets a copy of, holds what the suites fetched and built.
func (self *programTemplateNativeRun) EvalRoom(ctx context.Context, guest Id, slot int, commit string, env map[string]string) (*programTemplateRoom, error) {
	tree, err := self.evalAt(ctx, commit)
	if err != nil {
		return nil, err
	}
	return self.sandbox.openRoom(ctx, guest, slot, tree.texts, tree.modes, env)
}

// See templateEvalRooms.
func (self *programTemplateNativeRun) EvalWrite(ctx context.Context, room *programTemplateRoom, file, text string, stands bool) error {
	if self.closed || self.sandbox == nil || room == nil || room.root != self.sandbox.root {
		return ErrProgramStandingNotCovered
	}
	return self.sandbox.writeRoom(ctx, room, file, text, stands)
}

// See templateEvalRooms.
func (self *programTemplateNativeRun) EvalCommand(ctx context.Context, room *programTemplateRoom, command string) (string, int, bool, error) {
	if self.closed || self.sandbox == nil || room == nil || room.root != self.sandbox.root {
		return "", 0, false, ErrProgramStandingNotCovered
	}
	return self.sandbox.runRoom(ctx, room, command)
}

// See templateEvalRooms.
func (self *programTemplateNativeRun) EvalLeft(ctx context.Context, room *programTemplateRoom) (map[string]string, error) {
	if self.closed || self.sandbox == nil || room == nil || room.root != self.sandbox.root {
		return nil, ErrProgramStandingNotCovered
	}
	return self.sandbox.closeRoom(ctx, room)
}

// See templateEvalRooms. The commit is over the run's own base, on a branch no one is asked to merge. Nothing is written
// to a repository on a git host without the person's answer, so its reports stay sealed on this runner, with no commit.
func (self *programTemplateNativeRun) EvalKeep(ctx context.Context, files map[string]string, message string) (string, error) {
	if self.closed || self.sandbox == nil || len(files) == 0 {
		return "", ErrProgramStandingNotCovered
	}
	if self.place.host != nil {
		for _, file := range slices.Sorted(maps.Keys(files)) {
			if err := self.native.repositories.keepReport(ctx, self.place, file, files[file]); err != nil {
				return "", err
			}
		}
		return "", nil
	}
	commit, err := self.native.repositories.publish(ctx, &programTemplatePublish{Place: self.place, Branch: templateEvalBranch, Base: self.checkout.Scope.Base, Files: files, Message: message})
	if err != nil {
		return "", err
	}
	return commit.String(), nil
}

// The run's authority for a step inside the enclave's rooms, proved at most ProofMaxAge ago. The age counts from before
// the proof was read. A proof is read once for all who ask meanwhile: they wait for it where the last is too old, and
// from half its age on the first to ask reads the next, while the last still covers the others.
func (self *programTemplateRun) evalProved(ctx context.Context) error {
	covers, renews := self.evalCovered(true)
	if covers && !renews {
		return ctx.Err()
	}
	self.proveLock.Lock()
	defer self.proveLock.Unlock()
	if !renews {
		// another may have read one meanwhile
		if covers, _ := self.evalCovered(false); covers {
			return ctx.Err()
		}
	}
	now := clockOrReal(self.clock).Now()
	err := self.current(ctx, Id{})
	self.proofLock.Lock()
	defer self.proofLock.Unlock()
	self.proved = time.Time{}
	if err == nil {
		self.proved = now
	}
	if renews {
		self.renewing = false
	}
	return err
}

// Whether the last proof covers a step now, and whether the one who asks is to read the next, if it may.
func (self *programTemplateRun) evalCovered(mayRenew bool) (covers bool, renews bool) {
	self.proofLock.Lock()
	defer self.proofLock.Unlock()
	maxAge, age := self.settings.templateEval().ProofMaxAge, clockOrReal(self.clock).Now().Sub(self.proved)
	covers = !self.closed && !self.proved.IsZero() && 0 <= age && age < maxAge
	renews = covers && mayRenew && maxAge/2 <= age && !self.renewing
	self.renewing = self.renewing || renews
	return covers, renews
}

// The opened guest's evaluation, while the run's authority stands.
func (self *programTemplateRun) evalRooms(ctx context.Context) (templateEvalRooms, error) {
	rooms, ok := self.private.(templateEvalRooms)
	if self.retained || self.closed || self.guard == nil || self.target.Template != "evals" {
		return nil, ErrProgramStandingNotCovered
	}
	if !ok {
		return nil, templateRefusal(ErrProgramTemplateUnavailable, "This enclave can't measure a repository's rules.")
	}
	return rooms, self.evalProved(ctx)
}

// See templateEvalRooms.
func (self *programTemplateRun) EvalTree(ctx context.Context, commit string) (map[string]string, error) {
	rooms, err := self.evalRooms(ctx)
	if err != nil {
		return nil, err
	}
	tree, err := rooms.EvalTree(ctx, commit)
	if err == nil && !templateGuestPaths(tree) {
		return nil, ErrProgramInvalid
	}
	return tree, err
}

// See templateEvalRooms. The commands and the pins are the approved ones, over the trees the evaluation lays.
func (self *programTemplateRun) EvalCheck(ctx context.Context, modes templateEvalModes, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	rooms, err := self.evalRooms(ctx)
	if err != nil {
		return nil, 0, err
	}
	if !check.Whole || !templateGuestPaths(tree) {
		return nil, 0, ErrProgramStandingNotCovered
	}
	if err := self.approved(ctx, check, pin, env); err != nil {
		return nil, 0, err
	}
	data, exit, err := rooms.EvalCheck(ctx, modes, tree, templateGuestCheck(check), pin, maps.Clone(env))
	if err != nil {
		return nil, 0, err
	}
	if len(data) > self.settings.TemplateOutputMaxByteCount {
		return nil, 0, errTemplateReport
	}
	if err := self.evalProved(ctx); err != nil {
		return nil, 0, err
	}
	return bytes.Clone(data), exit, nil
}

// See templateEvalRooms.
func (self *programTemplateRun) EvalRoom(ctx context.Context, guest Id, slot int, commit string, env map[string]string) (*programTemplateRoom, error) {
	rooms, err := self.evalRooms(ctx)
	if err != nil {
		return nil, err
	}
	return rooms.EvalRoom(ctx, guest, slot, commit, env)
}

// See templateEvalRooms.
func (self *programTemplateRun) EvalWrite(ctx context.Context, room *programTemplateRoom, file, text string, stands bool) error {
	rooms, err := self.evalRooms(ctx)
	if err != nil {
		return err
	}
	return rooms.EvalWrite(ctx, room, file, text, stands)
}

// See templateEvalRooms.
func (self *programTemplateRun) EvalCommand(ctx context.Context, room *programTemplateRoom, command string) (string, int, bool, error) {
	rooms, err := self.evalRooms(ctx)
	if err != nil {
		return "", 0, false, err
	}
	return rooms.EvalCommand(ctx, room, command)
}

// See templateEvalRooms.
func (self *programTemplateRun) EvalLeft(ctx context.Context, room *programTemplateRoom) (map[string]string, error) {
	rooms, err := self.evalRooms(ctx)
	if err != nil {
		return nil, err
	}
	return rooms.EvalLeft(ctx, room)
}

// See templateEvalRooms.
func (self *programTemplateRun) EvalKeep(ctx context.Context, files map[string]string, message string) (string, error) {
	rooms, err := self.evalRooms(ctx)
	if err != nil {
		return "", err
	}
	if err := self.current(ctx, Id{}); err != nil {
		return "", err
	}
	for name := range files {
		if !templatePath(name) || len(name) <= len(templateEvalFolder) || name[:len(templateEvalFolder)] != templateEvalFolder {
			return "", ErrProgramStandingNotCovered
		}
	}
	return rooms.EvalKeep(ctx, files, message)
}

// What a run of an agent on entry is expected to cost, by its tokens, with most of them read from the provider's cache
// where it prices that; one nano-USD at least. A model that spends no balance is priced by the electricity its tokens
// take on this device, which the reports compare arms by and no budget pays.
func (self *ProgramTemplateEvalSettings) price(entry *InferCatalogEntry) (PickerPrice, PickerRates, uint64) {
	second := float64(self.LocalWatts) / 1000 * float64(self.KwhNanoUsd) / 3600
	power := func(tokensPerSecond int64) int64 {
		return max(int64(math.Round(second/float64(max(tokensPerSecond, 1)))), 1)
	}
	read, write := power(self.LocalInputTokensPerSecond), power(self.LocalOutputTokensPerSecond)
	price := PickerPrice{NanoUsd: PickerClasses{Fresh: read, Write: read, Read: 1, Output: write}}
	if entry != nil && entry.Remote != nil && harnessRunBudgetBinds(entry) {
		token := func(perMillion int64) int64 { return max((perMillion+500_000)/1_000_000, 1) }
		price = PickerPrice{NanoUsd: PickerClasses{Fresh: token(entry.Remote.InputNanoUsdPerMillion), Write: token(entry.Remote.InputNanoUsdPerMillion),
			Read: token(cmp.Or(entry.Remote.CachedInputNanoUsdPerMillion, entry.Remote.InputNanoUsdPerMillion)), Output: token(entry.Remote.OutputNanoUsdPerMillion)}}
	}
	usage := PickerUsage{Tokens: PickerClasses{Fresh: self.RunInputTokenCount / 5, Read: self.RunInputTokenCount - self.RunInputTokenCount/5, Output: self.RunOutputTokenCount},
		ActiveMs: self.RunTimeout.Milliseconds() / 4}
	rates := PickerReferenceRates(price.NanoUsd, self.KwhNanoUsd)
	return price, rates, max(uint64(math.Ceil(rates.charge(price, usage))), 1)
}

// See programTemplateDraftProvider: what up to two drafts of one rule add to a run, with the drafting model's two
// sessions and every run of a draft on the held-out tasks (§41.19). A model without a published price has no quote.
func (self *programTemplateNative) TemplateQuote(ctx context.Context, owner ProgramTemplateOwner, revision Id, task, model string) (ProgramTemplateDraftQuote, error) {
	harness, err := self.device.Harness()
	if err != nil {
		return ProgramTemplateDraftQuote{}, err
	}
	standing, ok := self.installs.(*ProgramStanding)
	if !ok || standing.models == nil {
		return ProgramTemplateDraftQuote{}, ErrProgramTemplateUnavailable
	}
	info, err := standing.models.StandingModel(model)
	if err != nil {
		return ProgramTemplateDraftQuote{}, err
	}
	drafter, err := harness.modelEntry(ctx, model)
	if err != nil {
		return ProgramTemplateDraftQuote{}, err
	}
	// the approval's own model on a runner, else the one the person's picks name, as the offer has it
	measured := templateApproved(ctx).Model
	if measured == "" {
		if measured, err = self.model(ctx, task); err != nil {
			return ProgramTemplateDraftQuote{}, err
		}
	}
	worker, err := harness.modelEntry(ctx, measured)
	if err != nil {
		return ProgramTemplateDraftQuote{}, err
	}
	limits := self.settings.templateEval()
	extra := uint64(0)
	add := func(entry *InferCatalogEntry, runs int) {
		if harnessRunBudgetBinds(entry) {
			_, _, each := limits.price(entry)
			extra += each * uint64(runs)
		}
	}
	// two sessions of at most two attempts (ProgramEvalDraftSources.write)
	add(drafter.Entry, 4)
	// a draft is measured on every mined task but the quarter it was written from
	add(worker.Entry, 2*(limits.TaskMaxCount-limits.TaskMaxCount/4)*self.settings.EvalRunCount)
	return ProgramTemplateDraftQuote{Model: model, Label: string(info.Label), DisclosureId: info.DisclosureId, DisclosureVersion: info.DisclosureVersion, ExtraNanoUsd: templateDraftCents(extra)}, ctx.Err()
}

// What a person approves for the drafts: whole cents, never less than they can cost, and one where the models are free.
func templateDraftCents(nanoUsd uint64) uint64 {
	const cent = 10_000_000
	return max((nanoUsd+cent-1)/cent, 1) * cent
}

// The evaluation of one opened run. Its model and its command line's version are what the last reports are compared by.
func (self *ProgramSettings) templateEvaluation(ctx context.Context, start *ProgramScheduledStart, run *templateRun, work ProgramTemplateRunWorkspace) (*templateEvaluation, error) {
	rooms, ok := work.(templateEvalRooms)
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if !ok || run.objects == nil || origin == nil || origin.templateScheduler == nil || start.delivery == nil {
		return nil, ErrProgramStandingNotCovered
	}
	harness, err := origin.templateScheduler.runner.Harness()
	if err != nil {
		return nil, err
	}
	agents, err := newProgramTemplateEvalAgents(ctx, harness, start, self)
	if err != nil {
		return nil, errors.Join(templateRefusal(nil, "No agent can be measured in this enclave."), err)
	}
	limits := self.templateEval()
	price, rates, perRun := limits.price(agents.entry)
	if call, priced := agents.worst(agents.entry); priced && harnessRunBudgetBinds(agents.entry) {
		agents.runNanoUsd = perRun + call
	}
	settings, err := programCanonicalJson(limits)
	if err != nil {
		return nil, err
	}
	version := cmp.Or(Version, "dev")
	return &templateEvaluation{settings: self, clock: harness.clock, log: harness.log, run: run, rooms: rooms, agents: agents, name: start.Version.Program.Name,
		history: &templateHistory{read: run.objects, settings: self}, base: run.commit, files: maps.Clone(run.guard.base),
		cell: templateEvalCell{Family: cmp.Or(agents.entry.Family, agents.entry.Provider), Model: start.Version.Program.Template.Selection.Model, CliVersion: version,
			Settings: templateEvalSettingsSha256(settings), Runs: self.EvalRunCount},
		rates: rates, price: price, perRun: perRun, drafts: start.Approval.Template.Drafts, library: start.Version.Program.Template.Selection.Library, reports: slices.Clone(start.reports),
		skill: start.Version.Program.Template.Selection.Practice, practiced: start.practice.clone(), waiting: start.changes.practiceTasks(), secrets: start.changes.holds(),
		tasks: map[string]*templateEvalTask{}, env: templateCheckEnvironment()}, nil
}

// A run of the eval suite, in the place of a template's checks and fixes.
func (self *ProgramSettings) runTemplateEvaluation(ctx context.Context, start *ProgramScheduledStart, run *templateRun, work ProgramTemplateRunWorkspace) error {
	evaluation, err := self.templateEvaluation(ctx, start, run, work)
	if err != nil {
		return err
	}
	defer evaluation.agents.Close()
	if evaluation.skill != "" {
		start.changes.forPractice(self.templateEval())
	}
	if start.keeps != nil {
		evaluation.keeps = func(result *ProgramTemplateRunResult) error { return start.keeps(ProgramScheduleStopped, result) }
	}
	outcome, proposals, err := evaluation.evaluate(ctx)
	if err != nil && outcome.Words == "" {
		reports, practice, spent := outcome.Reports, outcome.Practice, evaluation.agents.Spent()
		outcome = templateRunOutcome(evaluation.name, nil, err)
		if words := templateEvalProblem(err); words != "" {
			outcome.Words = evaluation.name + ": " + words
		}
		outcome.Reports, outcome.Practice, outcome.NanoUsd = reports, practice, spent
	}
	start.result = outcome
	if err != nil && ctx.Err() != nil {
		return err
	}
	return errors.Join(err, start.changes.measured(ctx, work, proposals, evaluation.files, self, outcome))
}
