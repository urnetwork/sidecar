//go:build !ios_extension && !sidecar_http

// A recurring check starts after the installation receipt and a separate
// signed runner claim. Its workspace has no install, push or pull-request
// method: the scheduler delivers the finished work once that is closed.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Match within each rule, including repeated findings at one location.
// A finding gets one id at the base and keeps that id through all retries.
func (self *templateRunResult) markFixed(checks []ProgramTemplateCheck, base, candidate []*templateMachineReport, paused map[string]bool) error {
	if len(base) != len(candidate) || len(checks) != len(base) {
		return errTemplateReport
	}
	index := 0
	for i, check := range checks {
		if candidate[i] == nil || base[i] == nil {
			return errTemplateReport
		}
		before, _ := base[i].withoutPaused(check, paused)
		after, _ := candidate[i].withoutPaused(check, paused)
		remaining := map[string]int{}
		for _, finding := range after.findings {
			remaining[templateFindingKey(finding)]++
		}
		for _, finding := range before.findings {
			if index < len(self.observations) {
				// an earlier attempt's work may have fixed it
				self.observations[index].Fixed = false
			}
			if index >= len(self.observations) || self.observations[index].Rule != templateFindingCheck(check, finding) {
				return errTemplateReport
			}
			key := templateFindingKey(finding)
			if remaining[key] == 0 {
				self.observations[index].Fixed = true
			} else {
				remaining[key]--
			}
			index++
		}
		for _, count := range remaining {
			if count != 0 {
				return errTemplateReport
			}
		}
	}
	if index != len(self.observations) {
		return errTemplateReport
	}
	return nil
}

// The regular scheduler, its exact current origin and the untouched
// installed version are all required. A copied approval or an installation command alone
// cannot enter this path, including when a generic launcher is available.
func (self *ProgramScheduler) checkTemplateStart(ctx context.Context, start *ProgramScheduledStart) (*Program, error) {
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if self == nil || self.Standing == nil || self.runner == nil || self.review == nil || self.Decision == nil || self.Eligible == nil ||
		start == nil || start.Approval == nil || start.Version == nil || start.Version.Program == nil || start.Approval.Template == nil ||
		origin == nil || origin.templateScheduler != self || origin.runner != self.runner || origin.root != start.RunId || origin.approval != start.ApprovalId ||
		origin.schedule != start.Approval.Schedule.ScheduleId || origin.version != start.Version.EntryId || origin.program != start.Version.Program.Id ||
		!origin.deadline.Equal(start.Deadline) || start.Approval.Schedule.RunnerSidecarId != self.RunnerId {
		return nil, ErrProgramScheduleRefused
	}
	if err := origin.checkWindow(ctx); err != nil {
		return nil, err
	}
	program := start.Version.Program
	if program.Kind != ProgramKindTemplate || !program.Trusted || program.Source != "" || program.Template == nil || program.Template.Selection == nil ||
		program.Template.Selection.ScheduleId != origin.schedule || !program.matchesTemplateInstall() ||
		!program.matchesTemplateApproval(start.Approval.Template) {
		return nil, ErrProgramStandingNotCovered
	}
	digest, err := ProgramManifestSha256(program)
	if err != nil || origin.manifest != digest || start.Approval.Schedule.ManifestSha256 != origin.manifest {
		return nil, ErrProgramStandingNotCovered
	}
	return program, nil
}

// Confirm the running claim, activation, deadline, current scope and
// member version immediately before crossing a workspace boundary.
func (self *ProgramScheduler) currentTemplate(ctx context.Context, start *ProgramScheduledStart) error {
	record, store, err := self.openRunner()
	if err != nil {
		return err
	}
	view, err := self.read(ctx, record, store)
	if err != nil {
		return err
	}
	proof, err := view.healthOrigin(start, self.RunnerId)
	if err != nil {
		return err
	}
	active := view.history.entries[proof.ActivationId]
	result := &ProgramScheduleResult{RunId: start.RunId, Due: start.Due}
	checked, err := self.checked(ctx, proof.ScheduleId, result, active)
	if err != nil {
		return err
	}
	if checked.Version.EntryId != start.Version.EntryId || checked.ApprovalId != start.ApprovalId ||
		!reflect.DeepEqual(checked.Approval, start.Approval) || !reflect.DeepEqual(checked.Version.health, start.Version.health) {
		return ErrProgramStandingHistoryUnproved
	}
	if !start.Deadline.IsZero() && !clockOrReal(self.Clock).Now().Before(start.Deadline) {
		return ErrProgramSchedulePausedTimeout
	}
	return ctx.Err()
}

// Every run finishes on the repository's whole test suite (§41.8), and only
// the CI gate lists one for each of its languages. A template's run takes the
// gate's from the same release, by the same pins, for each language found that
// the template has no suite of its own for.
func (preview *ProgramTemplatePreview) addSuite(repo *ProgramTemplateRepository) {
	gate := releaseTemplate("ci-gate")
	if gate == nil {
		return
	}
	own := func(language string) bool {
		return slices.ContainsFunc(preview.Checks, func(check ProgramTemplateCheck) bool {
			return check.Whole && check.Language == language
		})
	}
	template := *gate.Template
	template.Checks = slices.DeleteFunc(slices.Clone(template.Checks), func(check ProgramTemplateCheck) bool {
		return !check.Whole || own(check.Language)
	})
	suite := preview.addPins(&template, repo)
	for _, language := range suite.Unsupported {
		if !own(language) && !slices.Contains(preview.Unsupported, language) {
			preview.Unsupported = append(preview.Unsupported, language)
		}
	}
	preview.suites = map[string]bool{}
	for _, check := range suite.Checks {
		preview.suites[templateCheckName(check)] = true
	}
	preview.Checks = append(preview.Checks, suite.Checks...)
}

// A sweep leaves the code as its formatter would (§41.18). The formatters are guardrails' rows for what this repository
// uses, from the same release, and like the suite they hold the work back and find nothing of the sweep's own.
func (preview *ProgramTemplatePreview) addFormatters(repo *ProgramTemplateRepository) {
	guardrails := releaseTemplate("guardrails")
	if guardrails == nil {
		return
	}
	template := *guardrails.Template
	template.Checks = nil
	for _, check := range guardrails.Template.Checks {
		if check.Reader != "paths" && check.Reader != "format-diff" && check.When != "biome-format" && check.Tool != "SwiftFormat" {
			continue
		}
		check.Command = slices.Clone(check.Command)
		for i, word := range check.Command {
			// a report goes beside the installed template's own files
			check.Command[i] = strings.ReplaceAll(word, ".ur/guardrails/", ".ur/dead-code/")
		}
		template.Checks = append(template.Checks, check)
	}
	formatters := preview.addPins(&template, repo)
	if preview.suites == nil {
		preview.suites = map[string]bool{}
	}
	for _, check := range formatters.Checks {
		preview.suites[templateCheckName(check)] = true
	}
	preview.Checks = append(preview.Checks, formatters.Checks...)
}

// Finds another template's checks for this repository, and pins their tools
// with the preview's own.
func (preview *ProgramTemplatePreview) addPins(template *ProgramTemplate, repo *ProgramTemplateRepository) *ProgramTemplatePreview {
	other := &ProgramTemplatePreview{}
	other.detectChecks(template, repo)
	for _, key := range other.MissingPins {
		if !slices.Contains(preview.MissingPins, key) {
			preview.MissingPins = append(preview.MissingPins, key)
		}
	}
	// no pins stay none: a preview with an empty set reads back as another one
	if len(other.ToolPins) != 0 && preview.ToolPins == nil {
		preview.ToolPins = map[string]ProgramSha256{}
	}
	maps.Copy(preview.ToolPins, other.ToolPins)
	return other
}

// An installed baseline or an earlier proposal is ordinary repository
// data. Never repeat the installer or generate a new proposal on a timer.
func (self *ProgramStanding) recurringChecks(ctx context.Context, program *Program, repo *ProgramTemplateRepository, card *ProgramTemplateApproval) (*ProgramTemplatePreview, error) {
	if err := program.checkedTemplateReceipt(ctx, repo); err != nil {
		return nil, err
	}
	template := program.Template
	paths := map[string]bool{}
	for name := range repo.Files {
		key := strings.ToLower(name)
		if !templatePath(name) || paths[key] {
			return nil, ErrProgramInvalid
		}
		paths[key] = true
	}
	preview := &ProgramTemplatePreview{}
	repo = repo.withInstalledPins(template, self.program.TemplateToolPlatform)
	preview.detectChecks(template, repo)
	preview.addSuite(repo)
	if template.Id == "dead-code" {
		preview.addFormatters(repo)
	}
	if len(preview.MissingPins) != 0 {
		// the suite's or a formatter's, which the install's own preview doesn't list
		return nil, fmt.Errorf("%w: this release pins no build of %s", ErrProgramTemplateUnavailable, strings.Join(preview.MissingPins, ", "))
	}
	if len(preview.Checks) == 0 || len(preview.Unsupported) != 0 {
		return nil, ErrProgramTemplateUnavailable
	}
	quote, err := self.quoteDrafts(repo, template.Id, template.Selection.DraftModel)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(quote, card.Drafts) {
		return nil, ErrProgramStandingNotCovered
	}
	return preview, nil
}

// The latest end of one occurrence. A schedule's own window sets it. One with
// no window, as every template's default trigger is, takes the person's default
// for any run, and the harness's while their settings can't be read (§29.10,
// §35.5). Settings that read wrong never lengthen a run.
func (self *ProgramScheduler) templateDeadline(ctx context.Context, start *ProgramScheduledStart) (time.Time, error) {
	if !start.Deadline.IsZero() {
		return start.Deadline, nil
	}
	settings := self.runner.settings.Harness
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	limit := settings.Deadline.Default
	standing, err := self.runner.HarnessInstructions(ctx)
	switch {
	case errors.Is(err, errHarnessDeadlineDefaults), errors.Is(err, ErrHarnessInstructionsInvalid), errors.Is(err, ErrHarnessConfigUnreadable):
		return time.Time{}, err
	case err == nil && standing.Deadline != nil:
		limit = time.Duration(standing.Deadline.DefaultMinutes) * time.Minute
	}
	if start.Version != nil && start.Version.Program != nil && start.Version.Program.Template != nil && start.Version.Program.Template.Id == "evals" {
		// hundreds of agents' runs, whose number the approval's budget bounds (§41.19)
		limit = max(limit, self.Standing.program.templateEval().Timeout)
	}
	if limit <= 0 {
		return time.Time{}, ErrProgramStandingNotCovered
	}
	return clockOrReal(self.Clock).Now().Add(limit), ctx.Err()
}

// One run of the checks, and what it came to for the schedule's record (§41.8).
// A run that ends before its first check still says so.
func (self *ProgramScheduler) runTemplateChecks(ctx context.Context, start *ProgramScheduledStart) error {
	if self == nil || start == nil || start.Version == nil || start.Version.Program == nil {
		return ErrProgramScheduleRefused
	}
	clock := clockOrReal(self.Clock)
	began := clock.Now()
	err := self.startTemplateChecks(ctx, start)
	if start.result == nil {
		start.result = templateRunOutcome(start.Version.Program.Name, nil, err)
	}
	start.result.Millis = clock.Now().Sub(began).Milliseconds()
	return err
}

// Detect the current repository again. Load only the checks from the
// installed release, pins supplied by the release reader, and privately
// verified health. Lost authority keeps the work in its private tree.
func (self *ProgramScheduler) startTemplateChecks(ctx context.Context, start *ProgramScheduledStart) error {
	program, err := self.checkTemplateStart(ctx, start)
	if err != nil {
		return err
	}
	deadline, err := self.templateDeadline(ctx, start)
	if err != nil {
		return err
	}
	// the wait for the person's tap is the pause limit's and not the work's
	asking := ctx
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	settings := &self.Standing.program
	if settings.TemplateHost == nil {
		return ErrProgramTemplateUnavailable
	}
	if err := self.currentTemplate(ctx, start); err != nil {
		return err
	}
	template := program.Template
	selected := template.Selection
	// The commit is main's as the run starts. The model and the runner stay the approval's.
	approved := &programTemplateApproved{Model: selected.Model, RunnerId: self.RunnerId, Runner: start.Approval.Schedule.RunnerName}
	repo, err := settings.TemplateHost.TemplateRepository(approved.bind(ctx), selected.Repository, template.Task)
	if err != nil {
		return err
	}
	if repo == nil || repo.Base == "" || !programPlainText(repo.Base, false) || repo.RunnerId != self.RunnerId || repo.Model != selected.Model ||
		repo.Runner != start.Approval.Schedule.RunnerName || repo.ReleaseTool == nil {
		return ErrProgramStandingNotCovered
	}
	preview, err := self.Standing.recurringChecks(ctx, program, repo, start.Approval.Template)
	if err != nil {
		return err
	}
	if start.delivery, err = self.templateDelivery(ctx, start, repo); err != nil {
		return err
	}
	if start.answers, err = self.templateAnswers(ctx, start); err != nil {
		return err
	}
	err = settings.runTemplateWorkspace(ctx, start, repo, preview,
		func(ctx context.Context) error { return self.currentTemplate(ctx, start) },
		func(ctx context.Context, changes []templateObservation) (Id, error) {
			return self.observeTemplateChecks(ctx, start, changes)
		})
	if err != nil {
		if start.result != nil && start.result.State == ProgramTemplateRunFailed && start.result.Changes != nil {
			// the run failed whatever the person says of what it proposes about its checks
			err = errors.Join(err, start.finishTemplate(asking))
		}
		return err
	}
	return start.finishTemplate(asking)
}

// Only the scheduler supplies these two closures. No claims come from the
// checkout, and the same signed version must remain live through the last check.
func (self *ProgramSettings) runTemplateWorkspace(ctx context.Context, start *ProgramScheduledStart,
	repo *ProgramTemplateRepository, preview *ProgramTemplatePreview, current func(context.Context) error,
	observe func(context.Context, []templateObservation) (Id, error)) (err error) {
	if repo == nil || repo.OpenChecks == nil || current == nil || observe == nil || preview == nil || start == nil ||
		start.Approval == nil || start.Approval.Template == nil || start.Version == nil || start.Version.Program == nil ||
		start.Version.Program.Template == nil || start.Version.Program.Template.Selection == nil || len(start.Version.Program.Agents) == 0 {
		return ErrProgramTemplateUnavailable
	}
	if _, ok := ctx.Deadline(); !ok {
		return ErrProgramStandingNotCovered
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := current(ctx); err != nil {
		return err
	}
	program := start.Version.Program
	selected := program.Template.Selection
	schedule := start.Approval.Schedule
	if start.RunId == (Id{}) || start.ApprovalId == (Id{}) || program.Id == (Id{}) || start.Version.EntryId == (Id{}) || schedule.RunnerSidecarId == (Id{}) ||
		schedule.ScheduleId == (Id{}) || schedule.ScheduleId != selected.ScheduleId || repo.RunnerId != schedule.RunnerSidecarId ||
		repo.Base == "" || repo.Model != selected.Model || start.Approval.Template.Repository != selected.Repository {
		return ErrProgramStandingNotCovered
	}
	scope := ProgramTemplateRunScope{RunnerId: schedule.RunnerSidecarId, ProgramId: program.Id, EntryId: start.Version.EntryId, ScheduleId: schedule.ScheduleId,
		ApprovalId: start.ApprovalId, RunId: start.RunId, Repository: selected.Repository, Base: repo.Base, Model: selected.Model}
	revisions, err := templateCheckRevisions(program.Template)
	if err != nil {
		return err
	}
	files := maps.Clone(repo.Files)
	// Only this internal launch has the checked release and occurrence.
	open := context.WithValue(ctx, programTemplateRunKey{}, &programTemplateRunAccess{start: start, preview: preview})
	work, err := repo.OpenChecks(open, scope)
	if err != nil {
		return err
	}
	if work == nil {
		return ErrProgramTemplateUnavailable
	}
	defer func() {
		if closeErr := work.Close(); err == nil {
			err = closeErr
		}
	}()
	run := &templateRun{settings: self, day: templateRunDay(start.Due), approval: start.Approval, template: program.Template, health: start.Version.health,
		work: work, checks: slices.Clone(preview.Checks), suites: maps.Clone(preview.suites), pins: maps.Clone(preview.ToolPins),
		instructions: program.Agents[0].Spec.Instructions, answers: start.answers,
		recheck: func(ctx context.Context) (uint64, int, error) {
			if err := current(ctx); err != nil {
				return 0, 0, err
			}
			return work.Meter(ctx, scope)
		}}
	if _, _, err := run.meter(ctx); err != nil {
		return err
	}
	base, err := work.Base(ctx)
	if err != nil {
		return err
	}
	run.guard, err = base.guard(scope, files)
	if err != nil {
		return err
	}
	run.cell, run.commit = base.Cell, scope.Base
	if source, ok := work.(interface{ history() templateObjectReader }); ok {
		run.objects = source.history()
	}
	if program.Template.Id == "evals" {
		// it measures rules and fixes nothing, so it has reports in place of findings (§41.19)
		return self.runTemplateEvaluation(ctx, start, run, work)
	}
	run.evidence = run.cell.Measurement()
	// the default branch's own tree, whichever branch the run starts from
	main := maps.Clone(run.guard.base)
	run.main = main
	if start.delivery != nil {
		held, err := start.delivery.begin(ctx, run, work)
		if err != nil {
			return err
		}
		if held != nil {
			start.result = held
			return nil
		}
	}
	result, err := run.run(ctx)
	outcome := templateRunOutcome(program.Name, result, err)
	start.result = outcome
	outcome.spent(run.opened, run.remaining)
	if err != nil {
		if result != nil && result.ended {
			// what no attempt could fix may still be a check to change, and the run fails either way
			if changed := start.changes.changed(ctx, run, work, result, main, outcome); changed != nil {
				err = errors.Join(err, changed)
			}
		}
		return err
	}
	defer func() {
		if err != nil {
			outcome.unkept(program.Name)
		}
	}()
	if _, _, err := run.meter(ctx); err != nil {
		return err
	}
	var observed Id
	observations := slices.Concat(start.delivery.outcomes(start.Version.health), result.observations)
	if len(observations) > 0 {
		observed, err = observe(ctx, observations)
		if err != nil {
			return err
		}
		if observed == (Id{}) || observed == scope.EntryId {
			return ErrProgramStandingHistoryUnproved
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	review := result.privateReview()
	review.Revisions = revisions
	for _, finding := range review.Findings {
		review.Revisions[finding.Rule] = templateRuleRevision(program.Template, revisions, finding.Rule)
	}
	review.ObservedEntryId = observed
	review.Result = *outcome
	review.Written = result.written
	if err := work.Retain(ctx, scope, review); err != nil {
		return err
	}
	if start.delivery == nil {
		return nil
	}
	start.delivery.observed = observed
	if err := start.delivery.retained(ctx, run, result, outcome); err != nil {
		return err
	}
	return start.changes.changed(ctx, run, work, result, main, outcome)
}
