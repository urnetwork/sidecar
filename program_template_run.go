//go:build !ios_extension && !sidecar_http

// A recurring template run uses a fresh base, isolated checks and a narrow
// fixer. It has no method that can push a branch or change repository policy.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The runner, outside the agents' container, verifies these bytes before
// allowing any tool invocation. The isolated checker sees a scratch tree only.
type ProgramTemplateRunChecks interface {
	FinishEvidence(ctx context.Context, base, candidate map[string]string) (ProgramTemplateFinishEvidence, error)
	Tool(ctx context.Context, tool, version string) (io.ReadCloser, ProgramSha256, error)
	CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error)
	Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error)
	RegressionFailures(ctx context.Context, base, candidate map[string]string) (map[string]bool, error)
}

// An optional answer of a checker that only checks. Its runs record what they find and start no fix.
type templateFixer interface {
	Fixes() bool
}

// Only the instructions selected by the measured cell, ordinary task evidence
// and the real remaining limits go to the fixer. No credentials travel here.
type ProgramTemplateFixRequest struct {
	// The complete tree the agent starts from where the run takes up the program's own open branch (§41.12) or the checks'
	// own tools fixed something first (§41.8), nil for the base commit's.
	Start map[string]string
	// The tools whose fixes that tree holds, none where no tool fixed anything.
	Tools            []string
	Goal             string
	Why              string
	Done             string
	Instructions     string
	Failure          string
	Attempt          int
	Deadline         time.Time
	RemainingNanoUsd uint64
	Turns            int
	// Where the fixer leaves its last words, which say why it left a finding and decide nothing.
	Reply *ProgramTemplateFixReply
	// The reviewer's model where Failure is what it found in work the checks passed, "" for the checks' own (§49.8).
	Reviewer string
}

// What an attempt left in its checkout that no check can take, in words that tell the fixer which file it is. The
// checkout stands, so its next attempt can put it right.
type templateUnreadWork struct {
	reason string
}

// The words the next attempt gets.
func (self *templateUnreadWork) Error() string {
	return self.reason + " Remove what isn't part of the fix, or have it written outside the repository."
}

// Steps of the agent's plan that an attempt called done without a file of theirs, whose write was refused (§35.7).
type templateOpenWork struct {
	// The steps for the run's own line, "step 1 is open".
	open   string
	reason string
}

// The words the next attempt gets, and the run's end where it was the last.
func (self *templateOpenWork) Error() string {
	return self.reason
}

// The schedule owner rechecks the active approval, runner, release, base,
// consent and meter at each boundary. Missing authority stops all work.
type templateRun struct {
	cell     ProgramTemplateCell
	settings *ProgramSettings
	approval *ProgramStandingApproval
	template *ProgramTemplate
	health   *templateHealthRecord
	work     ProgramTemplateRunChecks
	guard    templateGuard
	checks   []ProgramTemplateCheck
	// The checks by name that are the repository's own tests and no rule of the
	// template's: a failure there holds the work back and is no finding of the run's.
	suites       map[string]bool
	pins         map[string]ProgramSha256
	instructions string
	evidence     *ProgramTemplateMeasurement
	recheck      func(context.Context) (uint64, int, error)
	// The budget at the meter's first and last readings, whose difference the run spent.
	opened, remaining uint64
	// The base commit, and the reader of its repository's objects, nil where the checkout answers none.
	commit  string
	objects templateObjectReader
	// What the run's own steps learned of the base: each fuzz row's crashes, the time they took and what they tell.
	stepped bool
	crashes map[int][]templateCrash
	fuzzed  time.Duration
	// How many targets that time went to.
	fuzzedTargets int
	notes         []ProgramTemplateRunNote
	// What the replays of its crashes are timed by, nil for the device's clock.
	clock Clock
	// The program's own open branch the run starts from, nil for the base commit's tree (§41.12).
	start map[string]string
	// What the one pull request still takes, nil for a new one's.
	room *templateRunRoom
	// The default branch's own tree, whichever branch the run starts from, nil for the guard's base.
	main map[string]string
	// The outward action the finished work would lead to, as its reviewer reads it, nil for none (§49.5).
	preview func() string
	// What a tree may not take to the host from the one it started from, nil for a run that delivers nothing.
	leaves func(before, tree map[string]string) error
	// The findings the person said to suppress (§41.11).
	answers []templateAnsweredFinding
	// The day of the run, as the quarantine counts them (§41.15), "" for one that counts none.
	day string
}

// How many findings and lines a run may fix and change.
type templateRunRoom struct {
	findings int
	lines    int
}

// The run's own bounds: a new pull request's, or what its open one still takes.
func (self *templateRun) limits() templateRunRoom {
	if self.room != nil {
		return *self.room
	}
	settings := self.settings.templateDelivery()
	return templateRunRoom{findings: settings.FindingMaxCount, lines: settings.LineMaxCount}
}

// The candidate stays private until its separate delivery review.
type templateRunResult struct {
	// Stable per finding across local retries. No diagnostic text enters field 21.
	observations []templateObservation
	tree         map[string]string
	paused       []string
	attempts     int
	failures     []string
	refusals     []string
	// What its agent tried outside the checkout, each once (program_template_outward.go).
	outward []string
	fixed   int
	left    int
	// Each check's line, from the base or the last work read.
	checks []ProgramTemplateRunCheck
	// What the last work's checks still counted, "" where they counted nothing.
	failed string
	// Every attempt ran, and none passed.
	ended bool
	notes []ProgramTemplateRunNote
	// The findings its last reports still have, by their keys, nil where they aren't known.
	standing []string
	score    *ProgramTemplateMutationScore
	// Files the Harness writes into the work beside the agent's, by path.
	written map[string]string
	// Tests the work adds that found nothing, which a run with nothing to fix asked for.
	proposed int
	// The fixer's last words, for the pull request's own heading (§41.12).
	reply string
	// The findings this run fixed, by their rules and places.
	delivered []ProgramTemplateDeliveredFinding
	// The gate's tests that the base's own report shows both failed and passed, while the run hasn't fixed them.
	flaky []templateFlakyTest
	// What proved each new test of the mutation template's.
	mutants []ProgramTemplateMutantTest
	// Why no fix of what it found can be proved where it ran, the first reason of them, "" where one can.
	unproved string
	// The independent review's last verdict on work every check passed, nil where none judged it (§49.6).
	review *HarnessReview
}

// The approved schedule alone cannot raise the runner's live budget.
func (self *templateRun) meter(ctx context.Context) (uint64, int, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	if self.recheck == nil || self.approval == nil {
		return 0, 0, ErrProgramStandingNotCovered
	}
	budget, turns, err := self.recheck(ctx)
	if err != nil {
		return 0, 0, err
	}
	if budget == 0 || budget > self.approval.RunBudget.Amount || turns <= 0 {
		return 0, 0, ErrProgramStandingNotCovered
	}
	if self.opened == 0 {
		self.opened = budget
	}
	self.remaining = budget
	return budget, turns, nil
}

// The problem a person reads when a pinned tool's bytes are missing or not the
// ones its release recorded. The run ends before the tool does anything.
func templateToolMismatch(check ProgramTemplateCheck) error {
	return &templateRunProblem{text: fmt.Sprintf("%s %s: checksum doesn't match the lockfile", check.Tool, check.Version), err: ErrProgramInvalid}
}

// Verify the complete set before running even the first check. The release
// lookup and observed artifact digest are independent of the checkout.
func (self *templateRun) verify(ctx context.Context) error {
	if self.settings == nil || self.approval == nil || self.approval.Template == nil || self.template == nil || self.template.Selection == nil ||
		self.work == nil || self.guard.base == nil || len(self.checks) == 0 || self.approval.Template.Id != self.template.Id ||
		self.approval.Template.Sha256.String() != self.template.Sha256 || self.approval.Template.Version != self.template.Version ||
		self.approval.Template.Repository != self.template.Selection.Repository || self.approval.Template.Prefix != "ur/"+self.template.Id+"/" {
		return ErrProgramStandingNotCovered
	}
	if _, ok := ctx.Deadline(); !ok {
		return ErrProgramStandingNotCovered
	}
	verified := map[string]bool{}
	suite := false
	for _, check := range self.checks {
		if _, _, err := self.meter(ctx); err != nil {
			return err
		}
		if check.Seconds <= 0 || int64(check.Seconds) > (1<<63-1)/int64(time.Second) || check.Tool == "" || check.Version == "" || check.Reader == "" || len(check.Command) == 0 {
			return ErrProgramInvalid
		}
		suite = suite || check.Whole
		name := check.Tool + "@" + check.Version
		if verified[name] {
			continue
		}
		pin := self.pins[name]
		if pin == (ProgramSha256{}) {
			return fmt.Errorf("%s: %w", name, ErrProgramTemplateUnavailable)
		}
		artifact, expected, err := self.work.Tool(ctx, check.Tool, check.Version)
		if err != nil {
			return err
		}
		if artifact == nil {
			return ErrProgramTemplateUnavailable
		}
		digest := sha256.New()
		count, readErr := io.Copy(digest, io.LimitReader(artifact, self.settings.TemplateToolMaxByteCount+1))
		closeErr := artifact.Close()
		if readErr != nil || closeErr != nil || count == 0 || count > self.settings.TemplateToolMaxByteCount || expected != pin || ProgramSha256(digest.Sum(nil)) != pin {
			return templateToolMismatch(check)
		}
		verified[name] = true
	}
	// a suite holds what a fix may have broken, so a run that fixes nothing needs none
	if !suite && self.fixes() {
		return fmt.Errorf("%w: missing whole suite", errTemplateReport)
	}
	return nil
}

// Whether the run may change files, as one does whose work says nothing of it.
func (self *templateRun) fixes() bool {
	fixer, ok := self.work.(templateFixer)
	return !ok || fixer.Fixes()
}

// Runs one row on a tree under the base's rules. more is the time beside the row's own that a step was given.
func (self *templateRun) startRow(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, more time.Duration) ([]byte, int, error) {
	return self.timedRow(ctx, check, more, func(ctx context.Context, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
		return self.work.CheckTree(ctx, self.guard.checked(tree, check), check, pin, env)
	})
}

// Runs one row by its pin and in the one environment, within its time, the run's budget and the output's bound.
func (self *templateRun) timedRow(ctx context.Context, check ProgramTemplateCheck, more time.Duration, run func(context.Context, ProgramSha256, map[string]string) ([]byte, int, error)) ([]byte, int, error) {
	if _, _, err := self.meter(ctx); err != nil {
		return nil, 0, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, time.Duration(check.Seconds)*time.Second+more)
	defer cancel()
	output, exit, err := run(checkCtx, self.pins[check.Tool+"@"+check.Version], templateCheckEnvironment())
	if err == nil {
		err = checkCtx.Err()
	}
	if err != nil {
		return nil, 0, templateCommandError(err, check, self.approval.Schedule.RunnerName)
	}
	if len(output) > self.settings.TemplateOutputMaxByteCount {
		return nil, 0, errTemplateReport
	}
	return output, exit, nil
}

// Every check uses the base rules, including checks after a proposed edit. The base is read first, and once: its steps
// fuzz there, and the work is only replayed on what they found.
func (self *templateRun) read(ctx context.Context, tree map[string]string) ([]*templateMachineReport, error) {
	base := !self.stepped
	self.stepped = true
	if self.crashes == nil {
		self.crashes = map[int][]templateCrash{}
	}
	var reports []*templateMachineReport
	for i, check := range self.checks {
		var report *templateMachineReport
		var err error
		switch {
		case check.Reader == templateFuzzReader && base:
			report, err = self.fuzz(ctx, i)
		case check.Reader == templateFuzzReader:
			report, err = self.refuzz(ctx, i, tree)
		case check.Reader == templateApiReader && (base || maps.Equal(tree, self.guard.base)):
			// nothing was removed yet
			report = &templateMachineReport{}
		default:
			report, err = self.readRow(ctx, tree, check)
		}
		if err != nil {
			return nil, err
		}
		report.withoutQuarantined(templateQuarantine(self.guard.base, self.day))
		reports = append(reports, report)
	}
	return reports, nil
}

// One row's report on a tree.
func (self *templateRun) readRow(ctx context.Context, tree map[string]string, check ProgramTemplateCheck) (*templateMachineReport, error) {
	output, exit, err := self.startRow(ctx, tree, check, 0)
	if err != nil {
		return nil, err
	}
	report, err := templateRunnerReport(check.Reader, output, exit)
	if err == nil {
		err = report.withoutIgnored(check.Reader, output, templateIgnoredMutants(self.guard.base), tree)
	}
	if err != nil || check.Whole && len(report.tests) == 0 {
		return nil, &templateBrokenCheck{tool: check.Tool}
	}
	report.withoutQuarantined(templateQuarantine(self.guard.base, self.day))
	return report, nil
}

// Count insertions and deletions using a bounded Myers edit distance. A
// reordered block still counts, even if the two files have identical words.
func templateEditedLines(before, after string, limit int) int {
	left, right := slices.Collect(strings.Lines(before)), slices.Collect(strings.Lines(after))
	if len(left) > len(right)+limit || len(right) > len(left)+limit {
		return limit + 1
	}
	frontier := make([]int, 2*limit+3)
	for edits := 0; edits <= limit; edits++ {
		for k := -edits; k <= edits; k += 2 {
			i := limit + 1 + k
			x := frontier[i+1]
			if k != -edits && (k == edits || frontier[i-1] >= frontier[i+1]) {
				x = frontier[i-1] + 1
			}
			y := x - k
			for x < len(left) && y < len(right) && left[x] == right[y] {
				x++
				y++
			}
			if x >= len(left) && y >= len(right) {
				return edits
			}
			frontier[i] = x
		}
	}
	return limit + 1
}

// The limit applies to the entire candidate, including the fixer's extra edits. A pull request that already holds some
// lines leaves the rest of them.
func templateEditRoom(base, tree map[string]string, limit int) error {
	files := maps.Clone(base)
	maps.Copy(files, tree)
	remaining := limit
	for name := range files {
		if base[name] == tree[name] {
			continue
		}
		remaining -= templateEditedLines(base[name], tree[name], remaining)
		if remaining < 0 {
			return fmt.Errorf("refused: more than %d changed lines", limit)
		}
	}
	return nil
}

// At most the settings' attempts and at most one retry after a refusal. A broken
// environment ends the run immediately. Only final machine results count.
func (self *templateRun) run(ctx context.Context) (*templateRunResult, error) {
	if err := self.verify(ctx); err != nil {
		return nil, err
	}
	paused, err := self.health.paused(self.template, self.settings.TemplateMaxByteCount)
	if err != nil {
		return nil, err
	}
	base, err := self.read(ctx, self.guard.base)
	if err != nil {
		return nil, err
	}
	result := &templateRunResult{paused: slices.Sorted(maps.Keys(paused))}
	skipped := maps.Clone(paused)
	if skipped == nil {
		skipped = map[string]bool{}
	}
	maps.Copy(skipped, self.suites)
	var findings []string
	var described []ProgramTemplateDeliveredFinding
	var places []templateRowFinding
	room := self.limits()
	found := make([]*templateMachineReport, len(base))
	for i, report := range base {
		// a test the base skips is nothing to fix, in a template's own suite too (§41.15)
		found[i] = report.withoutStillSkipped(report)
		active, _ := found[i].withoutPaused(self.checks[i], skipped)
		for _, finding := range active.findings {
			if self.template.Id == "ci-gate" && report.flaky[finding] {
				result.flaky = append(result.flaky, templateFlakyTest{tool: self.checks[i].Tool, id: report.ids[finding]})
			}
			findings = append(findings, self.checks[i].Tool+" "+finding)
			places = append(places, templateRowFinding{row: i, finding: finding})
			described = append(described, templateDeliveredFinding(self.checks[i], finding))
			result.observations = append(result.observations, templateObservation{Rule: templateFindingCheck(self.checks[i], finding), FindingId: NewId()})
		}
	}
	result.checks = templateRunChecks(self.checks, found, nil, paused)
	result.standing = self.standing(found, self.guard.base, nil)
	result.notes = slices.Clone(self.notes)
	recorded, err := templateRecordedScore(self.guard.base)
	if err != nil {
		return result, err
	}
	if self.template.Id == "mutation" {
		if result.score = templateReportsScore(found); result.score != nil && result.score.below(recorded) == "" {
			// the count of the tree it starts from, for an open branch that is only brought up to date
			result.written = map[string]string{templateScorePath: result.score.text()}
		}
	}
	// what a sweep may delete, and what it only asks about
	var items []*templateSweepItem
	asked := map[int]bool{}
	edits := self.answered(found, skipped)
	// what no evidence can ever come of is nobody's to fix here, and no agent is paid for it
	missing, unproved := self.unprovable(found, skipped), map[int]string{}
	var open []string
	// which finding each line of open is
	var waiting []int
	for i, finding := range findings {
		switch {
		case edits[i] != nil:
			delete(missing, places[i])
		case missing[places[i]] != "":
			unproved[i] = missing[places[i]]
			result.unproved = cmp.Or(result.unproved, unproved[i])
		default:
			open, waiting = append(open, finding), append(waiting, i)
		}
	}
	result.notes = append(result.notes, self.unprovableNotes(findings, unproved)...)
	if self.template.Id == "dead-code" {
		if items, err = self.sweepItems(ctx, found, skipped); err != nil {
			return result, err
		}
		open, waiting = nil, nil
		for i, item := range items {
			// its pull request names it (§41.18)
			described[i].Signal = templateDeliveryLine(item.signal, 160)
			switch {
			case edits[i] != nil:
				// the person's yes leaves it in place
			case !item.open(self.apiChecked(item.file)):
				asked[i] = true
				rule, place, _ := strings.Cut(findings[i], " ")
				result.notes = append(result.notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteOwner, Rule: rule, Place: cmp.Or(templatePlaceText(item.file, item.line), templateResultText(place, self.settings.TemplateResultTextMaxCharCount)),
					Text: item.question(rule)})
			case item.signal != "":
				open, waiting = append(open, findings[i]+" (outside signal: "+item.signal+")"), append(waiting, i)
			default:
				open, waiting = append(open, findings[i]), append(waiting, i)
			}
		}
	}
	proposal := ""
	if len(findings) == 0 {
		noted := len(self.notes)
		proposal = self.proposal()
		result.notes = append(result.notes, self.notes[noted:]...)
	}
	templateNoteLines(result.notes, self.guard.base)
	if !self.fixes() {
		// it only checks: its observations say what it found, and no agent starts
		result.left = len(findings)
		return result, nil
	}
	if len(open) == 0 && len(edits) == 0 && proposal == "" {
		if len(findings) != 0 {
			// each is its owner's to answer, or has no evidence to be had, and no agent is asked
			result.observations, result.left = nil, len(findings)
		}
		return result, nil
	}
	if room.findings <= 0 || room.lines <= 0 {
		// its pull request has all it may hold, so the rest waits and no agent starts
		result.observations, result.left = nil, len(findings)
		return result, nil
	}
	waits := map[int]bool{}
	for _, i := range waiting {
		waits[i] = true
	}
	// the tools' own fixes first, and the agent for what is left of the findings and of the pull request's room (§41.8)
	tools, err := self.toolWork(ctx, base, found, result.observations, waits, skipped, paused, room)
	if err != nil {
		return result, err
	}
	left, most := open, room.findings
	if tools != nil {
		left, most = nil, room.findings-tools.fixed
		for i, line := range open {
			if !tools.gone[waiting[i]] && len(left) < most {
				left = append(left, line)
			}
		}
	}
	deadline, _ := ctx.Deadline()
	request := ProgramTemplateFixRequest{Start: maps.Clone(self.start), Goal: self.template.Goal, Why: self.template.Why, Done: self.template.Done, Instructions: self.template.Goal, Deadline: deadline,
		Failure: cmp.Or(strings.Join(left[:min(len(left), most)], "\n"), strings.Join(open[:min(len(open), room.findings)], "\n"), proposal)}
	if tools != nil {
		request.Start, request.Tools = maps.Clone(tools.tree), tools.tools
	}
	if below := result.score.below(recorded); self.template.Id == "mutation" && below != "" {
		request.Failure = below + "\n" + request.Failure
	}
	told, noted := result.notes, len(self.notes)
	if evidence := self.evidence; evidence != nil && evidence.Cell == self.cell && evidence.Cell.Template == self.template.Id && evidence.Cell.Manifest == self.template.Sha256 &&
		evidence.Cell.Model == self.template.Selection.Model && evidence.InstructionsAllowed() {
		request.Instructions = self.instructions
	}
	attempts := self.settings.templateDelivery().AttemptMaxCount
	for turn := 1; ; turn++ {
		tree := maps.Clone(self.guard.base)
		var candidate []*templateMachineReport
		// whether the agent had its attempts, or two of its changes were refused, and is asked no more
		spent := result.attempts == attempts || 2 <= len(result.refusals)
		// whether this is the tools' own work, which no agent touched
		alone := tools != nil && (len(left) == 0 || spent)
		if !alone && (spent || turn != 1 && len(open) == 0 && proposal == "") {
			// where every finding had the person's yes, there is no agent to try again
			break
		}
		if alone {
			// nothing is left for an agent, or nothing of its passed and what the tools fixed still stands
			tree, candidate = maps.Clone(tools.tree), tools.reports
			tools = nil
			if err := self.work.(templateToolWorkspace).toolTree(tree); err != nil {
				return result, err
			}
		} else if len(open) != 0 || proposal != "" {
			result.attempts++
			request.Attempt = result.attempts
			request.RemainingNanoUsd, request.Turns, err = self.meter(ctx)
			if err != nil {
				return result, err
			}
			request.Reply = &ProgramTemplateFixReply{}
			tree, err = self.work.Fix(ctx, request)
			for _, tried := range request.Reply.Refused {
				if !slices.Contains(result.outward, tried) {
					result.outward = append(result.outward, tried)
				}
			}
			var unread *templateUnreadWork
			var unfinished *templateOpenWork
			if errors.As(err, &unread) || errors.As(err, &unfinished) {
				// no check can take what it left, or can tell what it left out, which it hears as any failed attempt's
				// reason (§41.8)
				request.Failure, request.Reviewer = err.Error(), ""
				result.failures = append(result.failures, request.Failure)
				// what the attempt before it failed is no word on this one
				result.failed = ""
				if unfinished != nil {
					result.failed = unfinished.open
				}
				continue
			}
			if err != nil {
				return result, err
			}
			result.reply = request.Reply.Text
			tree = maps.Clone(tree)
			if tree == nil {
				return result, ErrProgramInvalid
			}
		}
		refusal := self.guard.review(tree)
		applied := map[int]bool{}
		if refusal == nil && len(edits) != 0 {
			next, grants, went := templateAnswerTree(tree, edits)
			if len(grants) != 0 {
				if err := self.work.(templateAnswerWorkspace).answer(next, grants); err != nil {
					return result, err
				}
				tree, applied, candidate = next, went, nil
			}
		}
		if candidate == nil && tools != nil && maps.Equal(tree, tools.tree) {
			// its agent left the tools' work as it was, which the checks read before it started
			candidate = tools.reports
		}
		if candidate == nil {
			if candidate, err = self.read(ctx, tree); err != nil {
				return result, err
			}
		}
		var explained bool
		var questions []ProgramTemplateRunNote
		questions, explained = templateQuestions(self.checks, candidate, skipped, result.reply, self.settings.TemplateResultTextMaxCharCount)
		templateNoteLines(questions, tree)
		result.notes = slices.Concat(told, self.notes[noted:], questions)
		if alone {
			// what the agent said of work that didn't pass is no word on this
			result.reply = ""
		}
		if len(findings) != 0 && self.flakyCrashes() == len(findings) {
			// none came back in time to prove a fix, so each is the person's to answer (K-117)
			result.observations, result.left = nil, len(findings)
			return result, nil
		}
		unchanged := maps.Equal(tree, self.guard.base)
		if unchanged && proposal != "" {
			// it was asked for properties and saw none worth adding
			return result, nil
		}
		if unchanged && explained {
			// it changed nothing and gave a reason for each finding: they are the person's to answer (§41.11)
			result.observations, result.left = nil, len(findings)
			return result, nil
		}
		if refusal == nil {
			refusal = templateEditRoom(self.guard.base, tree, room.lines)
		}
		if refusal == nil {
			refusal = templateLostTest(base, candidate)
		}
		if refusal == nil && self.leaves != nil {
			// the agent hears which file, before anything of it is kept (§41.11)
			if err := self.leaves(self.guard.base, tree); errors.Is(err, errTemplateSecret) {
				refusal = fmt.Errorf("refused: %w", err)
			} else if err != nil {
				return result, err
			}
		}
		if refusal != nil {
			request.Failure, request.Reviewer = refusal.Error(), ""
			result.refusals = append(result.refusals, request.Failure)
			if len(result.refusals) >= 2 && tools == nil {
				// The run's end names both refused attempts (§41.11).
				return result, fmt.Errorf("%s\n%w", result.refusals[0], refusal)
			}
			// what the tools fixed still goes on alone after a second one
			continue
		}
		if _, _, err := self.meter(ctx); err != nil {
			return result, err
		}
		var witness map[string]bool
		if !unchanged {
			witness, err = self.work.RegressionFailures(ctx, maps.Clone(self.guard.base), maps.Clone(tree))
			if err != nil {
				return result, err
			}
		}
		var added []string
		if self.template.Id == "mutation" || proposal != "" {
			// proved by its mutant below, or a property by the fault it catches, where any other template's test must
			// have failed on the base
			added = slices.DeleteFunc(templateNewTests(base, candidate), func(name string) bool { return witness[name] })
			witness = maps.Clone(witness)
			if witness == nil {
				witness = map[string]bool{}
			}
			for _, name := range added {
				witness[name] = true
			}
		}
		var failures []string
		counted := make([]*templateMachineReport, len(candidate))
		left := 0
		for i, report := range candidate {
			counted[i] = report.withoutStillSkipped(base[i])
			before, heldBefore := base[i].withoutPaused(self.checks[i], paused)
			after, held := counted[i].withoutPaused(self.checks[i], paused)
			// Still enforce CI. Never send the paused diagnostic to a fixer.
			if err := held.against(heldBefore, nil); err != nil {
				return result, ErrProgramStandingNotCovered
			}
			if err := after.against(before, witness); err != nil {
				failures = append(failures, self.checks[i].Tool+": "+err.Error())
			}
			if len(missing) != 0 {
				counted[i] = counted[i].standing(i, found[i], missing)
				after, _ = counted[i].withoutPaused(self.checks[i], paused)
			}
			if !self.suites[templateCheckName(self.checks[i])] {
				left += len(after.findings)
			}
		}
		atMost := "twenty"
		if room.findings != 20 {
			atMost = strconv.Itoa(room.findings)
		}
		fixed := len(findings) - left
		if proposal != "" {
			fixed = len(templateNewTests(base, candidate))
			if fixed <= 0 || fixed > room.findings {
				failures = append(failures, "add between one and "+atMost+" properties")
			}
		} else if fixed <= 0 || fixed > room.findings {
			failures = append(failures, "fix between one and "+atMost+" findings")
		}
		score := result.score
		if self.template.Id == "mutation" {
			if score = templateReportsScore(counted); recorded != nil || result.score != nil {
				if below := score.below(cmp.Or(recorded, result.score)); below != "" {
					failures = append(failures, below)
				}
			}
		}
		if len(failures) == 0 {
			if _, _, err := self.meter(ctx); err != nil {
				return result, err
			}
			crashes := self.crashEvidence(tree, candidate, witness)
			var evidence ProgramTemplateFinishEvidence
			prover := self.prover()
			switch {
			case self.template.Id == "dead-code", len(crashes) != 0 && len(crashes) == fixed && proposal == "":
				// a sweep's evidence and a fixed crash's are what the checks and the replays said already
				if holder, ok := self.work.(templateOwnEvidence); ok {
					err = holder.ownEvidence(ctx, self.guard.base, tree)
				}
			case prover != nil:
				proofs := &templateProofs{run: self, work: prover, tree: tree, base: base, candidate: candidate}
				evidence, err = self.proved(ctx, prover, proofs, self.fixedFindings(found, counted, skipped), proposal != "", added)
			default:
				evidence, err = self.work.FinishEvidence(ctx, maps.Clone(self.guard.base), maps.Clone(tree))
			}
			if err != nil {
				return result, err
			}
			proved := fixed
			switch self.template.Id {
			case "mutation":
				// the Harness's own counts, whatever the worker says of them
				if score != nil && result.score != nil {
					evidence.Weekly, evidence.Before, evidence.After = true, *cmp.Or(recorded, result.score), *score
				}
			case "properties":
				if proposal == "" && slices.ContainsFunc(evidence.Properties, func(property ProgramTemplatePropertyEvidence) bool { return property.Quiet }) {
					// a finding's fix commits the input that failed
					failures = append(failures, "missing regression evidence")
				}
				evidence.Crashes = crashes
			case "dead-code":
				if err := result.markFixed(self.checks, found, counted, skipped); err != nil {
					return nil, err
				}
				gone := make([]bool, len(items))
				for i := range gone {
					if gone[i] = result.observations[i].Fixed; gone[i] && applied[i] {
						// a suppression deletes nothing
						gone[i] = false
						proved--
					}
				}
				evidence.Deletions = self.sweepEvidence(items, gone, tree)
			}
			err = evidence.check(self.template.Id, tree, proved)
			if err == nil {
				err = evidence.checkNewTests(self.template.Id, added)
			}
			if err == nil && len(added) != 0 {
				result.mutants = slices.Clone(evidence.Mutants)
			}
			if err != nil {
				failures = append(failures, err.Error())
			}
		}
		if len(failures) != 0 {
			request.Failure, request.Reviewer = strings.Join(failures, "\n"), ""
			result.failures = append(result.failures, request.Failure)
			result.failed = templateFailedChecks(self.checks, counted, paused)
			result.checks = templateRunChecks(self.checks, found, counted, paused)
			continue
		}
		if request.RemainingNanoUsd, request.Turns, err = self.meter(ctx); err != nil {
			return result, err
		}
		counts := templateRunChecks(self.checks, found, counted, paused)
		again := result.review == nil && result.attempts < attempts && len(result.refusals) < 2 && (len(open) != 0 || proposal != "")
		given := request
		if given.Failure == "" || alone {
			// every finding had its person's yes, or the tools fixed what is gone, and no agent did any of it
			given.Failure, given.Reviewer = strings.Join(findings[:min(len(findings), room.findings)], "\n"), ""
		}
		if result.review, err = self.judged(ctx, tree, counts, result.reply, given, !again); err != nil {
			return result, err
		}
		if result.review.failed() && again {
			// one more attempt, with the reasons, among the run's own (§49.8)
			request.Failure, request.Reviewer = result.review.reasons(), result.review.Model
			result.failures = append(result.failures, templateReviewFailed)
			result.failed, result.checks = "", counts
			continue
		}
		if err := result.markFixed(self.checks, found, counted, skipped); err != nil {
			return nil, err
		}
		kept := result.observations[:0]
		for i, observation := range result.observations {
			if observation.Fixed {
				id := observation.FindingId
				described[i].Id = &id
				if applied[i] {
					// a suppression is no fix, for the check's health least of all
					observation.Fixed = false
					thread := edits[i].thread
					described[i].Id, described[i].Thread = nil, &thread
				}
				result.delivered = append(result.delivered, described[i])
			}
			// an owner's question says nothing about how useful the check is
			if !asked[i] {
				kept = append(kept, observation)
			}
		}
		result.observations = kept
		// every test passed on the finished work
		result.flaky = nil
		result.tree = tree
		result.standing = self.standing(counted, tree, missing)
		result.fixed = len(findings) - left
		result.left = left
		if proposal != "" {
			result.fixed, result.proposed = 0, fixed
			for _, name := range templateNewTests(base, candidate) {
				result.delivered = append(result.delivered, ProgramTemplateDeliveredFinding{Check: self.template.Id, Rule: templateAddedProperty, Text: templateDeliveryLine(name, 160)})
			}
		}
		if result.score = score; self.template.Id == "mutation" && score != nil {
			result.written = map[string]string{templateScorePath: score.text()}
		}
		result.checks = counts
		return result, nil
	}
	// What the checks counted on the last work, never what the agent said of it.
	result.ended = true
	lines := slices.Concat(result.refusals, result.failures)
	if result.failed != "" {
		lines = slices.Insert(lines, 0, result.failed)
	}
	return result, fmt.Errorf("Check failed: %s", strings.Join(lines, "\n"))
}
