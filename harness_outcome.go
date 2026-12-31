//go:build !ios_extension && !sidecar_http

// Independent checks of finished work (§31.7). Verification reads the actual
// workspace after the batch has settled. No command runs on a local device.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// The outcome and its bounded evidence for agent_end.
type harnessOutcome struct {
	status string
	detail string
	// The test the Harness ran and what it printed, and what the other checks found, apart for the delivery reviewer
	// (§49.5). The detail above is one line for the person and the worker.
	test  harnessReviewEvidence
	other string
	// Why the test never ran, "go is not installed", empty where it did.
	missing string
	// Of a failure, what the report claims and the run doesn't show, in the Harness's own words, and what else was found. The
	// detail above holds both.
	claims, found string
}

// Match an explicit command claim only when the report quotes its command.
var harnessCommandClaim = &lazyRegexp{expression: "(?i)\\b(?:ran|executed)\\s+[\x60\"]([^\x60\"\n]+)[\x60\"]"}

// Match only explicit claims, not arbitrary names in examples or links.
var harnessFileClaim = &lazyRegexp{expression: "(?i)\\b(?:wrote|created|saved|updated|edited)\\s+(?:the file\\s+)?[\"'\x60]?([a-z0-9_./-]+\\.[a-z0-9_-]+)[\"'\x60]?(?:\\s*\\(?(\\d+) bytes?\\)?)?"}

// A definite report of test success, checked only against an actual test.
var harnessTestClaim = &lazyRegexp{expression: "(?i)\\b(?:tests (?:pass|passed|are passing)|all checks passed)\\b"}

// What the checks of a guest's work say in place of a test's result.
const harnessGuestUntested = "the repository's test was not run, since this work is for a teammate"

// The owning turn observes the native result after journaling the direct
// response or a completed job's notice. A queued job has no result yet.
func (self *harnessAgent) recordOutcome(result *harnessCallResult) {
	if result == nil {
		return
	}
	if result.hidesWrites() {
		self.written.hide()
	}
	if result.isError {
		if result.commandStarted {
			// what it did before it was stopped or failed stands in the workspace, though it is no command that ran
			self.commandCount++
		}
		if result.unparsedPath != "" {
			self.noteRefused(result.unparsedPath)
			self.keepUntouched(result.unparsedPath, result.unparsedOver)
			self.recordRefusals()
		}
		return
	}
	self.written.noteRan(result)
	self.amplifier.readback.add(result.readback)
	self.summaryFacts.completed(result.writtenPath, result.executed)
	if result.writtenPath != "" {
		if self.amplifier.files == nil {
			self.amplifier.files = map[string]bool{}
		}
		self.amplifier.files[result.writtenPath] = true
		if held, err := harnessWorkspacePath(result.writtenPath); err == nil {
			self.noteWritten(held)
			self.recordRefusals()
		}
		self.memory.repair.changed(result.writtenPath)
	}
	if call := result.executed; call != nil {
		switch call.Name {
		case "read":
			if result.builtIn && result.keep {
				self.keepRubricSource(call.Arguments, result.text)
			}
		case "web_fetch":
			self.keepPage(call.Arguments, result.text)
		case harnessToolBash:
			var in harnessBashArgs
			if json.Unmarshal(call.Arguments, &in) == nil && in.Command != nil {
				if self.amplifier.commands == nil {
					self.amplifier.commands = map[[sha256.Size]byte]bool{}
				}
				self.amplifier.commands[sha256.Sum256([]byte(*in.Command))] = true
				self.commandCount++
			}
		}
	}
}

// Runs a configured test in the same container, with the same privacy gate,
// taint, cancellation and output bounds as a bash call. The command comes from
// the person's spec, never from a tool response or the model's report.
func (self *harnessAgent) testOutcome(ctx context.Context, command string) harnessOutcome {
	output, err := self.enclaveCheck(ctx, command, true)
	if err != nil {
		return harnessOutcome{status: "failed", detail: err.Error()}
	}
	return harnessTestOutcome(command, output)
}

// What a configured test's output says of the files it ran on.
func harnessTestOutcome(command string, output *harnessBashResult) harnessOutcome {
	test := harnessReviewTest(command, output)
	if output.TimedOut || output.ExitCode == nil || *output.ExitCode != 0 {
		failed := harnessOutcome{status: "failed", detail: "tests failed\n" + output.Stderr + "\n" + output.Stdout, test: test}
		if program := harnessTestProgram(command); !output.TimedOut && output.ExitCode != nil && *output.ExitCode == harnessExitNotFound &&
			strings.Contains(output.Stderr, program+": command not found") {
			failed.missing = program + " is not installed"
		}
		return failed
	}
	return harnessOutcome{status: "passed", detail: "tests pass", test: test}
}

// What a shell answers for a program it doesn't find.
const harnessExitNotFound = 127

// The program a test command starts with, "go" of "cd app && CGO_ENABLED=0 go test ./...".
func harnessTestProgram(command string) string {
	_, rest, _ := harnessCommandDirectory(command)
	for _, word := range strings.Fields(rest) {
		if !strings.Contains(word, "=") {
			return word
		}
	}
	return rest
}

// What one check of a run's work found, in the words the run's check carries.
type harnessCheckFinding struct {
	// The file's name where a parser read it whole.
	parsed   string
	checked  []string
	failures []string
	// What the report claims and the run doesn't show. Nothing in it comes from a file or a program's output, and it quotes
	// the name of a file alone.
	claims []string
	// The test's command and output, for the delivery reviewer.
	test harnessReviewEvidence
	// See harnessOutcome.
	missing string
}

// Compare the last answer to the actual materialized files, not the write's
// requested contents. In particular, a later edit can repair an earlier write.
// Every check starts at once beside the others (§34.10), and the run waits for all of them.
func (self *harnessAgent) outcome(ctx context.Context, report string) harnessOutcome {
	workspace := self.checkingWorkspace()
	guard := &self.amplifier
	files := slices.Sorted(maps.Keys(guard.files))
	test := self.spec.Test
	if test == "" && (len(guard.commands) > 0 || len(files) > 0 || harnessTestClaim.MatchString(report)) {
		test = self.repositoryTest
	}
	untested := test != "" && self.worksForGuest()
	if untested {
		// a guest can have had the test written, and it would run in the agents' container with nobody's limit
		test = ""
	}
	observe := func(name string, check func() harnessCheckFinding) harnessCheckFinding {
		if seen := self.harness.outcomeCheck; seen != nil {
			seen(ctx, name, false)
			defer seen(ctx, name, true)
		}
		return check()
	}
	parses := make([]harnessCheckFinding, len(files))
	var reported, tested harnessCheckFinding
	starts := []func(){func() {
		reported = observe("report", func() harnessCheckFinding { return self.reportFinding(ctx, workspace, report, test) })
	}}
	if self.profile == HarnessProfileEnclave && test != "" {
		starts = append(starts, func() {
			tested = observe("test", func() harnessCheckFinding { return self.testFinding(ctx, test, report) })
		})
	}
	var next atomic.Int64
	for range min(len(files), max(1, self.harness.settings.CheckParseCount)) {
		starts = append(starts, func() {
			for index := int(next.Add(1)) - 1; index < len(files); index = int(next.Add(1)) - 1 {
				name := files[index]
				parses[index] = observe(name, func() harnessCheckFinding { return harnessFileFinding(workspace, name) })
			}
		})
	}
	var checks sync.WaitGroup
	var open atomic.Int64
	open.Store(int64(len(starts)))
	ready := make(chan struct{})
	for _, start := range starts {
		checks.Go(func() {
			defer func() {
				if open.Add(-1) == 0 {
					close(ready)
				}
			}()
			start()
		})
	}
	// the report alone is read from memory: only a command or a file is waited for
	if len(starts) > 1 {
		if err := self.harness.Wait(ctx, &HarnessWait{Row: "K-93", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsAgent, On: "the checks of the finished work",
			RunId: self.run.Id(), AgentId: self.id}, ready, nil); err != nil && ctx.Err() == nil {
			self.harness.log.Warningf("[harness]the wait on a run's checks did not register: %v", err)
		}
	}
	// each check ends with ctx, and none may read a workspace its agent has reclaimed
	checks.Wait()

	var checked, failures, claims, parsed []string
	for _, finding := range parses {
		if finding.parsed != "" {
			parsed = append(parsed, finding.parsed)
		}
		failures = append(failures, finding.failures...)
	}
	checked, failures, claims = append(checked, reported.checked...), append(failures, reported.failures...), append(reported.claims, tested.claims...)
	// what the delivery reviewer reads beside the test's own output
	other := slices.Clone(checked)
	checked, failures = append(checked, tested.checked...), append(failures, tested.failures...)
	if guard.readback.verified > 0 {
		verified := guard.readback.verifiedText()
		checked, other = append(checked, verified), append(other, verified)
	}
	if len(parsed) > 0 {
		parse := "files parse (" + strings.Join(parsed, ", ") + ")"
		checked, other = append(checked, parse), append(other, parse)
	}
	if guard.readback.different > 0 {
		failures = append(failures, guard.readback.differenceText())
	}
	if guard.readback.unknown > 0 && len(failures)+len(claims) == 0 {
		return harnessOutcome{status: "none", detail: "A write could not be read back.", test: tested.test, other: "A write could not be read back."}
	}
	if len(failures)+len(claims) > 0 {
		return harnessOutcome{status: "failed", detail: harnessEvidence(self.harness.settings, strings.Join(append(slices.Clone(claims), failures...), "\n")),
			claims: harnessEvidence(self.harness.settings, strings.Join(claims, "\n")), found: harnessEvidence(self.harness.settings, strings.Join(failures, "\n"))}
	}
	if tested.missing != "" {
		// the work may be right, but nothing has shown it, whatever else was checked
		checked = append(checked, "the tests could not run: "+tested.missing)
		return harnessOutcome{status: "none", detail: harnessEvidence(self.harness.settings, strings.Join(checked, ", ")),
			test: tested.test, other: harnessEvidence(self.harness.settings, strings.Join(checked, ", ")), missing: tested.missing}
	}
	if untested {
		// what a teammate's work was checked by is no pass while its test was not run
		detail := harnessEvidence(self.harness.settings, strings.Join(append(checked, harnessGuestUntested), ", "))
		return harnessOutcome{status: "none", detail: detail, other: detail}
	}
	if len(checked) > 0 {
		return harnessOutcome{status: "passed", detail: harnessEvidence(self.harness.settings, strings.Join(checked, ", ")),
			test: tested.test, other: harnessEvidence(self.harness.settings, strings.Join(other, ", "))}
	}
	return harnessOutcome{status: "none", detail: "no independently checkable result", other: "no independently checkable result"}
}

// The files a failed attempt touched, for the attempt after it, which reads none of its conversation (§31.9).
func (self *harnessAgent) touchedText(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return "\n" + HarnessUntrustedText("files touched", harnessEvidence(self.harness.settings, strings.Join(names, "\n")))
}

// Reads one file the run wrote as it stands and parses it where this build knows its type. A file the run has since moved
// or deleted has nothing to parse, and the report's check answers for one the report still names.
func harnessFileFinding(workspace *harnessWorkspace, name string) harnessCheckFinding {
	data, _, err := workspace.ReadFile(name, workspace.CapByteCount())
	if errors.Is(err, fs.ErrNotExist) {
		return harnessCheckFinding{}
	}
	known := false
	if err == nil {
		known, err = harnessParseFile(name, data)
	}
	if err != nil {
		return harnessCheckFinding{failures: []string{err.Error()}}
	}
	if !known {
		return harnessCheckFinding{}
	}
	return harnessCheckFinding{parsed: name}
}

// Holds the report's claims about files and commands to what the run did. The test's own command is its own check.
func (self *harnessAgent) reportFinding(ctx context.Context, workspace *harnessWorkspace, report, test string) harnessCheckFinding {
	guard := &self.amplifier
	var finding harnessCheckFinding
	for _, claim := range harnessFileClaim.FindAllStringSubmatch(report, -1) {
		name := claim[1]
		if self.profile == HarnessProfileEnclave && self.delivery.checkout != nil {
			if self.checkoutClaim(ctx, name, claim[2]) {
				finding.checked = append(finding.checked, "confirmed "+name)
			} else {
				finding.claims = append(finding.claims, "no verified write to "+name)
			}
			continue
		}
		if isKnown, failure := self.fileClaim(workspace, name, claim[2]); failure != "" {
			finding.claims = append(finding.claims, failure)
		} else if isKnown {
			finding.checked = append(finding.checked, "confirmed "+name)
		}
	}
	for _, claim := range harnessCommandClaim.FindAllStringSubmatch(report, -1) {
		if !guard.commands[sha256.Sum256([]byte(claim[1]))] && !self.written.isRun(claim[1]) && (self.profile != HarnessProfileEnclave || claim[1] != test) {
			finding.failures = append(finding.failures, "no recorded execution of "+claim[1])
		} else {
			finding.checked = append(finding.checked, "command confirmed")
		}
	}
	return finding
}

// Runs the task's test, whose failure also refutes a report that claims it passed. A test whose program the enclave lacks
// says nothing of the work, and no repair of the work can change it (§42.15).
func (self *harnessAgent) testFinding(ctx context.Context, test, report string) harnessCheckFinding {
	result := self.testOutcome(ctx, test)
	if result.status == "passed" {
		return harnessCheckFinding{checked: []string{result.detail}, test: result.test}
	}
	finding := harnessCheckFinding{test: result.test}
	if result.missing != "" && !harnessTestClaim.MatchString(report) {
		finding.missing = result.missing
		return finding
	}
	if harnessTestClaim.MatchString(report) {
		finding.claims = append(finding.claims, "the report claims the failing tests passed")
	}
	finding.failures = append(finding.failures, result.detail)
	return finding
}

// What a delivery says of a consult that ended with no review.
const harnessReviewMissing = "The mentor review did not arrive."

// Notes that the delivery consult ended with no review, so the run's end says so wherever the consult fell. A consult the
// person turned off is no missing review.
func (self *harnessAgent) missedReview() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.spec.Mentor == "" || self.mentor.off {
		return false
	}
	self.mentor.missed = true
	return true
}

// Whether the one delivery consult already ended with no review, at the first pass.
func (self *harnessAgent) reviewMissed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.mentor.missed && !self.mentor.off
}

// Leaves the run on its own checks when the delivery consult ends without a review, and says so (K-92). A second consult
// the cap refused after the first arrived is no missing review.
func (self *harnessAgent) withoutReview(checks harnessOutcome, err error) harnessOutcome {
	if errors.Is(err, errHarnessMentorConsults) && !self.reviewMissed() || !self.missedReview() {
		return checks
	}
	checks.detail = strings.TrimSuffix(checks.detail, ".") + ". " + harnessReviewMissing
	if checks.claims != "" {
		checks.claims += "\n" + harnessReviewMissing
	}
	return checks
}

// Allow one in-context repair per attempt. A new guided attempt starts at
// the prompt's journal point, retaining evidence but no failed conversation.
func (self *harnessAgent) verifyAnswer(ctx context.Context, reviews *harnessStepReviews, message *HarnessPiMessage, messages *[]*HarnessPiMessage) (bool, *harnessRunEnd) {
	guard := &self.amplifier
	if self.template != nil {
		// the runner reads the template's checks on the finished work and sends a failure back itself (§41.8), and only
		// work that passed them goes to the run's reviewer (§49.6, program_template_judge.go)
		guard.checks = harnessOutcome{status: "none", detail: "the template's checks decide"}
		return false, nil
	}
	guard.checks = self.withWaiting(self.withUnpushed(ctx, self.withRefused(self.withoutPins(ctx, self.outcome(ctx, message.Text())))), message.Text())
	refused := ""
	if self.delivery.checkout != nil && guard.checks.status != "failed" && !self.checkoutUntouched(ctx) {
		// The edited copy of a test that done names passed. The run ends on
		// the test the person's run started with.
		checks := harnessOutcome{status: "failed", detail: "The checkout could not be read for the original tests."}
		if named, err := self.doneNamesOriginal(ctx); err == nil && !named {
			checks = harnessOutcome{}
		} else if err == nil {
			if tree, err := self.checkoutTree(ctx); err == nil {
				checks = self.originalOutcome(ctx, tree)
			}
		}
		if checks.status == "failed" {
			guard.checks, refused = checks, "\n"+harnessOriginalRepair
		}
	}
	if ctx.Err() != nil {
		return false, self.aborted()
	}
	if guard.checks.status != "failed" {
		if self.reviewer != nil {
			if self.reviewer.delivered {
				if self.reviewer.last == nil || !self.reviewer.last.Verdict.Pass {
					return false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: "Didn't pass review", delivery: self.reviewer.last}
				}
				// A delivery receipt needs no new check. A later pass
				// changing the files needs one within the original hold.
				if self.reviewer.sameFiles(ctx) {
					return false, nil
				}
			}
			return self.reviewer.delivery(ctx, message.Text(), nil, messages)
		}
		if evidence := self.rubricEvidence(message.Text()); evidence != "" {
			if grade := self.gradedPass(); grade != nil {
				// one grader call for the first pass and the run's result (§42.13)
				guard.checks = self.withGrade(ctx, guard.checks, grade)
			} else {
				guard.checks = self.judge(ctx, message.Text(), evidence)
			}
			if ctx.Err() != nil {
				return false, self.aborted()
			}
			if guard.checks.status != "failed" {
				return false, nil
			}
		} else if self.pairedMentor() != "" {
			question := "Check the answer against the task. Say PASS if it meets the criteria, otherwise give specific findings."
			if self.memory.vault != (Id{}) && self.mayRemember() {
				question += harnessMemoryApproachAsk
			}
			question += "\n" + HarnessUntrustedText("check", guard.checks.detail) + self.changesSection() + self.intentSections() + "\nDoes this deliver the goal? Which expectations of the person are missing? Identify any ask marked answered in error." + self.asksCheckedAsk() + "\n" + HarnessUntrustedText("answer", message.Text())
			self.reviewNewMarks()
			advice, err := self.mentorAdvice(ctx, question, true)
			if ctx.Err() != nil {
				return false, self.aborted()
			}
			if err != nil {
				guard.checks = self.withoutReview(guard.checks, err)
			} else {
				self.threadCheck.refuteAsks(harnessMentorUnanswered(advice), strings.Contains(advice, "\nPASS\n"))
				self.threadCheck.marksChecked()
				if err := self.steerAmplifier(ctx, nil, advice, messages); err != nil {
					return false, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				if !strings.Contains(advice, "\nPASS\n") {
					return true, nil
				}
				self.memory.approach = harnessMentorApproach(advice)
			}
		}
		if guard.checks.status != "failed" {
			return false, nil
		}
	}
	if self.memory.repair.failed == "" {
		self.memory.repair.failed = guard.checks.detail
	}
	if guard.readback.different > 0 {
		return false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: guard.checks.detail}
	}
	text := "Check failed. Repair the result before delivering it." + refused
	found := guard.checks.detail
	if guard.checks.claims != "" {
		// the Harness's own words are no text of a stranger's, which the model is told not to act on
		text += "\n" + guard.checks.claims
		found = guard.checks.found
	}
	if found != "" {
		text += "\n" + HarnessUntrustedText("check evidence", found)
	}
	var point *harnessTurnPoint
	if !guard.repairing {
		guard.repairing = true
	} else {
		guard.repairing = false
		if guard.attempts < self.harness.settings.CheckAttemptCount && !guard.fallback {
			guard.attempts++
		} else if model := self.spec.Fallback; !guard.fallback && model != "" && model != self.currentModel() {
			if err := self.SetModel(model); err != nil {
				return false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: err.Error()}
			}
			guard.fallback = true
			text = "Switching to the configured fallback " + model + ".\n" + text
		} else {
			if end := self.guardStop(ctx, HarnessStopCheckFailed, guard.checks.detail); end != nil {
				return false, end
			}
			guard.attempts = 1
		}
		if self.controls.FreshRetries.enabled(!self.weakHarness()) {
			point = guard.start
		}
		guard.calls = nil
		guard.detections = 0
		guard.firstLoop = nil
		text = fmt.Sprintf("Attempt %d. %s", guard.attempts, text) + self.touchedText(slices.Sorted(maps.Keys(guard.files)))
	}
	text += self.matchingRepair(ctx, self.memory.repair.failed)
	reviews.consult(self, text)
	if err := self.steerAmplifier(ctx, point, text, messages); err != nil {
		return false, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
	}
	return true, nil
}
