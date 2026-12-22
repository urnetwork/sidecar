//go:build !ios_extension && !sidecar_http

// Independent checks of finished work (§31.7). Verification reads the actual
// workspace after the batch has settled. No command runs on a local device.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The outcome and its bounded evidence for agent_end.
type harnessOutcome struct {
	status string
	detail string
	// The test the Harness ran and what it printed, and what the other checks found, apart for the delivery reviewer
	// (§49.5). The detail above is one line for the person and the worker.
	test  harnessReviewEvidence
	other string
}

// Match an explicit command claim only when the report quotes its command.
var harnessCommandClaim = regexp.MustCompile("(?i)\\b(?:ran|executed)\\s+[\x60\"]([^\x60\"\n]+)[\x60\"]")

// Match only explicit claims, not arbitrary names in examples or links.
var harnessFileClaim = regexp.MustCompile("(?i)\\b(?:wrote|created|saved|updated|edited)\\s+(?:the file\\s+)?[\"'\x60]?([a-z0-9_./-]+\\.[a-z0-9_-]+)[\"'\x60]?(?:\\s*\\(?(\\d+) bytes?\\)?)?")

// A definite report of test success, checked only against an actual test.
var harnessTestClaim = regexp.MustCompile("(?i)\\b(?:tests (?:pass|passed|are passing)|all checks passed)\\b")

// The owning turn observes the native result after journaling the direct
// response or a completed job's notice. A queued job has no result yet.
func (self *harnessAgent) recordOutcome(result *harnessCallResult) {
	if result == nil || result.isError {
		return
	}
	self.amplifier.readback.add(result.readback)
	if result.writtenPath != "" {
		if self.amplifier.files == nil {
			self.amplifier.files = map[string]bool{}
		}
		self.amplifier.files[result.writtenPath] = true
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
	test := harnessReviewTest(command, output)
	if output.TimedOut || output.ExitCode == nil || *output.ExitCode != 0 {
		return harnessOutcome{status: "failed", detail: "tests failed\n" + output.Stderr + "\n" + output.Stdout, test: test}
	}
	return harnessOutcome{status: "passed", detail: "tests pass", test: test}
}

// Compare the last answer to the actual materialized files, not the write's
// requested contents. In particular, a later edit can repair an earlier write.
func (self *harnessAgent) outcome(ctx context.Context, report string) harnessOutcome {
	workspace := self.checkingWorkspace()
	var checked, failures []string
	guard := &self.amplifier
	files := make([]string, 0, len(guard.files))
	for name := range guard.files {
		files = append(files, name)
	}
	slices.Sort(files)
	parsed := false
	for _, name := range files {
		data, _, err := workspace.ReadFile(name, workspace.CapByteCount())
		if err == nil {
			var known bool
			known, err = harnessParseFile(name, data)
			parsed = parsed || known
		}
		if err != nil {
			failures = append(failures, err.Error())
		}
	}
	if parsed {
		checked = append(checked, "files parse")
	}
	for _, claim := range harnessFileClaim.FindAllStringSubmatch(report, -1) {
		name := claim[1]
		if self.profile == HarnessProfileEnclave && self.delivery.checkout != nil {
			if self.checkoutClaim(ctx, name, claim[2]) {
				checked = append(checked, "confirmed "+name)
			} else {
				failures = append(failures, "no verified write to "+name)
			}
			continue
		}
		data, _, err := workspace.ReadFile(name, workspace.CapByteCount())
		if err != nil || !guard.files[name] {
			failures = append(failures, "no recorded write to "+name)
		} else if claim[2] != "" && claim[2] != strconv.Itoa(len(data)) {
			failures = append(failures, fmt.Sprintf("%s has %d bytes", name, len(data)))
		} else {
			checked = append(checked, "confirmed "+name)
		}
	}
	test := self.spec.Test
	if test == "" && (len(guard.commands) > 0 || len(files) > 0 || harnessTestClaim.MatchString(report)) {
		test = self.repositoryTest
	}
	for _, claim := range harnessCommandClaim.FindAllStringSubmatch(report, -1) {
		if !guard.commands[sha256.Sum256([]byte(claim[1]))] && (self.profile != HarnessProfileEnclave || claim[1] != test) {
			failures = append(failures, "no recorded execution of "+claim[1])
		} else {
			checked = append(checked, "command confirmed")
		}
	}
	var tested harnessReviewEvidence
	other := slices.Clone(checked)
	if self.profile == HarnessProfileEnclave && test != "" {
		result := self.testOutcome(ctx, test)
		tested = result.test
		if result.status == "passed" {
			checked = append(checked, result.detail)
		} else {
			if harnessTestClaim.MatchString(report) {
				failures = append(failures, "the report claims the failing tests passed")
			}
			failures = append(failures, result.detail)
		}
	}
	if guard.readback.verified > 0 {
		verified := fmt.Sprintf("%d writes verified by readback", guard.readback.verified)
		checked, other = append(checked, verified), append(other, verified)
	}
	if guard.readback.different > 0 {
		failures = append(failures, fmt.Sprintf("%d writes differ on readback. Do not repeat an outward action.", guard.readback.different))
	}
	if guard.readback.unknown > 0 && len(failures) == 0 {
		return harnessOutcome{status: "none", detail: "A write could not be read back.", test: tested, other: "A write could not be read back."}
	}
	if len(failures) > 0 {
		return harnessOutcome{status: "failed", detail: harnessEvidence(self.harness.settings, strings.Join(failures, "\n"))}
	}
	if len(checked) > 0 {
		return harnessOutcome{status: "passed", detail: harnessEvidence(self.harness.settings, strings.Join(checked, ", ")),
			test: tested, other: harnessEvidence(self.harness.settings, strings.Join(other, ", "))}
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

// Allow one in-context repair per attempt. A new guided attempt starts at
// the prompt's journal point, retaining evidence but no failed conversation.
func (self *harnessAgent) verifyAnswer(ctx context.Context, reviews *harnessStepReviews, message *HarnessPiMessage, messages *[]*HarnessPiMessage) (bool, *harnessRunEnd) {
	guard := &self.amplifier
	guard.checks = self.outcome(ctx, message.Text())
	refused := ""
	if self.delivery.checkout != nil && guard.checks.status != "failed" && self.doneNamesOriginal(ctx) {
		// The edited copy of a test that done names passed. The run ends on
		// the test the person's run started with.
		checks := harnessOutcome{status: "failed", detail: "The checkout could not be read for the original tests."}
		if tree, err := self.checkoutTree(ctx); err == nil {
			checks = self.originalOutcome(ctx, tree)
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
			guard.checks = self.judge(ctx, message.Text(), evidence)
			if ctx.Err() != nil {
				return false, self.aborted()
			}
			if guard.checks.status != "failed" {
				return false, nil
			}
		} else if self.spec.Mentor != "" {
			question := "Check the answer against the task. Say PASS if it meets the criteria, otherwise give specific findings.\n" + HarnessUntrustedText("check", guard.checks.detail) + self.intentSections() + "\nDoes this deliver the goal? Which expectations of the person are missing? Identify any ask marked answered in error." + "\n" + HarnessUntrustedText("answer", message.Text())
			if advice, err := self.mentorAdvice(ctx, question, true); err == nil {
				if err := self.steerAmplifier(ctx, nil, advice, messages); err != nil {
					return false, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
				}
				if !strings.Contains(advice, "\nPASS\n") {
					return true, nil
				}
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
	text := "Check failed. Repair the result before delivering it." + refused + "\n" + HarnessUntrustedText("check evidence", guard.checks.detail)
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
