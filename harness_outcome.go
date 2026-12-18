//go:build !ios_extension && !sidecar_http

// Independent checks of finished work (§31.7). Verification reads the actual
// workspace after the batch has settled. No command runs on a local device.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// The outcome and its bounded evidence for agent_end.
type harnessOutcome struct {
	status string
	detail string
}

// Returns false for a file whose format this build cannot check. Both the
// pre-mutation gate and end-of-run check use exactly the same parsers.
func harnessParseFile(name string, data []byte) (bool, error) {
	var err error
	switch strings.ToLower(path.Ext(name)) {
	case ".md", ".markdown":
		err = harnessMarkdownLinks(data)
	case ".go":
		_, err = parser.ParseFile(token.NewFileSet(), name, data, parser.SkipObjectResolution)
	case ".json":
		var value json.RawMessage
		err = json.Unmarshal(data, &value)
	case ".yaml", ".yml":
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var node yaml.Node
			err = decoder.Decode(&node)
			if err == io.EOF {
				err = nil
				break
			}
			if err != nil {
				break
			}
		}
	default:
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("%s: %w", name, err)
	}
	return true, nil
}

// Check Markdown inline link destinations without following them. Ignore
// fenced code examples and balanced parentheses in a destination.
func harnessMarkdownLinks(data []byte) error {
	fence := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if fence != "" {
			if strings.HasPrefix(line, fence) {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			fence = line[:3]
			continue
		}
		for {
			_, after, found := strings.Cut(line, "](")
			if !found {
				break
			}
			depth := 1
			escaped := false
			for i, ch := range after {
				if escaped {
					escaped = false
					continue
				}
				switch ch {
				case '\\':
					escaped = true
				case '(':
					depth++
				case ')':
					depth--
				}
				if depth == 0 {
					dest := strings.TrimSpace(after[:i])
					if target, _, ok := strings.Cut(dest, " "); ok && !strings.HasPrefix(dest, "<") {
						dest = target
					}
					if _, err := url.Parse(strings.Trim(dest, "<>")); err != nil {
						return err
					}
					line = after[i+1:]
					break
				}
			}
			if depth != 0 {
				return fmt.Errorf("unclosed Markdown link")
			}
		}
	}
	return nil
}

// Match an explicit command claim only when the report quotes its command.
var harnessCommandClaim = regexp.MustCompile("(?i)\\b(?:ran|executed)\\s+[\x60\"]([^\x60\"\n]+)[\x60\"]")

// Match only explicit claims, not arbitrary names in examples or links.
var harnessFileClaim = regexp.MustCompile("(?i)\\b(?:wrote|created|saved|updated|edited)\\s+(?:the file\\s+)?[\"'\x60]?([a-z0-9_./-]+\\.[a-z0-9_-]+)[\"'\x60]?(?:\\s*\\(?(\\d+) bytes?\\)?)?")

// A definite report of test success, checked only against an actual test.
var harnessTestClaim = regexp.MustCompile("(?i)\\b(?:tests (?:pass|passed|are passing)|all checks passed)\\b")

// Record successful mutations only. Argument paths from refused tools do not
// expand the set the checker opens.
func (self *harnessAgent) recordOutcomes(message *HarnessPiMessage, results []*HarnessPiMessage) {
	for index, call := range message.ToolCalls() {
		if index >= len(results) || results[index].IsError() {
			continue
		}
		switch call.Name {
		case "web_fetch":
			self.keepPage(call.Arguments, results[index].Text())
		case "bash":
			var in harnessBashArgs
			if json.Unmarshal(call.Arguments, &in) == nil && in.Command != nil {
				self.amplifier.commands[sha256.Sum256([]byte(*in.Command))] = true
			}
		case "apply_patch":
			if edit, err := harnessParsePatch(call.Arguments); err == nil {
				self.amplifier.files[edit.Path] = true
			}
		case "write", "edit":
			var in struct{ Path string }
			if json.Unmarshal(call.Arguments, &in) == nil && in.Path != "" {
				self.amplifier.files[in.Path] = true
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
	if output.TimedOut || output.ExitCode == nil || *output.ExitCode != 0 {
		return harnessOutcome{status: "failed", detail: "tests failed\n" + output.Stderr + "\n" + output.Stdout}
	}
	return harnessOutcome{status: "passed", detail: "tests pass"}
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
	if self.profile == HarnessProfileEnclave && test != "" {
		result := self.testOutcome(ctx, test)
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
		checked = append(checked, fmt.Sprintf("%d writes verified by readback", guard.readback.verified))
	}
	if guard.readback.different > 0 {
		failures = append(failures, fmt.Sprintf("%d writes differ on readback. Do not repeat an outward action.", guard.readback.different))
	}
	if guard.readback.unknown > 0 && len(failures) == 0 {
		return harnessOutcome{status: "none", detail: "A write could not be read back."}
	}
	if len(failures) > 0 {
		return harnessOutcome{status: "failed", detail: harnessEvidence(self.harness.settings, strings.Join(failures, "\n"))}
	}
	if len(checked) > 0 {
		return harnessOutcome{status: "passed", detail: harnessEvidence(self.harness.settings, strings.Join(checked, ", "))}
	}
	return harnessOutcome{status: "none", detail: "no independently checkable result"}
}

// Allow one in-context repair per attempt. A new guided attempt starts at
// the prompt's journal point, retaining evidence but no failed conversation.
func (self *harnessAgent) verifyAnswer(ctx context.Context, reviews *harnessStepReviews, message *HarnessPiMessage, messages *[]*HarnessPiMessage) (bool, *harnessRunEnd) {
	guard := &self.amplifier
	guard.checks = self.outcome(ctx, message.Text())
	if ctx.Err() != nil {
		return false, self.aborted()
	}
	if guard.checks.status != "failed" {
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
	self.memory.failure = guard.checks.detail
	if guard.readback.different > 0 {
		return false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: guard.checks.detail}
	}
	text := "Check failed. Repair the result before delivering it.\n" + HarnessUntrustedText("check evidence", guard.checks.detail)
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
		names := make([]string, 0, len(guard.files))
		for name := range guard.files {
			names = append(names, name)
		}
		slices.Sort(names)
		text = fmt.Sprintf("Attempt %d. %s", guard.attempts, text)
		if len(names) > 0 {
			text += "\n" + HarnessUntrustedText("files touched", harnessEvidence(self.harness.settings, strings.Join(names, "\n")))
		}
	}
	reviews.consult(self, text)
	if err := self.steerAmplifier(ctx, point, text, messages); err != nil {
		return false, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
	}
	return true, nil
}
