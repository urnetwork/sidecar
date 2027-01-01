//go:build !ios_extension

// The page's lines of a device's own action (QD-1675), whose stored lines are English: the values of the body this
// device read back, each by an id, in their place. What the body does not hold in plain words, a run's id, is for
// support. A body that does not read keeps the stored lines, and the page says why Approve is missing.
//
// A value nothing changes. Safe for concurrent use. On every leg but the ios_extension legs, as the render is.

package sidecar

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Puts said in the place of the named lines, which hold the same in English.
func (self *approvalComputeRenderer) deviceLines(said []*ApprovalLine, names ...string) {
	self.render.Lines = slices.Concat(slices.DeleteFunc(self.render.Lines, func(line *ApprovalLine) bool {
		return slices.Contains(names, line.Name)
	}), said)
}

// Lines read out of a body, in order. Each value is escaped as the render escapes the line it stands in.
type approvalBodyLines struct {
	lines []*ApprovalLine
	// The entry the next lines belong to, 0 for none.
	entry int
}

// Adds one line; content for an id with no kind of its own.
func (self *approvalBodyLines) add(id string, name string, values ...*ApprovalNoteValue) *ApprovalLine {
	line := &ApprovalLine{Id: id, Name: name, Entry: self.entry, Values: values}
	self.lines = append(self.lines, line)
	return line
}

// Adds a line of text; none for an empty one.
func (self *approvalBodyLines) text(id string, name string, texts ...string) *ApprovalLine {
	values := []*ApprovalNoteValue{}
	for _, text := range texts {
		if text != "" {
			values = append(values, approvalContent(id, strings.Join(ApprovalUntrustedLines(text), "\n")))
		}
	}
	if len(values) == 0 {
		return &ApprovalLine{}
	}
	return self.add(id, name, values...)
}

// Adds a line of a named choice, whose name in English is text.
func (self *approvalBodyLines) word(id string, name string, word string, text string) {
	self.add(id, name, &ApprovalNoteValue{Id: word, Kind: ApprovalValueWord, Text: text})
}

// Adds a line of a count; none for zero.
func (self *approvalBodyLines) count(id string, name string, count int) {
	if 0 < count {
		self.add(id, name, &ApprovalNoteValue{Id: id, Kind: ApprovalValueCount, Number: int64(count)})
	}
}

// Adds a line that support alone reads: an id or a hash.
func (self *approvalBodyLines) support(name string, text string) {
	self.add("", name, &ApprovalNoteValue{Kind: ApprovalValueCode, Text: text}).Support = true
}

// Kind 31's lines: what would be sent and the result it rests on, who read that, what they found and what else they
// checked, and until when it can be sent.
func (self *DeliveryReviewApproval) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	said.text(ApprovalLineContent, "review.preview", strings.Join(deliveryReviewPreviewLines(self.Preview), "\n")).Outside = true
	said.text(ApprovalLineResult, "review.result", self.Result).Outside = true
	verdict := &self.Review.Verdict
	// the parse took no other severity of a review that failed
	said.word(ApprovalLineSeverity, "review.severity", map[string]string{"major": ApprovalWordMajor, "blocker": ApprovalWordBlocker}[verdict.Severity],
		verdict.Severity)
	for i, reason := range verdict.Reasons {
		name := "review.reasons[" + strconv.Itoa(i) + "]"
		if 1 < len(verdict.Reasons) {
			said.entry = i + 1
		}
		said.text(ApprovalLineCriterion, name+".criterion", reason.Criterion).Outside = true
		said.text(ApprovalLineFinding, name+".finding", reason.Finding).Outside = true
		said.text(ApprovalLineEvidence, name+".evidence", reason.Evidence).Outside = true
	}
	said.entry = 0
	met := slices.DeleteFunc(slices.Clone(verdict.Criteria), func(criterion string) bool {
		return slices.ContainsFunc(verdict.Reasons, func(reason HarnessReviewReason) bool { return reason.Criterion == criterion })
	})
	said.text(ApprovalLineCriterionMet, "review.criteria", met...).Outside = true
	said.text(ApprovalLineReviewer, "review.model", self.Review.Model)
	if self.Review.Cost != 0 {
		said.add(ApprovalLineReviewCost, "review.cost", approvalLineUsd(ApprovalLineReviewCost, self.Review.Cost))
	}
	said.add(ApprovalLineAnswerBy, "review.expires", &ApprovalNoteValue{Id: ApprovalLineAnswerBy, Kind: ApprovalValueTime, Number: self.ExpiresMillis})
	said.support("review.run", self.RunId.String())
	said.support("review.call", self.CallId.String())
	said.support("review.action_sha256", self.ActionSha256.String())
	said.support("review.created", time.UnixMilli(self.CreatedMillis).UTC().Format(time.RFC3339))
	return said.lines
}

// Kind 24's lines where it is a task for an attached session, out of the lines approvalHarnessReviewCheck passed: which
// session of whose harness, what may run there and how the task meets the work it has.
func approvalHarnessPageLines(stored []string) []*ApprovalLine {
	fields := map[string]string{}
	for i, label := range approvalHarnessLabels {
		fields[label] = strings.TrimPrefix(stored[i], label+" = ")
	}
	said := &approvalBodyLines{}
	said.word(ApprovalLineMode, "task.mode", map[string]string{"1 request": ApprovalWordNewTask, "2 steer": ApprovalWordIntoRunning,
		"3 follow_up": ApprovalWordAfterwards}[fields["Mode"]], fields["Mode"])
	said.word(ApprovalLineWhenBusy, "task.when_busy", map[string]string{"auto": ApprovalWordItDecides, "queue": ApprovalWordWaits,
		"new_session": ApprovalWordNewSession}[fields["When busy"]], fields["When busy"])
	said.text(ApprovalLineDevice, "task.device", fields["Device"])
	said.text(ApprovalLineHarness, "task.harness", fields["Harness"])
	said.text(ApprovalLineSession, "task.session", fields["Session"])
	said.text(ApprovalLineProject, "task.project", fields["Project"])
	said.text(ApprovalLineAgent, "task.agent", fields["Agent"])
	said.text(ApprovalLineModel, "task.model", fields["Model"])
	said.text(ApprovalLineEffort, "task.effort", fields["Effort"])
	if fields["Directory"] == "session directory" {
		said.word(ApprovalLineFolder, "task.directory", ApprovalWordSessionFolder, fields["Directory"])
	} else {
		said.text(ApprovalLineFolder, "task.directory", fields["Directory"])
	}
	said.text(ApprovalLinePermissions, "task.permissions", fields["Permissions"])
	said.word(ApprovalLineReadOnly, "task.read_only", map[string]string{"true": ApprovalWordYes, "false": ApprovalWordNo}[fields["Read only"]],
		fields["Read only"])
	said.support("task.run", fields["Run"])
	said.support("task.route_review", fields["Route review"])
	return said.lines
}

// An amount of nano-USD.
func approvalLineUsd(id string, amount uint64) *ApprovalNoteValue {
	return &ApprovalNoteValue{Id: id, Kind: ApprovalValueAmount, Number: int64(amount), Text: approvalCurrencyUsd}
}
