//go:build !ios_extension

// The drafting recipient and maximum cost for its two private sessions
// plus all additional comparisons. Omission keeps the original arms only.
package sidecar

import (
	"fmt"
	"strings"
)

// The model here is independent of the original worker and the delivery
// reviewer. Its amount is extra within this approval's total run ceiling.
type ProgramTemplateDraftQuote struct {
	Model             string `json:"model"`
	Label             string `json:"label"`
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	ExtraNanoUsd      uint64 `json:"extra_nano_usd"`
}

// Reject suggestions and padded names before consulting an offer or
// displaying a signed quote on an approving device.
func programTemplateDraftChoice(model string, settings *ProgramActionSettings) bool {
	return model != "auto" && model != "none" && model == strings.TrimSpace(model) &&
		programActionText("the drafting model", model, settings, false, false) == nil
}

// A title, suggestion or worker's acknowledgment cannot turn drafts on.
func (self *ProgramTemplateDraftQuote) check(template, model string, settings *ProgramActionSettings) error {
	if self == nil {
		if model != "" {
			return ErrProgramActionInvalid
		}
		return nil
	}
	if template != "evals" || self.Model != model || !programTemplateDraftChoice(model, settings) || !programStandingLabelKnown(self.Label) {
		return ErrProgramActionInvalid
	}
	if self.Label == programStandingLabelNone {
		if !strings.HasPrefix(self.DisclosureId, "inference:") || self.DisclosureId == "inference:" || self.DisclosureVersion == 0 {
			return ErrProgramActionInvalid
		}
		return programActionText("the drafting disclosure", self.DisclosureId, settings, false, false)
	}
	if self.DisclosureId != "" || self.DisclosureVersion != 0 {
		return ErrProgramActionInvalid
	}
	return nil
}

// Every approving device reconstructs this line from the signed body.
func (self *ProgramTemplateDraftQuote) line(library, practice string) string {
	line := fmt.Sprintf("Drafts use %s (%s). Two private sessions and comparisons add up to %s per run.", self.Model, self.Label, approvalComputeUsd(self.ExtraNanoUsd))
	if library != "" {
		line = fmt.Sprintf("Teaches the agents %s: %s (%s) writes one skill from its source and failed runs, for up to %s per run. A skill that helps is proposed as a pull request and waits for you.",
			library, self.Model, self.Label, approvalComputeUsd(self.ExtraNanoUsd))
	}
	if practice != "" {
		line = fmt.Sprintf("Practices the skill %s: %s (%s) reads the repository and drafts tasks for it, for up to %s a task. They are proposed as a pull request, and none counts before you merge it.",
			practice, self.Model, self.Label, approvalComputeUsd(self.ExtraNanoUsd))
	}
	if self.DisclosureId != "" {
		line += fmt.Sprintf(" This acknowledges disclosure %s version %d for these drafts alone.", self.DisclosureId, self.DisclosureVersion)
	}
	return line
}
