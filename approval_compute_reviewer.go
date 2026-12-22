//go:build !ios_extension

// The standing approval binds each selected reviewer separately. An older
// signed card retains its bytes, without granting any new provider.
package sidecar

import (
	"fmt"
	"strings"
)

// What a card and a sheet say when Auto had only the worker's family to pick from (§49.9).
const programReviewerSameFamilyText = "Same family as the worker: no other is allowed here."

// The named model underneath the switch and the charge for one check.
// A schedule holds two such checks from each agent's run allowance.
type ProgramStandingReviewer struct {
	Choice            string `json:"choice,omitempty"`
	Model             string `json:"model,omitempty"`
	Label             string `json:"label,omitempty"`
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	WorstCaseNanoUsd  uint64 `json:"worst_case_nano_usd,omitempty"`
	SameFamily        bool   `json:"same_family,omitempty"`
}

// The legacy absence and a person's explicit off are distinct. Neither
// may carry a recipient, a cost or a provider's disclosure.
func (self ProgramStandingReviewer) check(settings *ProgramActionSettings) error {
	switch self.Choice {
	case "", "none":
		if self != (ProgramStandingReviewer{Choice: self.Choice}) {
			return fmt.Errorf("%w: inactive reviewer carries a model", ErrProgramActionInvalid)
		}
		return nil
	case "auto", "named":
	default:
		return fmt.Errorf("%w: unknown reviewer switch", ErrProgramActionInvalid)
	}
	if err := programActionText("a reviewer's model", self.Model, settings, false, false); err != nil {
		return err
	}
	if !programStandingLabelKnown(self.Label) || self.Model == "auto" || self.Model == "none" {
		return fmt.Errorf("%w: unknown reviewer model or label", ErrProgramActionInvalid)
	}
	if self.Label == programStandingLabelNone {
		if !strings.HasPrefix(self.DisclosureId, "inference:") || strings.TrimPrefix(self.DisclosureId, "inference:") == "" || self.DisclosureVersion == 0 {
			return fmt.Errorf("%w: a reviewer without its disclosure", ErrProgramActionInvalid)
		}
		return programActionText("a reviewer's disclosure", self.DisclosureId, settings, false, false)
	}
	if self.DisclosureId != "" || self.DisclosureVersion != 0 {
		return fmt.Errorf("%w: a disclosure on a private reviewer", ErrProgramActionInvalid)
	}
	return nil
}

// A device reading the signed body constructs this line itself.
func (self ProgramStandingReviewer) line() string {
	switch self.Choice {
	case "":
		return ""
	case "none":
		return "Independent review: off."
	}
	line := fmt.Sprintf("Independent review before delivery uses %s (%s, %s). Up to %s a check. Two checks hold %s.", self.Model, self.Choice, self.Label, approvalComputeUsd(self.WorstCaseNanoUsd), approvalComputeUsd(2*self.WorstCaseNanoUsd))
	if self.DisclosureId != "" {
		line += fmt.Sprintf(" This acknowledges disclosure %s version %d for these runs alone.", self.DisclosureId, self.DisclosureVersion)
	}
	if self.Choice == "auto" && self.SameFamily {
		line += " " + programReviewerSameFamilyText
	}
	return line
}
