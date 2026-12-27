//go:build !ios_extension

package sidecar

import "fmt"

// The model an agent of a scheduled program moves to once its result failed its checks in every attempt (§31.9), as the
// person set it in the program. The approval names it with its label and acknowledges its disclosure, as it does the
// agent's own model's, so the move needs nobody at the run. An approval without one covers no move.
type ProgramStandingFallback struct {
	Model             string `json:"model,omitempty"`
	Label             string `json:"label,omitempty"`
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
}

// Whether the fallback of an agent on model reads, or is none.
func (self ProgramStandingFallback) check(model string, settings *ProgramActionSettings) error {
	if self == (ProgramStandingFallback{}) {
		return nil
	}
	if err := programActionText("an agent's fallback model", self.Model, settings, false, false); err != nil {
		return err
	}
	if self.Model == model || !programStandingLabelKnown(self.Label) {
		return fmt.Errorf("%w: a fallback that is the agent's own model, or of an unknown label", ErrProgramActionInvalid)
	}
	if (self.Label == programStandingLabelNone) != (self.DisclosureId != "") || (self.DisclosureId != "") != (self.DisclosureVersion != 0) {
		return fmt.Errorf("%w: a fallback without the disclosure its label needs, or with one it does not", ErrProgramActionInvalid)
	}
	return programActionText("a fallback's disclosure", self.DisclosureId, settings, true, false)
}

// The fallback's line of the card, which each device writes from the signed body; empty for none.
func (self ProgramStandingFallback) line(agent string) string {
	if self.Model == "" {
		return ""
	}
	line := fmt.Sprintf("Agent %s moves to model %s, label %s, when its checks keep failing", agent, self.Model, self.Label)
	if self.DisclosureId != "" {
		line += fmt.Sprintf(", acknowledging disclosure %s version %d for these runs alone", self.DisclosureId, self.DisclosureVersion)
	}
	return line
}
