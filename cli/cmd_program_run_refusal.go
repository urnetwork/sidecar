// Why ur program run started nothing (DESIGN-COMPUTE §29.4, §29.9, §29.12), in a sentence and with the command that is
// the way out. The daemon answers the refusal by its code (sidecar.ProgramRunRefusedError); its message stays at the end
// for whoever looks into it. What a program calls its agents and inputs prints sanitized.

package cli

import (
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// A run that did not start, as ur says it. errors.As still finds the refusal.
type urProgramRunRefusedError struct {
	said    string
	refused *sidecar.ProgramRunRefusedError
}

// The sentence, the way out and the daemon's own words.
func (self *urProgramRunRefusedError) Error() string {
	return self.said + "\n(" + sidecar.HarnessSanitizeLine(self.refused.Error()) + ")"
}

// The daemon's refusal.
func (self *urProgramRunRefusedError) Unwrap() error {
	return self.refused
}

// What ur says of err, which ended a start of program: err itself where it is no refusal of a run.
func urProgramRunRefusal(err error, program sidecar.Id) error {
	refused := &sidecar.ProgramRunRefusedError{}
	if !errors.As(err, &refused) {
		return err
	}
	line := sidecar.HarnessSanitizeLine
	agent, model, place := line(refused.Agent), line(refused.Model), line(refused.Place)
	said := ""
	switch refused.Code {
	case sidecar.ProgramRunRefusedInput:
		said = fmt.Sprintf("The program can't use what was given for %s. Give it with --input=%s=<value>.", line(refused.Input), line(refused.Input))
	case sidecar.ProgramRunRefusedNothing:
		said = "This program says nothing that its agents should do, so there is nothing to run. Import a newer version of it, or keep a new program from a session."
	case sidecar.ProgramRunRefusedProfile:
		if said = fmt.Sprintf("%s runs in an enclave alone, not on this device. Add --enclave=<name>; ur harness ls shows yours.", agent); place != "" {
			said = fmt.Sprintf("%s runs on your own devices alone, not in an enclave. Leave out --enclave.", agent)
		}
	case sidecar.ProgramRunRefusedModel:
		said = fmt.Sprintf("Your rules or your plan don't let %s use %s. Choose another model with ur program pick %s <model>, or see ur models settings.", agent, model, program)
	case sidecar.ProgramRunRefusedDisclosure:
		if said = fmt.Sprintf("First read who sees what is sent to %s: ur disclosures.", model); model == "" {
			said = fmt.Sprintf("First read who can see the work in enclave %s: ur disclosures.", place)
		}
		if refused.DisclosureId == sidecar.ComputeDisclosureIdModelTiers {
			said = "First read who can read your work, and accept it: ur models tiers accept. Then run the program again."
		}
	case sidecar.ProgramRunRefusedTools:
		said = fmt.Sprintf("%s asks for tools that it can't have here, or for more of them than %s takes. Choose another model with ur program pick %s <model>.", agent, model, program)
	case sidecar.ProgramRunRefusedCeilings:
		said = "The run didn't start. Try again."
	case sidecar.ProgramRunRefusedImport:
		said = fmt.Sprintf("This program is a skill that runs in an enclave of its own. Talk to it with ur harness --enclave=%s", line(refused.Import))
	case sidecar.ProgramRunRefusedPlace:
		said = fmt.Sprintf("Enclave %s can't be reached now, so nothing started. ur harness ls shows the ones that can.", place)
	case sidecar.ProgramRunRefusedTier:
		said = fmt.Sprintf("You turned off the kind of computer that enclave %s is, so nothing started. ur models tiers shows them.", place)
	case sidecar.ProgramRunRefusedSkillPlace:
		said = fmt.Sprintf("Enclave %s belongs to a skill and runs nothing else, so nothing started. Name another, or leave out --enclave.", place)
	case sidecar.ProgramRunRefusedChanged:
		said = fmt.Sprintf("The program was changed just now, so nothing started. Look at it with ur program show %s, then run it again.", program)
	case sidecar.ProgramRunRefusedUnsure:
		said = fmt.Sprintf("Enclave %s didn't confirm the run. It may have started: look at ur program show %s before you run it again.", place, program)
	default:
		return err
	}
	return &urProgramRunRefusedError{said: said, refused: refused}
}
