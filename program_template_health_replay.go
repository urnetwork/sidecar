//go:build !ios_extension && !sidecar_http

// Reconstruct the private health change from its sealed predecessor. These
// checks constrain the data after verifying the record source and authority.
// They never turn a valid change into permission to append or execute.
package sidecar

import "reflect"

// A personal replacement can mark one current finding or resume one check.
// Rebuild the exact successor so other edits, omissions and reorders fail
// even if each rule in the supplied history is individually well formed.
func (self *templateHealthRecord) checkPersonalReplay(version *ProgramVersion, raw []byte, limit int) error {
	if self == nil || version == nil || version.Program == nil || version.Program.Kind != ProgramKindTemplate {
		return ErrProgramInvalid
	}
	template := version.Program.Template
	next, err := readTemplateHealth(raw, template, limit)
	if err != nil || next == nil || len(next.Rules) != len(self.Rules) {
		return ErrProgramInvalid
	}
	request := &ProgramTemplateCheckRequest{ProgramId: version.Program.Id, EntryId: version.EntryId}
	for i, rule := range next.Rules {
		before := self.Rules[i]
		if rule.Rule != before.Rule || len(rule.Findings) != len(before.Findings) {
			return ErrProgramInvalid
		}
		if before.Paused && !rule.Paused {
			if request.Rule != "" {
				return ErrProgramInvalid
			}
			request.Rule = rule.Rule
		}
		for j, finding := range rule.Findings {
			old := before.Findings[j]
			if finding.Id != old.Id {
				return ErrProgramInvalid
			}
			if !old.NotUseful && finding.NotUseful {
				if request.Rule != "" {
					return ErrProgramInvalid
				}
				request.Rule = rule.Rule
				request.FindingId = &finding.Id
			}
		}
	}
	expected, err := request.change(version, self, request.FindingId == nil, true, limit)
	if err != nil {
		return err
	}
	return self.checkReplacement(template, expected, raw, limit)
}

// Only the authenticated claim's runner can produce this kind of step.
// Recover the ordered append and outcome changes, including window rollover.
// Replaying them through the writer also reproduces its pause and mark rules.
func (self *templateHealthRecord) checkObservedReplay(template *ProgramTemplate, raw []byte, limit int) error {
	next, err := readTemplateHealth(raw, template, limit)
	if err != nil || next == nil {
		return ErrProgramInvalid
	}
	previous := map[Id]templateHealthFinding{}
	if self != nil {
		for _, rule := range self.Rules {
			for _, finding := range rule.Findings {
				previous[finding.Id] = finding
			}
		}
	}
	var changes []templateObservation
	for _, rule := range next.Rules {
		for _, finding := range rule.Findings {
			if previous[finding.Id] != finding {
				changes = append(changes, templateObservation{
					Rule: rule.Rule, FindingId: finding.Id, Fixed: finding.Fixed, Merged: finding.Merged, Closed: finding.Closed,
				})
			}
		}
	}
	expected, err := self.observed(template, changes, limit)
	if err != nil {
		return err
	}
	// The schedule prefix proves this reference separately. Changing it alone
	// cannot turn an unchanged or re-encoded health window into an observation.
	if self != nil && reflect.DeepEqual(self.Rules, expected.Rules) {
		return ErrProgramInvalid
	}
	expected.Observed = next.Observed
	return self.checkReplacement(template, expected, raw, limit)
}
