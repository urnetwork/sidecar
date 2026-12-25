//go:build !ios_extension && !sidecar_http

// Check health belongs to private program history (§41.13). A finding counts
// once, including when its pull request closes without merging.
package sidecar

import (
	"slices"
	"strings"
)

// A finding carries a stable private id, never the source or the check output.
type templateHealthFinding struct {
	Id        Id   `json:"id"`
	NotUseful bool `json:"not_useful,omitempty"`
	Fixed     bool `json:"fixed,omitempty"`
	Merged    bool `json:"merged,omitempty"`
	Closed    bool `json:"closed,omitempty"`
}

// Keep the bounded observation window separately for each tool and rule.
// Revision is the digest of the actual rule, independent of unrelated updates.
type templateRuleHealth struct {
	Rule      string                  `json:"rule"`
	Revision  string                  `json:"revision"`
	Findings  []templateHealthFinding `json:"findings"`
	Paused    bool                    `json:"paused,omitempty"`
	ResumedAt *Id                     `json:"resumed_at,omitempty"`
}

// Only aggregate counts reach the person's screen. Fewer than twenty findings
// provide no rates yet. A mutation check also needs the repository's opt-in.
type ProgramTemplateCheckHealth struct {
	Rule      string `json:"rule"`
	Reported  int    `json:"reported"`
	ActedOn   int    `json:"acted_on"`
	NotUseful int    `json:"not_useful"`
	Measured  bool   `json:"measured"`
	Paused    bool   `json:"paused"`
	Holds     bool   `json:"holds"`
}

// Check the sealed representation before a reader can use its state.
func (self *templateRuleHealth) validate() error {
	if self == nil || self.Rule == "" || strings.TrimSpace(self.Rule) != self.Rule || !programPlainText(self.Rule, false) ||
		len(self.Findings) > 50 || self.ResumedAt != nil && *self.ResumedAt == (Id{}) {
		return ErrProgramInvalid
	}
	if _, ok := agentxSha256(self.Revision); !ok {
		return ErrProgramInvalid
	}
	seen := map[Id]bool{}
	for _, finding := range self.Findings {
		if finding.Id == (Id{}) || seen[finding.Id] || finding.Merged && !finding.Closed {
			return ErrProgramInvalid
		}
		seen[finding.Id] = true
	}
	stats := self.report(false)
	if self.Paused && !stats.Measured || !self.Paused && self.ResumedAt == nil && stats.Measured && stats.NotUseful*10 > stats.Reported {
		return ErrProgramInvalid
	}
	return nil
}

// Use integer counts for the strict ten-percent comparison and for display.
func (self *templateRuleHealth) report(eligible bool) ProgramTemplateCheckHealth {
	result := ProgramTemplateCheckHealth{Rule: self.Rule, Reported: len(self.Findings), Measured: len(self.Findings) >= 20, Paused: self.Paused}
	for _, finding := range self.Findings {
		if finding.NotUseful {
			result.NotUseful++
		}
		if finding.Fixed && finding.Merged {
			result.ActedOn++
		}
	}
	result.Holds = eligible && !self.Paused && result.NotUseful == 0
	return result
}

// An authenticated runner records a new observation, or updates an existing
// outcome. It cannot mark, resume, replace a closed outcome or reopen a rule.
func (self *templateRuleHealth) observe(observation templateHealthFinding) error {
	if err := self.record(observation); err != nil {
		return err
	}
	self.settle()
	return nil
}

// Marks made before the check had its twenty findings count once it has them.
// One run can bring many findings, which count together: the check pauses after
// the last of them and never between two, which would refuse the run's rest.
func (self *templateRuleHealth) settle() {
	stats := self.report(false)
	if self.ResumedAt == nil && stats.Measured && 10*stats.NotUseful > stats.Reported {
		self.Paused = true
	}
}

// One observation of a run, before the rule settles.
func (self *templateRuleHealth) record(observation templateHealthFinding) error {
	if observation.Id == (Id{}) || observation.NotUseful || observation.Merged && !observation.Closed {
		return ErrProgramInvalid
	}
	for i, finding := range self.Findings {
		if finding.Id != observation.Id {
			continue
		}
		observation.NotUseful = finding.NotUseful
		if finding.Closed && observation != finding || finding.Fixed && !observation.Fixed {
			return ErrProgramInvalid
		}
		self.Findings[i] = observation
		return nil
	}
	if self.Paused {
		return ErrProgramInvalid
	}
	self.Findings = append(self.Findings, observation)
	if len(self.Findings) > 50 {
		self.Findings = slices.Delete(self.Findings, 0, len(self.Findings)-50)
	}
	return nil
}

// Only the person's confirmation can mark an existing finding. Count a repeated
// tap once even across a resume. The next distinct mark can pause the check again.
func (self *templateRuleHealth) mark(id Id, confirmed bool) error {
	if !confirmed {
		return ErrProgramConfirmationRequired
	}
	for i, finding := range self.Findings {
		if finding.Id != id {
			continue
		}
		if finding.NotUseful {
			return nil
		}
		self.Findings[i].NotUseful = true
		stats := self.report(false)
		if stats.Measured && 10*stats.NotUseful > stats.Reported {
			self.Paused = true
		}
		return nil
	}
	return ErrProgramNotFound
}

// A person can explicitly restart a paused rule. Preserve the window so the
// displayed action rate and repository policy still reflect the evidence.
func (self *templateRuleHealth) resume(previous Id, confirmed bool) error {
	if !confirmed {
		return ErrProgramConfirmationRequired
	}
	if !self.Paused || previous == (Id{}) {
		return ErrProgramInvalid
	}
	self.Paused = false
	self.ResumedAt = &previous
	return nil
}

// Preserve marks through unrelated edits and clear them only on a verified
// rule revision. Caller supplies the digest from the signed template.
func (self *templateRuleHealth) updateRevision(digest string) error {
	if _, ok := agentxSha256(digest); !ok {
		return ErrProgramInvalid
	}
	if digest != self.Revision {
		*self = templateRuleHealth{Rule: self.Rule, Revision: digest}
	}
	return nil
}
