//go:build !ios_extension && !sidecar_http

// The pull request of an evaluation (DESIGN-COMPUTE §41.12, §41.19): the removal of a rule that its report says hurts or
// costs more for nothing, or the draft that its report says helps, with that report in the description. It goes the way
// of the other templates' changes to checks: one branch and one pull request of the program's, a draft until CI passes,
// opened by the person's tap and merged or closed by them. A closed one isn't made again while the rule's text stands.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
)

const (
	// The rule goes: its report says that agents do no better with it, and pay for it.
	ProgramTemplateChangeRemove = "remove"
	// The rule's text becomes a draft's, which its report says helps.
	ProgramTemplateChangeDraft = "draft"
	// The first skill for a library, which its report says helps (§54.6).
	ProgramTemplateChangeAdd = "add"
	// A practice task for one of the repository's skills, which counts once it is merged (§60.5).
	ProgramTemplateChangePractice = "practice"
	// What sets the branch of these changes apart: ur/evals/rules-20261214.
	templateEvalMark = "rules-"
)

// What tells one text of a rule from another in a proposal: "AGENTS.md#Testing 1a2b3c4d".
func templateEvalPlace(rule string, digest ProgramSha256) string {
	return templateDeliveryLine(rule, 200) + " " + hex.EncodeToString(digest[:4])
}

// The finding a proposal is recorded and refused as.
func (self *templateEvalProposal) finding() ProgramTemplateDeliveredFinding {
	finding := ProgramTemplateDeliveredFinding{Check: "evals", Change: self.change, Place: templateEvalPlace(self.rule.name(), sha256.Sum256([]byte(self.rule.text))),
		Text: templateDeliveryLine(self.words, 300)}
	if self.change == ProgramTemplateChangeDraft {
		finding.Rule = self.scope
	}
	return finding
}

// Takes one proposal over the branch's tree, unless the person refused it, there is no room, or an open one already
// changed the rule there.
func (self *templateChangesList) measured(proposal *templateEvalProposal, limit int) bool {
	finding := proposal.finding()
	if self.refused[finding.changeKey()] || self.room <= len(self.findings) {
		return false
	}
	if proposal.change == ProgramTemplateChangeAdd {
		return self.added(proposal, finding)
	}
	if proposal.change == ProgramTemplateChangePractice {
		return self.practiced(proposal, finding)
	}
	rule, _ := templateEvalRuleOf(self.files, proposal.rule.name(), limit)
	if rule == nil || rule.text != proposal.rule.text {
		return false
	}
	if content, stands := rule.with(proposal.text); stands {
		self.files[rule.path] = content
	} else {
		delete(self.files, rule.path)
	}
	self.findings = append(self.findings, finding)
	return true
}

// While the checkout is open, after the evaluation: its proposals become a branch over files, the default branch's tree.
func (self *templateDelivery) measured(ctx context.Context, work ProgramTemplateRunWorkspace, proposals []templateEvalProposal, files map[string]string, settings *ProgramSettings, outcome *ProgramTemplateRunResult) error {
	if self == nil {
		return nil
	}
	self.words.evals, self.mark = true, templateEvalMark
	practice := func(finding ProgramTemplateDeliveredFinding) bool {
		return finding.Change == ProgramTemplateChangePractice
	}
	self.words.practices = slices.ContainsFunc(proposals, func(proposal templateEvalProposal) bool { return practice(proposal.finding()) }) &&
		(self.prior == nil || !slices.ContainsFunc(self.prior.Findings, func(finding ProgramTemplateDeliveredFinding) bool { return !practice(finding) }))
	self.words.sealed = slices.ContainsFunc(outcome.Reports, func(report ProgramTemplateEvalRef) bool { return report.Commit == "" })
	return self.offer(ctx, work, files, outcome, len(proposals) != 0, func(name string) bool { return templateEvalRuleFile(name) || templateOwnTaskFile(name) }, func(tree map[string]string, room int) *templateChangesList {
		list := &templateChangesList{files: maps.Clone(tree), refused: self.refused, room: room}
		left := settings.templateEval().QuoteMaxByteCount
		for i := range proposals {
			if !list.measured(&proposals[i], settings.EvalDraftByteCount) {
				continue
			}
			if proposals[i].report == "" {
				// a practice task rests on no report
				continue
			}
			if left < len(proposals[i].report) {
				self.words.unquoted += 1
				continue
			}
			left -= len(proposals[i].report)
			self.words.reports = append(self.words.reports, proposals[i].report)
		}
		return list
	})
}

// One proposal as the description lists it: "remove `AGENTS.md#Testing`", "edit `AGENTS.md` for how the agents work".
func (self *ProgramTemplateDeliveredFinding) evalLine() string {
	place := self.Place
	if at := strings.LastIndexByte(place, ' '); 0 <= at {
		place = place[:at]
	}
	if self.Change == ProgramTemplateChangeRemove {
		return "remove `" + place + "`"
	}
	if self.Change == ProgramTemplateChangeAdd {
		return "add the skill `" + place + "`"
	}
	if self.Change == ProgramTemplateChangePractice {
		return "add the practice task `" + place + "`"
	}
	return "edit `" + place + "` for " + self.Rule
}
