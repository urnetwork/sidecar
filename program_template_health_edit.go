//go:build !ios_extension && !sidecar_http

// Changes to the private check history. Rebuild each step from its predecessor
// for both append and replay. The record reader separately checks the source,
// parent commitment and schedule history before accepting an observed step.
package sidecar

import (
	"bytes"
	"slices"
	"strings"
)

// A tap identifies exactly the installed program version and check shown.
// The caller supplies neither the historical counters nor a replacement rule.
type ProgramTemplateCheckRequest struct {
	ProgramId Id     `json:"program_id"`
	EntryId   Id     `json:"entry_id"`
	Rule      string `json:"rule"`
	FindingId *Id    `json:"finding_id,omitempty"`
}

// A runner may report an observed finding or its later outcome. Marks and
// resumption are deliberately absent. A step contains one run's changes.
type templateObservation struct {
	Rule      string `json:"rule"`
	FindingId Id     `json:"finding_id"`
	Fixed     bool   `json:"fixed,omitempty"`
	Closed    bool   `json:"closed,omitempty"`
	Merged    bool   `json:"merged,omitempty"`
}

// Every change names the exact entry that was reviewed. A newly installed
// release can have the same rule names as its predecessor.
func (self *ProgramTemplateCheckRequest) change(version *ProgramVersion, prior *templateHealthRecord, resume, confirmed bool, limit int) (*templateHealthRecord, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self == nil || self.ProgramId == (Id{}) || self.EntryId == (Id{}) || self.Rule == "" ||
		resume != (self.FindingId == nil) || self.FindingId != nil && *self.FindingId == (Id{}) {
		return nil, ErrProgramInvalid
	}
	if version == nil || version.EntryId != self.EntryId || version.Program == nil || version.Program.Id != self.ProgramId {
		return nil, ErrProgramVersionConflict
	}
	program := version.Program
	if program.Kind != ProgramKindTemplate || program.Template == nil || prior == nil {
		return nil, ErrProgramInvalid
	}
	next, err := prior.carry(program.Template, program.Template, false, limit)
	if err != nil {
		return nil, err
	}
	index, found := next.rule(self.Rule)
	if !found {
		return nil, ErrProgramNotFound
	}
	if resume {
		err = next.Rules[index].resume(version.EntryId, true)
	} else {
		err = next.Rules[index].mark(*self.FindingId, true)
	}
	if err != nil {
		return nil, err
	}
	if _, err := next.encode(program.Template, limit); err != nil {
		return nil, err
	}
	return next, nil
}

// Match the canonical order on disk, including when a new tool first reports.
func (self *templateHealthRecord) rule(name string) (int, bool) {
	return slices.BinarySearchFunc(self.Rules, name, func(rule templateRuleHealth, name string) int {
		return strings.Compare(rule.Rule, name)
	})
}

// Apply only changes to checks from the selected definition. Repeated ids,
// including a stale id reused after the window advances, cannot move a mark.
func (self *templateHealthRecord) observed(template *ProgramTemplate, changes []templateObservation, limit int) (*templateHealthRecord, error) {
	if len(changes) == 0 || len(changes) > limit {
		return nil, ErrProgramInvalid
	}
	revisions, err := templateCheckRevisions(template)
	if err != nil {
		return nil, err
	}
	next, err := self.carry(template, template, false, limit)
	if err != nil {
		return nil, err
	}
	if next == nil {
		next = &templateHealthRecord{}
	}
	previous := map[Id]string{}
	for _, rule := range next.Rules {
		for _, finding := range rule.Findings {
			previous[finding.Id] = rule.Rule
		}
	}
	seen := map[Id]bool{}
	for _, change := range changes {
		revision := templateRuleRevision(template, revisions, change.Rule)
		id := change.FindingId
		if revision == "" || seen[id] || previous[id] != "" && previous[id] != change.Rule {
			return nil, ErrProgramInvalid
		}
		seen[id] = true
		index, found := next.rule(change.Rule)
		if !found {
			next.Rules = slices.Insert(next.Rules, index, templateRuleHealth{Rule: change.Rule, Revision: revision})
		}
		rule := &next.Rules[index]
		if previous[id] != "" && !slices.ContainsFunc(rule.Findings, func(finding templateHealthFinding) bool {
			return finding.Id == id
		}) {
			return nil, ErrProgramInvalid
		}
		err = rule.record(templateHealthFinding{Id: id, Fixed: change.Fixed, Merged: change.Merged, Closed: change.Closed})
		if err != nil {
			return nil, err
		}
	}
	for i := range next.Rules {
		next.Rules[i].settle()
	}
	if _, err := next.encode(template, limit); err != nil {
		return nil, err
	}
	return next, nil
}

// A supplied replacement must equal the entire rebuilt history. Refuse no-op
// writes as well as omissions, including an empty replacement and old replay.
func (self *templateHealthRecord) checkReplacement(template *ProgramTemplate, next *templateHealthRecord, supplied []byte, limit int) error {
	prior, err := self.encode(template, limit)
	if err != nil {
		return err
	}
	expected, err := next.encode(template, limit)
	if err != nil || next == nil || bytes.Equal(expected, prior) || !bytes.Equal(expected, supplied) {
		return ErrProgramInvalid
	}
	return nil
}
