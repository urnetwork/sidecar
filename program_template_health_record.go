//go:build !ios_extension && !sidecar_http

// Private check history is bound to the installed release. It never changes
// the template definition, its execution approval or an exported archive.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Only checks with observations consume vault space. The canonical rule order
// and bounded window make reordered, duplicated and truncated state detectable.
type templateHealthRecord struct {
	// Only a sealed observation names the originating signed run. A later
	// personal edit carries the reference, but can never issue a new one.
	Observed *templateHealthOrigin `json:"observed,omitempty"`
	Rules    []templateRuleHealth  `json:"rules"`
}

// A language can select different invocations of the same tool. Keep those
// rules independent even if their version and binary are the same.
func templateCheckName(check ProgramTemplateCheck) string {
	parts := []string{check.Language, check.Tool}
	if check.When != "" {
		parts = append(parts, check.When)
	}
	return strings.Join(parts, "/")
}

// Bind the rule to its actual arguments and the configuration supplied with
// that rule. A change to another rule, the trigger or budget preserves marks.
func templateCheckRevisions(template *ProgramTemplate) (map[string]string, error) {
	if template == nil || template.Selection == nil {
		return nil, ErrProgramInvalid
	}
	revisions := map[string]string{}
	for _, check := range template.Checks {
		name := templateCheckName(check)
		if revisions[name] != "" || check.Language == "" || check.Tool == "" || !programPlainText(name, false) {
			return nil, ErrProgramInvalid
		}
		files := map[string]string{}
		for _, file := range template.Install {
			if slices.Contains(check.Config, file.Path) {
				files[file.Path] = file.Content
			}
		}
		raw, err := programCanonicalJson(struct {
			Check ProgramTemplateCheck `json:"check"`
			Files map[string]string    `json:"files"`
		}{Check: check, Files: files})
		if err != nil {
			return nil, err
		}
		revisions[name] = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	return revisions, nil
}

// Reject unknown rules or revisions, repeated identifiers across checks and
// noncanonical bytes, including an empty object pretending to erase history.
func (self *templateHealthRecord) encode(template *ProgramTemplate, limit int) ([]byte, error) {
	if self == nil {
		return nil, nil
	}
	revisions, err := templateCheckRevisions(template)
	if err != nil || len(self.Rules) == 0 || len(self.Rules) > len(revisions) {
		return nil, ErrProgramInvalid
	}
	if self.Observed != nil && !self.Observed.valid() {
		return nil, ErrProgramInvalid
	}
	seen := map[Id]bool{}
	previous := ""
	for _, rule := range self.Rules {
		if rule.validate() != nil || len(rule.Findings) == 0 || rule.Rule <= previous || revisions[rule.Rule] != rule.Revision {
			return nil, ErrProgramInvalid
		}
		previous = rule.Rule
		for _, finding := range rule.Findings {
			if seen[finding.Id] {
				return nil, ErrProgramInvalid
			}
			seen[finding.Id] = true
		}
	}
	raw, err := programCanonicalJson(self)
	if err != nil || len(raw) > limit {
		return nil, ErrProgramInvalid
	}
	return raw, nil
}

// An absent field is the only empty representation. Before the result can
// affect a run, the history reader must still check its signed predecessor.
func readTemplateHealth(raw []byte, template *ProgramTemplate, limit int) (*templateHealthRecord, error) {
	if raw == nil {
		return nil, nil
	}
	var record templateHealthRecord
	if len(raw) == 0 || len(raw) > limit || json.Unmarshal(raw, &record) != nil {
		return nil, ErrProgramInvalid
	}
	encoded, err := record.encode(template, limit)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, ErrProgramInvalid
	}
	return &record, nil
}

// Return a deep copy. Neither the caller nor an unrelated program replacement
// can edit history in place. Only a verified update can change rule identity.
func (self *templateHealthRecord) carry(before, after *ProgramTemplate, verifiedUpdate bool, limit int) (*templateHealthRecord, error) {
	if self == nil {
		return nil, nil
	}
	raw, err := self.encode(before, limit)
	if err != nil {
		return nil, err
	}
	next, err := templateCheckRevisions(after)
	if err != nil || before.Id != after.Id || before.Selection.Repository != after.Selection.Repository {
		return nil, ErrProgramInvalid
	}
	prior, err := templateCheckRevisions(before)
	if err != nil || !maps.Equal(next, prior) && !verifiedUpdate {
		return nil, ErrProgramInvalid
	}
	copyOf, err := readTemplateHealth(raw, before, limit)
	if err != nil {
		return nil, err
	}
	copyOf.Rules = slices.DeleteFunc(copyOf.Rules, func(rule templateRuleHealth) bool {
		return rule.Revision != next[rule.Rule]
	})
	if len(copyOf.Rules) == 0 {
		return nil, nil
	}
	return copyOf, nil
}

// The runner always executes the unchanged CI suite. Paused findings do not
// enter its prompts or counts and cannot be reintroduced by a retry.
func (self *templateHealthRecord) paused(template *ProgramTemplate, limit int) (map[string]bool, error) {
	var paused map[string]bool
	if self != nil {
		if _, err := self.encode(template, limit); err != nil {
			return nil, err
		}
		paused = map[string]bool{}
		for _, rule := range self.Rules {
			if rule.Paused {
				paused[rule.Rule] = true
			}
		}
	}
	return paused, nil
}
