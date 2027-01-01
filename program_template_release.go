//go:build !ios_extension && !sidecar_http

// The gallery has one source of trust, the manifest embedded in the release. Neither
// the gallery nor imports can add a digest to it (§41.5, §41.22).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// The manifest and archives travel inside the release's signature boundary.
//
//go:embed programtemplates/manifest.json programtemplates/*.agentx
var templateRelease embed.FS

// The gallery discloses no repository data.
type ProgramTemplateRow struct {
	Id        string   `json:"id"`
	Version   string   `json:"version"`
	Sha256    string   `json:"sha256"`
	Name      string   `json:"name"`
	Summary   string   `json:"summary"`
	Languages []string `json:"languages"`
	Installs  []string `json:"installs"`
	Trigger   string   `json:"trigger"`
	Task      string   `json:"task"`
	// Whether a model can draft changes with it and write a first skill for a library: the evals template's, whose runs
	// measure both (§41.19, §54.6). Off until the person picks a model and has seen its price.
	Drafts bool `json:"drafts,omitempty"`
	// The models the bench measured this template with, none where it measured none.
	Tests []ProgramTemplateTests `json:"tests,omitempty"`
}

// The manifest and archives of the release this build reads.
func templateReleaseFiles() fs.FS {
	if release := templateReleaseStandIn.Load(); release != nil {
		return release.files
	}
	return templateRelease
}

// Reads only entries whose actual bytes match the release. A damaged archive cannot hide its peers.
func readTemplateRelease(files fs.FS) []*Program {
	manifest, err := fs.ReadFile(files, "programtemplates/manifest.json")
	var entries []ProgramTemplateRow
	if err != nil || json.Unmarshal(manifest, &entries) != nil {
		return nil
	}
	programs := []*Program{}
	for _, entry := range entries {
		data, err := fs.ReadFile(files, "programtemplates/"+entry.Id+".agentx")
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != entry.Sha256 {
			continue
		}
		archive, err := readAgentxArchive(bytes.NewReader(data), DefaultProgramSettings())
		if err != nil {
			continue
		}
		template := archive.definition.Template
		if archive.definition.hasReviewerChoice() || template == nil || template.Id != entry.Id || template.Version != entry.Version || template.Selection != nil || template.Sha256 != "" ||
			template.licenceRefusal(templateRefusedTools) != nil {
			continue
		}
		template.Sha256 = fmt.Sprintf("%x", sha256.Sum256(archive.manifest))
		programs = append(programs, archive.definition)
	}
	return programs
}

// Validate the immutable embedded bundle once. Test releases can be
// exchanged at runtime and always read their own manifest and files.
var embeddedTemplates = sync.OnceValue(func() []*Program {
	return readTemplateRelease(templateRelease)
})

// Only readers that never edit a definition may use this slice.
func templateDefinitions() []*Program {
	if source := templateReleaseStandIn.Load(); source != nil {
		return readTemplateRelease(source.files)
	}
	return embeddedTemplates()
}

// Imports, installs and updates receive independent choices and checks.
func releaseTemplate(id string) *Program {
	for _, program := range templateDefinitions() {
		if program.Template.Id == id {
			return program.clone()
		}
	}
	return nil
}

// Returns the release's display order and versioned contents for all surfaces.
func ProgramTemplates() []ProgramTemplateRow {
	rows := []ProgramTemplateRow{}
	for _, program := range templateDefinitions() {
		template := program.Template
		row := ProgramTemplateRow{Id: template.Id, Version: template.Version, Sha256: template.Sha256, Name: program.Name, Summary: program.Description, Trigger: template.Trigger, Task: template.Task,
			Drafts: template.Id == "evals", Tests: templateReleaseTests(template.Id, template.Sha256)}
		for _, check := range template.Checks {
			if !slices.Contains(row.Languages, check.Language) {
				row.Languages = append(row.Languages, check.Language)
			}
			if !slices.Contains(row.Installs, check.Tool) {
				row.Installs = append(row.Installs, check.Tool)
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// Compares the entire definition, allowing the declared install-time choices alone.
// Use a fresh archive definition because applying those choices changes it.
func (self *Program) matchesTemplateRelease(current *Program) bool {
	if current == nil || current.Template == nil || self.Template == nil {
		return false
	}
	if choice := self.Template.Selection; choice != nil {
		if !self.matchesTemplateOrigin() || len(self.Agents) != len(current.Agents) || current.hasReviewerChoice() {
			return false
		}
		if self.hasReviewerChoice() && current.inheritTemplateReviewers(self) != nil {
			return false
		}
		current.Template.Selection = choice
		for i := range current.Agents {
			current.Agents[i].Spec.Model = choice.Model
			// Older approved installations lacked a separate picker task.
			if self.Agents[i].Spec.Task != "" {
				current.Agents[i].Spec.Task = current.Template.Task
			}
		}
	}
	return self.Name == current.Name && self.Description == current.Description && self.Entry == current.Entry &&
		reflect.DeepEqual(self.Template, current.Template) && reflect.DeepEqual(self.Agents, current.Agents) &&
		len(self.Edges) == 0 && len(self.Inputs) == 0 && self.DeclaredWork == nil
}

// An untouched installation keeps running on its version after a later release moves past it or drops the template
// (§41.22). The later release no longer holds that version's archive, so the definition proves itself by the digest its
// person approved. A version this release still carries must match the archive, and none newer than it may claim to be old.
func (self *Program) matchesTemplateInstall() bool {
	if self.Template == nil {
		return false
	}
	current := releaseTemplate(self.Template.Id)
	if self.matchesTemplateRelease(current) {
		return true
	}
	return self.matchesTemplateOrigin() && (current == nil || templateNewer(current.Template.Version, self.Template.Version))
}

// Show a source claim separately from the match against the shipped archive.
func (self *Program) templateProvenance() string {
	if self.Template == nil {
		return ""
	}
	current := releaseTemplate(self.Template.Id)
	if current == nil {
		return "changed from " + self.Template.Id + " " + self.Template.Version
	}
	label := current.Name + " " + self.Template.Version
	if self.matchesTemplateRelease(current) {
		return label + ", unchanged"
	}
	return "changed from " + label
}

// An update is offered only by a newer signed release. No instructions or
// repository data leave the page until the person opens the separate preview.
type ProgramTemplateUpdate struct {
	EntryId          Id     `json:"entry_id"`
	InstalledVersion string `json:"installed_version"`
	Template         string `json:"template"`
	Version          string `json:"version"`
	Repository       string `json:"repository"`
	Proposal         bool   `json:"proposal"`
	// What the eval suite teaches or practices and the model that writes it, which an update keeps. "" for none.
	Library    string `json:"library,omitempty"`
	Practice   string `json:"practice,omitempty"`
	DraftModel string `json:"draft_model,omitempty"`
}

// Compare dotted decimal versions without integer overflow. An unrecognized
// version carries no evidence of an upgrade.
func templateNewer(candidate, installed string) bool {
	first, second := strings.Split(candidate, "."), strings.Split(installed, ".")
	for _, parts := range [][]string{first, second} {
		for _, part := range parts {
			if part == "" || len(part) > 1 && part[0] == '0' || strings.IndexFunc(part, func(c rune) bool { return c < '0' || c > '9' }) != -1 {
				return false
			}
		}
	}
	for i := 0; i < max(len(first), len(second)); i++ {
		a, b := "0", "0"
		if i < len(first) {
			a = first[i]
		}
		if i < len(second) {
			b = second[i]
		}
		if len(a) != len(b) {
			return len(a) > len(b)
		}
		if a != b {
			return a > b
		}
	}
	return false
}

// An imported definition or an edited copy gets a proposal, never an overwrite.
func (self *Program) templateUpdate(entryId Id) *ProgramTemplateUpdate {
	selected := self.Template
	if selected == nil || selected.Selection == nil {
		return nil
	}
	latest := releaseTemplate(selected.Id)
	if latest == nil || !templateNewer(latest.Template.Version, selected.Version) {
		return nil
	}
	update := &ProgramTemplateUpdate{EntryId: entryId, InstalledVersion: selected.Version, Template: selected.Id, Version: latest.Template.Version, Repository: selected.Selection.Repository,
		Proposal: !self.Trusted || self.Source != "" || !self.matchesTemplateOrigin()}
	if selected.Selection.Library != "" || selected.Selection.Practice != "" {
		update.Library, update.Practice, update.DraftModel = selected.Selection.Library, selected.Selection.Practice, selected.Selection.DraftModel
	}
	return update
}

// An older, authenticated install matches its own saved digest, even though
// the current release has different files. Do not claim a match to this
// release or present an intact prior version as a personal edit.
func (self *Program) templateListProvenance(entryId Id) string {
	if update := self.templateUpdate(entryId); update != nil && !update.Proposal {
		return self.Name + " " + update.InstalledVersion
	}
	if self.Template != nil && self.Trusted && self.Source == "" && releaseTemplate(self.Template.Id) == nil && self.matchesTemplateInstall() {
		return self.Name + " " + self.Template.Version
	}
	return self.templateProvenance()
}
