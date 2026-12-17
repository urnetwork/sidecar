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
}

// Reads only entries whose actual bytes match the release. A damaged archive cannot hide its peers.
func readTemplateRelease(files fs.FS) []*Program {
	manifest, err := templateRelease.ReadFile("programtemplates/manifest.json")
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
		if template == nil || template.Id != entry.Id || template.Version != entry.Version || template.Selection != nil || template.Sha256 != "" {
			continue
		}
		template.Sha256 = fmt.Sprintf("%x", sha256.Sum256(archive.manifest))
		programs = append(programs, archive.definition)
	}
	return programs
}

// Looks up a fresh definition. Imports, installs and updates never edit shared data.
func releaseTemplate(id string) *Program {
	for _, program := range readTemplateRelease(templateRelease) {
		if program.Template.Id == id {
			return program
		}
	}
	return nil
}

// Returns the release's display order and versioned contents for all surfaces.
func ProgramTemplates() []ProgramTemplateRow {
	rows := []ProgramTemplateRow{}
	for _, program := range readTemplateRelease(templateRelease) {
		template := program.Template
		row := ProgramTemplateRow{Id: template.Id, Version: template.Version, Sha256: template.Sha256, Name: program.Name, Summary: program.Description, Trigger: template.Trigger, Task: template.Task}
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
func (self *Program) templateProvenance() string {
	if self.Template == nil {
		return ""
	}
	current := releaseTemplate(self.Template.Id)
	if current == nil {
		return "changed from " + self.Template.Id + " " + self.Template.Version
	}
	label := current.Name + " " + self.Template.Version
	if choice := self.Template.Selection; choice != nil {
		if !self.matchesTemplateOrigin() {
			return "changed from " + label
		}
		current.Template.Selection = choice
		for i := range current.Agents {
			current.Agents[i].Spec.Model = choice.Model
		}
	}
	if self.Name == current.Name && self.Description == current.Description && self.Entry == current.Entry &&
		reflect.DeepEqual(self.Template, current.Template) && reflect.DeepEqual(self.Agents, current.Agents) &&
		len(self.Edges) == 0 && len(self.Inputs) == 0 && self.DeclaredWork == nil {
		return label + ", unchanged"
	}
	return "changed from " + label
}
