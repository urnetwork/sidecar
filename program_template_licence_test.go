//go:build !ios_extension && !sidecar_http

// The release's own licence check over every template it ships.
package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

// Every shipped template passes, and the same template naming a refused tool in any of its places does not.
func TestProgramTemplateLicences(t *testing.T) {
	programs := readTemplateRelease(templateRelease)
	var rows []ProgramTemplateRow
	manifest, err := templateRelease.ReadFile("programtemplates/manifest.json")
	if err != nil || json.Unmarshal(manifest, &rows) != nil || len(rows) == 0 || len(programs) != len(rows) {
		t.Fatalf("read %d of %d released templates: %v", len(programs), len(rows), err)
	}
	for _, program := range programs {
		if err := program.Template.licenceRefusal(templateRefusedTools); err != nil {
			t.Errorf("%s: %v", program.Name, err)
		}
	}
	for name, change := range map[string]func(*ProgramTemplate){
		"qlty":  func(template *ProgramTemplate) { template.Checks[0].Tool = "qlty" },
		"jqwik": func(template *ProgramTemplate) { template.Checks[0].Command = []string{"npx", "jqwik@1.9.0"} },
		"Trunk": func(template *ProgramTemplate) {
			template.Install = append(template.Install, ProgramTemplateFile{Path: ".ur/guardrails/pins.json", Content: `{"Trunk":"1.22.0"}`})
		},
		"no recorded licence": func(template *ProgramTemplate) { template.Checks[0].Licence = " " },
	} {
		template := releaseTemplate("guardrails").Template
		change(template)
		if err := template.licenceRefusal(templateRefusedTools); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if releaseTemplate("guardrails").Template.licenceRefusal([]byte("[]")) == nil {
		t.Error("a missing list of refused tools passed")
	}
}
