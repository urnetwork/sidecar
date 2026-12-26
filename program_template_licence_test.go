//go:build !ios_extension && !sidecar_http

// The release's own licence check over every template it ships.
package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

// Reads files and report as the release until the test ends.
func testTemplateReleaseOf(t *testing.T, files fstest.MapFS, report []byte) {
	t.Helper()
	release := &templateReleaseSource{files: templateRelease, report: report}
	if files != nil {
		release.files = files
	}
	previous := templateReleaseStandIn.Swap(release)
	t.Cleanup(func() { templateReleaseStandIn.Store(previous) })
}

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

// A release whose archive names a refused tool offers that template to nobody, and its other template as before.
func TestProgramTemplateReleaseLeavesOutARefusedTool(t *testing.T) {
	guardrails, gate := releaseTemplate("guardrails"), releaseTemplate("ci-gate")
	for _, c := range []struct {
		tool    string
		offered int
	}{{tool: "another-linter", offered: 2}, {tool: "qlty", offered: 1}} {
		files, rows := fstest.MapFS{}, []ProgramTemplateRow{}
		for _, released := range []*Program{guardrails, gate} {
			program := released.clone()
			program.Template.Sha256 = ""
			if program.Template.Id == "guardrails" {
				program.Template.Checks[0].Tool = c.tool
			}
			archive, err := encodeAgentxDefinition(program, testAgentxWrittenTime(), nil)
			if err != nil {
				t.Fatal(err)
			}
			files["programtemplates/"+program.Template.Id+".agentx"] = &fstest.MapFile{Data: archive}
			rows = append(rows, ProgramTemplateRow{Id: program.Template.Id, Version: program.Template.Version, Sha256: fmt.Sprintf("%x", sha256.Sum256(archive))})
		}
		manifest, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		files["programtemplates/manifest.json"] = &fstest.MapFile{Data: manifest}
		testTemplateReleaseOf(t, files, nil)
		offered := ProgramTemplates()
		if len(offered) != c.offered || offered[len(offered)-1].Id != "ci-gate" {
			t.Errorf("with a check by %s the release offers %+v", c.tool, offered)
		}
	}
}
