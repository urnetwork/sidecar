//go:build !js && !ios_extension && !sidecar_http

// An installed template shared in a .agentx file travels through the ordinary
// reader and import decision. Provenance and permission to schedule are separate.
package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// An install with an exact release identity, agent selection and reviewed scope.
func testSharedTemplate(t *testing.T) *Program {
	t.Helper()
	program := releaseTemplate("guardrails")
	if program == nil {
		t.Fatal("missing release")
	}
	program.Trusted = true
	program.Agents[0].Spec.Model = harnessTestModel
	program.Template.Selection = &ProgramTemplateSelection{ScheduleId: NewId(), Repository: "acme/service", Base: "commit", Zone: "UTC", Schedule: program.Template.Trigger, Model: harnessTestModel, Files: []string{".golangci.yml"}, PreviewSha256: strings.Repeat("1", 64)}
	program.Template.Selection.Original = program.templateOrigin()
	return program
}

// Unmodified files verify before and after an untrusted import. A personal edit
// survives re-export and changes the label even with a forged original digest.
func TestProgramTemplateSharedCopy(t *testing.T) {
	original := testSharedTemplate(t)
	// This phone has none of the enclave-only file tools.
	tools := map[string]*HarnessToolSpec{}
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh))
	world := newTestProgramImportWorld(t, newHarnessTestWorld(t, router, tools, nil))
	sheet := world.review(t, testImportFile(t, original, nil))
	if sheet.TemplateOrigin != "Guardrails "+original.Template.Version+", unchanged" || sheet.Trusted || sheet.Agents[0].Profile != HarnessProfileEnclave ||
		!slices.Equal(sheet.Agents[0].Tools, original.Agents[0].Spec.Tools) || len(sheet.Agents[0].DroppedTools) != 0 {
		t.Fatalf("import sheet %+v", sheet)
	}
	result, err := world.importer.Import(t.Context(), sheet.ReviewId, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	stored := world.store.program(result.ProgramId)
	if stored == nil || stored.Trusted || stored.Kind != ProgramKindTemplate || stored.Id == original.Id || stored.templateProvenance() != sheet.TemplateOrigin ||
		slices.Contains(programActions(stored, false), "schedule") {
		t.Fatalf("unexpected trust or provenance %+v", result)
	}
	stored.Template.Install[0].Content += "\n# Personal changes\n"
	stored.Template.Selection.Original = stored.templateOrigin()
	edited := world.review(t, testImportFile(t, stored, nil))
	if edited.TemplateOrigin != "changed from Guardrails "+original.Template.Version || edited.Trusted {
		t.Fatalf("edited import %+v", edited)
	}
}

// The person's edit of a copy's instructions makes it "changed from" its template, whatever its other files say.
func TestProgramTemplateInstructionsEdited(t *testing.T) {
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh))
	world := newTestProgramImportWorld(t, newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{}, nil))
	original := testSharedTemplate(t)
	sheet := world.review(t, testImportFile(t, original, nil))
	imported, err := world.importer.Import(t.Context(), sheet.ReviewId, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	tagged := false
	list := world.list(t, &tagged)
	review, err := list.TrustReview(t.Context(), imported.ProgramId)
	if err != nil {
		t.Fatal(err)
	}
	if origin := world.store.program(imported.ProgramId).templateProvenance(); origin != "Guardrails "+original.Template.Version+", unchanged" {
		t.Fatalf("the copy reads %q", origin)
	}
	if result, err := list.SetInstructions(t.Context(), imported.ProgramId, &ProgramInstructionsChange{Version: review.Version,
		Instructions: review.Agents[0].Instructions + "\nKeep the public names."}, true); err != nil || !result.Changed {
		t.Fatalf("the edit answered %+v %v", result, err)
	}
	stored := world.store.program(imported.ProgramId)
	if origin := stored.templateProvenance(); origin != "changed from Guardrails "+original.Template.Version || stored.Trusted {
		t.Fatalf("the edited copy reads %q, trusted %t", origin, stored.Trusted)
	}
}

// The page offers only a newer release. Local changes and an import become proposals.
func TestProgramTemplateUpdateOffer(t *testing.T) {
	world := newTestProgramListWorld()
	original := testSharedTemplate(t)
	world.versions = []*ProgramVersion{{Program: original, EntryId: NewId()}}
	list := world.list(t)
	current := original.Template.Version
	for _, version := range []string{current, current + ".0", "2.0", "10.0", "02", "v1", "0."} {
		original.Template.Version = version
		page, err := list.Show(t.Context(), original.Id)
		if err != nil || page.TemplateUpdate != nil {
			t.Fatalf("upgrade offered over %q: %+v %v", version, page, err)
		}
	}
	original.Template.Version = "0.99"
	original.Template.Selection.Original = original.templateOrigin()
	for _, scenario := range []string{"unchanged", "import", "edited"} {
		switch scenario {
		case "import":
			original.Source = strings.Repeat("2", 64)
		case "edited":
			original.Source = ""
			original.Agents[0].Spec.Instructions += "\nKeep this choice."
		}
		page, err := list.Show(t.Context(), original.Id)
		if err != nil || page.TemplateUpdate == nil || page.TemplateUpdate.Version != current || page.TemplateUpdate.Repository != "acme/service" || page.TemplateUpdate.Proposal != (scenario != "unchanged") {
			t.Fatalf("upgrade for %s %+v %v", scenario, page, err)
		}
	}
}

// The desktop must retain exactly the signed Linux runner tool names at import.
func TestProgramTemplateEnclaveTools(t *testing.T) {
	for _, row := range ProgramTemplates() {
		program := releaseTemplate(row.Id)
		for _, agent := range program.Agents {
			if !slices.Equal(agent.Spec.Tools, []string{"read", "write", "bash"}) || agent.Spec.Profile != HarnessProfileEnclave {
				t.Errorf("%s tools %v profile %s", row.Id, agent.Spec.Tools, agent.Spec.Profile)
			}
			for _, name := range agent.Spec.Tools {
				if harnessToolSpecs[name] == nil {
					t.Errorf("%s unregistered tool %s", row.Id, name)
				}
			}
		}
	}
}
