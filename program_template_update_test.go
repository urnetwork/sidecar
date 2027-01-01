//go:build !js && !ios_extension && !sidecar_http

// A later release must not stop, relabel or overwrite what a person already
// runs (§41.22), and offers a model only what the bench measured (§41.20).
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// Guardrails as a person installed it from an earlier release than this one.
func testEarlierTemplate(t *testing.T, version string) *Program {
	t.Helper()
	program := testSharedTemplate(t)
	program.Id = NewId()
	program.Template.Version = version
	program.Template.Sha256 = strings.Repeat("9", 64)
	program.Template.Checks[0].Version = "0.0." + version[len(version)-1:]
	program.Template.Selection.Original = program.templateOrigin()
	return program
}

// One claimed occurrence of program's own approved schedule.
func testTemplateOccurrence(t *testing.T, program *Program) (context.Context, *ProgramScheduler, *ProgramScheduledStart) {
	t.Helper()
	digest, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	scheduler := &ProgramScheduler{Standing: &ProgramStanding{}, runner: &Sidecar{}, RunnerId: NewId(),
		review:   func(context.Context, *HarnessCall) (*programStandingDecision, error) { return nil, nil },
		Decision: func(context.Context, Id) ([]byte, error) { return nil, nil },
		Eligible: func(context.Context, Id) error { return nil }}
	start := &ProgramScheduledStart{RunId: NewId(), ApprovalId: NewId(), Version: &ProgramVersion{Program: program, EntryId: NewId()},
		Approval: &ProgramStandingApproval{Template: program.templateApproval()}}
	start.Approval.Schedule.ProgramId, start.Approval.Schedule.ManifestSha256 = program.Id, digest
	start.Approval.Schedule.ScheduleId, start.Approval.Schedule.RunnerSidecarId = program.Template.Selection.ScheduleId, scheduler.RunnerId
	origin := start.origin()
	origin.templateScheduler, origin.runner, origin.version = scheduler, scheduler.runner, start.Version.EntryId
	return context.WithValue(t.Context(), approvalScheduleContextKey{}, origin), scheduler, start
}

// The scheduled run of an untouched earlier version starts after a newer
// release, and after one that no longer carries the template at all.
func TestProgramTemplateKeepsItsVersion(t *testing.T) {
	check := func(label string, program *Program, runs bool) {
		t.Helper()
		ctx, scheduler, start := testTemplateOccurrence(t, program)
		started, err := scheduler.checkTemplateStart(ctx, start)
		if runs && (err != nil || started != program) || !runs && !errors.Is(err, ErrProgramStandingNotCovered) {
			t.Errorf("%s: %v", label, err)
		}
	}
	earlier := testEarlierTemplate(t, "0.9")
	if provenance := earlier.templateListProvenance(NewId()); provenance != "Guardrails 0.9" {
		t.Errorf("earlier version shown as %q", provenance)
	}
	check("this release's version", testEarlierTemplate(t, "0.9"), true)
	edited := testEarlierTemplate(t, "0.9")
	edited.Template.Checks[0].Seconds++
	check("an edited earlier version", edited, false)
	check("a version this release does not reach", testEarlierTemplate(t, "99.0"), false)
	same := testEarlierTemplate(t, "0.9")
	same.Template.Version = releaseTemplate("guardrails").Template.Version
	same.Template.Selection.Original = same.templateOrigin()
	check("another definition under this release's version", same, false)

	testTemplateReleaseOf(t, fstest.MapFS{"programtemplates/manifest.json": {Data: []byte("[]")}}, nil)
	if len(ProgramTemplates()) != 0 {
		t.Fatal("the gallery still shows a dropped template")
	}
	check("a dropped template", earlier, true)
	if provenance := earlier.templateListProvenance(NewId()); provenance != "Guardrails 0.9" {
		t.Errorf("dropped template shown as %q", provenance)
	}
	check("an edited dropped template", edited, false)
}

// Marks survive reading an update two releases on. Writing one still needs
// the archive it claims.
func TestProgramTemplateReplaysAnEarlierUpdate(t *testing.T) {
	version, health := testTemplateHealthVersion(t)
	limit := DefaultProgramSettings().TemplateMaxByteCount
	version.Program.Template.Version = "0.8"
	version.Program.Template.Selection.Original = version.Program.templateOrigin()
	version.health = health
	next := version.Program.clone()
	next.Template.Version = "0.9"
	next.Template.Checks[1].Version = "0.0.9"
	next.Template.Selection.Update = true
	next.Template.Selection.Original = next.templateOrigin()
	if _, err := version.carryHealth(next, false, limit); err == nil {
		t.Fatal("an update no release carries was written")
	}
	carried, err := version.carryHealth(next, true, limit)
	if err != nil || len(carried) == 0 {
		t.Fatalf("a recorded update lost its history: %v", err)
	}
}

// Measurements of two models against this release's Guardrails, the line
// helping the first alone and the instructions lowering the third's success.
func testTemplateReport(t *testing.T) []byte {
	t.Helper()
	digest := releaseTemplate("guardrails").Template.Sha256
	metrics := func(passed int, goodput float64) PickerMetrics {
		return PickerMetrics{Goodput: goodput, Behavioral: goodput, Success: float64(passed) / 6, NanoUsd: 60_000_000, NanoUsdPerPass: 60_000_000 / float64(passed), MinutesPerPass: 1}
	}
	row := func(model string, instructions int, line float64) ProgramTemplateMeasurement {
		return ProgramTemplateMeasurement{
			Cell: ProgramTemplateCell{Template: "guardrails", Manifest: digest, Model: model, ModelVersion: "1", Strength: "weak", HarnessVersion: "2", Serving: "test"}, Fixture: "f", Rounds: 3,
			Goal: metrics(6, .4), Instructions: ProgramTemplateArm{Metrics: metrics(instructions, .5), Lower: instructions - 6, Upper: instructions - 6},
			Line: "Run make lint before you finish", WithLine: &ProgramTemplateArm{Metrics: metrics(instructions, line)},
		}
	}
	report, err := json.Marshal([]ProgramTemplateMeasurement{row("model-quick", 6, .6), row("model-plain", 6, .5), row("model-harmed", 3, .6)})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// The gallery and the preview show a pair's own figures, the line only where
// it helped, and the full instructions only where they did no harm.
func TestProgramTemplateMeasuredPreview(t *testing.T) {
	for _, row := range ProgramTemplates() {
		if row.Tests != nil {
			t.Fatalf("%s shows figures no bench measured", row.Id)
		}
	}
	testTemplateReleaseOf(t, nil, testTemplateReport(t))
	for _, row := range ProgramTemplates() {
		models := []string{}
		for _, tests := range row.Tests {
			models = append(models, tests.Model)
			if !strings.HasPrefix(tests.Summary, "In our tests, 100% of tasks finished with "+tests.Model) {
				t.Errorf("%s: %s", row.Id, tests.Summary)
			}
		}
		if want := row.Id == "guardrails"; want != slices.Equal(models, []string{"model-quick", "model-plain", "model-harmed"}) || !want && len(models) != 0 {
			t.Errorf("%s measured with %v", row.Id, models)
		}
	}
	standing := &ProgramStanding{program: *DefaultProgramSettings()}
	repository := &ProgramTemplateRepository{Base: "base", RunnerId: NewId(), Runner: "build1", Zone: "UTC", Files: map[string]string{"go.mod": "module example.test/demo"},
		ReleaseTool: func(tool, version string) (ProgramSha256, bool) { return ProgramSha256{1}, true }}
	preview := func(model, agents string) *ProgramTemplatePreview {
		t.Helper()
		snapshot := *repository
		snapshot.Model = model
		snapshot.Files = map[string]string{"go.mod": "module example.test/demo"}
		if agents != "" {
			snapshot.Files["agents.md"] = agents
		}
		snapshot.Cell = ProgramTemplateCell{Model: model, ModelVersion: "1", Strength: "weak", HarnessVersion: "2", Serving: "test"}
		shown, err := standing.detectTemplate(&ProgramTemplateRequest{Template: "guardrails", Repository: "acme/api"}, releaseTemplate("guardrails"), &snapshot, "acme/api", nil)
		if err != nil {
			t.Fatal(err)
		}
		return shown
	}
	written := func(shown *ProgramTemplatePreview) *ProgramTemplateChange {
		for _, file := range shown.Files {
			if strings.EqualFold(file.Path, "AGENTS.md") {
				return &file
			}
		}
		return nil
	}
	full := releaseTemplate("guardrails").Agents[0].Spec.Instructions
	quick := preview("model-quick", "")
	if quick.Line == nil || quick.Line.Text != "Run make lint before you finish" || !strings.Contains(quick.Line.Summary, "raised goodput by 20% with model-quick") ||
		quick.Tests == nil || quick.Instructions != full {
		t.Fatalf("the measured line: %+v", quick.Line)
	}
	if file := written(quick); file == nil || file.Action != "new" || file.After != "Run make lint before you finish\n" || !slices.Contains(quick.installPaths(), "AGENTS.md") {
		t.Fatalf("the line's file: %+v", file)
	}
	if file := written(preview("model-quick", "Be kind.")); file == nil || file.Path != "agents.md" || file.Action != "merge" || file.After != "Be kind.\nRun make lint before you finish\n" {
		t.Fatalf("the line after the person's own: %+v", file)
	}
	if shown := preview("model-quick", "Run make lint before you finish\nBe kind.\n"); written(shown).Action != "adopt" || slices.Contains(shown.installPaths(), "agents.md") {
		t.Fatal("a line the repository already has was written again")
	}
	if plain := preview("model-plain", ""); plain.Line != nil || written(plain) != nil || plain.Tests == nil || plain.Instructions != full {
		t.Fatalf("a line that raised nothing was offered: %+v", plain.Line)
	}
	for _, model := range []string{"model-harmed", "model-unmeasured"} {
		shown := preview(model, "")
		if shown.Line != nil || written(shown) != nil || !strings.HasPrefix(full, shown.Instructions) || shown.Instructions == full ||
			!strings.Contains(shown.Instructions, releaseTemplate("guardrails").Template.Goal) || (shown.Tests != nil) != (model == "model-harmed") {
			t.Errorf("%s was offered instructions that do not help it: %+v", model, shown)
		}
	}
	blank := *repository
	blank.Model = "model-quick"
	blank.Files = map[string]string{"go.mod": "", "AGENTS.md": ""}
	blank.Cell = ProgramTemplateCell{Model: "model-quick", ModelVersion: "1", Strength: "weak", HarnessVersion: "2", Serving: "test"}
	if shown, err := standing.detectTemplate(&ProgramTemplateRequest{Template: "guardrails", Repository: "acme/api"}, releaseTemplate("guardrails"), &blank, "acme/api", nil); err != nil || shown.Line != nil {
		t.Fatalf("a file whose text was not read would be replaced: %v", err)
	}
}

// A person's changes stay out of the diff, or in the text it offers.
func TestProgramTemplateProposalKeepsChanges(t *testing.T) {
	installed := testEarlierTemplate(t, "0.9")
	latest := releaseTemplate("guardrails")
	find := func(changes []ProgramTemplateChange, path string) *ProgramTemplateChange {
		for _, change := range changes {
			if change.Path == path {
				return &change
			}
		}
		return nil
	}
	changed := installed.clone()
	changed.Agents[0].Spec.Instructions += "Keep my rules.\n"
	changed.Template.Checks[5].Seconds = 77
	proposal := templateProposal(installed, changed, latest)
	if find(proposal, "agents/fixer.md") != nil {
		t.Fatal("the update would undo the person's own instructions")
	}
	checks := find(proposal, "checks.json")
	var merged []ProgramTemplateCheck
	if checks == nil || checks.Action != "merge" || json.Unmarshal([]byte(checks.After), &merged) != nil || len(merged) != len(latest.Template.Checks) ||
		merged[5].Seconds != 77 || merged[0].Version != latest.Template.Checks[0].Version {
		t.Fatalf("both sides' checks were not merged: %+v", checks)
	}
	changed.Template.Checks[0].Version = "mine"
	checks = find(templateProposal(installed, changed, latest), "checks.json")
	if checks == nil || checks.Action != "beside" || !strings.Contains(checks.Before, `"mine"`) || strings.Contains(checks.After, `"mine"`) {
		t.Fatalf("one pin both sides moved: %+v", checks)
	}
	if checks = find(templateProposal(nil, changed, latest), "checks.json"); checks == nil || checks.Action != "beside" {
		t.Fatal("a program with no installed version was merged on a guess")
	}
}

// An update replaces the files its earlier version wrote and nobody touched since. One the person changed is merged, or
// stands beside the update's text.
func TestProgramTemplateUpdatesItsOwnFiles(t *testing.T) {
	latest, installed := releaseTemplate("guardrails"), testEarlierTemplate(t, "0.9")
	install := func(program *Program, name string) *ProgramTemplateFile {
		for i := range program.Template.Install {
			if program.Template.Install[i].Path == name {
				return &program.Template.Install[i]
			}
		}
		t.Fatalf("no %s", name)
		return nil
	}
	config, pins := install(installed, ".golangci.yml"), install(installed, ".ur/guardrails/pins.json")
	config.Content = strings.ReplaceAll(config.Content, "    - depguard\n", "")
	pins.Content = strings.ReplaceAll(pins.Content, "2.15.0", "2.14.0")
	moved := installed.Template.Checks[0]
	installed.Template.Tools = []ProgramTemplateTool{testTemplatePin(moved, moved.Tool+moved.Version)}
	installed.Template.Selection.Original = installed.templateOrigin()
	if config.Content == install(latest, ".golangci.yml").Content || pins.Content == install(latest, ".ur/guardrails/pins.json").Content {
		t.Fatal("the earlier version writes the same files")
	}
	standing := &ProgramStanding{program: *DefaultProgramSettings()}
	// the newer release no longer pins the version it moved a tool from
	repository := func(release *Program, files map[string]string) *ProgramTemplateRepository {
		held := map[string]string{"go.mod": "module example.test/demo"}
		maps.Copy(held, files)
		return &ProgramTemplateRepository{Base: "base", RunnerId: NewId(), Runner: "build1", Zone: "UTC", Model: harnessTestModel, Files: held,
			ReleaseTool: func(tool, version string) (ProgramSha256, bool) {
				return sha256.Sum256([]byte(tool + version)), release == installed || tool != moved.Tool || version != moved.Version
			}}
	}
	plan := func(previous *ProgramVersion, program *Program, files map[string]string) map[string]ProgramTemplateChange {
		t.Helper()
		request := &ProgramTemplateRequest{Template: "guardrails", Repository: "acme/service", Update: previous != nil}
		shown, err := standing.detectTemplate(request, program, repository(program, files), "acme/service", previous)
		if err != nil {
			t.Fatal(err)
		}
		changes := map[string]ProgramTemplateChange{}
		for _, file := range shown.Files {
			changes[file.Path] = file
		}
		return changes
	}
	wrote := map[string]string{}
	for name, file := range plan(nil, installed, nil) {
		wrote[name] = file.After
	}
	previous := &ProgramVersion{Program: installed, EntryId: NewId()}
	updated := plan(previous, latest, wrote)
	for _, name := range []string{".golangci.yml", ".ur/guardrails/pins.json", ".ur/guardrails/manifest.json"} {
		if file := updated[name]; file.Action != "update" || file.Before != wrote[name] || file.After == file.Before {
			t.Errorf("%s: %+v", name, file)
		}
	}
	if file := updated[".ur/guardrails/env"]; file.Action != "adopt" {
		t.Errorf("an unchanged file: %+v", file)
	}
	wrote[".golangci.yml"] += "# Personal changes\n"
	wrote[".ur/guardrails/manifest.json"] = "{}\n"
	updated = plan(previous, latest, wrote)
	if file := updated[".golangci.yml"]; file.Action != "merge" || !strings.Contains(file.After, "# Personal changes") || !strings.Contains(file.After, "depguard") {
		t.Errorf("a changed configuration: %+v", file)
	}
	proposal := ".ur/guardrails/proposals/.ur/guardrails/manifest.json"
	if file := updated[proposal]; file.Action != "beside" || file.After == "{}\n" {
		t.Errorf("a changed file: %+v", file)
	}
	wrote[proposal] = "hers\n"
	if file := plan(previous, latest, wrote)[proposal]; file.Action != "adopt" || file.After != "hers\n" {
		t.Errorf("an earlier proposal the person changed: %+v", file)
	}
}

// The last distributed archives have different bytes from today's.
// Keep approval for an untouched installation until its owner accepts an update.
func TestProgramTemplatePreviousBundle(t *testing.T) {
	previous := readTemplateRelease(os.DirFS("testdata/program/previous"))
	if len(previous) != 6 {
		t.Fatalf("read %d previous releases", len(previous))
	}
	for _, item := range previous {
		id := item.Template.Id
		item.Trusted = true
		for i := range item.Agents {
			item.Agents[i].Spec.Model = harnessTestModel
		}
		item.Template.Selection = &ProgramTemplateSelection{
			ScheduleId: NewId(), Repository: "acme/service", Base: "commit", Zone: "UTC",
			Schedule: item.Template.Trigger, Model: harnessTestModel, Files: []string{".golangci.yml"},
			PreviewSha256: strings.Repeat("1", 64),
		}
		item.Template.Selection.Original = item.templateOrigin()
		current := releaseTemplate(id)
		if current == nil || current.Template.Sha256 == item.Template.Sha256 {
			t.Fatalf("%s missing a newer release", id)
		}
		before := item.clone()
		entryId := NewId()
		update := item.templateUpdate(entryId)
		if update == nil || update.Proposal || update.EntryId != entryId || update.InstalledVersion != item.Template.Version ||
			update.Version != current.Template.Version || !templateNewer(update.Version, update.InstalledVersion) {
			t.Errorf("%s did not offer its new version", id)
		}
		if !item.matchesTemplateInstall() || !reflect.DeepEqual(item, before) {
			t.Errorf("%s lost or changed the approved installation", id)
		}
		item.Agents[0].Spec.Instructions += "Keep my rules.\n"
		if update := item.templateUpdate(entryId); update == nil || !update.Proposal || item.matchesTemplateInstall() {
			t.Errorf("%s failed to preserve personal changes", id)
		}
	}
}

// Applying one person's choices to a release must leave later previews unchanged.
func TestProgramTemplateIndependentChoices(t *testing.T) {
	expected := readTemplateRelease(templateRelease)
	for _, program := range expected {
		id := program.Template.Id
		edit := releaseTemplate(id)
		edit.Agents[0].Spec.Model = harnessTestModel
		edit.Agents[0].Spec.Tools[0] = "edited"
		for _, check := range edit.Template.Checks {
			check.Command[0] = "edited"
			for _, command := range check.Setup {
				command[0] = "edited"
			}
		}
		if !reflect.DeepEqual(program, releaseTemplate(id)) {
			t.Errorf("%s shared a change with the next preview", id)
		}
	}
}
