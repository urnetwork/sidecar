//go:build !ios_extension && !sidecar_http && !js

// The ordinary program launcher must never bypass the scoped template
// checks or expose a finding from a paused rule.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A confirmed button and a trusted manifest still leave the private
// runner unavailable without an authenticated personal control.
func TestProgramTemplateVaultNoGenericLaunch(t *testing.T) {
	version, _ := testTemplateHealthVersion(t)
	read := false
	run, err := NewProgramRun(&ProgramRunSources{
		Program: func(_ context.Context, id Id) (*ProgramVersion, error) {
			if id != version.Program.Id {
				return nil, ErrProgramNotFound
			}
			read = true
			return version, nil
		},
		Harness: func() (*Harness, error) {
			t.Error("the ordinary launcher reached the Harness")
			return nil, ErrProgramTemplateUnavailable
		},
		Ceilings: func(context.Context) (*ProgramRunCeilings, error) {
			t.Error("the ordinary launcher requested a budget")
			return nil, ErrProgramTemplateUnavailable
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := run.Start(t.Context(), &ProgramRunArgs{Program: version.Program.Id, Confirmed: true})
	if !read || result != nil || !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Fatalf("template read %t, launch result %v, error %v", read, result, err)
	}
	start := &ProgramScheduledStart{Version: version, Approval: &ProgramStandingApproval{Template: version.Program.templateApproval()}}
	if (&ProgramScheduler{}).runTemplateChecks(t.Context(), start) == nil {
		t.Fatal("copied template approval launched")
	}
}

// Records what a Run hands its enclave launcher.
type testTemplateLauncher struct {
	runs  int
	other int
}

// Counts a run of another kind, which nothing here builds.
func (self *testTemplateLauncher) runProgramInEnclave(context.Context, *ProgramVersion, *ProgramRunArgs) (*ProgramRunResult, error) {
	self.other++
	return nil, ErrProgramTemplateUnavailable
}

// Counts the template's run.
func (self *testTemplateLauncher) runTemplateInEnclave(_ context.Context, version *ProgramVersion, _ *ProgramRunArgs) (*ProgramRunResult, error) {
	self.runs++
	return &ProgramRunResult{Program: version.Program.Id}, nil
}

// Only a person's plain Run reaches the template's own route. A schedule, a receiving host, an input and a deadline
// are still refused, and none of them falls through to an ordinary program's (QD-2149).
func TestProgramTemplatePersonalRoute(t *testing.T) {
	version, _ := testTemplateHealthVersion(t)
	launcher := &testTemplateLauncher{}
	run, err := NewProgramRun(&ProgramRunSources{
		enclave: launcher,
		Program: func(context.Context, Id) (*ProgramVersion, error) { return version, nil },
		Harness: func() (*Harness, error) {
			t.Error("a template reached this device's Harness")
			return nil, ErrProgramTemplateUnavailable
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	args := &ProgramRunArgs{Program: version.Program.Id, Confirmed: true}
	if result, err := run.Start(t.Context(), args); err != nil || result.Program != version.Program.Id || launcher.runs != 1 {
		t.Fatalf("the person's Run came to %+v %v", result, err)
	}
	if _, err := run.Start(t.Context(), &ProgramRunArgs{Program: version.Program.Id}); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("ran unconfirmed: %v", err)
	}
	for name, refused := range map[string]*ProgramRunArgs{
		"input":    {Program: version.Program.Id, Confirmed: true, Inputs: map[string]string{"goal": "all"}},
		"deadline": {Program: version.Program.Id, Confirmed: true, Deadline: time.UnixMilli(1)},
		"receiver": {Program: version.Program.Id, Confirmed: true, recheck: func(context.Context) error { return nil }},
	} {
		if _, err := run.Start(t.Context(), refused); !errors.Is(err, ErrProgramTemplateUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	scheduled := context.WithValue(t.Context(), approvalScheduleContextKey{}, &programScheduledRun{})
	if _, err := run.Start(scheduled, args); !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Errorf("a schedule: %v", err)
	}
	if launcher.runs != 1 || launcher.other != 0 {
		t.Fatalf("%d template routes, %d ordinary ones", launcher.runs, launcher.other)
	}
}

// The enclave's answer names the claim under the template's own schedule and no agent, and an ordinary program's names
// its agent and no schedule.
func TestProgramTemplateRunAnswer(t *testing.T) {
	version, _ := testTemplateHealthVersion(t)
	template := version.Program
	schedule, other := template.Template.Selection.ScheduleId, NewId()
	ordinary := testRunProgram(true)
	for _, c := range []struct {
		program *Program
		result  ProgramRunResult
		started bool
	}{
		{program: template, result: ProgramRunResult{Name: "Guardrails", Run: NewId(), Schedule: &schedule}, started: true},
		{program: template, result: ProgramRunResult{Name: "Guardrails", Run: NewId()}},
		{program: template, result: ProgramRunResult{Name: "Guardrails", Run: NewId(), Schedule: &other}},
		{program: template, result: ProgramRunResult{Name: "Guardrails", Schedule: &schedule}},
		{program: template, result: ProgramRunResult{Name: "Guardrails", Run: NewId(), Schedule: &schedule, Agent: NewId()}},
		{program: ordinary, result: ProgramRunResult{Name: "lead", Run: NewId(), Agent: NewId(), Model: "example-model"}, started: true},
		{program: ordinary, result: ProgramRunResult{Name: "lead", Run: NewId(), Agent: NewId(), Model: "example-model", Schedule: &schedule}},
		{program: ordinary, result: ProgramRunResult{Name: "lead", Run: NewId(), Model: "example-model"}},
	} {
		if started := c.result.startedOf(c.program); started != c.started {
			t.Errorf("%s: %+v reads as started %t", c.program.Name, c.result, started)
		}
	}
}

// Match duplicate diagnostics as a multiset per rule. Keep the window
// distinct from the full text, including in the presence of paused rules.
func TestProgramTemplateVaultReportedFindings(t *testing.T) {
	checks := []ProgramTemplateCheck{{Language: "Go", Tool: "lint"}, {Language: "Go", Tool: "other"}}
	base := []*templateMachineReport{{findings: []string{"same", "same", "other"}}, {findings: []string{"private"}}}
	after := []*templateMachineReport{{findings: []string{"same"}}, {}}
	paused := map[string]bool{"Go/other": true}
	result := &templateRunResult{}
	for range 3 {
		result.observations = append(result.observations, templateObservation{Rule: "Go/lint", FindingId: NewId()})
	}
	if err := result.markFixed(checks, base, after, paused); err != nil {
		t.Fatal(err)
	}
	if result.observations[0].Fixed || !result.observations[1].Fixed || !result.observations[2].Fixed {
		t.Fatal("wrong finding identity")
	}
	after[0].findings = []string{"unseen"}
	if result.markFixed(checks, base, after, paused) == nil {
		t.Fatal("unexpected finding marked fixed")
	}
}

// A second run verifies the first delivery but cannot recreate its files.
func TestProgramTemplateRecurringChecks(t *testing.T) {
	version, _ := testTemplateHealthVersion(t)
	program := version.Program
	template := program.Template
	selected := template.Selection
	card := program.templateApproval()
	service := &ProgramStanding{program: *DefaultProgramSettings()}
	ctx := t.Context()
	receipt := &ProgramTemplateResult{Program: program.Id, Schedule: selected.ScheduleId, Branch: template.Prefix + "install"}
	repo := &ProgramTemplateRepository{
		Base: "current", RunnerId: NewId(), Runner: "runner", Model: selected.Model, Zone: "UTC",
		Files: map[string]string{"go.mod": "module example", ".ur/guardrails/baseline.json": "{}"},
		Installed: func(ctx context.Context, id, schedule Id, release string) (*ProgramTemplateResult, error) {
			if id != program.Id || schedule != selected.ScheduleId || release != template.Sha256 {
				t.Fatal("receipt for different release")
			}
			return receipt, ctx.Err()
		},
		ReleaseTool: func(tool, version string) (ProgramSha256, bool) {
			return ProgramSha256{1}, true
		},
	}
	request := &ProgramTemplateRequest{Template: template.Id, Repository: selected.Repository}
	if _, err := service.detectTemplate(request, program, repo, selected.Repository, nil); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("new install over old baseline: %v", err)
	}
	repo.Files[".ur/guardrails/proposals/.golangci.yml"] = "proposal"
	preview, err := service.recurringChecks(ctx, program, repo, card)
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Checks) == 0 || len(preview.ToolPins) == 0 || len(preview.Files) != 0 || preview.CanInstall || preview.Baseline != "" {
		t.Fatalf("checks or paths: %+v", preview)
	}
	// Guardrails lists no test suite, and its run ends on the gate's one for Go
	suite := preview.Checks[len(preview.Checks)-1]
	if len(preview.Checks) != 6 || !suite.Whole || suite.Command[0] != "go" || !preview.suites[templateCheckName(suite)] || len(preview.suites) != 1 ||
		preview.ToolPins[suite.Tool+"@"+suite.Version] == (ProgramSha256{}) {
		t.Fatalf("the run has no suite: %+v", preview.Checks)
	}
	for name, change := range map[string]func(*ProgramTemplateRepository){
		"receipt": func(r *ProgramTemplateRepository) { r.Installed = nil },
		"branch": func(r *ProgramTemplateRepository) {
			r.Installed = func(context.Context, Id, Id, string) (*ProgramTemplateResult, error) {
				wrong := *receipt
				wrong.Branch = template.Prefix + "update"
				return &wrong, nil
			}
		},
		"alias":     func(r *ProgramTemplateRepository) { r.Files = map[string]string{"go.mod": "", "GO.MOD": ""} },
		"traversal": func(r *ProgramTemplateRepository) { r.Files = map[string]string{"go.mod": "", "../key": ""} },
		"pins":      func(r *ProgramTemplateRepository) { r.ReleaseTool = nil },
		"empty":     func(r *ProgramTemplateRepository) { r.Files = nil },
	} {
		r := *repo
		change(&r)
		if _, err := service.recurringChecks(ctx, program, &r, card); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	// the suite is no check of the install's preview, so the run says which build its release has none of
	missing := *repo
	missing.ReleaseTool = func(tool, version string) (ProgramSha256, bool) { return ProgramSha256{1}, tool != suite.Tool }
	if _, err := service.recurringChecks(ctx, program, &missing, card); !errors.Is(err, ErrProgramTemplateUnavailable) || !strings.HasSuffix(err.Error(), "pins no build of "+suite.Tool+"@"+suite.Version) {
		t.Errorf("a suite without a pin: %v", err)
	}
	card.Drafts = &ProgramTemplateDraftQuote{}
	if _, err := service.recurringChecks(ctx, program, repo, card); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatal("draft scope changed", err)
	}
}

// A repository of several languages runs each one's suite, once: the
// template's own where it has one, and the gate's for the others. A language
// with neither can't be run, whatever the template checks in it.
func TestProgramTemplateRecurringSuites(t *testing.T) {
	repo := func(files ...string) *ProgramTemplateRepository {
		repo := &ProgramTemplateRepository{Files: map[string]string{}, ReleaseTool: func(tool, version string) (ProgramSha256, bool) {
			return ProgramSha256{1}, true
		}}
		for _, name := range files {
			repo.Files[name] = ""
		}
		return repo
	}
	for _, row := range []struct {
		template    string
		files       []string
		suites      []string
		added       int
		unsupported []string
	}{
		{template: "mutation", files: []string{"go.mod", "build.gradle.kts"}, suites: []string{"Go", "Gradle"}, added: 2},
		{template: "mutation", files: []string{"go.mod", "package.json", "pyproject.toml", "Cargo.toml"}, suites: []string{"Go", "Vitest", "cargo-nextest", "pytest"}, added: 4},
		{template: "properties", files: []string{"go.mod", "build.gradle.kts"}, suites: []string{"Kotest", "rapid"}},
		{template: "ci-gate", files: []string{"go.mod"}, suites: []string{"Go"}},
		{template: "dead-code", files: []string{"go.mod", "build.gradle.kts"}, suites: []string{"Go", "Gradle"}, added: 2},
		{template: "guardrails", files: []string{"Package.swift", "build.gradle.kts"}, suites: []string{"Gradle", "Swift"}, added: 2},
	} {
		preview := &ProgramTemplatePreview{}
		repository := repo(row.files...)
		preview.detectChecks(releaseTemplate(row.template).Template, repository)
		preview.addSuite(repository)
		var suites []string
		for _, check := range preview.Checks {
			if check.Whole {
				suites = append(suites, check.Tool)
			}
		}
		slices.Sort(suites)
		if !slices.Equal(suites, row.suites) || len(preview.suites) != row.added || !slices.Equal(preview.Unsupported, row.unsupported) || len(preview.MissingPins) != 0 {
			t.Errorf("%s on %v runs %v, %d of them the gate's, without %v", row.template, row.files, suites, len(preview.suites), preview.Unsupported)
		}
	}
}

// Stands still at one moment.
type testTemplateMoment struct {
	RealClock
	at time.Time
}

// The one moment.
func (self testTemplateMoment) Now() time.Time { return self.at }

// §29.10, §35.5: every template's default trigger names no window, so its runs
// take the default any run takes, from their start. A window keeps its own end.
func TestProgramTemplateRunDeadline(t *testing.T) {
	at := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)
	settings := DefaultHarnessSettings()
	settings.Deadline.Default = 40 * time.Minute
	for _, test := range []struct {
		start    time.Time
		harness  *HarnessSettings
		deadline time.Time
	}{
		{start: at.Add(30 * time.Minute), harness: settings, deadline: at.Add(30 * time.Minute)},
		{harness: settings, deadline: at.Add(40 * time.Minute)},
		{deadline: at.Add(DefaultHarnessSettings().Deadline.Default)},
	} {
		scheduler := &ProgramScheduler{Clock: testTemplateMoment{at: at}, runner: &Sidecar{settings: &SidecarSettings{Harness: test.harness}}}
		deadline, err := scheduler.templateDeadline(t.Context(), &ProgramScheduledStart{Deadline: test.start})
		if err != nil || !deadline.Equal(test.deadline) || !deadline.After(at) {
			t.Fatalf("a run from %s with the window's end %s ends %s, want %s: %v", at, test.start, deadline, test.deadline, err)
		}
	}
	// the eval suite's hundreds of runs take the settings' longer time, or a person's own longer default
	evals := &ProgramVersion{Program: &Program{Template: &ProgramTemplate{Id: "evals"}}}
	for _, test := range []struct{ own, want time.Duration }{{own: 40 * time.Minute, want: 12 * time.Hour}, {own: 20 * time.Hour, want: 20 * time.Hour}} {
		harness := DefaultHarnessSettings()
		harness.Deadline.Default = test.own
		scheduler := &ProgramScheduler{Clock: testTemplateMoment{at: at}, runner: &Sidecar{settings: &SidecarSettings{Harness: harness}}, Standing: &ProgramStanding{program: *DefaultProgramSettings()}}
		if deadline, err := scheduler.templateDeadline(t.Context(), &ProgramScheduledStart{Version: evals}); err != nil || !deadline.Equal(at.Add(test.want)) {
			t.Fatalf("an evaluation ends %s, want %s after %s: %v", deadline, test.want, at, err)
		}
	}
	for _, template := range readTemplateRelease(templateRelease) {
		trigger, err := ParseProgramTrigger(template.Template.Trigger, "Etc/UTC", DefaultProgramSettings())
		if err != nil || trigger.Window() != 0 {
			t.Fatalf("%s runs %q: %v", template.Template.Id, template.Template.Trigger, err)
		}
	}
}

// A sweep is held to the formatters its repository uses, whose findings are never the sweep's own (DESIGN-COMPUTE 41.18).
func TestProgramTemplateSweepFormatters(t *testing.T) {
	repository := &ProgramTemplateRepository{Files: map[string]string{"go.mod": "", "package.json": "{}", ".prettierrc": "{}", "pyproject.toml": "", "Package.swift": ""},
		ReleaseTool: func(tool, version string) (ProgramSha256, bool) { return ProgramSha256{1}, true }}
	preview := &ProgramTemplatePreview{}
	preview.detectChecks(releaseTemplate("dead-code").Template, repository)
	own := len(preview.Checks)
	preview.addSuite(repository)
	suites := len(preview.suites)
	preview.addFormatters(repository)
	var formatters []string
	for _, check := range preview.Checks[own+suites:] {
		formatters = append(formatters, check.Tool)
		if !preview.suites[templateCheckName(check)] || strings.Contains(strings.Join(check.Command, " "), ".ur/guardrails/") {
			t.Errorf("%s would find things of its own or write another template's file: %v", check.Tool, check.Command)
		}
	}
	if got := strings.Join(formatters, " "); got != "gofumpt Prettier Ruff SwiftFormat" {
		t.Errorf("the formatters are %q", got)
	}
	for _, check := range preview.Checks[:own] {
		if preview.suites[templateCheckName(check)] {
			t.Errorf("%s finds nothing of its own", templateCheckName(check))
		}
	}
	if len(preview.MissingPins) != 0 {
		t.Errorf("no pins for %v", preview.MissingPins)
	}
}
