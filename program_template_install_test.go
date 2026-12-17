//go:build !ios_extension && !sidecar_http

// A signed synthetic vault and the real kind 29 effect with a read-only repository
// and a deterministic enclave fixture. No process, tool registry or host is contacted.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The fixture owns the only place a tool can run or a proposal can be delivered.
type templateFixture struct {
	snapshot sidecar.ProgramTemplateRepository
	files    map[string]string
	opens    int
	checks   int
	tamper   bool
	broken   bool
	extra    bool
	delivery *sidecar.ProgramTemplateDelivery
}

// Returns the member's immutable tree.
func (self *templateFixture) TemplateRepository(ctx context.Context, repository, task string) (*sidecar.ProgramTemplateRepository, error) {
	if repository != "acme/service" || task == "" {
		return nil, sidecar.ErrProgramInvalid
	}
	return &self.snapshot, nil
}

// Records whether the first run was reached before the approval.
func (self *templateFixture) TemplateWorkspace(ctx context.Context, runner sidecar.Id, repository, base string, entry sidecar.Id) (sidecar.ProgramTemplateWorkspace, error) {
	if runner != self.snapshot.RunnerId || base != self.snapshot.Base || entry == (sidecar.Id{}) {
		return nil, sidecar.ErrProgramInvalid
	}
	self.opens++
	return self, nil
}

// One independent release hash and a fixture artifact, optionally tampered.
func (self *templateFixture) Tool(ctx context.Context, tool, version string) (io.ReadCloser, sidecar.ProgramSha256, error) {
	contents := tool + " " + version
	hash := sha256.Sum256([]byte(contents))
	if self.tamper {
		contents += "!"
	}
	return io.NopCloser(strings.NewReader(contents)), hash, nil
}

// Only this disposable enclave workspace sees the files before delivery.
func (self *templateFixture) Prepare(ctx context.Context, files map[string]string) error {
	self.files = files
	return nil
}

// All checks are data and start with telemetry disabled.
func (self *templateFixture) Check(ctx context.Context, check sidecar.ProgramTemplateCheck, verified sidecar.ProgramSha256, environment map[string]string) ([]byte, int, error) {
	self.checks++
	if environment["DO_NOT_TRACK"] != "1" || environment["GOTELEMETRY"] != "off" || verified != sha256.Sum256([]byte(check.Tool+" "+check.Version)) {
		return nil, 1, sidecar.ErrProgramInvalid
	}
	if self.broken {
		return nil, 1, nil
	}
	switch check.Reader {
	case "golangci":
		if check.Tool == "golangci-lint" {
			return []byte(`{"Issues":[{"Text":"synthetic"}]}`), 0, nil
		}
		return []byte(`{"Issues":[]}`), 0, nil
	case "test2json":
		return []byte(`{"Action":"pass","Package":"example","Test":"Example"}`), 0, nil
	case "vitest":
		return []byte(`{"testResults":[{"assertionResults":[{"fullName":"example","status":"passed"}]}]}`), 0, nil
	case "junit":
		return []byte(`<testsuite><testcase name="example"/></testsuite>`), 0, nil
	case "pyright":
		return []byte(`{"generalDiagnostics":[]}`), 0, nil
	case "json":
		return []byte("[]"), 0, nil
	case "cargo":
		return []byte(`{"reason":"build-finished","success":true}`), 0, nil
	case "violations":
		return []byte(`{"summary":{"violations":[]}}`), 0, nil
	case "biome":
		return []byte(`{"diagnostics":[]}`), 0, nil
	}
	return nil, 0, nil
}

// A check may have touched a file the member did not see.
func (self *templateFixture) Changes(ctx context.Context) (map[string]string, error) {
	if self.extra {
		self.files["outside.txt"] = "extra"
	}
	return self.files, nil
}

// Keeps the exact effects for assertions.
func (self *templateFixture) Deliver(ctx context.Context, delivery *sidecar.ProgramTemplateDelivery) error {
	self.delivery = delivery
	return nil
}

// The fixture owns no goroutines.
func (self *templateFixture) Close() error { return nil }

// A program service with the vault and its existing approval gate.
func templateService(t *testing.T) (*testStandingWorld, *sidecar.ProgramStanding, *templateFixture, *sidecar.ProgramTemplateRequest) {
	t.Helper()
	world := newTestStandingWorld(t)
	host := &templateFixture{snapshot: sidecar.ProgramTemplateRepository{
		Base: "base", Files: map[string]string{"go.mod": "", ".golangci.yml": "# keep\nversion: \"2\"\nlinters:\n  enable: [custom]\n", "mix.exs": ""},
		RunnerId: sidecar.NewId(), Runner: "build1", Zone: "America/Chicago", Model: "example-model", Hosted: true, Actions: true,
	}}
	settings := sidecar.DefaultProgramSettings()
	settings.TemplateHost = host
	standing, err := sidecar.NewProgramStanding(&sidecar.ProgramStandingArgs{Record: func() (*sidecar.SidecarRecord, error) { return world.record, nil }, Authorize: world.gate.authorize, Models: testStandingModels{}, Program: settings})
	if err != nil {
		t.Fatal(err)
	}
	return world, standing, host, &sidecar.ProgramTemplateRequest{Template: "guardrails", Repository: "acme/service"}
}

// A preview is a pure read. Repeating an install after the tap must present identical bytes.
func TestProgramTemplateOneApproval(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	before := maps.Clone(host.snapshot.Files)
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Trigger != "weekly mon 06:00" || preview.RunNanoUsd != 1000000000 || preview.MonthNanoUsd != 10000000000 || !slices.Equal(preview.Unsupported, []string{"Elixir"}) || !preview.CanInstall {
		t.Fatalf("preview %+v", preview)
	}
	if !slices.ContainsFunc(preview.Files, func(file sidecar.ProgramTemplateChange) bool {
		return file.Action == "merge" && strings.Contains(file.After, "custom") && strings.Contains(file.After, "nolintlint") && strings.Contains(file.After, "# keep")
	}) {
		t.Fatal("config was replaced")
	}
	if !maps.Equal(host.snapshot.Files, before) || host.opens != 0 || len(world.gate.presented) != 0 {
		t.Fatal("preview had effects")
	}
	request.PreviewSha256 = preview.PreviewSha256
	host.snapshot.Base = "moved"
	if _, err := standing.InstallTemplate(ctx, request, true); !errors.Is(err, sidecar.ErrProgramInvalid) {
		t.Fatal("stale preview", err)
	}
	host.snapshot.Base = "base"
	if _, err := standing.InstallTemplate(ctx, request, false); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Fatal("unconfirmed", err)
	}
	pending, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || pending.Pending == "" || len(world.gate.presented) != 1 || host.opens != 0 {
		t.Fatalf("pending %+v %v", pending, err)
	}
	card, err := sidecar.ParseProgramScheduleAction(world.gate.presented[0], nil)
	if err != nil || card.Template == nil || card.Template.PreviewSha256.String() != preview.PreviewSha256 || !slices.Contains(card.Template.Files, ".golangci.yml") {
		t.Fatalf("card %+v %v", card, err)
	}
	world.gate.approved = true
	installed, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(world.gate.presented) != 2 || !bytes.Equal(world.gate.presented[0], world.gate.presented[1]) || installed.Program != pending.Program || host.opens != 1 || host.checks != len(preview.Checks) {
		t.Fatal("approval or checks changed")
	}
	if installed.Parked || !installed.Draft || installed.Branch != "ur/guardrails/install" || installed.Findings != 1 || !strings.Contains(host.delivery.Files[preview.Baseline], "synthetic") {
		t.Fatalf("first run %+v", installed)
	}
	version, err := world.store.Get(ctx, installed.Program)
	if err != nil || version.Program.Kind != sidecar.ProgramKindTemplate || version.Program.Agents[0].Spec.Profile != sidecar.HarnessProfileEnclave {
		t.Fatalf("saved %+v %v", version, err)
	}
	if len(world.schedules(installed.Schedule)) != 1 {
		t.Fatal("schedule count")
	}
}

// A missing runner does not hide the preview. Tampered tools and missing reports cannot advance delivery.
func TestProgramTemplateEnclaveRefusals(t *testing.T) {
	world, standing, host, request := templateService(t)
	world.gate.approved = true
	host.snapshot.RunnerId = sidecar.Id{}
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || preview.CanInstall {
		t.Fatalf("missing runner %+v %v", preview, err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	if _, err := standing.InstallTemplate(t.Context(), request, true); !errors.Is(err, sidecar.ErrProgramTemplateUnavailable) || len(world.gate.presented) != 0 {
		t.Fatal("missing runner", err)
	}
	host.snapshot.RunnerId = sidecar.NewId()
	preview, err = standing.PreviewTemplate(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	host.tamper = true
	if _, err := standing.InstallTemplate(t.Context(), request, true); err == nil || host.checks != 0 || host.delivery != nil {
		t.Fatal("tampered tool", err)
	}
	host.tamper = false
	host.broken = true
	if _, err := standing.InstallTemplate(t.Context(), request, true); err == nil || host.checks == 0 || host.delivery != nil {
		t.Fatal("broken output", err)
	}
	host.broken = false
	host.extra = true
	result, err := standing.InstallTemplate(t.Context(), request, true)
	if err != nil || !result.Parked || host.delivery.Draft || !host.delivery.Parked {
		t.Fatalf("wider diff %+v %v", result, err)
	}
}

// Both installations run for every first-stage language without executing local tools.
func TestProgramTemplateLanguages(t *testing.T) {
	for _, id := range []string{"guardrails", "ci-gate"} {
		for _, marker := range []string{"go.mod", "app.ts", "app.js", "pyproject.toml", "Cargo.toml"} {
			world, standing, host, request := templateService(t)
			host.snapshot.Files = map[string]string{marker: ""}
			world.gate.approved = true
			request.Template = id
			preview, err := standing.PreviewTemplate(t.Context(), request)
			if err != nil || !preview.CanInstall || len(preview.Languages) != 1 {
				t.Fatalf("%s %s %+v %v", id, marker, preview, err)
			}
			request.PreviewSha256 = preview.PreviewSha256
			result, err := standing.InstallTemplate(t.Context(), request, true)
			if err != nil || result.Parked || host.checks == 0 {
				t.Fatalf("%s %s %+v %v", id, marker, result, err)
			}
			if id == "ci-gate" && !strings.Contains(host.delivery.Files[".github/workflows/ur-ci-gate.yml"], "if: always()") {
				t.Fatalf("%s: missing aggregate", marker)
			}
		}
	}
}
