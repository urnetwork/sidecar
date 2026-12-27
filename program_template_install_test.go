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
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The fixture owns the only place a tool can run or a proposal can be delivered.
type templateFixture struct {
	decisions    map[sidecar.Id][]byte
	gate         *testStandingGate
	entry        sidecar.Id
	receipts     map[sidecar.Id]sidecar.ProgramTemplateResult
	deliveries   int
	revoked      bool
	loseDelivery bool
	snapshot     sidecar.ProgramTemplateRepository
	files        map[string]string
	onChanges    func()
	// What each next opening of the workspace answers first.
	refuse []error
	opens  int
	checks int
	tamper bool
	repin  bool
	broken bool
	extra  bool
	// the command its checks need and the runner lacks
	missing  string
	delivery *sidecar.ProgramTemplateDelivery
	// hears each opening's context, which holds the claim of an install the enclave does
	opened func(ctx context.Context)
	// how many of the next readings of the vault fail
	away int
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
	if 0 < len(self.refuse) {
		err := self.refuse[0]
		self.refuse = self.refuse[1:]
		return nil, err
	}
	self.entry = entry
	self.opens++
	if self.opened != nil {
		self.opened(ctx)
	}
	return self, nil
}

// The runner reads only the current, already approved action for this fixture.
func (self *templateFixture) TemplateDecision(ctx context.Context, runner, entry, approval sidecar.Id) ([]byte, error) {
	if prior := self.decisions[approval]; prior != nil && !self.revoked && runner == self.snapshot.RunnerId && entry != (sidecar.Id{}) {
		return bytes.Clone(prior), ctx.Err()
	}
	if self.revoked || runner != self.snapshot.RunnerId || entry == (sidecar.Id{}) || self.gate == nil || !self.gate.approved || approval != self.gate.approvalId || len(self.gate.presented) == 0 {
		return nil, sidecar.ErrProgramStandingNotCovered
	}
	return bytes.Clone(self.gate.presented[len(self.gate.presented)-1]), nil
}

// A lost answer recovers the stored receipt without running another check.
func (self *templateFixture) Receipt(ctx context.Context) (*sidecar.ProgramTemplateResult, error) {
	if result, ok := self.receipts[self.entry]; ok {
		return &result, nil
	}
	return nil, nil
}

// One independent release hash and a fixture artifact, optionally tampered.
func (self *templateFixture) Tool(ctx context.Context, tool, version string) (io.ReadCloser, sidecar.ProgramSha256, error) {
	contents := tool + " " + version
	hash := sha256.Sum256([]byte(contents))
	if self.tamper {
		contents += "!"
		if self.repin {
			hash = sha256.Sum256([]byte(contents))
		}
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
	if self.missing != "" {
		return nil, 0, &exec.Error{Name: self.missing, Err: exec.ErrNotFound}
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
	case "eslint":
		return []byte(`[{"filePath":"web.ts","messages":[]}]`), 0, nil
	case "vitest":
		return []byte(`{"testResults":[{"assertionResults":[{"fullName":"example","status":"passed"}]}]}`), 0, nil
	case "junit", "nextest":
		return []byte(`<testsuite><testcase name="example"/></testsuite>`), 0, nil
	case "import-linter":
		return []byte("Contracts: 1 kept, 0 broken.\n"), 0, nil
	case "cargo-deny":
		return []byte(`{"type":"summary","fields":{}}`), 0, nil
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
	case "sarif":
		return []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"a"}},"results":[]}]}`), 0, nil
	}
	return nil, 0, nil
}

// A check may have touched a file the member did not see.
func (self *templateFixture) Changes(ctx context.Context) (map[string]string, error) {
	if self.onChanges != nil {
		self.onChanges()
	}
	if self.extra {
		self.files["outside.txt"] = "extra"
	}
	return self.files, nil
}

// Keeps the exact effects for assertions.
func (self *templateFixture) Deliver(ctx context.Context, delivery *sidecar.ProgramTemplateDelivery) error {
	if _, ok := self.receipts[self.entry]; ok {
		return sidecar.ErrProgramVersionConflict
	}
	self.delivery = delivery
	self.deliveries++
	self.receipts[self.entry] = delivery.Result
	if self.loseDelivery {
		return errTestStandingAnswerLost
	}
	return nil
}

// The fixture owns no goroutines.
func (self *templateFixture) Close() error { return nil }

// A program service with the vault and its existing approval gate.
func templateService(t *testing.T) (*testStandingWorld, *sidecar.ProgramStanding, *templateFixture, *sidecar.ProgramTemplateRequest) {
	t.Helper()
	world := newTestStandingWorld(t)
	standing, host, request := templateServiceOn(t, world)
	return world, standing, host, request
}

// The same service on a world that already stands.
func templateServiceOn(t *testing.T, world *testStandingWorld) (*sidecar.ProgramStanding, *templateFixture, *sidecar.ProgramTemplateRequest) {
	t.Helper()
	host := &templateFixture{gate: world.gate, receipts: map[sidecar.Id]sidecar.ProgramTemplateResult{}, snapshot: sidecar.ProgramTemplateRepository{
		ReleaseTool: func(tool, version string) (sidecar.ProgramSha256, bool) {
			return sha256.Sum256([]byte(tool + " " + version)), true
		},
		Base: "base", Files: map[string]string{"go.mod": "", ".golangci.yml": "# keep\nversion: \"2\"\nlinters:\n  enable: [custom]\n", "mix.exs": ""},
		RunnerId: sidecar.NewId(), Runner: "build1", Zone: "America/Chicago", Model: "example-model", Hosted: true, Actions: true,
	}}
	settings := sidecar.DefaultProgramSettings()
	settings.TemplateHost = host
	standing, err := sidecar.NewProgramStanding(&sidecar.ProgramStandingArgs{Record: func() (*sidecar.SidecarRecord, error) {
		if 0 < host.away {
			host.away--
			return nil, sidecar.ErrProgramVaultUnavailable
		}
		return world.record, nil
	}, Authorize: world.gate.authorize, Models: testStandingModels{}, Program: settings})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.StandingReviewersForTest(standing)
	sidecar.ConfirmStandingSavesForTest(t, standing)
	return standing, host, &sidecar.ProgramTemplateRequest{Template: "guardrails", Repository: "acme/service"}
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
	// the person reads which tool it was, its version and what it was held to (TMPL-7)
	mismatch := preview.Checks[0].Tool + " " + preview.Checks[0].Version + ": checksum doesn't match the lockfile"
	if _, err := standing.InstallTemplate(t.Context(), request, true); err == nil || !strings.Contains(err.Error(), mismatch) || host.checks != 0 || host.delivery != nil {
		t.Fatal("tampered tool", err)
	}
	host.repin = true
	if _, err := standing.InstallTemplate(t.Context(), request, true); err == nil || host.checks != 0 || host.delivery != nil {
		t.Fatal("workspace substituted a matching hash", err)
	}
	host.tamper = false
	host.repin = false
	host.broken = true
	if _, err := standing.InstallTemplate(t.Context(), request, true); err == nil || host.checks == 0 || host.delivery != nil {
		t.Fatal("broken output", err)
	}
	host.broken = false
	host.missing = "uv"
	if _, err := standing.InstallTemplate(t.Context(), request, true); err == nil || !strings.Contains(err.Error(), " can't run: uv isn't installed in "+preview.Runner) || host.delivery != nil {
		t.Fatal("a runner without the checks' command", err)
	}
	host.missing = ""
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

// A pending update reconstructs the same diff against its predecessor on the next call.
// A subsequent personal edit always changes the next update into a proposal.
func TestProgramTemplateUpdateRetry(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	initial, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := world.store.Get(ctx, initial.Program)
	if err != nil {
		t.Fatal(err)
	}
	// Recreate a standing definition as saved by an earlier release.
	old := previous.Program
	old.Template.Version = "0.9"
	old.Template.Checks[0].Version = "previous"
	old.Template.Selection.Original = ""
	digest, err := sidecar.ProgramManifestSha256(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Template.Selection.Original = sidecar.ProgramSha256(digest).String()
	world.put(old, &previous.EntryId, sidecar.RecordSourceApprover)
	world.gate.approvalId = sidecar.NewId()
	world.gate.approved = false
	request.Update = true
	request.PreviewSha256 = ""
	preview, err = standing.PreviewTemplate(ctx, request)
	if err != nil || preview.Previous != "0.9" || !preview.CanInstall || preview.Proposal || len(preview.Changes) == 0 || host.opens != 1 {
		t.Fatalf("update preview %v %v", preview, err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	pending, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || pending.Pending == "" || pending.Schedule != initial.Schedule || pending.Program != initial.Program || host.opens != 1 {
		t.Fatalf("pending %+v %v", pending, err)
	}
	world.gate.approved = true
	updated, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || updated.Branch != "ur/guardrails/update" || !strings.HasPrefix(host.delivery.Title, "Changes checks:") || updated.Schedule != initial.Schedule || host.opens != 2 || !updated.Parked || host.delivery.Draft {
		t.Fatalf("updated %+v %v", updated, err)
	}
	if len(world.gate.presented) != 3 || !bytes.Equal(world.gate.presented[1], world.gate.presented[2]) {
		t.Fatal("update changed while awaiting approval")
	}
	current, err := world.store.Get(ctx, updated.Program)
	if err != nil {
		t.Fatal(err)
	}
	current.Program.Agents[0].Spec.Instructions += "Keep my rules."
	world.put(current.Program, &current.EntryId, sidecar.RecordSourceApprover)
	request.PreviewSha256 = ""
	preview, err = standing.PreviewTemplate(ctx, request)
	if err != nil || !preview.Proposal || preview.CanInstall || host.opens != 2 {
		t.Fatalf("personal edit %v %v", preview, err)
	}
	// The release has nothing newer to offer, so its diff holds nothing that would undo the edit.
	for _, change := range preview.Changes {
		if change.Action != "baseline" {
			t.Fatalf("the proposal replaces the person's own change: %+v", change)
		}
	}
}

// An existing formatter and linter stay in charge. The release adds its own
// TypeScript check without overwriting either repository configuration.
func TestProgramTemplateAdoptsExistingTools(t *testing.T) {
	world, standing, host, request := templateService(t)
	world.gate.approved = true
	host.snapshot.Files = map[string]string{
		"package.json":      `{"devDependencies":{"eslint":"10.16.0","prettier":"3.10.2"}}`,
		"eslint.config.mjs": "export default []", ".prettierrc": "{}", "pyproject.toml": "[tool.black]\n[tool.mypy]\n",
	}
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || !preview.CanInstall {
		t.Fatalf("review %+v %v", preview, err)
	}
	var selected []string
	for _, check := range preview.Checks {
		selected = append(selected, check.Tool)
	}
	for _, tool := range []string{"typescript-eslint", "ESLint", "Prettier", "Black", "mypy", "Ruff"} {
		if !slices.Contains(selected, tool) {
			t.Fatalf("no %s among %v", tool, selected)
		}
	}
	if slices.Contains(selected, "Biome") || slices.Contains(selected, "basedpyright") {
		t.Fatal(selected)
	}
	request.PreviewSha256 = preview.PreviewSha256
	result, err := standing.InstallTemplate(t.Context(), request, true)
	if err != nil || result.Parked {
		t.Fatalf("%+v %v", result, err)
	}
	for _, name := range []string{"eslint.config.mjs", ".prettierrc", "biome.json", "pyproject.toml"} {
		if _, ok := host.delivery.Files[name]; ok {
			t.Fatalf("unexpected write to %s", name)
		}
	}
	if !strings.Contains(host.delivery.Files[".ur/guardrails/typescript-eslint.mjs"], "reportUnusedDisableDirectives") {
		t.Fatal("unused suppression check missing")
	}
}

// No binary may supply its own trust. A release without checksums still allows inspection.
func TestProgramTemplateMissingReleasePins(t *testing.T) {
	world, standing, host, request := templateService(t)
	host.snapshot.ReleaseTool = nil
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || preview.CanInstall || len(preview.MissingPins) == 0 || len(preview.ToolPins) != 0 {
		t.Fatalf("unpinned preview %+v %v", preview, err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	if _, err := standing.InstallTemplate(t.Context(), request, true); !errors.Is(err, sidecar.ErrProgramTemplateUnavailable) || len(world.gate.presented) != 0 || host.opens != 0 {
		t.Fatal(err)
	}
}

// The release's pins and the exact selected base must still be available before delivery.
// Losing trust or changing the active schedule after a check cannot authorize a push.
func TestProgramTemplateAuthorityAtDelivery(t *testing.T) {
	for _, scenario := range []string{"base", "host policy", "trust", "pins", "cancellation", "runner", "grant", "decision"} {
		testProgramTemplateAuthorityAtDelivery(t, scenario)
	}
}

// Isolate cancellation and the approved snapshot for one delivery attempt.
func testProgramTemplateAuthorityAtDelivery(t *testing.T, scenario string) {
	t.Helper()
	world, standing, host, request := templateService(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(scenario, err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	host.onChanges = func() {
		switch scenario {
		case "runner":
			host.snapshot.RunnerId = sidecar.NewId()
		case "grant":
			host.revoked = true
		case "decision":
			world.gate.presented[0][0] ^= 1
		case "base":
			host.snapshot.Base = "new-head"
		case "host policy":
			host.snapshot.Hosted = false
		case "trust":
			card, err := sidecar.ParseProgramScheduleAction(world.gate.presented[0], nil)
			if err != nil {
				t.Fatal(scenario, err)
			}
			version, err := world.store.Get(ctx, card.Schedule.ProgramId)
			if err != nil {
				t.Fatal(scenario, err)
			}
			version.Program.Trusted = false
			world.put(version.Program, &version.EntryId, sidecar.RecordSourceApprover)
		case "pins":
			host.snapshot.ReleaseTool = nil
		case "cancellation":
			cancel()
		}
	}
	if _, err := standing.InstallTemplate(ctx, request, true); err == nil || host.delivery != nil || host.checks == 0 {
		t.Fatalf("first run delivered after %s changed, err %v", scenario, err)
	}
}

// Existing files which would be replaced without a diff need a fresh proposal, even
// for generated baselines. A different case must not address the same checkout file.
func TestProgramTemplateUnreviewedPaths(t *testing.T) {
	for _, name := range []string{".ur/guardrails/baseline.json", ".UR/guardrails/Baseline.json", ".GOLANGCI.YML"} {
		_, standing, host, request := templateService(t)
		host.snapshot.Files = map[string]string{"go.mod": "", name: "personal file"}
		preview, err := standing.PreviewTemplate(t.Context(), request)
		if err == nil && preview.CanInstall {
			t.Errorf("would overwrite %s without review", name)
		}
	}
}

// A repository that can't take a first install says which of its files stands in the way and what to do, never only that
// a program is invalid, and it is refused as before.
func TestProgramTemplateStandingFilesAreNamed(t *testing.T) {
	const again = " is already in the repository, from an earlier install of Guardrails. Update the program that wrote it, or delete the folder .ur/guardrails, then install again."
	const alias = " are one file on a computer that doesn't tell capitals from small letters. Rename the first, then install again."
	for _, row := range []struct {
		files map[string]string
		want  string
	}{
		{files: map[string]string{".ur/guardrails/baseline.json": "{}"}, want: ".ur/guardrails/baseline.json" + again},
		{files: map[string]string{".golangci.yml": "personal: [", ".ur/guardrails/proposals/.golangci.yml": "theirs"}, want: ".ur/guardrails/proposals/.golangci.yml" + again},
		{files: map[string]string{".UR/guardrails/Baseline.json": "{}"}, want: ".UR/guardrails/Baseline.json and .ur/guardrails/baseline.json" + alias},
		{files: map[string]string{".GOLANGCI.YML": ""}, want: ".GOLANGCI.YML and .golangci.yml" + alias},
		{files: map[string]string{"README.md": "one", "readme.md": "two"}, want: "README.md and readme.md" + alias},
	} {
		_, standing, host, request := templateService(t)
		host.snapshot.Files = map[string]string{"go.mod": ""}
		maps.Copy(host.snapshot.Files, row.files)
		preview, err := standing.PreviewTemplate(t.Context(), request)
		if preview != nil || !errors.Is(err, sidecar.ErrProgramInvalid) || err.Error() != row.want {
			t.Errorf("%v: %v", row.files, err)
		}
	}
}

// Unknown hosts keep the exact proposal in EVS. No network push or CI job is permitted.
func TestProgramTemplateNoHost(t *testing.T) {
	world, standing, host, request := templateService(t)
	host.snapshot.Hosted = false
	world.gate.approved = true
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || !preview.CanInstall || preview.Hosted || preview.Actions {
		t.Fatalf("preview %+v err %v", preview, err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	result, err := standing.InstallTemplate(t.Context(), request, true)
	if err != nil || result.Draft || result.Parked || host.delivery == nil || host.delivery.Draft || host.delivery.Parked {
		t.Fatalf("result %+v err %v", result, err)
	}
	for name := range host.delivery.Files {
		if strings.HasPrefix(name, ".github/") {
			t.Fatalf("CI job without a verified host %s", name)
		}
	}
}

// Recover an uncertain delivery using the original signed activation after reopening
// the record. An arbitrary id or a revoked decision may never recover the receipt.
func TestProgramTemplateResumeOnce(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	host.loseDelivery = true
	if _, err := standing.InstallTemplate(ctx, request, true); !errors.Is(err, errTestStandingAnswerLost) || host.deliveries != 1 {
		t.Fatalf("lost answer %v deliveries %d", err, host.deliveries)
	}
	expected := host.delivery.Result
	checks := host.checks
	entry := host.entry
	host.loseDelivery = false
	world.open()
	if _, err := standing.ResumeTemplate(ctx, expected.Schedule, sidecar.NewId()); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
		t.Fatalf("wrong entry %v", err)
	}
	recovered, err := standing.ResumeTemplate(ctx, expected.Schedule, entry)
	if err != nil || recovered == nil || *recovered != expected || host.checks != checks || host.deliveries != 1 {
		t.Fatalf("recovered %+v err %v checks %d deliveries %d", recovered, err, host.checks, host.deliveries)
	}
	host.revoked = true
	if _, err := standing.ResumeTemplate(ctx, expected.Schedule, entry); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) || host.deliveries != 1 {
		t.Fatalf("replayed after revocation %v", err)
	}
}

// A run that comes due while the installation still waits for its answer writes its outcome on the same schedule. The
// approval stands for both, so the installation still finishes, and only its own first entry resumes it.
func TestProgramTemplateResumeAfterRun(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	host.snapshot.RunnerId, request.Trigger = world.device.sidecarId, "every 1h"
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	host.loseDelivery = true
	if _, err := standing.InstallTemplate(ctx, request, true); !errors.Is(err, errTestStandingAnswerLost) {
		t.Fatal(err)
	}
	host.loseDelivery = false
	expected, entry := host.delivery.Result, host.entry
	world.records.clock.Advance(time.Hour)
	scheduler := &sidecar.ProgramScheduler{Standing: standing, Clock: world.records.clock, RunnerId: world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() },
		Run: func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
			return sidecar.ErrProgramTemplateUnavailable
		}}
	if result, _ := scheduler.RunDue(ctx, expected.Schedule); result == nil || result.Outcome != sidecar.ProgramScheduleStopped {
		t.Fatalf("the run ended %+v", result)
	}
	if err := world.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := world.record.Reader().Sync(ctx, world.records.vaultId); err != nil {
		t.Fatal(err)
	}
	entries, _ := world.record.Reader().EntriesOfKinds(world.records.vaultId, 0, sidecar.RecordKindProgramSchedule)
	if len(entries) != 3 {
		t.Fatalf("%d entries hold the approval, the run's start and its end", len(entries))
	}
	for _, later := range entries {
		if later.EntryId == entry {
			continue
		}
		if _, err := standing.ResumeTemplate(ctx, expected.Schedule, later.EntryId); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
			t.Fatalf("a run's outcome resumed the installation: %v", err)
		}
	}
	installed, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || *installed != expected || host.entry != entry || host.deliveries != 1 {
		t.Fatalf("the installation answered %+v after %d deliveries: %v", installed, host.deliveries, err)
	}
}

// An update selected from a stale page cannot silently retarget a later definition.
func TestProgramTemplateStaleUpdate(t *testing.T) {
	world, standing, _, request := templateService(t)
	ctx := t.Context()
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	result, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	version, err := world.store.Get(ctx, result.Program)
	if err != nil {
		t.Fatal(err)
	}
	request.Update = true
	request.PreviewSha256 = ""
	request.EntryId = &version.EntryId
	unchanged, err := standing.PreviewTemplate(ctx, request)
	if err != nil || unchanged.CanInstall || unchanged.PreviousEntryId == nil || *unchanged.PreviousEntryId != version.EntryId {
		t.Fatalf("unchanged %+v err %v", unchanged, err)
	}
	version.Program.Favorite = true
	world.put(version.Program, &version.EntryId, sidecar.RecordSourceApprover)
	if _, err := standing.PreviewTemplate(ctx, request); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("stale update err %v", err)
	}
}

// A second personal reader sees the sealed rule list while all private
// details remain unavailable. No stale report, tap or rerun is inferred.
func TestProgramTemplateVaultSummary(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	world.gate.approved = true
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	installed, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := sidecar.NewProgramStanding(&sidecar.ProgramStandingArgs{
		Record:    func() (*sidecar.SidecarRecord, error) { return world.record, nil },
		Authorize: world.gate.authorize, Models: testStandingModels{},
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := reader.TemplateChecks(ctx, installed.Program)
	if err != nil || view == nil || view.ProgramId != installed.Program || view.EntryId == (sidecar.Id{}) || len(view.Rows) == 0 {
		t.Fatal("missing private rule window", err)
	}
	for _, row := range view.Rows {
		if row.State != "unavailable" || row.CanResume || row.Fixed != 0 || row.Left != 0 || len(row.Findings) != 0 {
			t.Fatalf("invented result or authority: %+v", row)
		}
	}
	action := &sidecar.ProgramTemplateCheckRequest{ProgramId: installed.Program, EntryId: view.EntryId, Rule: view.Rows[0].Language + "/" + view.Rows[0].Tool}
	if err := reader.ResumeTemplateCheck(ctx, action, true); !errors.Is(err, sidecar.ErrProgramPersonAct) {
		t.Fatal("summary authorized an edit", err)
	}
	if _, err := reader.TemplateReport(ctx, installed.Program); err == nil || host.opens != 1 || host.deliveries != 1 {
		t.Fatal("summary fabricated a report or ran a check", err)
	}
}

// Check the complete native provider contract at an external package boundary.
// Adding any unnameable method or private parameter would make it unusable.
type templateCheckerContract interface {
	Base(context.Context) (*sidecar.ProgramTemplateRunBase, error)
	Meter(context.Context, sidecar.ProgramTemplateRunScope) (uint64, int, error)
	Tool(context.Context, string, string) (io.ReadCloser, sidecar.ProgramSha256, error)
	CheckTree(context.Context, map[string]string, sidecar.ProgramTemplateCheck, sidecar.ProgramSha256, map[string]string) ([]byte, int, error)
	Fix(context.Context, sidecar.ProgramTemplateFixRequest) (map[string]string, error)
	RegressionFailures(context.Context, map[string]string, map[string]string) (map[string]bool, error)
	FinishEvidence(context.Context, map[string]string, map[string]string) (sidecar.ProgramTemplateFinishEvidence, error)
	Retain(context.Context, sidecar.ProgramTemplateRunScope, *sidecar.ProgramTemplateRunReview) error
	Close() error
}

var _ sidecar.ProgramTemplateRunWorkspace = templateCheckerContract(nil)
var _ templateCheckerContract = sidecar.ProgramTemplateRunWorkspace(nil)

// A person who has picked no model is told so before anything is asked of them. None is chosen for them, and the check of
// the definition, which has no agent without a model, never answers in their place.
func TestProgramTemplateNeedsAPickedModel(t *testing.T) {
	world, standing, host, request := templateService(t)
	host.snapshot.Model = ""
	for _, answer := range []func() error{
		func() error { _, err := standing.PreviewTemplate(t.Context(), request); return err },
		func() error { _, err := standing.InstallTemplate(t.Context(), request, true); return err },
	} {
		if err := answer(); !errors.Is(err, sidecar.ErrInferPickRequired) || errors.Is(err, sidecar.ErrProgramInvalid) || !strings.HasPrefix(err.Error(), "Pick a model first.") {
			t.Fatalf("a template without a picked model answered %v", err)
		}
	}
	if len(world.gate.presented) != 0 || host.opens != 0 {
		t.Fatalf("it asked %d times and opened %d workspaces", len(world.gate.presented), host.opens)
	}
}
