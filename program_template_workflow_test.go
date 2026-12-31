//go:build !ios_extension && !sidecar_http

// The installed CI job, held by what its own text says as a forge reads it.
package sidecar

import (
	"crypto/sha256"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A job as a forge reads it.
type testTemplateJob struct {
	Name  string
	If    string
	Needs []string
	Env   map[string]string
	Steps []struct{ Run string }
}

// The jobs of a workflow's YAML, by name.
func testTemplateWorkflowJobs(t *testing.T, text string) map[string]testTemplateJob {
	t.Helper()
	var workflow struct {
		Jobs map[string]testTemplateJob
	}
	if err := yaml.Unmarshal([]byte(text), &workflow); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	return workflow.Jobs
}

// The gate leaves out only a job that no pull request runs, for a push, a tag
// or a branch. It waits for one a pull request may run, whatever words its
// condition holds, and for a merge queue's, and takes a skip for the job's own
// answer only on the events its condition may keep it from.
func TestProgramTemplateGateConditions(t *testing.T) {
	queue := []string{"push", "pull_request", "merge_group"}
	for _, row := range []struct {
		condition string
		on        []string
		skip      templateGateSkip
	}{
		{condition: "github.event_name == 'push'", skip: templateGateOut},
		{condition: "${{ github.event_name == 'push' }}", skip: templateGateOut},
		{condition: "github.event_name != 'pull_request'", skip: templateGateOut},
		{condition: "github.ref == 'refs/heads/main'", skip: templateGateOut},
		{condition: "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)", skip: templateGateOut},
		{condition: "startsWith(github.ref, 'refs/tags/')", skip: templateGateOut},
		{condition: "github.ref_name == 'main'", skip: templateGateOut},
		{condition: "github.ref_type == 'tag'", skip: templateGateOut},
		{condition: "success() && github.event_name == 'push' && (github.ref == 'refs/heads/main' || inputs.force)", skip: templateGateOut},
		{condition: "github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/') && github.event_name == 'push'", skip: templateGateOut},
		{condition: "(github.event_name == 'push' && github.ref == 'refs/heads/main') || github.event_name == 'workflow_dispatch'", skip: templateGateOut},
		{condition: "github.repository == 'acme/api' && (github.event_name == 'push' || (github.event_name == 'schedule'))", skip: templateGateOut},
		{condition: "github.event_name == 'push' &&\ngithub.ref == 'refs/heads/main'\n", skip: templateGateOut},
		{condition: "false", skip: templateGateOut},
		{condition: "github.event_name == 'merge_group'", skip: templateGateOut},
		{condition: "github.event_name == 'merge_group'", on: queue, skip: templateGateQueued},
		{condition: "github.event_name != 'pull_request'", on: queue, skip: templateGateQueued},
		{condition: "startsWith(github.ref, 'refs/heads/')", on: queue, skip: templateGateQueued},
		{condition: "github.event_name == 'push'", on: queue, skip: templateGateOut},
		{condition: "github.event_name == 'pull_request_target'", on: []string{"pull_request", "pull_request_target"}, skip: templateGateQueued},
		{condition: "github.event_name == 'pull_request'", skip: templateGateElsewhere},
		{condition: "github.event_name == 'pull_request'", on: queue, skip: templateGateElsewhere},
		{condition: "github.event_name != 'schedule'", skip: templateGateElsewhere},
		{condition: "github.event_name == 'push' || github.event_name == 'pull_request'", skip: templateGateElsewhere},
		{condition: "(github.event_name == 'push' || github.event_name == 'pull_request') && github.actor != 'renovate'", skip: templateGateElsewhere},
		{condition: "github.event_name == 'push' || needs.changes.outputs.python == 'true'", skip: templateGateElsewhere},
		{condition: "(github.event_name == 'push' && always()) == (false)", skip: templateGateElsewhere},
		{condition: "github.ref != 'refs/heads/release'", skip: templateGateElsewhere},
		{condition: "!startsWith(github.ref, 'refs/tags/')", skip: templateGateElsewhere},
		{condition: "startsWith(github.ref, 'refs/pull/')", skip: templateGateElsewhere},
		{condition: "startsWith(github.ref, 'refs/')", skip: templateGateElsewhere},
		{condition: "!(always() && github.event_name == 'push' && always())", skip: templateGateElsewhere},
		{condition: "contains('a && github.ref == b', github.ref_name)", skip: templateGateElsewhere},
		{condition: ""},
		{condition: "needs.changes.outputs.python == 'true'"},
		// GitHub reads a text with an expression in it as true
		{condition: "${{ always() }} && github.event_name == 'push'"},
		{condition: "${{ github.event_name == 'push' }}\n"},
	} {
		if row.on == nil {
			row.on = []string{"push", "pull_request"}
		}
		text, err := yaml.Marshal(map[string]any{"on": row.on, "jobs": map[string]any{"integration": map[string]any{"if": row.condition}}})
		if err != nil {
			t.Fatal(err)
		}
		var want []templateGateNeed
		if row.skip != templateGateOut {
			want = []templateGateNeed{{job: "integration", skip: row.skip}}
		}
		name, jobs, ok := templateGateWorkflow(map[string]string{".github/workflows/ci.yml": string(text)})
		if !ok || name != ".github/workflows/ci.yml" || !slices.Equal(jobs, want) {
			t.Errorf("under %q on %v the gate goes to %q, %v, and waits for %+v, want %+v", row.condition, row.on, name, ok, jobs, want)
		}
	}
}

// A job is skipped with one it needs, whatever their order, unless its own
// condition asks how that one ended. The gate reads each job's result for the
// event, and waits for none that waits for the gate.
func TestProgramTemplateGateNeeds(t *testing.T) {
	file := templateWorkflowFile(&ProgramTemplatePreview{Template: "ci-gate"}, map[string]string{".github/workflows/ci.yml": `on: {push: {}, pull_request: {}, merge_group: {}}
jobs:
  announce: {needs: [lint, smoke]}
  smoke: {needs: deploy}
  deploy: {needs: lint, if: "github.event_name == 'push'"}
  lint: {}
  title: {if: "github.event_name == 'pull_request'"}
  labels: {needs: title}
  soak: {if: "github.event_name == 'merge_group'"}
  report: {needs: [deploy, soak], if: "!cancelled()"}
  merge: {needs: ur-gate, if: always()}
  ur-gate: {needs: [lint], if: always()}
`})
	gate := testTemplateWorkflowJobs(t, file.Content)[templateGateName]
	if file.Strategy != "merge" || !slices.Equal(gate.Needs, []string{templateGateChecks, "lint", "title", "labels", "soak", "report"}) {
		t.Fatalf("the gate, as %s, waits for %v", file.Strategy, gate.Needs)
	}
	for _, line := range []string{
		"lint ${{ needs.lint.result }}\n",
		"title ${{ github.event_name != 'pull_request' && needs.title.result == 'skipped' && 'success' || needs.title.result }}\n",
		"labels ${{ github.event_name != 'pull_request' && needs.labels.result == 'skipped' && 'success' || needs.labels.result }}\n",
		"soak ${{ needs.soak.result == 'skipped' && 'success' || needs.soak.result }}\n",
		"report ${{ needs.report.result }}\n",
	} {
		if !strings.Contains(gate.Steps[0].Run, "\n"+line) {
			t.Errorf("the gate lacks %q:\n%s", line, gate.Steps[0].Run)
		}
	}
}

// What a repository has is merged into, as its pull request shows: the gate joins the workflow that its changes already run,
// and a tool's settings file keeps what the team wrote in it.
func TestProgramTemplatePreviewMergesWhatARepositoryHas(t *testing.T) {
	const workflow, settings = ".github/workflows/ci.yml", ".config/nextest.toml"
	standing := &ProgramStanding{program: *DefaultProgramSettings()}
	files := map[string]string{"Cargo.toml": "[package]\nname = \"engine\"\n", "src/lib.rs": "fn engine() {}\n",
		settings: "# the team's own\n[profile.default]\nretries = 2\n",
		workflow: "on: pull_request\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make lint # quick\n"}
	preview, err := standing.detectTemplate(&ProgramTemplateRequest{Template: "ci-gate", Repository: "acme/engine"}, releaseTemplate("ci-gate"), &ProgramTemplateRepository{
		Base: "base", RunnerId: NewId(), Runner: "build1", Zone: "UTC", Model: harnessTestModel, Hosted: true, Actions: true, Files: files,
		ReleaseTool: func(tool, version string) (ProgramSha256, bool) { return sha256.Sum256([]byte(tool + version)), true }}, "acme/engine", nil)
	if err != nil {
		t.Fatal(err)
	}
	changes := map[string]ProgramTemplateChange{}
	for _, change := range preview.Files {
		changes[change.Path] = change
	}
	for path, holds := range map[string][]string{settings: {"# the team's own\n", "retries = 2\n", "flaky-result = \"fail\"\n"}, workflow: {"make lint # quick", templateGateChecks, templateGateName}} {
		change := changes[path]
		if change.Action != "merge" || slices.ContainsFunc(holds, func(text string) bool { return !strings.Contains(change.After, text) }) {
			t.Errorf("%s is to be written as %q: %s", path, change.Action, change.After)
		}
	}
	if own, second := changes[".github/workflows/ur-ci-gate.yml"]; second {
		t.Errorf("the gate has a workflow of its own beside the repository's: %s", own.After)
	}
}

// A phone app reads no workflow, so it refuses the gate for a repository that has
// one of its own, and offers it where the gate's own file is what a computer
// writes too.
func TestProgramTemplateGateOnAPhone(t *testing.T) {
	own := map[string]string{".github/workflows/ci.yaml": "on: pull_request\njobs:\n  lint: {}\n"}
	other := map[string]string{".github/workflows/ur-mutation.yml": "on: pull_request\njobs:\n  checks: {}\n", ".ur/mutation/manifest.json": "{}\n", ".github/dependabot.yml": "version: 2\n"}
	kept := map[string]string{".github/workflows/ci.yaml": own[".github/workflows/ci.yaml"], ".github/workflows/ur-ci-gate.yml": "on: pull_request\n", ".ur/ci-gate/manifest.json": "{}\n"}
	for _, row := range []struct {
		name     string
		template string
		files    map[string]string
		phone    error
	}{
		{name: "a workflow of the repository's", template: "ci-gate", files: own, phone: ErrProgramTemplateComputer},
		{name: "no workflow", template: "ci-gate", files: map[string]string{"main.go": "package main\n"}},
		{name: "another template's workflow alone", template: "ci-gate", files: other},
		{name: "a gate in its own file", template: "ci-gate", files: kept},
		{name: "another template", template: "mutation", files: own},
	} {
		preview := &ProgramTemplatePreview{Template: row.template}
		if err := templateGateReadable(preview, row.files, false); err != row.phone {
			t.Errorf("%s: a phone answers %v, want %v", row.name, err, row.phone)
		}
		if err := templateGateReadable(preview, row.files, true); err != nil {
			t.Errorf("%s: a computer answers %v", row.name, err)
		}
		if row.phone == nil && templateWorkflowFile(preview, row.files).Strategy != "beside" {
			t.Errorf("%s: a computer writes more than a phone does", row.name)
		}
	}
}
