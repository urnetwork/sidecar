//go:build !ios_extension && !sidecar_http

// The installed CI job, held by what its own text does in a shell.
package sidecar

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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

// Runs a job's last step with the tools given, as a forge's runner does.
func testTemplateStep(t *testing.T, job testTemplateJob, env []string, tools map[string]string) (string, bool) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range tools {
		// a name in a folder is a file of the repository, read as lines
		file := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte("#!/bin/sh\n"+text+"\n"), 0o755)); err != nil {
			t.Fatal(err)
		}
	}
	step := filepath.Join(dir, "step.sh")
	if err := os.WriteFile(step, []byte(job.Steps[len(job.Steps)-1].Run), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", step)
	command.Dir = dir
	command.Env = append([]string{"PATH=" + dir + ":/usr/bin:/bin", "HOME=" + dir}, env...)
	output, err := command.CombinedOutput()
	return string(output), err == nil
}

// The gate goes into the repository's own workflow, beside its jobs, since no
// job can wait for another workflow's. It fails for each job that did not
// succeed and names it, a skipped one too, and passes only where all did.
func TestProgramTemplateGateWorkflow(t *testing.T) {
	preview := &ProgramTemplatePreview{Template: "ci-gate", Checks: []ProgramTemplateCheck{{Tool: "Go", Command: []string{"go", "test", "./..."}, Holds: true}}}
	workflow := "# the team's own\nname: ci\non:\n  pull_request:\n    branches: [main]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make lint # quick\n" +
		"  unit-tests:\n    if: needs.changes.outputs.python == 'true'\n    runs-on: ubuntu-latest\n    steps:\n      - run: make test\n" +
		"  deploy:\n    if: github.event_name == 'push'\n    runs-on: ubuntu-latest\n    steps:\n      - run: make deploy\n"
	file := templateWorkflowFile(preview, map[string]string{".github/workflows/ci.yml": workflow, ".github/workflows/nightly.yml": "on:\n  schedule:\n    - cron: '0 1 * * *'\njobs:\n  soak:\n    steps: []\n"})
	if file.Path != ".github/workflows/ci.yml" || file.Strategy != "merge" {
		t.Fatalf("the gate went to %s as %s", file.Path, file.Strategy)
	}
	merged, ok := templateMergeConfig(workflow, file.Content)
	if !ok || !strings.Contains(merged, "# the team's own") || !strings.Contains(merged, "# quick") {
		t.Fatalf("the repository's workflow was not kept: %s", merged)
	}
	jobs := testTemplateWorkflowJobs(t, merged)
	gate := jobs[templateGateName]
	if len(jobs) != 5 || gate.If != "always()" || !slices.Equal(gate.Needs, []string{templateGateChecks, "lint", "unit-tests"}) {
		t.Fatalf("the merged jobs: %+v", jobs)
	}
	again := templateWorkflowFile(preview, map[string]string{".github/workflows/ci.yml": merged})
	if text, ok := templateMergeConfig(merged, again.Content); again.Path != file.Path || !ok || text != merged {
		t.Fatalf("a second install changed the workflow it had written: %s", text)
	}
	// installed after Guardrails, it still waits for the repository's own jobs
	after := templateWorkflowFile(preview, map[string]string{".github/workflows/ci.yml": workflow, ".github/workflows/ur-guardrails.yml": templateWorkflow(&ProgramTemplatePreview{Template: "guardrails"}), ".ur/guardrails/manifest.json": "{}\n"})
	if after.Path != file.Path || after.Strategy != file.Strategy || after.Content != file.Content {
		t.Fatalf("beside Guardrails' workflow the gate went to %s as:\n%s", after.Path, after.Content)
	}
	for _, row := range []struct {
		results [3]string
		want    string
		passes  bool
	}{
		{results: [3]string{"success", "success", "success"}, want: "", passes: true},
		{results: [3]string{"success", "success", "skipped"}, want: "::error title=ur-gate::skipped: unit-tests\n", passes: false},
		{results: [3]string{"failure", "success", "cancelled"}, want: "::error title=ur-gate::failure: ur-checks\n::error title=ur-gate::cancelled: unit-tests\n", passes: false},
	} {
		job := gate
		job.Steps = slices.Clone(gate.Steps)
		for i, need := range gate.Needs {
			job.Steps[0].Run = strings.Replace(job.Steps[0].Run, "${{ needs."+need+".result }}", row.results[i], 1)
		}
		if output, passed := testTemplateStep(t, job, nil, nil); output != row.want || passed != row.passes {
			t.Errorf("%v: passed %v with %q, want %q", row.results, passed, output, row.want)
		}
	}

	// no one workflow could wait for every job, so the gate keeps its own file
	for name, files := range map[string]map[string]string{
		"none":     {"main.go": ""},
		"two":      {".github/workflows/a.yml": "on: pull_request\njobs:\n  a:\n    steps: []\n", ".github/workflows/b.yaml": "on: [push, pull_request]\njobs:\n  b:\n    steps: []\n"},
		"named":    {".github/workflows/a.yml": "on: pull_request\njobs:\n  a:\n    steps: []\n", ".github/workflows/ur-tests.yml": "on: pull_request\njobs:\n  b:\n    steps: []\n"},
		"its own":  {".github/workflows/ur-ci-gate.yml": templateWorkflow(preview), ".ur/ci-gate/manifest.json": "{}\n"},
		"filtered": {".github/workflows/a.yml": "on:\n  pull_request:\n    paths: ['api/**']\njobs:\n  a:\n    steps: []\n"},
		"push":     {".github/workflows/a.yml": "on: push\njobs:\n  a:\n    steps: []\n"},
		"broken":   {".github/workflows/a.yml": "on: [pull_request"},
		"odd":      {".github/workflows/a.yml": "on: pull_request\njobs:\n  'a } b':\n    steps: []\n"},
	} {
		file := templateWorkflowFile(preview, files)
		jobs := testTemplateWorkflowJobs(t, file.Content)
		if file.Path != ".github/workflows/ur-ci-gate.yml" || file.Strategy != "beside" || !slices.Equal(jobs[templateGateName].Needs, []string{"checks"}) {
			t.Errorf("%s: %s %s %+v", name, file.Path, file.Strategy, jobs)
		}
	}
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

// An advisory check leaves its findings as notes and passes until the person
// makes it hold, and mutation testing keeps to the change's own lines. A tool
// that isn't there fails, whoever set what.
func TestProgramTemplateAdvisoryWorkflow(t *testing.T) {
	survivor := `[ "$*" = "unleash --output=mutants.json --diff=origin/main" ] || exit 64
echo "      KILLED INCREMENT_DECREMENT at queue.go:20:3"
echo "       LIVED CONDITIONALS_BOUNDARY at queue.go:12:7"
echo "       LIVED CONDITIONALS_NEGATION at queue.go:12:7"
exit 10`
	for _, holds := range []bool{false, true} {
		preview := &ProgramTemplatePreview{Template: "mutation", Checks: []ProgramTemplateCheck{
			{Tool: "Gremlins", Command: []string{"gremlins", "unleash", "--output=mutants.json"}, Holds: holds},
			{Tool: "cargo-mutants", Command: []string{"cargo", "mutants"}, Holds: true},
		}}
		job := testTemplateWorkflowJobs(t, templateWorkflow(preview))["checks"]
		tools := map[string]string{"gremlins": survivor, "git": `[ "$*" = "diff origin/main..." ] && echo "+changed"`,
			"cargo": `[ "$1" = mutants ] && grep -q '^+changed$' "${2#--in-diff=}" && echo ran`}
		output, passed := testTemplateStep(t, job, []string{"GITHUB_BASE_REF=main"}, tools)
		note := "::notice file=queue.go,line=12,title=Gremlins::No test sees this change: CONDITIONALS_BOUNDARY\n"
		if passed == holds || !strings.Contains(output, note) || strings.Count(output, "::notice file=") != 1 || strings.Contains(output, "ran\n") == holds {
			t.Errorf("held %v: passed %v with %s", holds, passed, output)
		}
		delete(tools, "gremlins")
		if output, passed := testTemplateStep(t, job, []string{"GITHUB_BASE_REF=main"}, tools); passed {
			t.Errorf("held %v: passed without its tool: %s", holds, output)
		}
		// a push has no change to keep to
		if output, passed := testTemplateStep(t, job, nil, map[string]string{"gremlins": `[ "$*" = "unleash --output=mutants.json" ]`, "cargo": `[ "$*" = mutants ]`}); !passed {
			t.Errorf("held %v: the whole run: %s", holds, output)
		}
	}
	for _, row := range ProgramTemplates() {
		preview := &ProgramTemplatePreview{Template: row.Id, Checks: releaseTemplate(row.Id).Template.Checks}
		jobs := testTemplateWorkflowJobs(t, templateWorkflow(preview))
		steps := jobs["checks"].Steps
		// a host asks for a required check by its job's name, or by its id where it has none
		required := 0
		for id, job := range jobs {
			if cmp.Or(job.Name, id) == preview.requiredCheck() {
				required++
			}
		}
		if required != 1 {
			t.Errorf("%s's workflow has %d jobs named %s", row.Id, required, preview.requiredCheck())
		}
		command := exec.Command("bash", "-n")
		command.Stdin = strings.NewReader(steps[len(steps)-1].Run)
		if output, err := command.CombinedOutput(); err != nil {
			t.Errorf("%s's job is no shell: %v %s", row.Id, err, output)
		}
	}
}

// cargo-mutants marks its survivors itself, and a line keeps one mark however many of them it has, on a pull request and in
// the whole run (§41.16).
func TestProgramTemplateCargoMutantsLines(t *testing.T) {
	job := testTemplateWorkflowJobs(t, templateWorkflow(&ProgramTemplatePreview{Template: "mutation", Checks: []ProgramTemplateCheck{
		{Tool: "cargo-mutants", Command: []string{"cargo", "mutants"}, Holds: true},
	}}))["checks"]
	tools := map[string]string{"git": "exit 0", "cargo": `echo "::warning file=src/lib.rs,line=12,col=5,title=Missed mutant::replace add with 0"
echo "::warning file=src/lib.rs,line=12,col=9,title=Missed mutant::replace + with -"
echo "::warning file=src/lib.rs,line=30,col=9,title=Missed mutant::replace < with <="
exit 2`}
	for _, env := range [][]string{{"GITHUB_BASE_REF=main"}, nil} {
		output, passed := testTemplateStep(t, job, env, tools)
		if passed || strings.Count(output, "::warning file=") != 2 || !strings.Contains(output, "line=12,col=5,") || !strings.Contains(output, "line=30,") {
			t.Errorf("under %q: passed %v with %s", env, passed, output)
		}
	}
}

// A checkout has none of a repository's packages, so the job installs what its lockfile names before the first check,
// frozen and without install scripts, and no check of its own may fetch (§41.21).
func TestProgramTemplateWorkflowInstallsThePackages(t *testing.T) {
	manager := `echo "${0##*/} $*" >> "$HOME/log.txt"
mkdir -p node_modules/.bin
printf '#!/bin/sh\necho "vitest $*" >> "$HOME/log.txt"\n' > node_modules/.bin/vitest
chmod +x node_modules/.bin/vitest`
	vitest := ProgramTemplateCheck{Tool: "Vitest", Language: "TypeScript and JavaScript", Command: []string{"vitest", "run"}, Holds: true}
	pytest := ProgramTemplateCheck{Tool: "pytest", Language: "Python", Command: []string{"uv", "run", "--locked", "pytest"}, Holds: true}
	uv := `echo "uv $* offline=${UV_OFFLINE:-}" >> "$HOME/log.txt"`
	log := func(check ProgramTemplateCheck, tools map[string]string) (string, bool) {
		home := t.TempDir()
		job := testTemplateWorkflowJobs(t, templateWorkflow(&ProgramTemplatePreview{Template: "properties", Checks: []ProgramTemplateCheck{check}}))["checks"]
		output, passed := testTemplateStep(t, job, []string{"HOME=" + home, "UV_OFFLINE=" + job.Env["UV_OFFLINE"]}, tools)
		lines, err := os.ReadFile(filepath.Join(home, "log.txt"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return string(lines) + output, passed
	}
	for _, row := range []struct {
		tool  string
		files []string
		want  string
	}{
		{tool: "npm", files: []string{"package-lock.json"}, want: "npm ci --ignore-scripts --no-audit --no-fund\n"},
		{tool: "pnpm", files: []string{"pnpm-lock.yaml"}, want: "pnpm install --frozen-lockfile --ignore-scripts\n"},
		{tool: "yarn", files: []string{"yarn.lock"}, want: "yarn install --frozen-lockfile --ignore-scripts\n"},
		{tool: "yarn", files: []string{"yarn.lock", ".yarnrc.yml"}, want: "yarn install --immutable --mode=skip-build\n"},
		{tool: "bun", files: []string{"bun.lock"}, want: "bun install --frozen-lockfile --ignore-scripts\n"},
	} {
		tools := map[string]string{row.tool: manager}
		for _, name := range row.files {
			tools[name] = ""
		}
		if got, passed := log(vitest, tools); !passed || got != row.want+"vitest run\n" {
			t.Errorf("%s: passed %v with %q", row.files, passed, got)
		}
		tools[row.tool] = "exit 1"
		if got, passed := log(vitest, tools); passed || strings.Contains(got, "vitest") {
			t.Errorf("%s that won't install: passed %v with %q", row.files, passed, got)
		}
	}
	// a runner without the lockfile's own tool: the job says which one and what to add, and runs no check
	for _, row := range []struct {
		check ProgramTemplateCheck
		tool  string
		file  string
	}{
		{check: vitest, tool: "pnpm", file: "pnpm-lock.yaml"},
		{check: vitest, tool: "bun", file: "bun.lock"},
		{check: vitest, tool: "yarn", file: "yarn.lock"},
		{check: vitest, tool: "mise", file: "mise.lock"},
		{check: pytest, tool: "uv", file: "uv.lock"},
		{check: pytest, tool: "mise", file: "mise.lock"},
	} {
		want := "::error title=ur-properties::This runner has no " + row.tool + ", which " + row.file + " needs. Add a step that installs " + row.tool + ", pinned by commit, before this one.\n"
		if got, passed := log(row.check, map[string]string{row.file: "", "vitest": manager}); passed || got != want {
			t.Errorf("%s without %s: passed %v with %q", row.file, row.tool, passed, got)
		}
	}
	if got, passed := log(pytest, map[string]string{"uv": uv, "uv.lock": ""}); !passed || got != "uv sync --locked offline=\nuv run --locked pytest offline=1\n" {
		t.Errorf("uv: passed %v with %q", passed, got)
	}
	// a repository's packages are no need of a check in another language
	if got, passed := log(ProgramTemplateCheck{Tool: "Go", Language: "Go", Command: []string{"go", "test"}, Holds: true}, map[string]string{"go": "exit 0", "package-lock.json": "", "uv.lock": ""}); !passed || got != "" {
		t.Errorf("Go: passed %v with %q", passed, got)
	}
}

// A check that only a change has anything for runs on a pull request alone, with its base's branch: the public API held
// against it, Cosmic Ray over the changed lines, and 60 seconds of fuzzing for each target of a package it touches.
func TestProgramTemplatePullOnlyWorkflow(t *testing.T) {
	step := func(id string, base string, tools map[string]string, names ...string) (string, bool) {
		preview := &ProgramTemplatePreview{Template: id}
		for _, check := range releaseTemplate(id).Template.Checks {
			if slices.Contains(names, check.Tool) {
				check.Holds = true
				preview.Checks = append(preview.Checks, check)
			}
		}
		env := []string{}
		if base != "" {
			env = append(env, "GITHUB_BASE_REF="+base)
		}
		return testTemplateStep(t, testTemplateWorkflowJobs(t, templateWorkflow(preview))["checks"], env, tools)
	}
	api := map[string]string{"cargo": `echo "api $*"`}
	if output, passed := step("dead-code", "main", api, "cargo-semver-checks"); !passed || !strings.Contains(output, "api semver-checks check-release --baseline-rev origin/main\n") {
		t.Errorf("a pull request's API: %v %s", passed, output)
	}
	if output, passed := step("dead-code", "", api, "cargo-semver-checks"); !passed || strings.Contains(output, "api ") {
		t.Errorf("a push has no API to compare: %v %s", passed, output)
	}
	if output, passed := step("dead-code", "main", map[string]string{"cargo": "exit 1"}, "cargo-semver-checks"); passed {
		t.Errorf("a broken API passes: %s", output)
	}
	cosmic := map[string]string{"cosmic-ray.toml": "branch = \"main\"", "cosmic-ray": `echo "$1 $(grep -c 'branch = "origin/release"' "$2")"`,
		"cr-filter-git": `echo "filter $*"`, "cr-rate": `echo "rate $*"; exit ${RATE:-0}`}
	output, passed := step("mutation", "release", cosmic, "Cosmic Ray")
	if !passed || !strings.Contains(output, "init 1\n") || !strings.Contains(output, "exec 1\n") || !strings.Contains(output, "filter --config ") || !strings.Contains(output, "rate --fail-over 0 ur-session.sqlite") {
		t.Errorf("a pull request's mutants: %v %s", passed, output)
	}
	if output, passed = step("mutation", "", cosmic, "Cosmic Ray"); !passed || strings.Contains(output, "filter") || !strings.Contains(output, "rate --fail-over 0") {
		t.Errorf("a push's mutants: %v %s", passed, output)
	}
	cosmic["cr-rate"] = "exit 1"
	if output, passed = step("mutation", "release", cosmic, "Cosmic Ray"); passed {
		t.Errorf("a survivor passes a check that holds: %s", output)
	}
	fuzz := map[string]string{"parse/parse_test.go": "func FuzzParse(f *testing.F) {}\nfunc FuzzLine(f *testing.F) {}", "wire/wire_test.go": "func FuzzWire(f *testing.F) {}",
		"git": `case "$1" in
grep) printf 'parse/parse_test.go\nwire/wire_test.go\n' ;;
diff) for word in "$@"; do last=$word; done; [ "$last" = wire ] ;;
esac`, "go": `echo "go $*"`}
	if output, passed = step("properties", "main", fuzz, "go fuzz"); !passed || strings.Count(output, "-fuzztime=60s ./parse") != 2 || strings.Contains(output, "wire") {
		t.Errorf("a pull request fuzzes: %v %s", passed, output)
	}
	if output, passed = step("properties", "", fuzz, "go fuzz"); !passed || strings.Contains(output, "fuzztime") {
		t.Errorf("a push fuzzes: %v %s", passed, output)
	}
	fuzz["go"] = "exit 1"
	if output, passed = step("properties", "main", fuzz, "go fuzz"); passed {
		t.Errorf("a crash passes a check that holds: %s", output)
	}
}
