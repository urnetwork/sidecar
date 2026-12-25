//go:build !ios_extension && !sidecar_http

// The CI job a template installs (§41.12): the same checks on every pull
// request, the person's included, and for the CI gate the one job that tells
// the truth about the rest (§41.15).
package sidecar

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// A job's id, the only text of a repository's workflow the gate repeats.
var templateJobId = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// The gate's own jobs beside the repository's, which may have one named checks.
const (
	templateGateChecks = "ur-checks"
	templateGateName   = "ur-gate"
)

// The template's workflow, in a file of its own. A job can need only jobs of
// its own workflow, so the CI gate goes into the repository's where it has one.
func templateWorkflowFile(preview *ProgramTemplatePreview, files map[string]string) ProgramTemplateFile {
	if preview.Template == "ci-gate" {
		if name, jobs, ok := templateGateWorkflow(files); ok {
			return ProgramTemplateFile{Path: name, Strategy: "merge", Language: "Any",
				Content: "jobs:\n" + templateChecksJob(preview, templateGateChecks) + templateGateJob(append([]templateGateNeed{{job: templateGateChecks}}, jobs...))}
		}
	}
	return ProgramTemplateFile{Path: ".github/workflows/ur-" + preview.Template + ".yml", Strategy: "beside", Language: "Any", Content: templateWorkflow(preview)}
}

// How a job's own condition, or that of a job it needs, keeps it from the
// events the gate may stand for: a pull request's, and a merge queue's or a
// pull_request_target's where the workflow has them.
type templateGateSkip int

const (
	// from none, as far as can be told
	templateGateNone templateGateSkip = iota
	// perhaps from other events than a pull request
	templateGateElsewhere
	// from every pull request, but not from each of the others
	templateGateQueued
	// from all of them: a release or a deploy
	templateGateOut
)

// A job the gate waits for.
type templateGateNeed struct {
	job  string
	skip templateGateSkip
}

// The job's result as the gate reads it. A skip that is the job's own answer to
// the event is no failure: the gate would be red on every push for a job that
// only pull requests run. A pull request's skip of a job it may run is one.
func (self templateGateNeed) result() string {
	result := "needs." + self.job + ".result"
	switch self.skip {
	case templateGateElsewhere:
		return "github.event_name != 'pull_request' && " + result + " == 'skipped' && 'success' || " + result
	case templateGateQueued:
		return result + " == 'skipped' && 'success' || " + result
	}
	return result
}

// A condition on the event, and one that only a branch or a tag of the
// repository's own meets, in lower case, as GitHub compares without case. A
// pull request's ref is refs/pull/N/merge, its name N/merge and its type branch.
var (
	templateEventCondition = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^github\.event_name\s*(==|!=)\s*'([a-z_]+)'$`)
	})
	templateRefCondition = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(?:` + strings.Join([]string{
			`github\.ref\s*==\s*'refs/(?:heads|tags)/[^']*'`,
			`github\.ref\s*==\s*format\(\s*'refs/(?:heads|tags)/[^']*'[^()]*\)`,
			`(?:startswith|contains)\(\s*github\.ref\s*,\s*'refs/(?:heads|tags)[^']*'\s*\)`,
			`github\.ref_name\s*==\s*(?:'[^']*'|github\.event\.repository\.default_branch)`,
			`github\.ref_type\s*==\s*'tag'`,
		}, `|`) + `)$`)
	})
	// a job that asks for one of these can run after a job it needs was skipped
	templateStatusCondition = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?i)\b(?:always|failure|cancelled)\s*\(`)
	})
)

// What a job's if says of the events, others being those of the workflow's
// beside pull_request that a gate stands for.
func templateGateSkipOf(condition string, others []string) templateGateSkip {
	condition = strings.ToLower(condition)
	if inner, ok := strings.CutPrefix(condition, "${{"); ok && strings.HasSuffix(inner, "}}") {
		condition = strings.TrimSuffix(inner, "}}")
	}
	switch {
	case strings.Contains(condition, "${{"):
		// an expression within a longer text, if only a line's end, is always true
		return templateGateNone
	case !templateNeverMet(condition, "pull_request"):
		if strings.Contains(condition, "github.event_name") || strings.Contains(condition, "github.ref") {
			return templateGateElsewhere
		}
		return templateGateNone
	case slices.ContainsFunc(others, func(event string) bool { return !templateNeverMet(condition, event) }):
		return templateGateQueued
	}
	return templateGateOut
}

// Whether no run of the event meets a condition: each of its alternatives has a
// term none meets. One this can't read is one a run may meet, whose job the gate
// waits for: a gate red for a skipped job shows itself, one green over a red job
// doesn't.
func templateNeverMet(condition, event string) bool {
	for _, choice := range templateConditionParts(condition, "||") {
		if !slices.ContainsFunc(templateConditionParts(choice, "&&"), func(term string) bool {
			term = strings.TrimSpace(term)
			if strings.HasPrefix(term, "(") && strings.HasSuffix(term, ")") && !slices.ContainsFunc([]string{"=", "<", ">"}, func(operator string) bool {
				// two groups compared, and not one
				return 1 < len(templateConditionParts(term, operator))
			}) {
				return templateNeverMet(term[1:len(term)-1], event)
			}
			if named := templateEventCondition().FindStringSubmatch(term); named != nil {
				return (named[1] == "==") != (named[2] == event)
			}
			return term == "false" || event == "pull_request" && templateRefCondition().MatchString(term)
		}) {
			return false
		}
	}
	return true
}

// A condition's parts between each operator that is outside its texts and
// parentheses.
func templateConditionParts(condition, operator string) []string {
	var parts []string
	start, depth, quoted := 0, 0, false
	for i := range len(condition) {
		switch {
		case condition[i] == '\'':
			quoted = !quoted
		case quoted:
		case condition[i] == '(':
			depth++
		case condition[i] == ')':
			depth--
		case depth == 0 && start <= i && strings.HasPrefix(condition[i:], operator):
			parts = append(parts, condition[start:i])
			start = i + len(operator)
		}
	}
	return append(parts, condition[start:])
}

// The repository's own workflows, by their paths. Another template's workflow is
// none of the repository's. False where the gate has its own file, which it keeps.
func templateRepositoryWorkflows(files map[string]string) (map[string]string, bool) {
	workflows := map[string]string{}
	for name, text := range files {
		if path.Dir(name) != ".github/workflows" || path.Ext(name) != ".yml" && path.Ext(name) != ".yaml" {
			continue
		}
		if id, ok := strings.CutPrefix(strings.TrimSuffix(path.Base(name), ".yml"), "ur-"); ok {
			if _, installed := files[".ur/"+id+"/manifest.json"]; installed && id == "ci-gate" {
				return nil, false
			} else if installed {
				continue
			}
		}
		workflows[name] = text
	}
	return workflows, true
}

// Refuses a gate that would wait for none of the repository's jobs only because
// this build doesn't read its workflow: reads is templateReadsWorkflows.
func templateGateReadable(preview *ProgramTemplatePreview, files map[string]string, reads bool) error {
	if preview.Template != "ci-gate" || reads {
		return nil
	}
	if workflows, ok := templateRepositoryWorkflows(files); ok && 0 < len(workflows) {
		return ErrProgramTemplateComputer
	}
	return nil
}

// Builds a repository-owned workflow from the release's commands alone.
func templateWorkflow(preview *ProgramTemplatePreview) string {
	other := `  push:
  schedule:
    - cron: '0 6 * * 1'
`
	if preview.Template == "guardrails" {
		// a push has no change to hold to, and what the repository had before is the program's to shrink
		other = ""
	}
	text := `name: ur-` + preview.Template + `
on:
  pull_request:
` + other + `permissions:
  contents: read
jobs:
` + templateChecksJob(preview, "checks")
	if preview.Template == "ci-gate" {
		text += templateGateJob([]templateGateNeed{{job: "checks"}})
	}
	return text
}

// The line that makes a template's notes hold a pull request, in the settings
// it installed. An update keeps the file as the person has it (§41.13).
const templateHoldLine = "UR_HOLD=1"

// Where a template's settings are in the repository.
func (preview *ProgramTemplatePreview) settingsPath() string {
	return ".ur/" + preview.Template + "/env"
}

// Whether the person can make a check hold whose findings are notes. PIT's
// stay notes: it mutates what Kotlin's compiler wrote (§41.16).
func (self ProgramTemplateCheck) canHold() bool {
	return !self.Holds && self.Tool != "PIT"
}

// The step of a template that reads its tools' output itself, "" for one whose checks run as they are.
func templateOwnStep(preview *ProgramTemplatePreview) string {
	switch preview.Template {
	case "guardrails":
		return templateNotesStep(preview)
	case "ci-gate":
		return templateGateStep(preview)
	}
	return ""
}

// The JavaScript packages the lockfile in the folder names, frozen and without
// their install scripts, for the package manager that wrote it.
const templatePackagesScript = `  if [ ! -e node_modules ]; then
    if [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then ur_has npm package-lock.json && npm ci --ignore-scripts --no-audit --no-fund
    elif [ -f pnpm-lock.yaml ]; then ur_has pnpm pnpm-lock.yaml && pnpm install --frozen-lockfile --ignore-scripts
    elif [ -f yarn.lock ] && [ -f .yarnrc.yml ]; then ur_has yarn yarn.lock && yarn install --immutable --mode=skip-build
    elif [ -f yarn.lock ]; then ur_has yarn yarn.lock && yarn install --frozen-lockfile --ignore-scripts
    elif [ -f bun.lock ]; then ur_has bun bun.lock && bun install --frozen-lockfile --ignore-scripts
    fi || return 1
  fi
  PATH="$PWD/node_modules/.bin:$PATH"
`

// The function that gives the checks their tools, those the lockfiles of the
// folder it runs in name, and puts them first on the PATH. A checkout brings
// none, and the gate calls it in the base's copy too, whose lockfiles may name
// others. uv alone may fetch, and here only: the job keeps it offline. A host's
// runner has some of the package managers and not others, and nothing here
// fetches one that no lockfile pins: the job says which is missing, and whose
// lockfile asks for it.
func templateToolsScript(preview *ProgramTemplatePreview) string {
	uses := func(language string) bool {
		return slices.ContainsFunc(preview.Checks, func(check ProgramTemplateCheck) bool { return check.Language == language })
	}
	text := `ur_has() {
  command -v "$1" > /dev/null || { echo "::error title=$1 is missing::$2 needs $1, and this runner has none. Add a step before this one that installs $1, with its action pinned by its commit."; return 1; }
}
ur_tools() {
  if [ -f mise.lock ]; then { ur_has mise mise.lock && mise install --locked && PATH="$(mise bin-paths | tr '\n' ':')$PATH"; } || return 1; fi
`
	if uses("TypeScript and JavaScript") {
		text += templatePackagesScript
	}
	if uses("Python") {
		text += "  if [ -f uv.lock ]; then { ur_has uv uv.lock && env -u UV_OFFLINE uv sync --locked; } || return 1; fi\n"
	}
	return text + "}\nur_tools\n"
}

// One job of every check, with telemetry off and nothing fetched but what the
// repository locked.
func templateChecksJob(preview *ProgramTemplatePreview, name string) string {
	var result strings.Builder
	result.WriteString("  " + name + ":\n")
	if check := preview.requiredCheck(); check != templateGateName {
		// a host's branch protection knows a check by its job's name, and each template has a job of its own
		result.WriteString("    name: " + check + "\n")
	}
	result.WriteString(`    runs-on: ubuntu-latest
    env:
      DO_NOT_TRACK: "1"
      GOTOOLCHAIN: local
      GOTELEMETRY: "off"
      UV_OFFLINE: "1"
      NEXT_TELEMETRY_DISABLED: "1"
`)
	if preview.Template == "ci-gate" {
		// read as a value and never as a part of the script
		result.WriteString("      UR_TITLE: ${{ github.event.pull_request.title }}\n")
	}
	result.WriteString(`    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - run: |
          set -euo pipefail
`)
	for line := range strings.Lines(templateToolsScript(preview)) {
		result.WriteString("          " + line)
	}
	if step := templateOwnStep(preview); step != "" {
		for line := range strings.Lines(step) {
			result.WriteString("          " + line)
		}
		return result.String()
	}
	for _, check := range preview.Checks {
		pull, full := templateCiCommands(check)
		if !check.Holds {
			// what it finds is a note until the person makes it hold; a tool that is missing or was killed still fails
			held := ""
			if check.canHold() {
				held = ` || grep -qsx '` + templateHoldLine + `' ` + preview.settingsPath()
			}
			note := ` || { code=$?; if [ "$code" -ge 126 ]%s; then exit "$code"; fi; echo "::notice title=` + check.Tool + `::It found something. It holds nothing until you set it to."; }`
			// a push has no change to hold: what the whole repository has stays a note
			pull = pull + fmt.Sprintf(note, held)
			if full != "" {
				full += fmt.Sprintf(note, "")
			}
		}
		if full == "" {
			// only a change has anything for it
			result.WriteString("          if [ -n \"${GITHUB_BASE_REF:-}\" ]; then\n            " + pull + "\n          fi\n")
			continue
		}
		if pull == full {
			result.WriteString("          " + full + "\n")
			continue
		}
		result.WriteString("          if [ -n \"${GITHUB_BASE_REF:-}\" ]; then\n            " + pull + "\n          else\n            " + full + "\n          fi\n")
	}
	return result.String()
}

// One note a line, however many of its mutants no test sees (§41.16).
const templateMutantLines = ` | awk '!match($0, /^::(notice|warning) file=[^,]*,line=[0-9]+/) || !seen[substr($0, RSTART, RLENGTH)]++'`

// The lines a change adds to its scripts, as StrykerJS's --mutate takes them,
// "src/cart.ts:5-9,src/list.ts:1-1". Tests and declarations are no code to
// mutate, and a name with a bracket is a pattern, which takes no lines.
const templateMutateLines = `git -c core.quotePath=false diff --unified=0 --no-color --no-ext-diff --no-renames --no-prefix "origin/$GITHUB_BASE_REF..." | awk '` +
	`/^diff --git /{head=1} ` +
	`head&&/^[+][+][+] /{head=0;file=substr($0,5);sub(/\t$/,"",file);code=file~/[.]([cm]?[jt]s|[jt]sx|vue|svelte)$/&&file!~/[.](test|spec|d)[.]|(^|\/)(__tests__|tests?)\/|,/;name=file;whole=gsub(/[][]/,"[&]",name)} ` +
	`/^@@ /&&code{split($3,at,",");first=substr(at[1],2);count=at[2]==""?1:at[2];if(count>0&&!(whole&&seen[file]++))printf "%s%s%s",(any++?",":""),name,(whole?"":":" first "-" first+count-1)}'`

// StrykerJS prints no note of its own, and its break counts a line no test
// reaches as a survivor. Its report says which survived: each is a note, one a
// line, and only these fail it. A repository that has it has Node.js.
func templateStrykerCommand(command string) string {
	const report = "reports/mutation/mutation.json"
	return `{ code=0; ` + command + ` || code=$?; if [ "$code" -ne 1 ] || [ ! -f ` + report + ` ]; then exit "$code"; fi; } | { cat; node -e 'const fs = require("fs"), report = "` + report + `", seen = {}; ` +
		`if (fs.existsSync(report)) for (const [file, { mutants }] of Object.entries(JSON.parse(fs.readFileSync(report, "utf8")).files)) for (const at of mutants) { ` +
		`const place = "file=" + file + ",line=" + at.location.start.line; ` +
		`if (at.status === "Survived" && !seen[place]) { seen[place] = true; process.exitCode = 1; console.log("::notice " + place + ",title=StrykerJS::No test sees this change: " + at.mutatorName); } }'; }`
}

// Fuzzes for 60 seconds each target of a Go package a pull request changes (§41.17). The budget is always named, and a
// crash's input is in the job's log and in the package's testdata.
const templateGoFuzzCi = `{ git grep -lE '^func Fuzz' -- '*_test.go' || true; } | while IFS= read -r file; do dirname "$file"; done | sort -u | while IFS= read -r package; do ` +
	`if git diff --quiet "origin/$GITHUB_BASE_REF..." -- "$package"; then continue; fi; ` +
	`for target in $(sed -nE 's/^func (Fuzz[A-Za-z0-9_]*)[(].*/\1/p' "$package"/*_test.go); do go test -run='^$' -fuzz="^$target\$" -fuzztime=60s "./$package" || exit 1; done; done`

// The same for a language whose targets are files of their own: 60 seconds each, where the change touches its sources.
func templateFuzzCi(sources, targets, run string) string {
	return `if ! git diff --quiet "origin/$GITHUB_BASE_REF..." -- ` + sources + `; then git ls-files -- ` + targets + ` | while IFS= read -r target; do { ` + run + `; } < /dev/null || exit 1; done; fi`
}

// What a check runs on a pull request, where a tool can hold itself to the
// change's lines, and on the whole repository.
func templateCiCommands(check ProgramTemplateCheck) (string, string) {
	command := strings.Join(check.Command, " ")
	for i := len(check.Setup) - 1; i >= 0; i-- {
		command = strings.Join(check.Setup[i], " ") + " && " + command
	}
	switch check.Tool {
	case "Cosmic Ray":
		// its gate is cr-rate's, over the session; a pull request's holds only the mutants on the lines it changes
		const session = "ur-session.sqlite"
		run := `cosmic-ray exec "$HOME/ur-cosmic.toml" ` + session + ` && cr-rate --fail-over 0 ` + session
		return `sed "s|^branch = .*|branch = \"origin/$GITHUB_BASE_REF\"|" cosmic-ray.toml > "$HOME/ur-cosmic.toml" && cosmic-ray init "$HOME/ur-cosmic.toml" ` + session + ` && cr-filter-git --config "$HOME/ur-cosmic.toml" ` + session + ` && ` + run,
			`cp cosmic-ray.toml "$HOME/ur-cosmic.toml" && cosmic-ray init "$HOME/ur-cosmic.toml" ` + session + ` && ` + run
	case "cargo-semver-checks":
		return `cargo semver-checks check-release --baseline-rev "origin/$GITHUB_BASE_REF"`, ""
	case "go fuzz":
		return templateGoFuzzCi, ""
	case "cargo-fuzz":
		return templateFuzzCi(`'*.rs'`, `'fuzz/fuzz_targets/*.rs'`, `target="${target##*/}"; env RUSTC_BOOTSTRAP=1 cargo fuzz run "${target%.rs}" -- -max_total_time=60`), ""
	case "Jazzer.js":
		return templateFuzzCi(`'*.js' '*.cjs' '*.mjs' '*.ts'`, `'*.fuzz.js' '*.fuzz.cjs' '*.fuzz.mjs'`, `jazzer "$target" -- -max_total_time=60`), ""
	case "Atheris":
		return templateFuzzCi(`'*.py'`, `'fuzz/*.py' '*/fuzz/*.py'`, `if grep -q 'atheris[.]Fuzz()' "$target"; then uv run --locked python "$target" -max_total_time=60; fi`), ""
	case "Gremlins":
		// its log's survivors as notes on their lines
		notes := ` | sed -E 's|^ *LIVED (.+) at ([^:]+):([0-9]+):[0-9]+ *$|::notice file=\2,line=\3,title=Gremlins::No test sees this change: \1|'` + templateMutantLines
		return command + ` --diff="origin/$GITHUB_BASE_REF"` + notes, command + notes
	case "StrykerJS":
		// a change to no code has nothing to mutate
		return `lines="$(` + templateMutateLines + `)"; if [ -n "$lines" ]; then ` + templateStrykerCommand(command+` --mutate "$lines"`) + `; fi`, templateStrykerCommand(command)
	case "cargo-mutants":
		// it marks the lines itself in GitHub's CI
		return `git diff "origin/$GITHUB_BASE_REF..." > "$HOME/ur.diff" && ` + command + ` --in-diff="$HOME/ur.diff"` + templateMutantLines, command + templateMutantLines
	}
	return command, command
}

// The aggregate: it always runs, and names each job that did not succeed, a
// skipped one among them, which GitHub counts as green on its own, unless the
// job is not for the event.
func templateGateJob(needs []templateGateNeed) string {
	var jobs []string
	results := ""
	for _, need := range needs {
		jobs = append(jobs, need.job)
		results += "          " + need.job + " ${{ " + need.result() + " }}\n"
	}
	return `  ` + templateGateName + `:
    if: always()
    needs: [` + strings.Join(jobs, ", ") + `]
    runs-on: ubuntu-latest
    steps:
      - run: |
          failed=0
          while read -r job result; do
            if [ "$result" != success ]; then
              echo "::error title=` + templateGateName + `::$result: $job"
              failed=1
            fi
          done <<'JOBS'
` + results + "          JOBS\n          exit \"$failed\"\n"
}
