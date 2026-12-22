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

	"gopkg.in/yaml.v3"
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

// The repository's one workflow that runs on a pull request, and its gate jobs
// in their order: all but those kept to a push, a tag or a branch, and those
// that need one of these and are skipped with it. Two such workflows have no job
// that could wait for both, and a workflow whose trigger filters by path can
// report nothing at all, so the gate stays in its own file, which the preview
// shows. Another template's workflow is none of the repository's, and a gate
// that has its own file keeps it.
func templateGateWorkflow(files map[string]string) (string, []templateGateNeed, bool) {
	found, jobs := "", []templateGateNeed(nil)
	for name, text := range files {
		if path.Dir(name) != ".github/workflows" || path.Ext(name) != ".yml" && path.Ext(name) != ".yaml" {
			continue
		}
		if id, ok := strings.CutPrefix(strings.TrimSuffix(path.Base(name), ".yml"), "ur-"); ok {
			if _, installed := files[".ur/"+id+"/manifest.json"]; installed && id == "ci-gate" {
				return "", nil, false
			} else if installed {
				continue
			}
		}
		var workflow struct {
			On   yaml.Node `yaml:"on"`
			Jobs yaml.Node `yaml:"jobs"`
		}
		if yaml.Unmarshal([]byte(text), &workflow) != nil {
			return "", nil, false
		}
		runs, filtered := templatePullTrigger(&workflow.On)
		if !runs {
			continue
		}
		if filtered || found != "" || workflow.Jobs.Kind != yaml.MappingNode || len(workflow.Jobs.Content) == 0 {
			return "", nil, false
		}
		found = name
		others := slices.DeleteFunc([]string{"merge_group", "pull_request_target"}, func(event string) bool {
			return !slices.Contains(templateWorkflowNames(&workflow.On), event)
		})
		// a job that waits for the gate is none the gate can wait for
		skips, after := map[string]templateGateSkip{templateGateName: templateGateOut}, map[string][]string{}
		for i := 0; i < len(workflow.Jobs.Content); i += 2 {
			job := workflow.Jobs.Content[i].Value
			if job == templateGateChecks || job == templateGateName {
				// an earlier version's own
				continue
			}
			var definition struct {
				If    string    `yaml:"if"`
				Needs yaml.Node `yaml:"needs"`
			}
			if !templateJobId.MatchString(job) || workflow.Jobs.Content[i+1].Decode(&definition) != nil {
				return "", nil, false
			}
			skips[job] = templateGateSkipOf(definition.If, others)
			if needs := templateWorkflowNames(&definition.Needs); slices.Contains(needs, templateGateName) || !templateStatusCondition().MatchString(definition.If) {
				after[job] = needs
			}
			jobs = append(jobs, templateGateNeed{job: job})
		}
		for changed := true; changed; {
			changed = false
			for job, needs := range after {
				for _, need := range needs {
					if skips[job] < skips[need] {
						skips[job], changed = skips[need], true
					}
				}
			}
		}
		for i := range jobs {
			jobs[i].skip = skips[jobs[i].job]
		}
		jobs = slices.DeleteFunc(jobs, func(need templateGateNeed) bool { return need.skip == templateGateOut })
	}
	return found, jobs, found != ""
}

// The names a workflow's trigger or a job's needs give: one, a list, or a map's
// keys.
func templateWorkflowNames(node *yaml.Node) []string {
	var names []string
	switch node.Kind {
	case yaml.ScalarNode:
		names = append(names, node.Value)
	case yaml.SequenceNode:
		for _, name := range node.Content {
			names = append(names, name.Value)
		}
	case yaml.MappingNode:
		for i := 0; i < len(node.Content); i += 2 {
			names = append(names, node.Content[i].Value)
		}
	}
	return names
}

// Whether a workflow's trigger takes pull requests, and whether it filters
// them by path.
func templatePullTrigger(on *yaml.Node) (bool, bool) {
	switch on.Kind {
	case yaml.ScalarNode:
		return on.Value == "pull_request", false
	case yaml.SequenceNode:
		return slices.ContainsFunc(on.Content, func(event *yaml.Node) bool { return event.Value == "pull_request" }), false
	case yaml.MappingNode:
		for i := 0; i < len(on.Content); i += 2 {
			if on.Content[i].Value != "pull_request" {
				continue
			}
			var filter struct {
				Paths       []string `yaml:"paths"`
				PathsIgnore []string `yaml:"paths-ignore"`
			}
			if on.Content[i+1].Kind == yaml.MappingNode && on.Content[i+1].Decode(&filter) != nil {
				return true, true
			}
			return true, 0 < len(filter.Paths)+len(filter.PathsIgnore)
		}
	}
	return false, false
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
          if [ -f mise.lock ]; then mise install --locked; fi
`)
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
			pull, full = pull+fmt.Sprintf(note, held), full+fmt.Sprintf(note, "")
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

// What a check runs on a pull request, where a tool can hold itself to the
// change's lines, and on the whole repository.
func templateCiCommands(check ProgramTemplateCheck) (string, string) {
	command := strings.Join(check.Command, " ")
	switch check.Tool {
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
