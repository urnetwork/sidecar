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
				Content: "jobs:\n" + templateChecksJob(preview, templateGateChecks) + templateGateJob(append([]string{templateGateChecks}, jobs...))}
		}
	}
	return ProgramTemplateFile{Path: ".github/workflows/ur-" + preview.Template + ".yml", Strategy: "beside", Language: "Any", Content: templateWorkflow(preview)}
}

// A condition on the event, and one that only a branch or a tag of the
// repository's own meets, in lower case, as GitHub compares without case. A
// pull request's ref is refs/pull/N/merge, its name N/merge and its type branch.
var (
	templateEventCondition = regexp.MustCompile(`^github\.event_name\s*(==|!=)\s*'([a-z_]+)'$`)
	templateRefCondition   = regexp.MustCompile(`^(?:` + strings.Join([]string{
		`github\.ref\s*==\s*'refs/(?:heads|tags)/[^']*'`,
		`github\.ref\s*==\s*format\(\s*'refs/(?:heads|tags)/[^']*'[^()]*\)`,
		`(?:startswith|contains)\(\s*github\.ref\s*,\s*'refs/(?:heads|tags)[^']*'\s*\)`,
		`github\.ref_name\s*==\s*(?:'[^']*'|github\.event\.repository\.default_branch)`,
		`github\.ref_type\s*==\s*'tag'`,
	}, `|`) + `)$`)
)

// Whether a job's condition keeps it to a push, a tag or a branch, so that no
// pull request runs it: each of its alternatives has a term none meets. A
// condition this can't read is one a pull request may meet, whose job the gate
// waits for: a gate red for a skipped job shows itself, one green over a red
// job doesn't.
func templatePushOnly(condition string) bool {
	condition = strings.ToLower(strings.TrimSpace(condition))
	if inner, ok := strings.CutPrefix(condition, "${{"); ok && strings.HasSuffix(inner, "}}") {
		condition = strings.TrimSuffix(inner, "}}")
	}
	if strings.Contains(condition, "${{") {
		// an expression inside a text, which is always true
		return false
	}
	for _, choice := range templateConditionParts(condition, "||") {
		if !slices.ContainsFunc(templateConditionParts(choice, "&&"), func(term string) bool {
			term = strings.TrimSpace(term)
			if event := templateEventCondition.FindStringSubmatch(term); event != nil {
				if event[1] == "!=" {
					return event[2] == "pull_request"
				}
				return !strings.HasPrefix(event[2], "pull_request") && event[2] != "merge_group"
			}
			return templateRefCondition.MatchString(term)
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
// in their order: all but those kept to a push, a tag or a branch. Two such
// workflows have no job that could wait for both, and a workflow whose trigger
// filters by path can report nothing at all, so the gate stays in its own file,
// which the preview shows. Another template's workflow is none of the
// repository's, and a gate that has its own file keeps it.
func templateGateWorkflow(files map[string]string) (string, []string, bool) {
	found, jobs := "", []string(nil)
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
		for i := 0; i < len(workflow.Jobs.Content); i += 2 {
			job := workflow.Jobs.Content[i].Value
			if job == templateGateChecks || job == templateGateName {
				// an earlier version's own
				continue
			}
			var condition struct {
				If string `yaml:"if"`
			}
			if !templateJobId.MatchString(job) || workflow.Jobs.Content[i+1].Decode(&condition) != nil {
				return "", nil, false
			}
			if templatePushOnly(condition.If) {
				// a release or a deploy, which every pull request would skip
				continue
			}
			jobs = append(jobs, job)
		}
	}
	return found, jobs, found != ""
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
		text += templateGateJob([]string{"checks"})
	}
	return text
}

// One job of every check, with telemetry off and nothing fetched but what the
// repository locked.
func templateChecksJob(preview *ProgramTemplatePreview, name string) string {
	var result strings.Builder
	result.WriteString(`  ` + name + `:
    runs-on: ubuntu-latest
    env:
      DO_NOT_TRACK: "1"
      GOTOOLCHAIN: local
      GOTELEMETRY: "off"
      UV_OFFLINE: "1"
      NEXT_TELEMETRY_DISABLED: "1"
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0
      - run: |
          set -euo pipefail
          if [ -f mise.lock ]; then mise install --locked; fi
`)
	if preview.Template == "guardrails" {
		for line := range strings.Lines(templateNotesStep(preview)) {
			result.WriteString("          " + line)
		}
		return result.String()
	}
	for _, check := range preview.Checks {
		pull, full := templateCiCommands(check)
		if !check.Holds {
			// what it finds is a note until the person makes it hold; a tool that is missing or was killed still fails
			note := fmt.Sprintf(` || { code=$?; if [ "$code" -ge 126 ]; then exit "$code"; fi; echo "::notice title=%s::It found something. It holds nothing until you set it to."; }`, check.Tool)
			pull, full = pull+note, full+note
		}
		if pull == full {
			result.WriteString("          " + full + "\n")
			continue
		}
		result.WriteString("          if [ -n \"${GITHUB_BASE_REF:-}\" ]; then\n            " + pull + "\n          else\n            " + full + "\n          fi\n")
	}
	return result.String()
}

// What a check runs on a pull request, where a tool can hold itself to the
// change's lines, and on the whole repository.
func templateCiCommands(check ProgramTemplateCheck) (string, string) {
	command := strings.Join(check.Command, " ")
	switch check.Tool {
	case "Gremlins":
		// its log's survivors as notes on their lines
		notes := ` | sed -E 's|^ *LIVED (.+) at ([^:]+):([0-9]+):[0-9]+ *$|::notice file=\2,line=\3,title=Gremlins::No test sees this change: \1|'`
		return command + ` --diff="origin/$GITHUB_BASE_REF"` + notes, command + notes
	case "cargo-mutants":
		// it marks the lines itself in GitHub's CI
		return `git diff "origin/$GITHUB_BASE_REF..." > "$HOME/ur.diff" && ` + command + ` --in-diff="$HOME/ur.diff"`, command
	}
	return command, command
}

// The aggregate: it always runs, and names each job that did not succeed, a
// skipped one among them, which GitHub counts as green on its own.
func templateGateJob(jobs []string) string {
	var result strings.Builder
	result.WriteString(`  ` + templateGateName + `:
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
`)
	for _, job := range jobs {
		result.WriteString("          " + job + " ${{ needs." + job + ".result }}\n")
	}
	result.WriteString("          JOBS\n          exit \"$failed\"\n")
	return result.String()
}
