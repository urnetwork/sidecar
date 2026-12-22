//go:build !ios_extension && !sidecar_http

// Guardrails' job on a pull request (§41.12, §41.14): what each tool finds is a note on the line that has it, and only
// the lines the change adds count, so a repository's old findings never hold up a new change. The dead-code sweep's
// finders run there too, for an export the change adds and nothing uses. The program's baseline only falls.
package sidecar

import (
	"fmt"
	"slices"
	"strings"
)

// The lines a change adds, as "file:line", into $HOME/ur.lines, and ur_notes: from a tool's output it prints a note for
// each finding on one of them, and fails if there is one and its level is error. It reads GitHub's own annotations,
// "file:line:column: message" as most tools print it, tsc's "file(line,column): message", and the bare names a
// formatter lists, which stand for the change's first line in that file.
const templateNotesScript = `failed=0
git -c core.quotePath=false diff -U0 --no-color --no-ext-diff --no-renames "origin/$GITHUB_BASE_REF..." | awk '
  skip > 0 { skip--; next }
  /^\+\+\+ / { file = substr($0, 7); sub(/\t$/, "", file) }
  /^@@ / {
    if (split(substr($2, 2), before, ",") < 2) before[2] = 1
    if (split(substr($3, 2), after, ",") < 2) after[2] = 1
    skip = before[2] + after[2]
    for (i = 0; i < after[2]; i++) print file ":" (after[1] + i)
  }' > "$HOME/ur.lines"
ur_notes() {
  awk -v lines="$HOME/ur.lines" -v root="$PWD/" -v level="$1" -v tool="$2" '
    BEGIN {
      while ((getline at < lines) > 0) {
        changed[at] = 1
        file = at
        sub(/:[0-9]+$/, "", file)
        if (!(file in first)) first[file] = substr(at, length(file) + 2)
      }
    }
    {
      title = tool; text = $0; file = ""; line = ""
      if (sub(/^::[a-z]+ /, "", text)) {
        end = index(text, "::")
        count = split(substr(text, 1, end - 1), parts, ",")
        for (i = 1; i <= count; i++) {
          if (sub(/^file=/, "", parts[i])) file = parts[i]
          else if (sub(/^line=/, "", parts[i])) line = parts[i]
          else if (sub(/^title=/, "", parts[i])) title = parts[i]
        }
        text = substr(text, end + 2)
      } else if (match(text, /\([0-9]+,[0-9]+\): /) || match(text, /:[0-9]+(:[0-9]+)?:? /)) {
        file = substr(text, 1, RSTART - 1)
        sub(/^ +/, "", file)
        line = substr(text, RSTART + 1) + 0
        text = substr(text, RSTART + RLENGTH)
      } else {
        sub(/^--- /, "", text)
        sub(/\t.*$/, "", text)
        file = text
        text = "Not formatted"
      }
      if (index(file, root) == 1) file = substr(file, length(root) + 1)
      sub(/^\.\//, "", file)
      if (line == "" && file in first) line = first[file]
      if ((file ":" line) in changed) {
        print "::" level " file=" file ",line=" line ",title=" title "::" text
        found = 1
      }
    }
    END { exit found && level == "error" }'
}
`

// A baseline that is gone, or lists more for a tool than the branch this change goes to, hides what the change adds.
// The one that a first install brings has nothing to compare with.
const templateBaselineScript = `git show "origin/$GITHUB_BASE_REF:%[1]s" > "$HOME/ur.baseline" 2> /dev/null || echo '{}' > "$HOME/ur.baseline"
if [ ! -f %[1]s ]; then
  echo "::error title=%[2]s::%[1]s is missing"
  failed=1
else
  node -e '
    const [base, head] = process.argv.slice(1).map((name) => JSON.parse(require("fs").readFileSync(name, "utf8")));
    for (const tool in base) {
      const why = !(tool in head) ? "is missing" : (head[tool] || []).length > (base[tool] || []).length ? "may only fall" : "";
      if (why) { console.log("::error file=%[1]s,title=%[2]s::The baseline of " + tool + " " + why); process.exitCode = 1; }
    }' "$HOME/ur.baseline" %[1]s || failed=1
fi
`

// JSON is all these three print with a place in it, and a repository that has them has Node.js.
const (
	templateEslintNotes = `node -e 'for (const file of JSON.parse(require("fs").readFileSync(0, "utf8"))) for (const at of file.messages) console.log("::error file=" + file.filePath + ",line=" + at.line + ",title=" + (at.ruleId || "eslint") + "::" + at.message.split("\n")[0])'`
	templateKnipNotes   = `node -e 'for (const file of JSON.parse(require("fs").readFileSync(0, "utf8")).issues) for (const at of [...(file.exports || []), ...(file.types || [])]) console.log("::error file=" + file.file + ",line=" + at.line + ",title=Unused export::Nothing uses " + at.name)'`
	templateCruiseNotes = `node -e 'for (const at of JSON.parse(require("fs").readFileSync(0, "utf8")).summary.violations) console.log("::error file=" + at.from + ",title=" + at.rule.name + "::" + at.from + " to " + at.to)'`
)

// The dead-code sweep's finders of an export nothing uses, and their pins with the template's own. go fix and
// cargo-shear find other things, and rustc itself tells of an unused item.
func (preview *ProgramTemplatePreview) addFinders(repo *ProgramTemplateRepository) {
	sweep := releaseTemplate("dead-code")
	if preview.Template != "guardrails" || sweep == nil {
		return
	}
	template := *sweep.Template
	template.Checks = slices.DeleteFunc(slices.Clone(template.Checks), func(check ProgramTemplateCheck) bool {
		return check.Tool != "deadcode" && check.Tool != "knip" && check.Tool != "vulture"
	})
	preview.finders = preview.addPins(&template, repo).Checks
	for i := range preview.finders {
		// the sweep proposes what it finds, and here a finding is this change's own
		preview.finders[i].Holds = true
	}
}

// The step's lines on a pull request.
func templateNotesStep(preview *ProgramTemplatePreview) string {
	var result strings.Builder
	result.WriteString(templateNotesScript)
	if preview.Baseline != "" {
		fmt.Fprintf(&result, templateBaselineScript, preview.Baseline, preview.Name)
	}
	for _, check := range slices.Concat(preview.Checks, preview.finders) {
		level := "error"
		if !check.Holds {
			level = "notice"
		}
		command, ok := templateNotesCommand(check)
		if ok {
			command += fmt.Sprintf(" | ur_notes %s %s", level, check.Tool)
		}
		result.WriteString(command + " || failed=1\n")
	}
	result.WriteString("exit \"$failed\"\n")
	return result.String()
}

// A check's command in the form its notes are read from, and whether there is one. The code a tool ends with when it
// found something is no failure of its own. Any other is.
func templateNotesCommand(check ProgramTemplateCheck) (string, bool) {
	command, found, form := strings.Join(check.Command, " "), "-eq 1", ""
	with := func(from, to string) {
		command = strings.Replace(command, from, to, 1)
	}
	switch check.Tool {
	case "golangci-lint", "nolintlint", "depguard":
		with("--output.json.path=stdout", "--output.text.path=stdout --output.text.print-issued-lines=false --output.text.colors=false --new-from-merge-base=\"origin/$GITHUB_BASE_REF\"")
	case "staticcheck":
		with(" -f json", "")
	case "deadcode":
		with(" -json", "")
	case "Biome":
		with("--reporter=json", "--reporter=github")
	case "Ruff":
		with("--output-format=json", "--output-format=github")
	case "mypy":
		with(" --output json", "")
	case "basedpyright":
		with(" --outputjson", "")
	case "vulture":
		found = "-eq 3"
	case "TypeScript":
		found = "-le 2"
	case "Clippy":
		// cargo prints this form where it prints its progress
		with("--message-format=json", "--message-format=short")
		command, found = command+" 2>&1", "-eq 101"
	case "SwiftLint":
		with("--reporter json", "--reporter github-actions-logging")
	case "SwiftFormat":
		with("--reporter sarif --report .ur/guardrails/swiftformat.sarif", "--reporter github-actions-log")
	case "ESLint", "typescript-eslint":
		form = templateEslintNotes
	case "knip":
		form = templateKnipNotes
	case "dependency-cruiser":
		form = templateCruiseNotes
	case "gofumpt", "Prettier", "Black", "rustfmt", "ktfmt", "detekt":
	default:
		// what it says has no line, so the whole repository answers for it
		return command, false
	}
	command = `{ ` + command + ` || [ "$?" ` + found + ` ]; }`
	if form != "" {
		command += " | " + form
	}
	return command, true
}
