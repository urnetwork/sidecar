//go:build !ios_extension && !sidecar_http

// Guardrails' job on a pull request, held by what its text does in a shell over a real change.
package sidecar

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A repository with one change on top of origin/main, and tools that print what they were given.
type testTemplateChange struct {
	t    *testing.T
	root string
	bin  string
}

func newTestTemplateChange(t *testing.T, base, change map[string]string) *testTemplateChange {
	t.Helper()
	self := &testTemplateChange{t: t, root: filepath.Join(t.TempDir(), "acme web"), bin: t.TempDir()}
	for _, program := range []string{"git", "node"} {
		path, err := exec.LookPath(program)
		if err != nil {
			t.Skipf("a runner's %s: %v", program, err)
		}
		if err := os.Symlink(path, filepath.Join(self.bin, program)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(self.root, 0o755); err != nil {
		t.Fatal(err)
	}
	self.git("init", "--quiet", "--initial-branch=main")
	self.write(base)
	self.git("add", "-A")
	self.git("commit", "--quiet", "--message=base")
	self.git("update-ref", "refs/remotes/origin/main", "HEAD")
	self.write(change)
	self.git("add", "-A")
	self.git("commit", "--quiet", "--message=change")
	return self
}

func (self *testTemplateChange) git(args ...string) {
	self.t.Helper()
	command := exec.Command("git", append([]string{"-c", "user.name=Cleo", "-c", "user.email=cleo@acme.example", "-c", "commit.gpgsign=false"}, args...)...)
	command.Dir = self.root
	command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if output, err := command.CombinedOutput(); err != nil {
		self.t.Fatalf("git %s: %v %s", args[0], err, output)
	}
}

// Writes files, and removes those with no text.
func (self *testTemplateChange) write(files map[string]string) {
	self.t.Helper()
	for name, text := range files {
		file := filepath.Join(self.root, name)
		if text == "" {
			if err := os.Remove(file); err != nil {
				self.t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			self.t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			self.t.Fatal(err)
		}
	}
}

// Runs the job's last step for a pull request, with a shell body for each tool.
func (self *testTemplateChange) step(preview *ProgramTemplatePreview, tools map[string]string) ([]string, bool) {
	self.t.Helper()
	for name, text := range tools {
		if err := os.WriteFile(filepath.Join(self.bin, name), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			self.t.Fatal(err)
		}
	}
	workflow := templateWorkflow(preview)
	if strings.Contains(workflow, "push:") || !strings.Contains(workflow, "pull_request:") {
		self.t.Fatalf("the job runs where there is no change: %s", workflow)
	}
	steps := testTemplateWorkflowJobs(self.t, workflow)["checks"].Steps
	step := filepath.Join(self.bin, "step.sh")
	if err := os.WriteFile(step, []byte(steps[len(steps)-1].Run), 0o600); err != nil {
		self.t.Fatal(err)
	}
	command := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", step)
	command.Dir = self.root
	command.Env = []string{"PATH=" + self.bin + ":/usr/bin:/bin", "HOME=" + self.bin, "GITHUB_BASE_REF=main", "GIT_CONFIG_NOSYSTEM=1"}
	output, err := command.CombinedOutput()
	return strings.Split(strings.TrimSuffix(string(output), "\n"), "\n"), err == nil
}

// Each tool's own form becomes a note on the line that has the finding, for the change's lines alone. What the
// repository had before holds nothing up, and a tool that broke always does.
func TestProgramTemplateNotes(t *testing.T) {
	change := newTestTemplateChange(t, map[string]string{"src/a file.ts": "one\ntwo\nthree\n", "src/gone.ts": "gone\n"},
		map[string]string{"src/a file.ts": "one\nnew\ntwo\nthree\n++ b/src/other.ts\n", "src/(app)/new.ts": "1\n2\n", "src/gone.ts": ""})
	for _, row := range []struct {
		tool, command string
		// what the tool prints of an old line and of a new one, and the code it ends with
		old, new string
		exit     string
		want     string
	}{
		{tool: "Biome", command: "biome check --reporter=json .", old: "::error title=lint/a,file=src/a file.ts,line=1,endLine=1::Old", new: "::error title=lint/a,file=src/a file.ts,line=2,endLine=2,col=3::New: it", exit: "1", want: "file=src/a file.ts,line=2,title=lint/a::New: it"},
		{tool: "TypeScript", command: "tsc --noEmit", old: "src/a file.ts(1,5): error TS1: Old", new: "src/(app)/new.ts(2,5): error TS1: New:3 it", exit: "2", want: "file=src/(app)/new.ts,line=2,title=TypeScript::error TS1: New:3 it"},
		{tool: "staticcheck", command: "staticcheck -f json ./...", old: "src/a file.ts:3:2: Old (SA1)", new: "./src/a file.ts:5:2: New (SA1)", exit: "1", want: "file=src/a file.ts,line=5,title=staticcheck::New (SA1)"},
		{tool: "basedpyright", command: "basedpyright --outputjson", old: "  $PWD/src/a file.ts:4:5 - error: Old", new: "  $PWD/src/a file.ts:2:5 - error: New", exit: "1", want: "file=src/a file.ts,line=2,title=basedpyright::- error: New"},
		{tool: "vulture", command: "vulture .", old: "src/a file.ts:1: unused function 'old'", new: "src/a file.ts:2: unused function 'new'", exit: "3", want: "file=src/a file.ts,line=2,title=vulture::unused function 'new'"},
		{tool: "Prettier", command: "prettier --list-different .", old: "src/other.ts", new: "src/a file.ts", exit: "1", want: "file=src/a file.ts,line=2,title=Prettier::Not formatted"},
		{tool: "Black", command: "black --check --diff .", old: "--- src/other.ts", new: "--- src/(app)/new.ts	2026-01-01 00:00:00", exit: "1", want: "file=src/(app)/new.ts,line=1,title=Black::Not formatted"},
		{tool: "Clippy", command: "cargo clippy --message-format=json", old: "src/a file.ts:1:1: warning: Old", new: "src/a file.ts:2:1: warning: New", exit: "101", want: "file=src/a file.ts,line=2,title=Clippy::warning: New"},
		{tool: "ESLint", command: "eslint --format json .", old: `[{"filePath":"src/gone.ts","messages":[]},{"filePath":"src/a file.ts","messages":[{"ruleId":"no-x","line":1,"message":"Old"}]}]`,
			new: `[{"filePath":"$PWD/src/a file.ts","messages":[{"ruleId":"no-x","line":1,"message":"Old"},{"ruleId":null,"line":2,"message":"New\nmore"}]}]`, exit: "1", want: "file=src/a file.ts,line=2,title=eslint::New"},
		{tool: "knip", command: "knip --reporter json", old: `{"issues":[{"file":"src/a file.ts","exports":[{"name":"old","line":3}]}]}`, new: `{"issues":[{"file":"src/a file.ts","exports":[{"name":"old","line":3},{"name":"fresh","line":2}]}]}`, exit: "1", want: "file=src/a file.ts,line=2,title=Unused export::Nothing uses fresh"},
		{tool: "dependency-cruiser", command: "depcruise --output-type json .", old: `{"summary":{"violations":[{"from":"src/other.ts","to":"src/b.ts","rule":{"name":"no-circular"}}]}}`, new: `{"summary":{"violations":[{"from":"src/a file.ts","to":"src/b.ts","rule":{"name":"no-circular"}}]}}`, exit: "0", want: "file=src/a file.ts,line=2,title=no-circular::src/a file.ts to src/b.ts"},
	} {
		program := strings.Fields(row.command)[0]
		says := func(text string) map[string]string {
			return map[string]string{program: "cat <<REPORT\n" + strings.ReplaceAll(text, `\`, `\\`) + "\nREPORT\nexit " + row.exit}
		}
		preview := &ProgramTemplatePreview{Template: "guardrails", Name: "Guardrails", Checks: []ProgramTemplateCheck{{Tool: row.tool, Command: strings.Fields(row.command), Holds: true}}}
		if output, passed := change.step(preview, says(row.old)); !passed || strings.Contains(strings.Join(output, ""), "::") {
			t.Errorf("%s held a change for an old finding: %v %q", row.tool, passed, output)
		}
		if output, passed := change.step(preview, says(row.new)); passed || len(output) != 1 || output[0] != "::error "+row.want {
			t.Errorf("%s: passed %v with %q, want %q", row.tool, passed, output, row.want)
		}
		preview.Checks[0].Holds = false
		if output, passed := change.step(preview, says(row.new)); !passed || len(output) != 1 || output[0] != "::notice "+row.want {
			t.Errorf("%s only notes: passed %v with %q", row.tool, passed, output)
		}
		if output, passed := change.step(preview, map[string]string{program: "exit 70"}); passed {
			t.Errorf("%s broke and the job passed: %q", row.tool, output)
		}
	}
}

// All the checks report before the job fails, a finder's unused export among them, and the baseline only falls.
func TestProgramTemplateNotesTogether(t *testing.T) {
	const baseline = ".ur/guardrails/baseline.json"
	preview := &ProgramTemplatePreview{Template: "guardrails", Name: "Guardrails", Baseline: baseline,
		Checks: []ProgramTemplateCheck{{Tool: "Biome", Command: []string{"biome", "check", "."}, Holds: true}, {Tool: "import-linter", Command: []string{"lint-imports"}, Holds: true}}}
	repo := &ProgramTemplateRepository{Files: map[string]string{"package.json": "{}", "a.go": "package a\n"}, ReleaseTool: func(tool, version string) (ProgramSha256, bool) { return ProgramSha256{1}, true }}
	preview.addFinders(repo)
	finders := []string{}
	for _, check := range preview.finders {
		finders = append(finders, check.Tool)
		if _, pinned := preview.ToolPins[check.Tool+"@"+check.Version]; !pinned || !check.Holds {
			t.Errorf("%s runs with no pin or holds nothing", check.Tool)
		}
	}
	if strings.Join(finders, " ") != "deadcode knip" || len(preview.MissingPins) != 0 {
		t.Fatalf("the change's finders are %v, missing %v", finders, preview.MissingPins)
	}
	quiet := map[string]string{"biome": "exit 0", "lint-imports": "exit 0", "deadcode": "exit 0", "knip": `echo '{"issues":[]}'`}
	both := map[string]string{"biome": "echo '::error title=any,file=a.ts,line=2::Unexpected any'; exit 1", "lint-imports": "echo broken; exit 1",
		"deadcode": "echo 'a.go:1:6: unreachable func: Old'", "knip": `echo '{"issues":[{"file":"a.ts","exports":[{"name":"b","line":2}]}]}'; exit 1`}
	for _, row := range []struct {
		name         string
		base, change string
		tools        map[string]string
		want         string
	}{
		{name: "both", base: `{"Biome":["x"]}`, change: "", tools: both, want: "::error file=a.ts,line=2,title=any::Unexpected any|broken|::error file=a.ts,line=2,title=Unused export::Nothing uses b"},
		{name: "kept", base: `{"Biome":["x"]}`, change: "", tools: quiet, want: ""},
		{name: "first", base: "", change: `{"Biome":["x"]}`, tools: quiet, want: ""},
		{name: "fell", base: `{"Biome":["x","y"]}`, change: `{"Biome":["x"]}`, tools: quiet, want: ""},
		{name: "none", base: `{"Biome":null}`, change: `{"Biome":[]}`, tools: quiet, want: ""},
		{name: "grew from none", base: `{"Biome":null}`, change: `{"Biome":["x"]}`, tools: quiet, want: "::error file=" + baseline + ",title=Guardrails::The baseline of Biome may only fall"},
		{name: "grew", base: `{"Biome":["x"],"Ruff":[]}`, change: `{"Biome":["x","y"],"Ruff":[]}`, tools: quiet, want: "::error file=" + baseline + ",title=Guardrails::The baseline of Biome may only fall"},
		{name: "lost a tool", base: `{"Biome":["x"],"Ruff":[]}`, change: `{"Ruff":[]}`, tools: quiet, want: "::error file=" + baseline + ",title=Guardrails::The baseline of Biome is missing"},
		{name: "missing", base: "", change: "", tools: quiet, want: "::error title=Guardrails::" + baseline + " is missing"},
	} {
		base, next := map[string]string{"a.ts": "one\n", "a.go": "package a\n"}, map[string]string{"a.ts": "one\ntwo\n"}
		if row.base != "" {
			base[baseline] = row.base + "\n"
		}
		if row.change != "" {
			next[baseline] = row.change + "\n"
		}
		output, passed := newTestTemplateChange(t, base, next).step(preview, row.tools)
		if got := strings.Join(output, "|"); got != row.want || passed != (row.want == "") {
			t.Errorf("%s: passed %v with %q, want %q", row.name, passed, got, row.want)
		}
	}
}
