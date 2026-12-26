//go:build !ios_extension && !sidecar_http

// The steps of a run that no single tool answers: fuzzing on a budget, properties for a clean repository, the outside
// signals of a sweep and the weekly mutation score.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A run's worker with an answer for each of its questions.
type templateTestSteps struct {
	check    func(tree map[string]string, check ProgramTemplateCheck) string
	exits    map[string]int
	fix      func(request ProgramTemplateFixRequest) map[string]string
	witness  map[string]bool
	evidence ProgramTemplateFinishEvidence
	// What the worker says instead of any evidence.
	refuses  error
	reply    string
	requests []ProgramTemplateFixRequest
	commands [][]string
}

// A tool that is its own name, by that name's digest.
func (self *templateTestSteps) Tool(ctx context.Context, name, version string) (io.ReadCloser, ProgramSha256, error) {
	return io.NopCloser(strings.NewReader(name)), sha256.Sum256([]byte(name)), nil
}

// Records the command and answers the check's output, which exits 0 where it found nothing.
func (self *templateTestSteps) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	self.commands = append(self.commands, check.Command)
	output := self.check(tree, check)
	exit := self.exits[check.Reader]
	if output == "[]" || output == "" {
		exit = 0
	}
	return []byte(output), exit, ctx.Err()
}

// Records the request and answers the test's fix, its reply where one is set.
func (self *templateTestSteps) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	self.requests = append(self.requests, request)
	if self.reply != "" {
		request.Reply.Text = self.reply
	}
	return self.fix(request), ctx.Err()
}

// The failures the test witnessed.
func (self *templateTestSteps) RegressionFailures(ctx context.Context, base, candidate map[string]string) (map[string]bool, error) {
	return maps.Clone(self.witness), ctx.Err()
}

// The evidence set, or the worker's refusal.
func (self *templateTestSteps) FinishEvidence(ctx context.Context, base, candidate map[string]string) (ProgramTemplateFinishEvidence, error) {
	return self.evidence, errors.Join(self.refuses, ctx.Err())
}

// A run of one released template's rows of one language on a repository's files.
func newTemplateTestSteps(id, language string, base map[string]string, tools ...string) (*templateRun, *templateTestSteps) {
	run, _ := testTemplateRepair("clean")
	work := &templateTestSteps{exits: map[string]int{}}
	run.template.Id, run.approval.Template.Id, run.approval.Template.Prefix = id, id, "ur/"+id+"/"
	run.work, run.guard.base, run.checks, run.pins = work, base, nil, map[string]ProgramSha256{}
	for _, check := range releaseTemplate(id).Template.Checks {
		if check.Language == language && slices.Contains(tools, check.Tool) {
			run.checks = append(run.checks, check)
			run.pins[check.Tool+"@"+check.Version] = sha256.Sum256([]byte(check.Tool))
		}
	}
	return run, work
}

// Adds the repository's whole suite, which every run ends on.
func withTemplateTestSuite(run *templateRun) {
	run.checks = append(run.checks, ProgramTemplateCheck{Language: "Go", Tool: "Go", Version: "1", Seconds: 3, Command: []string{"go", "test"}, Reader: "test2json", Whole: true})
	run.pins["Go@1"], run.suites = sha256.Sum256([]byte("Go")), map[string]bool{"Go/Go": true}
}

// One run of the steps, under an end as every claimed run has.
func runTemplateTestSteps(t *testing.T, run *templateRun) (*templateRunResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	return run.run(ctx)
}

// The suite's report of these passing tests, as go test writes it.
func templateSuiteOutput(names ...string) string {
	var output strings.Builder
	for _, name := range names {
		fmt.Fprintf(&output, "{\"Action\":\"run\",\"Package\":\"a\",\"Test\":%q}\n{\"Action\":\"pass\",\"Package\":\"a\",\"Test\":%q}\n", name, name)
	}
	return output.String()
}

// Each target gets 10 minutes, an hour is shared by more than six, none gets less than a minute, and nothing starts past
// the run's end.
func TestProgramTemplateFuzzBudget(t *testing.T) {
	settings := DefaultProgramSettings()
	for _, row := range []struct {
		remaining time.Duration
		targets   int
		want      time.Duration
	}{
		{remaining: 2 * time.Hour, targets: 1, want: 10 * time.Minute},
		{remaining: time.Hour, targets: 6, want: 10 * time.Minute},
		{remaining: time.Hour, targets: 12, want: 5 * time.Minute},
		{remaining: time.Hour, targets: 200, want: time.Minute},
		{remaining: 90 * time.Second, targets: 2, want: 90 * time.Second},
		{remaining: 0, targets: 2, want: 0},
		{remaining: time.Hour, targets: 0, want: 0},
	} {
		if got := settings.templateFuzzBudget(row.remaining, row.targets); got != row.want {
			t.Errorf("%d targets with %s left get %s, want %s", row.targets, row.remaining, got, row.want)
		}
	}
	settings.TemplateFuzzRunTimeout = 0
	settings.TemplateFuzzTargetTimeout = 0
	if got := settings.templateFuzzBudget(time.Hour, 3); got != 0 {
		t.Errorf("a budget of zero fuzzes for %s", got)
	}
}

// Every language's targets are found by the form it gives them, and a name that could be a flag or a path out is none.
func TestProgramTemplateFuzzTargets(t *testing.T) {
	files := map[string]string{
		"parse/parse_test.go":           "func FuzzParse(f *testing.F) {\n}\nfunc FuzzHeader(fuzz *testing.F) {}\nfunc TestFuzz(t *testing.T) {}\nfunc Fuzzy(f *testing.F) {}\n",
		"root_test.go":                  "package main\nfunc FuzzRoot(f *testing.F) {}\n",
		"parse/parse.go":                "func FuzzNot(f *testing.F) {}\n",
		"vendor/a/a_test.go":            "func FuzzVendored(f *testing.F) {}\n",
		"-odd/a_test.go":                "func FuzzOdd(f *testing.F) {}\n",
		"fuzz/fuzz_targets/decode.rs":   "fuzz_target!(|data: &[u8]| {});",
		"src/fuzz_targets/other.rs":     "",
		"fuzz/fuzz_header.py":           "atheris.Setup(sys.argv, one)\natheris.Fuzz()\n",
		"fuzz/helper.py":                "import atheris\n",
		"web/cart.fuzz.js":              "module.exports.fuzz = () => {}\n",
		"node_modules/web/cart.fuzz.js": "",
	}
	for language, want := range map[string]string{
		"Go": "parse/FuzzParse parse/FuzzHeader FuzzRoot", "Rust": "decode", "Python": "fuzz/fuzz_header.py", "TypeScript and JavaScript": "web/cart.fuzz.js", "Kotlin": "",
	} {
		var names []string
		for _, target := range templateTargets(language, files) {
			names = append(names, target.String())
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("%s has the targets %q, want %q", language, got, want)
		}
	}
}

// The runner's own places are all it can change in a row, each to a word of its kind.
func TestProgramTemplateFuzzStep(t *testing.T) {
	allowed := ProgramTemplateCheck{Language: "Go", Tool: "go fuzz", Version: "1", Reader: templateFuzzReader, Command: []string{"sh", "-c", "script", "ur-fuzz", "{seconds}", "{input}", "{package}", "{target}"}, Seconds: 600}
	target := templateTarget{pkg: "parse", name: "FuzzParse"}
	if !templateStepOf(allowed, templateStep(allowed, target, 60, "")) || !templateStepOf(allowed, templateStep(allowed, target, 0, "5838cdfa:"+base64.StdEncoding.EncodeToString([]byte("(")))) {
		t.Fatal("the runner's own step is refused")
	}
	for name, change := range map[string]func(*ProgramTemplateCheck){
		"script":         func(check *ProgramTemplateCheck) { check.Command[2] = "curl" },
		"seconds":        func(check *ProgramTemplateCheck) { check.Command[4] = "60;id" },
		"negative":       func(check *ProgramTemplateCheck) { check.Command[4] = "-1" },
		"input":          func(check *ProgramTemplateCheck) { check.Command[5] = "a:$(id)" },
		"input's path":   func(check *ProgramTemplateCheck) { check.Command[5] = "../a:" },
		"package":        func(check *ProgramTemplateCheck) { check.Command[6] = "../other" },
		"flag":           func(check *ProgramTemplateCheck) { check.Command[7] = "-exec=id" },
		"one more":       func(check *ProgramTemplateCheck) { check.Command = append(check.Command, "id") },
		"another reader": func(check *ProgramTemplateCheck) { check.Reader = "text" },
		"another time":   func(check *ProgramTemplateCheck) { check.Seconds = 6000 },
	} {
		step := templateStep(allowed, target, 60, "")
		change(&step)
		if templateStepOf(allowed, step) {
			t.Errorf("a step with another %s is admitted", name)
		}
	}
	plain := allowed
	plain.Reader = "golangci"
	if templateStepOf(plain, templateStep(plain, target, 60, "")) {
		t.Error("a row that is no step has places")
	}
}

// The command's own lines alone count, and one that stopped early proves nothing.
func TestProgramTemplateFuzzReport(t *testing.T) {
	input := base64.StdEncoding.EncodeToString([]byte("("))
	report, err := templateReadFuzz([]byte("ur-fuzz from 0\nPASS\nur-fuzz at 3s 10\nur-fuzz at 1m0s 14\nur-fuzz at 2m0s 14\nur-fuzz from 130\nur-fuzz at 5s 12\nur-fuzz at 10s 15\nur-fuzz end 600\n"))
	if err != nil || report.took != 10*time.Minute || report.flat != 140*time.Second || report.hits != 0 || !report.measured {
		t.Fatalf("%+v: %v", report, err)
	}
	if text, _ := report.evidence(templateTarget{pkg: "parse", name: "FuzzParse"}).outcome(nil); text != "parse/FuzzParse: 10 CPU-minutes, coverage flat since minute 2.3333333333333335" {
		t.Error(text)
	}
	crash := "ur-fuzz from 0\nur-fuzz hit 5838cdfa " + input + "\nur-fuzz replay fail\nur-fuzz replay fail\nur-fuzz replay fail\nur-fuzz hit ab " + input + "\nur-fuzz end 40\n"
	if report, err = templateReadFuzz([]byte(crash)); err != nil || !report.reproduced() || report.hits != 2 || string(report.input) != "(" {
		t.Fatalf("%+v: %v", report, err)
	}
	if report, err = templateReadFuzz([]byte(strings.Replace(crash, "replay fail", "replay pass", 1))); err != nil || report.reproduced() {
		t.Fatalf("a crash that came back twice is reproduced: %+v: %v", report, err)
	}
	for name, output := range map[string]string{
		"nothing": "", "no end": strings.Replace(crash, "ur-fuzz end 40\n", "", 1), "two replays": strings.Replace(crash, "ur-fuzz replay fail\n", "", 1),
		"after the end": crash + "ur-fuzz from 1\n", "another word": crash[:len(crash)-14] + "ur-fuzz fine\n", "a negative end": "ur-fuzz end -4\n",
		"an input with a path": strings.Replace(crash, "5838cdfa", "a/b", 1), "no base64": strings.Replace(crash, input, "(", 1),
	} {
		if report, err := templateReadFuzz([]byte(output)); err == nil {
			t.Errorf("%s reads as %+v", name, report)
		}
	}
}

// The released script fuzzes to the end of its budget, replays a crash three times and never leaves the input behind when
// it is flaky. A stub stands for the toolchain.
func TestProgramTemplateFuzzScripts(t *testing.T) {
	checks := map[string]ProgramTemplateCheck{}
	for _, check := range releaseTemplate("properties").Template.Checks {
		if check.Reader == templateFuzzReader {
			checks[check.Tool] = check
		}
	}
	const goStub = `case "$*" in
*-fuzz=*) n=$(cat "$STATE/n" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$STATE/n"
  echo "fuzz: elapsed: 3s, execs: 10 (3/sec), new interesting: 4 (total: 4)"
  if [ "$MODE" = quiet ] || [ $n -gt 2 ]; then echo ok; exit 0; fi
  if [ "$MODE" = broken ]; then echo "no such package"; exit 1; fi
  mkdir -p parse/testdata/fuzz/FuzzParse; echo "crash $n" > "parse/testdata/fuzz/FuzzParse/in$n"; exit 1 ;;
*) r=$(cat "$STATE/r" 2>/dev/null || echo 0); r=$((r + 1)); echo $r > "$STATE/r"
  if [ "$MODE" = flaky ] && [ $r -eq 2 ]; then exit 0; fi
  if [ "$MODE" = fixed ]; then exit 0; fi
  exit 1 ;;
esac`
	const libStub = `for word in "$@"; do case "$word" in
-minimize_crash=1) exit 0 ;;
-artifact_prefix=*) prefix=${word#*=} ;;
esac; done
if [ -z "${prefix:-}" ]; then
  r=$(cat "$STATE/r" 2>/dev/null || echo 0); r=$((r + 1)); echo $r > "$STATE/r"
  if [ "$MODE" = flaky ] && [ $r -eq 2 ]; then exit 0; fi
  if [ "$MODE" = fixed ]; then exit 0; fi
  exit 1
fi
n=$(cat "$STATE/n" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$STATE/n"
echo "#2	INITED cov: 4 ft: 5 corp: 1/1b exec/s: 0 rss: 30Mb"
echo "#9	NEW    cov: 6 ft: 9 corp: 2/2b exec/s: 0 rss: 30Mb"
if [ "$MODE" = quiet ] || [ $n -gt 2 ]; then exit 0; fi
if [ "$MODE" = broken ]; then exit 1; fi
echo "crash $n" > "${prefix}crash-in$n"
exit 77`
	for _, row := range []struct{ tool, program, stub string }{{tool: "go fuzz", program: "go", stub: goStub}, {tool: "Jazzer.js", program: "jazzer", stub: libStub}} {
		for _, mode := range []string{"quiet", "crash", "flaky", "broken", "fixed"} {
			folder, tools, state := t.TempDir(), t.TempDir(), t.TempDir()
			if err := errors.Join(os.MkdirAll(filepath.Join(folder, "parse"), 0o755), os.WriteFile(filepath.Join(tools, row.program), []byte("#!/bin/sh\n"+row.stub+"\n"), 0o755)); err != nil {
				t.Fatal(err)
			}
			input := ""
			if mode == "fixed" {
				input = "in1:" + base64.StdEncoding.EncodeToString([]byte("crash 1\n"))
			}
			step := templateStep(checks[row.tool], templateTarget{pkg: "parse", name: "FuzzParse"}, 60, input)
			command := exec.Command(step.Command[0], step.Command[1:]...)
			command.Dir, command.Env = folder, []string{"PATH=" + tools + ":/usr/bin:/bin", "STATE=" + state, "MODE=" + mode, "TMPDIR=" + state}
			var faults bytes.Buffer
			command.Stderr = &faults
			output, err := command.Output()
			if mode == "broken" {
				if err == nil {
					t.Errorf("%s: a target that doesn't build passes: %s", row.tool, output)
				}
				continue
			}
			report, readErr := templateReadFuzz(output)
			if err != nil || readErr != nil {
				t.Errorf("%s, %s: %v %v\n%s%s", row.tool, mode, err, readErr, output, faults.Bytes())
				continue
			}
			left, _ := filepath.Glob(filepath.Join(folder, "parse/testdata/fuzz/FuzzParse/*"))
			switch mode {
			case "quiet":
				if report.hits != 0 || len(report.replays) != 0 || !report.measured {
					t.Errorf("%s: a quiet target says %+v", row.tool, report)
				}
			case "crash":
				if !report.reproduced() || report.hits != 1 || string(report.input) != "crash 1\n" {
					t.Errorf("%s: a crash says %+v from\n%s", row.tool, report, output)
				}
			case "flaky":
				if report.reproduced() || report.hits != 2 || len(report.replays) != 3 || len(left) != 0 {
					t.Errorf("%s: a flaky crash says %+v and leaves %v", row.tool, report, left)
				}
			case "fixed":
				if report.hits != 0 || slices.Contains(report.replays, false) || len(report.replays) != 3 {
					t.Errorf("%s: a fixed crash replays as %+v", row.tool, report)
				}
			}
		}
	}
}

// A crash that came back three times goes to the agent with its input, and its fix commits that input. A flaky one waits
// for the person with its hits, and a quiet target says how long it ran.
func TestProgramTemplateFuzzRun(t *testing.T) {
	const crash = "go test fuzz v1\nstring(\"(\")\n"
	base := map[string]string{"go.mod": "module acme.example/api\n", "parse/parse.go": "package parse // broken\n",
		"parse/parse_test.go": "package parse\nfunc FuzzParse(f *testing.F) {}\nfunc FuzzHeader(f *testing.F) {}\nfunc FuzzLine(f *testing.F) {}\n"}
	hit := "ur-fuzz hit 5838cdfa " + base64.StdEncoding.EncodeToString([]byte(crash)) + "\n"
	for _, mode := range []string{"fixed", "not committed", "still there"} {
		run, work := newTemplateTestSteps("properties", "Go", base, "rapid", "go fuzz")
		work.check = func(tree map[string]string, check ProgramTemplateCheck) string {
			if check.Whole {
				return templateSuiteOutput("TestParse")
			}
			seconds, input, target := check.Command[4], check.Command[5], check.Command[7]
			fixed := strings.Contains(tree["parse/parse.go"], "fixed")
			switch {
			case input != "" && fixed:
				return strings.Repeat("ur-fuzz replay pass\n", 3) + "ur-fuzz end 0\n"
			case input != "":
				return strings.Repeat("ur-fuzz replay fail\n", 3) + "ur-fuzz end 0\n"
			case target == "FuzzParse":
				return "ur-fuzz from 0\n" + hit + strings.Repeat("ur-fuzz replay fail\n", 3) + "ur-fuzz end 40\n"
			case target == "FuzzHeader":
				return "ur-fuzz from 0\n" + hit + "ur-fuzz replay fail\nur-fuzz replay pass\nur-fuzz replay pass\nur-fuzz end 60\n"
			}
			if seconds != "10" {
				t.Errorf("a target got %s seconds", seconds)
			}
			return "ur-fuzz from 0\nur-fuzz at 3s 8\nur-fuzz end 60\n"
		}
		run.settings.TemplateFuzzTargetTimeout = 10 * time.Second
		work.fix = func(request ProgramTemplateFixRequest) map[string]string {
			tree := maps.Clone(base)
			if mode != "still there" {
				tree["parse/parse.go"] = "package parse // fixed\n"
			}
			if mode != "not committed" {
				tree["parse/testdata/fuzz/FuzzParse/5838cdfa"] = crash
			}
			return tree
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		result, err := run.run(ctx)
		cancel()
		if mode != "fixed" {
			if err == nil || result.tree != nil {
				t.Errorf("%s: accepted %+v", mode, result)
			}
			continue
		}
		if err != nil || result.fixed != 1 || result.left != 0 {
			t.Fatalf("%+v: %v", result, err)
		}
		if failure := work.requests[0].Failure; !strings.Contains(failure, "parse/FuzzParse: crash reproduced 3 of 3, 1 hits, input 5838cdfa: base64 ") || strings.Contains(failure, "FuzzHeader") {
			t.Errorf("the agent read %q", failure)
		}
		var notes []string
		for _, note := range result.notes {
			notes = append(notes, string(note.Kind)+" "+note.Text)
		}
		if got, want := strings.Join(notes, "\n"), "flaky Flaky crash in parse/FuzzHeader: 1 of 3, 1 hits\nquiet parse/FuzzLine: 1 CPU-minutes, coverage flat since minute 0"; got != want {
			t.Errorf("the person reads %q, want %q", got, want)
		}
	}
}

// A sweep and a fixed crash are judged by what the run's own checks and replays said (§41.17, §41.18). Their worker, whose
// enclave has nothing to say of either, isn't asked, so its refusal ends no run that is finished.
func TestProgramTemplateRunnersOwnEvidence(t *testing.T) {
	const crash = "go test fuzz v1\nstring(\"(\")\n"
	hit := "ur-fuzz from 0\nur-fuzz hit 5838cdfa " + base64.StdEncoding.EncodeToString([]byte(crash)) + "\n"
	for _, row := range []struct {
		template, tool string
		// The file that the fix changes.
		file        string
		base, fixed map[string]string
		// The template's own row on the base, its replay of what it found there and on the fixed work.
		found, replay, clean string
	}{
		{template: "dead-code", tool: "deadcode", file: "cart/cart.go",
			base:  map[string]string{"go.mod": "module acme.example/api\n", "cart/cart.go": "package cart\n\n// Deprecated: use total.\nfunc oldTotal() {}\n"},
			fixed: map[string]string{"go.mod": "module acme.example/api\n", "cart/cart.go": "package cart\n"},
			found: `[{"Name":"cart","Path":"acme.example/api/cart","Funcs":[{"Name":"oldTotal","Position":{"File":"cart/cart.go","Line":4,"Col":6},"Generated":false}]}]`, clean: "[]"},
		{template: "properties", tool: "go fuzz", file: "parse/parse.go",
			base:  map[string]string{"go.mod": "module acme.example/api\n", "parse/parse.go": "package parse // broken\n", "parse/parse_test.go": "package parse\nfunc FuzzParse(f *testing.F) {}\n"},
			fixed: map[string]string{"go.mod": "module acme.example/api\n", "parse/parse.go": "package parse // fixed\n", "parse/parse_test.go": "package parse\nfunc FuzzParse(f *testing.F) {}\n", "parse/testdata/fuzz/FuzzParse/5838cdfa": crash},
			found: hit + strings.Repeat("ur-fuzz replay fail\n", 3) + "ur-fuzz end 40\n", replay: strings.Repeat("ur-fuzz replay fail\n", 3) + "ur-fuzz end 0\n", clean: strings.Repeat("ur-fuzz replay pass\n", 3) + "ur-fuzz end 0\n"},
	} {
		run, work := newTemplateTestSteps(row.template, "Go", row.base, row.tool)
		withTemplateTestSuite(run)
		run.settings.TemplateFuzzTargetTimeout = 10 * time.Second
		work.refuses = errors.New("nothing was finished")
		work.check = func(tree map[string]string, check ProgramTemplateCheck) string {
			switch {
			case check.Whole:
				return templateSuiteOutput("TestCart")
			case tree[row.file] == row.fixed[row.file]:
				return row.clean
			case check.Reader != "deadcode" && check.Command[5] != "":
				return row.replay
			}
			return row.found
		}
		work.fix = func(request ProgramTemplateFixRequest) map[string]string { return maps.Clone(row.fixed) }
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		result, err := run.run(ctx)
		cancel()
		if err != nil || result.fixed != 1 || result.left != 0 || result.tree[row.file] != row.fixed[row.file] {
			t.Errorf("%s: %+v: %v", row.template, result, err)
		}
	}
}

// Two languages' targets share the run's hour alike: the first row takes no more than its part, and a target nothing is
// left for says how many had it.
func TestProgramTemplateFuzzSharesTheHour(t *testing.T) {
	base := map[string]string{"go.mod": "module acme.example/api\n", "parse/parse_test.go": "package parse\n", "fuzz/Cargo.toml": "[package]\n"}
	for i := range 6 {
		base["parse/parse_test.go"] += fmt.Sprintf("func FuzzPart%d(f *testing.F) {}\n", i)
		base[fmt.Sprintf("fuzz/fuzz_targets/part%d.rs", i)] = "fuzz_target!(|data: &[u8]| {});\n"
	}
	for _, row := range []struct {
		// How many times its seconds each target's command says it took, how many targets that leaves time for, and what
		// the others' notes end in.
		times, fuzzed int
		left          string
	}{
		{times: 1, fuzzed: 12},
		{times: 3, fuzzed: 4, left: ": not fuzzed; 4 of 12 targets took the run's time"},
	} {
		run, work := newTemplateTestSteps("properties", "Go", base, "go fuzz")
		rust, _ := newTemplateTestSteps("properties", "Rust", base, "cargo-fuzz")
		if len(run.checks) != 1 || len(rust.checks) != 1 {
			t.Fatalf("the release fuzzes with %d and %d rows", len(run.checks), len(rust.checks))
		}
		run.checks = append(run.checks, rust.checks...)
		maps.Copy(run.pins, rust.pins)
		given := map[string]int{}
		work.check = func(tree map[string]string, check ProgramTemplateCheck) string {
			given[check.Command[4]]++
			seconds, err := strconv.Atoi(check.Command[4])
			if err != nil {
				t.Fatal(err)
			}
			return fmt.Sprintf("ur-fuzz from 0\nur-fuzz at 3s 8\nur-fuzz end %d\n", row.times*seconds)
		}
		run.stepped, run.crashes = true, map[int][]templateCrash{}
		for i := range run.checks {
			if _, err := run.fuzz(t.Context(), i); err != nil {
				t.Fatal(err)
			}
		}
		if len(given) != 1 || given["300"] != row.fuzzed {
			t.Errorf("the targets got %v, by seconds", given)
		}
		if len(run.notes) != 12 {
			t.Fatalf("%d targets of 12 have their note", len(run.notes))
		}
		for i, note := range run.notes {
			if i < row.fuzzed && strings.Contains(note.Text, "not fuzzed") || row.fuzzed <= i && !strings.HasSuffix(note.Text, row.left) {
				t.Errorf("target %d: %q", i, note.Text)
			}
		}
	}
}

// A worker whose replays of a crash never end.
type templateTestHungReplays struct {
	*templateTestSteps
	clock *harnessTestClock
	limit time.Duration
}

// Hangs a crash's replay until its limit passes, and answers any other check.
func (self *templateTestHungReplays) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if check.Reader == templateFuzzReader && check.Command[5] != "" {
		self.clock.Advance(self.limit)
		<-ctx.Done()
		return nil, 0, ctx.Err()
	}
	return self.templateTestSteps.CheckTree(ctx, tree, check, pin, env)
}

// The replays of a crash on its fix have the row's own time and three times the target's budget (K-117). Past that the
// crash is flaky: the person reads its hit count, nothing counts as its fix, and the agent isn't asked again.
func TestProgramTemplateFuzzReplaysThatNeverEnd(t *testing.T) {
	base := map[string]string{"go.mod": "module acme.example/api\n", "parse/parse.go": "package parse // broken\n",
		"parse/parse_test.go": "package parse\nfunc FuzzParse(f *testing.F) {}\n"}
	run, work := newTemplateTestSteps("properties", "Go", base, "rapid", "go fuzz")
	run.settings.TemplateFuzzTargetTimeout = 10 * time.Second
	work.check = func(tree map[string]string, check ProgramTemplateCheck) string {
		if check.Whole {
			return templateSuiteOutput("TestParse")
		}
		return "ur-fuzz from 0\nur-fuzz hit 5838cdfa " + base64.StdEncoding.EncodeToString([]byte("go test fuzz v1\nstring(\"(\")\n")) + "\n" +
			strings.Repeat("ur-fuzz replay fail\n", 3) + "ur-fuzz end 40\n"
	}
	work.fix = func(request ProgramTemplateFixRequest) map[string]string {
		tree := maps.Clone(base)
		tree["parse/parse.go"] = "package parse // fixed\n"
		return tree
	}
	limit := 30 * time.Second
	for _, check := range run.checks {
		if check.Reader == templateFuzzReader {
			limit += time.Duration(check.Seconds) * time.Second
		}
	}
	clock := newHarnessTestClock()
	run.clock, run.work = clock, &templateTestHungReplays{templateTestSteps: work, clock: clock, limit: limit}
	ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
	defer cancel()
	result, err := run.run(ctx)
	if err != nil || result.tree != nil || result.fixed != 0 || result.left != 1 || len(result.observations) != 0 || len(work.requests) != 1 {
		t.Fatalf("%+v after %d requests: %v", result, len(work.requests), err)
	}
	if len(result.notes) != 1 || result.notes[0].Kind != ProgramTemplateNoteFlaky ||
		result.notes[0].Text != fmt.Sprintf("Flaky crash in parse/FuzzParse: not replayed on a fix in %s, 1 hits", limit) {
		t.Fatalf("the person reads %+v", result.notes)
	}
}

// With nothing found the agent is asked for properties where a shape has none, and only one that catches a seeded fault
// and discards little counts. A repository with no such place asks no agent.
func TestProgramTemplateProposesProperties(t *testing.T) {
	base := map[string]string{"go.mod": "module acme.example/api\n", "wire/wire.go": "package wire\nfunc EncodeFrame() {}\nfunc DecodeFrame() {}\nfunc ParseHeader() {}\n",
		"wire/sort.go": "package wire\nfunc SortKeys() {}\nfunc SortKeysOld() {}\ntype Heap struct{}\nfunc (self *Heap) Push() {}\nfunc (self *Heap) Pop() {}\n"}
	shapes := func(files map[string]string) string {
		var lines []string
		for _, shape := range templateShapes(files, map[string]bool{"Go": true}, 12) {
			lines = append(lines, shape.String())
		}
		return strings.Join(lines, "\n")
	}
	if got, want := shapes(base), "wire/wire.go: DecodeFrame and EncodeFrame (a round trip)"; !strings.HasPrefix(strings.Replace(got, "EncodeFrame and DecodeFrame", "DecodeFrame and EncodeFrame", 1), want) {
		t.Errorf("the shapes are\n%s", got)
	}
	for _, want := range []string{"SortKeys and SortKeysOld (a comparison", "Push and Pop (the structure's", "ParseHeader (it never crashes"} {
		if !strings.Contains(shapes(base), want) {
			t.Errorf("%q isn't among\n%s", want, shapes(base))
		}
	}
	held := maps.Clone(base)
	held["wire/wire_test.go"] = "package wire\nimport \"pgregory.net/rapid\"\nfunc TestAll(t *testing.T) { EncodeFrame(); DecodeFrame(); ParseHeader(); SortKeys(); SortKeysOld(); Push(); Pop() }\n"
	if got := shapes(held); got != "" {
		t.Errorf("places with a property are asked for again:\n%s", got)
	}
	property := ProgramTemplatePropertyEvidence{Test: "a/TestFrame", Quiet: true, Generated: 100, Discarded: 3, SeededMutantCaught: true}
	missed, discarding, unnamed := property, property, property
	missed.SeededMutantCaught = false
	discarding.Discarded = 10
	unnamed.Test = "a/TestOther"
	for _, row := range []struct {
		name     string
		files    map[string]string
		evidence ProgramTemplatePropertyEvidence
		asked    int
		want     string
	}{
		{name: "added", files: base, evidence: property, asked: 1},
		{name: "a fault it misses", files: base, evidence: missed, asked: 3, want: "invalid property"},
		{name: "ten in a hundred discarded", files: base, evidence: discarding, asked: 3, want: "invalid property"},
		{name: "another test's evidence", files: base, evidence: unnamed, asked: 3, want: "a/TestFrame is no property that counts"},
		{name: "nothing to ask", files: held, asked: 0},
	} {
		run, work := newTemplateTestSteps("properties", "Go", row.files, "rapid")
		work.check = func(tree map[string]string, check ProgramTemplateCheck) string {
			if tree["wire/frame_test.go"] != "" {
				return templateSuiteOutput("TestAll", "TestFrame")
			}
			return templateSuiteOutput("TestAll")
		}
		work.evidence.Properties = []ProgramTemplatePropertyEvidence{row.evidence}
		work.fix = func(request ProgramTemplateFixRequest) map[string]string {
			tree := maps.Clone(row.files)
			tree["wire/frame_test.go"] = "func TestFrame(t *testing.T) {}\n"
			return tree
		}
		result, err := runTemplateTestSteps(t, run)
		if len(work.requests) != row.asked {
			t.Errorf("%s: the agent was asked %d times", row.name, len(work.requests))
		}
		if row.want != "" {
			if err == nil || !strings.Contains(err.Error(), row.want) || result.tree != nil {
				t.Errorf("%s: ended with %v", row.name, err)
			}
			continue
		}
		if err != nil || result.proposed != row.asked || result.fixed != 0 || (result.tree != nil) != (row.asked != 0) {
			t.Errorf("%s: %+v: %v", row.name, result, err)
		}
	}
	// a finding's fix can't call itself quiet
	run, work := newTemplateTestSteps("properties", "Go", base, "rapid")
	work.exits["test2json"] = 1
	work.check = func(tree map[string]string, check ProgramTemplateCheck) string {
		if strings.Contains(tree["wire/wire.go"], "fixed") {
			work.exits["test2json"] = 0
			return templateSuiteOutput("TestFrame")
		}
		work.exits["test2json"] = 1
		return strings.ReplaceAll(templateSuiteOutput("TestFrame"), `"pass"`, `"fail"`)
	}
	work.evidence.Properties = []ProgramTemplatePropertyEvidence{property}
	work.fix = func(request ProgramTemplateFixRequest) map[string]string {
		tree := maps.Clone(base)
		tree["wire/wire.go"] += "// fixed\n"
		return tree
	}
	if result, err := runTemplateTestSteps(t, run); err == nil || !strings.Contains(err.Error(), "missing regression evidence") {
		t.Errorf("a failure is fixed with no input kept: %+v: %v", result, err)
	}
}

// Commits files at a day of the repository's own clock.
func (self *templateTestRepository) commitOn(t *testing.T, day int64, message string, files map[string]string, parent string) string {
	t.Helper()
	who, err := (&EvsGitIdent{Name: []byte("dana"), Email: []byte("dana@example.com"), TimeSeconds: 1_700_000_000 + day*86400, TimeZone: "+0000"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	commit := &EvsGitCommit{TreeOid: self.tree(t, files), Author: who, Committer: who, Message: []byte(message)}
	if parent != "" {
		oid, err := evsGitOidDecodeHex([]byte(parent))
		if err != nil {
			t.Fatal(err)
		}
		commit.ParentOids = []EvsGitOid{oid}
	}
	content, err := commit.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return self.add(evsGitCommitKind, content).String()
}

// The history as a run's checkout answers it.
func (self *templateTestRepository) history() *templateHistory {
	return &templateHistory{settings: DefaultProgramSettings(), read: func(ctx context.Context, oid string) (string, []byte, error) {
		return self.TemplateObject(ctx, ProgramTemplateCheckout{}, oid)
	}}
}

// The walk reads the first-parent line newest first, to its age and its count, each commit's files from the objects their
// ids fix.
func TestProgramTemplateHistory(t *testing.T) {
	repository := newTemplateTestRepository()
	first := repository.commitOn(t, 0, "start\n", map[string]string{"a.go": "one\n"}, "")
	second := repository.commitOn(t, 100, "Merge pull request #7\n", map[string]string{"a.go": "one\n", "b/c.go": "two\n"}, first)
	third := repository.commitOn(t, 190, "drop a\n", map[string]string{"b/c.go": "three\n"}, second)
	read := func(history *templateHistory, base string, age time.Duration) (string, error) {
		var lines []string
		err := history.walk(t.Context(), base, age, func(commit *templateHistoryCommit) (bool, error) {
			line := strings.TrimSpace(commit.message)
			for _, file := range commit.files {
				line += fmt.Sprintf(" %s:%s>%s", file.path, strings.TrimSpace(file.before), strings.TrimSpace(file.after))
			}
			lines = append(lines, line)
			return true, nil
		})
		return strings.Join(lines, "|"), err
	}
	whole := "drop a a.go:one> b/c.go:two>three|Merge pull request #7 b/c.go:>two|start a.go:>one"
	if got, err := read(repository.history(), third, 0); err != nil || got != whole {
		t.Errorf("the line reads %q: %v", got, err)
	}
	if got, err := read(repository.history(), third, 180*24*time.Hour); err != nil || strings.Contains(got, "start") || !strings.Contains(got, "#7") {
		t.Errorf("180 days read %q: %v", got, err)
	}
	short := repository.history()
	short.settings.TemplateHistoryCommitMaxCount = 1
	if got, err := read(short, third, 0); err != nil || strings.Contains(got, "|") {
		t.Errorf("one commit reads %q: %v", got, err)
	}
	if _, err := read(&templateHistory{settings: DefaultProgramSettings()}, third, 0); !errors.Is(err, errTemplateNoHistory) {
		t.Errorf("no objects read as %v", err)
	}
	if _, err := read(repository.history(), "base", 0); !errors.Is(err, errTemplateNoHistory) {
		t.Errorf("a base that is no commit reads as %v", err)
	}
	repository.swap[second] = []byte("tree 0\n")
	if _, err := read(repository.history(), third, 0); !errors.Is(err, ErrEvsGitObjectInvalid) {
		t.Errorf("another object's bytes read as %v", err)
	}
}

// Only what the repository itself says is gone reaches the agent. A linker's name, one in a string and one with no signal
// stay, each with a question for its owner.
func TestProgramTemplateSweepSignals(t *testing.T) {
	const cart = "package cart\n\nfunc legacyCart() {}\n\nfunc unusedTotal() {}\n\n// Deprecated: use total.\nfunc oldTotal() {}\n\n//go:linkname runtimeHook\nfunc runtimeHook() {}\n\nfunc byName() {}\n"
	base := map[string]string{"go.mod": "module acme.example/api\n", "cart/cart.go": cart, "cart/names.go": "package cart\n\nvar names = []string{\"byName\"}\n", "config/flags.json": "{\"new_cart\": true}\n"}
	before := maps.Clone(base)
	before["config/flags.json"] = "{\"new_cart\": true,\n\"legacy_cart\": false\n}\n"
	repository := newTemplateTestRepository()
	commit := repository.commitOn(t, 10, "remove the legacy cart's flag\n", base, repository.commitOn(t, 0, "start\n", before, ""))
	names := []string{"legacyCart", "unusedTotal", "oldTotal", "runtimeHook", "byName"}
	lines := map[string]int{"legacyCart": 3, "unusedTotal": 5, "oldTotal": 8, "runtimeHook": 11, "byName": 13}
	finder := func(tree map[string]string) string {
		var items []string
		for _, name := range names {
			if strings.Contains(tree["cart/cart.go"], "func "+name+"()") {
				items = append(items, fmt.Sprintf(`{"Name":"%s","Position":{"File":"cart/cart.go","Line":%d,"Col":6},"Generated":false}`, name, lines[name]))
			}
		}
		if len(items) == 0 {
			return "[]"
		}
		return `[{"Name":"cart","Path":"acme.example/api/cart","Funcs":[` + strings.Join(items, ",") + `]}]`
	}
	checked := func(tree map[string]string, check ProgramTemplateCheck) string {
		if check.Whole {
			return templateSuiteOutput("TestCart")
		}
		return finder(tree)
	}
	drop := func(text string, names ...string) string {
		for _, name := range names {
			text = strings.Replace(text, "func "+name+"() {}\n", "", 1)
		}
		return text
	}
	for _, row := range []struct {
		name    string
		drops   []string
		objects bool
		asked   int
		want    string
		// The names their owner said may go, in the thread that asked.
		owned []string
	}{
		{name: "both signals", drops: []string{"legacyCart", "oldTotal"}, objects: true, asked: 1},
		{name: "the owner's word too", drops: []string{"legacyCart", "oldTotal", "unusedTotal"}, objects: true, asked: 1, owned: []string{"unusedTotal"}},
		{name: "a word on a linker's name", drops: []string{"legacyCart", "oldTotal", "runtimeHook"}, objects: true, asked: 3, want: "leave in place and ask the owner", owned: []string{"runtimeHook"}},
		{name: "one with no signal too", drops: []string{"legacyCart", "oldTotal", "unusedTotal"}, objects: true, asked: 3, want: "leave in place and ask the owner"},
		{name: "a linker's name too", drops: []string{"legacyCart", "oldTotal", "runtimeHook"}, objects: true, asked: 3, want: "leave in place and ask the owner"},
		{name: "no history", drops: []string{"oldTotal"}, asked: 1},
	} {
		run, work := newTemplateTestSteps("dead-code", "Go", base, "deadcode")
		run.commit = commit
		withTemplateTestSuite(run)
		if row.objects {
			run.objects = repository.history().read
		}
		for _, name := range row.owned {
			item := &templateSweepItem{symbol: name}
			digest := sha256.Sum256([]byte("func " + name + "() {}"))
			run.answers = append(run.answers, templateAnsweredFinding{templateAskedFinding: templateAskedFinding{Rule: "deadcode", File: "cart/cart.go", Line: 1, Digest: digest[:]}, Thread: NewId(), Owner: item.question("deadcode")})
		}
		work.check = checked
		work.fix = func(request ProgramTemplateFixRequest) map[string]string {
			tree := maps.Clone(base)
			tree["cart/cart.go"] = drop(tree["cart/cart.go"], row.drops...)
			return tree
		}
		result, err := runTemplateTestSteps(t, run)
		if len(work.requests) != row.asked {
			t.Fatalf("%s: the agent was asked %d times: %v", row.name, len(work.requests), err)
		}
		failure, said := work.requests[0].Failure, slices.Contains(row.owned, "unusedTotal")
		if strings.Contains(failure, "legacyCart") != row.objects || !strings.Contains(failure, "it is marked deprecated") || strings.Contains(failure, "unusedTotal") != said || strings.Contains(failure, "its owner said so") != said || strings.Contains(failure, "runtimeHook") || strings.Contains(failure, "byName") {
			t.Errorf("%s: the agent read %q", row.name, failure)
		}
		if row.objects && !strings.Contains(failure, "the flag legacy_cart was removed on 2023-11-24 in "+commit[:12]) {
			t.Errorf("%s: the signal isn't named: %q", row.name, failure)
		}
		if row.want != "" {
			if err == nil || !strings.Contains(err.Error(), row.want) || result.tree != nil {
				t.Errorf("%s: ended with %v", row.name, err)
			}
			continue
		}
		if err != nil || result.fixed != len(row.drops) || result.left != len(names)-len(row.drops) {
			t.Fatalf("%s: %+v: %v", row.name, result, err)
		}
		// the pull request names what says each is gone
		for _, delivered := range result.delivered {
			if line := delivered.line(); delivered.Signal == "" || !strings.Contains(line, "; outside signal: `"+delivered.Signal+"`") {
				t.Errorf("%s: a deletion is delivered as %q", row.name, line)
			}
		}
		var owners []string
		for _, note := range result.notes {
			if note.Kind != ProgramTemplateNoteOwner {
				t.Errorf("%s: a note of kind %s", row.name, note.Kind)
			}
			owners = append(owners, note.Place+" "+note.Text)
		}
		text := strings.Join(owners, "\n")
		for _, want := range []string{"cart/cart.go:5 deadcode finds no use of unusedTotal, and nothing outside the code says it is gone. Remove it?",
			"runtimeHook, but a linker directive enters it. Is it still used?", "byName, but its name is in a string at cart/names.go. Is it still used?"} {
			if strings.Contains(text, want) == (said && strings.Contains(want, "unusedTotal")) {
				t.Errorf("%s: %q is asked wrongly:\n%s", row.name, want, text)
			}
		}
		if len(result.observations) != len(row.drops) {
			t.Errorf("%s: %d findings count for the check's health", row.name, len(result.observations))
		}
	}
	// nothing but questions asks no agent at all
	run, work := newTemplateTestSteps("dead-code", "Go", map[string]string{"cart/cart.go": "package cart\n\nfunc unusedTotal() {}\n"}, "deadcode")
	withTemplateTestSuite(run)
	names, lines = []string{"unusedTotal"}, map[string]int{"unusedTotal": 3}
	work.check = checked
	if result, err := runTemplateTestSteps(t, run); err != nil || len(work.requests) != 0 || len(result.notes) != 1 || result.left != 1 {
		t.Errorf("%+v: %v", result, err)
	}
}

// Only a name a line defines is a flag. A commit that takes a file of flags away takes its comments, its keywords and its
// code along, and none of those words speaks for code that happens to have it (§41.18).
func TestProgramTemplateSweepReadsOnlyFlags(t *testing.T) {
	const source = `package flags

// The old checkout, for a cart of one type.
const (
	LegacyCart      = false
	OldRates   Flag = "old_rates"
)

type Flags struct {
	SlowPath bool
}

/* total was
set by hand */
func load(names []string) (total int) {
	for _, name := range names {
		switch name {
		case "a":
			total = 1
		default:
			total += len(names)
		}
	}
	return total
}
`
	for name, row := range map[string]struct{ text, want string }{
		"internal/flags/flags.go":  {text: source, want: "LegacyCart OldRates SlowPath"},
		"src/feature_toggles.ts":   {text: "/** The toggles\n * total: all\n */\nexport const toggles = {\n  legacyCart: false, // one\n  'old-rates': { enabled: true },\n};\nexport const load = () => {\n  total = 1;\n};\nif (legacyCart) {\n  other = 2;\n}\n", want: "legacyCart old-rates"},
		"shop/flags.py":            {text: "\"\"\"The flags.\n\ntotal = all\n\"\"\"\nLEGACY_CART = False\n\nclass Flags(Enum):\n    old_rates = 1\n\n    def load(self):\n        total = 1\n", want: "LEGACY_CART old_rates"},
		"src/flags.rs":             {text: "// The flags\npub const LEGACY_CART: bool = false;\npub struct Flags {\n    pub old_rates: bool,\n}\nfn load() {\n    let total = 1;\n}\n", want: "LEGACY_CART old_rates"},
		"config/flags.kt":          {text: "object Flags {\n    const val LEGACY_CART = false\n    fun load() {\n        val total = 1\n    }\n}\n", want: "LEGACY_CART"},
		"config/flags.json":        {text: "{\"flags\": {\"legacy_cart\": {\"enabled\": false, \"description\": \"The old one\"}, \"old_rates\": true}}\n", want: "legacy_cart old_rates"},
		"config/flags.yaml":        {text: "# The old: flags\nflags:\n  legacy_cart:\n    enabled: false\n    description: for a cart\n  old-rates: true\n", want: "legacy_cart old-rates"},
		"config/flags.toml":        {text: "# total = 1\n[features.legacy_cart]\nenabled = false\n[flags]\nold_rates = true\n", want: "legacy_cart old_rates"},
		"config/flags.properties":  {text: "cart.legacy=false\n", want: "cart.legacy"},
		"docs/features.md":         {text: "The old checkout: gone\n\nconst total = 1\n"},
		"docs/flags/unrelated.txt": {text: "total = 1\n"},
	} {
		if got := strings.Join(templateFlagNames(name, row.text), " "); got != row.want {
			t.Errorf("%s defines %q, not %q", name, got, row.want)
		}
	}
	// the sweep asks about the code, and no agent hears of it
	const cart = "package cart\n\n// The old total, for a cart of one type: const since then.\nfunc unusedTotal() {}\n"
	base := map[string]string{"go.mod": "module acme.example/api\n", "cart/cart.go": cart}
	before := maps.Clone(base)
	before["internal/flags/flags.go"], before["config/flags.json"] = source, "{\"checkout\": true}\n"
	repository := newTemplateTestRepository()
	commit := repository.commitOn(t, 10, "remove the flags\n", base, repository.commitOn(t, 0, "start\n", before, ""))
	sweep := func(text string) (*templateRunResult, *templateTestSteps) {
		tree := maps.Clone(base)
		tree["cart/cart.go"] = text
		run, work := newTemplateTestSteps("dead-code", "Go", tree, "deadcode")
		withTemplateTestSuite(run)
		run.commit, run.objects = commit, repository.history().read
		work.check = func(tree map[string]string, check ProgramTemplateCheck) string {
			if check.Whole {
				return templateSuiteOutput("TestCart")
			}
			if !strings.Contains(tree["cart/cart.go"], "func unusedTotal()") {
				return "[]"
			}
			return `[{"Name":"cart","Path":"acme.example/api/cart","Funcs":[{"Name":"unusedTotal","Position":{"File":"cart/cart.go","Line":4,"Col":6},"Generated":false}]}]`
		}
		work.fix = func(request ProgramTemplateFixRequest) map[string]string {
			fixed := maps.Clone(tree)
			fixed["cart/cart.go"] = "package cart\n"
			return fixed
		}
		result, err := runTemplateTestSteps(t, run)
		if err != nil {
			t.Fatal(err)
		}
		return result, work
	}
	for _, text := range []string{cart, strings.Replace(cart, "The old total", "The checkout's total", 1)} {
		if result, work := sweep(text); len(work.requests) != 0 || result.left != 1 || len(result.notes) != 1 || !strings.Contains(result.notes[0].Text, "nothing outside the code says it is gone. Remove it?") {
			t.Errorf("%q: %d requests and %+v", text, len(work.requests), result)
		} else if asked, ok := result.notes[0].asked(); !ok || (&ProgramTemplateRunResult{Standing: result.standing}).cleared(asked) {
			t.Errorf("%q: what stands is %q", text, result.standing)
		}
	}
	// a comment that says which flag it is, by a name of its own or beside the word
	for _, comment := range []string{"Behind LegacyCart.", "Behind the checkout flag."} {
		if result, work := sweep(strings.Replace(cart, "The old total, for a cart of one type: const since then.", comment, 1)); len(work.requests) != 1 || result.fixed != 1 {
			t.Errorf("%q: %d requests and %+v", comment, len(work.requests), result)
		}
	}
}

// A public name goes only where the language's API check read the work, and that check runs against the base commit's own
// copy of the repository.
func TestProgramTemplatePublicApi(t *testing.T) {
	broken := "--- failure function_missing: pub fn removed or renamed ---\n\nDescription:\nA function cannot be imported.\n        ref: https://example.com\n\nFailed in:\n  function acme::old_total, previously in file /work/.ur-base/src/lib.rs:4\n\n     Summary semver requires new major version\n"
	report, err := templateRunnerReport(templateApiReader, []byte(broken), 1)
	if err != nil || len(report.findings) != 1 || !strings.HasSuffix(report.findings[0], "function_missing, function acme::old_total, previously in file src/lib.rs:4") {
		t.Fatalf("%+v: %v", report, err)
	}
	for exit, output := range map[int]string{0: broken, 1: "error: no such package\n", 101: broken} {
		if report, err := templateRunnerReport(templateApiReader, []byte(output), exit); err == nil {
			t.Errorf("exit %d reads as %+v", exit, report)
		}
	}
	base := map[string]string{"Cargo.toml": "[package]\nname = \"acme\"\n", "src/lib.rs": "/// The old one.\n#[deprecated]\npub fn old_total() {}\n"}
	guard := templateGuard{base: base}
	check := ProgramTemplateCheck{Language: "Rust", Reader: templateApiReader}
	if tree := guard.checked(map[string]string{"src/lib.rs": ""}, check); tree[".ur-base/src/lib.rs"] != base["src/lib.rs"] || tree["src/lib.rs"] != "" {
		t.Errorf("the check compares %v", tree)
	}
	if tree := guard.checked(base, ProgramTemplateCheck{Language: "Rust", Reader: "cargo"}); len(tree) != len(base) {
		t.Errorf("another check reads %v", tree)
	}
	item := &templateSweepItem{symbol: "old_total", file: "src/lib.rs", line: 3}
	templateSweepSignal(item, base, nil, false)
	if !item.public || !item.deprecated || item.open(false) || !item.open(true) {
		t.Errorf("a public deprecated name is %+v", item)
	}
	if question := item.question("Clippy"); !strings.Contains(question, "others can import it. Remove it?") {
		t.Error(question)
	}
	// its owner's word is a signal of its own
	item = &templateSweepItem{symbol: "total", file: "cart.go", line: 3}
	templateSweepSignal(item, map[string]string{"cart.go": "package main\n\nfunc total() {}\n"}, nil, true)
	if !item.owner || !item.open(false) {
		t.Errorf("an owner's word gives %+v", item)
	}
}

// The weekly score is the Harness's own count, held to the one the repository keeps, and a delivered run writes the new.
func TestProgramTemplateScoreRatchet(t *testing.T) {
	mutants := func(killed, survived int) string {
		var items []string
		for i := range killed + survived {
			status := "KILLED"
			if i >= killed {
				status = "LIVED"
			}
			items = append(items, fmt.Sprintf(`{"line":%d,"column":1,"type":"ARITHMETIC_BASE","status":"%s"}`, i+1, status))
		}
		return fmt.Sprintf(`{"files":[{"file_name":"queue.go","mutations":[%s]}],"mutants_total":%d}`, strings.Join(items, ","), len(items))
	}
	proof := ProgramTemplateMutantTest{Test: "a/TestLimit", Built: true, Passes: [5]bool{true, true, true, true, true}, FailedOnMutant: true, Asserts: true}
	for _, row := range []struct {
		name, recorded string
		killed, left   int
		want           string
	}{
		{name: "first", killed: 9, left: 1},
		{name: "better", recorded: "{\n  \"killed\": 8,\n  \"covered\": 10\n}\n", killed: 9, left: 1},
		{name: "worse", recorded: `{"killed":95,"covered":100}`, killed: 9, left: 1, want: "mutation score 9 of 10 covered (90%) is below the recorded 95 of 100 (95%)"},
		{name: "no score", recorded: `{}`, want: "Check broken: .ur/mutation/score.json doesn't hold a score"},
	} {
		base := map[string]string{"go.mod": "module acme.example/api\n", "queue.go": "package queue\n"}
		if row.recorded != "" {
			base[templateScorePath] = row.recorded
		}
		run, work := newTemplateTestSteps("mutation", "Go", base, "Gremlins")
		withTemplateTestSuite(run)
		work.exits["gremlins"] = 10
		work.check = func(tree map[string]string, check ProgramTemplateCheck) string {
			switch {
			case check.Whole && tree["queue_test.go"] != "":
				return templateSuiteOutput("TestQueue", "TestLimit")
			case check.Whole:
				return templateSuiteOutput("TestQueue")
			case tree["queue_test.go"] != "":
				return mutants(row.killed, row.left)
			}
			return mutants(8, 2)
		}
		work.evidence.Mutants = []ProgramTemplateMutantTest{proof}
		work.fix = func(request ProgramTemplateFixRequest) map[string]string {
			tree := maps.Clone(base)
			tree["queue_test.go"] = "package queue\nfunc TestLimit(t *testing.T) {}\n"
			return tree
		}
		result, err := runTemplateTestSteps(t, run)
		if row.want != "" {
			if err == nil || !strings.Contains(err.Error(), row.want) || result.tree != nil || result.written != nil {
				t.Errorf("%s: ended with %v", row.name, err)
			}
			continue
		}
		if err != nil || result.score == nil || result.score.Percent() != 90 {
			t.Fatalf("%s: %+v: %v", row.name, result, err)
		}
		again, err := templateRecordedScore(result.written)
		if err != nil || *again != *result.score {
			t.Errorf("%s: the repository would keep %q", row.name, result.written)
		}
	}
}

// A name that a source file has in a string is somebody's way in, alone or as the end of a path of names. A sentence,
// another name and a file that is no source are none.
func TestProgramTemplateSweepReadsNamesInStrings(t *testing.T) {
	for _, row := range []struct {
		file, text string
		entered    bool
	}{
		{file: "shop/tasks.py", text: `run("close_basket")`, entered: true},
		{file: "shop/tasks.py", text: `run('close_basket')`, entered: true},
		{file: "shop/settings.py", text: `HOOKS = ["shop.cart.close_basket"]`, entered: true},
		{file: "shop/settings.py", text: `HOOKS = ["shop.cart:close_basket"]`, entered: true},
		{file: "web/hooks.ts", text: "const hook = `close_basket`;", entered: true},
		{file: "web/hooks.ts", text: `const hook = "Cart#close_basket";`, entered: true},
		{file: "setup.py", text: `entry_points={"console_scripts": ["close=shop.cart:close_basket"]}`, entered: true},
		{file: "setup.py", text: `entry_points={"console_scripts": ["close-it = shop.cart:close_basket"]}`, entered: true},
		{file: "web/stack.ts", text: `handler: "src/handlers/cart.close_basket",`, entered: true},
		{file: "shop/routes.rb", text: `get "cart/close_basket"`, entered: true},
		{file: "cart/hook.go", text: `var hook = "shop.example/api/cart.(*Cart).close_basket"`, entered: true},
		{file: "shop/tasks.py", text: `run("läden.körbe.close_basket")`, entered: true},
		{file: "shop/tasks.py", text: `log("close_basket is gone")`},
		{file: "shop/tasks.py", text: `run("shop.cart.close_baskets")`},
		{file: "shop/tasks.py", text: `run("reclose_basket")`},
		{file: "shop/tasks.py", text: `run("shop.reclose_basket")`},
		{file: "shop/tasks.py", text: `run("éclose_basket")`},
		{file: "shop/tasks.py", text: `log("cart: close_basket")`},
		{file: "shop/tasks.py", text: `run("shop/close_basket.html")`},
		{file: "NOTES.md", text: "It was `close_basket`."},
	} {
		files := map[string]string{"shop/cart.py": "def close_basket():\n    pass\n", row.file: row.text + "\n"}
		item := &templateSweepItem{symbol: "close_basket", file: "shop/cart.py", line: 1}
		entry, want := templateEntry(item, templateDeclarationOf(item, files), files), ""
		if row.entered {
			want = "its name is in a string at " + row.file
		}
		if entry != want {
			t.Errorf("%s in %s: %q, want %q", row.text, row.file, entry, want)
		}
	}
}

// A linker directive enters a name wherever it stands and however it is written: alone, before another's name, or from
// another package.
func TestProgramTemplateSweepReadsEveryLinkerDirective(t *testing.T) {
	for text, linked := range map[string]bool{
		"//go:linkname runtimeHook\n":                                    true,
		"//go:linkname runtimeHook runtime.hook\n":                       true,
		"//go:linkname\tlocalHook acme.example/api/cart.runtimeHook\n":   true,
		"//go:linkname runtimeHooks\n":                                   false,
		"// see //go:linkname runtimeHook for the form of a directive\n": false,
	} {
		files := map[string]string{"cart/cart.go": "package cart\n\nfunc runtimeHook() {}\n", "cart/link.go": "package cart\n\n" + text}
		item := &templateSweepItem{symbol: "runtimeHook", file: "cart/cart.go", line: 3}
		if entry := templateEntry(item, templateDeclarationOf(item, files), files); (entry != "") != linked {
			t.Errorf("%q: %q", text, entry)
		}
	}
}
