//go:build !ios_extension && !sidecar_http && !js

// The CI gate's step in a shell, over a repository with a base and a change (§41.15). The suite is a stand-in that
// prints what the change's own file says, in the form go test -json has. Not in a browser's build, which starts no program.
package sidecar

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A repository whose origin/main is base and whose checkout holds change.
type templateTestGate struct {
	folder string
	home   string
}

// That repository, committed under names of its own.
func newTemplateTestGate(t *testing.T, base, change map[string]string) *templateTestGate {
	t.Helper()
	self := &templateTestGate{folder: t.TempDir(), home: t.TempDir()}
	self.git(t, "init", "-q", "-b", "main")
	self.write(t, base)
	self.git(t, "add", "-A")
	self.git(t, "commit", "-q", "-m", "base")
	self.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
	self.write(t, change)
	self.git(t, "add", "-A")
	self.git(t, "commit", "-q", "--allow-empty", "-m", "change")
	return self
}

// An environment with a home of its own, that reads no settings of this computer's.
func (self *templateTestGate) env() []string {
	return []string{"HOME=" + self.home, "PATH=" + self.home + "/bin:/usr/bin:/bin", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=dana", "GIT_AUTHOR_EMAIL=dana@example.com", "GIT_COMMITTER_NAME=dana", "GIT_COMMITTER_EMAIL=dana@example.com"}
}

// Runs git in the checkout, which must succeed.
func (self *templateTestGate) git(t *testing.T, args ...string) {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir, command.Env = self.folder, self.env()
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, output)
	}
}

// Writes files into the checkout.
func (self *templateTestGate) write(t *testing.T, files map[string]string) {
	t.Helper()
	for name, text := range files {
		file := filepath.Join(self.folder, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Runs the gate's step for one check with a tool of the name given.
func (self *templateTestGate) run(t *testing.T, check ProgramTemplateCheck, tool, script string, env ...string) (string, bool) {
	t.Helper()
	bin := filepath.Join(self.home, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	job := testTemplateWorkflowJobs(t, templateWorkflow(&ProgramTemplatePreview{Template: "ci-gate", Checks: []ProgramTemplateCheck{check}}))["checks"]
	step := filepath.Join(self.home, "step.sh")
	if err := os.WriteFile(step, []byte(job.Steps[len(job.Steps)-1].Run), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", step)
	command.Dir, command.Env = self.folder, append(self.env(), env...)
	output, err := command.CombinedOutput()
	return string(output), err == nil
}

// go test -json as the checkout's results.txt says it, "state test" a line. A run of named packages is one of the
// five: it notes itself, and fails where flaky.txt says so.
const templateTestGoTool = `case "$*" in
*-json*)
  bad=0
  while read -r state test; do
    echo "{\"Time\":\"2026-12-14T06:00:00Z\",\"Action\":\"$state\",\"Package\":\"acme/store\",\"Test\":\"$test\"}"
    [ "$state" = fail ] && bad=1
  done < results.txt
  [ "$bad" = 1 ] && echo '{"Action":"fail","Package":"acme/store"}'
  [ -f broken.txt ] && echo '{"Action":"fail","Package":"acme/broken"}' && bad=1
  exit "$bad" ;;
*)
  echo "again: $*" >> "$HOME/again.txt"
  [ -f flaky.txt ] && [ "$(wc -l < "$HOME/again.txt")" -ge 3 ] && exit 1
  exit 0 ;;
esac`

// The check the gate makes of a Go repository's own tests.
func templateTestGoCheck() ProgramTemplateCheck {
	return ProgramTemplateCheck{Tool: "Go", Reader: "test2json", Command: []string{"go", "test", "-json", "-shuffle=on", "-count=1", "./..."}, Whole: true, Holds: true}
}

// The gate holds a pull request that loses or skips a test the base passed, unless the base's list approves it with a
// reason. An approval the pull request brings itself counts for nothing.
func TestTemplateGateHoldsLostAndSkippedTests(t *testing.T) {
	skipRunnerStepOnWindows(t)
	base := map[string]string{"results.txt": "pass TestAdd\npass TestDrop\npass TestQuiet\nskip TestOld\n"}
	change := map[string]string{"results.txt": "pass TestAdd\nskip TestQuiet\nskip TestOld\n"}
	output, passed := newTemplateTestGate(t, base, change).run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main")
	for _, want := range []string{"::error title=ur-gate::1 test lost, 1 more skipped\n", "::error title=ur-gate::lost: acme/store.TestDrop\n", "::error title=ur-gate::skipped: acme/store.TestQuiet\n"} {
		if passed || !strings.Contains(output, want) || strings.Contains(output, "TestOld") {
			t.Fatalf("passed %v without %q in %s", passed, want, output)
		}
	}
	// the person approved both, each with its reason, before this pull request ran
	base[templateApprovedPath] = `[
  {"test": "acme/store.TestDrop", "change": "lost", "reason": "the store no longer drops"},
  {"test": "acme/store.TestQuiet", "change": "skipped", "reason": "waits for a fixture"}
]
`
	if output, passed := newTemplateTestGate(t, base, change).run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main"); !passed {
		t.Fatalf("with the approval: %s", output)
	}
	// one with no reason approves nothing, and neither does one that the pull request brings itself
	base[templateApprovedPath] = "[\n" + `  {"test": "acme/store.TestDrop", "change": "lost", "reason": ""}` + "\n]\n"
	change[templateApprovedPath] = "[\n" + `  {"test": "acme/store.TestDrop", "change": "lost", "reason": "mine"},` + "\n" + `  {"test": "acme/store.TestQuiet", "change": "skipped", "reason": "mine"}` + "\n]\n"
	output, passed = newTemplateTestGate(t, base, change).run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main", "UR_TITLE=Tidy the store")
	if passed || !strings.Contains(output, "1 test lost, 1 more skipped") || !strings.Contains(output, `Only a pull request titled "Changes checks:" adds to`) {
		t.Fatalf("its own approval: passed %v with %s", passed, output)
	}
	if output, passed := newTemplateTestGate(t, map[string]string{"results.txt": "pass TestAdd\n"}, map[string]string{templateApprovedPath: change[templateApprovedPath]}).run(t,
		templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main", "UR_TITLE=Changes checks: approve a lost test"); !passed {
		t.Fatalf("a pull request that changes checks and says so: %s", output)
	}
}

// A package that doesn't build on the base has no tests there. The change that repairs it loses none and may skip what it
// always skipped, and one that breaks a package fails as ever (§41.15).
func TestTemplateGateTakesTheRepairOfABrokenBase(t *testing.T) {
	const warned = "::warning title=ur-gate::acme/broken does not run on the branch this goes to, so its lost and skipped tests were not compared\n"
	tool := `if [ ! -f broken.txt ] && [ -f repaired.txt ]; then
  while read -r state test; do echo "{\"Action\":\"$state\",\"Package\":\"acme/broken\",\"Test\":\"$test\"}"; done < repaired.txt
fi
` + templateTestGoTool
	base := map[string]string{"results.txt": "pass TestAdd\npass TestDrop\n", "broken.txt": "x", "repaired.txt": "pass TestLoad\nskip TestSlow\n"}
	run := func(base, change map[string]string, removed ...string) (string, bool) {
		gate := newTemplateTestGate(t, base, change)
		if len(removed) != 0 {
			gate.git(t, append([]string{"rm", "-q"}, removed...)...)
			gate.git(t, "commit", "-q", "-m", "repair")
		}
		return gate.run(t, templateTestGoCheck(), "go", tool, "GITHUB_BASE_REF=main")
	}
	if output, passed := run(base, nil, "broken.txt"); !passed || !strings.Contains(output, warned) || strings.Contains(output, "lost: ") || strings.Contains(output, "skipped: ") {
		t.Fatalf("the repair: passed %v with %s", passed, output)
	}
	// a package that ran there is held as ever beside it
	output, passed := run(base, map[string]string{"results.txt": "pass TestAdd\n"}, "broken.txt")
	if passed || !strings.Contains(output, "1 test lost, 0 more skipped") || !strings.Contains(output, "lost: acme/store.TestDrop\n") {
		t.Fatalf("a repair that loses a test: passed %v with %s", passed, output)
	}
	if output, passed := run(map[string]string{"results.txt": "pass TestAdd\n"}, map[string]string{"broken.txt": "x"}); passed || !strings.Contains(output, "failed: acme/broken") {
		t.Fatalf("a change that breaks a package: passed %v with %s", passed, output)
	}
}

// The same for a module pytest can't import and a class JUnit can't make, which their reports hold as a test case.
func TestTemplateGateTakesTheRepairOfABrokenModule(t *testing.T) {
	report := func(cases ...string) string {
		return `<?xml version="1.0"?><testsuites><testsuite name="suite">` + strings.Join(cases, "") + "</testsuite></testsuites>\n"
	}
	tool := `case "$*" in
*randomly*) exit 0 ;;
esac
cp report.xml tests.xml
grep -qE '<(failure|error)' tests.xml && exit 1
exit 0`
	check := ProgramTemplateCheck{Tool: "pytest", Reader: "junit", Command: []string{"uv", "run", "--locked", "pytest", "--junitxml=tests.xml"}, Whole: true, Holds: true}
	for name, c := range map[string]struct{ broken, repaired, id string }{
		"pytest": {
			broken: `<testcase classname="" name="tests.test_store" time="0.000"><error message="collection failure">ImportError</error></testcase>`,
			repaired: `<testcase classname="tests.test_store" name="test_add" time="0.1" />` +
				`<testcase classname="tests.test_store" name="test_slow" time="0.1"><skipped type="pytest.skip" message="later">later</skipped></testcase>`,
			id: "tests.test_store",
		},
		"JUnit": {
			broken:   `<testcase name="initializationError" classname="acme.StoreTest" time="0.0"><failure message="no fixture">none</failure></testcase>`,
			repaired: `<testcase name="adds()" classname="acme.StoreTest" time="0.1"/>`,
			id:       "acme.StoreTest",
		},
	} {
		base, repair := map[string]string{"report.xml": report(c.broken), ".gitignore": "tests.xml\n"}, map[string]string{"report.xml": report(c.repaired)}
		output, passed := newTemplateTestGate(t, base, repair).run(t, check, "uv", tool, "GITHUB_BASE_REF=main")
		if !passed || !strings.Contains(output, "::warning title=ur-gate::"+c.id+" does not run on the branch this goes to") {
			t.Errorf("%s repaired: passed %v with %s", name, passed, output)
		}
		output, passed = newTemplateTestGate(t, map[string]string{"report.xml": report(c.repaired), ".gitignore": "tests.xml\n"}, map[string]string{"report.xml": report(c.broken)}).run(t, check, "uv", tool, "GITHUB_BASE_REF=main")
		if passed || !strings.Contains(output, "failed: "+c.id+"\n") {
			t.Errorf("%s broken: passed %v with %s", name, passed, output)
		}
	}
}

// A base whose whole suite can't start tells no test, and the gate says that it compared nothing (§41.15).
func TestTemplateGateSaysWhatItCouldNotCompare(t *testing.T) {
	const warned = "::warning title=ur-gate::go test -json -shuffle=on -count=1 ./... ended with 1 on the branch this goes to and told no test, so lost and skipped tests were not compared\n"
	tool := `if [ "$(cat go.txt)" = 1.28 ]; then echo "go: go.mod requires go >= 1.28" >&2; exit 1; fi
` + templateTestGoTool
	base := map[string]string{"go.txt": "1.28\n", "results.txt": "pass TestAdd\npass TestTotal\nskip TestSlow\n"}
	change := map[string]string{"go.txt": "1.27\n", "results.txt": "pass TestAdd\nskip TestSlow\n"}
	if output, passed := newTemplateTestGate(t, base, change).run(t, templateTestGoCheck(), "go", tool, "GITHUB_BASE_REF=main"); !passed || !strings.Contains(output, warned) {
		t.Fatalf("a base that can't start: passed %v with %s", passed, output)
	}
	// a red base told its tests, and is held to them without a word
	base["go.txt"], base["results.txt"] = "1.27\n", "fail TestAdd\npass TestTotal\nskip TestSlow\n"
	if output, passed := newTemplateTestGate(t, base, change).run(t, templateTestGoCheck(), "go", tool, "GITHUB_BASE_REF=main"); passed || strings.Contains(output, "::warning") || !strings.Contains(output, "lost: acme/store.TestTotal") {
		t.Fatalf("a red base: passed %v with %s", passed, output)
	}
}

// A base whose suite passes without a test is no broken one: what a change skips there counts against it, with no word on
// tests that could not be compared.
func TestTemplateGateHoldsTheFirstTestsOfARepository(t *testing.T) {
	base, change := map[string]string{"results.txt": ""}, map[string]string{"results.txt": "pass TestAdd\nskip TestSlow\n"}
	output, passed := newTemplateTestGate(t, base, change).run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main")
	if passed || strings.Contains(output, "::warning") || !strings.Contains(output, "skipped: acme/store.TestSlow\n") {
		t.Fatalf("a base without a test: passed %v with %s", passed, output)
	}
}

// A report the base has committed is not its suite's word: one whose suite can't start tells no test, whatever the report
// says of tests that are gone since.
func TestTemplateGateReadsNoReportTheBaseCommitted(t *testing.T) {
	report := func(name string) string {
		return `<?xml version="1.0"?><testsuites><testsuite name="pytest"><testcase classname="tests.test_store" name="` + name + `" time="0.1"/></testsuite></testsuites>` + "\n"
	}
	check := ProgramTemplateCheck{Tool: "pytest", Reader: "junit", Command: []string{"uv", "run", "--locked", "pytest", "--junitxml=tests.xml"}, Whole: true, Holds: true}
	tool := `case "$*" in
*randomly*) exit 0 ;;
esac
if [ "$(cat python.txt)" = 3.15 ]; then echo "no interpreter for 3.15" >&2; exit 2; fi
cp report.xml tests.xml`
	base := map[string]string{"python.txt": "3.15\n", "tests.xml": report("test_gone"), "report.xml": report("test_add")}
	output, passed := newTemplateTestGate(t, base, map[string]string{"python.txt": "3.14\n"}).run(t, check, "uv", tool, "GITHUB_BASE_REF=main")
	if !passed || strings.Contains(output, "test_gone") || !strings.Contains(output, "::warning title=ur-gate::uv run --locked pytest --junitxml=tests.xml ended with 2 on the branch this goes to and told no test") {
		t.Fatalf("a base that can't start, with a report of its own: passed %v with %s", passed, output)
	}
}

// vitest --reporter=json as the checkout's report.json says it, each @ the checkout's own path. It runs under the packages
// of its own lockfile alone, where it has one.
const templateTestVitestTool = `case "$*" in
*--sequence.shuffle*) exit 0 ;;
esac
if [ -f package-lock.json ] && ! cmp -s node_modules/lock package-lock.json; then echo "packages of another lockfile" >&2; exit 1; fi
sed "s|@|$(pwd -P)|" report.json
! grep -q '"failed"' report.json`

// The check the gate makes of a JavaScript repository's own tests, and its report of files, each its name, its state and
// its tests by their names and states.
func templateTestVitest(files ...[]string) (ProgramTemplateCheck, string) {
	var rows []string
	for _, file := range files {
		var tests []string
		for i := 2; i < len(file); i += 2 {
			tests = append(tests, `{"fullName":"`+file[i]+`","status":"`+file[i+1]+`"}`)
		}
		rows = append(rows, `{"name":"@/`+file[0]+`","status":"`+file[1]+`","message":"","assertionResults":[`+strings.Join(tests, ",")+`]}`)
	}
	check := ProgramTemplateCheck{Tool: "Vitest", Reader: "vitest", Language: "TypeScript and JavaScript", Command: []string{"vitest", "run", "--reporter=json"}, Whole: true, Holds: true}
	return check, "{\"testResults\":[\n" + strings.Join(rows, ",\n") + "\n]}\n"
}

// Puts this computer's Node.js, and an npm that lays the packages of the lockfile where it runs and notes itself, among
// the gate's programs, or skips the test where there is none.
func (self *templateTestGate) node(t *testing.T) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skipf("a runner's node: %v", err)
	}
	bin := filepath.Join(self.home, "bin")
	npm := "#!/bin/sh\n[ \"$1\" = ci ] || exit 64\nmkdir node_modules && cp package-lock.json node_modules/lock && echo \"$PWD\" >> \"$HOME/npm.txt\"\n"
	if err := errors.Join(os.MkdirAll(bin, 0o755), os.Symlink(node, filepath.Join(bin, "node")), os.WriteFile(filepath.Join(bin, "npm"), []byte(npm), 0o755)); err != nil {
		t.Fatal(err)
	}
}

// A test file that Vitest can't load holds no test, and its report names the file alone. The change that repairs it may
// skip what it always skipped, and one that breaks a file fails as ever (§41.15).
func TestTemplateGateTakesTheRepairOfABrokenVitestFile(t *testing.T) {
	total := []string{"src/total.test.ts", "passed", "adds", "passed"}
	check, broken := templateTestVitest([]string{"src/cart.test.ts", "failed"}, total)
	_, repaired := templateTestVitest([]string{"src/cart.test.ts", "passed", "cart adds", "passed", "cart is slow", "skipped"}, total)
	run := func(base, change string) (string, bool) {
		gate := newTemplateTestGate(t, map[string]string{"report.json": base}, map[string]string{"report.json": change})
		gate.node(t)
		return gate.run(t, check, "vitest", templateTestVitestTool, "GITHUB_BASE_REF=main")
	}
	if output, passed := run(broken, repaired); !passed || !strings.Contains(output, "::warning title=ur-gate::src/cart.test.ts does not run on the branch this goes to") || strings.Contains(output, "skipped: ") {
		t.Fatalf("the repair: passed %v with %s", passed, output)
	}
	if output, passed := run(repaired, broken); passed || !strings.Contains(output, "failed: src/cart.test.ts\n") {
		t.Fatalf("a change that breaks a file: passed %v with %s", passed, output)
	}
}

// The base's copy runs under the packages its own lockfile names, so a change of the lockfile that loses a test answers
// for it. Where the lockfile stays, the base has the checkout's packages, and nothing is installed again.
func TestTemplateGateRunsTheBaseUnderItsOwnPackages(t *testing.T) {
	check, before := templateTestVitest([]string{"src/cart.test.ts", "passed", "cart adds", "passed", "cart drops", "passed"})
	_, after := templateTestVitest([]string{"src/cart.test.ts", "passed", "cart adds", "passed"})
	for lock, installs := range map[string]int{"vitest 4\n": 2, "vitest 3\n": 1} {
		gate := newTemplateTestGate(t, map[string]string{"package-lock.json": "vitest 3\n", ".gitignore": "node_modules\n", "report.json": before},
			map[string]string{"package-lock.json": lock, "report.json": after})
		gate.node(t)
		output, passed := gate.run(t, check, "vitest", templateTestVitestTool, "GITHUB_BASE_REF=main")
		if passed || strings.Contains(output, "::warning") || !strings.Contains(output, "lost: src/cart.test.ts cart drops\n") {
			t.Errorf("with %q after \"vitest 3\": passed %v with %s", lock, passed, output)
		}
		if installed, err := os.ReadFile(filepath.Join(gate.home, "npm.txt")); err != nil || strings.Count(string(installed), "\n") != installs {
			t.Errorf("with %q after \"vitest 3\" the packages were installed in %q, not %d times: %v", lock, installed, installs, err)
		}
	}
}

// The base's copy runs under the tools its own lockfile names, so a change that moves them still answers for its tests.
func TestTemplateGateRunsTheBaseUnderItsOwnTools(t *testing.T) {
	base := map[string]string{"mise.lock": "go 1.28\n", "go.txt": "1.28\n", "results.txt": "pass TestAdd\npass TestTotal\n"}
	change := map[string]string{"mise.lock": "go 1.27\n", "go.txt": "1.27\n", "results.txt": "pass TestAdd\n"}
	gate := newTemplateTestGate(t, base, change)
	for _, version := range []string{"1.27", "1.28"} {
		file := filepath.Join(gate.home, "tools", version, "go")
		tool := `#!/bin/sh
if [ "$(cat go.txt)" != ` + version + ` ]; then echo "go: go.mod requires another go" >&2; exit 1; fi
` + templateTestGoTool + "\n"
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(tool), 0o755)); err != nil {
			t.Fatal(err)
		}
	}
	mise := `case "$*" in
"install --locked") ;;
bin-paths) echo "$HOME/tools/$(sed 's/go //' mise.lock)" ;;
*) exit 64 ;;
esac`
	output, passed := gate.run(t, templateTestGoCheck(), "mise", mise, "GITHUB_BASE_REF=main")
	if passed || strings.Contains(output, "::warning") || !strings.Contains(output, "lost: acme/store.TestTotal\n") {
		t.Fatalf("a change of the toolchain that loses a test: passed %v with %s", passed, output)
	}
}

// A quarantined test's failure is a notice until its day passes, and hides no other failure.
func TestTemplateGateReadsTheQuarantine(t *testing.T) {
	skipRunnerStepOnWindows(t)
	row := func(expires string) string {
		return "[\n" + `  {"test": "acme/store.TestTimer", "owner": "dana", "reason": "waits on a timer", "expires": "` + expires + `"}` + "\n]\n"
	}
	run := func(files map[string]string) (string, bool) {
		return newTemplateTestGate(t, files, nil).run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main")
	}
	red := "pass TestAdd\nfail TestTimer\n"
	if output, passed := run(map[string]string{"results.txt": red}); passed || !strings.Contains(output, "failed: acme/store.TestTimer") {
		t.Fatalf("a red test: passed %v with %s", passed, output)
	}
	if output, passed := run(map[string]string{"results.txt": red, templateQuarantinePath: row("2999-01-01")}); !passed || !strings.Contains(output, "::notice title=ur-gate::quarantined: acme/store.TestTimer") {
		t.Fatalf("a quarantined test: passed %v with %s", passed, output)
	}
	if output, passed := run(map[string]string{"results.txt": red, templateQuarantinePath: row("2020-01-01")}); passed {
		t.Fatalf("a quarantine past its day: %s", output)
	}
	// it hides no other failure, a package that doesn't build among them
	if output, passed := run(map[string]string{"results.txt": red, "broken.txt": "x", templateQuarantinePath: row("2999-01-01")}); passed || !strings.Contains(output, "failed: acme/broken") {
		t.Fatalf("a broken package beside it: passed %v with %s", passed, output)
	}
	if output, passed := run(map[string]string{"results.txt": ""}); passed || !strings.Contains(output, "no test was collected") {
		t.Fatalf("an empty suite: passed %v with %s", passed, output)
	}
}

// The packages of a pull request's new tests run five times over, so a flaky one is held. A push has no change to hold.
func TestTemplateGateRunsNewTestsFiveTimes(t *testing.T) {
	base := map[string]string{"results.txt": "pass TestAdd\n", "store/store_test.go": "package store\n", "api/api_test.go": "package api\n"}
	change := map[string]string{"results.txt": "pass TestAdd\npass TestNew\n", "store/store_test.go": "package store // changed\n"}
	gate := newTemplateTestGate(t, base, change)
	output, passed := gate.run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main")
	again, err := os.ReadFile(filepath.Join(gate.home, "again.txt"))
	if !passed || err != nil || string(again) != strings.Repeat("again: test -count=1 -shuffle=on ./store\n", 5) {
		t.Fatalf("passed %v, again %q, %v: %s", passed, again, err, output)
	}
	change["flaky.txt"] = "x"
	if output, passed := newTemplateTestGate(t, base, change).run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main"); passed || !strings.Contains(output, "failed run 3 of 5") {
		t.Fatalf("a flaky new test: passed %v with %s", passed, output)
	}
	// a push has no change to hold
	if output, passed := gate.run(t, templateTestGoCheck(), "go", templateTestGoTool); !passed {
		t.Fatalf("a push: %s", output)
	}
}

// The gate reads a JUnit report as it reads a tool's own, and holds an action named by its tag and not its commit, its
// own install's pull request apart.
func TestTemplateGateReadsJunitAndPinsActions(t *testing.T) {
	const pin = "11bd71901bbe5b1630ceea73d27597364c9af683"
	tool := `case "$*" in
*randomly*) exit 0 ;;
esac
cp report.xml tests.xml
grep -q '<failure' tests.xml && exit 1
exit 0`
	check := ProgramTemplateCheck{Tool: "pytest", Reader: "junit", Command: []string{"uv", "run", "--locked", "pytest", "--junitxml=tests.xml"}, Whole: true, Holds: true}
	report := func(cases ...string) string {
		return `<?xml version="1.0"?><testsuites><testsuite name="pytest">` + strings.Join(cases, "") + "</testsuite></testsuites>\n"
	}
	add, load := `<testcase classname="tests.test_store" name="test_add" time="0.1" />`, `<testcase classname="tests.test_store" name="test_load[a]" time="0.1"></testcase>`
	base := map[string]string{"report.xml": report(add, load), ".gitignore": "tests.xml\n"}
	skipped := `<testcase classname="tests.test_store" name="test_load[a]" time="0.1"><skipped type="pytest.skip" message="later">` + "\nlater</skipped></testcase>"
	output, passed := newTemplateTestGate(t, base, map[string]string{"report.xml": report(add, skipped)}).run(t, check, "uv", tool, "GITHUB_BASE_REF=main")
	if passed || !strings.Contains(output, "0 tests lost, 1 more skipped") || !strings.Contains(output, "skipped: tests.test_store.test_load[a]") {
		t.Fatalf("a skipped test: passed %v with %s", passed, output)
	}
	workflow := func(ref string) map[string]string {
		return map[string]string{".github/workflows/deploy.yml": "jobs:\n  deploy:\n    steps:\n      - uses: actions/checkout@" + ref + "\n      - uses: ./local\n"}
	}
	if output, passed := newTemplateTestGate(t, base, workflow("v5")).run(t, check, "uv", tool, "GITHUB_BASE_REF=main"); passed || !strings.Contains(output, "pin actions/checkout@v5 by its commit") {
		t.Fatalf("an action by its tag: passed %v with %s", passed, output)
	}
	if output, passed := newTemplateTestGate(t, base, workflow(pin+" # v5")).run(t, check, "uv", tool, "GITHUB_BASE_REF=main"); !passed || !strings.Contains(output, "mise.lock pins no actionlint") {
		t.Fatalf("an action by its commit: passed %v with %s", passed, output)
	}
	// the install's own pull request brings the gate's workflow itself
	own := map[string]string{".github/workflows/ur-ci-gate.yml": templateWorkflow(&ProgramTemplatePreview{Template: "ci-gate", Checks: []ProgramTemplateCheck{check}})}
	if output, passed := newTemplateTestGate(t, base, own).run(t, check, "uv", tool, "GITHUB_BASE_REF=main"); !passed || strings.Contains(output, "by its commit") {
		t.Fatalf("the gate's own workflow: passed %v with %s", passed, output)
	}
	if output, passed := newTemplateTestGate(t, base, map[string]string{".github/workflows/a.yml": "jobs: {a: {steps: [{uses: actions/checkout@v5}]}}\n"}).run(t, check, "uv", tool, "GITHUB_BASE_REF=main"); passed || !strings.Contains(output, "pin actions/checkout@v5") {
		t.Fatalf("an action by its tag on a line of its job's: passed %v with %s", passed, output)
	}
	// every way YAML has of writing the key
	for name, c := range map[string]struct{ step, want string }{
		"quoted":         {step: `"uses": actions/checkout@v5`, want: "pin actions/checkout@v5 by"},
		"spaced":         {step: "uses : actions/checkout@v5", want: "pin actions/checkout@v5 by"},
		"second":         {step: "{uses: actions/checkout@" + pin + "}, {uses: actions/cache@v4}", want: "pin actions/cache@v4 by"},
		"on a next line": {step: "uses: >-\n          actions/checkout@v5", want: "pin >- by"},
		"both by commit": {step: "{'uses': actions/checkout@" + pin + "}, {uses: 'actions/cache@" + pin + "'}"},
	} {
		text := "jobs:\n  deploy:\n    steps:\n      - " + c.step + "\n"
		if strings.HasPrefix(c.step, "{") {
			text = "jobs: {deploy: {steps: [" + c.step + "]}}\n"
		}
		output, passed := newTemplateTestGate(t, base, map[string]string{".github/workflows/deploy.yml": text}).run(t, check, "uv", tool, "GITHUB_BASE_REF=main")
		if passed != (c.want == "") || !strings.Contains(output, c.want) {
			t.Errorf("%s: passed %v with %s", name, passed, output)
		}
	}
}

// The gate's own job reads the list the Harness wrote.
func TestTemplateQuarantineReadsInTheGatesJob(t *testing.T) {
	skipRunnerStepOnWindows(t)
	list := &templateChangesList{files: map[string]string{templateQuarantinePath: "[]\n"}, room: 20}
	list.quarantine([]templateFlakyTest{{tool: "Go", id: "acme/store.TestTimer"}, {tool: "Go", id: "acme/store.TestClock"}}, "dana", time.Now(), 14*24*time.Hour)
	gate := newTemplateTestGate(t, map[string]string{"results.txt": "pass TestAdd\nfail TestTimer\nfail TestClock\n", templateQuarantinePath: list.files[templateQuarantinePath]}, nil)
	output, passed := gate.run(t, templateTestGoCheck(), "go", templateTestGoTool, "GITHUB_BASE_REF=main")
	if !passed || strings.Count(output, "::notice title=ur-gate::quarantined: ") != 2 {
		t.Fatalf("passed %v with %s", passed, output)
	}
}
