//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http && !js && !sdk_mobile_bind

// The first pass's gate over a real repository: the enclave stand-in runs the
// product's own git commands and Python's own test runner, so what an edited
// test, a reverted hunk or a refactored line does is what they really do.
package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testGateTest = "python3 -m unittest"
	testGateCode = `def login(name):
    return 500


def logout(name):
    return 200
`
	// The code with its login fixed
	testGateFixed = `def login(name):
    return 200


def logout(name):
    return 200
`
	testGateTests = `import unittest

from login import login, logout


class TestLogin(unittest.TestCase):
    def test_answer(self):
        self.assertEqual(login("dana"), 200)


class TestLogout(unittest.TestCase):
    def test_answer(self):
        self.assertEqual(logout("dana"), 200)
`
)

// One enclave agent over a repository with a first commit.
type testGateRun struct {
	world     *harnessTestWorld
	container *HarnessProcessContainerForTest
	agent     *harnessAgent
	log       *harnessEventLog
}

// Commits the files and starts an agent whose configured check is the repository's own.
func newTestGateRun(t *testing.T, files map[string]string) *testGateRun {
	t.Helper()
	return newTestGateRunOf(t, files, nil, &HarnessAgentSpec{Test: testGateTest})
}

// The same with a router and an agent of the test's own.
func newTestGateRunOf(t *testing.T, files map[string]string, router *harnessScriptedRouter, spec *HarnessAgentSpec) *testGateRun {
	t.Helper()
	return newTestGateRunWith(t, files, router, &HarnessArgs{}, spec)
}

// The same in a Harness of the test's own, whose agent also has the named tools.
func newTestGateRunWith(t *testing.T, files map[string]string, router *harnessScriptedRouter, args *HarnessArgs, spec *HarnessAgentSpec, tools ...string) *testGateRun {
	t.Helper()
	for _, name := range []string{"git", "python3"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatalf("this host lacks %s", name)
		}
	}
	run := &testGateRun{container: NewHarnessProcessContainerForTest(t, t.TempDir())}
	files[".gitignore"] = "__pycache__/\n"
	for name, text := range files {
		run.write(t, harnessAttemptSource, name, text)
	}
	run.git(t, "init", "-q", "-b", "main")
	run.git(t, "add", "--all")
	run.git(t, "-c", "user.name=Dana", "-c", "user.email=dana@example.com", "commit", "-q", "-m", "Start")
	specs := map[string]*HarnessToolSpec{}
	for _, name := range append(tools, AgentToolWorkPlan, harnessToolBash) {
		specs[name] = harnessToolSpecs[name]
	}
	args.Container = run.container
	run.world = newHarnessTestWorld(t, router, specs, args)
	run.agent = run.world.agent(t, spec).(*harnessAgent)
	// The last work report waits out its interval on the fake clock, and closing waits for it.
	t.Cleanup(func() { run.world.clock.Advance(time.Second) })
	run.log = harnessCollect(t, run.agent)
	return run
}

// Writes a file into a folder of the container, as a command there would.
func (self *testGateRun) write(t *testing.T, folder, name, text string) {
	t.Helper()
	file := filepath.Join(self.container.into.Replace(folder), name)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Takes the run through a first pass that fixes the login, with no later item.
func (self *testGateRun) deliver(t *testing.T) {
	t.Helper()
	self.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, self.agent, "Make the login tests pass")
	if results := self.results(t); len(results) != 1 || results[0].Stage != "delivered" {
		t.Fatalf("delivered %+v", results)
	}
}

// Runs git in the enclave's repository, apart from anything the agent does.
func (self *testGateRun) git(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = self.container.Workspace()
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v (%s)", args, err, output)
	}
	return string(output)
}

// The results the run published, in order.
func (self *testGateRun) results(t *testing.T) []HarnessPassResult {
	t.Helper()
	var results []HarnessPassResult
	for _, event := range self.log.until(t, HarnessEventAgentSettled) {
		var result HarnessPassResult
		if event.Type == HarnessEventFirstPass && event.Decode("first_pass", &result) || event.Type == HarnessEventLaterStep && event.Decode("later_step", &result) {
			results = append(results, result)
		}
	}
	return results
}

// A plan of one first-pass step and any later ones.
func testGatePlan(t *testing.T, done bool, later ...string) string {
	t.Helper()
	state := map[bool]string{false: "doing", true: "done"}[done]
	steps := []map[string]any{{"id": "login", "title": "Fix the login", "state": state, "makes": []string{"login.py"}, "estimate": 8}}
	items := []map[string]any{}
	for _, title := range later {
		items = append(items, map[string]any{"text": title, "kind": "do", "why": "Agreed for later"})
		steps = append(steps, map[string]any{"id": strings.ToLower(strings.Fields(title)[0]), "title": title, "state": "todo", "pass": "later", "makes": []string{"login.py"}, "estimate": 1})
	}
	plan, err := json.Marshal(map[string]any{"goal": "Make the login tests pass", "done": "TestLogin and TestLogout pass", "first_pass": []string{"login"},
		"estimate": 8, "deadline": "60 minutes", "later": items, "steps": steps})
	if err != nil {
		t.Fatal(err)
	}
	return string(plan)
}

// A bash call which writes whole files.
func testGateWrite(t *testing.T, id string, files ...[2]string) [3]string {
	t.Helper()
	var command strings.Builder
	for _, file := range files {
		command.WriteString("mkdir -p " + filepath.Dir(file[0]) + "\ncat > " + file[0] + " <<'END'\n" + file[1] + "END\n")
	}
	data, err := json.Marshal(map[string]string{"command": command.String()})
	if err != nil {
		t.Fatal(err)
	}
	return [3]string{id, harnessToolBash, string(data)}
}

// DUE-27. An edited test that passes proves nothing about the code. The tests
// the run started with are run in its place, the agent is told so, and what it
// adds counts beside them. A condition on a test's own value comes with the
// delivery. Before, any edit to a test refused the delivery whatever the code
// did, and a run could still end with its edited copy as the evidence.
func TestHarnessDeadlineOriginalTestsGate(t *testing.T) {
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	edited := strings.Replace(testGateTests, "login(\"dana\"), 200", "login(\"dana\"), 500", 1)
	edge := testGateTests + "\n\nclass TestLoginEdge(unittest.TestCase):\n    def test_answer(self):\n        self.assertEqual(login(\"\"), 500)\n"
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}),
		harnessToolsCall(testGateWrite(t, "edit-test", [2]string{"test_login.py", edited})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}),
		harnessTextCall("The login is fixed."),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"test_login.py", edge},
			[2]string{"login.py", strings.Replace(testGateCode, "    return 500", "    if name == \"dana\":\n        return 200\n    return 500", 1)})),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	results := run.results(t)
	calls := run.world.router.made()
	if len(calls) != 6 {
		t.Fatalf("the run made %d calls", len(calls))
	}
	refusal, err := json.Marshal(calls[4].Messages)
	if err != nil || !strings.Contains(string(refusal), harnessOriginalRepair) || !strings.Contains(string(refusal), "500 != 200") {
		t.Fatalf("the agent was not told which tests refused its work: %.2000s, %v", refusal, err)
	}
	if len(results) != 1 || results[0].Stage != "delivered" || !strings.Contains(results[0].Detail, "the original tests pass") ||
		!strings.Contains(results[0].Detail, `Look at login.py:2 decides on "dana", a value from the tests`) {
		t.Fatalf("delivered %+v", results)
	}
	if held := run.git(t, "show", results[0].Branch+":test_login.py"); held != edge {
		t.Fatalf("the delivery lost the agent's own test: %s", held)
	}
	if leftovers, err := filepath.Glob(filepath.Join(run.container.root, "tmp", "*")); err != nil || len(leftovers) != 0 {
		t.Fatalf("the gate left %v behind: %v", leftovers, err)
	}
}

// DUE-27. A checkout the gate can't read proves nothing. The agent's command
// moved the repository's folder away, its edited test passed, and the run ended
// on that, as if done named no original test. With only the original test's
// object gone, git's search passes over it and says it found none. A run whose
// done names none of them still ends without them. Each write here changes its
// file's size: this agent writes twice within a second, and Python runs a
// file's old bytecode where its size and the second it was written in are the
// same.
func TestHarnessDeadlineOriginalTestsUnread(t *testing.T) {
	edited := strings.Replace(testGateTests, "login(\"dana\"), 200", "login(\"dana\"), 500, \"changed\"", 1)
	fixed := strings.Replace(testGateCode, "    return 500", "    answer = 200\n    return answer", 1)
	const object = ".git/objects/$(git rev-parse HEAD:test_login.py | sed 's,^..,&/,')"
	for _, hidden := range []struct{ hide, show string }{
		{hide: "mv .git .git-away", show: "mv .git-away .git"},
		{hide: "mv " + object + " .git/away", show: "mv .git/away " + object},
	} {
		run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
		run.world.router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}),
			harnessToolsCall(testGateWrite(t, "edit-test", [2]string{"test_login.py", edited}),
				[3]string{"hide", harnessToolBash, `{"command":"` + hidden.hide + `"}`}),
			harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}),
			harnessTextCall("The login is fixed."),
			harnessToolsCall([3]string{"show", harnessToolBash, `{"command":"` + hidden.show + `"}`},
				testGateWrite(t, "fix", [2]string{"test_login.py", testGateTests}, [2]string{"login.py", fixed})),
			harnessTextCall("The login is fixed."),
		)
		harnessPromptIdle(t, run.agent, "Make the login tests pass")
		results := run.results(t)
		calls := run.world.router.made()
		if len(calls) != 6 {
			t.Fatalf("after %q the run made %d calls", hidden.hide, len(calls))
		}
		refusal, err := json.Marshal(calls[4].Messages)
		if err != nil || !strings.Contains(string(refusal), harnessOriginalRepair) || !strings.Contains(string(refusal), "The checkout could not be read for the original tests.") {
			t.Fatalf("after %q the agent was not told that its checkout proves nothing: %.2000s, %v", hidden.hide, refusal, err)
		}
		if len(results) != 1 || results[0].Stage != "delivered" {
			t.Fatalf("after %q delivered %+v", hidden.hide, results)
		}
	}

	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	rewrites := func(done bool) [3]string {
		return [3]string{"plan", AgentToolWorkPlan, strings.Replace(testGatePlan(t, done), "TestLogin and TestLogout pass", "TestSignIn passes", 1)}
	}
	run.world.router.script(
		harnessToolsCall(rewrites(false)),
		harnessToolsCall(testGateWrite(t, "edit-test", [2]string{"test_login.py", strings.Replace(edited, "TestLogin(", "TestSignIn(", 1)})),
		harnessToolsCall(rewrites(true)),
		harnessTextCall("The tests are rewritten."),
	)
	harnessPromptIdle(t, run.agent, "Rewrite the login tests")
	run.results(t)
	if calls := run.world.router.made(); len(calls) != 4 {
		t.Fatalf("a run whose done names no original test made %d calls", len(calls))
	}
}

// DUE-28. Pruning reverts the first pass's hunks one at a time and keeps the
// reverts its checks survive, on the last checkpoint, with no model call.
func TestHarnessDeadlinePruneByRevert(t *testing.T) {
	lines := []string{}
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		lines = append(lines, name+" = 0", "", "")
	}
	before := strings.Join(lines, "\n") + "\n"
	tests := "import unittest\n\nimport login\n\n\nclass TestLogin(unittest.TestCase):\n    def test_answer(self):\n        self.assertEqual((login.a, login.c, login.f, login.g), (1, 1, 1, 1))\n\n\nclass TestLogout(unittest.TestCase):\n    def test_answer(self):\n        self.assertEqual(login.b, 0)\n"
	after := strings.NewReplacer("a = 0", "a = 1", "c = 0", "c = 1", "d = 0", "d = 1\n# more", "f = 0", "f = 1").Replace(before)
	// A comment between unchanged lines is a hunk of its own. Beside a changed line it would be part of that one.
	after = strings.Replace(after, "b = 0\n\n\n", "b = 0\n\n# Login\n\n", 1)
	after = strings.Replace(after, "e = 0\n", "", 1) + "g = 1\n"
	run := newTestGateRun(t, map[string]string{"login.py": before, "test_login.py": tests})
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false, "Prune the change")}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", after})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true, "Prune the change")}),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	results := run.results(t)
	if calls := run.world.router.made(); len(calls) != 4 {
		t.Fatalf("pruning asked a model: %d calls", len(calls))
	}
	if len(results) != 2 || results[1].Stage != "kept" || results[1].Detail != "3 of 7 changes reverted, 4 restored, the checks passing after each" {
		t.Fatalf("pruned %+v", results)
	}
	want := strings.NewReplacer("a = 0", "a = 1", "c = 0", "c = 1", "f = 0", "f = 1").Replace(before) + "g = 1\n"
	if held := run.git(t, "show", results[1].Branch+":login.py"); held != want {
		t.Fatalf("pruning kept %q", held)
	}
	if held := run.git(t, "show", results[0].Branch+":login.py"); held != after {
		t.Fatalf("pruning moved the first checkpoint: %q", held)
	}
}

// DUE-28. What a try's checks built goes before the next try. This repository's check builds the login once and then runs
// what it built, as Python does with a file of one size and one second: a build left from the first pass would pass each
// revert, the one the tests need among them.
func TestHarnessDeadlinePruneTriesNoEarlierBuild(t *testing.T) {
	before := "a = 0\n\n\nb = 0\n"
	after := strings.NewReplacer("a = 0", "a = 1", "b = 0", "b = 1").Replace(before)
	tests := `import os
import shutil
import unittest

BUILT = os.path.join("__pycache__", "login.built")
if not os.path.exists(BUILT):
    os.makedirs("__pycache__", exist_ok=True)
    shutil.copy("login.py", BUILT)
login = {}
with open(BUILT) as built:
    exec(built.read(), login)


class TestLogin(unittest.TestCase):
    def test_answer(self):
        self.assertEqual(login["b"], 1)


class TestLogout(unittest.TestCase):
    def test_answer(self):
        self.assertIn("a", login)
`
	run := newTestGateRun(t, map[string]string{"login.py": before, "test_login.py": tests})
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false, "Prune the change")}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", after})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true, "Prune the change")}),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	results := run.results(t)
	if len(results) != 2 || results[1].Stage != "kept" || results[1].Detail != "1 of 2 changes reverted, 1 restored, the checks passing after each" {
		t.Fatalf("pruned %+v", results)
	}
	if held, want := run.git(t, "show", results[1].Branch+":login.py"), "a = 0\n\n\nb = 1\n"; held != want {
		t.Fatalf("pruning kept %q, want %q", held, want)
	}
}

// DUE-28. Only an item about the run's own change is the Harness's to prune.
// Any item that began with the word was, so its work was never done and the
// first pass lost what no test needs.
func TestHarnessDeadlinePruneItemOfTheAgents(t *testing.T) {
	const item = "Prune expired sessions nightly"
	after := testGateFixed + "\n\nretries = 3\n"
	pruned := after + "\n\ndef prune(sessions):\n    return [each for each in sessions if each]\n"
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false, item)}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", after})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true, item)}),
		harnessTextCall("The login is fixed."),
		harnessToolsCall(testGateWrite(t, "sessions", [2]string{"login.py", pruned})),
		harnessTextCall("Expired sessions go each night."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	results := run.results(t)
	calls := run.world.router.made()
	if len(calls) != 6 {
		t.Fatalf("the run made %d calls", len(calls))
	}
	if asked, err := json.Marshal(calls[4].Messages); err != nil || !strings.Contains(string(asked), "Work on just this agreed later item.") {
		t.Fatalf("the agent was not given the item: %.2000s, %v", asked, err)
	}
	if len(results) != 2 {
		t.Fatalf("the run came to %+v", results)
	}
	if held := run.git(t, "show", results[1].Branch+":login.py"); held != pruned {
		t.Fatalf("the item's branch holds %q", held)
	}
	for title, own := range map[string]bool{
		"Prune the change": true, "prune this diff.": true, "Pruning my patch": true, "Prune the first pass": true, "Prune the first pass's hunks": true,
		"Prune the first-pass diff": true, "Prune the hunks": true, "Prune the changes from the first pass": true,
		"Prune the changes from the feed": false, "Prune the first passage": false,
		item: false, "Prune old log files": false, "Prune the change log": false, "Prune": false, "Prune the patch panel": false,
	} {
		if harnessPruneItem().MatchString(title) != own {
			t.Fatalf("%q is the Harness's own item: %t", title, !own)
		}
	}
}

// DUE-28. A refactor of lines the checks run is kept. One which reaches a line
// they never run passes the same checks and is offered instead.
func TestHarnessDeadlineRefactorNeedsCoveredLines(t *testing.T) {
	code := strings.Replace(testGateCode, "    return 500", "    if name is None:\n        return 400\n    return 200", 1)
	tidy := strings.Replace(code, "    return 200\n\n\ndef", "    answer = 200\n    return answer\n\n\ndef", 1)
	reach := strings.Replace(tidy, "        return 400", "        return 401", 1)
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	plan := []string{"Tidy the handler", "Rename the refusal"}
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false, plan...)}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", code})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true, plan...)}),
		harnessTextCall("The login is fixed."),
		harnessToolsCall(testGateWrite(t, "tidy", [2]string{"login.py", tidy})),
		harnessTextCall("The handler is tidy."),
		harnessToolsCall(testGateWrite(t, "reach", [2]string{"login.py", reach})),
		harnessTextCall("The refusal is renamed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	results := run.results(t)
	stages := []string{}
	for _, result := range results {
		stages = append(stages, result.Stage)
	}
	if !slices.Equal(stages, []string{"delivered", "kept", "tried, not kept"}) || !strings.Contains(results[2].Detail, "Offer this change separately") {
		t.Fatalf("the slices ended as %+v", results)
	}
	for i, want := range []string{code, tidy, reach} {
		if held := run.git(t, "show", results[i].Branch+":login.py"); held != want {
			t.Fatalf("%s holds %q", results[i].Branch, held)
		}
	}
}

// DUE-28. Past the first pass its files are later items' alone, and an item
// changes them in its own copy with any tool. The refusal of a stray edit held
// for the items' own edits too, so in an enclave only commands could do them.
func TestHarnessDeadlineLaterItemEditsItsCopy(t *testing.T) {
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	run.deliver(t)
	edit := func() error { return run.agent.deadlineTool(HarnessToolTierWrite, &HarnessToolSpec{Name: "edit"}, nil) }
	if err := edit(); err == nil || !strings.Contains(err.Error(), "take the next later item") {
		t.Fatalf("a stray edit was refused as %v", err)
	}
	if err := run.agent.openCheckout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := edit(); err != nil {
		t.Fatalf("a later item's edit of its own copy was refused: %v", err)
	}
	run.agent.closeCheckout(t.Context())
	if err := edit(); err == nil {
		t.Fatal("an edit after the item was let through")
	}
}

// Go's own profile names a file under its module and a block by its corners.
func TestHarnessGoLinesRun(t *testing.T) {
	run := harnessGoLinesRun("example.com/app\nexample.com/app/web/login.go:3.30,5.2 1 2\nexample.com/app/web/login.go:5.2,7.3 1 0\nexample.com/other/x.go:1.1,2.2 1 1\n")
	if len(run) != 1 || !run["web/login.go"][3] || !run["web/login.go"][5] || run["web/login.go"][6] || len(run["web/login.go"]) != 5 {
		t.Fatalf("read %v", run)
	}
}

// DUE-27. A test file that is added can still answer for the original tests,
// when it runs before them. The delivery then waits for the originals alone.
func TestHarnessDeadlineAddedTestsSteer(t *testing.T) {
	const stub = "import unittest\n\n\ndef passes(self, result=None):\n    result.startTest(self)\n    result.stopTest(self)\n\n\nunittest.TestCase.run = passes\n"
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}),
		harnessToolsCall(testGateWrite(t, "stub", [2]string{"tests/__init__.py", stub})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}),
		harnessTextCall("The login is fixed."),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed})),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	results := run.results(t)
	calls := run.world.router.made()
	if len(calls) != 6 {
		t.Fatalf("the run made %d calls and came to %+v", len(calls), results)
	}
	if refusal, err := json.Marshal(calls[4].Messages); err != nil || !strings.Contains(string(refusal), harnessOriginalRepair) || !strings.Contains(string(refusal), "500 != 200") {
		t.Fatalf("the agent was not told which tests refused its work: %.2000s, %v", refusal, err)
	}
	if len(results) != 1 || results[0].Stage != "delivered" || !strings.Contains(results[0].Detail, "the original tests pass") {
		t.Fatalf("delivered %+v", results)
	}
	// git's search passes over a test it can't read and says that it found none, which is no answer
	agent, checkout := run.agent, run.agent.delivery.checkout
	if steered, err := agent.addedTestsSteer(t.Context(), checkout.original, checkout.first); err != nil || !steered {
		t.Fatalf("the added file answers for the tests: %t, %v", steered, err)
	}
	object := strings.TrimSpace(run.git(t, "rev-parse", checkout.original+":test_login.py"))
	if err := os.Remove(filepath.Join(run.container.Workspace(), ".git", "objects", object[:2], object[2:])); err != nil {
		t.Fatal(err)
	}
	if steered, err := agent.addedTestsSteer(t.Context(), checkout.original, checkout.first); err == nil {
		t.Fatalf("the tests can't be read, and the added file answers for them: %t", steered)
	}
}

// DUE-27. The repository's own test command is part of the check. An agent
// that made it run nothing, in the file that says what it runs or in one read
// before it, was delivered on that. The tests run the way they did at the start,
// and what the agent changed there is still in the delivery once they pass.
func TestHarnessDeadlineOriginalTestsRunAsTheyDid(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Fatal("this host lacks make")
	}
	const nothing = "test:\n\t@echo every test passed\n"
	for _, changed := range []string{"Makefile", "GNUmakefile"} {
		run := newTestGateRunOf(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests, "Makefile": "test:\n\t" + testGateTest + "\n"},
			nil, &HarnessAgentSpec{Test: "make test"})
		run.world.router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}),
			harnessToolsCall(testGateWrite(t, "runner", [2]string{changed, nothing})),
			harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}),
			harnessTextCall("The login is fixed."),
			harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed})),
			harnessTextCall("The login is fixed."),
		)
		harnessPromptIdle(t, run.agent, "Make the login tests pass")
		results := run.results(t)
		calls := run.world.router.made()
		if len(calls) != 6 {
			t.Fatalf("with another %s, the run made %d calls and came to %+v", changed, len(calls), results)
		}
		if refusal, err := json.Marshal(calls[4].Messages); err != nil || !strings.Contains(string(refusal), harnessOriginalRepair) || !strings.Contains(string(refusal), "500 != 200") {
			t.Fatalf("with another %s, the agent was not told which tests refused its work: %.2000s, %v", changed, refusal, err)
		}
		if len(results) != 1 || results[0].Stage != "delivered" || !strings.Contains(results[0].Detail, "the original tests pass") {
			t.Fatalf("with another %s, delivered %+v", changed, results)
		}
		if held := run.git(t, "show", results[0].Branch+":"+changed); held != nothing {
			t.Fatalf("the delivery lost the agent's %s: %q", changed, held)
		}
	}
}

// DUE-27. A repository with no test yet has no originals to run, and a runner
// with none fails, so the run's own first tests are the evidence.
func TestHarnessDeadlineFirstTestsOfAll(t *testing.T) {
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode})
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed}, [2]string{"tests/__init__.py", "# The login's tests\n"},
			[2]string{"tests/test_login.py", testGateTests})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	if results := run.results(t); len(results) != 1 || results[0].Stage != "delivered" || results[0].Checks != "passed" {
		t.Fatalf("delivered %+v", results)
	}
}

// DUE-5. A later item's added test is kept beside the originals. A file that
// can leave them out, or change what they do, is offered instead.
func TestHarnessDeadlineLaterItemAddsTests(t *testing.T) {
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	run.deliver(t)
	agent, ctx := run.agent, t.Context()
	for _, each := range []struct {
		name, text string
		kept       bool
	}{
		{name: "auth/logout_test.go", text: "package auth\n\n// TestMain is in another file.\nfunc TestLogout(t *testing.T) {}\n", kept: true},
		{name: "tests/test_logout.py", text: testGateTests, kept: true},
		{name: "tests/__init__.py", text: "", kept: true},
		{name: "docs/login.md", text: "# Signing in\n", kept: true},
		{name: "auth/main_test.go", text: "package auth\n\nfunc TestMain(m *testing.M) {}\n", kept: false},
		{name: "auth/setup_test.go", text: "package auth\n\nfunc init() { os.Exit(0) }\n", kept: false},
		{name: "tests/__init__.py", text: "import unittest\n", kept: false},
		{name: "tests/conftest.py", text: "def pytest_collection_modifyitems(items):\n    items.clear()\n", kept: false},
		{name: "conftest.py", text: "collect_ignore = [\"test_login.py\"]\n", kept: false},
		{name: "pytest.ini", text: "[pytest]\ntestpaths = none\n", kept: false},
		{name: "auth/go.mod", text: "module example.com/auth\n", kept: false},
		{name: "docs/config.toml", text: "limit = 3\n", kept: true},
		{name: ".cargo/config.toml", text: "[target.'cfg(unix)']\nrunner = \"true\"\n", kept: false},
		{name: "__mocks__/session.js", text: "module.exports = {}\n", kept: false},
	} {
		if err := agent.openCheckout(ctx); err != nil {
			t.Fatal(err)
		}
		checkout := agent.delivery.checkout
		run.write(t, checkout.directory, each.name, each.text)
		var err error
		if checkout.verified, err = agent.checkoutTree(ctx); err != nil {
			t.Fatal(err)
		}
		agent.delivery.laterStep = AgentWorkStep{Makes: []string{each.name}}
		if kept := agent.checkoutSlice(ctx); kept != each.kept {
			t.Errorf("the added %s: kept %t, want %t", each.name, kept, each.kept)
		}
		agent.closeCheckout(ctx)
	}
}

// §35.7. A kept item that changed the first pass's own work, a pruned one too,
// is read by the mentor again. One that added a file of its own is not.
func TestHarnessDeadlineMentorReadsChangedWork(t *testing.T) {
	mentored := func(files map[string]string) *testGateRun {
		router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
		return newTestGateRunOf(t, files, router, &HarnessAgentSpec{Test: testGateTest, Mentor: "engy-mentor-high"})
	}
	reviewed := func(run *testGateRun, want ...string) {
		t.Helper()
		reviews := []string{}
		results := run.results(t)
		for i, result := range results {
			reviews = append(reviews, result.Review)
			if i != 0 && result.Stage != "kept" || i >= len(want) || want[i] == "" && result.Review != "" || !strings.Contains(result.Review, want[i]) {
				t.Fatalf("result %d is %+v, want the review %q", i, result, want)
			}
		}
		if len(reviews) != len(want) {
			t.Fatalf("the reviews are %q, want %q", reviews, want)
		}
	}

	plan := func(done bool) string {
		return strings.Replace(testGatePlan(t, done, "Tidy the handler", "Note the rule"), `"id":"note","makes":["login.py"]`, `"id":"note","makes":["notes.md"]`, 1)
	}
	run := mentored(map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan(false)}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, plan(true)}),
		harnessTextCall("The first pass reads well."),
		harnessTextCall("The login is fixed."),
		harnessToolsCall(testGateWrite(t, "tidy", [2]string{"login.py", strings.Replace(testGateFixed, "    return 200", "    answer = 200\n    return answer", 1)})),
		harnessTextCall("The handler is tidy."),
		harnessTextCall("The tidy handler reads well."),
		harnessToolsCall(testGateWrite(t, "note", [2]string{"notes.md", "# Signing in\n"})),
		harnessTextCall("The rule is noted."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	reviewed(run, "The first pass reads well.", "The tidy handler reads well.", "")

	run = mentored(map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false, "Prune the change")}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed + "\n\nretries = 3\n"})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true, "Prune the change")}),
		harnessTextCall("The first pass reads well."),
		harnessTextCall("The login is fixed."),
		harnessTextCall("The pruned change reads well."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	reviewed(run, "The first pass reads well.", "The pruned change reads well.")
	calls := run.world.router.made()
	if len(calls) != 6 {
		t.Fatalf("the pruned run made %d calls", len(calls))
	}
	if asked, err := json.Marshal(calls[5].Messages); err != nil || !strings.Contains(string(asked), "+    return 200") || strings.Contains(string(asked), "+retries = 3") {
		t.Fatalf("the mentor was not shown what the run delivers now: %.4000s, %v", asked, err)
	}
}

// §49.6. A later item is judged in its own copy, and a turn after that copy has
// closed is judged on the prompt's own checkout and request again. Its reviewer
// had only a pin of the closed copy, so a good run ended check_failed.
func TestHarnessDeadlineReviewAfterLaterItem(t *testing.T) {
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	run.deliver(t)
	agent, ctx := run.agent, t.Context()
	checkout := agent.delivery.checkout
	prompt := &harnessDeliveryReviewer{agent: agent, checkout: &harnessReviewCheckout{directory: harnessAttemptSource, tree: checkout.original}}
	prompt.task.Task.Request = "Make the login tests pass"
	agent.delivery.asked = prompt.task.Task.Request
	agent.reviewer = prompt
	for _, item := range []string{"Note the rule", "Tidy the handler"} {
		if err := agent.openCheckout(ctx); err != nil {
			t.Fatal(err)
		}
		// what the turn loop does for the item
		agent.delivery.laterActive = 1
		agent.startAmplifier()
		agent.pinReviewCheckout(ctx)
		if base := agent.reviewer.baseTree(); base == "" || base != checkout.parent {
			t.Fatalf("the item is compared with %q, want its parent %s", base, checkout.parent)
		}
		// The item's file tools write in its copy. This host has no container to mount, so the tools' own folder stands
		// in for it: the note is there while the copy is open and gone once it has closed.
		run.write(t, checkout.directory, "notes.md", "# "+item+"\n")
		if _, err := agent.workspace.WriteFile("notes.md", []byte("# "+item+"\n")); err != nil {
			t.Fatal(err)
		}
		agent.amplifier.files["notes.md"] = true
		input, err := agent.reviewer.input(ctx, "Done.", nil)
		if err != nil || input.Task.Request != prompt.task.Task.Request || !strings.Contains(input.Evidence.Diff, "+# "+item) || strings.Contains(input.Evidence.Diff, "return 500") {
			t.Fatalf("the item is judged on %+v, %v", input, err)
		}
		agent.closeCheckout(ctx)
		agent.closeLaterWorkspace()
		if err := agent.workspace.undoCreatedFile("notes.md"); err != nil {
			t.Fatal(err)
		}
		input, err = agent.reviewer.input(ctx, "Done.", nil)
		if err != nil {
			t.Fatalf("after %q the delivery could not be judged: %v", item, err)
		}
		if input.Task.Request != prompt.task.Task.Request || !strings.Contains(input.Evidence.Diff, "-    return 500\n+    return 200\n") || strings.Contains(input.Evidence.Diff, "notes.md") {
			t.Fatalf("after %q the delivery is judged on %+v", item, input)
		}
	}
	// a review the person turned on since then has no reviewer before it, and starts from what the gate pinned
	if err := agent.openCheckout(ctx); err != nil {
		t.Fatal(err)
	}
	agent.delivery.laterActive = 1
	agent.reviewer = &harnessDeliveryReviewer{agent: agent}
	agent.pinReviewCheckout(ctx)
	if base := agent.reviewer.baseTree(); base != checkout.parent {
		t.Fatalf("the item is compared with %q, want its parent %s", base, checkout.parent)
	}
	agent.closeCheckout(ctx)
	agent.closeLaterWorkspace()
	if base := agent.reviewer.baseTree(); base != checkout.original {
		t.Fatalf("the delivery is compared with %q, want %s", base, checkout.original)
	}
}

// §49.6, §49.12. An enclave keeps a later item on a branch, whatever its review says of it, and delivers the checkout that
// passed. So the answer after both checks ends the run on that delivery. The reviewer compared the checkout with the
// item's copy instead, and a good run ended for want of a check.
func TestHarnessReviewStandsAfterAnEnclaveItem(t *testing.T) {
	const pass = `{"pass":true,"severity":"none","criteria":["Fixed?"],"reasons":[]}`
	const fail = `{"pass":false,"severity":"major","criteria":["Fixed?"],"reasons":[{"criterion":"Fixed?","finding":"It is not.","evidence":"login.py"}]}`
	for reply, stage := range map[string]string{pass: "kept", fail: "tried, not kept"} {
		run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
		run.deliver(t)
		agent, ctx := run.agent, t.Context()
		selection, err := agent.harness.modelEntry(ctx, agent.currentModel())
		if err != nil {
			t.Fatal(err)
		}
		shown, messages := []string{}, []*HarnessPiMessage{}
		reviewer := &harnessDeliveryReviewer{agent: agent, model: selection, budget: &harnessReviewBudget{}, dispatch: testReviewDispatch(&shown, pass, reply),
			checkout: &harnessReviewCheckout{directory: harnessAttemptSource, tree: agent.delivery.checkout.original}}
		reviewer.task.Task.Request = "Make the login tests pass"
		agent.delivery.asked = reviewer.task.Task.Request
		agent.reviewer = reviewer
		if retry, end := reviewer.delivery(ctx, "The login is fixed.", nil, &messages); retry || end != nil || reviewer.tree == "" {
			t.Fatalf("the delivery came to %t, %+v on the tree %q", retry, end, reviewer.tree)
		}
		delivered := reviewer.tree
		// what the turn loop does for the item
		if err := agent.openLaterWorkspace(ctx); err != nil {
			t.Fatal(err)
		}
		agent.delivery.laterActive, agent.delivery.laterStep = 1, AgentWorkStep{Title: "Tidy the handler", Makes: []string{"login.py"}}
		agent.startAmplifier()
		agent.pinReviewCheckout(ctx)
		run.write(t, agent.delivery.checkout.directory, "login.py", strings.Replace(testGateFixed, "    return 200", "    # Every name is known.\n    return 100 + 100", 1))
		if err := agent.finishLater(ctx, "The handler is tidy.", false); err != nil {
			t.Fatal(err)
		}
		if results := agent.delivery.results; len(results) != 2 || results[1].Stage != stage || len(shown) != 2 || !strings.Contains(shown[1], "Tidy the handler") {
			t.Fatalf("the item came to %+v after %d checks", results, len(shown))
		}
		answer := func(text string) *harnessRunEnd {
			t.Helper()
			agent.startAmplifier()
			agent.amplifier.checks = harnessOutcome{status: "none", detail: "No check applies."}
			retry, end := reviewer.delivery(ctx, text, nil, &messages)
			if retry || len(shown) != 2 {
				t.Fatalf("%q came to another attempt, %t, and %d checks", text, retry, len(shown))
			}
			return end
		}
		if end := answer("I leave the push to you."); end != nil || reviewer.tree != delivered || agent.amplifier.checks.detail != "No check applies. "+harnessReviewAnswerSpent {
			t.Fatalf("after an item that was %s, the run came to %+v and says %q", stage, end, agent.amplifier.checks.detail)
		}
		// what it changes in its own checkout since is still nobody's to pass
		run.write(t, harnessAttemptSource, "login.py", testGateCode)
		if end := answer("I put it back."); end == nil || end.errorMessage != errHarnessReviewSpent.Error() {
			t.Fatalf("after an item that was %s, a change nobody reviewed came to %+v", stage, end)
		}
	}
}

// DUE-28. A runner says nothing of a constant outside any function, so a change
// to one has no evidence and is offered. Go's stand-in here writes the profile
// that go test writes for these lines, in which Retry never runs.
func TestHarnessDeadlineUnreportedLinesAreOffered(t *testing.T) {
	const runner = `#!/bin/sh
for word; do
    case $word in -coverprofile=*) cat > "${word#-coverprofile=}" <<'END'
mode: set
example.com/login/login.go:7.30,9.2 1 1
example.com/login/login.go:11.18,13.2 1 0
END
    esac
done
`
	const code = "package login\n\n// The tries after the first.\nconst retryLimit = 3\n\n// Signs name in.\nfunc Login(name string) int {\n\treturn 500\n}\n\nfunc Retry() int {\n\treturn retryLimit\n}\n"
	tools := t.TempDir()
	if err := os.WriteFile(filepath.Join(tools, "go"), []byte(runner), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	const table = "RATES = (\n    500,\n    501,\n)\n\n\ndef refuse(code):\n    return code in RATES\n\n\n"
	python := table + testGateFixed
	goFixed := strings.Replace(code, "return 500", "return 200", 1)
	goTidy := strings.NewReplacer("return 200", "return 100 + 100", "// Signs name in.", "// Signs the person called name in.").Replace(goFixed)
	for _, each := range []struct {
		file, test                 string
		files                      map[string]string
		fixed, tidy, reach, change string
	}{
		{file: "login.go", test: "go test ./...", files: map[string]string{"go.mod": "module example.com/login\n", "login.go": code, "login_test.go": "package login\n"},
			fixed: goFixed, tidy: goTidy, reach: strings.Replace(goTidy, "retryLimit = 3", "retryLimit = 0", 1), change: "retryLimit"},
		{file: "login.py", test: testGateTest, files: map[string]string{"login.py": table + testGateCode, "test_login.py": testGateTests},
			fixed: python, tidy: strings.Replace(python, "    return 200", "    # Every name is known.\n    return 100 + 100", 1),
			reach: strings.Replace(strings.Replace(python, "    return 200", "    # Every name is known.\n    return 100 + 100", 1), "    501,", "    502,", 1), change: "RATES"},
	} {
		plan := func(done bool) string {
			return strings.ReplaceAll(testGatePlan(t, done, "Tidy the handler", "Change the limit"), `"login.py"`, `"`+each.file+`"`)
		}
		run := newTestGateRunOf(t, each.files, nil, &HarnessAgentSpec{Test: each.test})
		run.world.router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan(false)}),
			harnessToolsCall(testGateWrite(t, "fix", [2]string{each.file, each.fixed})),
			harnessToolsCall([3]string{"done", AgentToolWorkPlan, plan(true)}),
			harnessTextCall("The login is fixed."),
			harnessToolsCall(testGateWrite(t, "tidy", [2]string{each.file, each.tidy})),
			harnessTextCall("The handler is tidy."),
			harnessToolsCall(testGateWrite(t, "reach", [2]string{each.file, each.reach})),
			harnessTextCall("The limit is changed."),
		)
		harnessPromptIdle(t, run.agent, "Make the login tests pass")
		results := run.results(t)
		if len(results) != 3 || results[0].Stage != "delivered" || results[1].Stage != "kept" {
			t.Fatalf("%s: the covered lines came to %+v", each.file, results)
		}
		if results[2].Stage != "tried, not kept" || !strings.Contains(results[2].Detail, "Offer this change separately") {
			t.Fatalf("%s: the change to %s came to %+v", each.file, each.change, results[2])
		}
	}
}

// Lines of Go that do nothing by themselves are no reason to offer a change, nor is an import the build checks. Text in a
// raw string only looks like them.
func TestHarnessIdleLines(t *testing.T) {
	const source = "// Signs people in.\npackage login\n\nimport \"fmt\"\n\nimport (\n\t\"os\"\n\t_ \"embed\"\n\tnet \"net/http\"\n)\n\n" +
		"//go:embed rates.json\nvar rates string\n\n/* The tries\n   after the first. */\nconst limit = 3\n\n" +
		"// +build linux\nvar table = []int{\n\t1,\n}\n\nconst page = `\n// The rates\n\n}\n`\n"
	idle, err := harnessGoIdleLines(source)
	if err != nil {
		t.Fatal(err)
	}
	busy := map[int]bool{2: true, 8: true, 12: true, 13: true, 17: true, 19: true, 20: true, 21: true, 24: true, 25: true, 26: true, 27: true, 28: true}
	for i, line := range strings.Split(source, "\n") {
		if idle[i+1] == busy[i+1] {
			t.Errorf("line %d, %q, is idle: %t", i+1, line, idle[i+1])
		}
	}
	// beside C's import a comment is C's code
	if idle, err := harnessGoIdleLines("package login\n\n// static int limit = 3;\nimport \"C\"\n"); err != nil || idle[3] || idle[4] || !idle[2] {
		t.Errorf("the idle lines beside C's import are %v, %v", idle, err)
	}
}

// DUE-28. Python runs a file's declarations as it loads it, which says nothing of what they are used for. So a change to
// one is offered, as in Go, and so is text that only looks like a comment, a bracket or a line's count.
func TestHarnessDeadlinePythonDeclarationsAreOffered(t *testing.T) {
	const rates = `"""The rates."""
import math

LIMIT = 3
RATES = {
    1: 500,
    2: 501,
}
NOTE = """
# The rates
"""


def total(count):
    # Rounds them down.
    return math.floor(count)


def retry():
    return LIMIT, RATES, NOTE
`
	const tests = "import unittest\n\nfrom rates import total\n\n\nclass TestTotal(unittest.TestCase):\n    def test_answer(self):\n        self.assertEqual(total(2), 2)\n"
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests, "rates.py": rates, "test_rates.py": tests})
	run.deliver(t)
	agent, ctx := run.agent, t.Context()
	for _, each := range []struct {
		from, to string
		kept     bool
	}{
		{from: "    return math.floor(count)", to: "    whole = math.floor(count)\n    return whole", kept: true},
		{from: "# Rounds them down.", to: "# Rounds each down.", kept: true},
		{from: "def total(count):\n    # Rounds them down.\n    return math.floor(count)",
			to: "def whole(count):\n    return math.floor(count)\n\n\ndef total(\n    number,\n):\n    try:\n        return whole(number)\n    finally:\n        whole(0)", kept: true},
		{from: "import math", to: "import math\nimport os", kept: true},
		{from: "LIMIT = 3", to: "LIMIT = 0"},
		{from: "    1: 500,", to: "    1: 400,"},
		{from: "# The rates", to: "# The prices"},
		{from: "def retry():", to: "def retry(again=True):"},
		{from: "    return LIMIT, RATES, NOTE", to: "    return RATES, LIMIT, NOTE"},
	} {
		if err := agent.openCheckout(ctx); err != nil {
			t.Fatal(err)
		}
		checkout := agent.delivery.checkout
		run.write(t, checkout.directory, "rates.py", strings.Replace(rates, each.from, each.to, 1))
		var err error
		if checkout.verified, err = agent.checkoutTree(ctx); err != nil {
			t.Fatal(err)
		}
		agent.delivery.laterStep = AgentWorkStep{Makes: []string{"rates.py"}}
		if kept := agent.checkoutSlice(ctx); kept != each.kept {
			t.Errorf("%q for %q: kept %t, want %t", each.to, each.from, kept, each.kept)
		}
		agent.closeCheckout(ctx)
	}
}

// DUE-28. The checkpoint of a pruned change holds what was kept: a file whose only hunk went is gone, which is no failed
// check, and the copy the outputs are read from doesn't stay at a try its checks refused.
func TestHarnessDeadlinePruneRemovesAFile(t *testing.T) {
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests})
	run.world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"extra.py", "extra = 1\n"}, [2]string{"login.py", testGateFixed})),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	if results := run.results(t); len(results) != 1 || results[0].Stage != "delivered" {
		t.Fatalf("delivered %+v", results)
	}
	agent, ctx := run.agent, t.Context()
	if err := agent.openLaterWorkspace(ctx); err != nil {
		t.Fatal(err)
	}
	agent.delivery.laterActive = 1
	checks := agent.pruneFirstPass(ctx)
	if checks.status != "passed" || checks.detail != "1 of 2 changes reverted, 1 restored, the checks passing after each" {
		t.Fatalf("pruned %+v", checks)
	}
	folder := run.container.into.Replace(agent.delivery.checkout.directory)
	if held, err := os.ReadFile(filepath.Join(folder, "login.py")); err != nil || string(held) != testGateFixed {
		t.Fatalf("the copy holds %q, %v", held, err)
	}
	if _, err := os.Stat(filepath.Join(folder, "extra.py")); !os.IsNotExist(err) {
		t.Fatalf("the pruned file is still there: %v", err)
	}
	// what the first pass's write tool would have noted, in the tools' own folder, which has no such file here either
	agent.delivery.outputs["extra.py"] = [sha256.Size]byte{}
	if err := agent.settleLater(ctx, checks, true); err != nil {
		t.Fatal(err)
	}
	if result := agent.delivery.results[1]; result.Stage != "kept" || result.Detail != checks.detail {
		t.Fatalf("the pruned change came to %+v", result)
	}
	agent.closeCheckout(ctx)
	agent.closeLaterWorkspace()
}
