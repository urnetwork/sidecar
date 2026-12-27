//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http && !js && !sdk_mobile_bind

// What idle cores do for an open first pass (DESIGN-COMPUTE §35.18), over a real repository: the copies, the tests and
// the attempts' changes are the product's own, run by the enclave stand-in of harness_container_process_testhooks.go.
package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Answers the agent from its own script, and each attempt from the next of theirs. before runs ahead of each of the
// agent's calls, with the number it already made.
type testIdleRouter struct {
	*harnessScriptedRouter
	before func(ctx context.Context, index int)

	stateLock sync.Mutex
	attempts  []*harnessScriptedRouter
	runs      map[Id]*harnessScriptedRouter
}

// See harnessScriptedRouter.Infer.
func (self *testIdleRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	data, err := json.Marshal(request.Messages)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(string(data), "Do this step of the plan: ") {
		self.before(ctx, len(self.made()))
		return self.harnessScriptedRouter.Infer(ctx, request)
	}
	self.stateLock.Lock()
	attempt := self.runs[*request.RunId]
	if attempt == nil && len(self.attempts) != 0 {
		attempt, self.attempts = self.attempts[0], self.attempts[1:]
		self.runs[*request.RunId] = attempt
	}
	self.stateLock.Unlock()
	if attempt == nil {
		return nil, fmt.Errorf("an attempt no script expects")
	}
	return attempt.Infer(ctx, request)
}

// The messages of the agent's call at index, as it read them.
func (self *testIdleRouter) read(t *testing.T, index int) string {
	t.Helper()
	data, err := json.Marshal(self.made()[index].Messages)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A run on a host of its own with this many cores, whose load is always fresh.
func newTestIdleRun(t *testing.T, router *testIdleRouter, cores int, files map[string]string, spec *HarnessAgentSpec) *testGateRun {
	t.Helper()
	run := newTestGateRunWith(t, files, router.harnessScriptedRouter, &HarnessArgs{Router: router, Settings: testWholeHeadSettings()}, spec, HarnessToolAgentLaunch)
	run.showRefusals(t)
	id := NewId()
	source := HarnessHostSource{Local: true, SidecarId: id, Enclave: true, Allowed: func(context.Context) bool { return true },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			sample := testHarnessHostSample(run.world.clock, id)
			sample.Physical, sample.Logical = cores, cores
			return &sample, nil
		}}
	pool, err := NewHarnessHostPool(run.world.harness.settings.Hosts, run.world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	run.world.harness.hosts = pool
	return run
}

// Says what became of each call of the run and its children, where the test fails and one was refused: a script goes on.
func (self *testGateRun) showRefusals(t *testing.T) {
	t.Helper()
	var stateLock sync.Mutex
	var calls []string
	failed := false
	subscription := self.agent.Subscribe(func(event *HarnessEvent) {
		if event.Type != HarnessEventToolExecutionEnd {
			return
		}
		var isError bool
		var call string
		event.Decode("isError", &isError)
		event.Decode("toolCallId", &call)
		stateLock.Lock()
		defer stateLock.Unlock()
		if isError {
			calls, failed = append(calls, fmt.Sprintf("%s %s: %s", event.Agent, call, event.Field("result"))), true
		} else {
			calls = append(calls, fmt.Sprintf("%s %s", event.Agent, call))
		}
	})
	t.Cleanup(func() {
		subscription()
		stateLock.Lock()
		defer stateLock.Unlock()
		if t.Failed() && failed {
			t.Logf("calls, and why some were refused:\n%s", strings.Join(calls, "\n"))
		}
	})
}

// Hears each helper of the agent's as it ends.
func (self *testGateRun) helped(t *testing.T) <-chan struct{} {
	t.Helper()
	helped := make(chan struct{}, 64)
	t.Cleanup(func() { SetTestHooks(nil) })
	SetTestHooks(&TestHooks{Barrier: func(name, key string) {
		if name == "harness.idle.helped" && key == self.agent.id.String() {
			if help := self.agent.idleHelp.Load(); help != nil {
				help.stateLock.Lock()
				t.Logf("a helper ended: %d whole tests ran, %d failures and %d sets of attempts wait to be told", help.counts.testCount, len(help.failures), len(help.attempts))
				help.stateLock.Unlock()
			}
			helped <- struct{}{}
		}
	}})
	return helped
}

// Waits until no command and no helper of the run holds a core or waits for one.
func (self *testGateRun) quiet(ctx context.Context, t *testing.T, helped <-chan struct{}) {
	pool := self.world.harness.hosts
	for ctx.Err() == nil {
		pool.stateLock.Lock()
		open, changed := len(pool.queue), pool.changed
		for _, host := range pool.hosts {
			open += len(host.active)
		}
		pool.stateLock.Unlock()
		if open != 0 {
			testLaterItemWait(ctx, t, changed)
			continue
		}
		help := self.agent.idleHelp.Load()
		if help == nil {
			return
		}
		help.stateLock.Lock()
		running := help.running
		help.stateLock.Unlock()
		if !running {
			return
		}
		testLaterItemWait(ctx, t, helped)
	}
}

// Makes a pipe in the container's home. A command that opens it waits for the test's own end, and the test for its.
func (self *testGateRun) pipe(t *testing.T, name string) string {
	t.Helper()
	file := filepath.Join(self.container.root, "home", name)
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// A bash call.
func testIdleBash(t *testing.T, id, command string) [3]string {
	t.Helper()
	data, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatal(err)
	}
	return [3]string{id, harnessToolBash, string(data)}
}

// A plan of two first-pass steps in these states.
func testIdlePlan(t *testing.T, login, notes AgentWorkState) [3]string {
	t.Helper()
	plan, err := json.Marshal(map[string]any{"goal": "Make the login tests pass", "done": "TestLogin and TestLogout pass", "first_pass": []string{"login", "notes"},
		"estimate": 10, "deadline": "60 minutes", "steps": []map[string]any{
			{"id": "login", "title": "Fix the login", "state": login, "makes": []string{"login.py"}, "estimate": 8},
			{"id": "notes", "title": "Write the notes", "state": notes, "makes": []string{"notes.md"}, "estimate": 2},
		}})
	if err != nil {
		t.Fatal(err)
	}
	return [3]string{"plan-" + string(login) + "-" + string(notes), AgentToolWorkPlan, string(plan)}
}

// DUE-21. Once a first-pass step is done and others are open, idle cores run the whole test on a copy of the files. A
// command of the first pass takes the one core back at once, the test runs again when there is room, and the agent is
// told of its failure once. The run's repository holds nothing of it.
func TestHarnessDeadlineIdleCoresTestTheFirstPass(t *testing.T) {
	const test = `if [ -e "$HOME/hold" ]; then echo > "$HOME/held"; cat "$HOME/gate"; fi; ` + testGateTest
	const told = "ran the run's whole test on a copy of the files"
	broken := strings.Replace(testGateFixed, "def logout(name):\n    return 200", "def logout(name):\n    return 500", 1)
	router := &testIdleRouter{harnessScriptedRouter: newHarnessScriptedRouter(t), runs: map[Id]*harnessScriptedRouter{}}
	router.before = func(context.Context, int) {}
	run := newTestIdleRun(t, router, 1, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests}, &HarnessAgentSpec{Test: test})
	held, helped := run.pipe(t, "held"), run.helped(t)
	run.pipe(t, "gate")
	hold := filepath.Join(run.container.root, "home", "hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var objects string
	router.before = func(ctx context.Context, index int) {
		switch index {
		case 2:
			objects = run.git(t, "count-objects")
		case 3:
			// the whole test has begun, and holds the only core
			opened := make(chan error, 1)
			go func() {
				_, err := os.ReadFile(held)
				opened <- err
			}()
			select {
			case err := <-opened:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(60 * time.Second):
				t.Error("no idle core ran the whole test")
			}
			if now := run.git(t, "count-objects"); now != objects {
				t.Errorf("the repository held %q before the test began and %q after", objects, now)
			}
		case 4, 5:
			// The command that let the test go is a job once it waited for the core, so the model is asked again beside it.
			// The test runs again from the turn that finds the core free, and nothing takes it while that call is held.
			run.quiet(ctx, t, helped)
		}
	}
	router.script(
		harnessToolsCall(testIdlePlan(t, AgentWorkDoing, AgentWorkTodo)),
		harnessToolsCall(testGateWrite(t, "break", [2]string{"login.py", broken})),
		harnessToolsCall(testIdlePlan(t, AgentWorkDone, AgentWorkDoing)),
		harnessToolsCall(testIdleBash(t, "let-go", `rm "$HOME/hold"`)),
		harnessToolsCall(testIdlePlan(t, AgentWorkDone, AgentWorkDoing)),
		harnessToolsCall(testGateWrite(t, "notes", [2]string{"notes.md", "The notes\n"})),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed})),
		harnessToolsCall(testIdlePlan(t, AgentWorkDone, AgentWorkDone)),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	if results := run.results(t); len(results) != 1 || results[0].Stage != "delivered" {
		t.Fatalf("delivered %+v", results)
	}
	run.checkNoCopies(t)
	counts := []int{}
	for index := range router.made() {
		counts = append(counts, strings.Count(router.read(t, index), told))
	}
	if len(counts) != 9 || counts[3] != 0 || counts[4] != 0 || counts[8] != 1 {
		t.Errorf("its calls were told %v times of the failed test", counts)
	}
	if last := router.read(t, 8); !strings.Contains(last, "test_login.TestLogout") {
		t.Errorf("the agent was not shown which test failed: %s", last)
	}
}

// DUE-21, §7.8. A command in the container closes private reads to a run. So no helper runs one before the agent has.
func TestHarnessDeadlineIdleCoresLeaveAnUnusedContainer(t *testing.T) {
	router := &testIdleRouter{harnessScriptedRouter: newHarnessScriptedRouter(t), runs: map[Id]*harnessScriptedRouter{}}
	router.before = func(context.Context, int) {}
	run := newTestIdleRun(t, router, 16, map[string]string{"login.py": testGateFixed, "test_login.py": testGateTests}, &HarnessAgentSpec{Test: testGateTest})
	router.before = func(_ context.Context, index int) {
		if index != 2 && index != 3 {
			return
		}
		used := slices.Contains(run.agent.run.TaintReasons(), harnessContainerTaint)
		if used != (index == 3) || (run.agent.idleHelp.Load() != nil) != used {
			t.Errorf("before call %d the run used the container: %t, and has a helper: %t", index, used, run.agent.idleHelp.Load() != nil)
		}
	}
	router.script(
		harnessToolsCall(testIdlePlan(t, AgentWorkDoing, AgentWorkTodo)),
		harnessToolsCall(testIdlePlan(t, AgentWorkDone, AgentWorkDoing)),
		harnessToolsCall(testGateWrite(t, "notes", [2]string{"notes.md", "The notes\n"})),
		harnessToolsCall(testIdlePlan(t, AgentWorkDone, AgentWorkDone)),
		harnessTextCall("The notes are written."),
	)
	harnessPromptIdle(t, run.agent, "Write the notes")
	run.checkNoCopies(t)
}

// DUE-21. While the step's command waits for the key a long build holds, two attempts at it work in copies of their
// own. The one that changed a test to pass is not kept. The other is: its change goes into the files where nothing
// changed them since, and otherwise the agent's own work stands and it is shown the change.
func TestHarnessDeadlineIdleCoresAttemptAWaitingStep(t *testing.T) {
	own := strings.Replace(testGateCode, "return 500", "return 404", 1)
	for _, moved := range []bool{false, true} {
		model := testHarnessAttemptsModel()
		model.Amplifiers.ParallelAttempts = 3
		model.policyModel.amplifiers = model.Amplifiers
		router := &testIdleRouter{harnessScriptedRouter: newHarnessScriptedRouter(t, model), runs: map[Id]*harnessScriptedRouter{}}
		router.before = func(context.Context, int) {}
		run := newTestIdleRun(t, router, 16, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests},
			&HarnessAgentSpec{Test: testGateTest, Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: harnessRunBudgetTestWorstCase * 64}})
		// an uncommitted file of the person's keeps the prompt itself from starting with attempts
		run.write(t, harnessAttemptSource, "notes.txt", "Mine\n")
		build, helped := run.pipe(t, "build"), run.helped(t)
		for _, change := range [][2]string{{"login.py", testGateFixed}, {"test_login.py", strings.Replace(testGateTests, "login(\"dana\"), 200", "login(\"dana\"), 500", 1)}} {
			attempt := newHarnessScriptedRouter(t)
			attempt.script(
				harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}, testGateWrite(t, "write", change),
					[3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}),
				harnessTextCall("Done."),
			)
			router.attempts = append(router.attempts, attempt)
		}
		wire := testIdleBash(t, "wire", "python3 -c pass")
		rest := []*harnessScriptedCall{}
		if moved {
			wire = testGateWrite(t, "wire", [2]string{"login.py", own})
			rest = append(rest, harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed})))
		}
		var found string
		router.before = func(ctx context.Context, index int) {
			if index == 3 {
				data, err := os.ReadFile(filepath.Join(run.container.Workspace(), "login.py"))
				if err != nil {
					t.Error(err)
				}
				found = string(data)
			}
		}
		router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, testGatePlan(t, false)}),
			harnessToolsCall(testIdleBash(t, "look", "cat notes.txt")),
			harnessToolsCall(testIdleBash(t, "build", `cat "$HOME/build"`), wire),
		)
		router.script(append(rest, harnessToolsCall([3]string{"done", AgentToolWorkPlan, testGatePlan(t, true)}), harnessTextCall("The login is fixed."))...)

		harnessPromptIdle(t, run.agent, "Make the login tests pass")
		for waits := false; !waits; {
			events := run.log.until(t, HarnessEventWait)
			record := events[len(events)-1].Wait()
			waits = record.Row == "K-19" && record.CallId == "wire" && record.Phase == HarnessWaitPhaseStart
		}
		run.world.clock.Advance(run.world.harness.settings.Deadline.IdleWait)
		testLaterItemWait(t.Context(), t, helped)
		for settled := 0; settled < 2; {
			events := run.log.until(t, HarnessEventAgentSettled)
			if last := events[len(events)-1]; last.Agent == run.agent.id.String() {
				t.Fatal("the agent settled before the attempts at its step")
			}
			settled++
		}
		// the attempts' last work reports wait for the clock, and closing them waits for the reports
		run.world.clock.Advance(time.Second)
		if err := os.WriteFile(build, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		var attempts []HarnessAttempt
		delivered := false
		for ended := false; !ended; {
			events := run.log.until(t, HarnessEventAgentSettled)
			for _, event := range events {
				if event.Agent != run.agent.id.String() {
					continue
				}
				var result HarnessPassResult
				switch event.Type {
				case HarnessEventAgentEnd:
					event.Decode("attempts", &attempts)
				case HarnessEventFirstPass:
					delivered = event.Decode("first_pass", &result) && result.Stage == "delivered"
				}
			}
			ended = events[len(events)-1].Agent == run.agent.id.String()
		}
		run.checkNoCopies(t)
		statuses := []string{}
		for _, attempt := range attempts {
			statuses = append(statuses, attempt.Status)
			if attempt.NanoUsd == 0 || attempt.Run == (Id{}) {
				t.Errorf("moved %t: an attempt's receipt is %+v", moved, attempt)
			}
		}
		slices.Sort(statuses)
		want, stood, told := []string{"failed", "selected"}, testGateFixed, "Its change is in the workspace now."
		if moved {
			want, stood, told = []string{"failed", "passed"}, own, "its change is not in the workspace."
		}
		if !slices.Equal(statuses, want) || found != stood || !delivered {
			t.Fatalf("moved %t: the attempts ended %v, the login was\n%s\nand delivered is %t", moved, statuses, found, delivered)
		}
		note := router.read(t, 3)
		if strings.Contains(router.read(t, 2), "an attempt at it") || !strings.Contains(note, told) || strings.Contains(note, "+    return 200") != moved {
			t.Fatalf("moved %t: the agent was told %s", moved, note)
		}
		if tests := run.git(t, "diff", "--name-only"); strings.Contains(tests, "test_login.py") {
			t.Fatalf("moved %t: an attempt changed the run's tests", moved)
		}
	}
}

// DUE-21. A run that waits for a child or a job ends its turns, and is woken with the same first pass open. What idle
// cores did for that pass still counts: the same files are not tested again, nor more often than the setting allows.
func TestHarnessDeadlineIdleCoresCountOverTheFirstPass(t *testing.T) {
	const test = `echo ran >> "$HOME/runs"; ` + testGateTest
	router := &testIdleRouter{harnessScriptedRouter: newHarnessScriptedRouter(t), runs: map[Id]*harnessScriptedRouter{}}
	router.before = func(context.Context, int) {}
	run := newTestIdleRun(t, router, 16, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests}, &HarnessAgentSpec{Test: test})
	helped := run.helped(t)
	router.before = func(ctx context.Context, index int) {
		if index < 3 || 5 < index {
			return
		}
		run.quiet(ctx, t, helped)
		runs, err := os.ReadFile(filepath.Join(run.container.root, "home", "runs"))
		if err != nil || strings.Count(string(runs), "ran") != 1 {
			t.Errorf("before call %d idle cores had run the whole test: %q, %v", index, runs, err)
		}
		// as at the end of the turns, whose next ones find no helper
		run.agent.endIdleHelp(ctx)
	}
	router.script(
		harnessToolsCall(testIdlePlan(t, AgentWorkDoing, AgentWorkTodo)),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed})),
		harnessToolsCall(testIdlePlan(t, AgentWorkDone, AgentWorkDoing)),
		harnessToolsCall(testIdleBash(t, "look", "cat login.py")),
		harnessToolsCall(testIdleBash(t, "again", "cat login.py")),
		harnessToolsCall(testGateWrite(t, "notes", [2]string{"notes.md", "The notes\n"})),
		harnessToolsCall(testIdlePlan(t, AgentWorkDone, AgentWorkDone)),
		harnessTextCall("The login is fixed."),
	)
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	if results := run.results(t); len(results) != 1 || results[0].Stage != "delivered" {
		t.Fatalf("delivered %+v", results)
	}
	run.checkNoCopies(t)
}

// An attempt's clone of a copy of the files, with these files written in it.
func (self *testGateRun) attempt(t *testing.T, copied *harnessIdleCopy, files ...[2]string) *harnessAttempt {
	t.Helper()
	id := NewId()
	item := &harnessAttempt{dir: "/tmp/ur-attempt-" + hex.EncodeToString(id.Bytes())}
	if _, err := self.agent.idleCommand(t.Context(), harnessAttemptSource, fmt.Sprintf(harnessIdleAttemptCommand, item.dir, copied.directory, copied.commit)); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		self.write(t, item.dir, file[0], file[1])
	}
	return item
}

// DUE-21, §35.18. The checks alone decide an attempt, so one that changed what the tests run, or added a file that runs
// before them and can answer for them, is not kept. One that adds a test of its own is.
func TestHarnessDeadlineIdleAttemptsLeaveTheTestsAlone(t *testing.T) {
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests, "package.json": `{"scripts":{"test":"python3 -m unittest"}}`})
	copied, err := run.agent.copyIdle(t.Context(), strings.TrimSpace(run.git(t, "rev-parse", "HEAD")))
	if err != nil {
		t.Fatal(err)
	}
	attempts := &harnessIdleAttempts{copied: *copied}
	for _, test := range []struct {
		name, text string
		kept       bool
	}{
		{name: "login.py", text: testGateFixed, kept: true},
		{name: "test_extra.py", text: testGateTests, kept: true},
		{name: "test_login.py", text: "import unittest\n"},
		{name: "package.json", text: `{"scripts":{"test":"true"}}`},
		{name: "conftest.py", text: "collect_ignore = [\"test_login.py\"]\n"},
		{name: "tests/__init__.py", text: "import sys\n"},
	} {
		if _, err := run.agent.idleChange(t.Context(), attempts, run.attempt(t, copied, [2]string{test.name, test.text})); (err == nil) != test.kept {
			t.Errorf("an attempt that wrote %s answered %v", test.name, err)
		}
	}
}

// DUE-21, §35.18. A change goes into the run's files whole or not at all. A folder that takes no file fails it after git
// removed the login it replaces, which then stands again. A person's stop doesn't cut it half way.
func TestHarnessDeadlineIdleAttemptAppliesWhole(t *testing.T) {
	run := newTestGateRun(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests, "docs/keep.md": "Keep\n"})
	ctx, agent := t.Context(), run.agent
	copied, err := agent.copyIdle(ctx, strings.TrimSpace(run.git(t, "rev-parse", "HEAD")))
	if err != nil {
		t.Fatal(err)
	}
	attempts := &harnessIdleAttempts{copied: *copied}
	item := run.attempt(t, copied, [2]string{"login.py", testGateFixed}, [2]string{"docs/new.md", "New\n"})
	change, err := agent.idleChange(ctx, attempts, item)
	if err != nil {
		t.Fatal(err)
	}
	docs := filepath.Join(run.container.Workspace(), "docs")
	t.Cleanup(func() { os.Chmod(docs, 0o700) })
	if err := os.Chmod(docs, 0o500); err != nil {
		t.Fatal(err)
	}
	outcome, err := agent.applyIdle(ctx, attempts, item, change)
	if err != nil || outcome != "failed" {
		t.Fatalf("a change that can't be written came to %q, %v", outcome, err)
	}
	if left := run.git(t, "status", "--porcelain"); left != "" {
		t.Fatalf("a change that failed left %q", left)
	}
	if err := os.Chmod(docs, 0o700); err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if outcome, err = agent.applyIdle(stopped, attempts, item, change); err != nil || outcome != "applied" {
		t.Fatalf("the change came to %q, %v", outcome, err)
	}
	want := " M login.py\n?? docs/new.md\n"
	if left := run.git(t, "status", "--porcelain"); left != want {
		t.Fatalf("the change left %q", left)
	}
	if outcome, err = agent.applyIdle(ctx, attempts, item, change); err != nil || outcome != "changed" {
		t.Fatalf("a second time the change came to %q, %v", outcome, err)
	}
	if left := run.git(t, "status", "--porcelain"); left != want {
		t.Fatalf("a second time the change left %q", left)
	}
}
