//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http && !js && !sdk_mobile_bind

// Later items at once over a real repository (DESIGN-COMPUTE §35.7): the clones, the merges, the checks and the
// branches are the product's own, run by the enclave stand-in of harness_process_container_hooks.go.
package sidecar

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Answers the parent from its own script and each item's child from that item's. before runs ahead of each call, with
// the item's name, empty for the parent, and the number of calls it already made.
type testLaterItemsRouter struct {
	*harnessScriptedRouter
	items  map[string]*harnessScriptedRouter
	before func(ctx context.Context, item string, index int)
}

// See harnessScriptedRouter.Infer.
func (self *testLaterItemsRouter) Infer(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
	data, err := json.Marshal(request.Messages)
	if err != nil {
		return nil, err
	}
	router, name := self.harnessScriptedRouter, ""
	if text := string(data); strings.Contains(text, "a copy of the run's last checkpoint") {
		for item, own := range self.items {
			if strings.Contains(text, "Do the item "+item+" ") {
				router, name = own, item
			}
		}
	}
	self.before(ctx, name, len(router.made()))
	return router.Infer(ctx, request)
}

// Waits for ready, or for the call to be given up, and fails the test past its guard.
func testLaterItemWait(ctx context.Context, t *testing.T, ready <-chan struct{}) {
	select {
	case <-ready:
	case <-ctx.Done():
	case <-time.After(testScaled(60 * time.Second)):
		t.Error("what a later step waits for never came")
	}
}

// A later step, done by a child where child is set, which makes one file.
type testLaterItem struct {
	name     string
	makes    string
	estimate int
	child    bool
	// The step it builds on, and whether the agreed list only offers it.
	after string
	offer bool
}

// A plan of the login's first pass and these later items, in this order.
func testLaterItemsPlan(t *testing.T, done bool, items ...testLaterItem) [3]string {
	t.Helper()
	state := map[bool]string{false: "doing", true: "done"}[done]
	steps := []map[string]any{{"id": "login", "title": "Fix the login", "state": state, "makes": []string{"login.py"}, "estimate": 8}}
	later := []map[string]any{}
	for _, item := range items {
		kind := map[bool]string{false: agentWorkIntentDo, true: agentWorkIntentOffer}[item.offer]
		later = append(later, map[string]any{"text": "Add " + item.name, "kind": kind, "why": "Agreed for later"})
		step := map[string]any{"id": item.name, "title": "Add " + item.name, "state": "todo", "pass": "later", "makes": []string{item.makes}, "estimate": item.estimate}
		if item.after != "" {
			step["after"] = []string{item.after}
		}
		if item.child {
			step["agent"] = map[string]any{"model": harnessTestModel, "instructions": "Do the item " + item.name + " now.", "tools": []string{harnessToolBash}}
		}
		steps = append(steps, step)
	}
	plan, err := json.Marshal(map[string]any{"goal": "Make the login tests pass", "done": "TestLogin and TestLogout pass", "first_pass": []string{"login"},
		"estimate": 8, "deadline": "60 minutes", "later": later, "steps": steps})
	if err != nil {
		t.Fatal(err)
	}
	return [3]string{"plan-" + state, AgentToolWorkPlan, string(plan)}
}

// Declares a run's tools in one system message. The test journal takes the last one for the whole head, so where agent_launch
// makes the head two, a run would be offered only the tools of the second.
func testWholeHeadSettings() *HarnessSettings {
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 0
	return settings
}

// A run whose first pass fixes the login, and the scripts of its items' children.
func newTestLaterItemsRun(t *testing.T, items ...testLaterItem) (*testGateRun, *testLaterItemsRouter) {
	t.Helper()
	router := &testLaterItemsRouter{harnessScriptedRouter: newHarnessScriptedRouter(t), items: map[string]*harnessScriptedRouter{}, before: func(context.Context, string, int) {}}
	run := newTestGateRunWith(t, map[string]string{"login.py": testGateCode, "test_login.py": testGateTests}, router.harnessScriptedRouter,
		&HarnessArgs{Router: router, Settings: testWholeHeadSettings()}, &HarnessAgentSpec{Test: testGateTest}, HarnessToolAgentLaunch)
	run.showRefusals(t)
	// A child's last work report waits out its interval on the fake clock, and closing the child waits for it.
	t.Cleanup(run.agent.Subscribe(func(event *HarnessEvent) {
		if event.Type == HarnessEventAgentSettled && event.Agent != run.agent.id.String() {
			go run.world.clock.Advance(time.Second)
		}
	}))
	for _, item := range items {
		router.items[item.name] = newHarnessScriptedRouter(t)
	}
	router.script(
		harnessToolsCall(testLaterItemsPlan(t, false, items...)),
		harnessToolsCall(testGateWrite(t, "fix", [2]string{"login.py", testGateFixed})),
		harnessToolsCall(testLaterItemsPlan(t, true, items...)),
		harnessTextCall("The login is fixed."),
	)
	return run, router
}

// A child's turn that makes one file: it says what it does before it writes, as each run that may write must.
func testLaterItemWork(t *testing.T, item, makes string, write [3]string) *harnessScriptedCall {
	t.Helper()
	report := func(state AgentWorkState) [3]string {
		plan, err := json.Marshal(map[string]any{"goal": "Add " + item, "done": makes + " stands", "first_pass": []string{item}, "estimate": 1, "deadline": "10 minutes",
			"steps": []map[string]any{{"id": item, "title": "Add " + item, "state": state, "makes": []string{makes}, "estimate": 1}}})
		if err != nil {
			t.Fatal(err)
		}
		return [3]string{item + "-" + string(state), AgentToolWorkPlan, string(plan)}
	}
	return harnessToolsCall(report(AgentWorkDoing), write, report(AgentWorkDone))
}

// The next result of a later item.
func (self *testGateRun) nextLaterResult(t *testing.T) HarnessPassResult {
	t.Helper()
	events := self.log.until(t, HarnessEventLaterStep)
	var result HarnessPassResult
	if !events[len(events)-1].Decode("later_step", &result) {
		t.Fatal("a later item's event holds no result")
	}
	return result
}

// Fails where a folder of an item's stayed behind once the agent is idle.
func (self *testGateRun) checkNoCopies(t *testing.T) {
	t.Helper()
	if err := self.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left, err := filepath.Glob(filepath.Join(self.container.root, "tmp", "*")); err != nil || len(left) != 0 {
		t.Fatalf("the items left %v behind: %v", left, err)
	}
}

// DUE-4, DUE-5. Two children work at once, each in its own copy of the last checkpoint. Their items are kept one at a
// time in the order they end, merged and checked together: the second passes alone and fails beside the first, so it is
// only tried. A third waits for a place, and starts from the checkpoint with the first item in it.
func TestHarnessDeadlineLaterItemsAtOnce(t *testing.T) {
	run, router := newTestLaterItemsRun(t, testLaterItem{name: "flags", makes: "flags.py", estimate: 3, child: true},
		testLaterItem{name: "guard", makes: "test_guard.py", estimate: 2, child: true}, testLaterItem{name: "docs", makes: "docs.md", estimate: 1, child: true})
	run.world.harness.settings.Deadline.LaterItemCount = 2
	started := map[string]chan struct{}{"flags": make(chan struct{}), "guard": make(chan struct{})}
	flagsKept, guardTried := make(chan struct{}), make(chan struct{})
	router.before = func(ctx context.Context, item string, index int) {
		switch {
		case started[item] != nil && index == 0:
			close(started[item])
			for _, other := range started {
				testLaterItemWait(ctx, t, other)
			}
		case item == "guard" && index == 1:
			testLaterItemWait(ctx, t, flagsKept)
		case item == "docs" && index == 1:
			testLaterItemWait(ctx, t, guardTried)
		}
	}
	guard := "import os\nimport unittest\n\n\nclass TestGuard(unittest.TestCase):\n    def test_answer(self):\n        self.assertFalse(os.path.exists(\"flags.py\"))\n"
	router.items["flags"].script(testLaterItemWork(t, "flags", "flags.py", testGateWrite(t, "flags", [2]string{"flags.py", "STRICT = True\n"})), harnessTextCall("The flags stand."))
	router.items["guard"].script(testLaterItemWork(t, "guard", "test_guard.py", testGateWrite(t, "guard", [2]string{"test_guard.py", guard})), harnessTextCall("The guard stands."))
	router.items["docs"].script(testLaterItemWork(t, "docs", "docs.md", [3]string{"docs", harnessToolBash, `{"command":"cp flags.py docs.md"}`}), harnessTextCall("The docs stand."))
	router.script(harnessTextCall("Noted."), harnessTextCall("Noted."), harnessTextCall("Noted."))

	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	flags := run.nextLaterResult(t)
	close(flagsKept)
	tried := run.nextLaterResult(t)
	close(guardTried)
	docs := run.nextLaterResult(t)
	if flags.Stage != "kept" || flags.Index != 1 {
		t.Fatalf("the first item came to %+v", flags)
	}
	if tried.Stage != "tried, not kept" || tried.Index != 2 || !strings.Contains(tried.Detail, "tests failed") {
		t.Fatalf("the item that fails beside the first came to %+v", tried)
	}
	if docs.Stage != "kept" || docs.Index != 3 {
		t.Fatalf("the item that waited came to %+v", docs)
	}
	run.checkNoCopies(t)
	if held := strings.Fields(run.git(t, "ls-tree", "--name-only", docs.Branch)); strings.Join(held, " ") != ".gitignore docs.md flags.py login.py test_login.py" {
		t.Fatalf("the last checkpoint holds %v", held)
	}
	if held := run.git(t, "show", docs.Branch+":docs.md"); held != "STRICT = True\n" {
		t.Fatalf("the last item did not start from the first's: %q", held)
	}
	if held := run.git(t, "show", tried.Branch+":test_guard.py"); held != guard {
		t.Fatalf("the tried branch lost the item's file: %q", held)
	}
	if state := strings.TrimSpace(run.git(t, "status", "--porcelain")); state != "M login.py" {
		t.Fatalf("an item wrote in the person's checkout: %q", state)
	}
}

// DUE-5. The agent's own item goes on beside a child's, and passes over the child's in the agreed order. The child's
// item ended first, so it is kept first and the agent's own is merged onto it, or is only tried where both wrote the
// same lines.
func TestHarnessDeadlineLaterItemBesideOwn(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		run, router := newTestLaterItemsRun(t, testLaterItem{name: "guide", makes: "guide.md", estimate: 2, child: true}, testLaterItem{name: "notes", makes: "notes.md", estimate: 1})
		steers := harnessCollect(t, run.agent)
		own := make(chan struct{})
		router.before = func(ctx context.Context, item string, index int) {
			switch {
			case item == "guide" && index == 1:
				testLaterItemWait(ctx, t, own)
			case item == "" && index == 4:
				// the agent's own item is in hand, and the child's answer comes while it is
				close(own)
				for waiting := false; !waiting; {
					steers.until(t, HarnessEventQueueUpdate)
					steering, _ := run.agent.queues()
					waiting = len(steering) != 0
				}
			}
		}
		name := map[bool]string{false: "notes.md", true: "guide.md"}[conflict]
		router.items["guide"].script(testLaterItemWork(t, "guide", "guide.md", testGateWrite(t, "guide", [2]string{"guide.md", "The guide\n"})), harnessTextCall("The guide stands."))
		router.script(harnessToolsCall(testGateWrite(t, "notes", [2]string{name, "The notes\n"})), harnessTextCall("The notes stand."))

		harnessPromptIdle(t, run.agent, "Make the login tests pass")
		guide, notes := run.nextLaterResult(t), run.nextLaterResult(t)
		if guide.Stage != "kept" || guide.Index != 1 || notes.Index != 2 {
			t.Fatalf("conflict %t: the items came to %+v and %+v", conflict, guide, notes)
		}
		run.checkNoCopies(t)
		if held := run.git(t, "show", notes.Branch+":"+name); held != "The notes\n" {
			t.Fatalf("conflict %t: the agent's own item left %q", conflict, held)
		}
		if conflict {
			if notes.Stage != "tried, not kept" || notes.Detail != harnessLaterConflict {
				t.Fatalf("an item over the same lines came to %+v", notes)
			}
			continue
		}
		if notes.Stage != "kept" || run.git(t, "show", notes.Branch+":guide.md") != "The guide\n" {
			t.Fatalf("the agent's own item came to %+v", notes)
		}
	}
}

// DUE-5, §35.6. An item the agreed list only offers is the person's to take: the harness starts no child on it, though its
// step names one.
func TestHarnessDeadlineLaterItemOffered(t *testing.T) {
	run, router := newTestLaterItemsRun(t, testLaterItem{name: "guide", makes: "guide.md", estimate: 2, child: true, offer: true})
	router.items["guide"].script(testLaterItemWork(t, "guide", "guide.md", testGateWrite(t, "guide", [2]string{"guide.md", "The guide\n"})), harnessTextCall("The guide stands."))
	router.script(harnessTextCall("Noted."))
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	if results := run.results(t); len(results) != 1 || results[0].Stage != "delivered" {
		t.Fatalf("the run came to %+v", results)
	}
	run.checkNoCopies(t)
	if calls := len(router.items["guide"].made()); calls != 0 || len(run.agent.delivery.beside) != 0 {
		t.Fatalf("an offer had a child that made %d calls", calls)
	}
}

// DUE-5, §35.7. The agent's own item that builds on one only tried has nothing to stand on, so the run ends without it.
func TestHarnessDeadlineLaterItemOnTried(t *testing.T) {
	run, router := newTestLaterItemsRun(t, testLaterItem{name: "guide", makes: "test_guide.py", estimate: 2, child: true},
		testLaterItem{name: "notes", makes: "notes.md", estimate: 1, after: "guide"})
	guide := "import unittest\n\n\nclass TestGuide(unittest.TestCase):\n    def test_guide(self):\n        self.fail()\n"
	router.items["guide"].script(testLaterItemWork(t, "guide", "test_guide.py", testGateWrite(t, "guide", [2]string{"test_guide.py", guide})), harnessTextCall("The guide stands."))
	router.script(harnessTextCall("Noted."), harnessTextCall("The notes stand."))
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	if tried := run.nextLaterResult(t); tried.Stage != "tried, not kept" {
		t.Fatalf("the first item came to %+v", tried)
	}
	run.checkNoCopies(t)
	calls := router.made()
	if len(calls) != 5 {
		t.Fatalf("the agent made %d calls", len(calls))
	}
	if results := run.agent.delivery.results; len(results) != 2 {
		t.Fatalf("the run came to %+v", results)
	}
}

// DUE-5. The person's next prompt puts an item under way aside as its child left it, on a branch of its own, and its
// child and copy are gone.
func TestHarnessDeadlineLaterItemPutAside(t *testing.T) {
	run, router := newTestLaterItemsRun(t, testLaterItem{name: "guide", makes: "guide.md", estimate: 2, child: true})
	wrote := make(chan struct{})
	router.before = func(ctx context.Context, item string, index int) {
		if item == "guide" && index == 1 {
			close(wrote)
			<-ctx.Done()
		}
	}
	router.items["guide"].script(testLaterItemWork(t, "guide", "guide.md", testGateWrite(t, "guide", [2]string{"guide.md", "Half a guide\n"})))
	router.script(harnessTextCall("Noted."), harnessTextCall("Noted."), harnessTextCall("Noted."))
	harnessPromptIdle(t, run.agent, "Make the login tests pass")
	select {
	case <-wrote:
	case <-time.After(60 * time.Second):
		t.Fatal("the item's child never wrote its file")
	}
	harnessPromptIdle(t, run.agent, "Say hello")
	guide := run.nextLaterResult(t)
	if guide.Stage != "tried, not kept" || guide.Index != 1 || run.git(t, "show", guide.Branch+":guide.md") != "Half a guide\n" {
		t.Fatalf("the item came to %+v", guide)
	}
	run.checkNoCopies(t)
	run.world.harness.stateLock.Lock()
	defer run.world.harness.stateLock.Unlock()
	if count := len(run.world.harness.agents); count != 1 {
		t.Fatalf("%d agents are open after the item was put aside", count)
	}
}
