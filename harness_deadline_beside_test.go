//go:build !ios_extension && !sidecar_http && !js && !android && !ios && !sdk_mobile_bind

// Later items at once on a device, whose files are copied rather than cloned (DESIGN-COMPUTE §35.7).
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Hands a test each turn's start, on the turn's own goroutine.
type testTurnStartHook func(agent *harnessAgent)

// Hands over the agent whose turn starts.
func (self testTurnStartHook) TurnStart(agent HarnessAgent) {
	self(agent.(*harnessAgent))
}

// Nothing is told of a turn's end.
func (self testTurnStartHook) TurnEnd(HarnessAgent) {}

// Nothing is told of a slow call.
func (self testTurnStartHook) ToolCallSlow(HarnessAgent, string, string) {}

// A delivered run on a device whose children's items ended or still work, with the agreed items of these names.
type testLaterDevice struct {
	world *harnessTestWorld
	agent *harnessAgent
}

// An agent on its way to a deadline, whose scope leaves the work of names for later.
func newTestLaterDevice(t *testing.T, names ...string) *testLaterDevice {
	t.Helper()
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.startAmplifier()
	agent.delivery.checkpoint = "first"
	scope := &agentWorkIntent{}
	for _, name := range names {
		scope.Later = append(scope.Later, agentWorkLaterItem{Text: name, Kind: agentWorkIntentDo})
	}
	agent.deadline.lock.Lock()
	agent.deadline.scope = scope
	agent.deadline.lock.Unlock()
	return &testLaterDevice{world: world, agent: agent}
}

// An item whose child wrote one file in its own copy.
func (self *testLaterDevice) item(t *testing.T, name, file, text string) *harnessLaterItem {
	t.Helper()
	files, digests, err := self.agent.copyWorkspace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.WriteFile(file, []byte(text)); err != nil {
		t.Fatal(err)
	}
	child := self.world.agent(t, nil).(*harnessAgent)
	child.amplifier.files = map[string]bool{file: true}
	return &harnessLaterItem{item: agentWorkLaterItem{Text: name, Kind: agentWorkIntentDo}, step: AgentWorkStep{Id: name, Title: name, Makes: []string{file}},
		launch: name, child: child, copied: harnessLaterCopy{files: &harnessWorkspaceRef{workspace: files, owners: 1}, nameDigests: digests}}
}

// The run's checked outputs, in the order they were journaled.
func (self *testLaterDevice) outputs(t *testing.T) []*HarnessJournalNode {
	t.Helper()
	nodes, err := (&harnessTestRunReader{journal: self.world.journal}).Nodes(t.Context(), self.agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(nodes, func(node *HarnessJournalNode) bool {
		return node.Entry.Type() != HarnessPiEntryCustom || node.Entry.object.str("customType") != "ur_checked_outputs"
	})
}

// DUE-5, DESIGN 7.8. Marks and taint follow the work. An item put aside while its child still worked has no answer that
// carried them, so the run takes them before it journals the child's files.
func TestHarnessDeadlineLaterItemBringsItsMarks(t *testing.T) {
	device := newTestLaterDevice(t, "Index")
	ctx, agent := t.Context(), device.agent
	item := device.item(t, "Index", "index.json", "[]")
	if err := item.child.run.Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	if err := item.child.run.Taint(ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	agent.delivery.beside = []*harnessLaterItem{item}
	if err := agent.leaveLaterItems(ctx); err != nil {
		t.Fatal(err)
	}
	outputs := device.outputs(t)
	if len(outputs) != 1 || len(agent.delivery.results) != 1 || agent.delivery.results[0].Stage != "tried, not kept" {
		t.Fatalf("the item left %d outputs and came to %+v", len(outputs), agent.delivery.results)
	}
	if outputs[0].Marks&HarnessMarkPrivate == 0 || !outputs[0].Tainted {
		t.Fatalf("the child's files are journaled with the marks %v and the taint %t", outputs[0].Marks.Names(), outputs[0].Tainted)
	}
}

// DUE-9. An item put aside while its child still works ends its step with it, so the card of the run that ends there
// marks it. The child's own word, which only a later turn takes, then records nothing more.
func TestHarnessDeadlineLaterItemPutAsideEndsItsStep(t *testing.T) {
	device := newTestLaterDevice(t, "Index")
	ctx, agent := t.Context(), device.agent
	work := &agent.run.work
	work.stateLock.Lock()
	work.current = &agentWorkGoal{revision: 1, goal: "Sort the output", steps: []agentWorkStepState{{step: AgentWorkStep{
		Id: "Index", Title: "Index", State: AgentWorkTodo, Pass: AgentWorkLater, Estimate: 5, Agent: &AgentWorkLaunch{Instructions: "Index it"}}}}}
	work.stateLock.Unlock()
	receipt := &harnessStepReceipt{Goal: 1, Step: "Index", Launch: "first", State: AgentWorkDoing}
	if err := agent.recordStep(ctx, receipt); err != nil {
		t.Fatal(err)
	}
	shown := func() string {
		card := &HarnessRunCard{}
		work.fillCard(card)
		return strings.Join(card.Lines(), "\n")
	}
	const step, mark = "Index · about 5 min", " · tried, not kept"
	if text := shown(); !strings.Contains(text, step) || strings.Contains(text, mark) {
		t.Fatalf("the card of an item under way shows\n%s", text)
	}

	item := device.item(t, "Index", "index.json", "[]")
	item.child.step = receipt
	agent.delivery.beside = []*harnessLaterItem{item}
	if err := agent.leaveLaterItems(ctx); err != nil {
		t.Fatal(err)
	}
	if text := shown(); !strings.Contains(text, step+mark) {
		t.Fatalf("the card of an item put aside shows\n%s", text)
	}

	if err := agent.recordStep(ctx, receipt.finish(AgentWorkFailed)); err != nil {
		t.Fatal(err)
	}
	nodes, err := (&harnessTestRunReader{journal: device.world.journal}).Nodes(ctx, agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	ends := 0
	for _, node := range nodes {
		if node.Entry.Type() == HarnessPiEntryCustom && node.Entry.object.str("customType") == harnessStepEntry {
			ends++
		}
	}
	if ends != 2 {
		t.Fatalf("the step's start and its one end left %d entries", ends)
	}
}

// DUE-5, DESIGN 7.8. Where the run may not take what the child read, since that would cross with its container and no
// person is asked here, nothing of the child's files is read, and the item is still told as tried.
func TestHarnessDeadlineLaterItemHoldsWhatItMayNotTake(t *testing.T) {
	device := newTestLaterDevice(t, "Index")
	ctx, agent := t.Context(), device.agent
	device.world.harness.container = &testHarnessCrossingRole{testHarnessBashContainer: newTestHarnessBashContainer(),
		view: &harnessCrossingView{owner: &Sidecar{}, guest: NewId(), sponsor: NewId(), mode: EnclaveEgressAuto, pin: &bridge.AuthPin{},
			enclave: &protocol.EnclaveFields{EnclaveId: NewId().Bytes(), Name: "studio", Provider: "ur", Shape: "cpu-1", Incarnation: 2}}}
	item := device.item(t, "Index", "index.json", "[]")
	if err := agent.run.Taint(ctx, harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	if err := item.child.run.Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	agent.delivery.ended, item.done = []*harnessLaterItem{item}, true
	if err := agent.settleLaterItems(ctx); err != nil {
		t.Fatal(err)
	}
	results := agent.delivery.results
	if len(results) != 1 || results[0].Stage != "tried, not kept" || results[0].Detail != harnessLaterPrivate || results[0].Branch != "" || !agent.delivery.dropped["Index"] {
		t.Fatalf("the item came to %+v", results)
	}
	if outputs := device.outputs(t); len(outputs) != 0 {
		t.Fatalf("%d outputs hold the child's files", len(outputs))
	}
	if item.copied.files.workspace.usable() == nil {
		t.Fatal("the item's copy is still there")
	}
}

// DUE-5, DESIGN 7.8. A run file that does not take the marks or the taint is no refusal: nothing of the item is read or
// told. It is kept once the file holds them, and not on what memory alone has.
func TestHarnessDeadlineLaterItemWaitsForItsMarks(t *testing.T) {
	device := newTestLaterDevice(t, "Index")
	ctx, agent := t.Context(), device.agent
	item := device.item(t, "Index", "index.json", "[]")
	if err := item.child.run.Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	if err := item.child.run.Taint(ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	agent.delivery.ended, item.done = []*harnessLaterItem{item}, true
	runs, full := agent.run.runs, errors.New("the disk is full")
	for _, fails := range []string{"mark", "taint"} {
		agent.run.runs = &testFullDiskRuns{RunStore: runs.(*RunStore), fails: fails, err: full}
		if err := agent.settleLaterItems(ctx); !errors.Is(err, full) {
			t.Fatalf("with no %s written the item settled with %v", fails, err)
		}
		if outputs := device.outputs(t); len(agent.delivery.ended) != 1 || len(agent.delivery.results) != 0 || len(outputs) != 0 {
			t.Fatalf("%d outputs hold the child's files, and the item came to %+v", len(outputs), agent.delivery.results)
		}
	}
	agent.run.runs = runs
	if err := agent.settleLaterItems(ctx); err != nil {
		t.Fatal(err)
	}
	if results := agent.delivery.results; len(results) != 1 || results[0].Stage != "kept" {
		t.Fatalf("the item came to %+v", results)
	}
	if file, err := runs.Get(agent.run.Id()); err != nil || !file.Tainted || !slices.Contains(file.Marks, "private") {
		t.Fatalf("the run's file holds %+v, %v", file, err)
	}
}

// A run store whose marks or taints reach memory and not the file.
type testFullDiskRuns struct {
	*RunStore
	fails string
	err   error
}

// Marks in memory and fails to write it, or marks as the store does.
func (self *testFullDiskRuns) Mark(ctx context.Context, runId Id, mark string) error {
	if self.fails != "mark" {
		return self.RunStore.Mark(ctx, runId, mark)
	}
	self.markInMemory(runId, mark)
	return self.err
}

// Taints in memory and fails to write it, or taints as the store does.
func (self *testFullDiskRuns) Taint(ctx context.Context, runId Id, reason RunTaintReason) error {
	if self.fails != "taint" {
		return self.RunStore.Taint(ctx, runId, reason)
	}
	self.markTainted(runId, reason)
	return self.err
}

// DUE-5. A journal that fails once the item is in the delivery doesn't have it settled a second time, as only tried.
// One that fails before leaves the item for the end of the run, whose own failure still removes its copy.
func TestHarnessDeadlineLaterItemSettlesOnce(t *testing.T) {
	broken := errors.New("the journal is full")
	for _, kept := range []bool{true, false} {
		device := newTestLaterDevice(t, "Index")
		ctx, agent := t.Context(), device.agent
		item := device.item(t, "Index", "index.json", "[]")
		agent.delivery.ended, item.done = []*harnessLaterItem{item}, true
		fails := map[bool]string{true: harnessPassResultEntry, false: "ur_checked_outputs"}[kept]
		device.world.journal.stateLock.Lock()
		device.world.journal.gate = func(node *HarnessJournalNode) error {
			if node.Entry.Type() == HarnessPiEntryCustom && node.Entry.object.str("customType") == fails {
				return broken
			}
			return nil
		}
		device.world.journal.stateLock.Unlock()
		if err := agent.settleLaterItems(ctx); !errors.Is(err, broken) {
			t.Errorf("kept %t: the item settled with %v", kept, err)
		}
		if left := len(agent.delivery.ended); (left == 0) != kept || agent.deadline.laterTaken != 1-left {
			t.Errorf("kept %t: %d items are left and %d taken", kept, left, agent.deadline.laterTaken)
		}
		if err := agent.leaveLaterItems(ctx); (err == nil) != kept {
			t.Errorf("kept %t: the run's end answered %v", kept, err)
		}
		_, _, err := agent.workspace.ReadFile("index.json", agent.workspace.CapByteCount())
		if (err == nil) != kept || len(agent.delivery.results) != 0 || len(agent.delivery.ended) != 0 {
			t.Errorf("kept %t: the delivery's file is %v, and the results are %+v", kept, err, agent.delivery.results)
		}
		if item.copied.files.workspace.usable() == nil {
			t.Errorf("kept %t: the item's copy is still there", kept)
		}
	}
}

// §49.6. The end of an item's child wakes a run that delivered before. Its item changes that delivery, so the reviewer
// sees it before it is kept, against what the person asked and not the wake's words. One of the hold's two checks stays
// for the wake's own answer, whatever the item came to, so a second item waits on its own branch. An answer that fails
// that last check ends the run, since nothing could judge another.
func TestHarnessDeadlineLaterItemOfAWakeIsReviewed(t *testing.T) {
	const pass = `{"pass":true,"severity":"none","criteria":["Sorted?"],"reasons":[]}`
	const fail = `{"pass":false,"severity":"major","criteria":["Sorted?"],"reasons":[{"criterion":"Sorted?","finding":"It lost a row.","evidence":"out.json"}]}`
	for _, each := range []struct {
		name, detail, end string
		replies           []string
	}{
		{name: "passed", replies: []string{pass, pass}},
		{name: "failed", detail: harnessLaterReviewFailed, replies: []string{fail, pass}},
		{name: "malformed twice", detail: harnessLaterReviewNone, replies: []string{"yes", "yes", pass}},
		{name: "passed, and the answer failed", end: "Didn't pass review", replies: []string{pass, fail}},
	} {
		device := newTestLaterDevice(t, "Sort it", "Trim it")
		ctx, agent := t.Context(), device.agent
		if _, err := agent.workspace.WriteFile("out.json", []byte("{}")); err != nil {
			t.Fatal(err)
		}
		agent.delivery.first = map[string]bool{"out.json": true}
		selection, err := agent.harness.modelEntry(ctx, agent.currentModel())
		if err != nil {
			t.Fatal(err)
		}
		asked := []string{}
		agent.reviewer = &harnessDeliveryReviewer{agent: agent, model: selection, budget: &harnessReviewBudget{}, dispatch: func(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, receive func(*InferEvent)) error {
			if len(each.replies) <= len(asked) {
				t.Fatalf("%s: the reviewer was asked once more: %s", each.name, request.Messages[1].Text())
			}
			receive(&InferEvent{Kind: InferEventText, Text: each.replies[len(asked)]})
			receive(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{}})
			receive(&InferEvent{Kind: InferEventEnd})
			asked = append(asked, request.Messages[1].Text())
			return nil
		}}
		agent.reviewer.task.Task.Request = "The item ended."
		agent.delivery.asked = "Prepare the output"
		agent.followDelivery()

		want := map[bool]string{true: "[]", false: "{}"}[each.detail == ""]
		for i, item := range []struct{ name, text, detail string }{
			{name: "Sort it", text: "[]", detail: each.detail},
			{name: "Trim it", text: "[1]", detail: harnessLaterReviewSpent},
		} {
			later := device.item(t, item.name, "out.json", item.text)
			later.done = true
			agent.delivery.ended = append(agent.delivery.ended, later)
			if err := agent.settleLaterItems(ctx); err != nil {
				t.Fatal(err)
			}
			result, stage := agent.delivery.results[i], map[bool]string{true: "kept", false: "tried, not kept"}[item.detail == ""]
			if result.Stage != stage || item.detail != "" && result.Detail != item.detail {
				t.Fatalf("%s: %s came to %+v", each.name, item.name, result)
			}
			if data, _, err := agent.workspace.ReadFile("out.json", agent.workspace.CapByteCount()); err != nil || string(data) != want {
				t.Fatalf("%s: after %s the run delivers %q, %v", each.name, item.name, data, err)
			}
		}
		if len(asked) != len(each.replies)-1 || !strings.Contains(asked[0], `"request":"Prepare the output"`) || !strings.Contains(asked[0], `"name":"out.json","content":"[]"`) {
			t.Fatalf("%s: the reviewer was shown %q", each.name, asked)
		}
		messages := []*HarnessPiMessage{}
		if retry, end := agent.reviewer.delivery(ctx, "It is noted.", nil, &messages); retry || (end != nil) != (each.end != "") || end != nil && end.errorMessage != each.end || !strings.Contains(asked[len(asked)-1], `"request":"The item ended."`) {
			t.Fatalf("%s: the wake's own answer came to %t, %+v", each.name, retry, end)
		}
	}
}

// §49.6. A first pass made over a prompt, a step's child and a wake is held whole, so an item that changes any of it is
// reviewed as it is kept. The answer that makes the pass is judged on all of it, against what the person asked. Each
// follow-up queued while the run worked adds to that, also behind a wake, and its own answer shows nothing of the item.
func TestHarnessDeadlineLaterItemIsHeldToTheWholeFirstPass(t *testing.T) {
	const plan = `{"goal":"Prepare the report","done":"Every part parses","first_pass":["a","b","c"],"estimate":9,"deadline":"40 minutes","steps":[{"id":"a","title":"Totals","state":"doing","makes":["a.json"],"estimate":3},{"id":"b","title":"Charts","state":"todo","makes":["b.json"],"estimate":3},{"id":"c","title":"Summary","state":"todo","makes":["c.json"],"estimate":3}]}`
	const asked = "Prepare the report in 40 minutes"
	const pass = `{"pass":true,"severity":"none","criteria":["Right?"],"reasons":[]}`
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent, ctx := world.agent(t, nil).(*harnessAgent), t.Context()
	settled := func() {
		t.Helper()
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}),
		harnessToolsCall([3]string{"a", "write", `{"path":"a.json","content":"{}"}`}, [3]string{"notes", "write", `{"path":"notes.json","content":"{}"}`}),
		harnessTextCall("The rest is under way."))
	harnessPromptIdle(t, agent, asked)
	settled()

	// no step names the notes. A step's child wrote with its own tools, and the last step's file comes with the wake.
	if _, err := agent.workspace.WriteFile("b.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	work := &agent.run.work
	work.stateLock.Lock()
	for i := range work.current.steps {
		work.current.steps[i].step.State = AgentWorkDone
	}
	work.stateLock.Unlock()
	log, release := harnessCollect(t, agent), make(chan struct{})
	answer := harnessTextCall("The report is ready.")
	answer.release = release
	selection, err := agent.harness.modelEntry(ctx, agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	// each reviewer that a prompt starts without, as this host's model catalog names none
	delivered := []string{}
	agent.harness.turnHooks = append(agent.harness.turnHooks, testTurnStartHook(func(agent *harnessAgent) {
		if agent.reviewer == nil {
			agent.reviewer = &harnessDeliveryReviewer{agent: agent, model: selection, budget: &harnessReviewBudget{}, dispatch: testReviewDispatch(&delivered, pass)}
			agent.reviewer.task.Task.Request = "The charts are done."
		}
	}))
	world.router.script(harnessToolsCall([3]string{"c", "write", `{"path":"c.json","content":"{}"}`}), answer, harnessTextCall("They are rounded."))
	if err := agent.deliverLater(ctx, "The charts are done.", true); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventFirstPass)
	if err := agent.deliverWake(ctx, &harnessQueued{wake: true, followUp: true, origin: HarnessRunOrigin(agent.run.Id(), agent.id, false), text: "A job ended."}); err != nil {
		t.Fatal(err)
	}
	agent.FollowUp("Round the totals")
	agent.FollowUp("Sort the rows")
	close(release)
	log.until(t, HarnessEventAgentSettled)
	settled()
	for _, name := range []string{"a.json", "notes.json", "b.json", "c.json"} {
		if !agent.delivery.first[name] {
			t.Errorf("the first pass lacks %s: %v", name, agent.delivery.first)
		}
		if len(delivered) != 2 || !strings.Contains(delivered[0], `"request":"`+asked+`"`) || !strings.Contains(delivered[0], `"name":"`+name+`","content":"{}"`) || strings.Contains(delivered[1], name) {
			t.Fatalf("with %s the deliveries were judged on %q", name, delivered)
		}
	}

	shown := []string{}
	agent.reviewer = &harnessDeliveryReviewer{agent: agent, model: selection, budget: &harnessReviewBudget{}, dispatch: func(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, receive func(*InferEvent)) error {
		shown = append(shown, request.Messages[1].Text())
		receive(&InferEvent{Kind: InferEventText, Text: pass})
		receive(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{}})
		receive(&InferEvent{Kind: InferEventEnd})
		return nil
	}}
	agent.followDelivery()
	device := &testLaterDevice{world: world, agent: agent}
	later := device.item(t, "Sort it", "b.json", "[]")
	later.done = true
	agent.delivery.ended = append(agent.delivery.ended, later)
	if err := agent.settleLaterItems(ctx); err != nil {
		t.Fatal(err)
	}
	if results := agent.delivery.results; results[len(results)-1].Stage != "kept" {
		t.Fatalf("the item came to %+v", results[len(results)-1])
	}
	if len(shown) != 1 || !strings.Contains(shown[0], `"request":"`+asked+`\n\nRound the totals\n\nSort the rows"`) || !strings.Contains(shown[0], `"name":"b.json","content":"[]"`) ||
		!strings.Contains(shown[0], `"name":"a.json"`) {
		t.Fatalf("the reviewer was shown %q", shown)
	}
}

// §49.12. The two checks held for the run are all it has: an agreed item that starts after the delivery goes on under them and
// holds none of its own, so it can neither buy a third nor end the run for want of room for more.
func TestHarnessDeadlineItemsShareTheRunsChecks(t *testing.T) {
	const plan = `{"goal":"Prepare the index","done":"The index parses","first_pass":["index"],"estimate":5,"deadline":"40 minutes","later":[{"text":"Sort it","kind":"do","why":"faster lookups"},{"text":"Archive it","kind":"do","why":"backup"}],"steps":[{"id":"index","title":"Index","state":"doing","makes":["index.json"],"estimate":5},{"id":"sort","title":"Sort it","state":"todo","pass":"later","estimate":1,"makes":["index.json"]},{"id":"archive","title":"Archive it","state":"todo","pass":"later","estimate":1,"makes":["archive.json"]}]}`
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	selection, err := agent.harness.modelEntry(t.Context(), agent.currentModel())
	if err != nil {
		t.Fatal(err)
	}
	shown, reviewers := []string{}, []*harnessDeliveryReviewer{}
	agent.harness.turnHooks = append(agent.harness.turnHooks, testTurnStartHook(func(agent *harnessAgent) {
		if agent.reviewer == nil {
			agent.reviewer = &harnessDeliveryReviewer{agent: agent, model: selection, budget: &harnessReviewBudget{},
				dispatch: testReviewDispatch(&shown, `{"pass":true,"severity":"none","criteria":["Right?"],"reasons":[]}`)}
			agent.reviewer.task.Task.Request = "Prepare the index in 40 minutes"
			reviewers = append(reviewers, agent.reviewer)
		}
	}))
	log := harnessCollect(t, agent)
	world.router.script(
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}),
		harnessToolsCall([3]string{"write-index", "write", `{"path":"index.json","content":"[]"}`}),
		harnessToolsCall([3]string{"done", AgentToolWorkPlan, strings.Replace(plan, `"state":"doing"`, `"state":"done"`, 1)}),
		harnessTextCall("The index is ready."),
		harnessToolsCall([3]string{"write-sorted", "write", `{"path":"index.json","content":"[1]"}`}),
		harnessTextCall("The index is sorted."),
		harnessToolsCall([3]string{"write-archive", "write", `{"path":"archive.json","content":"{}"}`}),
		harnessTextCall("The archive is ready."),
	)
	harnessPromptIdle(t, agent, "Prepare the index in 40 minutes")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	results := agent.delivery.results
	if len(results) != 3 || results[1].Stage != "kept" || results[2].Stage != "kept" {
		t.Fatalf("the run came to %+v", results)
	}
	if len(reviewers) != 1 || len(shown) != 2 || !strings.Contains(shown[1], `"content":"[1]"`) {
		t.Fatalf("%d reviewers judged %q", len(reviewers), shown)
	}
	if checks, _ := agent.reviewer.spent(); agent.reviewer != reviewers[0] || checks != 2 {
		t.Fatalf("the run's reviews came to %d checks", checks)
	}
}

// A reviewer that answers each check with reply, and keeps what it was shown.
func testReviewDispatch(shown *[]string, replies ...string) harnessReviewDispatch {
	return func(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, receive func(*InferEvent)) error {
		reply := replies[min(len(*shown), len(replies)-1)]
		*shown = append(*shown, request.Messages[1].Text())
		receive(&InferEvent{Kind: InferEventText, Text: reply})
		receive(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{}})
		receive(&InferEvent{Kind: InferEventEnd})
		return nil
	}
}

// DUE-5. Items that ended together are kept one at a time. Two that wrote files of their own are both in the delivery,
// one that wrote the first's file as well is only tried, and one whose child stopped is never checked. Their results
// stand in the order they ended, whatever the agreed order was.
func TestHarnessDeadlineLaterItemsOnDevice(t *testing.T) {
	device := newTestLaterDevice(t, "Sort", "Index", "Again", "Archive", "Stopped")
	ctx, agent := t.Context(), device.agent
	if _, err := agent.workspace.WriteFile("out.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := agent.freezeChecks(ctx); err != nil {
		t.Fatal(err)
	}
	d, state := &agent.delivery, &agent.deadline
	var workspaces []*harnessWorkspace
	for _, item := range []struct{ name, file, text string }{
		{name: "Index", file: "index.json", text: "[]"}, {name: "Archive", file: "archive.json", text: "{}"},
		{name: "Again", file: "index.json", text: "[1]"}, {name: "Stopped", file: "half.json", text: "{}"},
	} {
		started := device.item(t, item.name, item.file, item.text)
		workspaces = append(workspaces, started.copied.files.workspace)
		d.beside = append(d.beside, started)
	}
	for _, name := range []string{"Index", "Archive", "Again", "Stopped"} {
		receipt := &harnessStepReceipt{Step: name, Launch: name, State: AgentWorkDoing}
		d.endLaterItem(receipt)
		result := AgentWorkDone
		if name == "Stopped" {
			result = AgentWorkFailed
		}
		d.endLaterItem(receipt.finish(result))
	}
	if len(d.beside) != 0 || len(d.ended) != 4 {
		t.Fatalf("%d items are open and %d ended", len(d.beside), len(d.ended))
	}
	if err := agent.settleLaterItems(ctx); err != nil {
		t.Fatal(err)
	}
	var stages, order []string
	for i, result := range d.results {
		if result.Index != i+1 {
			t.Fatalf("result %d has the place %d", i+1, result.Index)
		}
		stages = append(stages, result.Stage)
	}
	for _, item := range state.scope.Later {
		order = append(order, item.Text)
	}
	if !slices.Equal(stages, []string{"kept", "kept", "tried, not kept", "tried, not kept"}) || d.results[2].Detail != harnessLaterConflict {
		t.Fatalf("the items came to %+v", d.results)
	}
	if !slices.Equal(order, []string{"Index", "Archive", "Again", "Stopped", "Sort"}) || state.laterTaken != 4 {
		t.Fatalf("the order is %v with %d taken", order, state.laterTaken)
	}
	for name, want := range map[string]string{"out.json": "{}", "index.json": "[]", "archive.json": "{}"} {
		if data, _, err := agent.workspace.ReadFile(name, agent.workspace.CapByteCount()); err != nil || string(data) != want {
			t.Fatalf("%s holds %q, %v", name, data, err)
		}
	}
	if _, _, err := agent.workspace.ReadFile("half.json", agent.workspace.CapByteCount()); err == nil {
		t.Fatal("the stopped item's file is in the delivery")
	}
	for i, files := range workspaces {
		if files.usable() == nil {
			t.Fatalf("copy %d is still there", i+1)
		}
	}
	// an item that builds on one that was not kept has nothing to start from
	if !d.dropped["Again"] || d.dropped["Index"] {
		t.Fatalf("the items not kept are %v", d.dropped)
	}
}

// DUE-5. At most LaterItemCount items are under way, the agent's own among them, and a step waits for the one it
// builds on, which no checkpoint holds yet.
func TestHarnessDeadlineLaterItemPlaces(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	d := &agent.delivery
	d.checkpoint = "first"
	agent.deadline.lock.Lock()
	agent.deadline.scope = &agentWorkIntent{}
	agent.deadline.lock.Unlock()
	launch := &AgentWorkLaunch{Model: harnessTestModel, Instructions: "Do it"}
	step := AgentWorkStep{Id: "docs", Pass: AgentWorkLater, Agent: launch}
	after := AgentWorkStep{Id: "site", Pass: AgentWorkLater, Agent: launch, After: []string{"guide"}}
	held := func(count int, step AgentWorkStep) bool {
		world.harness.settings.Deadline.LaterItemCount = count
		return agent.holdsLaterStep(step)
	}
	if held(1, step) || held(0, step) || held(1, after) {
		t.Fatal("a step waits with nothing under way")
	}
	guide := &harnessLaterItem{step: AgentWorkStep{Id: "guide"}}
	d.beside = []*harnessLaterItem{guide}
	if !held(1, step) || held(2, step) || !held(2, after) {
		t.Fatal("an open item leaves the wrong places")
	}
	d.laterActive = 1
	if !held(2, step) || held(3, step) {
		t.Fatal("the agent's own item takes no place")
	}
	d.beside, d.ended, d.laterActive = nil, []*harnessLaterItem{guide}, 0
	if !held(1, step) || !held(2, after) {
		t.Fatal("an item that waits to be kept takes no place")
	}
	d.ended = nil
	// a child that only reads shares its parent's files, and a first-pass step was never an item
	reader := AgentWorkStep{Id: "docs", Pass: AgentWorkLater, Agent: &AgentWorkLaunch{Model: harnessTestModel, Tools: []string{"read"}}}
	first := AgentWorkStep{Id: "docs", Agent: launch}
	agent.toolSet.add("read", &harnessTestTool{name: "read", tier: HarnessToolTierRead}, &HarnessToolSpec{Name: "read"})
	if !agent.separatesStep(step) || agent.separatesStep(reader) || agent.separatesStep(first) {
		t.Fatal("the wrong steps get a copy of their own")
	}
}
