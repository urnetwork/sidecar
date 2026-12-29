//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise real placement, the native parent queue and controlled
// settlement with no daemon, host credentials or external model.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A fake transport with a test-controlled completion.
type testPlacedChild struct {
	parent   *harnessAgent
	check    func(context.Context, *harnessAgent, string) (string, error)
	finish   func()
	held     func()
	read     func()
	canceled chan struct{}
	// Whether its run over there was tainted when it ended.
	tainted bool
}

// The fake remote ran the declared check.
func (self *testPlacedChild) Checked() bool { return true }

// Only the placement's cancellation callback owns this channel.
func (self *testPlacedChild) Cancel() { close(self.canceled) }

// A step that moves cancels it, and this fake has no link to close.
func (self *testPlacedChild) end() { self.Cancel() }

// The test drives completion independently from the turn.
func (self *testPlacedChild) onDone(settled func()) { self.finish = settled }

// Keep what hears that the host has no room for the child.
func (self *testPlacedChild) onHeld(held func()) { self.held = held }

// Simulate a change to the authenticated session during the reply.
func (self *testPlacedChild) parentAnswer(ctx context.Context) (*HarnessOrigin, string, error) {
	if self.read != nil {
		self.read()
	}
	canonical, err := self.check(ctx, self.parent, "true")
	return HarnessRunOrigin(Id{3}, Id{4}, self.tainted), canonical, err
}

// A real work_plan tool is the entire signed ceiling for the step.
// The local CPU is fully occupied, so the independent short work can move.
func testHarnessPortableStep(t *testing.T) (*harnessAgent, *testPlacedChild, *bool) {
	t.Helper()
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	local, remote := testHarnessHostSample(world.clock, Id{1}), testHarnessHostSample(world.clock, Id{2})
	local.Load = 1
	pool := testHarnessHostPool(t, world.clock, &local, &remote).hosts
	world.harness.hosts = pool
	now := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: now, text: "in 20 minutes", origin: HarnessPersonOrigin()})
	wrap := agent.deadlineSnapshot(now).WrapAt
	child := &testPlacedChild{canceled: make(chan struct{})}
	allowed := true
	source := pool.sources[remote.SidecarId]
	source.Enclave = agent.profile == HarnessProfileEnclave
	source.Allowed = func(ctx context.Context) bool { return allowed && ctx.Err() == nil }
	source.launch = func(ctx context.Context, parent *harnessAgent, spec *HarnessLaunchSpec) (harnessPlacedChild, error) {
		if parent != agent || !spec.Deadline.Equal(wrap) || wrap.IsZero() || ctx.Err() != nil {
			t.Fatalf("launch escaped parent or deadline: %+v", spec)
		}
		check, err := parent.harness.remoteReader(spec.AnswerSchema, nil)
		if err != nil {
			return nil, err
		}
		child.parent, child.check = parent, check
		return child, nil
	}
	pool.sources[source.SidecarId] = source
	pool.hosts[source.SidecarId].source = source
	ctx, err := agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		agent.stateLock.Lock()
		agent.steering = nil
		agent.stateLock.Unlock()
		agent.endRun()
	})
	step := AgentWorkStep{Id: "answer", Title: "Compare", Estimate: 1, Agent: &AgentWorkLaunch{Model: "model", Instructions: "Compare", AnswerSchema: []byte(`{"type":"boolean"}`), Tools: []string{AgentToolWorkPlan}}}
	receipt := &harnessStepReceipt{Goal: 1, Step: step.Id, State: AgentWorkDoing, Launch: "checked"}
	spec := &HarnessLaunchSpec{Name: "step-checked", AnswerSchema: step.Agent.AnswerSchema, Model: step.Agent.Model, Instructions: step.Agent.Instructions, Tools: step.Agent.Tools}
	for _, pinned := range []AgentWorkStep{
		{Id: step.Id, Agent: step.Agent, Makes: []string{"answer.txt"}},
		{Id: step.Id, Agent: step.Agent, After: []string{"local"}},
		{Id: step.Id, Agent: &AgentWorkLaunch{Workspace: "branch", Tools: step.Agent.Tools}},
		{Id: step.Id, Agent: &AgentWorkLaunch{Tools: []string{"bash"}}},
		{Id: step.Id, Agent: &AgentWorkLaunch{}},
	} {
		if agent.portableStep(pinned) {
			t.Fatalf("moved pinned step %v", pinned)
		}
	}
	if placed, err := agent.placeStep(ctx, &harnessStepPlace{receipt: receipt, step: step, spec: spec}); err != nil || !placed || child.finish == nil || len(pool.hosts[source.SidecarId].active) != 1 {
		t.Fatalf("placement failed: placed=%v err=%v", placed, err)
	}
	return agent, child, &allowed
}

// DUE-19, DUE-17. The authenticated parent queue owns a terminal receipt exactly
// once. Workspace work cannot piggyback on the permitted launch. After the answer
// of an untainted run the parent's next step may go to another computer too, and
// after a tainted one's the steps stay here (Q-HARN-8 (b), decision 1687).
func TestHarnessHostsPlaceIndependentStep(t *testing.T) {
	for _, tainted := range []bool{false, true} {
		agent, child, _ := testHarnessPortableStep(t)
		child.tainted = tainted
		child.finish()
		child.finish()
		if len(agent.steering) != 1 || agent.steering[0].step.State != AgentWorkDone || !strings.Contains(agent.steering[0].text, "true") || !agent.run.readerValues("true") ||
			len(agent.harness.hosts.hosts[Id{2}].active) != 0 {
			t.Fatal("the checked child did not release its lease or settle exactly once")
		}
		next := AgentWorkStep{Id: "next", Title: "Compare again", Estimate: 1, Agent: &AgentWorkLaunch{Model: "model", Instructions: "Compare again",
			AnswerSchema: []byte(`{"type":"boolean"}`), Tools: []string{AgentToolWorkPlan}}}
		if agent.run.Tainted() != tainted || agent.portableStep(next) == tainted {
			t.Fatalf("after the answer of a run tainted %t the parent's run is tainted %t, and its next step may go to another computer: %t",
				tainted, agent.run.Tainted(), agent.portableStep(next))
		}
	}
}

// A revoked session may report failure, never its answer.
func TestHarnessHostsPlacedStepRevoked(t *testing.T) {
	agent, child, allowed := testHarnessPortableStep(t)
	child.read = func() { *allowed = false }
	child.finish()
	if len(agent.steering) != 1 || agent.steering[0].step.State != AgentWorkFailed || strings.Contains(agent.steering[0].text, "true") {
		t.Fatal("revoked answer crossed the host boundary")
	}
}

// Shrinking the parent's deadline reaches an already admitted remote
// child before its previous timer and defeats a racing successful answer.
func TestHarnessHostsPlacedStepWrap(t *testing.T) {
	agent, child, _ := testHarnessPortableStep(t)
	clock := agent.harness.clock.(*harnessTestClock)
	now := clock.Now()
	state := &agent.deadline
	state.lock.Lock()
	reading := state.current
	reading.Due = now.Add(5 * time.Minute)
	agent.setDeadlineWithLock(reading, now)
	wrap := state.current.WrapAt
	state.lock.Unlock()
	if !wrap.Before(now.Add(5 * time.Minute)) {
		t.Fatal("no wrap-up")
	}
	clock.Advance(max(0, wrap.Sub(now)))
	select {
	case <-child.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the shortened clock did not stop the child")
	}
	child.finish()
	if len(agent.steering) != 1 || agent.steering[0].step.State != AgentWorkFailed {
		t.Fatal("expired child delivered")
	}
}

// The transport sees only a terminal check from this exact child turn.
func TestHarnessHostsTypedChildOutcome(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	reader, err := harnessCompileReader([]byte(`{"type":"boolean"}`), 8)
	if err != nil {
		t.Fatal(err)
	}
	agent.reader = reader
	now := world.clock.Now()
	if _, ok := agent.remoteChildWrapAt(now); ok {
		t.Fatal("caller has no prompt")
	}
	agent.startDeadline(&harnessInput{requested: now, text: "in 20 minutes", origin: HarnessPersonOrigin()})
	wrap, ok := agent.remoteChildWrapAt(now)
	if !ok || wrap.IsZero() {
		t.Fatal("no parent bound")
	}
	if _, ok := agent.remoteChildWrapAt(wrap); ok {
		t.Fatal("child could start at the wrap boundary")
	}
	end := &harnessRunEnd{stopReason: HarnessStopEnded}
	message := func(text string) *HarnessPiMessage {
		return NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiTextBlock(text)}})
	}
	good := message("true")
	if !agent.settledTypedAnswer([]*HarnessPiMessage{good}, end) || agent.settledTypedAnswer(nil, end) ||
		agent.settledTypedAnswer([]*HarnessPiMessage{good, message("true and more")}, end) ||
		agent.settledTypedAnswer([]*HarnessPiMessage{good}, &harnessRunEnd{stopReason: HarnessStopAborted}) {
		t.Fatal("accepted an unchecked child")
	}
	agent.amplifier.checks.status = "failed"
	if agent.settledTypedAnswer([]*HarnessPiMessage{good}, end) {
		t.Fatal("valid type concealed failed checks")
	}
	agent.stateLock.Lock()
	agent.lastStopReason = HarnessStopEnded
	agent.lastMessage = good
	agent.lastCheckPassed = true
	agent.stateLock.Unlock()
	if agent.remoteChildOutcome() {
		t.Fatal("inherited file check")
	}
	agent.stateLock.Lock()
	agent.lastTypedPassed = true
	agent.stateLock.Unlock()
	if !agent.remoteChildOutcome() {
		t.Fatal("lost checked typed answer")
	}
}

// The receiving validator cannot write a marker on a parent. The caller
// records exactly the permitted shape, including refusal on write failure.
func TestHarnessHostsRemoteReaderAuthority(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	ctx := t.Context()
	h := world.harness
	start := &harnessAgentStart{}
	for _, raw := range []string{"", `{"type":"string"}`, `{"type":"boolean","type":"string"}`} {
		if _, err := h.remoteReader([]byte(raw), start); err == nil || start.reader != nil {
			t.Fatalf("accepted schema %q", raw)
		}
	}
	schema := []byte(`{"type":"object","properties":{"ok":{"type":"boolean"}}}`)
	receiver, err := h.remoteReader(schema, start)
	if err != nil || start.reader == nil {
		t.Fatal(err)
	}
	const valid = `{"ok":true}`
	if answer, err := receiver(ctx, nil, " "+valid); err != nil || answer != valid {
		t.Fatalf("answer %q %v", answer, err)
	}
	if _, err := receiver(ctx, agent, valid); err == nil || agent.run.readerValues("true") {
		t.Fatal("receiver wrote a parent marker")
	}
	for _, text := range []string{`{"ok":true,"ok":false}`, `{"ok":true,"text":"more"}`, `{"ok":1}`} {
		if answer, err := receiver(ctx, nil, text); err == nil || answer != "" {
			t.Fatalf("accepted %q", text)
		}
	}
	parentCheck, err := h.remoteReader(schema, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{`{"ok":false,"ok":true}`, `{"ok":false,"\u006fk":true}`} {
		if answer, err := parentCheck(ctx, agent, text); err != errHarnessReaderAnswer || answer != "" || agent.run.readerValues("true", "false") {
			t.Fatal("ambiguous answer reached the parent or its marker")
		}
	}
	world.journal.stateLock.Lock()
	world.journal.gate = func(*HarnessJournalNode) error { return errHarnessReaderAnswer }
	world.journal.stateLock.Unlock()
	if answer, err := parentCheck(ctx, agent, valid); err == nil || answer != "" || agent.run.readerValues("true") {
		t.Fatal("answer released before the marker")
	}
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()
	if answer, err := parentCheck(ctx, agent, valid); err != nil || answer != valid || !agent.run.readerValues("true") {
		t.Fatalf("missing durable marker: %q %v", answer, err)
	}
}

// Only the native recording of a personal root is eligible for the
// transport's additional authenticated prompt-group lookup.
func TestHarnessHostsPromptGroup(t *testing.T) {
	group := NewId()
	parent := &harnessAgent{spec: &HarnessAgentSpec{}}
	if !parent.remotePromptGroup() {
		t.Fatal("ungrouped caller denied")
	}
	parent.spec.Program = &group
	if parent.remotePromptGroup() {
		t.Fatal("accepted a selected program")
	}
	parent.ordinaryPrompt = true
	parent.promptProgram = &harnessPromptProgram{}
	if parent.remotePromptGroup() {
		t.Fatal("unpublished program escaped")
	}
	parent.promptProgram = nil
	if !parent.remotePromptGroup() {
		t.Fatal("ordinary recorded prompt rejected")
	}
	parent.ordinaryPrompt = false
	if parent.remotePromptGroup() {
		t.Fatal("unproven prompt admitted")
	}
	parent.ordinaryPrompt = true
	parent.spec.programStart = true
	if parent.remotePromptGroup() {
		t.Fatal("standing entry admitted")
	}
	parent.spec.programStart = false
	parent.spec.Parent = &group
	if parent.remotePromptGroup() {
		t.Fatal("non-root group admitted")
	}
	parent.spec.Parent = nil
	parent.restrictedProgram = true
	if parent.remotePromptGroup() {
		t.Fatal("restricted parent admitted")
	}
}

// A terminal refusal and a successful write both clear retry state. Only
// the trusted write for the ordinary first version can retain its group.
func TestHarnessHostsGroupPublication(t *testing.T) {
	group, run := NewId(), NewId()
	for _, kind := range []string{"refused", "untrusted", "other-program", "other-run", "replaced", "selected", "verified"} {
		start := &ProgramPromptStart{ProgramId: group, RunId: run, Trusted: true}
		agent := &harnessAgent{harness: &Harness{}, run: &HarnessRun{runId: run}, spec: &HarnessAgentSpec{Program: &group}, ordinaryPrompt: true, promptProgram: &harnessPromptProgram{start: start}}
		switch kind {
		case "refused":
			start = nil
		case "untrusted":
			start.Trusted = false
		case "other-program":
			start.ProgramId = NewId()
		case "other-run":
			start.RunId = NewId()
		case "replaced":
			copied := *start
			start = &copied
		case "selected":
			agent.ordinaryPrompt = false
		}
		agent.finishPromptProgram(start)
		if agent.promptProgram != nil || agent.remotePromptGroup() != (kind == "verified") {
			t.Fatalf("publication %s", kind)
		}
	}
}

// DUE-20. Another child's answer reaches the run while a step waits for a host. A
// tainted child's taints the run before the host is free, and the step then runs
// here rather than fail for having waited. After an untainted child's the run is as
// it was, and the step gets the host it waited for (Q-HARN-8 (b), decision 1687).
func TestHarnessHostsWaitingStepStaysOnceTainted(t *testing.T) {
	for _, tainted := range []bool{true, false} {
		agent, child, _ := testHarnessPortableStep(t)
		child.tainted = tainted
		pool := agent.harness.hosts
		step := AgentWorkStep{Id: "next", Title: "Compare again", Estimate: 1, Agent: &AgentWorkLaunch{Model: "model", Instructions: "Compare again", AnswerSchema: []byte(`{"type":"boolean"}`), Tools: []string{AgentToolWorkPlan}}}
		receipt := &harnessStepReceipt{Goal: 1, Step: step.Id, State: AgentWorkDoing, Launch: "next"}
		spec := &HarnessLaunchSpec{Name: "step-next", AnswerSchema: step.Agent.AnswerSchema, Model: step.Agent.Model, Instructions: step.Agent.Instructions, Tools: step.Agent.Tools}
		type outcome struct {
			placed bool
			err    error
		}
		done := make(chan outcome, 1)
		go func() {
			placed, err := agent.placeStep(agent.lifeCtx, &harnessStepPlace{receipt: receipt, step: step, spec: spec})
			done <- outcome{placed: placed, err: err}
		}()
		awaitTestState(t, "the second step's wait for the busy hosts", func() bool {
			pool.stateLock.Lock()
			defer pool.stateLock.Unlock()
			return len(pool.queue) == 1
		})
		child.finish()
		select {
		case got := <-done:
			if got.placed == tainted || got.err != nil || agent.run.Tainted() != tainted {
				t.Fatalf("after the answer of a run tainted %t the waiting step was placed=%t with %v, and its run is tainted %t",
					tainted, got.placed, got.err, agent.run.Tainted())
			}
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatal("the second step never left the queue")
		}
		waiting, held := func() (int, int) {
			pool.stateLock.Lock()
			defer pool.stateLock.Unlock()
			return len(pool.queue), len(pool.hosts[Id{2}].active)
		}()
		if waiting != 0 || (held == 0) != tainted {
			t.Fatalf("after the answer of a run tainted %t %d steps wait and %d hold the other host", tainted, waiting, held)
		}
	}
}

// DUE-20. A step placed on another host is measured there like other work. A
// second one waits for that, and then joins the first.
func TestHarnessHostsPlacedStepMeasured(t *testing.T) {
	agent, _, _ := testHarnessPortableStep(t)
	pool, clock := agent.harness.hosts, agent.harness.clock.(*harnessTestClock)
	source := pool.sources[Id{2}]
	room := func() string {
		pool.stateLock.Lock()
		defer pool.stateLock.Unlock()
		return pool.fitWithLock(pool.hosts[Id{2}], harnessHostWork{kind: "independent child"}, harnessHostTarget{id: Id{2}}, clock.Now()).resource
	}
	if got := room(); got != "memory" {
		t.Fatalf("beside a step never measured, a second one has %q", got)
	}
	clock.Advance(pool.settings.SampleInterval)
	sample, err := source.Sample(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sample.At, sample.Available = clock.Now(), sample.Available-2*1024*1024*1024
	if _, err := pool.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	if got := room(); got != "" {
		t.Fatalf("beside a measured step, a second one waits for %s", got)
	}
}

// DUE-20. A host that misses one read stays a candidate of a step that may
// wait, as long as another host answers. With none, the step stays here.
func TestHarnessHostsStepKeepsAHostThatMissedARead(t *testing.T) {
	agent, _, _ := testHarnessPortableStep(t)
	clock := agent.harness.clock.(*harnessTestClock)
	local, first, second := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2}), testHarnessHostSample(clock, Id{3})
	pool := testHarnessHostPool(t, clock, &local, &first, &second).hosts
	missed := map[Id]bool{}
	for _, id := range []Id{first.SidecarId, second.SidecarId} {
		source := pool.sources[id]
		read := source.Sample
		source.Enclave = agent.profile == HarnessProfileEnclave
		source.launch = func(context.Context, *harnessAgent, *HarnessLaunchSpec) (harnessPlacedChild, error) {
			return nil, errors.New("not launched here")
		}
		source.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
			if missed[id] {
				return nil, errors.New("synthetic lost link")
			}
			return read(ctx)
		}
		pool.sources[id] = source
		pool.hosts[id].source = source
	}
	agent.harness.hosts = pool
	step := AgentWorkStep{Id: "next", Agent: &AgentWorkLaunch{Instructions: "Compare again"}}
	for _, check := range []struct {
		missed []Id
		want   []Id
	}{
		{missed: []Id{second.SidecarId}, want: []Id{local.SidecarId, first.SidecarId, second.SidecarId}},
		{missed: []Id{first.SidecarId, second.SidecarId}, want: []Id{local.SidecarId}},
	} {
		clear(missed)
		for _, id := range check.missed {
			missed[id] = true
		}
		clock.Advance(pool.settings.MaximumAge + time.Second)
		for _, sample := range []*HarnessHostSample{&local, &first, &second} {
			sample.At = clock.Now()
		}
		var got []Id
		for _, target := range agent.stepTargets(t.Context(), step) {
			got = append(got, target.id)
		}
		slices.SortFunc(got, func(a, b Id) int { return slices.Compare(a[:], b[:]) })
		if !slices.Equal(got, check.want) {
			t.Errorf("with %d hosts missing a read the step may go to %v, want %v", len(check.missed), got, check.want)
		}
	}
}
