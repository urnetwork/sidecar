//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// A caller that did not confirm, one under a harness process and one with no pid are refused by each method, and
// nothing of the run or its text is in the refusal. The refused compaction reaches no model.
func TestHarnessDaemonWorkMethodsArePersonOnly(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Private review","steps":[{"id":"read","title":"Read entries","state":"doing"}]}`})
	asked := len(world.router.made())
	methods := newTestHarnessDaemonMethods(world, map[int64]bool{200: true})
	params := map[string]any{
		HarnessDaemonMethodAgents:    &HarnessAgentsParams{},
		HarnessDaemonMethodCompact:   &HarnessCompactParams{Agent: agent.Id().String()},
		HarnessDaemonMethodWorkState: &HarnessWorkStateParams{Agent: agent.Id(), Run: agent.Run().Id()},
		HarnessDaemonMethodWorkItems: &HarnessWorkItemsParams{Agent: agent.Id(), Run: agent.Run().Id(), Step: "read"},
	}
	for name, params := range params {
		for _, caller := range []*testHarnessCaller{{pid: 100}, {pid: 200, confirmed: true}, {confirmed: true}} {
			if err := caller.call(methods[name], params, nil); !errors.Is(err, ErrHarnessPersonOnly) || err.Error() != ErrHarnessPersonOnly.Error() {
				t.Errorf("%s as %+v: %v, want %v", name, caller, err, ErrHarnessPersonOnly)
			}
		}
	}
	if made := len(world.router.made()); made != asked {
		t.Fatalf("a refused call reached the model: %d calls, want %d", made, asked)
	}
}

// The person's list names every open agent, whoever made it, with its taint and its context.
func TestHarnessDaemonAgentsListsEveryOpenAgent(t *testing.T) {
	world, first := newHarnessWorkEventWorld(t, nil)
	second := world.agent(t, &HarnessAgentSpec{Name: "second"})
	closed := world.agent(t, &HarnessAgentSpec{Name: "closed"})
	closed.Close()
	if err := second.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	person := &testHarnessCaller{pid: 100, confirmed: true}
	reply := &HarnessAgentsReply{}
	if err := person.call(newTestHarnessDaemonMethods(world, nil)[HarnessDaemonMethodAgents], &HarnessAgentsParams{}, reply); err != nil {
		t.Fatal(err)
	}
	idStates := map[string]*HarnessAgentState{}
	for _, state := range reply.Agents {
		idStates[state.Agent] = state
	}
	if len(reply.Agents) != 2 || !slices.IsSortedFunc(reply.Agents, func(a, b *HarnessAgentState) int {
		return slices.Compare([]byte(a.Agent), []byte(b.Agent))
	}) {
		t.Fatalf("got %d agents, want the two open ones in order", len(reply.Agents))
	}
	for _, agent := range []HarnessAgent{first, second} {
		state := idStates[agent.Id().String()]
		tokens, window := HarnessAgentContext(t.Context(), agent)
		if state == nil || state.Name != agent.Name() || state.Run != agent.Run().Id().String() || state.Model != HarnessAgentModel(agent) ||
			state.Running || state.Tainted != (agent == second) || state.ContextTokens != tokens || state.ContextWindow != window {
			t.Errorf("%s: %+v", agent.Name(), state)
		}
	}
}

// A page of a step's items comes over the daemon as the Harness answers it, and only for the run the agent has.
func TestHarnessDaemonWorkItemsBindRun(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	other := world.agent(t, &HarnessAgentSpec{Name: "other"})
	harnessWorkPrompt(t, world, agent,
		[3]string{"plan", AgentToolWorkPlan, `{"goal":"Check invoices","done":"Check every invoice","first_pass":["audit"],"deadline":"in an hour","steps":[{"id":"audit","title":"Check invoice","state":"doing"}]}`},
		[3]string{"items", AgentToolWorkItems, `{"step":"audit","items":[{"id":"invoice-1","name":"Invoice one","state":"done"},{"id":"invoice-2","name":"Invoice two","state":"todo"}]}`})
	methods := newTestHarnessDaemonMethods(world, nil)
	person := &testHarnessCaller{pid: 100, confirmed: true}
	params := &HarnessWorkItemsParams{Agent: agent.Id(), Run: agent.Run().Id(), Step: "audit", State: AgentWorkDone, Cells: 5}
	page := &HarnessWorkItemPage{}
	if err := person.call(methods[HarnessDaemonMethodWorkItems], params, page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].Id != "invoice-1" || len(page.Cells) != 1 || page.Cells[0].Count != 1 {
		t.Fatalf("the done items: %+v", page)
	}
	for _, ids := range [][2]Id{{agent.Id(), other.Run().Id()}, {other.Id(), agent.Run().Id()}, {NewId(), agent.Run().Id()}} {
		itemsParams := &HarnessWorkItemsParams{Agent: ids[0], Run: ids[1], Step: "audit"}
		if err := person.call(methods[HarnessDaemonMethodWorkItems], itemsParams, nil); !errors.Is(err, ErrHarnessAgentUnknown) {
			t.Errorf("items of another run: %v", err)
		}
		stateParams := &HarnessWorkStateParams{Agent: ids[0], Run: ids[1]}
		if err := person.call(methods[HarnessDaemonMethodWorkState], stateParams, nil); !errors.Is(err, ErrHarnessAgentUnknown) {
			t.Errorf("state of another run: %v", err)
		}
		stateParams.WaitMs = 1
		session := make(chan struct{})
		if err := (&testHarnessCaller{pid: 100, confirmed: true, session: session}).call(methods[HarnessDaemonMethodWorkState], stateParams, nil); !errors.Is(err, ErrHarnessAgentUnknown) {
			t.Errorf("a watch of another run: %v", err)
		}
		close(session)
	}
}

// A session follows a run: the state at once, nothing while nothing changes, the next report, then the final one.
func TestHarnessDaemonWorkStateFollowsRun(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	plan := func(callId string, state AgentWorkState) [3]string {
		return [3]string{callId, AgentToolWorkPlan, fmt.Sprintf(`{"goal":"Review entries","done":"Read every entry","first_pass":["read"],`+
			`"deadline":"in an hour","steps":[{"id":"read","title":"Read entries","state":%q}]}`, state)}
	}
	harnessWorkPrompt(t, world, agent, plan("begin", "doing"))
	method := newTestHarnessDaemonMethods(world, nil)[HarnessDaemonMethodWorkState]
	session := make(chan struct{})
	defer close(session)
	person := &testHarnessCaller{pid: 100, confirmed: true, session: session}
	next := func(after uint64) *HarnessWorkStateReply {
		t.Helper()
		reply := &HarnessWorkStateReply{}
		params := &HarnessWorkStateParams{Agent: agent.Id(), Run: agent.Run().Id(), After: after, WaitMs: 20000}
		if err := person.call(method, params, reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	first := next(0)
	if first.State == nil || first.State.Work == nil || first.State.Work.Goal != "Review entries" || first.State.Activity == nil ||
		first.Version == 0 || first.Closed {
		t.Fatalf("the first state: %+v", first)
	}

	// nothing changed: the wait passes on the Harness's clock
	timers := world.clock.TimerCount()
	idle := make(chan *HarnessWorkStateReply, 1)
	go func() {
		reply := &HarnessWorkStateReply{}
		params := &HarnessWorkStateParams{Agent: agent.Id(), Run: agent.Run().Id(), After: first.Version, WaitMs: 100}
		_ = person.call(method, params, reply)
		idle <- reply
	}()
	if err := world.clock.AwaitTimers(t.Context(), timers+2); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(100 * time.Millisecond)
	if reply := <-idle; reply.State != nil || reply.Closed || reply.Version != first.Version {
		t.Fatalf("an unchanged run: %+v", reply)
	}

	harnessWorkPrompt(t, world, agent, plan("finish", AgentWorkDone))
	world.clock.Advance(time.Second)
	second := next(first.Version)
	if second.State == nil || second.State.Revision <= first.State.Revision || second.Version <= first.Version || second.Closed {
		t.Fatalf("the next report: %+v", second)
	}

	agent.Close()
	final := next(second.Version)
	if !final.Closed || !final.FinalStateAvailable {
		t.Fatalf("the close: %+v", final)
	}
	if final.State == nil || final.State.Revision != second.State.Revision || final.State.Activity != nil ||
		final.State.Progress == nil || final.State.Progress.Ended == nil {
		t.Fatalf("the final report: %+v", final.State)
	}
	if again := next(final.Version); !again.Closed || again.State != nil {
		t.Fatalf("a call after the close: %+v", again)
	}
}

// A summary that takes longer than a call may is asked for again by its id. Its result is taken once.
func TestHarnessDaemonCompactOutlivesACall(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	world.router.script(harnessTextCall("answer"))
	harnessPromptIdle(t, agent, "question")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	summary := harnessTextCall("summary")
	summary.release = make(chan struct{})
	world.router.script(summary)

	method := newTestHarnessDaemonMethods(world, nil)[HarnessDaemonMethodCompact]
	session := make(chan struct{})
	defer close(session)
	person := &testHarnessCaller{pid: 100, confirmed: true, session: session}
	compact := func(params *HarnessCompactParams) (*HarnessCompactReply, error) {
		reply := &HarnessCompactReply{}
		return reply, person.call(method, params, reply)
	}
	started, err := compact(&HarnessCompactParams{Agent: agent.Id().String(), Instructions: "Keep the invoice numbers."})
	if err != nil || started.Done || started.Compaction == (Id{}) {
		t.Fatalf("a compaction under way: %+v, %v", started, err)
	}
	for _, params := range []*HarnessCompactParams{
		{Agent: agent.Id().String(), Compaction: new(NewId())},
		{Agent: world.agent(t, &HarnessAgentSpec{Name: "other"}).Id().String(), Compaction: &started.Compaction},
	} {
		if _, err := compact(params); !errors.Is(err, ErrHarnessCompactionUnknown) {
			t.Fatalf("another's compaction: %v", err)
		}
	}
	close(summary.release)
	ended, err := compact(&HarnessCompactParams{Agent: agent.Id().String(), Compaction: &started.Compaction, WaitMs: 20000})
	if err != nil || !ended.Done || ended.Compaction != started.Compaction {
		t.Fatalf("the ended compaction: %+v, %v", ended, err)
	}
	if _, err := compact(&HarnessCompactParams{Agent: agent.Id().String(), Compaction: &started.Compaction}); !errors.Is(err, ErrHarnessCompactionUnknown) {
		t.Fatalf("a result taken twice: %v", err)
	}
}

// A model that refuses the summary answers its refusal, and an agent that is not open is named as unknown.
func TestHarnessDaemonCompactAnswersItsRefusal(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	world.router.script(harnessTextCall("answer"))
	harnessPromptIdle(t, agent, "question")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	method := newTestHarnessDaemonMethods(world, nil)[HarnessDaemonMethodCompact]
	person := &testHarnessCaller{pid: 100, confirmed: true}
	// no call is scripted, so the router refuses
	err := person.call(method, &HarnessCompactParams{Agent: agent.Id().String()}, nil)
	if err == nil || errors.Is(err, ErrHarnessPersonOnly) || errors.Is(err, ErrHarnessCompactionUnknown) || errors.Is(err, ErrHarnessAgentRunning) {
		t.Fatalf("a refused summary: %v", err)
	}
	if err := person.call(method, &HarnessCompactParams{Agent: NewId().String()}, nil); !errors.Is(err, ErrHarnessAgentUnknown) {
		t.Fatalf("an unknown agent: %v", err)
	}
}
