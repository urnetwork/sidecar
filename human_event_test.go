//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What a run's views and record keep of a stand-in, over the native loop and the synthetic host of human_park_test.go.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The record entries of the run's stand-ins, in journal order.
func testHumanInputEntries(t *testing.T, journal *harnessTestJournal, runId Id) []*HarnessJournalNode {
	t.Helper()
	nodes, err := (&harnessTestRunReader{journal: journal}).Nodes(t.Context(), runId)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(nodes, func(node *HarnessJournalNode) bool { return !harnessHumanInputEntry(node.Entry) })
}

// What a record entry says.
func testHumanInputEntry(t *testing.T, node *HarnessJournalNode) *HarnessHumanInput {
	t.Helper()
	input := &HarnessHumanInput{}
	if err := json.Unmarshal(node.Entry.Field("data"), input); err != nil {
		t.Fatal(err)
	}
	return input
}

// The stand-ins the events carry, in order.
func testHumanInputEvents(events []*HarnessEvent) []*HarnessHumanInput {
	inputs := []*HarnessHumanInput{}
	for _, event := range events {
		if input := event.HumanInput(); input != nil {
			inputs = append(inputs, input)
		}
	}
	return inputs
}

// An agent whose write tool asks for one field, and the host that answers it once released.
func newTestHumanAgent(t *testing.T, sample string, use string) (*harnessTestWorld, HarnessAgent, *testHumanWaiting, *int) {
	t.Helper()
	host := &testHumanWaiting{testHumanHost: testHumanHost{text: sample, use: use}, opened: make(chan int64, 1), release: make(chan struct{})}
	var input *HumanInput
	effects := 0
	field := HumanInputField{Kind: "text", Label: "synthetic field"}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessLoopTool("write", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			call.Run().humanInput.Store(input)
			values, err := input.resolve(ctx, HumanInputRequest{
				RunId: call.Run().Id(), AgentId: call.AgentId(), Tool: "fixture", Call: "stand-in",
				Destination: HumanDestination{Origin: "https://first.example:443", Warning: "synthetic warning"},
			}, []HumanInputField{field})
			if err != nil {
				return nil, err
			}
			defer values.close()
			if string(values.byField[field]) != sample {
				return nil, ErrHumanInputField
			}
			effects += 1
			return &HarnessToolResult{Text: "sent", Trust: HarnessToolTrusted}, nil
		}),
	}, nil)
	settings := DefaultHumanInputSettings()
	settings.DeviceId, settings.MemberId = NewId(), NewId()
	settings.Host = host
	settings.Clock = world.clock
	// the person renames the device after it first asks
	name := "dana-phone"
	settings.DeviceName = func(context.Context) string {
		called := name
		name = "dana-new-phone"
		return called
	}
	created, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	input = created
	return world, world.agent(t, nil), host, &effects
}

// A value typed for the run fills the next call with no new question, and the record tells the two apart. The entries
// stand off the path the model reads, and the dialog's warning stays the person's. Each names the device as it was
// called when it asked, and a new name since does not void the answer.
func TestHumanInputRecordTellsHowFilled(t *testing.T) {
	const sample = "synthetic-private-record-test"
	world, agent, host, effects := newTestHumanAgent(t, sample, HumanInputUseRun)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "write", `{"path":"a"}`}), harnessTextCall("waiting"),
		harnessToolsCall([3]string{"second", "write", `{"path":"a"}`}), harnessTextCall("closed"))
	harnessPromptIdle(t, agent, "perform two synthetic calls")
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	close(host.release)
	events = append(events, log.until(t, HarnessEventAgentSettled)...)
	if *effects != 2 || host.calls != 1 {
		t.Fatalf("%d calls ran and the person was asked %d times", *effects, host.calls)
	}
	shown := testHumanInputEvents(events)
	entries := testHumanInputEntries(t, world.journal, agent.Run().Id())
	if len(shown) != 3 || shown[0].State != HarnessHumanInputWaiting || shown[0].Fields[0].Filled != "" || len(entries) != 2 {
		t.Fatalf("%d private input events and %d entries", len(shown), len(entries))
	}
	// what a view and the record are given, as sent: a decoded one would drop a field it should not have
	told := [][]byte{}
	for _, event := range events {
		if event.Type == HarnessEventHumanInput {
			line, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			told = append(told, line)
		}
	}
	for i, wanted := range []struct{ call, filled, device string }{{call: "first", filled: HarnessHumanFilledTyped, device: "dana-phone"},
		{call: "second", filled: HarnessHumanFilledRun, device: "dana-new-phone"}} {
		recorded := testHumanInputEntry(t, entries[i])
		if recorded.State != HarnessHumanInputAnswered || recorded.CallId != wanted.call || len(recorded.Fields) != 1 ||
			recorded.Fields[0].Filled != wanted.filled || recorded.MemberId != host.prompt.MemberId || recorded.MemberId == (Id{}) ||
			recorded.DeviceId != host.prompt.DeviceId || recorded.DeviceName != wanted.device || !recorded.At.Equal(world.clock.Now()) {
			t.Fatalf("the record of %s: %+v", wanted.call, recorded)
		}
		if live := shown[i+1]; live.State != recorded.State || live.CallId != recorded.CallId || live.MemberId != recorded.MemberId || live.Fields[0].Filled != wanted.filled {
			t.Fatalf("the event of %s: %+v", wanted.call, live)
		}
		line, err := entries[i].Entry.Json()
		if err != nil || bytes.Contains(line, []byte(sample)) || bytes.Contains(line, []byte(host.prompt.RequestId.String())) {
			t.Fatal("the record holds the value, or what a dialog answers by")
		}
		told = append(told, line)
		for _, node := range agent.(*harnessAgent).turnPoint().nodes {
			if node.entry.Id() == entries[i].Entry.Id() {
				t.Fatal("the record of a stand-in is on the model's path")
			}
		}
	}
	for _, line := range told {
		for _, private := range []string{sample, "synthetic field", "first.example", "synthetic warning"} {
			if len(told) != len(shown)+len(entries) || bytes.Contains(line, []byte(private)) {
				t.Fatalf("%d events and entries, one of which says %q: %s", len(told), private, line)
			}
		}
	}
}

// A run's end leaves nothing of what the person typed for it: not the sealed value, its key, or the list that knows an
// echo of it. A later run has a list of its own, so only the ended run's own state shows this (§37.17, §37.18).
func TestHumanInputRunEndErases(t *testing.T) {
	world, agent, host, effects := newTestHumanAgent(t, "synthetic-private-erased-test", HumanInputUseRun)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "write", `{"path":"a"}`}), harnessTextCall("waiting"), harnessTextCall("closed"))
	harnessPromptIdle(t, agent, "perform one synthetic call")
	log.until(t, HarnessEventAgentSettled)
	close(host.release)
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	runId, input := agent.Run().Id(), agent.Run().humanInput.Load()
	run, sealed := func() (*humanInputRun, [][]byte) {
		input.stateLock.Lock()
		defer input.stateLock.Unlock()
		sealed := [][]byte{}
		for _, held := range input.runs[runId].held {
			sealed = append(sealed, held.sealed)
		}
		return input.runs[runId], sealed
	}()
	if *effects != 1 || len(sealed) != 1 || input.echoesForRun(runId) == nil {
		t.Fatalf("%d calls ran, and the open run holds %d values", *effects, len(sealed))
	}
	agent.Close()
	input.stateLock.Lock()
	defer input.stateLock.Unlock()
	if len(input.runs) != 0 || len(run.held) != 0 || run.ctx.Err() == nil || slices.ContainsFunc(slices.Concat(sealed[0], run.key), func(b byte) bool { return b != 0 }) {
		t.Fatalf("the ended run left %d runs and %d values", len(input.runs), len(run.held))
	}
}

// An answer that does not record fills nothing, and no view is told it was used.
func TestHumanInputUnrecordedAnswerFillsNothing(t *testing.T) {
	world, agent, host, effects := newTestHumanAgent(t, "synthetic-private-unrecorded-test", "")
	world.journal.stateLock.Lock()
	world.journal.gate = func(node *HarnessJournalNode) error {
		if harnessHumanInputEntry(node.Entry) {
			return errors.New("synthetic journal failure")
		}
		return nil
	}
	world.journal.stateLock.Unlock()
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "write", `{"path":"a"}`}), harnessTextCall("waiting"), harnessTextCall("closed"))
	harnessPromptIdle(t, agent, "perform one synthetic call")
	events := log.until(t, HarnessEventAgentSettled)
	close(host.release)
	events = append(events, log.until(t, HarnessEventCallResumed)...)
	if outcome := events[len(events)-1].ParkedCall().Outcome; outcome != HarnessParkedRefused || *effects != 0 {
		t.Fatalf("an unrecorded answer: %s, and the call ran %d times", outcome, *effects)
	}
	if shown := testHumanInputEvents(events); len(shown) != 1 || shown[0].State != HarnessHumanInputWaiting {
		t.Fatalf("%d private input events for an answer that did not record", len(shown))
	}
	log.until(t, HarnessEventAgentSettled)
}

// A run taken up after a restart continues from its conversation, never from a stand-in's record that came last.
func TestHumanInputRecordIsNoReopenedLeaf(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
	agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"}).(*harnessAgent)
	router.script(harnessTextCall("the answer before the restart"))
	harnessPromptIdle(t, agent, "the question before the restart")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	leaf := agent.turnPoint().leaf
	if err := agent.recordHumanInput(t.Context(), newHarnessHumanInput(HarnessHumanInputDeclined, "first", &HumanInputRequest{
		RunId: agent.run.Id(), Fields: []HumanInputField{{Label: "synthetic field"}}}, world.clock.Now())); err != nil {
		t.Fatal(err)
	}
	if len(testHumanInputEntries(t, world.journal, agent.run.Id())) != 1 || agent.turnPoint().leaf != leaf {
		t.Fatal("the record moved the run's own leaf, or was not kept")
	}
	restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	if got := reopened[0].(*harnessAgent).turnPoint().leaf; got != leaf {
		t.Fatalf("the reopened run continues from %s, not %s", got, leaf)
	}
}

// Only the Harness says how a stand-in stands, a view without the person's authorization learns nothing of it, a device's
// name cannot draw on the terminal, and no view is told the field's label or where the value goes.
func TestHumanInputEventAuthorityAndRendering(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil)
	input := newHarnessHumanInput(HarnessHumanInputWaiting, "first", &HumanInputRequest{
		RunId: agent.Run().Id(), Tool: "service_call", DeviceId: NewId(), Tainted: true,
		Destination: HumanDestination{Origin: "https://first.example:443"},
		Fields:      []HumanInputField{{Kind: "code", Label: "synthetic field"}, {Kind: "text", Label: "another field"}},
	}, time.Date(2026, 1, 2, 10, 42, 0, 0, time.UTC))
	event := func() *HarnessEvent { return newHarnessEventOf(HarnessEventHumanInput, "input", input) }
	if err := world.harness.Emit(agent.Id(), event()); !errors.Is(err, ErrHarnessEventInvalid) {
		t.Fatalf("a tool or a client said a stand-in waits: %v", err)
	}
	withheld, err := json.Marshal(event().WithholdWork())
	if err != nil || bytes.Contains(withheld, []byte(input.DeviceId.String())) || event().WithholdWork().HumanInput() != nil {
		t.Fatalf("an unauthorized view read %s", withheld)
	}
	for _, c := range []struct {
		state  HarnessHumanInputState
		filled string
		why    string
		device string
		wants  []string
	}{
		{state: HarnessHumanInputWaiting, wants: []string{"This run read outside content", "service_call waits for your private input (2 fields)"}},
		{state: HarnessHumanInputAnswered, filled: HarnessHumanFilledTyped, wants: []string{"service_call was given your private input", input.DeviceId.String(), "10:42", "typed"}},
		{state: HarnessHumanInputAnswered, filled: HarnessHumanFilledTyped, device: "dana\x1b[2J-phone", wants: []string{" on dana", "-phone at 10:42"}},
		{state: HarnessHumanInputDeclined, why: harnessHumanWhyDeclined, wants: []string{"service_call was given no private input", "declined"}},
	} {
		input.State, input.Fields[0].Filled, input.Why, input.DeviceName = c.state, c.filled, c.why, c.device
		lines, err := renderHarnessHumanInput(event())
		text := strings.Join(lines, "\n")
		if err != nil || strings.Contains(text, "\x1b") || strings.Contains(text, "synthetic") || strings.Contains(text, "first.example") {
			t.Fatalf("%s rendered as %q: %v", c.state, text, err)
		}
		for _, want := range c.wants {
			if !strings.Contains(text, want) {
				t.Fatalf("%s does not say %q: %q", c.state, want, text)
			}
		}
	}
	input.State = "unknown"
	if lines, err := renderHarnessHumanInput(event()); err == nil {
		t.Fatalf("an unknown state rendered as %v", lines)
	}
}

// A call that waits at the dialog itself, as an attached harness's does, has every end kept beside its run: how each
// field was filled before the call has the value, and else why it was not. What is kept says no label, no destination
// and no value, and an answer that is not kept fills nothing.
func TestHumanInputRecordsAHeldCall(t *testing.T) {
	const sample = "fictional value"
	clock := newHarnessTestClock()
	host := &testHumanHost{text: sample, use: HumanInputUseRun}
	input := newTestHuman(t, host)
	input.settings.Clock, input.settings.MemberId = clock, NewId()
	runId, agentId := NewId(), NewId()
	defer input.EndRun(runId)
	kept, unkept := []*HarnessHumanInput{}, error(nil)
	input.settings.Record = func(ctx context.Context, asker Id, ended *HarnessHumanInput) error {
		if asker != agentId || ctx.Err() != nil {
			t.Errorf("an end of %s's is kept with %v", asker, ctx.Err())
		}
		kept = append(kept, ended)
		return unkept
	}
	request := HumanInputRequest{RunId: runId, AgentId: agentId, Tool: "enclave_exec", Call: "login < demo", Destination: HumanDestination{Origin: "https://demo.example:443"}}
	left, leave := context.WithCancel(t.Context())
	leave()
	leaving := &testHumanLeavingHost{testHumanHost: host}
	for i, step := range []struct {
		label  string
		set    func()
		state  HarnessHumanInputState
		filled string
		why    string
	}{
		{label: "synthetic field", set: func() {}, state: HarnessHumanInputAnswered, filled: HarnessHumanFilledTyped},
		{label: "synthetic field", set: func() {}, state: HarnessHumanInputAnswered, filled: HarnessHumanFilledRun},
		{label: "another field", set: func() { host.declined = true }, state: HarnessHumanInputDeclined, why: harnessHumanWhyDeclined},
		{label: "third field", set: func() { host.declined, host.wrongDevice = false, true }, state: HarnessHumanInputDeclined, why: harnessHumanWhyChanged},
		{label: "fourth field", set: func() {
			host.wrongDevice = false
			leaving.leave = func() { clock.Advance(2 * input.settings.PromptTimeout) }
			input.settings.Host = leaving
		}, state: HarnessHumanInputDeclined, why: harnessHumanWhyExpired},
		{label: "fifth field", set: func() { leaving.leave = func() { input.EndRun(runId) } }, state: HarnessHumanInputDeclined, why: harnessHumanWhyEnded},
		// a device that was suspended with the dialog open
		{label: "sixth field", set: func() { input.settings.Host = &testHumanGoneHost{testHumanHost: host} }, state: HarnessHumanInputDeclined, why: harnessHumanWhyEnded},
	} {
		step.set()
		values, err := input.resolve(t.Context(), request, []HumanInputField{{Kind: "text", Label: step.label}})
		if (err == nil) != (step.state == HarnessHumanInputAnswered) || len(kept) != i+1 {
			t.Fatalf("step %d: %v, %d ends kept", i, err, len(kept))
		}
		if values != nil {
			values.close()
		}
		ended := kept[i]
		if ended.State != step.state || ended.Why != step.why || ended.CallId != "" || ended.RunId != runId || ended.ToolName != "enclave_exec" ||
			ended.MemberId != input.settings.MemberId || ended.DeviceId != input.settings.DeviceId || !ended.At.Equal(clock.Now()) ||
			len(ended.Fields) != 1 || ended.Fields[0].Filled != step.filled {
			t.Fatalf("step %d is kept as %+v", i, ended)
		}
		encoded, err := json.Marshal(ended)
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{sample, step.label, "demo.example", host.prompt.RequestId.String()} {
			if bytes.Contains(encoded, []byte(private)) {
				t.Fatalf("step %d keeps %q: %s", i, private, encoded)
			}
		}
	}
	// a caller that left before the dialog was never asked
	if _, err := input.resolve(left, request, []HumanInputField{{Kind: "text", Label: "seventh field"}}); err == nil || len(kept) != 7 {
		t.Fatalf("a caller that had left: %v, %d ends kept", err, len(kept))
	}
	input.settings.Host, unkept = host, errors.New("the vault takes nothing")
	last := []HumanInputField{{Kind: "text", Label: "eighth field"}}
	if values, err := input.resolve(t.Context(), request, last); err == nil || values != nil {
		t.Fatal("an answer that was not kept filled its call")
	}
	// nor does it fill a later call of the run, though the person chose to keep it for the run
	unkept = nil
	prompts := host.calls
	values, err := input.resolve(t.Context(), request, last)
	if err != nil || host.calls != prompts+1 || kept[len(kept)-1].Fields[0].Filled != HarnessHumanFilledTyped {
		t.Fatalf("the call after it: %v, asked %d times, kept as %+v", err, host.calls-prompts, kept[len(kept)-1])
	}
	values.close()
}

// A host whose device lost its standing with the dialog open.
type testHumanGoneHost struct {
	*testHumanHost
}

// Shows the request and has no answer to give.
func (self *testHumanGoneHost) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	self.testHumanHost.prompt = request
	return nil, ErrHumanInputUnavailable
}

// A host whose runs ask through one broker, and whose enclave is the test's.
type testHumanBashEndHost struct {
	SidecarHost
	HumanEnclaveHost
	input *HumanInput
}

// The one broker of the host's runs.
func (self *testHumanBashEndHost) HumanInputFor(*Sidecar) *HumanInput { return self.input }

// The daemon says whose command it runs. One of an attached harness's run is recorded and counted there; one the person
// typed at their own terminal is of no run, and is filled with nothing kept or counted (DESIGN-COMPUTE 37.17).
func TestHumanBashOwnCommandIsOfNoRun(t *testing.T) {
	_, world, _ := newTestHumanDevice(t)
	input := newTestHuman(t, &testHumanHost{text: "fictional value"})
	kept, counted := []*HarnessHumanInput{}, 0
	input.settings.Record = func(ctx context.Context, agentId Id, ended *HarnessHumanInput) error {
		kept = append(kept, ended)
		return nil
	}
	input.settings.Count = func(context.Context, Id, func(tally *RunPrivateTally)) { counted += 1 }
	enclave := &testHumanEnclaveEnd{testHumanEnclave: &testHumanEnclave{destination: HumanDestination{
		EnclaveId: NewId(), IncarnationId: NewId(), Origin: "demo", Provider: "synthetic", Label: "A1", Egress: "none"}}, stdout: "done"}
	world.sidecar.host = &testHumanBashEndHost{SidecarHost: world.sidecar.host, HumanEnclaveHost: enclave, input: input}
	params, runId := &HumanBashParams{Command: "login < ⟦ask:password:Demo⟧"}, NewId()
	defer input.EndRun(runId)
	for _, step := range []struct {
		runId Id
		kept  int
		count int
	}{{}, {runId: runId, kept: 1, count: 2}, {kept: 1, count: 2}} {
		result, err := world.sidecar.HumanBash(t.Context(), params, step.runId, Id{})
		if err != nil || result.Stdout != "done" {
			t.Fatalf("the command of run %s: %+v, %v", step.runId, result, err)
		}
		if len(kept) != step.kept || counted != step.count {
			t.Fatalf("after the command of run %s %d ends are kept and %d counts made", step.runId, len(kept), counted)
		}
	}
	if kept[0].RunId != runId || kept[0].ToolName != "enclave_exec" {
		t.Fatalf("the attached run's command is kept as %+v", kept[0])
	}
}

// A dialog that something else ends while it is open.
type testHumanLeavingHost struct {
	*testHumanHost
	leave func()
}

// Shows the request, then ends the wait with no answer.
func (self *testHumanLeavingHost) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	self.testHumanHost.prompt = request
	self.leave()
	<-ctx.Done()
	return nil, ctx.Err()
}
