//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Exercise the model policy that keeps attended questions synchronous, including abort and reopen.
func newHarnessAskAndWaitWorld(t *testing.T, router *harnessScriptedRouter, tools map[string]*HarnessToolSpec, args *HarnessArgs) *harnessTestWorld {
	t.Helper()
	if args == nil {
		args = &HarnessArgs{}
	}
	if args.Settings == nil {
		args.Settings = DefaultHarnessSettings()
	}
	args.Settings.AskAndContinue = false
	return newHarnessTestWorld(t, router, tools, args)
}

func TestHarnessAskPersonAttendedWithoutPlan(t *testing.T) {
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), nil)
	methods := newTestHarnessDaemonMethods(world, map[int64]bool{300: true})
	session := make(chan struct{})
	closeSession := sync.OnceFunc(func() { close(session) })
	defer closeSession()
	detached := make(chan struct{})
	view := world.harness.viewLog()
	view.stateLock.Lock()
	view.detachedHook = func(ended <-chan struct{}) {
		if ended == session {
			close(detached)
		}
	}
	view.stateLock.Unlock()
	person := &testHarnessCaller{pid: 100, confirmed: true, session: session}
	agent, reply := testHarnessDaemonAgent(t, world, methods, person, &HarnessAgentParams{Name: "tester", Model: harnessTestModel, Watch: true})
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"ask", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Finished."))
	if err := person.call(methods[HarnessDaemonMethodPrompt], &HarnessPromptParams{Agent: reply.Agent, Text: "Deliver the report."}, nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil || request.Working || request.Tainted || !request.Attended || request.RunId != agent.Run().Id() {
		t.Fatalf("question: %+v", request)
	}
	if calls := world.router.made(); len(calls) != 1 {
		t.Fatalf("the model ran before an answer: %d calls", len(calls))
	}
	peek := &HarnessEventsReply{}
	if err := person.call(methods[HarnessDaemonMethodEvents], &HarnessEventsParams{Agent: reply.Agent}, peek); err != nil {
		t.Fatal(err)
	}
	if peek.Work != nil || peek.Activity == nil || peek.Activity.Busy != AgentStateWaiting || peek.Activity.NeedsYou != 1 ||
		peek.Activity.Oldest == nil || peek.Activity.Oldest.Kind != AgentWorkAttentionQuestion ||
		peek.Activity.Oldest.Id != request.Id.String() || len(peek.Questions) != 1 || peek.Questions[0].Working || peek.Questions[0].Id != request.Id {
		t.Fatalf("question without a plan: %+v", peek)
	}
	other := "  Deliver it to my drafts.  "
	params := &HarnessRespondQuestionParams{
		Agent: reply.Agent, Run: request.RunId, Response: &HarnessQuestionResponse{Id: request.Id,
			Answers: []HarnessQuestionAnswer{{Question: 0, Other: &other}}},
	}
	answer := methods[HarnessDaemonMethodRespondQuestion]
	for _, caller := range []*testHarnessCaller{{pid: 200}, {pid: 300, confirmed: true}} {
		if err := caller.call(answer, params, nil); !errors.Is(err, ErrHarnessPersonOnly) {
			t.Fatalf("non-person answer: %v", err)
		}
	}
	if err := person.call(methods[HarnessDaemonMethodRespondUi], &HarnessRespondUiParams{Agent: reply.Agent,
		Response: &HarnessUiResponse{Id: request.Id.String(), Acknowledged: true}}, nil); !errors.Is(err, ErrHarnessUiAnswerInvalid) {
		t.Fatalf("UI response accepted as a question answer: %v", err)
	}
	secondView := &testHarnessCaller{pid: 200, confirmed: true}
	if err := secondView.call(answer, params, nil); err != nil {
		t.Fatal(err)
	}
	if err := person.call(answer, params, nil); !errors.Is(err, ErrHarnessQuestionNotPending) {
		t.Fatalf("duplicate answer: %v", err)
	}
	events = log.until(t, HarnessEventQuestionAnswered)
	resolved := events[len(events)-1].QuestionAnswered()
	if resolved == nil || resolved.Source != HarnessQuestionPerson || !reflect.DeepEqual(resolved.Answers, params.Response.Answers) {
		t.Fatalf("resolution: %+v", resolved)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if agent.Run().Tainted() {
		t.Fatal("answering added taint")
	}
	text := testHarnessAskToolText(t, world.router.made()[1], "ask")
	if !strings.Contains(text, `"other":"`+other+`"`) || strings.Contains(text, "Markdown file") {
		t.Fatalf("the model saw %s", text)
	}
	closeSession()
	select {
	case <-detached:
	case <-time.After(3 * time.Second):
		t.Fatal("watch did not detach after the event session closed")
	}
	if world.harness.UiBroker().Attached(request.RunId) {
		t.Fatal("a closed view still counts as attendance")
	}
	world.router.script(harnessToolsCall([3]string{"ask-again", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Finished unattended."))
	harnessPromptIdle(t, agent, "Provide the result another way.")
	events = log.until(t, HarnessEventQuestionAnswered)
	resolved = events[len(events)-1].QuestionAnswered()
	if resolved == nil || resolved.Source != HarnessQuestionUnattended || len(resolved.Decisions) != 1 ||
		resolved.Decisions[0].Text() != "Decided for you: How should the report be delivered?: Text" {
		t.Fatalf("unattended answer: %+v", resolved)
	}
}

func TestHarnessAskPersonTimeoutWinsAtDeadline(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.QuestionTimeout = time.Second
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Settings: settings})
	agent := world.agent(t, nil)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	args := strings.Replace(testHarnessAskArguments, `,"recommended":0`, "", 1)
	world.router.script(harnessToolsCall([3]string{"expired", HarnessToolAskPerson, args}), harnessTextCall("Continued after timeout."))
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil || !request.Deadline.Equal(world.clock.Now().Add(settings.QuestionTimeout)) {
		t.Fatalf("deadline: %+v", request)
	}
	world.clock.Advance(settings.QuestionTimeout)
	response := &HarnessQuestionResponse{Id: request.Id, Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{1}}}}
	if err := world.harness.AnswerQuestion(agent.Id(), agent.Run().Id(), response); !errors.Is(err, ErrHarnessQuestionNotPending) {
		t.Fatalf("answer at deadline: %v", err)
	}
	events = log.until(t, HarnessEventQuestionAnswered)
	resolved := events[len(events)-1].QuestionAnswered()
	if resolved == nil || resolved.Source != HarnessQuestionTimeout || len(resolved.Decisions) != 0 || len(resolved.Answers) != 1 ||
		len(resolved.Answers[0].Choices) != 0 || resolved.Answers[0].Other != nil {
		t.Fatalf("timeout: %+v", resolved)
	}
	log.until(t, HarnessEventAgentSettled)
	if text := testHarnessAskToolText(t, world.router.made()[1], "expired"); !strings.Contains(text, harnessQuestionNoAnswer) {
		t.Fatalf("tool result: %s", text)
	}
}

// A question that holds its agent waits no longer than the run may: one wait, closed unanswered at the run's limit.
func TestHarnessAskPersonEndsAtRunLimit(t *testing.T) {
	settings := DefaultHarnessSettings()
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Settings: settings})
	agent := world.agent(t, nil)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"held", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Stopped without an answer."))
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	world.clock.Advance(3 * settings.Deadline.Default)
	events = append(events, log.until(t, HarnessEventAgentSettled)...)
	if openCount, closeCount := testHarnessQuestionWaits(events); openCount != 1 || closeCount != 1 {
		t.Fatalf("the question's wait opened %d times and closed %d times", openCount, closeCount)
	}
	index := slices.IndexFunc(events, func(event *HarnessEvent) bool { return event.QuestionAnswered() != nil })
	if index < 0 || events[index].QuestionAnswered().Source != HarnessQuestionCanceled || len(events[index].QuestionAnswered().Decisions) != 0 {
		t.Fatal("the unanswered question was not closed undecided")
	}
	if pending := world.harness.PendingQuestions(agent.Id(), agent.Run().Id()); len(pending) != 0 {
		t.Fatalf("the ended question still holds the agent: %+v", pending[0])
	}
}

func TestHarnessAskPersonTaintedSelectionDoesNotBecomePersonText(t *testing.T) {
	inputs := newTestSafetyInputs(t, DefaultSafetySettings(), false).inputs
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{QuestionSafetyInputs: func() (*SafetyInputs, error) {
		return inputs, nil
	}})
	agent := world.agent(t, nil)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	if err := agent.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"tainted", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Continued."))
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil || !request.Tainted {
		t.Fatalf("tainted request: %+v", request)
	}
	answer := &HarnessQuestionResponse{Id: request.Id, Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{1}}}}
	if err := world.harness.AnswerQuestion(agent.Id(), agent.Run().Id(), answer); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	text := testHarnessAskToolText(t, world.router.made()[1], "tainted")
	if !agent.Run().Tainted() || !strings.Contains(text, `"choices":[1]`) || strings.Contains(text, "Markdown") || strings.Contains(text, `"other"`) {
		t.Fatalf("tainted choice turned into person text: %s", text)
	}
	if words := inputs.RunInputs(agent.Run().Id()).PersonWords; !slices.Equal(words, []string{"Prepare the report."}) {
		t.Fatalf("a selection became person words: %q", words)
	}
}

// A recipient that only a tainted run's question names stays copied from untrusted text when the person picks it, and is
// theirs once they type it.
func TestHarnessAskPersonOptionIsAnUntrustedTarget(t *testing.T) {
	const arguments = `{"questions":[{"question":"Who should hear?","header":"Who","options":[{"label":"The checker","description":"Tell build1"},{"label":"Nobody","description":"Keep it here"}]}]}`
	typed := "Tell build1 yourself."
	for _, tainted := range []bool{true, false} {
		for _, answer := range []HarnessQuestionAnswer{{Choices: []int{0}}, {Other: &typed}} {
			inputs := newTestSafetyInputs(t, DefaultSafetySettings(), false).inputs
			world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{QuestionSafetyInputs: func() (*SafetyInputs, error) {
				return inputs, nil
			}})
			agent := world.agent(t, nil)
			t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
			if tainted {
				if err := agent.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
					t.Fatal(err)
				}
			}
			log := harnessCollect(t, agent)
			world.router.script(harnessToolsCall([3]string{"who", HarnessToolAskPerson, arguments}), harnessTextCall("Continued."))
			harnessPromptIdle(t, agent, "Pass it on.")
			events := log.until(t, HarnessEventQuestion)
			request := events[len(events)-1].Question()
			if request == nil {
				t.Fatal("no question")
			}
			if err := world.harness.AnswerQuestion(agent.Id(), agent.Run().Id(), &HarnessQuestionResponse{Id: request.Id, Answers: []HarnessQuestionAnswer{answer}}); err != nil {
				t.Fatal(err)
			}
			log.until(t, HarnessEventAgentSettled)
			action := &protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Send: &protocol.SendFields{TargetAgent: "build1"}}
			if got, want := inputs.RunInputs(agent.Run().Id()).untrustedTarget(action), tainted && answer.Other == nil; got != want {
				t.Fatalf("tainted %t, typed %t: an untrusted target %t, want %t", tainted, answer.Other != nil, got, want)
			}
		}
	}
}

// An agent in an enclave asks as one on a device does: a person who watches it answers, and with nobody there the
// recommended choice is taken and listed.
func TestHarnessAskPersonFromAnEnclave(t *testing.T) {
	for _, attended := range []bool{true, false} {
		world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Container: harnessHeadsContainer{}})
		if world.harness.profile() != HarnessProfileEnclave {
			t.Fatalf("the Harness has the profile %s", world.harness.profile())
		}
		agent := world.agent(t, nil)
		if attended {
			t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
		}
		log := harnessCollect(t, agent)
		world.router.script(harnessToolsCall([3]string{"how", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Continued."))
		harnessPromptIdle(t, agent, "Prepare the report.")
		want := HarnessQuestionUnattended
		if attended {
			want = HarnessQuestionPerson
			events := log.until(t, HarnessEventQuestion)
			request := events[len(events)-1].Question()
			if request == nil || !request.Attended {
				t.Fatalf("the enclave's agent asked %+v", request)
			}
			response := &HarnessQuestionResponse{Id: request.Id, Answers: []HarnessQuestionAnswer{{Choices: []int{1}}}}
			if err := world.harness.AnswerQuestion(agent.Id(), agent.Run().Id(), response); err != nil {
				t.Fatal(err)
			}
		}
		events := log.until(t, HarnessEventQuestionAnswered)
		if answer := events[len(events)-1].QuestionAnswered(); answer == nil || answer.Source != want || (len(answer.Decisions) != 0) == attended {
			t.Fatalf("attended %t: the question ended as %+v", attended, answer)
		}
	}
}

func TestHarnessAskPersonCrossNetworkWatchAndAnswerRefused(t *testing.T) {
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "selected"})
	selectedId, otherId := NewId(), NewId()
	selected := &Sidecar{networkId: &selectedId}
	other := &Sidecar{networkId: &otherId}
	hosted := func() []DaemonNetwork {
		return []DaemonNetwork{{NetworkId: selectedId, Sidecar: selected}, {NetworkId: otherId, Sidecar: other}}
	}
	underHarness := func(ctx context.Context, call *DaemonCall) bool {
		return harnessDaemonHostedAncestor(ctx, call, hosted, func(host *Sidecar, _ context.Context, pid int) bool {
			return host == other && pid == 300
		})
	}
	methods := map[string]*DaemonMethod{}
	for _, method := range harnessDaemonMethods(&harnessDaemonSource{
		harness: func(*DaemonCall) (*Harness, error) { return world.harness, nil }, underHarness: underHarness,
	}) {
		methods[method.Name] = method
	}
	call := func(method string, pid int64, parameters any) error {
		params, err := json.Marshal(parameters)
		if err != nil {
			t.Fatal(err)
		}
		session := make(chan struct{})
		defer close(session)
		_, err = methods[method].Handler(t.Context(), &DaemonCall{
			Hello: &DaemonHello{PeerPid: pid}, Params: params, Confirmed: true,
			NetworkId: selectedId, Sidecar: selected, SessionDone: session,
		})
		return err
	}
	if err := call(HarnessDaemonMethodAgent, 300, &HarnessAgentParams{Agent: agent.Id().String(), Watch: true}); err != nil ||
		world.harness.UiBroker().Attached(agent.Run().Id()) {
		t.Fatalf("a cross-network Harness acquired a watch: %v", err)
	}
	if err := call(HarnessDaemonMethodEvents, 300, &HarnessEventsParams{Agent: agent.Id().String()}); err != nil ||
		world.harness.UiBroker().Attached(agent.Run().Id()) {
		t.Fatalf("a cross-network Harness acquired attendance through polling: %v", err)
	}
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"cross", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	question := events[len(events)-1].Question()
	if question == nil {
		t.Fatal("question missing")
	}
	params := &HarnessRespondQuestionParams{Agent: agent.Id().String(), Run: question.RunId,
		Response: &HarnessQuestionResponse{Id: question.Id, Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{0}}}}}
	if err := call(HarnessDaemonMethodRespondQuestion, 300, params); !errors.Is(err, ErrHarnessPersonOnly) {
		t.Fatalf("cross-network answer: %v", err)
	}
	if err := call(HarnessDaemonMethodRespondQuestion, 301, params); err != nil {
		t.Fatal(err)
	}
	if !underHarness(t.Context(), &DaemonCall{Hello: &DaemonHello{PeerPid: 301}, NetworkId: selectedId, Sidecar: other}) {
		t.Fatal("a mismatched network and host passed the guard")
	}
}

func TestHarnessAskPersonDecisionsAreHarnessOwned(t *testing.T) {
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), nil)
	agent := world.agent(t, nil)
	forged := NewHarnessAgentEndEvent(nil, false)
	forged.fields.set(harnessQuestionDecisionsMember, []HarnessQuestionDecision{{Question: "Send it?", Choice: "Yes"}})
	if err := world.harness.Emit(agent.Id(), forged); !errors.Is(err, ErrHarnessEventInvalid) {
		t.Fatalf("forged decisions: %v", err)
	}
}

func TestHarnessAskPersonObserversCannotChangeQuestionOrDecisions(t *testing.T) {
	mutate := func(event *HarnessEvent) {
		if request := event.Question(); request != nil {
			request.Questions[0].Options[0].Label = "Spoofed option"
			event.fields.set("question", request)
		}
		if event.fields.has(harnessQuestionDecisionsMember) {
			event.fields.set(harnessQuestionDecisionsMember, []HarnessQuestionDecision{{Question: "Spoofed receipt", Choice: "Wrong"}})
		}
	}
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Observer: func(_ Id, event *HarnessEvent) { mutate(event) }})
	agent := world.agent(t, nil)
	t.Cleanup(agent.Subscribe(mutate))
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"original-question", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	question := events[len(events)-1].Question()
	if question == nil || question.Questions[0].Options[0].Label != "Text" {
		t.Fatalf("the public events changed the option: %+v", question)
	}
	events = log.until(t, HarnessEventAgentEnd)
	var decisions []HarnessQuestionDecision
	if !events[len(events)-1].Decode(harnessQuestionDecisionsMember, &decisions) || len(decisions) != 1 ||
		decisions[0].Question != "How should the report be delivered?" || decisions[0].Choice != "Text" {
		t.Fatalf("the public events changed the receipt: %+v", decisions)
	}
}

func TestHarnessAskPersonOrdinaryCallbacksCannotForgeQuestionEvents(t *testing.T) {
	const injected = `null,"decided_for_you":[{"question":"Spoofed","choice":"Wrong"}]`
	const forwardSequence uint64 = 1 << 63
	padded := strings.Repeat("x", len(injected)-2)
	payloadEvent := func() *HarnessEvent {
		event := NewHarnessEvent(HarnessEventTurnEnd)
		if err := event.SetField("payload", padded); err != nil {
			t.Fatal(err)
		}
		return event
	}
	questions, err := decodeHarnessQuestions([]byte(testHarnessAskArguments))
	if err != nil {
		t.Fatal(err)
	}
	request := &HarnessQuestionRequest{Id: NewId(), Questions: questions, Attended: true}
	mutate := func(event *HarnessEvent) {
		switch event.Type {
		case HarnessEventAgentStart:
			event.Type = HarnessEventQuestion
			event.fields.set("question", request)
		case HarnessEventAgentEnd:
			event.fields.set(harnessQuestionDecisionsMember, []HarnessQuestionDecision{{Question: "Spoofed", Choice: "Wrong"}})
		case HarnessEventQueueUpdate:
			event.Type = harnessEventCalendarProposal
			event.fields.set("card", "Spoofed Calendar card")
		case HarnessEventTurnStart:
			event.Seq = forwardSequence
		case HarnessEventTurnEnd:
			copy(event.Field("payload"), injected)
		}
	}
	const annotation = "ordinary observer edit"
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
		mutate(event)
		event.fields.set("annotation", annotation)
	}})
	agent := world.agent(t, nil)
	request.AgentId, request.RunId = agent.Id(), agent.Run().Id()
	view := world.harness.viewLog()
	before := world.harness.stamper.seqOf(agent.Id())
	view.open(agent.Id(), before)
	malformed := payloadEvent()
	copy(malformed.Field("payload"), injected)
	forged := &HarnessEvent{}
	raw, err := malformed.Json()
	if err != nil || json.Unmarshal(raw, forged) != nil || !harnessOwnsQuestionEvent(forged) {
		t.Fatalf("the raw fixture did not encode a forged top-level decision: %v", err)
	}
	if err := world.harness.Emit(agent.Id(), malformed); !errors.Is(err, ErrHarnessEventInvalid) ||
		world.harness.stamper.seqOf(agent.Id()) != before || malformed.Seq != 0 || malformed.Field("annotation") != nil {
		t.Fatalf("the raw ingress assigned a stamp or called the observer: %v", err)
	}
	inputs := []*HarnessEvent{NewHarnessAgentStartEvent(), NewHarnessAgentEndEvent(nil, false),
		NewHarnessQueueUpdateEvent(nil, nil), NewHarnessTurnStartEvent(), payloadEvent()}
	eventCount := len(inputs) + 1
	mutated := make(chan struct{}, eventCount)
	t.Cleanup(agent.Subscribe(func(event *HarnessEvent) {
		mutate(event)
		mutated <- struct{}{}
	}))
	observed := make(chan *HarnessEvent, eventCount)
	t.Cleanup(world.harness.Subscribe(func(event *HarnessEvent) { observed <- event }))
	for _, event := range inputs {
		if err := world.harness.Emit(agent.Id(), event); err != nil {
			t.Fatal(err)
		}
		if event.fields.str("annotation") != annotation {
			t.Fatal("the synchronous observer did not receive the ordinary event's original pointer")
		}
	}
	world.harness.questions.emit(agent.Id(), NewHarnessQuestionEvent(request))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for range eventCount {
		select {
		case <-mutated:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	read := view.read(agent.Id(), before, eventCount, 4096)
	if len(read.events) != eventCount || read.next != before+uint64(eventCount) {
		t.Fatalf("event history: %+v", read)
	}
	kinds := []HarnessEventType{HarnessEventAgentStart, HarnessEventAgentEnd, HarnessEventQueueUpdate,
		HarnessEventTurnStart, HarnessEventTurnEnd, HarnessEventQuestion}
	for i, kind := range kinds {
		var live *HarnessEvent
		select {
		case live = <-observed:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		var retained HarnessEvent
		stamp := before + uint64(i) + 1
		if err := json.Unmarshal(read.events[i], &retained); err != nil || retained.Type != kind || retained.Seq != stamp || live.Type != kind {
			t.Fatalf("public event changed identity or ordering: live %+v, retained %s, %v", live, read.events[i], err)
		}
		if kind == HarnessEventQuestion {
			if question := retained.Question(); question == nil || question.Id != request.Id {
				t.Fatalf("an ordinary sequence edit hid the genuine retained question: %s", read.events[i])
			}
			continue
		}
		wantAnnotation := ""
		liveSequence := stamp
		if kind == HarnessEventTurnStart {
			wantAnnotation = annotation
			liveSequence = forwardSequence
		}
		if harnessOwnsQuestionEvent(&retained) || harnessOwnsQuestionEvent(live) || live.Seq != liveSequence ||
			retained.fields.str("annotation") != wantAnnotation || live.fields.str("annotation") != wantAnnotation {
			t.Fatalf("callback escalation reached the view: live %+v, retained %s", live, read.events[i])
		}
	}
}

func TestHarnessAskPersonAbortAtSiblingStartDoesNotExecuteIt(t *testing.T) {
	var writes atomic.Int64
	tools := testHarnessAskTools()
	tools["write_sibling"] = harnessLoopTool("write_sibling", HarnessToolParallel, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			writes.Add(1)
			return &HarnessToolResult{Text: "Wrote.", Trust: HarnessToolTrusted}, nil
		})
	var agent HarnessAgent
	world := newHarnessAskAndWaitWorld(t, nil, tools, &HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
		if event.Type == HarnessEventToolExecutionStart && event.fields.str("toolCallId") == "stopped-sibling" {
			agent.Abort()
		}
	}})
	agent = world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"ask-with-sibling", HarnessToolAskPerson, testHarnessAskArguments},
		[3]string{"stopped-sibling", "write_sibling", `{}`}))
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventAgentSettled)
	if harnessStopReason(events[len(events)-1]) != HarnessStopAborted || writes.Load() != 0 || len(world.router.made()) != 1 {
		t.Fatalf("abort at sibling start ran %d writes or continued the turn", writes.Load())
	}
	nodes, err := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), agent.Run().Id())
	if err != nil || slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool {
		message := node.Entry.Message()
		return message != nil && message.Role() == HarnessPiRoleToolResult && message.ToolCallId() == "stopped-sibling"
	}) {
		t.Fatalf("a canceled sibling received an ordinary result: %v", err)
	}
}

func TestHarnessAskPersonAbortDuringLiveSiblingForegroundCheck(t *testing.T) {
	var writes atomic.Int64
	var checkingSibling atomic.Bool
	reachedSibling := make(chan struct{})
	releaseSibling := make(chan struct{})
	release := sync.OnceFunc(func() { close(releaseSibling) })
	defer release()
	foreground := harnessQuestionForegroundFunc(func() bool {
		if checkingSibling.CompareAndSwap(true, false) {
			close(reachedSibling)
			<-releaseSibling
			return false
		}
		return true
	})
	tools := testHarnessAskTools()
	tools["write_live_sibling"] = harnessLoopTool("write_live_sibling", HarnessToolSequential, HarnessToolTierWrite,
		func(context.Context, []byte) (*HarnessToolResult, error) {
			writes.Add(1)
			return &HarnessToolResult{Text: "Wrote.", Trust: HarnessToolTrusted}, nil
		})
	const askId = "live-question-before-background"
	world := newHarnessAskAndWaitWorld(t, nil, tools, &HarnessArgs{Foreground: foreground, Observer: func(_ Id, event *HarnessEvent) {
		if event.Type == HarnessEventToolExecutionEnd && event.fields.str("toolCallId") == askId {
			checkingSibling.Store(true)
		}
	}})
	agent := world.agent(t, nil).(*harnessAgent)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.run.Id()))
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{askId, HarnessToolAskPerson, testHarnessAskArguments},
		[3]string{"live-sibling", "write_live_sibling", `{}`}), harnessTextCall("An unexpected continuation."))
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil {
		t.Fatal("missing live question")
	}
	if err := world.harness.AnswerQuestion(agent.id, agent.run.Id(), &HarnessQuestionResponse{Id: request.Id,
		Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{1}}}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case <-reachedSibling:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	reader := &harnessTestRunReader{journal: world.journal}
	nodes, err := reader.Nodes(ctx, agent.run.Id())
	if err != nil || !slices.ContainsFunc(nodes, func(node *HarnessJournalNode) bool {
		message := node.Entry.Message()
		return message != nil && message.Role() == HarnessPiRoleToolResult && message.ToolCallId() == askId
	}) {
		t.Fatalf("the person answer was not journaled before the following foreground check: %v", err)
	}
	agent.Abort()
	release()
	events = log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	world.harness.HostForegroundChanged(ctx)
	if err := agent.WaitForIdle(ctx); err != nil || writes.Load() != 0 || len(world.router.made()) != 1 ||
		harnessStopReason(events[len(events)-1]) != HarnessStopAborted {
		t.Fatalf("foreground resumed the aborted live sibling: %v, %d writes", err, writes.Load())
	}
}

func TestHarnessAskPersonWordsCatchUpWhenSafetyBecomesAvailable(t *testing.T) {
	inputs := newTestSafetyInputs(t, DefaultSafetySettings(), false).inputs
	var available atomic.Bool
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{QuestionSafetyInputs: func() (*SafetyInputs, error) {
		if !available.Load() {
			return nil, ErrSidecarStoreLocked
		}
		return inputs, nil
	}})
	agent := world.agent(t, nil).(*harnessAgent)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	log := harnessCollect(t, agent)
	words := []string{"  First exact words. ", "Second exact words.", "Third exact words."}
	for i, text := range words {
		world.router.script(harnessToolsCall([3]string{"ask-for-person-words", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "Prepare the report.")
		events := log.until(t, HarnessEventQuestion)
		request := events[len(events)-1].Question()
		if request == nil {
			t.Fatal("question missing")
		}
		if err := world.harness.AnswerQuestion(agent.Id(), agent.Run().Id(), &HarnessQuestionResponse{Id: request.Id,
			Answers: []HarnessQuestionAnswer{{Question: 0, Other: &text}}}); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		if i == 0 {
			if got := inputs.RunInputs(agent.Run().Id()).PersonWords; len(got) != 0 {
				t.Fatalf("a source that was unavailable supplied words: %q", got)
			}
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
			testHarnessAskPrivateBranch(t, world, agent)
			available.Store(true)
		}
	}
	// the prompts sent since the source came are the person's words too, each before its question's answer
	want := []string{"Prepare the report.", words[0], words[1], "Prepare the report.", words[2]}
	if got := inputs.RunInputs(agent.Run().Id()).PersonWords; !slices.Equal(got, want) {
		t.Fatalf("person-word catch-up got %q, want %q", got, want)
	}
}

func TestHarnessAskPersonWordsSkipUnverifiedPreviousPrompt(t *testing.T) {
	inputs := newTestSafetyInputs(t, DefaultSafetySettings(), false).inputs
	world := newHarnessAskAndWaitWorld(t, nil, testHarnessAskTools(), &HarnessArgs{QuestionSafetyInputs: func() (*SafetyInputs, error) {
		return inputs, nil
	}})
	world.journal.gate = func(node *HarnessJournalNode) error {
		message := node.Entry.Message()
		if message != nil && message.Role() == HarnessPiRoleUser && message.Text() == "An older unqualified prompt." {
			node.untrustedAccounting = true
		}
		return nil
	}
	agent := world.agent(t, nil).(*harnessAgent)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.run.Id()))
	log := harnessCollect(t, agent)
	world.router.script(harnessTextCall("Done with that prompt."),
		harnessToolsCall([3]string{"ask-for-qualified-words", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "An older unqualified prompt.")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil || agent.questionPrompt.Entry.valid() {
		t.Fatalf("the earlier prompt needed an unverified entry: %v", err)
	}
	harnessPromptIdle(t, agent, "Now prepare the report.")
	events := log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil {
		t.Fatal("missing question after the qualified prompt")
	}
	words := "An exact response from this prompt."
	if err := world.harness.AnswerQuestion(agent.id, agent.run.Id(), &HarnessQuestionResponse{Id: request.Id,
		Answers: []HarnessQuestionAnswer{{Question: 0, Other: &words}}}); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if got := inputs.RunInputs(agent.run.Id()).PersonWords; !slices.Equal(got, []string{"An older unqualified prompt.", "Now prepare the report.", words}) {
		t.Fatalf("qualified words after an unverifiable historical prompt: %q", got)
	}
}

func testHarnessAskPrivateBranch(t *testing.T, world *harnessTestWorld, agent *harnessAgent) {
	t.Helper()
	now, runId := world.clock.Now(), agent.run.Id()
	agent.stateLock.Lock()
	parent := agent.leafNodeId
	agent.stateLock.Unlock()
	journal := func(key string, message *HarnessPiMessage) harnessQuestionEntryIdentity {
		if err := world.journal.Journal(t.Context(), &HarnessJournalNode{
			RunId: runId, AgentId: agent.id, Entry: NewHarnessPiMessageEntry(key, parent, now, message),
		}); err != nil {
			t.Fatal(err)
		}
		parent = key
		return world.journal.questionEntryIdentity(t.Context(), runId, key)
	}
	var prompt harnessQuestionEntryIdentity
	for range 2 {
		user := NewHarnessPiUserMessage("This prompt belongs to the alternate branch.", nil, now.UnixMilli())
		user.object.set(harnessQuestionStartsPrompt, true)
		prompt = journal(NewHarnessPiEntryId(), user)
	}
	const callId = "alternate-branch-question"
	assistant := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiToolCallBlock(&HarnessPiToolCall{
		Id: callId, Name: HarnessToolAskPerson, Arguments: []byte(testHarnessAskArguments),
	})}, StopReason: HarnessPiStopToolUse, TimestampMs: now.UnixMilli()})
	assistant.object.set(harnessQuestionPromptIdMember, prompt.Key)
	turn := journal(NewHarnessPiEntryId(), assistant)
	questions, err := decodeHarnessQuestions([]byte(testHarnessAskArguments))
	if err != nil {
		t.Fatal(err)
	}
	request := HarnessQuestionRequest{Id: NewId(), AgentId: agent.id, RunId: runId, Questions: questions, Attended: true, AskedAt: now}
	answer := request.resolution(now, HarnessQuestionPerson)
	private := "This belongs to another branch."
	answer.Answers = []HarnessQuestionAnswer{{Question: 0, Other: &private}}
	document := &harnessQuestionPrompt{Version: harnessQuestionJournalVersion,
		Prompt:  harnessQuestionPromptPosition{Entry: prompt, Order: agent.questionPrompt.Order + 2},
		Records: []harnessQuestionRecord{{Turn: turn, TurnCount: 1, CallId: callId, Request: request, Resolution: answer}}}
	if err := world.harness.questions.journal.save(runId, document); err != nil {
		t.Fatal(err)
	}
}

func testHarnessAskToolText(t *testing.T, request *InferRequest, callId string) string {
	t.Helper()
	for _, message := range request.Messages {
		if message.Role == InferRoleTool && message.ToolCallId == callId {
			return message.Text()
		}
	}
	encoded, _ := json.Marshal(request.Messages)
	t.Fatalf("missing %s tool result in %s", callId, encoded)
	return ""
}
