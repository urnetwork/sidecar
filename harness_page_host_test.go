//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The frame's port as a test holds it: every message the page host posts, in order.
type harnessTestPagePort struct {
	messages chan []byte
}

func newHarnessTestPagePort() *harnessTestPagePort {
	return &harnessTestPagePort{messages: make(chan []byte, 4096)}
}

// Keeps message.
func (self *harnessTestPagePort) Post(message []byte) {
	self.messages <- message
}

// One posted event, as the page reads it.
type harnessTestPageEvent struct {
	Kind  string          `json:"kind"`
	Event json.RawMessage `json:"event"`
}

// The posted events up to and with the first of eventType for agentId, failing past a guard.
func (self *harnessTestPagePort) until(t *testing.T, agentId string, eventType HarnessEventType) []map[string]any {
	t.Helper()
	events := []map[string]any{}
	guard := time.After(testScaled(60 * time.Second))
	for {
		select {
		case message := <-self.messages:
			posted := &harnessTestPageEvent{}
			if err := json.Unmarshal(message, posted); err != nil || posted.Kind != harnessPageEventKind {
				t.Fatalf("the port carried %s: %v", message, err)
			}
			event := map[string]any{}
			if err := json.Unmarshal(posted.Event, &event); err != nil {
				t.Fatal(err)
			}
			events = append(events, event)
			if event["agent"] == agentId && event["type"] == string(eventType) {
				return events
			}
		case <-guard:
			t.Fatalf("no %s for %s reached the page", eventType, agentId)
		}
	}
}

// The page's request through the host, its reply decoded.
func harnessTestPageCall(t *testing.T, host *HarnessPageHost, request string, view any) *harnessPageReply {
	t.Helper()
	reply := &harnessPageReply{}
	encoded := host.HandleJson(context.Background(), []byte(request))
	raw := &struct {
		harnessPageReply
		Harness json.RawMessage `json:"harness"`
	}{}
	if err := json.Unmarshal(encoded, raw); err != nil {
		t.Fatalf("the reply %s: %v", encoded, err)
	}
	*reply = raw.harnessPageReply
	if view != nil && raw.Harness != nil {
		if err := json.Unmarshal(raw.Harness, view); err != nil {
			t.Fatal(err)
		}
	}
	return reply
}

// A page host on world's Harness, closed at the test's end.
func newHarnessTestPageHost(t *testing.T, world *harnessTestWorld) (*HarnessPageHost, *harnessTestPagePort) {
	t.Helper()
	port := newHarnessTestPagePort()
	host, err := NewHarnessPageHost(&HarnessPageHostArgs{Harness: world.harness, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	return host, port
}

// An agent that did not start with no reason the page could be told says why in the log, with what stood behind a claim
// that was not taken: the reply is only a code. It never says which device holds a session.
func TestPageHostLogsWhyAnAgentDidNotStart(t *testing.T) {
	holder := &SessionClaimHeldError{Holder: NewId()}
	for _, row := range []struct {
		name  string
		cause error
		says  string
	}{
		{name: "a vault that could not be made", cause: errors.New("the log refused the statement"), says: "the log refused the statement"},
		{name: "a session that another device holds", cause: holder, says: ErrSessionClaimHeld.Error()},
	} {
		log := &mailVaultTestLogger{}
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Log: log})
		world.harness.sessionClaims = &harnessSessionClaims{settings: DefaultHarnessSettings(), clock: world.clock,
			open:      func() (*sessionClaimVault, error) { return nil, ErrSessionClaimUnavailable },
			makeVault: func(ctx context.Context) error { return row.cause }}
		host, _ := newHarnessTestPageHost(t, world)
		reply := harnessTestPageCall(t, host, `{"op":"harness_agent","id":"a1","name":"helper","model":"`+harnessTestModel+`"}`, nil)
		if reply.Ok || reply.Code != harnessPageCodeFailed || !strings.Contains(log.text(), row.says) || strings.Contains(log.text(), holder.Holder.String()) {
			t.Errorf("%s: the page was answered %+v, and the log says %q", row.name, reply, log.text())
		}
	}
}

// The page's route to the Harness, entry to result: harness_agent makes an agent of the local profile, harness_prompt
// runs it, its tool writes and reads the agent's workspace through the local profile's own file tools, and every event
// reaches the page through the frame's port as JSON, the run's settling among them.
func TestPageHostPromptRunsAndPostsEvents(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	router.script(
		harnessToolsCall([3]string{"write-1", "write", `{"path":"notes/plan.md","content":"one\ntwo"}`}),
		harnessToolsCall([3]string{"read-1", "read", `{"path":"notes/plan.md"}`}),
		harnessTextCall("The plan has two lines."),
	)
	tools := map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"], "read": harnessToolSpecs["read"]}
	world := newHarnessTestWorld(t, router, tools, nil)
	host, port := newHarnessTestPageHost(t, world)
	if world.harness.appHost() != host || !host.Foreground() || host.Mobile() || host.WorkspaceDirectory() != "" {
		t.Fatal("the page host is not the Harness's host")
	}
	agent := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"a1","op":"harness_agent","name":"web","model":"`+harnessTestModel+`"}`, agent); !reply.Ok || reply.Id != "a1" {
		t.Fatalf("harness_agent: %+v", reply)
	}
	if !agent.Created || agent.Name != "web" || agent.Model != harnessTestModel || agent.StopReason != "" {
		t.Fatalf("the new agent's view: %+v", agent)
	}
	prompted := &HarnessPagePromptView{}
	if reply := harnessTestPageCall(t, host, `{"id":"p1","op":"harness_prompt","agent":"`+agent.Agent+`","text":"Write the plan, then read it back."}`, prompted); !reply.Ok || prompted.Disposition != HarnessPagePromptStarted {
		t.Fatalf("harness_prompt: %+v %+v", reply, prompted)
	}
	events := port.until(t, agent.Agent, HarnessEventAgentSettled)
	types := []string{}
	toolEnds := 0
	for _, event := range events {
		types = append(types, event["type"].(string))
		if event["type"] == string(HarnessEventToolExecutionEnd) {
			toolEnds += 1
			if isError, _ := event["isError"].(bool); isError {
				t.Fatalf("a file tool failed on the page: %v", event)
			}
		}
	}
	if toolEnds != 2 || types[0] != string(HarnessEventAgentStart) {
		t.Fatalf("the page heard %v", types)
	}
	if made := router.made(); len(made) != 3 || !strings.Contains(string(mustJson(made[2])), "one\\ntwo") {
		t.Fatalf("the read's result did not reach the model: %d calls", len(made))
	}
	listed := []*HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"l1","op":"harness_agents"}`, &listed); !reply.Ok || len(listed) != 1 || listed[0].StopReason != "" {
		t.Fatalf("harness_agents: %+v %+v", reply, listed)
	}
	if reply := harnessTestPageCall(t, host, `{"id":"c1","op":"harness_close","agent":"`+agent.Agent+`"}`, nil); !reply.Ok {
		t.Fatalf("harness_close: %+v", reply)
	}
	if reply := harnessTestPageCall(t, host, `{"id":"p2","op":"harness_prompt","agent":"`+agent.Agent+`","text":"again"}`, nil); reply.Ok || reply.Code != harnessPageCodeNotFound {
		t.Fatalf("a closed agent's prompt: %+v", reply)
	}
}

// The origin is the frame's verified port's, the person's: a prompt reaches the run trusted, leaving it untainted, and
// a request naming an origin, or any field no operation reads, is refused unread, as are a bad id, an unknown
// operation and a request past PageRequestByteCount. No error's text reaches the page.
func TestPageHostOriginFromPortOnly(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	router.script(harnessTextCall("Hello."))
	world := newHarnessTestWorld(t, router, nil, nil)
	host, port := newHarnessTestPageHost(t, world)
	agent := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"a1","op":"harness_agent","model":"`+harnessTestModel+`"}`, agent); !reply.Ok {
		t.Fatalf("harness_agent: %+v", reply)
	}
	for _, request := range []string{
		`{"id":"o1","op":"harness_prompt","agent":"` + agent.Agent + `","text":"hi","origin":"unknown"}`,
		`{"id":"o2","op":"harness_prompt","agent":"` + agent.Agent + `","text":"hi","origin":{"kind":"run"}}`,
		`{"id":"o3","op":"harness_prompt","agent":"` + agent.Agent + `","text":"hi","sender":"an unknown run"}`,
		`{"id":"o4","op":"harness_respond_ui","agent":"` + agent.Agent + `","response":{"id":"x","acknowledged":true}}`,
	} {
		reply := harnessTestPageCall(t, host, request, nil)
		if reply.Ok || reply.Code != harnessPageCodeInvalid || reply.Id == "" {
			t.Errorf("%s: %+v", request, reply)
		}
	}
	for request, code := range map[string]string{
		`{"id":"bad id","op":"harness_agents"}`:                                                    harnessPageCodeInvalid,
		`{"id":"u1","op":"harness_secret"}`:                                                        harnessPageCodeUnknownOperation,
		`{"id":"n1","op":"harness_prompt","agent":"nope","text":"x"}`:                              harnessPageCodeNotFound,
		`{"id":"m1","op":"harness_prompt","agent":"` + agent.Agent + `","text":"x","mode":"sudo"}`: harnessPageCodeInvalid,
		`not json`: harnessPageCodeInvalid,
	} {
		if reply := harnessTestPageCall(t, host, request, nil); reply.Ok || reply.Code != code {
			t.Errorf("%s: %+v, want %s", request, reply, code)
		}
	}
	tooLarge := `{"id":"big","op":"harness_prompt","agent":"` + agent.Agent + `","text":"` +
		strings.Repeat("x", world.harness.Settings().PageRequestByteCount) + `"}`
	if reply := harnessTestPageCall(t, host, tooLarge, nil); reply.Ok || reply.Code != harnessPageCodeTooLarge {
		t.Fatalf("a request past the bound: %+v", reply)
	}
	if reply := harnessTestPageCall(t, host, `{"id":"p1","op":"harness_prompt","agent":"`+agent.Agent+`","text":"Say hello."}`, nil); !reply.Ok {
		t.Fatalf("harness_prompt: %+v", reply)
	}
	port.until(t, agent.Agent, HarnessEventAgentSettled)
	id, err := ParseId(agent.Run)
	if err != nil {
		t.Fatal(err)
	}
	if world.runs.Tainted(id) {
		t.Fatal("the page's prompt tainted its run, as an untrusted origin's would")
	}
}

// The page receives an outward action's approval request. A decision after the first
// turn settles resumes the parked call and delivers its result in a new turn.
func TestPageHarnessAsksApprovalOnThePage(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	outward := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
		name:    "make_alias",
		tier:    HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil },
	}}, false, HarnessProfileLocal)
	router := newHarnessScriptedRouter(t)
	router.script(
		harnessToolsCall([3]string{"alias-1", outward.Name, "{}"}),
		harnessTextCall("The alias is waiting for approval."),
		harnessTextCall("The alias is made."),
	)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{outward.Name: outward}, &HarnessArgs{
		Gate: approval.gate, Approvals: approval.approvals,
	})
	approval.gate.runs = world.runs
	host, port := newHarnessTestPageHost(t, world)
	agent := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"a1","op":"harness_agent","model":"`+harnessTestModel+`"}`, agent); !reply.Ok {
		t.Fatalf("harness_agent: %+v", reply)
	}
	runId, err := ParseId(agent.Run)
	if err != nil {
		t.Fatal(err)
	}
	if !world.harness.UiBroker().Attached(runId) {
		t.Fatal("the person is not attached to the page's run")
	}
	if reply := harnessTestPageCall(t, host, `{"id":"p1","op":"harness_prompt","agent":"`+agent.Agent+`","text":"Make the alias ada."}`, nil); !reply.Ok {
		t.Fatalf("harness_prompt: %+v", reply)
	}
	pending := port.until(t, agent.Agent, HarnessEventApprovalPending)
	text, _ := pending[len(pending)-1]["text"].(string)
	if !strings.Contains(text, "alias_create") || !strings.Contains(text, "alias: ada") {
		t.Fatalf("the page's approval_pending: %q", text)
	}
	approvalId := approval.gate.approvalId
	if pending[len(pending)-1]["approvalId"] != approvalId.String() {
		t.Fatal("the page received a different approval request")
	}
	// The pending event can arrive before the gate decides to park. Wait for
	// the idle boundary so the answer always takes the same path.
	port.until(t, agent.Agent, HarnessEventCallParked)
	port.until(t, agent.Agent, HarnessEventAgentSettled)
	opened, ok := world.harness.Agent(mustParseId(t, agent.Agent))
	if !ok {
		t.Fatal("the agent is not open")
	}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(60*time.Second))
	defer cancel()
	if err := opened.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if approval.effect.count() != 0 {
		t.Fatal("the effect ran before the person's decision")
	}
	approval.approvals.decide(approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	resolved := port.until(t, agent.Agent, HarnessEventApprovalResolved)
	decision := resolved[len(resolved)-1]
	channels, _ := decision["channels"].([]any)
	if decision["approvalId"] != approvalId.String() || len(channels) != 1 || channels[0] != "device" {
		t.Fatalf("unexpected approval resolution on the page: %v", decision)
	}
	resumed := port.until(t, agent.Agent, HarnessEventCallResumed)
	call, _ := resumed[len(resumed)-1]["parked"].(map[string]any)
	if call["call"] != "alias-1" || call["outcome"] != string(HarnessParkedRan) {
		t.Fatalf("unexpected resumed call on the page: %v", call)
	}
	settled := port.until(t, agent.Agent, HarnessEventAgentSettled)
	if reason := settled[len(settled)-1]["stopReason"]; reason != HarnessStopEnded || len(router.made()) != 3 {
		t.Fatalf("the resumed turn settled with %v after %d model calls", reason, len(router.made()))
	}
	if approval.effect.count() != 1 {
		t.Fatalf("the effect ran %d times after the decision", approval.effect.count())
	}
}

// A page that closes stops its runs at an item boundary: the page host's Close takes the Harness out of the
// foreground, so the running agent settles at its next boundary with no further model call, and the closed host posts
// nothing more and answers unavailable. The next page's host lists every open run it has not taken up, a run Reopen
// took back from the record after its page closed among them, stopped with page_closed, and the person's next word
// takes it up again.
func TestPageHarnessPageClosedStopsAtItemBoundary(t *testing.T) {
	first := harnessToolsCall([3]string{"write-1", "write", `{"path":"a.txt","content":"a"}`})
	first.release = make(chan struct{})
	router := newHarnessScriptedRouter(t)
	router.script(first, harnessTextCall("Taken up again."))
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{"write": harnessToolSpecs["write"]}, nil)
	host, _ := newHarnessTestPageHost(t, world)
	agent := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"a1","op":"harness_agent","model":"`+harnessTestModel+`"}`, agent); !reply.Ok {
		t.Fatalf("harness_agent: %+v", reply)
	}
	opened, ok := world.harness.Agent(mustParseId(t, agent.Agent))
	if !ok {
		t.Fatal("the agent is not open")
	}
	log := harnessCollect(t, opened)
	if reply := harnessTestPageCall(t, host, `{"id":"p1","op":"harness_prompt","agent":"`+agent.Agent+`","text":"Write a."}`, nil); !reply.Ok {
		t.Fatalf("harness_prompt: %+v", reply)
	}
	<-router.called
	host.Close()
	close(first.release)
	settled := log.until(t, HarnessEventAgentSettled)
	stopReason := ""
	settled[len(settled)-1].Decode("stopReason", &stopReason)
	if stopReason != HarnessStopBackgrounded {
		t.Fatalf("a closed page's run settled %q, not at its item boundary", stopReason)
	}
	if made := router.made(); len(made) != 1 {
		t.Fatalf("the run made %d model calls after its page closed", len(made))
	}
	if reply := harnessTestPageCall(t, host, `{"id":"l1","op":"harness_agents"}`, nil); reply.Ok || reply.Code != harnessPageCodeUnavailable {
		t.Fatalf("a closed page host answered %+v", reply)
	}
	if err := opened.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// a run Reopen took back from the record after its page closed: open in the Harness, taken up by no page yet
	reopened := world.agent(t, &HarnessAgentSpec{Name: "reopened"})

	next, port := newHarnessTestPageHost(t, world)
	listed := []*HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, next, `{"id":"l2","op":"harness_agents"}`, &listed); !reply.Ok || len(listed) != 2 {
		t.Fatalf("the next page lists %+v %+v", reply, listed)
	}
	for _, view := range listed {
		if view.StopReason != HarnessStopPageClosed || view.Running {
			t.Fatalf("the next page lists %+v", view)
		}
	}
	if reply := harnessTestPageCall(t, next, `{"id":"p2","op":"harness_prompt","agent":"`+reopened.Id().String()+`","text":"Go on."}`, nil); !reply.Ok {
		t.Fatalf("the person's word: %+v", reply)
	}
	port.until(t, reopened.Id().String(), HarnessEventAgentSettled)
	if reply := harnessTestPageCall(t, next, `{"id":"l3","op":"harness_agent","agent":"`+reopened.Id().String()+`"}`, agent); !reply.Ok || agent.StopReason != "" {
		t.Fatalf("a run taken up again lists %+v", agent)
	}
}

// A dialog the page's run raised stays in the agent's view, so a page that reloads shows it, and answers only for that
// agent: another agent's id, an option not offered and an accepted disclosure are refused.
func TestPageHostShowsWaitingDialogs(t *testing.T) {
	world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, nil)
	host, port := newHarnessTestPageHost(t, world)
	agent, other := &HarnessPageAgentView{}, &HarnessPageAgentView{}
	for name, view := range map[string]*HarnessPageAgentView{"asks": agent, "other": other} {
		if reply := harnessTestPageCall(t, host, `{"id":"a1","op":"harness_agent","name":"`+name+`","model":"`+harnessTestModel+`"}`, view); !reply.Ok {
			t.Fatalf("harness_agent: %+v", reply)
		}
	}
	answers := make(chan *HarnessUiResponse, 1)
	runId, agentId := mustParseId(t, agent.Run), mustParseId(t, agent.Agent)
	go func() {
		answer, err := world.harness.UiBroker().Ask(t.Context(), runId, agentId,
			&HarnessUiRequest{Id: "ask-1", Method: HarnessUiSelect, Title: "Which plan?", Options: []string{"First", "Second"}})
		if err != nil {
			t.Error(err)
		}
		answers <- answer
	}()
	port.until(t, agent.Agent, HarnessEventUiRequest)
	listed := []*HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"l1","op":"harness_agents"}`, &listed); !reply.Ok || len(listed) != 2 {
		t.Fatalf("harness_agents: %+v", reply)
	}
	for _, view := range listed {
		if view.Agent != agent.Agent {
			if len(view.Dialogs) != 0 {
				t.Errorf("another agent shows the dialog: %+v", view.Dialogs)
			}
			continue
		}
		if len(view.Dialogs) != 1 || view.Dialogs[0].Id != "ask-1" || view.Dialogs[0].Title != "Which plan?" || len(view.Dialogs[0].Options) != 2 {
			t.Errorf("the waiting dialog: %+v", view.Dialogs)
		}
	}
	respond := func(agentId string, value string) *harnessPageReply {
		return harnessTestPageCall(t, host, `{"id":"r1","op":"harness_respond_ui","agent":"`+agentId+`","response":{"id":"ask-1","value":"`+value+`"}}`, nil)
	}
	if reply := respond(other.Agent, "First"); reply.Ok || reply.Code != harnessPageCodeInvalid {
		t.Fatalf("another agent's card answered: %+v", reply)
	}
	if reply := respond(agent.Agent, "Third"); reply.Ok || reply.Code != harnessPageCodeInvalid {
		t.Fatalf("an option not offered: %+v", reply)
	}
	if reply := respond(agent.Agent, "Second"); !reply.Ok {
		t.Fatalf("the person's answer: %+v", reply)
	}
	if answer := <-answers; answer == nil || answer.Value == nil || *answer.Value != "Second" {
		t.Fatalf("the run read %+v", answer)
	}
	port.until(t, agent.Agent, HarnessEventUiResponse)
	after := &HarnessPageAgentView{}
	if reply := harnessTestPageCall(t, host, `{"id":"a2","op":"harness_agent","agent":"`+agent.Agent+`"}`, after); !reply.Ok || len(after.Dialogs) != 0 {
		t.Fatalf("an answered dialog stayed: %+v %+v", reply, after)
	}
}

// An act of the page's whose store or keys gave no answer is not a failed one: the page says that it is not available now,
// so the person knows to try it again.
func TestPageHarnessSaysThatAnUnansweredStoreIsUnavailable(t *testing.T) {
	for _, test := range []struct {
		err  error
		code string
	}{
		{err: fmt.Errorf("evs read: %w", storeTransportFailure{error: errors.New("net/http: fetch() failed")}), code: harnessPageCodeUnavailable},
		{err: &EvsError{Status: http.StatusServiceUnavailable}, code: harnessPageCodeUnavailable},
		{err: ErrGkmNoAnswer, code: harnessPageCodeUnavailable},
		{err: ErrSessionContinueRefused, code: harnessPageCodeUnverified},
		{err: &EvsError{Status: http.StatusForbidden}, code: harnessPageCodeFailed},
		{err: errors.New("anything else"), code: harnessPageCodeFailed},
	} {
		if code := harnessPageCode(test.err); code != test.code {
			t.Errorf("%v answers %q, want %q", test.err, code, test.code)
		}
		if reply := programPageRefusal(test.err); test.code != harnessPageCodeUnverified && reply.Code != test.code {
			t.Errorf("a program's page answers %v with %q, want %q", test.err, reply.Code, test.code)
		}
		if code := disclosurePageCode(test.err); test.code != harnessPageCodeUnverified && code != test.code {
			t.Errorf("the disclosures page answers %v with %q, want %q", test.err, code, test.code)
		}
	}
}
