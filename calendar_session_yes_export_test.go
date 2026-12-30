//go:build !ios_extension && !sidecar_http && !js

// The bridge calendar_session_yes_test.go builds its world through: the calendar's tools and component over the test's links
// and transport, the approval tests' own gate, ledger and run store under them, and the member's phone that decides. The
// requests that the gate shows a harness's prompt are kept, and GrantEverything has a standing grant cover every action.

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One world (see the file header).
type CalendarYesWorldForTest struct {
	t        *testing.T
	approval *testApprovalWorld
	tools    *CalendarTools
	// the requests that a harness's prompt was shown
	promptedIds []Id
}

// One agent's call of a write tool; made again as it is, it is the same call.
type CalendarYesCallForTest struct {
	RunId   Id
	AgentId Id
	CallId  string
	Tool    string
	Args    []byte
}

// A world over links and transport.
func NewCalendarYesWorldForTest(t *testing.T, links CalendarToolLinks, transport *CalendarTransport) *CalendarYesWorldForTest {
	t.Helper()
	world := &CalendarYesWorldForTest{t: t, approval: newTestApprovalWorld(t)}
	openLinks := func() (CalendarToolLinks, error) { return links, nil }
	openTransport := func() (*CalendarTransport, error) { return transport, nil }
	component, err := NewCalendarComponent(&CalendarComponentArgs{Links: openLinks, Transport: openTransport,
		Ledger: func() (*ApprovalLedger, error) { return world.approval.ledger, nil }, Clock: world.approval.clock})
	if err != nil {
		t.Fatal(err)
	}
	world.tools, err = NewCalendarTools(&CalendarToolsArgs{Links: openLinks, Transport: openTransport,
		Policy: func(context.Context) (*ComputeRoutePolicy, error) { return &ComputeRoutePolicy{Enabled: true}, nil },
		Clock:  world.approval.clock,
		// a device with no credentials, as a daemon's matcher reads one
		Secrets:   func() (SafetySecretMatcher, error) { return NewSecretMatcher(nil, nil), nil },
		Component: func() (*CalendarComponent, error) { return component, nil },
		// the daemon's credentials, none of which an event here holds: unread, they would add §27.7's secret to every card
		Secrets: func() (SafetySecretMatcher, error) { return &testSafetySecrets{}, nil },
		SessionYeses: func() (*CalendarSessionYeses, error) {
			return &CalendarSessionYeses{Inbox: world.approval.inbox, Runs: world.approval.runs}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	world.approval.lookups[SidecarActionCalendarWrite] = component.Lookup
	world.approval.harness = approvalHarnessFunc(func(_ context.Context, _ *SidecarAction, request *StoredApprovalRequest) ([]byte, error) {
		world.promptedIds = append(world.promptedIds, request.ApprovalId())
		return nil, nil
	})
	return world
}

// From now on a standing grant covers every action.
func (self *CalendarYesWorldForTest) GrantEverything() {
	self.approval.grants.covers = true
}

// A run that began just now: of parent's session, or the first of its own where parent is zero.
func (self *CalendarYesWorldForTest) Run(parent Id) Id {
	self.t.Helper()
	runId := NewId()
	if err := self.approval.runs.Create(self.t.Context(), &RunFile{RunId: runId, Harness: "claude"}); err != nil {
		self.t.Fatal(err)
	}
	if parent != (Id{}) {
		if err := self.approval.runs.StartGitHosts(self.t.Context(), runId, &RunGitHostStart{ParentRunId: parent}); err != nil {
			self.t.Fatal(err)
		}
	}
	return runId
}

// The run read what somebody else wrote.
func (self *CalendarYesWorldForTest) Taint(runId Id) {
	self.t.Helper()
	if err := self.approval.runs.Taint(self.t.Context(), runId, RunTaintUntrustedData); err != nil {
		self.t.Fatal(err)
	}
}

// Makes the call, its actions going to the gate as a run's do.
func (self *CalendarYesWorldForTest) Write(call *CalendarYesCallForTest) (*HarnessToolResult, error) {
	runId, agentId := call.RunId, call.AgentId
	env := &CalendarToolEnv{AgentId: agentId, RunId: runId, ToolCallId: call.CallId, Tainted: self.approval.runs.Tainted(runId),
		taintedNow: func() bool { return self.approval.runs.Tainted(runId) },
		Taint:      func(ctx context.Context) error { return self.approval.runs.Taint(ctx, runId, RunTaintUntrustedData) },
		Disclosure: func(context.Context, string) error { return nil },
		MarkRead:   func(context.Context) error { return nil },
		Authorize: func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
			action, err := NewSidecarAction(request.Action, request.PolicyRisk, request.AgentAskedRisk, &runId, &agentId)
			if err != nil {
				return nil, err
			}
			action.Detail, action.Uses, action.Template, action.Summary = request.Detail, request.Uses, request.Template, request.Summary
			action.SessionYes, action.Effect = request.SessionYes, request.Effect
			err = self.approval.gate.Authorize(ctx, action, nil)
			return action.Outcome, err
		}}
	return self.tools.Write(self.t.Context(), env, call.Tool, call.Args)
}

// Lists the calendars' events in a run.
func (self *CalendarYesWorldForTest) List(runId Id, args []byte) (*HarnessToolResult, error) {
	return self.tools.List(self.t.Context(), &CalendarToolEnv{AgentId: NewId(), RunId: runId,
		Taint:      func(ctx context.Context) error { return self.approval.runs.Taint(ctx, runId, RunTaintUntrustedData) },
		Disclosure: func(context.Context, string) error { return nil },
		MarkRead:   func(context.Context) error { return nil }}, args)
}

// Every request filed so far, in no order.
func (self *CalendarYesWorldForTest) Requests() []*StoredApprovalRequest {
	return testCalendarRequests(self.approval)
}

// The requests of a world's ledger.
func testCalendarRequests(approval *testApprovalWorld) []*StoredApprovalRequest {
	approval.t.Helper()
	approvalIds, err := approval.ledger.approvalIds()
	if err != nil {
		approval.t.Fatal(err)
	}
	requests := []*StoredApprovalRequest{}
	for _, approvalId := range approvalIds {
		if state := approval.state(approvalId); state.Request != nil {
			request, err := ParseStoredApprovalRequest(state.Request)
			if err != nil {
				approval.t.Fatal(err)
			}
			requests = append(requests, request)
		}
	}
	return requests
}

// The request called approvalId.
func (self *CalendarYesWorldForTest) request(approvalId Id) *StoredApprovalRequest {
	self.t.Helper()
	request, err := ParseStoredApprovalRequest(self.approval.state(approvalId).Request)
	if err != nil {
		self.t.Fatal(err)
	}
	return request
}

// Why a request asks: whether a clean run would have been let through, and the rules it names. Also whether it was filed
// tainted.
func (self *CalendarYesWorldForTest) Asks(approvalId Id) (always bool, rules []SafetyRule, tainted bool) {
	request := self.request(approvalId)
	auto := request.Action.Action.GetAuto()
	return auto.GetBasis() == safetyAutoBasisAlways, safetyAutoRules(auto), request.Request.GetTainted()
}

// Whether a harness's prompt, or the automatic check, was given the request to decide.
func (self *CalendarYesWorldForTest) OthersAsked(approvalId Id) bool {
	request := self.request(approvalId)
	return slices.Contains(self.promptedIds, approvalId) || approvalAsksAuto(request.Action, request.Request.GetTainted())
}

// A yes to every event signed for a harness's prompt, as a program of the computer could have it made, arrives.
func (self *CalendarYesWorldForTest) PromptApproves(approvalId Id) {
	self.t.Helper()
	request := self.request(approvalId)
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(self.approval.decision(request, self.approval.spend.laptop, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1), signed); err != nil {
		self.t.Fatal(err)
	}
	body := &protocol.ApprovalDecision{}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		self.t.Fatal(err)
	}
	body.Version = approvalDecisionVersionSelected
	for i := range request.Action.Action.GetCalendarEvents() {
		body.Selected = append(body.Selected, uint32(i))
	}
	stored, err := proto.Marshal(testSpendSignedBy(self.t, self.approval.spend.laptop, self.approval.spend.keys[self.approval.spend.laptop], body))
	if err != nil {
		self.t.Fatal(err)
	}
	self.approval.log.putDecision(approvalId, stored)
	self.poll()
}

// The person's decision on their phone: the events left on, or no where there are none.
func (self *CalendarYesWorldForTest) Decide(approvalId Id, selected ...uint32) {
	self.t.Helper()
	request := self.request(approvalId)
	if len(selected) == 0 {
		self.approval.log.putDecision(approvalId, self.approval.decision(request, self.approval.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
			protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0))
	} else {
		self.approval.log.putDecision(approvalId, testComputeSelectingDecision(self.t, self.approval, request, selected))
	}
	self.poll()
}

// The run ended, and its requests that wait are taken back with it.
func (self *CalendarYesWorldForTest) Ends(call *CalendarYesCallForTest) {
	self.t.Helper()
	if err := self.approval.inbox.WithdrawRun(call.RunId, call.AgentId, true); err != nil {
		self.t.Fatal(err)
	}
}

// Takes up what arrived in the approval log.
func (self *CalendarYesWorldForTest) poll() {
	self.t.Helper()
	if err := self.approval.inbox.Poll(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// The yes of a session is the account's, wherever its link leads now: another account, another service's target, a link
// that is gone or was pointed elsewhere, another session and another kind of action are none of it.
func TestCalendarSessionYesNamesItsAccount(t *testing.T) {
	approval := newTestApprovalWorld(t)
	account := &CalendarConnectionAccount{Issuer: "https://accounts.calendar.example", Subject: "subject-1"}
	connectionId, repoId := NewId(), NewId()
	link := &CalendarLink{Format: 1, Label: "work", Form: CalendarLinkFormGoogle, Connection: &connectionId, Writable: true,
		Calendar: &CalendarLinkCalendar{Id: "work@calendar.example", Name: "Work"}, Salt: bytes.Repeat([]byte{1}, calendarLinkSaltByteCount)}
	target, err := CalendarLinkTarget(link, account)
	if err != nil {
		t.Fatal(err)
	}
	moved := link.Clone()
	moved.Calendar.Id = "home@calendar.example"
	asked := func(change func(action *protocol.CanonicalAction)) *protocol.CanonicalAction {
		action := &protocol.CanonicalAction{Kind: uint32(SidecarActionCalendarWrite), CalendarLink: repoId.Bytes(), CalendarTarget: target}
		change(action)
		return action
	}
	same := func(*protocol.CanonicalAction) {}
	for _, test := range []struct {
		name    string
		links   map[Id]*CalendarLink
		account *CalendarConnectionAccount
		action  *protocol.CanonicalAction
		runId   Id
		want    bool
	}{
		{name: "the same", links: map[Id]*CalendarLink{repoId: link}, account: account, action: asked(same), runId: approval.runId, want: true},
		{name: "another account", links: map[Id]*CalendarLink{repoId: link},
			account: &CalendarConnectionAccount{Issuer: account.Issuer, Subject: "subject-2"}, action: asked(same), runId: approval.runId},
		{name: "another issuer", links: map[Id]*CalendarLink{repoId: link},
			account: &CalendarConnectionAccount{Issuer: "https://login.calendar.example", Subject: account.Subject}, action: asked(same), runId: approval.runId},
		{name: "a link that is gone", links: map[Id]*CalendarLink{}, account: account, action: asked(same), runId: approval.runId},
		{name: "a link that leads elsewhere now", links: map[Id]*CalendarLink{repoId: moved}, account: account, action: asked(same), runId: approval.runId},
		{name: "another session", links: map[Id]*CalendarLink{repoId: link}, account: account, action: asked(same), runId: NewId()},
		{name: "another kind", links: map[Id]*CalendarLink{repoId: link}, account: account, runId: approval.runId,
			action: asked(func(action *protocol.CanonicalAction) { action.Kind = uint32(SidecarActionServiceWrite) })},
	} {
		yes := &calendarSessionYes{yeses: &CalendarSessionYeses{Inbox: approval.inbox, Runs: approval.runs}, session: approval.runId,
			repoIdLinks: test.links, account: test.account}
		if got := yes.AsksSame(test.runId, test.action); got != test.want {
			t.Errorf("%s: %v", test.name, got)
		}
	}
}

// A scheduled program's run holds the yes where its person's approval names this very calendar, and asks for any other.
// On a service that asks for none, no run does.
func TestCalendarSessionYesOfASchedule(t *testing.T) {
	link := &CalendarLink{Label: "personal", Form: CalendarLinkFormCaldav, Account: "https://calendar.example.test/a/",
		Url: "https://calendar.example.test/a/personal/", Salt: make([]byte, calendarLinkSaltByteCount), Calendar: &CalendarLinkCalendar{Name: "Personal"}}
	target, err := CalendarLinkTarget(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	repoId := NewId()
	scope := &ProgramStandingScope{Calendars: []*ProgramStandingCalendar{{Link: repoId, Target: ProgramSha256(target)}}}
	ctx, call := testScheduledInvocation(t, CalendarToolUpdate, scope)
	env := &CalendarToolEnv{RunId: call.run.Id(), AgentId: call.AgentId()}
	asking, silent := &ServiceDefinition{Confirm: ServiceConfirmSession}, &ServiceDefinition{}
	named := &calendarToolCall{entry: &CalendarLinkEntry{RepoId: repoId, Link: link}, definition: asking}
	other := &calendarToolCall{entry: &CalendarLinkEntry{RepoId: NewId(), Link: link}, definition: asking}
	if env.asksSessionYes(ctx, CalendarToolUpdate, named) {
		t.Error("the calendar the schedule's approval names asks again")
	}
	if !env.asksSessionYes(ctx, CalendarToolUpdate, other) {
		t.Error("a calendar the schedule's approval doesn't name asks nobody")
	}
	if !env.asksSessionYes(t.Context(), CalendarToolUpdate, named) {
		t.Error("a run of no schedule doesn't ask")
	}
	named.definition = silent
	if env.asksSessionYes(t.Context(), CalendarToolUpdate, named) {
		t.Error("a service that asks for nothing asks")
	}
	named.definition = nil
	if env.asksSessionYes(t.Context(), CalendarToolUpdate, named) {
		t.Error("a calendar of no service asks")
	}
}
