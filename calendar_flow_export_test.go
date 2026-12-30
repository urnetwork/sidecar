//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The bridge CF-17's end-to-end test (calendar_flow_test.go; DESIGN-COMPUTE §23.10; MAILCAL-M13-10) builds its world
// through: the test runs in the external package, on computetest's ScriptedModel and FakeCalendarServer, which import
// this package, and this file stands what only this package can: the mail client's in-memory world with the test's
// mail deposited, a Sidecar hosting the native mail tools and the calendar's tools and component, the stock approval
// gate of the approval tests installed on it with the calendar component as kind 25's lookup, and a Harness on the
// test's router whose runs live in the gate's run store, so the gate reads the taint the mail tools write.

package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// calendar_add on a device whose person acknowledged the connected services' disclosures, which a link reached through a
// connection waits on.
func newAcknowledgedCalendarAddForTest(harness *Harness) (HarnessTool, error) {
	tool, err := newCalendarAddHarnessTool(harness)
	if err != nil {
		return nil, err
	}
	acknowledged := &ComputeDisclosureVerdict{Version: 1, Asks: true, Scope: ComputeDisclosureScopePerson, Acknowledged: 1, Covered: true}
	tool.(*calendarHarnessTool).disclosures = func() (calendarDisclosureChecker, error) {
		return &testCalendarDisclosures{verdicts: []*ComputeDisclosureVerdict{acknowledged}}, nil
	}
	return tool, nil
}

// What a CF-17 world is built on.
type CalendarFlowWorldArgsForTest struct {
	// Inline exercises the original blocking path. Otherwise the Harness takes all its defaults.
	Inline bool
	// The model's router: computetest.ScriptedModel's.
	Router InferRouter
	// Messages deposited in the member's mailbox before the run, each a whole RFC 5322 message.
	Mail [][]byte
	// The calendar's links and transport: the test's stand over FakeCalendarServer.
	Links     CalendarToolLinks
	Transport *CalendarTransport
	// The disclosure that the person acknowledged, which links through a connection wait on (§25.12); "" for a world
	// whose Sidecar has no disclosures.
	Acknowledged string
}

// One CF-17 world (see the file header).
type CalendarFlowWorldForTest struct {
	t        *testing.T
	approval *testApprovalWorld
	mail     *testHarnessMail
	harness  *Harness
	model    string
	agent    HarnessAgent
	log      *harnessEventLog
	events   []*HarnessEvent
}

// A world over args, its agent on model (see the file header).
func NewCalendarFlowWorldForTest(t *testing.T, args *CalendarFlowWorldArgsForTest, model string) *CalendarFlowWorldForTest {
	t.Helper()
	approval := newTestApprovalWorld(t)
	mail := newTestHarnessMail(t, nil)
	mail.deposit(args.Mail...)
	links := func() (CalendarToolLinks, error) { return args.Links, nil }
	transport := func() (*CalendarTransport, error) { return args.Transport, nil }
	component, err := NewCalendarComponent(&CalendarComponentArgs{Links: links, Transport: transport,
		Ledger: func() (*ApprovalLedger, error) { return approval.ledger, nil }, Clock: approval.clock})
	if err != nil {
		t.Fatal(err)
	}
	tools, err := NewCalendarTools(&CalendarToolsArgs{Links: links, Transport: transport,
		Policy:    func(context.Context) (*ComputeRoutePolicy, error) { return &ComputeRoutePolicy{Enabled: true}, nil },
		MailReads: mail.tools, Clock: approval.clock,
		// a device with no credentials, as a daemon's matcher reads one
		Secrets:   func() (SafetySecretMatcher, error) { return NewSecretMatcher(nil, nil), nil },
		Component: func() (*CalendarComponent, error) { return component, nil },
		SessionYeses: func() (*CalendarSessionYeses, error) {
			return &CalendarSessionYeses{Inbox: approval.inbox, Runs: approval.runs}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	approval.lookups[SidecarActionCalendarWrite] = component.Lookup
	// a Sidecar of the test's: its gate raises the Sidecar's approval events, which nothing here subscribes to
	host := &Sidecar{log: NewNoopLogger(), settings: testDefaultSettings(), eventCallbacks: NewCallbackList[func(sidecarQueuedEvent)]()}
	// the local profile reads mail and calendars only on a host whose verified admission is a member device's
	// (MAILCAL-M14-01)
	net := newTestConfigNet(t)
	installTestMailCalendarAuthority(host, net, net.owner)
	registrations := []*sidecarComputeRegistration{
		newSidecarComputeRegistration(harnessMailComponentName, func(_ *Sidecar) (*HarnessMailTools, error) { return mail.tools, nil }, nil),
		newSidecarComputeRegistration(calendarToolsComponentName, func(_ *Sidecar) (*CalendarTools, error) { return tools, nil }, nil),
		newSidecarComputeRegistration(calendarComponentName, func(_ *Sidecar) (*CalendarComponent, error) { return component, nil }, nil),
		// the Harness reads the person's standing instructions through the models component as each run starts
		testHarnessModelsRegistration(t, net.owner.sidecarId, net.ownerMemberId),
	}
	if args.Acknowledged != "" {
		disclosures := newTestDisclosureAckWorld(t)
		version := disclosures.source.policy.Disclosure(args.Acknowledged).Version
		if err := disclosures.acks.Ack(t.Context(), testDisclosureConfirmed(args.Acknowledged, version)); err != nil {
			t.Fatal(err)
		}
		registrations = append(registrations, newSidecarComputeRegistration(computeDisclosureComponentName, func(*Sidecar) (*computeDisclosureComponent, error) {
			return &computeDisclosureComponent{registry: disclosures.registry, acks: disclosures.acks, marks: disclosures.marks, check: disclosures.check}, nil
		}, nil))
	}
	host.compute.Store(newSidecarComputeComponents(host, registrations))
	t.Cleanup(host.closeComputeComponents)
	t.Cleanup(host.InstallGate(approval.gate))
	settings := DefaultHarnessSettings()
	settings.ParkCalls = !args.Inline
	// another agent's answer would wake the one that launched it, beside the results these flows script turns for
	settings.PushChildAnswers = false
	add := *harnessToolSpecs[CalendarToolAdd]
	add.New = newAcknowledgedCalendarAddForTest
	harness, err := NewHarness(&HarnessArgs{
		Settings: settings,
		Router:   args.Router,
		Journal:  newHarnessTestJournal(t),
		Skill:    &harnessTestSkill{text: "You are an agent of the person's network. Summarize their mail and add events they ask for."},
		Runs:     approval.runs,
		Clock:    newHarnessTestClock(),
		Tools: map[string]*HarnessToolSpec{
			HarnessToolMailList: harnessToolSpecs[HarnessToolMailList],
			HarnessToolMailRead: harnessToolSpecs[HarnessToolMailRead],
			CalendarToolAdd:     &add,
		},
		TurnHooks:       map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(),
		Gate:            host,
		Approvals:       &harnessSidecarApprovals{sidecar: host},
		Network:         &harnessSidecarNetwork{sidecar: host},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	// the one model has no reviewer beside it, and an agent that another launched starts only where the person chose that
	harness.reviewSettings = harnessTestSingleWorkerSettings
	agent, err := harness.NewAgent(context.Background(), &HarnessAgentSpec{Model: model})
	if err != nil {
		t.Fatal(err)
	}
	return &CalendarFlowWorldForTest{t: t, approval: approval, mail: mail, harness: harness, model: model, agent: agent, log: testCalendarFlowLog(t, agent)}
}

// The events of agent alone: who listens to an agent hears those that it launched too (§7.9), and one agent's end would
// read as the other's.
func testCalendarFlowLog(t *testing.T, agent HarnessAgent) *harnessEventLog {
	t.Helper()
	log := &harnessEventLog{events: make(chan *HarnessEvent, 4096)}
	t.Cleanup(agent.Subscribe(func(event *HarnessEvent) {
		if event.Agent == agent.Id().String() {
			log.events <- event
		}
	}))
	return log
}

// The ids of the mailbox's unread messages, newest first, as mail_list names them, read in a run of their own.
func (self *CalendarFlowWorldForTest) MailIds() []string {
	self.t.Helper()
	listed, err := self.mail.tools.List(context.Background(), newTestHarnessMailRun().env, []byte(`{"unread":true}`))
	if err != nil {
		self.t.Fatal(err)
	}
	ids := []string{}
	for _, message := range testHarnessMailListed(self.t, listed).Messages {
		ids = append(ids, message.Id)
	}
	return ids
}

// The world as another agent that this one launched sees it, in the same session.
func (self *CalendarFlowWorldForTest) Child() *CalendarFlowWorldForTest {
	self.t.Helper()
	parent := self.agent.(*harnessAgent)
	// each hears of its own change alone: the message that a launched agent ended (§34.8) would come in the middle of that
	parent.controls.PushChildAnswers = HarnessSwitchOff
	agent, err := self.harness.startAgent(context.Background(), &HarnessAgentSpec{Model: self.model, Parent: &parent.id}, &harnessAgentStart{parent: parent, depth: 1})
	if err != nil {
		self.t.Fatal(err)
	}
	return &CalendarFlowWorldForTest{t: self.t, approval: self.approval, mail: self.mail, harness: self.harness, model: self.model, agent: agent, log: testCalendarFlowLog(self.t, agent)}
}

// How many requests were filed so far.
func (self *CalendarFlowWorldForTest) RequestCount() int {
	return len(testCalendarRequests(self.approval))
}

// Prompts the agent with text, the person's input.
func (self *CalendarFlowWorldForTest) Prompt(text string) {
	self.t.Helper()
	harnessPromptIdle(self.t, self.agent, text)
}

// The agent's events up to and with the next of eventType that is its own, every event since the world began kept: those
// of an agent that it launched come here too.
func (self *CalendarFlowWorldForTest) Until(eventType HarnessEventType) []*HarnessEvent {
	self.t.Helper()
	events, id := []*HarnessEvent{}, self.agent.Id().String()
	for len(events) == 0 || events[len(events)-1].Agent != id {
		events = append(events, self.log.until(self.t, eventType)...)
	}
	self.events = append(self.events, events...)
	return events
}

// Every event the agent emitted that Until read.
func (self *CalendarFlowWorldForTest) Events() []*HarnessEvent {
	return self.events
}

// Wait for the preceding prompt to leave. The later result must then wake the idle agent.
func (self *CalendarFlowWorldForTest) Idle() {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := self.agent.WaitForIdle(ctx); err != nil {
		self.t.Fatal(err)
	}
}

// The person's decision on approvalId, signed on their phone, selecting the action's events at selected, kept in the
// approval log and taken up by the gate's inbox, as an approval-capable device's decision arrives.
func (self *CalendarFlowWorldForTest) Decide(approvalId Id, selected []uint32) {
	self.t.Helper()
	state, err := self.approval.ledger.State(approvalId)
	if err != nil || state.Request == nil {
		self.t.Fatalf("no request for %s: %v", approvalId, err)
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		self.t.Fatal(err)
	}
	var decision []byte
	if selected == nil {
		decision = self.approval.decision(request, self.approval.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)
	} else {
		decision = testComputeSelectingDecision(self.t, self.approval, request, selected)
	}
	self.approval.log.putDecision(approvalId, decision)
	if err := self.approval.inbox.Poll(context.Background()); err != nil {
		self.t.Fatal(err)
	}
}

// The agent's run, and whether its file reads tainted.
func (self *CalendarFlowWorldForTest) RunTainted() (Id, bool) {
	runId := self.agent.Run().Id()
	return runId, self.approval.runs.Tainted(runId)
}

// An outside message to the mail world's member, from a sender of the outside, with subject and body.
func CalendarFlowMessageForTest(subject string, body string) []byte {
	return testMailIngestMessage(subject, body)
}
