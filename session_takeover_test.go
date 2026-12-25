//go:build !ios_extension && !sidecar_http && !js

// A session that another device of the person takes while its last holder is cut off (DESIGN-COMPUTE §7.10, §24.7): what the holder
// did just before is in no record that the new run can read. External, on session_continue_test.go's hosts.

package sidecar_test

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const testSessionActResult = "the alias ada is made"

// The one act of these tests, on whichever device does it: counted, with what happens to that device in the same moment.
type testSessionAct struct {
	stateLock sync.Mutex
	count     int
	during    func()
}

func (self *testSessionAct) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	self.stateLock.Lock()
	self.count += 1
	during := self.during
	self.stateLock.Unlock()
	if during != nil {
		during()
	}
	return []byte("made"), nil
}

func (self *testSessionAct) set(during func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.during = during
}

func (self *testSessionAct) done() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.count
}

// An outward tool whose effect is the act.
type testSessionActTool struct {
	act *testSessionAct
}

func (self *testSessionActTool) Name() string        { return "make_alias" }
func (self *testSessionActTool) Description() string { return "Makes the alias." }
func (self *testSessionActTool) Schema() []byte      { return []byte(`{"type":"object"}`) }
func (self *testSessionActTool) Mode() string        { return sidecar.HarnessToolSequential }
func (self *testSessionActTool) Tier() string        { return sidecar.HarnessToolTierOutward }

func (self *testSessionActTool) Outward(ctx context.Context, call *sidecar.HarnessCall, args []byte) (*sidecar.HarnessAuthorizeRequest, error) {
	stored, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(sidecar.SidecarActionAliasCreate), Alias: "ada"})
	if err != nil {
		return nil, err
	}
	return &sidecar.HarnessAuthorizeRequest{Kind: sidecar.SidecarActionAliasCreate, Action: stored, PolicyRisk: sidecar.SidecarRiskNormal,
		AgentAskedRisk: sidecar.SidecarRiskNormal, Summary: "make the alias", Effect: self.act}, nil
}

func (self *testSessionActTool) Execute(ctx context.Context, callId string, args []byte, update func(*sidecar.HarnessToolUpdate)) (*sidecar.HarnessToolResult, error) {
	return &sidecar.HarnessToolResult{Text: testSessionActResult, Trust: sidecar.HarnessToolTrusted}, nil
}

// A router whose next answer after ask calls the tool. Every other one is testSessionRouter's.
type testSessionActRouter struct {
	*testSessionRouter

	stateLock sync.Mutex
	asks      bool
}

func (self *testSessionActRouter) ask() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asks = true
}

func (self *testSessionActRouter) Infer(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
	asks := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		asks := self.asks
		self.asks = false
		return asks
	}()
	if !asks {
		return self.testSessionRouter.Infer(ctx, request)
	}
	func() {
		self.testSessionRouter.stateLock.Lock()
		defer self.testSessionRouter.stateLock.Unlock()
		self.testSessionRouter.requests = append(self.testSessionRouter.requests, request)
	}()
	id := sidecar.NewId().String()
	events := make(chan *sidecar.InferEvent, 6)
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventStart}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventToolCallStart, ToolCall: &sidecar.InferToolCall{Id: id, Name: "make_alias"}}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventToolCallArgs, ToolCall: &sidecar.InferToolCall{Id: id, Arguments: "{}"}}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventToolCallEnd, ToolCall: &sidecar.InferToolCall{Id: id, Name: "make_alias", Arguments: "{}"}}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventUsage, Usage: &sidecar.InferUsage{InputTokens: 20, OutputTokens: 5}}
	events <- &sidecar.InferEvent{Kind: sidecar.InferEventEnd}
	close(events)
	return events, nil
}

// A host whose Harness has the act's tool and a gate of its own under a standing grant, over the same record and journal.
type testSessionActHost struct {
	*testSessionHarnessHost
	calls *testSessionActRouter
	gate  *sidecar.GateForTest
}

func newTestSessionActHost(t *testing.T, world *testRecordWorld, act *testSessionAct) *testSessionActHost {
	t.Helper()
	host := newTestSessionHarnessHost(t, world, false)
	redactor, err := sidecar.NewRedactor(strings.NewReader(strings.Repeat("S", 64)))
	if err != nil {
		t.Fatal(err)
	}
	sources := sidecar.NewSessionHarnessSources(&sidecar.SessionHarnessSourcesArgs{
		Journal: host.journal, Writer: host.record.Writer(), Redactor: redactor, Runs: host.runs, Version: "1.0.0", Clock: world.clock,
		Catalog: host.router.Catalog,
	})
	tool := &testSessionActTool{act: act}
	calls := &testSessionActRouter{testSessionRouter: host.router}
	gate := sidecar.NewGateForTest(t, host.runs, sidecar.SidecarActionAliasCreate)
	harness, err := sidecar.NewHarness(&sidecar.HarnessArgs{
		Router: calls, Journal: sources.Journal, Observer: sources.Observer, Skill: testSessionSkill{},
		Runs: host.runs, Gate: gate, Approvals: gate.Approvals(), Clock: gate.Clock(),
		Tools: map[string]*sidecar.HarnessToolSpec{tool.Name(): {Name: tool.Name(), Profiles: []sidecar.HarnessProfile{sidecar.HarnessProfileLocal},
			New: func(harness *sidecar.Harness) (sidecar.HarnessTool, error) { return tool, nil }}},
		TurnHooks: map[string]sidecar.HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		RunReader: &sidecar.RunFollowerForTest{Reader: host.record.SessionReader()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	harness.SetSingleWorkerForTest()
	sources.Bind(harness)
	harness.SetHost(&testSessionHost{directory: t.TempDir()})
	continues, err := sidecar.NewSessionContinue(&sidecar.SessionContinueArgs{Reader: host.record.SessionReader(), Harness: harness, Live: host.live})
	if err != nil {
		t.Fatal(err)
	}
	host.harness, host.continues = harness, continues
	return &testSessionActHost{testSessionHarnessHost: host, calls: calls, gate: gate}
}

// The agent is asked for the act.
func (self *testSessionActHost) ask(agent sidecar.HarnessAgent, text string) {
	self.t.Helper()
	self.calls.ask()
	self.prompt(agent, text)
}

// The agent's model has been told text, and the agent is idle again.
func (self *testSessionActHost) awaitHeard(agent sidecar.HarnessAgent, text string) {
	self.t.Helper()
	late := time.After(sidecar.ScaledForTest(20 * time.Second))
	for !slices.ContainsFunc(self.router.made(), func(request *sidecar.InferRequest) bool {
		return slices.ContainsFunc(testSessionContinueTexts(request), func(said string) bool { return strings.Contains(said, text) })
	}) {
		select {
		case <-late:
			self.t.Fatalf("the agent never hears: %s", text)
		default:
			runtime.Gosched()
		}
	}
	if err := agent.WaitForIdle(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// The last that a model of this device was told.
func (self *testSessionActHost) heard() string {
	requests := self.router.made()
	if len(requests) == 0 || len(requests[len(requests)-1].Messages) == 0 {
		return ""
	}
	messages := requests[len(requests)-1].Messages
	return messages[len(messages)-1].Text()
}

// Goes on with run here, after silentId had it last without giving it up, the zero Id for a holder that did. Where silentRunIds are given it
// gave up all others.
func (self *testSessionActHost) take(runId sidecar.Id, silentId sidecar.Id, silentRunIds ...sidecar.Id) sidecar.HarnessAgent {
	self.t.Helper()
	self.continues.SetSilentHolderForTest(silentId, silentRunIds...)
	continued, err := self.continues.Continue(self.t.Context(), &sidecar.SessionContinueSpec{RunId: runId})
	if err != nil {
		self.t.Fatal(err)
	}
	agent, ok := self.harness.Agent(continued.AgentId)
	if !ok {
		self.t.Fatal("the device has no agent")
	}
	return agent
}

// The person was asked once on this device, and told of deviceId: evidence, and whether the two acts are the same.
func (self *testSessionActHost) wantAsked(deviceId sidecar.Id, evidence protocol.ApprovalEarlierEvidence, isSame bool) {
	self.t.Helper()
	requests := self.gate.Requests()
	if len(requests) != 1 {
		self.t.Fatalf("%d requests, want 1", len(requests))
	}
	earlier := requests[0].GetEarlier()
	if id, _ := sidecar.IdFromBytes(earlier.GetSidecarId()); requests[0].GetVersion() != 4 || id != deviceId || earlier.GetEvidence() != uint32(evidence) ||
		earlier.GetSame() != isSame || (earlier.GetBeganMillis() == 0) != (evidence == protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY) {
		self.t.Fatalf("version %d tells %+v, want evidence %s of %s, the same %t", requests[0].GetVersion(), earlier, evidence, deviceId, isSame)
	}
}

// The network dies in the moment that an act is done online, so its result is on the laptop alone. The phone takes the session, and its
// agent asks for the same act. A standing grant covers it, and it may not be done again unless the person says so.
func TestSessionTakenOverDoesNoActTwiceUnasked(t *testing.T) {
	const noResult = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	const isAway = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
	for _, c := range []struct {
		name string
		// whether the call that asked for the act had gone up before, and the act's mark with it
		callIsUp bool
		// the network stays: the phone reads the act's result, and what its agent asks for then is a second act of its own
		stays bool
		// the laptop gave the session up
		isReleased bool
		// 0 where nobody is asked
		evidence protocol.ApprovalEarlierEvidence
	}{
		{name: "the call is in the record, its result is not", callIsUp: true, evidence: noResult},
		{name: "neither is", evidence: isAway},
		{name: "the call is in the record of a session that was given up", callIsUp: true, isReleased: true, evidence: noResult},
		{name: "both are, and the laptop went silent", callIsUp: true, stays: true, evidence: isAway},
		{name: "both are", callIsUp: true, stays: true, isReleased: true},
	} {
		func() {
			t.Log(c.name)
			world := newTestRecordWorld(t)
			act := &testSessionAct{}
			laptop, phone := newTestSessionActHost(t, world, act), newTestSessionActHost(t, world, act)
			agent, err := laptop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
			if err != nil {
				t.Fatal(err)
			}
			if err := laptop.record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			act.set(func() {
				if c.callIsUp {
					if err := laptop.record.Flush(t.Context()); err != nil {
						t.Error(err)
					}
				}
				if !c.stays {
					laptop.device.tap.setDown(true)
				}
			})
			laptop.ask(agent, "Make the alias ada.")
			if act.done() != 1 {
				t.Fatalf("the laptop did %d acts", act.done())
			}
			if err := laptop.record.Flush(t.Context()); (err == nil) != c.stays {
				t.Fatalf("the laptop's record: %v", err)
			}
			act.set(nil)

			silentId := laptop.device.sidecarId
			if c.isReleased {
				silentId = sidecar.Id{}
			}
			taken := phone.take(agent.Run().Id(), silentId)
			phone.ask(taken, "Is it done?")
			requests := phone.router.made()
			if len(requests) == 0 {
				t.Fatal("the phone's agent made no call")
			}
			texts := testSessionContinueTexts(requests[0])
			if sees := slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, testSessionActResult) }); sees != c.stays {
				t.Fatalf("the phone's agent sees the act's result: %v, in %q", sees, texts)
			}
			if c.evidence == 0 {
				if act.done() != 2 || len(phone.gate.Requests()) != 0 {
					t.Fatalf("%d acts, %d requests: nothing is open, so the grant covers it", act.done(), len(phone.gate.Requests()))
				}
				return
			}
			if act.done() != 1 {
				t.Fatalf("the act is done %d times, and nobody was asked", act.done())
			}
			phone.wantAsked(laptop.device.sidecarId, c.evidence, c.evidence == noResult)
		}()
	}
}

// What a silent laptop may have done stays unknown on each device that goes on with the session, until the person says that they
// don't want to be asked any more.
func TestSessionAsksAboutASilentDeviceUntilToldNotTo(t *testing.T) {
	const isAway = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
	world := newTestRecordWorld(t)
	act := &testSessionAct{}
	laptop, phone, tablet := newTestSessionActHost(t, world, act), newTestSessionActHost(t, world, act), newTestSessionActHost(t, world, act)
	agent, err := laptop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
	if err != nil {
		t.Fatal(err)
	}
	laptop.prompt(agent, "Hello.")
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	onPhone := phone.take(agent.Run().Id(), laptop.device.sidecarId)
	phone.prompt(onPhone, "Hello again.")
	if err := phone.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the phone gives it up, and its run never heard of the laptop's end
	onTablet := tablet.take(onPhone.Run().Id(), sidecar.Id{})
	tablet.ask(onTablet, "Make the alias ada.")
	if act.done() != 0 {
		t.Fatalf("%d acts, and nobody was asked", act.done())
	}
	tablet.wantAsked(laptop.device.sidecarId, isAway, false)

	if err := tablet.harness.StopAskingAwayActs(t.Context(), onTablet.Id()); err != nil {
		t.Fatal(err)
	}
	// the call that waited needs no answer any more
	tablet.awaitHeard(onTablet, testSessionActResult)
	if act.done() != 1 {
		t.Fatalf("%d acts, want the one that waited", act.done())
	}
	tablet.ask(onTablet, "Make it once more.")
	if act.done() != 2 || len(tablet.gate.Requests()) != 1 {
		t.Fatalf("%d acts, %d requests after the person was asked for the last time", act.done(), len(tablet.gate.Requests()))
	}
}

// The laptop comes back online with what it did while the phone went on with the session: its mail, and the end of its run. The phone's agent
// doesn't do that act again, and asks the person nothing more.
func TestSessionTakenOverHearsTheOldRunsEnd(t *testing.T) {
	const isAway = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
	world := newTestRecordWorld(t)
	act := &testSessionAct{}
	laptop, phone := newTestSessionActHost(t, world, act), newTestSessionActHost(t, world, act)
	agent, err := laptop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
	if err != nil {
		t.Fatal(err)
	}
	laptop.prompt(agent, "Hello.")
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	laptop.device.tap.setDown(true)
	laptop.ask(agent, "Make the alias ada.")
	if act.done() != 1 {
		t.Fatalf("the laptop did %d acts", act.done())
	}

	taken := phone.take(agent.Run().Id(), laptop.device.sidecarId)
	phone.ask(taken, "Make the alias ada.")
	phone.wantAsked(laptop.device.sidecarId, isAway, false)
	if count, err := sidecar.LookAtAwayForTest(t.Context(), taken); err != nil || count != 1 {
		t.Fatalf("%d devices are away, %v", count, err)
	}

	laptop.device.tap.setDown(false)
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count, err := sidecar.LookAtAwayForTest(t.Context(), taken); err != nil || count != 1 {
		t.Fatalf("the laptop has its run still, and %d devices are away, %v", count, err)
	}
	if err := sidecar.EndMovedForTest(agent, phone.device.sidecarId); err != nil {
		t.Fatal(err)
	}
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count, err := sidecar.LookAtAwayForTest(t.Context(), taken); err != nil || count != 0 {
		t.Fatalf("the laptop's run is over, and %d devices are away, %v", count, err)
	}
	// the call that waited is told so
	phone.awaitHeard(taken, sidecar.ErrSessionActDone.Error())
	if act.done() != 1 || len(phone.gate.Requests()) != 1 {
		t.Fatalf("%d acts, %d requests: the laptop had done it", act.done(), len(phone.gate.Requests()))
	}
	phone.ask(taken, "Make it once more.")
	if act.done() != 2 || len(phone.gate.Requests()) != 1 {
		t.Fatalf("%d acts, %d requests: nothing is unknown any more", act.done(), len(phone.gate.Requests()))
	}
}

// The laptop's agent had a child that acted. The phone goes on with the agent's session, and the child's own record says whether its act
// has a result.
func TestSessionTakenOverAsksAboutAChildsActs(t *testing.T) {
	const noResult = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	const isDone = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
	for _, stays := range []bool{false, true} {
		func() {
			t.Log("the act's result is in the record", stays)
			world := newTestRecordWorld(t)
			act := &testSessionAct{}
			laptop, phone := newTestSessionActHost(t, world, act), newTestSessionActHost(t, world, act)
			agent, err := laptop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
			if err != nil {
				t.Fatal(err)
			}
			laptop.prompt(agent, "Hello.")
			child, err := laptop.harness.Launch(t.Context(), agent.Id(), &sidecar.HarnessLaunchSpec{Name: "helper", Model: testSessionContinueModel})
			if err != nil {
				t.Fatal(err)
			}
			act.set(func() {
				if err := laptop.record.Flush(t.Context()); err != nil {
					t.Error(err)
				}
				if !stays {
					laptop.device.tap.setDown(true)
				}
			})
			laptop.ask(child, "Make the alias ada.")
			act.set(nil)
			if act.done() != 1 {
				t.Fatalf("the child did %d acts, and heard: %s", act.done(), laptop.heard())
			}
			if err := laptop.record.Flush(t.Context()); (err == nil) != stays {
				t.Fatalf("the laptop's record: %v", err)
			}
			phone.ask(phone.take(agent.Run().Id(), sidecar.Id{}), "Is it done?")
			if act.done() != 1 {
				t.Fatalf("%d acts, and nobody was asked", act.done())
			}
			evidence := noResult
			if stays {
				// the child didn't close, so its agent didn't hear of it
				evidence = isDone
			}
			phone.wantAsked(laptop.device.sidecarId, evidence, true)
		}()
	}
}

// The laptop's agent was closed, so its session was given up, and its child works on there. The child's record says that its act is done, which
// nobody told the phone's agent, so that one acts on no standing grant: while the laptop has the child, once it gives the child up, where the
// child had closed before the phone went on, and after the person wanted no more questions about the laptop.
func TestSessionTakenOverAsksAboutAChildThatWorksOn(t *testing.T) {
	const isDone = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DONE
	for _, c := range []struct {
		name     string
		isClosed bool
		then     func(phone *testSessionActHost, agent sidecar.HarnessAgent) error
	}{
		{name: "the laptop has the child", then: func(phone *testSessionActHost, agent sidecar.HarnessAgent) error { return nil }},
		{name: "the laptop gave the child up", then: func(phone *testSessionActHost, agent sidecar.HarnessAgent) error {
			phone.continues.SetSilentHolderForTest(sidecar.Id{})
			return nil
		}},
		{name: "the child closed before", isClosed: true, then: func(phone *testSessionActHost, agent sidecar.HarnessAgent) error { return nil }},
		{name: "the person wants no more questions", then: func(phone *testSessionActHost, agent sidecar.HarnessAgent) error {
			return phone.harness.StopAskingAwayActs(t.Context(), agent.Id())
		}},
	} {
		func() {
			t.Log(c.name)
			world := newTestRecordWorld(t)
			act := &testSessionAct{}
			laptop, phone := newTestSessionActHost(t, world, act), newTestSessionActHost(t, world, act)
			agent, err := laptop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
			if err != nil {
				t.Fatal(err)
			}
			laptop.prompt(agent, "Hello.")
			child, err := laptop.harness.Launch(t.Context(), agent.Id(), &sidecar.HarnessLaunchSpec{Name: "helper", Model: testSessionContinueModel})
			if err != nil {
				t.Fatal(err)
			}
			laptop.ask(child, "Make the alias ada.")
			agent.Close()
			silentId := laptop.device.sidecarId
			if c.isClosed {
				child.Close()
				silentId = sidecar.Id{}
			}
			if act.done() != 1 {
				t.Fatalf("the child did %d acts, and heard: %s", act.done(), laptop.heard())
			}
			if err := laptop.record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			onPhone := phone.take(agent.Run().Id(), silentId, child.Run().Id())
			if err := c.then(phone, onPhone); err != nil {
				t.Fatal(err)
			}
			phone.ask(onPhone, "Make the alias ada.")
			if act.done() != 1 {
				t.Fatalf("%d acts, and nobody was asked", act.done())
			}
			phone.wantAsked(laptop.device.sidecarId, isDone, true)
		}()
	}
}

// The agent of a fork, or of a clone, knows as little as one that takes the session what the other device did since, unless that one gave
// the session up.
func TestSessionForkAsksAboutADeviceThatMayHaveActed(t *testing.T) {
	const isAway = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_DEVICE_AWAY
	for _, c := range []struct {
		act        sidecar.SessionContinueAct
		isReleased bool
	}{
		{act: sidecar.SessionContinueActFork}, {act: sidecar.SessionContinueActFork, isReleased: true},
		{act: sidecar.SessionContinueActClone}, {act: sidecar.SessionContinueActClone, isReleased: true},
	} {
		func() {
			isReleased := c.isReleased
			t.Log(c.act, "the laptop gave the session up", isReleased)
			world := newTestRecordWorld(t)
			act := &testSessionAct{}
			laptop, phone := newTestSessionActHost(t, world, act), newTestSessionActHost(t, world, act)
			agent, err := laptop.harness.NewAgent(t.Context(), &sidecar.HarnessAgentSpec{Model: testSessionContinueModel, Instructions: "Plan the launch."})
			if err != nil {
				t.Fatal(err)
			}
			laptop.prompt(agent, "Hello.")
			if err := laptop.record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			silentId := laptop.device.sidecarId
			if isReleased {
				silentId = sidecar.Id{}
			}
			phone.continues.SetSilentHolderForTest(silentId)
			plan, err := phone.continues.Plan(t.Context(), &sidecar.SessionContinueSpec{RunId: agent.Run().Id()})
			if err != nil {
				t.Fatal(err)
			}
			spec := &sidecar.SessionContinueSpec{RunId: agent.Run().Id(), Act: c.act}
			if c.act == sidecar.SessionContinueActFork {
				spec.At = plan.NodeId.String()
			}
			forked, err := phone.continues.Continue(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			onPhone, ok := phone.harness.Agent(forked.AgentId)
			if !ok {
				t.Fatal("the phone has no agent")
			}
			phone.ask(onPhone, "Make the alias ada.")
			if isReleased {
				if act.done() != 1 || len(phone.gate.Requests()) != 0 {
					t.Fatalf("%d acts, %d requests: the laptop gave the session up", act.done(), len(phone.gate.Requests()))
				}
				return
			}
			if act.done() != 0 {
				t.Fatalf("%d acts, and nobody was asked", act.done())
			}
			phone.wantAsked(laptop.device.sidecarId, isAway, false)
		}()
	}
}
