//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The person's other computer as a place for plan steps, while a session that they opened there through ur daemon lasts
// (§7.10 and §35.14): whose steps go there, and what ends it.

package sidecar

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// testDaemonLinkWorld, with an agent of the daemon's own Harness that has a plan's step to give. This computer has no
// room for it. No child is taken at the other one: the agents that ask are noted, and each is refused.
type testDaemonLinkHosts struct {
	*testDaemonLinkWorld
	planner testRemoteChildParent
	client  *DaemonClient
	other   Id

	stateLock sync.Mutex
	otherFull bool
	asked     []Id
}

func newTestDaemonLinkHosts(t *testing.T) *testDaemonLinkHosts {
	t.Helper()
	world := &testDaemonLinkHosts{testDaemonLinkWorld: newTestDaemonLinkWorld(t)}
	world.lastingKey()
	caller := world.devices.local.device
	world.other = world.devices.desktop.sidecarId
	world.planner.plan(t, world.core, caller, func(args *HarnessArgs) { args.Tools[AgentToolWorkPlan] = harnessToolSpecs[AgentToolWorkPlan] })
	clock := world.planner.harness.clock
	local := testHarnessHostSample(clock, caller)
	local.Pressure = true
	hosts := testHarnessHostPool(t, clock, &local).hosts
	source := hosts.sources[caller]
	source.Enclave = false
	hosts.sources[caller], hosts.hosts[caller].source = source, source
	world.planner.harness.hosts = hosts
	entries := slices.Clone(world.core.compute.Load().(*sidecarComputeComponents).entries)
	component := &sidecarHarness{sidecar: world.core, harness: world.planner.harness}
	component.addOnce.Do(func() {})
	world.core.compute.Store(&sidecarComputeComponents{entries: append(entries, testAreasEntry(harnessComponentName, component))})

	remote, err := sidecarComputeComponent[remoteHarnessComponent](world.core, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	host := remote.current()
	host.scheduler = func(_ context.Context, target RemoteHarnessTarget) (*HarnessHostSample, error) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		sample := testHarnessHostSample(clock, target.writer)
		sample.Pressure = world.otherFull
		return &sample, nil
	}
	host.launch = func(_ context.Context, parent *harnessAgent, target RemoteHarnessTarget) (*HarnessRemoteSession, error) {
		if target.DeviceId != world.other {
			t.Errorf("a step went to %s", target.Name)
		}
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.asked = append(world.asked, parent.id)
		return nil, ErrHarnessRpcRefused
	}
	if err := world.planner.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(world.planner.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: world.planner.parent.run.Id(), Activity: "planning", Updated: world.planner.cards.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	world.client = dialTestDaemon(t, world.started, DaemonModeControl)
	return world
}

// The person opens the other computer's session after the unlock.
func (self *testDaemonLinkHosts) attach(t *testing.T) string {
	t.Helper()
	reply, err := self.call(t, self.client, "attach", "", map[string]string{"session": self.devices.agent.run.Id().String()})
	if err != nil || reply.View == "" {
		t.Fatalf("the attached session: %+v, %v", reply, err)
	}
	return reply.View
}

// The other computer as a place, and whether it is one.
func (self *testDaemonLinkHosts) place() (HarnessHostSource, bool) {
	source, ok := self.planner.harness.hosts.sourceSnapshot()[self.other]
	return source, ok
}

// Gives a plan's step of the agent, which any host of the agent's own kind may run, to whichever has room.
// Its agent has work_plan alone: a tool whose tier is known only by its call, as each agent_* tool's, keeps a step here.
func (self *testDaemonLinkHosts) step(agent *harnessAgent) (bool, error) {
	step := AgentWorkStep{Id: "answer", Title: "Compare", Estimate: 1, Agent: &AgentWorkLaunch{Model: harnessTestModel,
		Instructions: "Compare the two.", AnswerSchema: []byte(`{"type":"boolean"}`), Tools: []string{AgentToolWorkPlan}}}
	return agent.placeStep(agent.lifeCtx, &harnessStepPlace{
		receipt: &harnessStepReceipt{Goal: 1, Step: step.Id, State: AgentWorkDoing, Launch: "checked"}, step: step,
		spec: &HarnessLaunchSpec{Name: "step-checked", AnswerSchema: step.Agent.AnswerSchema, Model: step.Agent.Model,
			Instructions: step.Agent.Instructions, Tools: step.Agent.Tools},
	})
}

// The agents whose steps came to the other computer.
func (self *testDaemonLinkHosts) came() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

// DUE-24. A step waits for the room of both computers, and goes to the person's other one once that has it. Its session
// was opened through the daemon, and no agent's step went anywhere.
func TestDaemonLinkGivesAPlansStepAPlace(t *testing.T) {
	world := newTestDaemonLinkHosts(t)
	agent := world.planner.parent
	if _, ok := world.place(); ok {
		t.Fatal("the other computer is a place before its session")
	}
	world.otherFull = true
	world.attach(t)
	source, ok := world.place()
	if !ok || source.Enclave || !source.takesStepsOf(agent) {
		t.Fatalf("the attached computer as a place: %t, %+v", ok, source)
	}
	type outcome struct {
		placed bool
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		placed, err := world.step(agent)
		done <- outcome{placed: placed, err: err}
	}()
	hosts := world.planner.harness.hosts
	awaitTestState(t, "the step's wait for the two computers", func() bool {
		hosts.stateLock.Lock()
		defer hosts.stateLock.Unlock()
		return len(hosts.queue) == 1 && slices.ContainsFunc(hosts.queue[0].work.targets, func(target harnessHostTarget) bool { return target.id == world.other })
	})
	if came := world.came(); len(came) != 0 {
		t.Fatalf("%d steps came to a computer with no room", len(came))
	}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.otherFull = false
	}()
	if _, err := hosts.refresh(context.WithValue(t.Context(), harnessSchedulerAgent{}, agent), source, false); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if came := world.came(); !got.placed || !slices.Equal(came, []Id{agent.id}) {
			t.Fatalf("the step was placed=%t with %v, and came there for %v:\n%s", got.placed, got.err, came, world.planner.log.all())
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the step never left the queue")
	}
}

// Only the daemon's own agents get the place. No method of the daemon gives one, on another connection or on the
// person's own, and neither does the helper of a connected harness or of another computer's agent, nor work for a guest.
func TestDaemonLinkPlacesOwnAgentsAlone(t *testing.T) {
	world := newTestDaemonLinkHosts(t)
	other := dialTestDaemon(t, world.started, DaemonModeControl)
	refuse := func(reason string) {
		world.person.stateLock.Lock()
		defer world.person.stateLock.Unlock()
		world.person.reason = reason
	}
	// a program that opens the session itself has no unlock to give, and so neither a session nor a place
	refuse(HarnessLinkUnlockPrefix + "declined")
	_, err := world.call(t, other, "attach", "", map[string]string{"session": world.devices.agent.run.Id().String()})
	requireTestLinkRefusal(t, err, HarnessLinkUnlockPrefix+"declined")
	if _, ok := world.place(); ok {
		t.Error("a session the person didn't unlock the computer for gives a place")
	}
	refuse("")
	world.attach(t)
	for _, client := range []*DaemonClient{world.client, other} {
		for _, operation := range []string{"launch", "step", "place", "agent_launch", "hosts"} {
			if reply, err := world.call(t, client, operation, "", map[string]string{"name": "step", "model": harnessTestModel}); err == nil {
				t.Errorf("the daemon answered %s with %+v", operation, reply)
			}
		}
	}
	source, _ := world.place()
	agent := world.planner.parent
	for _, theirs := range []struct {
		name string
		set  func(held bool)
	}{
		{name: "a connected harness's helper", set: func(held bool) { agent.sessionElsewhere = held }},
		{name: "another harness's loop", set: func(held bool) {
			agent.driver = nil
			if held {
				agent.driver = &testDaemonLinkDriver{}
			}
		}},
		{name: "work for a guest", set: func(held bool) {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			agent.guests = nil
			if held {
				agent.guests = []harnessGuest{{Agent: agent.id, LimitNanoUsd: 1}}
			}
		}},
	} {
		theirs.set(true)
		if source.takesStepsOf(agent) {
			t.Errorf("%s gets a place", theirs.name)
		}
		if placed, err := world.step(agent); placed || err != nil {
			t.Errorf("%s has its step placed=%t with %v", theirs.name, placed, err)
		}
		if child, err := source.launch(t.Context(), agent, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel,
			Instructions: "Summarize this task", Deadline: world.planner.wrap}); child != nil || err == nil {
			t.Errorf("%s launched there: %v", theirs.name, err)
		}
		theirs.set(false)
	}
	if came := world.came(); len(came) != 0 {
		t.Fatalf("%d steps came to the other computer", len(came))
	}
	if placed, err := world.step(agent); !placed || len(world.came()) != 1 {
		t.Fatalf("the daemon's own agent has its step placed=%t with %v:\n%s", placed, err, world.planner.log.all())
	}
}

// Another harness's loop.
type testDaemonLinkDriver struct{}

func (self *testDaemonLinkDriver) prompt(context.Context, *harnessAgent, *harnessInput) {}

// The place ends with what ends the session, together with the room that a step holds there, and no step goes there any
// more.
func TestDaemonLinkPlaceEndsWithItsSession(t *testing.T) {
	for _, end := range []struct {
		name string
		by   func(t *testing.T, world *testDaemonLinkHosts, view string)
	}{
		{name: "the person closes it", by: func(t *testing.T, world *testDaemonLinkHosts, view string) {
			if _, err := world.call(t, world.client, "unmanage", view, nil); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "its connection ends", by: func(t *testing.T, world *testDaemonLinkHosts, view string) { world.client.Close() }},
		{name: "a lock", by: func(t *testing.T, world *testDaemonLinkHosts, view string) { world.core.instance.Lock() }},
		{name: "a sign-out", by: func(t *testing.T, world *testDaemonLinkHosts, view string) {
			// as ur daemon's: it hosts the network no more, and closes the Sidecar it hosted
			removed := world.started.daemon.RemoveSidecar(world.net.networkId)
			if removed != world.core {
				t.Fatal("the daemon did not host the network")
			}
			removed.Close()
		}},
		{name: "the device's removal", by: func(t *testing.T, world *testDaemonLinkHosts, view string) {
			world.net.mustPost(world.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				world.net.revocation(world.devices.desktop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			if _, err := world.call(t, world.client, "manage", "", nil); err == nil {
				t.Fatal("a removed device was opened")
			}
		}},
		{name: "twelve hours", by: func(t *testing.T, world *testDaemonLinkHosts, view string) {
			world.clock.Advance(harnessLinkMaxDuration - time.Millisecond)
			if source, ok := world.place(); !ok || !source.Allowed(t.Context()) {
				t.Fatal("the place ended before the permission")
			}
			world.clock.Advance(time.Millisecond)
		}},
	} {
		t.Logf("the end: %s", end.name)
		func() {
			world := newTestDaemonLinkHosts(t)
			view := world.attach(t)
			agent, hosts := world.planner.parent, world.planner.harness.hosts
			source, ok := world.place()
			if !ok {
				t.Fatal("the attached computer is no place")
			}
			if _, err := hosts.refresh(context.WithValue(t.Context(), harnessSchedulerAgent{}, agent), source, false); err != nil {
				t.Fatal(err)
			}
			lease, err := world.planner.harness.reserveHost(t.Context(), harnessHostWork{kind: "independent child", targets: []harnessHostTarget{{id: world.other}}})
			if err != nil {
				t.Fatal(err)
			}
			defer lease.close()
			end.by(t, world, view)
			select {
			case <-lease.ctx.Done():
			case <-time.After(testScaled(2 * time.Minute)):
				t.Fatal("a step's room there outlived the session")
			}
			if _, ok := world.place(); ok || source.Allowed(t.Context()) {
				t.Error("the other computer is still a place")
			}
			if placed, err := world.step(agent); placed || err != nil {
				t.Errorf("a step was placed=%t with %v", placed, err)
			}
			if child, err := source.launch(t.Context(), agent, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel,
				Instructions: "Summarize this task", Deadline: world.planner.wrap}); child != nil || err == nil {
				t.Errorf("the ended place launched: %v", err)
			}
			if came := world.came(); len(came) != 0 {
				t.Errorf("%d steps came to the other computer", len(came))
			}
		}()
	}
}
