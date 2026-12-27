//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The caller's channel to a host of a build from before a watch was taken up with resume: the host is sent the field
// under a name that it does not know, and refuses the command as that build does.
type testOlderWatchChannel struct {
	ssh.Channel
}

// One line of the caller's.
func (self *testOlderWatchChannel) Write(p []byte) (int, error) {
	if _, err := self.Channel.Write(bytes.ReplaceAll(p, []byte(`"resume":`), []byte(`"unheard":`))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// The world's desktop as such a host, dialed over a link of its own each time.
func testOlderWatchHost(t *testing.T, world *testSshDevices) *harnessManagementHost {
	host := &harnessManagementHost{
		name: "device:" + world.desktop.sidecarId.String(), core: &Sidecar{settings: &SidecarSettings{Ssh: world.local.settings}},
		owners: map[*HarnessManagement]bool{},
	}
	host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		_, conn, _ := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			return nil, err
		}
		link := args.Link.(*sshDeviceLink)
		link.channel = &testOlderWatchChannel{Channel: link.channel}
		args.targetName = target
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	}
	return host
}

// A phone that is newer than the desktop it watches takes its watch up again there after the link ended, and its
// person's acts go on: the desktop reads on from what the phone was shown, as it did for a phone of its own build.
func TestHarnessRemoteWatchTakenUpAgainOnAnOlderHost(t *testing.T) {
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	h, agent := world.server.target, world.agent.id
	h.viewLog()
	host := testOlderWatchHost(t, world)
	view, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	events := make(chan *HarnessEvent, 8)
	if err := view.Watch(t.Context(), &HarnessWatchOptions{}, func(event *HarnessEvent) { events <- event }); err != nil {
		t.Fatal(err)
	}
	for seq := uint64(1); seq <= 3; seq++ {
		if 1 < seq {
			host.lock.Lock()
			host.link.Close()
			host.lock.Unlock()
		}
		if err := h.Emit(agent, NewHarnessAgentStartEvent()); err != nil {
			t.Fatal(err)
		}
		if _, err := view.Agents(t.Context()); err != nil {
			t.Fatalf("an act that dials the older host for event %d: %v", seq, err)
		}
		select {
		case event := <-events:
			if event.Seq != seq || event.Agent != agent.String() {
				t.Fatalf("the watch showed event %d of %s, want %d of %s", event.Seq, event.Agent, seq, agent)
			}
		case <-time.After(world.local.settings.ExecTimeout):
			t.Fatalf("the watch never showed event %d", seq)
		}
	}
}

// Such a desktop refuses a cursor of an agent that ended, and one whose next events it no longer keeps. The phone's watch
// goes on with the agents that stand, says once that something is gone, and its person's acts are answered, where each
// dial was refused from the first agent that ended on.
func TestHarnessRemoteWatchOnAnOlderHostOutlivesAnEndedAgent(t *testing.T) {
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	h, first, second := world.server.target, world.agent.id, NewId()
	h.settings.DaemonViewEventCount = 4
	h.viewLog()
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, &HarnessRunArgs{AgentId: second})
	agent := testHarnessManageAgent(h, second, run.Id(), "second", "local-gemma")
	agent.run, agent.subscribers = run, newHarnessSubscribers(h.settings, h.log)
	h.stateLock.Lock()
	h.agents[second] = agent
	h.stateLock.Unlock()
	emit := func(id Id, count int) {
		t.Helper()
		for range count {
			if err := h.Emit(id, NewHarnessAgentStartEvent()); err != nil {
				t.Fatal(err)
			}
		}
	}
	host := testOlderWatchHost(t, world)
	view, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	missed, events := make(chan struct{}, 8), make(chan *HarnessEvent, 32)
	view.missed = func() { missed <- struct{}{} }
	if err := view.Watch(t.Context(), &HarnessWatchOptions{}, func(event *HarnessEvent) { events <- event }); err != nil {
		t.Fatal(err)
	}
	expect := func(when string, id Id, seq uint64) {
		t.Helper()
		select {
		case event := <-events:
			if event.Agent != id.String() || event.Seq != seq {
				t.Fatalf("%s, the view was shown event %d of %s, want %d of %s", when, event.Seq, event.Agent, seq, id)
			}
		case <-time.After(world.local.settings.ExecTimeout):
			t.Fatalf("%s, the view was never shown event %d", when, seq)
		}
	}
	redial := func(when string, away func(), lost int) {
		t.Helper()
		host.lock.Lock()
		host.link.Close()
		host.lock.Unlock()
		away()
		if _, err := view.Agents(t.Context()); err != nil {
			t.Fatalf("%s, an act that dials the older host: %v", when, err)
		}
		if len(missed) != lost {
			t.Fatalf("%s, the view was told %d times that events are gone, want %d", when, len(missed), lost)
		}
		for range lost {
			<-missed
		}
	}
	emit(first, 1)
	expect("at first", first, 1)
	emit(second, 1)
	expect("at first", second, 1)
	// a second view, of the first agent alone
	only, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer only.Close()
	// as every view of a control has: one with no way to be told of what is gone ends instead
	only.missed = func() {}
	if err := only.Watch(t.Context(), &HarnessWatchOptions{Agents: []string{first.String()}}, func(*HarnessEvent) {}); err != nil {
		t.Fatal(err)
	}

	redial("with one agent ended", func() {
		h.stateLock.Lock()
		delete(h.agents, first)
		h.stateLock.Unlock()
		h.viewClosed(first)
		emit(second, 1)
	}, 1)
	expect("with one agent ended", second, 2)
	redial("once that was told", func() { emit(second, 1) }, 0)
	expect("once that was told", second, 3)
	redial("with more done than the host keeps", func() { emit(second, 6) }, 1)
	emit(second, 1)
	expect("with more done than the host keeps", second, 10)

	// the view that is left watches only the agent that ended
	if err := view.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := only.Agents(t.Context()); err != nil {
		t.Fatalf("an act of the view whose agent ended: %v", err)
	}
}
