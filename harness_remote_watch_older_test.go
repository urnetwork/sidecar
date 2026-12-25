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

// A phone that is newer than the desktop it watches takes its watch up again there after the link ended, and its
// person's acts go on: the desktop reads on from what the phone was shown, as it did for a phone of its own build.
func TestHarnessRemoteWatchTakenUpAgainOnAnOlderHost(t *testing.T) {
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	h, agent := world.server.target, world.agent.id
	h.viewLog()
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
