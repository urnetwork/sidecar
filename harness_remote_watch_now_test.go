//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One who watches another device's session from now on, over a real link. A dialog that waits comes once, and then what was
// said after it. An approval doesn't cross, so nothing old comes for one. A dialog that was answered before the watch
// brings nothing back, whether or not its asker has said so yet.
func TestHarnessWatchFromNowOverSsh(t *testing.T) {
	devices := newTestSshDevices(t)
	testHarnessManagementHost(t, devices, false)
	h := devices.server.target
	h.viewLog()
	agentId, runId := devices.agent.id, devices.agent.run.Id()
	name := agentId.String()
	answered, told := make(chan struct{}), make(chan struct{})
	h.ui = NewHarnessUiBroker(&HarnessUiBrokerArgs{Emit: func(agentId Id, event *HarnessEvent) error {
		if event.Type == HarnessEventUiResponse {
			close(answered)
			<-told
		}
		return h.Emit(agentId, event)
	}})
	defer h.ui.AttachPerson(runId)()
	say := func(event *HarnessEvent) {
		t.Helper()
		if err := h.Emit(agentId, event); err != nil {
			t.Fatal(err)
		}
	}
	// begins a watch that must start after want, and gives its events
	watch := func(want uint64) (next func(seq uint64, eventType HarnessEventType), end func()) {
		t.Helper()
		ctx, conn, done := devices.connect(t)
		args, err := devices.local.openSession(ctx, conn, devices.desktop.sidecarId, Id{}, devices.sign)
		if err != nil {
			t.Fatal(err)
		}
		args.targetName = "device:" + devices.desktop.sidecarId.String()
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		events := make(chan *HarnessEvent, 16)
		starts, err := session.Watch(t.Context(), &HarnessWatchOptions{Agents: []string{name}}, func(event *HarnessEvent) { events <- event })
		if err != nil || starts[name] != want {
			t.Fatalf("it begins after %d, want %d: %v", starts[name], want, err)
		}
		return func(seq uint64, eventType HarnessEventType) {
				t.Helper()
				select {
				case event := <-events:
					if event.Seq != seq || event.Type != eventType {
						t.Fatalf("event %d %s, want %d %s", event.Seq, event.Type, seq, eventType)
					}
				case <-session.closed:
					t.Fatalf("the watch ended before event %d", seq)
				case <-time.After(testScaled(20 * time.Second)):
					t.Fatalf("no event %d", seq)
				}
			}, func() {
				t.Helper()
				session.Close()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
	}

	say(NewHarnessAgentStartEvent())
	say(newHarnessEventOf(HarnessEventApprovalPending, "approvalId", "one"))
	say(NewHarnessAgentStartEvent())
	next, end := watch(3)
	retry := HarnessFailureRetry
	answers := harnessAskAsync(h.ui, runId, agentId, &HarnessUiRequest{Id: "failed", Method: HarnessUiSelect, Options: []string{retry}})
	next(4, HarnessEventUiRequest)
	end()

	say(NewHarnessAgentStartEvent())
	next, end = watch(3)
	next(4, HarnessEventUiRequest)
	next(5, HarnessEventAgentStart)
	say(NewHarnessAgentStartEvent())
	next(6, HarnessEventAgentStart)
	end()

	if err := h.ui.Respond(&HarnessUiResponse{Id: "failed", Value: &retry}); err != nil {
		t.Fatal(err)
	}
	<-answered
	next, end = watch(6)
	say(NewHarnessAgentStartEvent())
	next(7, HarnessEventAgentStart)
	end()

	close(told)
	if answer := harnessAwaitAnswer(t, answers); answer.err != nil {
		t.Fatal(answer.err)
	}
	next, end = watch(8)
	say(NewHarnessAgentStartEvent())
	next(9, HarnessEventAgentStart)
	end()
}

// Only the member's own devices come by a watch of the agents. Nobody else gets one, whatever they ask from: another member
// who was granted this device, an agent's run, a link opened for one purpose, one whose right ended, a read-only device.
func TestHarnessWatchFromNowRefusals(t *testing.T) {
	h := &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), agents: map[Id]*harnessAgent{}, stamper: newHarnessEventStamper()}
	agent := testHarnessManageAgent(h, NewId(), NewId(), "open", "local-gemma")
	h.agents[agent.id] = agent
	runOrigin := HarnessRunOrigin(NewId(), NewId(), false)
	for _, test := range []struct {
		name      string
		isAllowed bool
		change    func(link *sshDeviceLink)
		origin    *HarnessOrigin
		hasEnded  bool
	}{
		{name: "the member's own device", isAllowed: true},
		{name: "another member's, by a grant", change: func(link *sshDeviceLink) { link.grant.requested = []byte{1} }},
		{name: "another device's word for the link", change: func(link *sshDeviceLink) { link.grant.source = AclSidecarSubject(NewId()) }},
		{name: "a link to launch", change: func(link *sshDeviceLink) { link.launchOnly = true }},
		{name: "a link to list hosts", change: func(link *sshDeviceLink) { link.hostsOnly = true }},
		{name: "a link to join one session", change: func(link *sshDeviceLink) { link.joinOnly = NewId() }},
		{name: "a run's link", change: func(link *sshDeviceLink) { link.header.Origin = runOrigin }},
		{name: "a run's command", origin: runOrigin},
		{name: "one whose right ended", hasEnded: true},
	} {
		caller, host := net.Pipe()
		callerId := NewId()
		link := &sshDeviceLink{
			channel: &testWatchChannel{}, conn: host, stop: func() bool { return true },
			grant:  &sshDeviceGrant{local: &sshDeviceIdentity{}, source: AclSidecarSubject(callerId)},
			header: HarnessAttachHeader{SidecarId: callerId, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
		}
		if test.change != nil {
			test.change(link)
		}
		sender := &harnessWatchSender{codec: NewHarnessRpcCodec(link, HarnessRpcReceiver, h.settings), harness: h,
			authorize: func(context.Context) bool { return !test.hasEnded }}
		cmd := NewHarnessRpcCommand("watch", HarnessRpcManageSubscribe)
		cmd.Origin = HarnessPersonOrigin()
		if test.origin != nil {
			cmd.Origin = test.origin
		}
		sender.subscribe(t.Context(), cmd)
		if isWatching := sender.cancel != nil; isWatching != test.isAllowed {
			t.Errorf("%s: a watch began is %t", test.name, isWatching)
		}
		sender.close()
		caller.Close()
	}

	members := newTestEnclaveNet(t)
	tablet := members.device("tablet", members.member)
	members.admitDevice(members.sponsorDevice, tablet, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	acl := testConsentReplayAcl(t, members.log.State())
	own, readOnly, now := AclSidecarSubject(members.sponsorDevice.sidecarId), AclSidecarSubject(tablet.sidecarId), time.UnixMilli(members.timeMs)
	if acl.AllowsDeviceHarnessAttach(readOnly, own, "agent", now) || acl.AllowsDeviceHarnessAttach(own, readOnly, "agent", now) {
		t.Error("a read-only device may attach")
	}
}
