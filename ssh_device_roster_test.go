//go:build !ios_extension && !sidecar_http && !js

// The no-exec handshake and the separate read-only tool connection use
// synthetic keys and the real attach codec.

package sidecar

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device probe stops after verifying the signed origin. Neither a
// workspace nor an RPC session is opened for an inventory check.
func TestSshDeviceProbeBeforeExec(t *testing.T) {
	for _, origin := range []*HarnessOrigin{HarnessPersonOrigin(), HarnessRunOrigin(NewId(), NewId(), false)} {
		world := newTestSshDevices(t)
		ctx, conn, done := world.connect(t)
		args, err := world.local.openDeviceChannel(ctx, conn, world.desktop.sidecarId, Id{}, world.sign, origin, true)
		if err != nil || args != nil {
			t.Fatalf("probe: %v, %v", args, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(world.editor.grants) != 0 || len(world.receipts) != 0 {
			t.Fatal("an origin-only probe executed a session")
		}
	}
}

// A run may see only native read-only agent metadata. Neither the
// submitted command nor a consumer of Header can switch its origin.
func TestSshDeviceRunReadOnlyList(t *testing.T) {
	world := newTestSshDevices(t)
	ctx, conn, done := world.connect(t)
	origin := HarnessRunOrigin(NewId(), NewId(), false)
	args, err := world.local.openDeviceChannel(ctx, conn, world.desktop.sidecarId, Id{}, world.sign, origin, false)
	if err != nil {
		t.Fatal(err)
	}
	copy := args.Link.Header()
	*copy.Origin.RunId = NewId()
	if sshDeviceRunList(args.Link, copy.Origin) || !sshDeviceRunList(args.Link, origin) {
		t.Fatal("a mutable header changed the verified origin")
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	agents, err := session.listAgents(ctx)
	if err != nil || len(agents) != 1 || agents[0].Id != world.agent.id {
		t.Fatalf("list: %+v %v", agents, err)
	}
	for _, command := range []string{HarnessRpcLaunchAgent, HarnessRpcGetState, "ur_file_read"} {
		if _, err := session.Call(ctx, NewHarnessRpcCommand("refused", command)); err == nil {
			t.Fatalf("accepted %s", command)
		}
	}
	session.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(world.editor.grants) != 0 || len(world.receipts) != 2 {
		t.Fatalf("grants=%d receipts=%d", len(world.editor.grants), len(world.receipts))
	}
	if sshDeviceOriginAllowed(origin, world.agent.run.Id()) || sshDeviceOriginAllowed(HarnessUnknownOrigin(""), Id{}) ||
		sshDeviceOriginAllowed(HarnessRunOrigin(NewId(), NewId(), true), Id{}) {
		t.Fatal("accepted a session or untrusted origin")
	}
}

// Keep the interval even across a changed signed head. Never recycle
// stale permission for the next enrollment.
func TestSshDeviceProbeInterval(t *testing.T) {
	probes := &sshDeviceProbes{}
	target := RemoteHarnessTarget{DeviceId: NewId(), CallerId: NewId(), scope: &MemberTeamScope{state: &ConfigState{}}}
	now := time.Unix(10, 0)
	interval := DefaultSshSettings().RemoteHarnessProbeInterval
	calls := 0
	ask := func() bool {
		calls += 1
		return true
	}
	if answered, known := probes.observe(t.Context(), target, now, interval, nil); answered || known {
		t.Fatal("unasked device answered")
	}
	for range 3 {
		if answered, known := probes.observe(t.Context(), target, now, interval, ask); !known || !answered {
			t.Fatal("probe did not answer")
		}
	}
	target.scope = &MemberTeamScope{state: &ConfigState{}}
	if answered, known := probes.observe(t.Context(), target, now, interval, ask); known || answered || calls != 1 {
		t.Fatal("shared an answer across a changed state")
	}
	if answered, known := probes.observe(t.Context(), target, now.Add(time.Minute), interval, ask); !known || !answered || calls != 2 {
		t.Fatal("the probe was not refreshed at the interval")
	}
}

// A device that refused its probe while it woke, and then took the link a person opened, reads as answering at once, under
// the configuration the link opened in, and not for its interval as the probe left it (IMP-7).
func TestSshDeviceProbeHearsAnOpenedLink(t *testing.T) {
	probes := &sshDeviceProbes{}
	before, state := &ConfigState{}, &ConfigState{}
	target := RemoteHarnessTarget{DeviceId: NewId(), CallerId: NewId(), scope: &MemberTeamScope{state: before}}
	target.writer = target.DeviceId
	now := time.Unix(10, 0)
	interval := DefaultSshSettings().RemoteHarnessProbeInterval
	calls := 0
	refused := func() bool {
		calls += 1
		return false
	}
	if answered, known := probes.observe(t.Context(), target, now, interval, refused); answered || !known {
		t.Fatal("a refused probe was no answer")
	}
	if !probes.newCause(target.DeviceId, "refused") {
		t.Fatal("the refusal was not told")
	}

	probes.opened(target, state, now, interval)
	target.scope = &MemberTeamScope{state: state}
	if answered, known := probes.observe(t.Context(), target, now.Add(interval/2), interval, refused); !answered || !known || calls != 1 {
		t.Fatalf("after the link opened the device answers %t, known %t, asked %d times", answered, known, calls)
	}
	if !probes.newCause(target.DeviceId, "refused") {
		t.Fatal("the same refusal after an answer was not told again")
	}
	// the answer stands for no other caller, no other configuration and no longer than a probe's
	other := target
	other.CallerId = NewId()
	if answered, known := probes.observe(t.Context(), other, now, interval, nil); answered || known {
		t.Fatal("another caller read the opened link's answer")
	}
	other = target
	other.scope = &MemberTeamScope{state: before}
	if answered, known := probes.observe(t.Context(), other, now, interval, nil); answered || known {
		t.Fatal("another configuration read the opened link's answer")
	}
	if answered, known := probes.observe(t.Context(), target, now.Add(interval), interval, refused); answered || !known || calls != 2 {
		t.Fatal("the opened link's answer outlived the interval")
	}
	// a target whose enrollment no longer stands leaves nothing
	target.writer = NewId()
	probes.opened(target, nil, now, interval)
	if len(probes.entries) != 1 {
		t.Fatalf("%d devices are held", len(probes.entries))
	}
}

// DUE-17. The installed roster hears of each link its host opens: the desktop refused the list's probe, the person opens
// its harness all the same, and the next list, which asks nobody, says that the desktop answers.
func TestSshDeviceRosterHearsTheLinkItsHostOpened(t *testing.T) {
	core, world := testRemoteHarnessController(t)
	core.settings = DefaultSidecarSettings()
	desktop := world.admitRemoteHarnessDevice("desktop")
	world.registerRemoteHarnessKey(desktop, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	detach, err := core.InstallDeviceSshRoster(func(context.Context, Id, Id) (net.Conn, error) {
		return nil, errors.New("the desktop does not listen yet")
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	_, targets, host, err := core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	target := targets["device:"+desktop.sidecarId.String()]
	passive := context.WithValue(t.Context(), harnessPagePassiveRoster{}, true)
	if seen, err := host.Observe(passive, target); err != nil || seen == nil || seen.Answered {
		t.Fatalf("after a refused probe the desktop reads as %+v, %v", seen, err)
	}
	link, far := NewHarnessAttachPipe(&HarnessAttachHeader{}, nil)
	defer far.Close()
	host.Manage = func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
		return &HarnessRemoteSessionArgs{Link: link}, nil
	}
	if session, err := core.openRemoteHarnessTarget(t.Context(), host, target, Id{}); err == nil {
		session.Close()
		t.Fatal("a link that authorizes nobody became a session")
	}
	if seen, err := host.Observe(passive, target); err != nil || seen == nil || !seen.Answered {
		t.Fatalf("after its link opened the desktop reads as %+v, %v", seen, err)
	}
}

// Why a device does not answer is told once for each device and cause, and again once it has answered in between.
func TestSshDeviceProbeTellsACauseOnce(t *testing.T) {
	probes := &sshDeviceProbes{}
	laptop, phone := NewId(), NewId()
	for i, step := range []struct {
		device Id
		cause  string
		told   bool
	}{
		{device: laptop, cause: "", told: false}, {device: laptop, cause: "no route", told: true}, {device: laptop, cause: "no route", told: false}, {device: phone, cause: "no route", told: true},
		{device: laptop, cause: "refused", told: true}, {device: laptop, cause: "", told: false}, {device: laptop, cause: "refused", told: true}, {device: phone, cause: "no route", told: false},
	} {
		if told := probes.newCause(step.device, step.cause); told != step.told {
			t.Errorf("step %d, the cause %q: told %t", i, step.cause, told)
		}
	}
}
