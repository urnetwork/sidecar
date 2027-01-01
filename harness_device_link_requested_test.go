//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person's own daemon, which has no member replica, and another member's device that it may ask for.
type testRequestedDevice struct {
	device *Sidecar
	net    *testEnclaveNet
	log    *ConfigLog
	theirs Id
	name   string
	links  *harnessDeviceLinks
	person *testLinkPerson
	// whether a person confirmed the connection
	confirmed bool
	dialed    []RemoteHarnessTarget
	// what a dial answers, nil for errTestRequestedDialed
	answers func() error
}

// What a dial of a testRequestedDevice answers.
var errTestRequestedDialed = errors.New("the fixture was dialed")

func newTestRequestedDevice(t *testing.T) *testRequestedDevice {
	t.Helper()
	device, net, client, transport := newTestSshRegistration(t)
	device.compute.Store(newSidecarComputeComponents(device, slices.DeleteFunc(slices.Clone(sidecarComputeRegistrations), func(registration *sidecarComputeRegistration) bool {
		return registration.name != sshKeysComponentName && registration.name != remoteHarnessComponentName
	})))
	keys, err := device.SshDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if err := transport.publish(); err != nil {
		t.Fatal(err)
	}
	client.position, client.stopped = NewMonitorValue(net.n), NewMonitorValue[*ConfigForkError](nil)
	followCtx, endFollow := context.WithCancel(t.Context())
	t.Cleanup(endFollow)
	// as a running daemon's has, under which alone its member's scope stands
	device.ctx = followCtx
	device.configFollower.Store(&SidecarConfigFollower{
		sidecar: device, log: device.log, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, ctx: followCtx, cancel: endFollow,
	})
	theirs := net.owner.sidecarId
	world := &testRequestedDevice{device: device, net: net, log: client.configLog.Load(), theirs: theirs, name: "device:" + theirs.String(),
		person: &testLinkPerson{}, confirmed: true}
	detach, err := device.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		Open: func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error) {
			return nil, errTestRequestedDialed
		},
		Manage: func(ctx context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			world.dialed = append(world.dialed, target)
			if world.answers != nil {
				return nil, world.answers()
			}
			return nil, errTestRequestedDialed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	record := &testLinkRecord{}
	world.links = &harnessDeviceLinks{
		core: device, life: t.Context(), admitted: func(context.Context) bool { return world.confirmed },
		ask:    func() harnessLinkAsk { return world.person.ask },
		record: func() (RecordWriter, error) { return record.writer(device) },
		turn:   make(chan struct{}, 1), deviceIdPermit: map[Id]*harnessDevicePermit{},
	}
	return world
}

// state with the grant of its owner that lets this device manage theirs.
func (self *testRequestedDevice) granted(t *testing.T, state *ConfigState) *ConfigState {
	t.Helper()
	return testHarnessGranted(t, self.net, state, self.device.Identity().SidecarId, self.theirs, self.net.ownerMemberId)
}

// Once another member grants the management of their device, the person's own daemon, which has no member replica, opens it
// by name after this computer's unlock, for the person alone, and no longer once the grant is taken back (DESIGN-COMPUTE 7.10).
func TestDaemonLinkOpensADeviceItsOwnerGranted(t *testing.T) {
	world := newTestRequestedDevice(t)
	device, net, log, links, person, theirs, name := world.device, world.net, world.log, world.links, world.person, world.theirs, world.name

	if permit, err := links.permit(t.Context(), name); permit != nil || !errors.Is(err, ErrRemoteHarnessUnavailable) || person.askedCount() != 0 {
		t.Fatalf("another member's device that nobody granted: %v, asked %d times", err, person.askedCount())
	}
	before := log.state.Load()
	log.state.Store(world.granted(t, before))
	// an agent's call and a connection that no person confirmed get neither the prompt nor the device
	call := harnessCallContext(t.Context(), &HarnessCall{})
	if permit, err := links.permit(call, name); permit != nil || !errors.Is(err, ErrHarnessRpcRefused) || person.askedCount() != 0 {
		t.Errorf("an agent's call: %v, asked %d times", err, person.askedCount())
	}
	world.confirmed = false
	if permit, err := links.permit(t.Context(), name); permit != nil || !errors.Is(err, ErrHarnessPersonOnly) || person.askedCount() != 0 {
		t.Errorf("a connection that no person confirmed: %v, asked %d times", err, person.askedCount())
	}
	world.confirmed = true
	permit, err := links.permit(t.Context(), name)
	if err != nil || !slices.Equal(person.asked, []string{theirs.String() + "|"}) {
		t.Fatalf("the device that its owner granted: %v, asked for %q", err, person.asked)
	}
	if _, err := device.openHarnessManagementAs(call, permit, name); !errors.Is(err, ErrHarnessRpcRefused) || len(world.dialed) != 0 {
		t.Errorf("an agent's call by the person's permission: %v, dialed %d times", err, len(world.dialed))
	}
	if _, err := device.openHarnessManagementAs(t.Context(), permit, name); !errors.Is(err, errTestRequestedDialed) {
		t.Errorf("opened by the permission: %v", err)
	}
	if dialed := world.dialed; len(dialed) != 1 || dialed[0].DeviceId != theirs || dialed[0].CallerId != device.Identity().SidecarId || dialed[0].MemberId != net.member || !dialed[0].personOnly {
		t.Errorf("dialed %+v", dialed)
	}

	log.state.Store(before)
	if _, err := device.openHarnessManagementAs(t.Context(), permit, name); err == nil || len(world.dialed) != 1 {
		t.Errorf("a grant that was taken back opens: %v, dialed %d times", err, len(world.dialed))
	}
	if again, err := links.permit(t.Context(), name); again != nil || !errors.Is(err, ErrRemoteHarnessUnavailable) || person.askedCount() != 1 || permit.current() {
		t.Errorf("the permission for it stands: %v, asked %d times", err, person.askedCount())
	}
}

// BOT-5. As the grant lands, this device's own work holds what its member's scope reads, for a moment. The person who runs
// the command then is asked for the unlock and gets in: each step waits until that work lets go, as for a device of theirs.
func TestDaemonLinkWaitsForABusyScopeOfAGrantedDevice(t *testing.T) {
	world := newTestRequestedDevice(t)
	world.device.settings.Ssh.ScopeBusyTimeout = time.Hour
	world.log.state.Store(world.granted(t, world.log.state.Load()))
	scope, err := world.device.captureDaemonMemberTeamScope(t.Context(), world.net.member)
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		permit *harnessLinkPermit
		err    error
	}
	// what step answers, which begins while a write of the keychain is under way
	beside := func(what string, step func() (*harnessLinkPermit, error)) answer {
		answered := make(chan answer, 1)
		func() {
			scope.keychain.persistLock.Lock()
			// let go on a failure too, as the device's close takes it
			defer scope.keychain.persistLock.Unlock()
			go func() {
				permit, err := step()
				answered <- answer{permit: permit, err: err}
			}()
			awaitTestParked(t, what, "select", "sidecar.(*MemberTeamScope).waitForKeychainIdle", answered)
		}()
		return <-answered
	}
	got := beside("the permission", func() (*harnessLinkPermit, error) { return world.links.permit(t.Context(), world.name) })
	if got.err != nil || got.permit == nil || world.person.askedCount() != 1 {
		t.Fatalf("the permission once the keychain was let go: %v, asked %d times", got.err, world.person.askedCount())
	}
	opened := beside("the link", func() (*harnessLinkPermit, error) {
		_, err := world.device.openHarnessManagementAs(t.Context(), got.permit, world.name)
		return nil, err
	})
	if !errors.Is(opened.err, errTestRequestedDialed) || len(world.dialed) != 1 {
		t.Fatalf("the link once the keychain was let go: %v, dialed %d times", opened.err, len(world.dialed))
	}
}

// A granted device that takes this one's key for nothing has another configuration than this one, and the person reads
// that, not that it is away. Where the grant is gone here too by then, it is a refusal. This device's log has the cause.
func TestDaemonLinkToADeviceThatDoesNotKnowTheGrant(t *testing.T) {
	refused := errors.New("ssh: handshake failed: " + sshUnauthenticatedText + ", attempted methods [none publickey], no supported methods remain")
	for _, c := range []struct {
		name string
		err  error
		// the grant is taken back while the device is asked
		gone   bool
		behind bool
	}{
		{name: "it refuses the key", err: refused, behind: true},
		{name: "it refuses the key, and the grant is gone here", err: refused, gone: true},
		{name: "it is away", err: errTestRequestedDialed},
	} {
		world := newTestRequestedDevice(t)
		before := world.log.state.Load()
		world.log.state.Store(world.granted(t, before))
		lines := []string{}
		world.device.log = &testToldLog{Logger: world.device.log, told: func(line string) { lines = append(lines, line) }}
		world.answers = func() error {
			if c.gone {
				world.log.state.Store(before)
			}
			return c.err
		}
		permit, err := world.links.permit(t.Context(), world.name)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		_, err = world.device.openHarnessManagementAs(t.Context(), permit, world.name)
		var refusal *HarnessLinkRefusal
		if !errors.Is(err, c.err) || errors.As(err, &refusal) != c.behind || c.behind && refusal.Reason != HarnessLinkConfigBehind {
			t.Errorf("%s: %v", c.name, err)
		}
		if read, ok := HarnessLinkRefusalIn(err.Error()); ok != c.behind || ok && read.Reason != HarnessLinkConfigBehind {
			t.Errorf("%s: the daemon's caller reads %+v of %q", c.name, read, err)
		}
		if !slices.ContainsFunc(lines, func(line string) bool {
			return strings.Contains(line, world.theirs.String()) && strings.Contains(line, c.err.Error())
		}) {
			t.Errorf("%s: the log says %q", c.name, lines)
		}
	}
}

// A configuration that arrives between the reading of the grant and the member's scope refuses nobody: the grant is judged
// again under it, and stands or is gone there.
func TestRequestedDeviceIsReadAgainUnderANewerConfiguration(t *testing.T) {
	world := newTestRequestedDevice(t)
	before := world.log.state.Load()
	granted := world.granted(t, before)
	for _, c := range []struct {
		name   string
		newest *ConfigState
		stands bool
	}{
		{name: "one that says nothing of the grant", newest: configCopyState(granted), stands: true},
		{name: "one that takes the grant back", newest: before},
	} {
		world.log.state.Store(granted)
		capturesCount := 0
		requested, err := world.device.requestedSshDevice(t.Context(), func(ctx context.Context, memberId Id) (*MemberTeamScope, error) {
			capturesCount += 1
			world.log.state.Store(c.newest)
			return world.device.captureDaemonMemberTeamScope(ctx, memberId)
		}, world.theirs, false)
		if err != nil || (requested != nil) != c.stands || requested != nil && (requested.scope.state != c.newest || capturesCount != 2) {
			t.Errorf("%s: %+v, %v, after %d captures", c.name, requested, err, capturesCount)
		}
	}
}

// state with a grant by which source manages target, as approver gave it.
func testHarnessGranted(t *testing.T, net *testEnclaveNet, state *ConfigState, source Id, target Id, approver Id) *ConfigState {
	t.Helper()
	rows, request := testHarnessRequestRowsFrom(t, net, source, target)
	acl, err := NewAclState(rows, state)
	if err != nil {
		t.Fatal(err)
	}
	at := time.UnixMilli(net.timeMs)
	endMs := at.Add(time.Hour).UnixMilli()
	grant := newAclTestGrant(t, request.RuleId, source, []string{aclTestDst(target)}, []string{"ssh"}, endMs).rewrite(t, func(action *protocol.CanonicalAction) {
		action.Kind, action.Version = uint32(SidecarActionAccessRequest), canonicalActionVersionHarnessGrant
	}).approve(t, approver, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, endMs).activate()
	verdict, err := acl.CheckGrantActivate(&AclStatement{
		Type: bridge.SignedType_SIGNED_GRANT_ACTIVATE, TimeMs: net.timeMs, Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: source}}, Body: grant,
	}, &aclTestSpendCheck{})
	if err != nil {
		t.Fatal(err)
	}
	granted := configCopyState(state)
	if granted.aclRows, err = aclFoldGrantActivate(rows, verdict); err != nil {
		t.Fatal(err)
	}
	return granted
}
