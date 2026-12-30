//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Once another member grants the management of their device, the person's own daemon, which has no member replica, opens it
// by name after this computer's unlock, for the person alone, and no longer once the grant is taken back (DESIGN-COMPUTE 7.10).
func TestDaemonLinkOpensADeviceItsOwnerGranted(t *testing.T) {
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
	defer endFollow()
	// as a running daemon's has, under which alone its member's scope stands
	device.ctx = followCtx
	device.configFollower.Store(&SidecarConfigFollower{
		sidecar: device, log: device.log, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, ctx: followCtx, cancel: endFollow,
	})
	theirs := net.owner.sidecarId
	name := "device:" + theirs.String()
	errDialed := errors.New("the fixture was dialed")
	dialed := []RemoteHarnessTarget{}
	detach, err := device.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		Open: func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error) {
			return nil, errDialed
		},
		Manage: func(ctx context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			dialed = append(dialed, target)
			return nil, errDialed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	person, record := &testLinkPerson{}, &testLinkRecord{}
	confirmed := true
	links := &harnessDeviceLinks{
		core: device, life: t.Context(), admitted: func(context.Context) bool { return confirmed },
		ask:    func() harnessLinkAsk { return person.ask },
		record: func() (RecordWriter, error) { return record.writer(device) },
		turn:   make(chan struct{}, 1), deviceIdPermit: map[Id]*harnessDevicePermit{},
	}

	if permit, err := links.permit(t.Context(), name); permit != nil || !errors.Is(err, ErrRemoteHarnessUnavailable) || person.askedCount() != 0 {
		t.Fatalf("another member's device that nobody granted: %v, asked %d times", err, person.askedCount())
	}
	log := client.configLog.Load()
	before := log.state.Load()
	log.state.Store(testHarnessGranted(t, net, before, device.Identity().SidecarId, theirs, net.ownerMemberId))
	// an agent's call and a connection that no person confirmed get neither the prompt nor the device
	call := harnessCallContext(t.Context(), &HarnessCall{})
	if permit, err := links.permit(call, name); permit != nil || !errors.Is(err, ErrHarnessRpcRefused) || person.askedCount() != 0 {
		t.Errorf("an agent's call: %v, asked %d times", err, person.askedCount())
	}
	confirmed = false
	if permit, err := links.permit(t.Context(), name); permit != nil || !errors.Is(err, ErrHarnessPersonOnly) || person.askedCount() != 0 {
		t.Errorf("a connection that no person confirmed: %v, asked %d times", err, person.askedCount())
	}
	confirmed = true
	permit, err := links.permit(t.Context(), name)
	if err != nil || !slices.Equal(person.asked, []string{theirs.String() + "|"}) {
		t.Fatalf("the device that its owner granted: %v, asked for %q", err, person.asked)
	}
	if _, err := device.openHarnessManagementAs(call, permit, name); !errors.Is(err, ErrHarnessRpcRefused) || len(dialed) != 0 {
		t.Errorf("an agent's call by the person's permission: %v, dialed %d times", err, len(dialed))
	}
	if _, err := device.openHarnessManagementAs(t.Context(), permit, name); !errors.Is(err, errDialed) {
		t.Errorf("opened by the permission: %v", err)
	}
	if len(dialed) != 1 || dialed[0].DeviceId != theirs || dialed[0].CallerId != device.Identity().SidecarId || dialed[0].MemberId != net.member || !dialed[0].personOnly {
		t.Errorf("dialed %+v", dialed)
	}

	log.state.Store(before)
	if _, err := device.openHarnessManagementAs(t.Context(), permit, name); err == nil || len(dialed) != 1 {
		t.Errorf("a grant that was taken back opens: %v, dialed %d times", err, len(dialed))
	}
	if again, err := links.permit(t.Context(), name); again != nil || !errors.Is(err, ErrRemoteHarnessUnavailable) || person.askedCount() != 1 || permit.current() {
		t.Errorf("the permission for it stands: %v, asked %d times", err, person.askedCount())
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
