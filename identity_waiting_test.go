//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A new device reads the log without the keys of its heads. It waits only once it read the whole log and isn't named
// there, and it says who can let it in. A device that is named, or was revoked, waits no more.
func TestADeviceWaitsOnlyWhereTheWholeLogDoesNotNameIt(t *testing.T) {
	net := newTestConfigNet(t)
	added := net.device("a new phone", net.ownerMemberId)
	api := &SidecarApi{now: func() time.Time { return time.UnixMilli(net.timeMs) }}
	api.SetByJwt(testMemberClientJwt(net.networkId, net.ownerMemberId, nil))
	client := &ConfigClient{}
	device := &Sidecar{
		identity:       &SidecarIdentity{SidecarId: added.sidecarId, NetworkId: net.networkId},
		lifecycle:      sidecarLifecycle{state: SidecarStateOnline, generation: 1},
		sidecarApi:     api,
		log:            NewNoopLogger(),
		eventCallbacks: NewCallbackList[func(sidecarQueuedEvent)](),
	}
	device.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerCatchingUp), client: client})
	told := 0
	device.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventWaiting {
			told += 1
		}
	})
	check := func(what string, state SidecarWaitState, by SidecarAdmitter, tells int) {
		t.Helper()
		device.tellWaiting()
		waiting, got := device.Waiting(), SidecarAdmitter("")
		if waiting.Admission != nil {
			got = waiting.Admission.By
		}
		if waiting.State != state || got != by || told != tells {
			t.Fatalf("%s: %q by %q, told %d times", what, waiting.State, got, told)
		}
	}
	read := func() { client.unconfirmedTip.Store(net.log.State()) }

	device.tellWaiting()
	told = 0
	check("before the log is read", SidecarWaitUnknown, "", 0)
	read()
	check("beside the first device", SidecarWaitWaiting, SidecarAdmitterDevice, 1)
	check("asked again", SidecarWaitWaiting, SidecarAdmitterDevice, 1)
	client.unconfirmedTip.Store(nil)
	check("while api serves less than it should", SidecarWaitUnknown, "", 2)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(testConfigRecovery(net.ownerMemberId, "owner")))
	read()
	check("with a recovery code too", SidecarWaitWaiting, SidecarAdmitterDevice, 3)
	if admission := device.Waiting().Admission; !admission.Code || admission.CodeWait != DefaultConfigRecoverySettings().Window {
		t.Fatalf("the code's way in is %+v", admission)
	}
	net.admitDevice(net.owner, added, 0)
	read()
	check("let in, its keys on the way", SidecarWaitAdmitted, "", 4)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(added, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	read()
	check("removed", SidecarWaitRevoked, "", 5)
	device.identity = nil
	check("without an identity", SidecarWaitUnknown, "", 6)
}

// A device of the network says which others its log names, a removed one too. One that only waits says nothing of them.
func TestOnlyADeviceThatIsInSaysWhichDevicesAreNamed(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	net := world.net
	removed, waits := net.device("removed", net.ownerMemberId), net.device("waits", net.ownerMemberId)
	net.admitDevice(net.owner, removed, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(removed, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	joining, client := &Sidecar{}, &ConfigClient{}
	client.unconfirmedTip.Store(net.log.State())
	joining.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerCatchingUp), client: client})
	if named, known := joining.NamesDevice(net.owner.sidecarId); named || known {
		t.Fatalf("a joining device names the owner's: %t %t", named, known)
	}
	member := &Sidecar{log: NewNoopLogger(), settings: DefaultSidecarSettings()}
	t.Cleanup(member.InstallAuthority(&waitingTestAuthority{SidecarAuthority: world.authority, state: net.log.State()}))
	for _, test := range []struct {
		device testConfigDevice
		named  bool
	}{{device: net.owner, named: true}, {device: removed, named: true}, {device: waits, named: false}} {
		if named, known := member.NamesDevice(test.device.sidecarId); named != test.named || !known {
			t.Errorf("%v: %t %t", test.device.sidecarId, named, known)
		}
	}
}

// An authority over a state this device verified itself.
type waitingTestAuthority struct {
	SidecarAuthority
	state *ConfigState
}

func (self *waitingTestAuthority) configVerifiedState() *ConfigState {
	return self.state
}

// A member of a Team reads who can let their first device in: somebody else's.
func TestAMembersFirstDeviceWaitsForAnAdmin(t *testing.T) {
	net := newTestConfigNet(t)
	member := testConfigId("a new member")
	net.admitMember(net.owner, member, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	added := net.device("their first phone", member)
	if admission := newDeviceAdmissionAt(net.log.State(), member, added.sidecarId, time.UnixMilli(net.timeMs)); admission.By != SidecarAdmitterAdmin || admission.Code || admission.CodeNeeded {
		t.Fatalf("a member's first device: %+v", admission)
	}
	if admission := newDeviceAdmissionAt(net.log.State(), testConfigId("nobody the log names"), added.sidecarId, time.UnixMilli(net.timeMs)); admission.By != SidecarAdmitterUnknown {
		t.Fatalf("somebody the log doesn't name: %+v", admission)
	}
}

// The server ends the window of a hosted network's request, and the device that keeps the storage that of any other. A
// device that was let in and removed before its code was entered again says so.
func TestAWaitingDeviceSaysWhoEndsTheWindow(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	filed := world.mustRecover(SidecarRecoveryPending)
	client := &ConfigClient{}
	world.sidecar.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerCatchingUp), client: client})
	client.unconfirmedTip.Store(world.net.log.State())
	for _, test := range []struct {
		limits    *QuotaLimits
		activator SidecarWaitActivator
	}{
		{limits: nil, activator: SidecarWaitActivatorUnknown},
		{limits: &QuotaLimits{Tier: storageTierTeam}, activator: SidecarWaitActivatorServer},
		{limits: &QuotaLimits{Tier: storageTierCommunity}, activator: SidecarWaitActivatorHolder},
		{limits: &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}}, activator: SidecarWaitActivatorHolder},
	} {
		world.sidecar.setStorageLimits(test.limits)
		waiting := world.sidecar.Waiting()
		if waiting.State != SidecarWaitWaiting || waiting.Recovery == nil || waiting.Activator != test.activator {
			t.Fatalf("%+v: %+v", test.limits, waiting)
		}
		if at := waiting.Recovery.ActivatesAfter; at.IsZero() || !waiting.RequestEnds.After(at) {
			t.Fatalf("the window ends %v, the request %v", at, waiting.RequestEnds)
		}
	}

	world.wait(72 * testConfigHourMs)
	if activated := world.net.activate(filed.StatementId); !activated.Accepted() {
		t.Fatalf("the activation: %v", activated.Refusal)
	}
	world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: world.net.header(), SidecarId: world.selfId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	client.unconfirmedTip.Store(world.net.log.State())
	if waiting := world.sidecar.Waiting(); waiting.State != SidecarWaitRevoked || waiting.Recovery == nil || waiting.Recovery.Ended != SidecarRecoveryRemoved {
		t.Fatalf("removed since: %+v", waiting)
	}
}

// A device with nothing to read the log by says so, and never that the log shows nothing.
func TestAReadOfTheLogWithoutAFollowerFails(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	world.sidecar.configFollower.Store((*SidecarConfigFollower)(nil))
	if err := world.sidecar.ReadNetworkLog(t.Context()); err == nil {
		t.Fatal("a log nobody read was read")
	}
}

// A device that was never let in can't tell where it stands until it read the log. One that was let in holds a key of the
// network's, and stands as it did when a restart without a network has nothing of the log.
func TestADeviceThatWasNeverLetInStandsUnread(t *testing.T) {
	net := newTestConfigNet(t)
	added := net.device("a new phone", net.ownerMemberId)
	api := &SidecarApi{now: func() time.Time { return time.UnixMilli(net.timeMs) }}
	api.SetByJwt(testMemberClientJwt(net.networkId, net.ownerMemberId, nil))
	client := &ConfigClient{}
	instance := openTestInstance(t, NewSidecarMemoryBackend(), newFakeKeyStore(), cheapKeychainSettings(), newTestClock())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, net.networkId)
	device := &Sidecar{
		identity:   &SidecarIdentity{SidecarId: added.sidecarId, NetworkId: net.networkId},
		lifecycle:  sidecarLifecycle{state: SidecarStateOffline, generation: 1},
		sidecarApi: api,
		instance:   instance,
	}
	device.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerCatchingUp), client: client})
	check := func(what string, unread bool) {
		t.Helper()
		if got := device.StandingUnread(); got != unread {
			t.Fatalf("%s: unread %v", what, got)
		}
	}
	check("before it is set up", false)
	device.networkId = &net.networkId
	check("nothing was read", true)
	client.unconfirmedTip.Store(net.log.State())
	check("it read that it waits", false)
	client.unconfirmedTip.Store(nil)
	secrets := device.instance.secrets(net.networkId, gkmUpkeepSecretsNamespace)
	if err := secrets.Put(gkmRepoRecordName(NewId(), "form"), []byte("not a key")); err != nil {
		t.Fatal(err)
	}
	check("nothing was read again", true)
	if err := secrets.Put(gkmGenerationRecordName(NewId(), 1), []byte("a key")); err != nil {
		t.Fatal(err)
	}
	check("it was let in before", false)
}

// A device that nobody let in yet has nothing to take back in its network's log, which it can't verify: its sign-out says
// nothing there. One that the log names, or that can't read the log now, doesn't go without a word.
func TestADeviceThatWaitsSignsOut(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	projection := newTestConfigProjection(world.net)
	world.readByClient(projection, newTestConfigClientStore())
	device := world.sidecar
	device.InstallAuthority(nil)
	device.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerCatchingUp), client: world.joining.client})
	identity := device.currentIdentity()

	if removed, err := device.signOut(world.ctx, identity); removed || err != nil {
		t.Errorf("a device that waits: removed %t, %v", removed, err)
	}
	if review, err := device.ReviewLogout(); err != nil || review.SidecarId != identity.SidecarId || len(review.OnlyCopies) != 0 || len(review.Inboxes) != 0 {
		t.Errorf("what it would lose: %+v, %v", review, err)
	}

	world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: world.net.header(), NetworkId: world.net.networkId.Bytes(), SidecarId: identity.SidecarId.Bytes(),
		IdentityPublicKey: identity.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble, MemberId: world.memberId.Bytes(),
	})
	world.joining.client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: world.net.n})
	if _, err := device.signOut(world.ctx, identity); !errors.Is(err, ErrSidecarLogoutUnverified) {
		t.Errorf("a server that shows less than the whole log: %v", err)
	}
	projection.publish(world.net)
	if _, err := device.signOut(world.ctx, identity); !errors.Is(err, ErrSidecarLogoutUnverified) {
		t.Errorf("a device that was just let in: %v", err)
	}
	if _, err := device.ReviewLogout(); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Errorf("what a device that was just let in would lose: %v", err)
	}
}
