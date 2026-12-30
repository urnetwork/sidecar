//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An ssh command's route while this device writes its config (ssh_command_route.go).

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// DUE-24. Following a new repo, which an agent makes as it starts, or another
// write of this device holds what a route's scope reads for a moment. The
// command waits for that, but not for ever, and a scope that ended refuses.
func TestSshCommandRouteWaitsForABusyScope(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	core.settings = DefaultSidecarSettings()
	for name, lock := range map[string]sync.Locker{
		"enrollment":      &core.enrollLock,
		"sidecar":         &core.stateLock,
		"config follower": &scope.follower.stateLock,
		"keychain write":  scope.keychain.persistLock,
	} {
		core.settings.Ssh.ScopeBusyTimeout = time.Millisecond
		lock.Lock()
		// only a wait that ran out answers with the deadline
		if busy, err := core.sshCommandScope(t.Context(), net.ownerMemberId); busy != nil || !errors.Is(err, context.DeadlineExceeded) {
			lock.Unlock()
			t.Fatalf("with the %s lock held a route did not wait for its scope: %v", name, err)
		}
		core.settings.Ssh.ScopeBusyTimeout = time.Hour
		type answer struct {
			scope *MemberTeamScope
			err   error
		}
		answered, asking := make(chan answer, 1), make(chan struct{})
		go func() {
			close(asking)
			scope, err := core.sshCommandScope(t.Context(), net.ownerMemberId)
			answered <- answer{scope: scope, err: err}
		}()
		<-asking
		lock.Unlock()
		if got := <-answered; got.err != nil || got.scope == nil || !got.scope.Current() {
			t.Fatalf("a route was refused once the %s lock was let go: %v", name, got.err)
		}
	}
	core.generationRefused(scope.owner.identity.Generation)
	if ended, err := core.sshCommandScope(t.Context(), net.ownerMemberId); ended != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a route got the scope of a generation that ended, %v", err)
	}
}

// What core does a moment after each statement: it has read network's log to its newest one, and installed its access
// rules and compute policy, with every tier on.
func testFollowStatements(t *testing.T, core *Sidecar, network *testEnclaveNet) {
	t.Helper()
	follower := core.ConfigFollower()
	follower.Client().position.Set(network.n)
	if err := follower.aclEngine.Install(testConsentReplayAcl(t, network.log.State()), &AclLocalPolicy{Compute: &AclComputeBlock{}}); err != nil {
		t.Fatal(err)
	}
}

// A member's device whose SSH key stands and which holds its enclave studio's settings, with that enclave's host. Its
// dial reaches the host.
func newTestSshCommandCore(t *testing.T) (*Sidecar, *testSshDevices, *sshEnclaveInstance) {
	t.Helper()
	link, devices, _, host, _ := newTestHarnessContinueLink(t)
	core, team := link.owner, devices.net
	var registrations []*sidecarComputeRegistration
	for _, registration := range sidecarComputeRegistrations {
		if registration.name == sshKeysComponentName || registration.name == remoteHarnessComponentName {
			registrations = append(registrations, registration)
		}
	}
	components := newSidecarComputeComponents(core, registrations)
	components.entries = append(components.entries, core.compute.Load().(*sidecarComputeComponents).entries...)
	previous := core.compute.Swap(components)
	t.Cleanup(func() { core.compute.Store(previous) })
	client := core.ConfigFollower().Client()
	client.position, client.stopped, client.clock = NewMonitorValue(team.n), NewMonitorValue[*ConfigForkError](nil), core.clock
	// a device's key is made and read for its committed enrollment alone, which keeps its client's token
	identity := core.Identity()
	token := testSshTokenOf(team.networkId, identity.ClientId, core.clock.Now(), time.Hour)
	if err := persistSidecarByJwt(core.instance.secrets(team.networkId, sidecarCoreSecretsNamespace), token); err != nil {
		t.Fatal(err)
	}
	core.publishPausedEnrollment(identity.Generation)
	keys, err := core.SshDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := keys.signer()
	if err != nil {
		t.Fatal(err)
	}
	testFileSshKey(team, team.sponsorDevice, testConfigId("command key"), signer.public)
	testFollowStatements(t, core, team)
	devices.server.flow = func(context.Context, net.Conn) (Id, AclSubject, error) {
		return team.networkId, AclSidecarSubject(team.sponsorDevice.sidecarId), nil
	}
	remove, err := core.InstallSshRoster(func(context.Context, Id, Id) (net.Conn, error) {
		return nil, errors.New("no device is dialed")
	}, func(context.Context, Id, Id) (net.Conn, error) {
		_, conn, _ := devices.connect(t)
		return conn, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	return core, devices, host
}

// DUE-24. The route asks for the member's scope with that wait: a write of this device holds the scope for a moment, and
// the command goes on once it is let go.
func TestSshCommandRouteStandsPastABusyScope(t *testing.T) {
	core, devices, host := newTestSshCommandCore(t)
	scope, err := core.CaptureMemberTeamScope(t.Context(), devices.net.member)
	if err != nil {
		t.Fatal(err)
	}
	core.settings.Ssh.ScopeBusyTimeout = time.Hour
	type answer struct {
		route *sshCommandRoute
		err   error
	}
	answered := make(chan answer, 1)
	func() {
		scope.keychain.persistLock.Lock()
		// let go on a failure too, as the device's close takes it
		defer scope.keychain.persistLock.Unlock()
		go func() {
			route, err := core.sshCommandRouteNow(t.Context(), "studio", "agent")
			answered <- answer{route: route, err: err}
		}()
		awaitTestParked(t, "the route with the keychain held", "select", "sidecar.(*MemberTeamScope).waitForKeychainIdle", answered)
	}()
	if got := <-answered; got.err != nil || got.route.target.EnclaveId != host.id || got.route.target.writer != host.device {
		t.Fatalf("the route once the keychain was let go: %+v, %v", got.route, got.err)
	}
}

// DESIGN-COMPUTE 12.6. The person reads which proof their enclave failed: the evidence it did not give for the command's
// session, and the host key that is registered for it no longer.
func TestSshCommandRouteNamesTheFailedProof(t *testing.T) {
	core, devices, host := newTestSshCommandCore(t)
	route, err := core.sshCommandRouteNow(t.Context(), "studio", "agent")
	if err != nil {
		t.Fatal(err)
	}
	devices.server.quote = nil
	client := &sshCommandClient{
		op: sshOperation{user: "agent", operation: "exec"}, settings: core.settings.Ssh, current: func() bool { return true },
		origin: HarnessPersonOrigin(), onOutput: func(bool, []byte) error { return nil },
	}
	if err := route.invoke(t.Context(), client); !errors.Is(err, ErrSshCommandRefused) || !strings.HasSuffix(err.Error(), "enclave studio: it gave no valid evidence for this session") {
		t.Errorf("a command to an enclave without evidence: %v", err)
	}
	agents := devices.net.incarnation("attach agents")
	if agents.sidecarId != host.device {
		t.Fatalf("the enclave's device is %s, not %s", host.device, agents.sidecarId)
	}
	devices.net.mustPost(agents, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: devices.net.header(), KeyId: testConfigId("measured agents key").Bytes()})
	core.ConfigFollower().Client().position.Set(devices.net.n)
	route, err = core.sshCommandRouteNow(t.Context(), "studio", "agent")
	if route != nil || !errors.Is(err, ErrSshCommandRefused) || !strings.HasSuffix(err.Error(), "enclave studio: its host key is not the one registered for it") {
		t.Errorf("a route to an enclave whose host key was revoked: %v", err)
	}
}

// A person's link to a device of their own that the configuration on its way brings waits for that configuration: it was
// refused as one to a device nobody knows.
func TestSshDeviceHarnessWaitsForTheConfiguration(t *testing.T) {
	core, devices, _ := newTestSshCommandCore(t)
	team, client := devices.net, core.ConfigFollower().Client()
	scope, err := core.CaptureMemberTeamScope(t.Context(), team.member)
	if err != nil {
		t.Fatal(err)
	}
	core.settings.Ssh.ConfigWaitTimeout = time.Hour
	// another device since the scope was taken, so the target stands by the configuration that names its device alone
	team.admitDevice(team.sponsorDevice, team.device("watch", team.member), 0)
	client.position.Set(team.n)
	tablet, asleep := team.device("tablet", team.member), errors.New("the tablet sleeps")
	client.noteHint(team.n + 2)
	answered := make(chan error, 1)
	go func() {
		_, err := core.openSshDeviceHarness(t.Context(), RemoteHarnessTarget{
			Name: "device:" + tablet.sidecarId.String(), CallerId: team.sponsorDevice.sidecarId, NetworkId: team.networkId, MemberId: team.member,
			DeviceId: tablet.sidecarId, writer: tablet.sidecarId, scope: scope, scopeLock: new(sync.Mutex),
		}, Id{}, func(context.Context, Id, Id) (net.Conn, error) { return nil, asleep })
		answered <- err
	}()
	awaitTestParked(t, "a link to the device on its way", "select", "sidecar.sshFollowConfig", answered)
	team.admitDevice(team.sponsorDevice, tablet, 0)
	team.registerRemoteHarnessKey(tablet, "tablet key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	client.position.Set(team.n)
	if err := <-answered; !errors.Is(err, asleep) {
		t.Fatalf("the link once its device came: %v", err)
	}
}
