//go:build !ios_extension && !sidecar_http && !js

// The connection lifecycle on a Sidecar (oauth_lifecycle.go; CONN-M13-09): what it reads of a real verified state, the
// member's devices revoked since this device's admission and the member's removal; its place among the Sidecar's components;
// and what wakes it, the authority's revocations and installation and the Sidecar's state events, and nothing else.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Sidecar whose identity is device's in net, following net's log.
func newTestConnectionLifecycleSidecar(net *testConfigNet, device testConfigDevice) *Sidecar {
	running := testComputeSidecar()
	networkId := net.networkId
	running.networkId = &networkId
	running.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey()}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: networkId}}
	client.configLog.Store(net.log)
	running.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	return running
}

// The member's other untagged devices and their enclaves revoked since this device's admission, in log order, a compromise
// told from an ordinary revocation, an enclave's stop found compromised later at the later position; never another member's,
// a tagged agent's or an ephemeral worker's. The member's removal, by whoever, is the state's own.
func TestConnectionLifecycleReadsTheVerifiedState(t *testing.T) {
	net := newTestEnclaveNet(t)
	self := net.sponsorDevice
	host := &connectionLifecycleSidecarHost{sidecar: newTestConnectionLifecycleSidecar(net.testConfigNet, self)}
	standing, err := host.standing()
	if err != nil {
		t.Fatal(err)
	}
	row := net.log.State().SidecarRow(self.sidecarId)
	if standing.SidecarId != self.sidecarId || standing.AdmittedAt != row.GetAdmittedAt() || standing.AdmittedAt == 0 ||
		!standing.Consented || standing.Revoked || standing.MemberRemoved {
		t.Fatalf("standing: %+v", standing)
	}
	revoked := func(after uint64) []*connectionRevokedDevice {
		t.Helper()
		devices, err := host.revokedDevices(after)
		if err != nil {
			t.Fatal(err)
		}
		return devices
	}

	laptop := net.device("the member's laptop", net.member)
	net.admitDevice(self, laptop, 0)
	readOnly := net.device("the member's read_only device", net.member)
	net.admitDevice(self, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	worker := net.device("the member's worker", net.member)
	net.mustPost(self, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(worker, nil, true, net.timeMs+60*60*1000, 0))
	_, other := net.consentedMember("another member")
	server := testConfigId("the member's server tag")
	net.withTagOwner(server, net.member)
	tagged := net.incarnation("the member's tagged server")
	net.mustPost(self, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(tagged, []Id{server}, false, net.timeMs+60*60*1000, 0))
	enclave := net.incarnation("the member's enclave")
	net.mustPost(self, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(enclave, net.member, testConfigId("the enclave")))
	if devices := revoked(standing.AdmittedAt); len(devices) != 0 {
		t.Fatalf("revoked before any revocation: %+v", devices[0])
	}

	lost := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
	for _, revocation := range []struct {
		signer testConfigDevice
		device testConfigDevice
	}{{signer: other, device: other}, {signer: self, device: tagged}, {signer: self, device: worker}} {
		net.mustPost(revocation.signer, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(revocation.device, lost))
	}
	if devices := revoked(standing.AdmittedAt); len(devices) != 0 {
		t.Fatalf("another member's, a tagged agent's or a worker's revocation is listed: %+v", devices[0])
	}
	net.mustPost(self, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(enclave, lost))
	stopped := net.n
	net.mustPost(self, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(readOnly, lost))
	devices := revoked(standing.AdmittedAt)
	if len(devices) != 2 || devices[0].SidecarId != enclave.sidecarId || !devices[0].Enclave || devices[0].Compromise || devices[0].Position != stopped ||
		devices[1].SidecarId != readOnly.sidecarId || !devices[1].ReadOnly || devices[1].Enclave || devices[1].Compromise || devices[1].Position != net.n {
		t.Fatalf("after a stop and a read_only device's loss: %+v", devices)
	}
	through := net.n
	if devices := revoked(through); len(devices) != 0 {
		t.Fatalf("listed again: %+v", devices[0])
	}
	net.mustPost(self, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(laptop, net.log.State().SidecarRow(laptop.sidecarId).GetAdmittedAt()))
	devices = revoked(through)
	if len(devices) != 1 || devices[0].SidecarId != laptop.sidecarId || !devices[0].Compromise || devices[0].Enclave {
		t.Fatalf("after a compromise: %+v", devices)
	}
	// the stopped enclave found compromised: at the compromise's position
	through = net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(enclave, net.log.State().SidecarRow(enclave.sidecarId).GetAdmittedAt()))
	devices = revoked(through)
	if len(devices) != 1 || devices[0].SidecarId != enclave.sidecarId || !devices[0].Enclave || !devices[0].Compromise || devices[0].Position != net.n {
		t.Fatalf("a stopped enclave found compromised: %+v", devices)
	}

	// the member removed
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.member.Bytes()})
	standing, err = host.standing()
	if err != nil || !standing.MemberRemoved || !standing.Revoked || standing.Consented {
		t.Fatalf("the member removed: %+v %v", standing, err)
	}

	// a tagged sidecar, and one no state admits, stand for no member's connections
	if _, err := (&connectionLifecycleSidecarHost{sidecar: newTestConnectionLifecycleSidecar(net.testConfigNet, tagged)}).standing(); err == nil {
		t.Fatal("a tagged sidecar stands as a member's device")
	}
	if _, err := (&connectionLifecycleSidecarHost{sidecar: testComputeSidecar()}).standing(); !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("a sidecar with no identity: %v", err)
	}
}

// Whether lifecycle holds a wake, taken.
func testConnectionLifecycleWoken(lifecycle *connectionLifecycle) bool {
	select {
	case <-lifecycle.wakes:
		return true
	default:
		return false
	}
}

// A Sidecar builds its lifecycle among its components and answers its acts through it. An authority's installation wakes it,
// and each entry that revokes a device, and no other: a member's removal and a repo's deletion ask nothing of it (QD-1629);
// so does each of the Sidecar's state events, and no other event.
func TestConnectionLifecycleOfASidecar(t *testing.T) {
	running := testComputeSidecar()
	if _, err := running.ConnectionDisconnect(); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Errorf("a disconnect before the components: %v", err)
	}
	// its loop's lifetime is the Sidecar's, over before it starts, so no wake is taken but by this test
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	running.ctx = ended
	running.compute.Store(newSidecarComputeComponents(running, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectionLifecycleComponentName, newSidecarConnectionLifecycle, (*connectionLifecycle).close),
	}))
	lifecycle, err := running.connectionLifecycle()
	if err != nil {
		t.Fatal(err)
	}
	<-lifecycle.done
	disconnect, disconnectErr := running.ConnectionDisconnect()
	replace, replaceErr := running.ConnectionReplace()
	leave, leaveErr := running.ConnectionLeave()
	if disconnectErr != nil || replaceErr != nil || leaveErr != nil || disconnect != lifecycle.disconnect || replace != lifecycle.replace || leave != lifecycle.leave {
		t.Fatalf("the acts: %v %v %v", disconnectErr, replaceErr, leaveErr)
	}

	authority := newTestActAuthority()
	remove := running.InstallAuthority(authority)
	if !testConnectionLifecycleWoken(lifecycle) {
		t.Fatal("an authority's installation woke nothing")
	}
	entry := func(signedType bridge.SignedType, body proto.Message) *SidecarAuthorityEntry {
		t.Helper()
		content, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return &SidecarAuthorityEntry{Pin: authority.Pin(), TimeMs: 1, Applied: true, Effects: []*SidecarAuthorityEffect{{Type: signedType, Body: content}}}
	}
	id := NewId()
	for _, c := range []struct {
		name  string
		entry *SidecarAuthorityEntry
		wakes bool
	}{
		{name: "a revocation", entry: entry(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{SidecarId: id.Bytes()}), wakes: true},
		{name: "a member's removal", entry: entry(bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{MemberId: id.Bytes()})},
		{name: "a repo's deletion", entry: entry(bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: id.Bytes()})},
		{name: "an owner's confirmation", entry: entry(bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: id.Bytes()})},
		{name: "a tick", entry: &SidecarAuthorityEntry{Pin: authority.Pin(), TimeMs: 1}},
	} {
		for _, listener := range sidecarEntryListeners {
			listener(running, c.entry)
		}
		if woken := testConnectionLifecycleWoken(lifecycle); woken != c.wakes {
			t.Errorf("%s: woken %v", c.name, woken)
		}
	}
	remove()
	testConnectionLifecycleWoken(lifecycle)

	running.emitEvent(SidecarEvent{Kind: SidecarEventState, State: SidecarStateUnenrolled, Reason: SidecarReasonRefused})
	if !testConnectionLifecycleWoken(lifecycle) {
		t.Fatal("a state event woke nothing")
	}
	running.emitEvent(SidecarEvent{Kind: SidecarEventCalendarLinkReplace})
	if testConnectionLifecycleWoken(lifecycle) {
		t.Fatal("another event woke the lifecycle")
	}
	running.closeComputeComponents()
	running.emitEvent(SidecarEvent{Kind: SidecarEventState, State: SidecarStateOffline})
	if testConnectionLifecycleWoken(lifecycle) {
		t.Fatal("a closed lifecycle hears the Sidecar's events")
	}
}

// A lifecycle's host whose device stands, its log's revocations read as fails says.
type testConnectionListingHost struct {
	// each reading of the revocations, answered with the next of fails, then with none
	read  chan struct{}
	fails []error
}

// See connectionLifecycleHost.
func (self *testConnectionListingHost) standing() (*connectionStanding, error) {
	return &connectionStanding{SidecarId: testConfigId("the listing device"), Consented: true}, nil
}

// See connectionLifecycleHost.
func (self *testConnectionListingHost) revokedDevices(after uint64) ([]*connectionRevokedDevice, error) {
	var err error
	if 0 < len(self.fails) {
		err, self.fails = self.fails[0], self.fails[1:]
	}
	self.read <- struct{}{}
	return nil, err
}

// What a stolen device could read is offered to the person though evs was out of reach at the revocation: the listing goes
// again by itself, later and later, a wake brings it forward, and one that passed waits for the next revocation.
func TestLostDevicesListingGoesAgain(t *testing.T) {
	settings := DefaultOauthSettings()
	clock := newHarnessTestClock()
	away := errors.New("evs is away")
	host := &testConnectionListingHost{read: make(chan struct{}, 8), fails: []error{away, away, away, nil}}
	lifecycle, err := newConnectionLifecycle(&connectionLifecycleArgs{
		Client:   func() (*ConnectionClient, error) { return nil, away },
		Links:    func() (ConnectionCalendarLinks, error) { return nil, away },
		Host:     host,
		Notes:    func() (SidecarStore, error) { return nil, away },
		Settings: settings,
		Clock:    clock,
		Ctx:      t.Context(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lifecycle.close()
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	listed := func() {
		t.Helper()
		select {
		case <-host.read:
		case <-ctx.Done():
			t.Fatal("the listing did not go")
		}
	}
	waits := func() {
		t.Helper()
		if err := clock.AwaitTimers(ctx, 1); err != nil {
			t.Fatal("a listing that failed waits for no other try")
		}
	}
	lifecycle.wake()
	listed()
	waits()
	clock.Advance(settings.ReplaceListRetryWait)
	listed()
	waits()
	// the second wait is twice the first
	clock.Advance(2*settings.ReplaceListRetryWait - time.Nanosecond)
	if clock.TimerCount() != 1 || len(host.read) != 0 {
		t.Fatal("the second try came early")
	}
	lifecycle.wake()
	listed()
	waits()
	clock.Advance(settings.ReplaceListRetryMaxWait)
	listed()
	lifecycle.wake()
	listed()
	if clock.TimerCount() != 0 {
		t.Fatal("a listing that passed waits for another try")
	}
}
