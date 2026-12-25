// §7.9's precedence row at the device whose person vetoed: it holds to the veto it signed though nobody files it, says
// so, and goes on once the recovered device is revoked, from here or elsewhere. A veto that came too late by the window
// stops nothing.
package sidecar

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api as the test net's sequencer: a statement it withholds is answered by nothing and never sequenced.
type testVetoApi struct {
	world    *testConfigVetoWorld
	withheld bool
}

// Sequences the statement posted, refuses it as the log does, or loses it while withheld.
func (self *testVetoApi) RoundTrip(request *http.Request) (*http.Response, error) {
	respond := func(status int, value any) *http.Response {
		encoded, _ := json.Marshal(value)
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}
	}
	if request.Body == nil {
		return respond(http.StatusNotFound, nil), nil
	}
	body, err := io.ReadAll(request.Body)
	request.Body.Close()
	if err != nil {
		return nil, err
	}
	wire := &sidecarConfigDeltaWire{}
	if err := json.Unmarshal(body, wire); err != nil {
		return nil, err
	}
	if self.withheld {
		return nil, errors.New("the answer was lost")
	}
	net := self.world.net
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, wire.Signed)); !verdict.Accepted() {
		return respond(http.StatusForbidden, map[string]any{"error": verdict.Refusal.Error(), "code": "config_refused"}), nil
	}
	self.world.publish()
	return respond(http.StatusOK, &sidecarConfigPinReply{N: net.n, Chain: bytes.Clone(net.chain[:])}), nil
}

// The phone of a testConfigVetoWorld as a whole Sidecar over its client, its person told of the recovery at applied
// after it was signed, by the phone's clock, which runs ahead of the log's by skew then.
type testVetoDevice struct {
	*testConfigVetoWorld
	sidecar *Sidecar
	// what holds the sidecar's secrets
	instance *SidecarInstance
	client   *ConfigClient
	clock    *identityTestClock
	api      *testVetoApi
	events   *alarmTestEvents
}

// The phone of the world's owner, caught up with the log, its clock applied past the log's time and skew ahead of
// that.
func newTestVetoDevice(t *testing.T, world *testConfigVetoWorld, applied time.Duration, skew time.Duration) *testVetoDevice {
	t.Helper()
	// it stands before the proposal, and hears of it as an entry
	world.projection.endBefore(world.net.n)
	device := newTestVetoPhone(t, world, applied, skew)
	testConfigRollbackFollow(t, device.client, nil)
	t.Cleanup(device.sidecar.InstallAuthority(&ConfigAuthority{client: device.client}))
	world.projection.endBefore(0)
	testConfigRollbackFollow(t, device.client, nil)
	return device
}

// The phone with its client, whose authority nobody has installed yet.
func newTestVetoPhone(t *testing.T, world *testConfigVetoWorld, applied time.Duration, skew time.Duration) *testVetoDevice {
	t.Helper()
	keys, err := newSidecarIdentityKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys.identitySeed = world.phone.key.Seed()
	fields := testBindingFields()
	fields.NetworkId, fields.SidecarId = world.net.networkId, world.phone.sidecarId
	binding, err := NewSidecarIdentityBinding(fields, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	instance, secrets := newIdentityTestSecrets(t, fields.NetworkId)
	if _, err := persistSidecarIdentity(secrets, keys, binding); err != nil {
		t.Fatal(err)
	}
	device := &testVetoDevice{testConfigVetoWorld: world, sidecar: newSidecarBase(nil, cheapKeychainSettings()), instance: instance, events: &alarmTestEvents{}}
	if !device.sidecar.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("no move to unenrolled")
	}
	if err := device.sidecar.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	if !device.sidecar.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: 1}) {
		t.Fatal("no move to offline")
	}
	device.clock = &identityTestClock{current: time.UnixMilli(world.net.timeMs).Add(applied + skew)}
	device.sidecar.clock = device.clock
	device.api = &testVetoApi{world: world}
	api, err := newSidecarApi(device.sidecar.settings, device.api, device.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-veto-tests")
	device.sidecar.sidecarApi = api
	t.Cleanup(device.sidecar.AddEventCallback(device.events.add))
	device.client = world.clientWith(nil, func(args *ConfigClientArgs) {
		args.RecoveryAlarm = device.sidecar.raiseRecoveryAlarm
		args.RefusalEnded = device.sidecar.closeRecoveryAlarms
		args.OwnVetoes = &sidecarVetoRecord{sidecar: device.sidecar, genesisChain: args.GenesisChain}
	})
	return device
}

// The one open item of kind.
func (self *testVetoDevice) item(kind string) *SidecarApprovalItem {
	self.t.Helper()
	items := testPendingOfKind(self.t, self.sidecar, kind)
	if len(items) != 1 {
		self.t.Fatalf("%d items of %s", len(items), kind)
	}
	return items[0]
}

// The person answers it, with the presence check where the log asks one.
func (self *testVetoDevice) decide(item *SidecarApprovalItem, decision string) error {
	return self.sidecar.DecideApproval(self.t.Context(), item.ApprovalId, decision, SidecarActConfirmed, nil)
}

// A device whose person vetoed refuses the recovery though api kept the veto to itself, whatever its clock says and
// however late it heard of the recovery, unless it had the whole window by its own clock. Then it goes along, and offers
// to revoke the recovered device.
func TestADeviceHoldsToTheVetoItSigned(t *testing.T) {
	window := DefaultConfigRecoverySettings().Window
	for _, row := range []struct {
		name string
		// how long after its signature the phone applied the recovery, how far its clock ran ahead then, how much of the
		// window passed until the person answered, and what their clock was put right by meanwhile
		applied   time.Duration
		skew      time.Duration
		answered  time.Duration
		corrected time.Duration
		late      bool
	}{
		{name: "at once", answered: time.Hour},
		{name: "after a whole window", answered: window, late: true},
		{name: "heard of late", applied: window - time.Hour, answered: 2 * time.Hour},
		{name: "a clock ahead", skew: 100 * time.Hour, answered: time.Hour},
		{name: "a clock behind", skew: -100 * time.Hour, answered: window},
		{name: "a clock put right", skew: -window, answered: time.Hour, corrected: window},
	} {
		world := newTestConfigVetoWorld(t)
		device := newTestVetoDevice(t, world, row.applied, row.skew)
		item := device.item(SidecarApprovalRecoveryWindow)
		device.clock.advance(row.answered + row.corrected)
		device.api.withheld = true
		if err := device.decide(item, SidecarDecisionDeny); !errors.Is(err, ErrSidecarActPending) {
			t.Fatalf("%s: a veto api keeps to itself: %v", row.name, err)
		}
		if vetoes := device.client.Vetoes(); (len(vetoes) == 0) != row.late {
			t.Errorf("%s: %d vetoes for the peers", row.name, len(vetoes))
		}
		before := world.net.n
		a := world.takesEffect()
		if row.late {
			testConfigRollbackFollow(t, device.client, nil)
			if device.client.Fork() != nil || device.client.Pin().GetVersion() != a {
				t.Fatalf("%s: at %d of %d, fork %v", row.name, device.client.Pin().GetVersion(), a, device.client.Fork())
			}
		} else {
			world.refuses(device.client, before)
			// a second follow tells nobody again
			world.refuses(device.client, before)
		}
		if unseen := device.events.of(SidecarEventRecoveryUnseen); len(unseen) != 1 || *unseen[0].SidecarId != world.thief.sidecarId {
			t.Errorf("%s: %d recovery_unseen", row.name, len(unseen))
		}
		if items := testPendingOfKind(t, device.sidecar, SidecarApprovalRecoveryWindow); len(items) != 0 {
			t.Errorf("%s: the window is asked about still", row.name)
		}
		offer := device.item(SidecarApprovalRecoveryUnseen)
		if offer.Refused == row.late || offer.Position != a || !slices.Contains(offer.Decisions, SidecarDecisionRevoke) {
			t.Fatalf("%s: the person is offered %+v", row.name, offer)
		}

		// the way on is theirs, from this device: its revocation from a on is the reversal
		device.api.withheld = false
		// a statement's deadline goes by the sequencer's clock, which this api tells nobody
		device.clock.advance(time.UnixMilli(world.net.timeMs).Sub(device.clock.Now()))
		if err := device.decide(offer, SidecarDecisionRevoke); err != nil {
			t.Fatalf("%s: the revocation: %v", row.name, err)
		}
		world.goesOn(device.client)
		if row := device.client.State().SidecarRow(world.thief.sidecarId); !configRowCompromisedSince(row, a) {
			t.Errorf("the recovered device is not revoked from %d on: %v", a, row)
		}
		if items := testPendingOfKind(t, device.sidecar, SidecarApprovalRecoveryUnseen); len(items) != 0 {
			t.Errorf("%s: the offer is open still", row.name)
		}
		// a device that applied the recovery was asked about it as of any device none of its own let in; one that refused it
		// is asked nothing of a device its person has just revoked
		asked, alarmed := testPendingOfKind(t, device.sidecar, SidecarApprovalAdmissionAlarm), device.events.of(SidecarEventAdmissionAlarm)
		if want := map[bool]int{true: 1}[row.late]; len(asked) != want || len(alarmed) != want {
			t.Errorf("%s: asked %d times and alarmed %d times about the recovered device's admission", row.name, len(asked), len(alarmed))
		}
	}
}

// Another device of the person's ends it too: the phone goes on by itself and closes its offer. And a veto that lands is
// held only until the log took it.
func TestADeviceGoesOnOnceAnotherReversedTheRecovery(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	device := newTestVetoDevice(t, world, 0, 0)
	device.api.withheld = true
	if err := device.decide(device.item(SidecarApprovalRecoveryWindow), SidecarDecisionDeny); !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	before := world.net.n
	a := world.takesEffect()
	world.refuses(device.client, before)
	device.item(SidecarApprovalRecoveryUnseen)
	world.revoke(testConfigCompromise, a)
	world.goesOn(device.client)
	if items := testPendingOfKind(t, device.sidecar, SidecarApprovalRecoveryUnseen); len(items) != 0 {
		t.Error("the offer is open still")
	}

	world = newTestConfigVetoWorld(t)
	device = newTestVetoDevice(t, world, 0, 0)
	if err := device.decide(device.item(SidecarApprovalRecoveryWindow), SidecarDecisionDeny); err != nil {
		t.Fatal(err)
	}
	if !world.store.has(configVetoFileName) {
		t.Error("a veto the log has not shown yet is not kept")
	}
	testConfigRollbackFollow(t, device.client, nil)
	if len(device.client.Vetoes()) != 0 || world.store.has(configVetoFileName) || device.client.Fork() != nil {
		t.Errorf("a veto in the log is held still: %d, fork %v", len(device.client.Vetoes()), device.client.Fork())
	}
}

// An admin's device that vetoed another member's recovery refuses it alike, and its person may revoke the recovered
// device from there, though it is no device of theirs (§7.9's time row).
func TestAnAdminsDeviceRevokesAnotherMembersRecoveredDevice(t *testing.T) {
	world := &testConfigVetoWorld{testConfigClientWorld: newTestConfigClientWorld(t)}
	net := world.net
	memberId := testConfigId("admin")
	net.admitMember(net.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	laptop := net.device("admin laptop", memberId)
	net.admitDevice(net.owner, laptop, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	world.key = testConfigRecovery(memberId, "admin")
	net.mustPost(laptop, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(world.key))
	world.phone = net.device("owner phone", net.ownerMemberId)
	net.admitDevice(net.owner, world.phone, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()},
		Admins: [][]byte{memberId.Bytes()}, Threshold: 1})
	world.thief = net.device("recovered device", memberId)
	proposed := net.postByRecovery(world.key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL,
		net.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(world.thief, nil, false, 0, 0)))
	if !proposed.Accepted() {
		t.Fatal(proposed.Refusal)
	}
	world.proposal = bytes.Clone(proposed.StatementId[:])
	world.publish()

	device := newTestVetoDevice(t, world, 0, 0)
	device.api.withheld = true
	if err := device.decide(device.item(SidecarApprovalRecoveryWindow), SidecarDecisionDeny); !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	before := world.net.n
	world.takesEffect()
	// nobody revokes another's device but where the alarm offers it
	if _, err := device.sidecar.PreviewDeviceRevoke(t.Context(), world.thief.sidecarId, DeviceRevokeLost, time.Time{}, 0); err == nil {
		t.Error("another member's device is revoked as one's own")
	}
	world.refuses(device.client, before)
	device.api.withheld = false
	if err := device.decide(device.item(SidecarApprovalRecoveryUnseen), SidecarDecisionRevoke); err != nil {
		t.Fatal(err)
	}
	world.goesOn(device.client)
}
