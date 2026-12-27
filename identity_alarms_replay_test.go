// §5.6's alarm row for what a device applied unheard: a config client keeps an entry before it tells it and tells it once
// (QD-669), so the entries read before the authority stands, those applied while the keychain was locked, those a base
// folded and those of a log the device joined are told by the log itself, each alarm once.
package sidecar

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many alarms of each kind a recovery raises were told.
type testRecoveryAlarms struct {
	window    int
	unseen    int
	admission int
}

func (self *alarmTestEvents) recovery() testRecoveryAlarms {
	return testRecoveryAlarms{
		window:    len(self.of(SidecarEventRecoveryWindow)),
		unseen:    len(self.of(SidecarEventRecoveryUnseen)),
		admission: len(self.of(SidecarEventAdmissionAlarm)),
	}
}

// Every start: the client reads the log on before the follower installs the authority. The person hears of the recovery
// somebody began while the device was off, in time to veto it, and of one that took effect by its end alone, from the
// entry a revocation starts at. A later start tells neither again.
func TestARecoveryReadBeforeTheAuthorityStandsAlarms(t *testing.T) {
	for _, tookEffect := range []bool{false, true} {
		world := newTestConfigVetoWorld(t)
		device := newTestVetoPhone(t, world, 0, 0)
		a := uint64(0)
		if tookEffect {
			a = world.takesEffect()
		}
		testConfigRollbackFollow(t, device.client, nil)
		if state := device.client.State(); state == nil || state.n != world.net.n {
			t.Fatal("the client has not read the log")
		}
		device.sidecar.InstallAuthority(device.client.Authority())()
		t.Cleanup(device.sidecar.InstallAuthority(device.client.Authority()))

		want := testRecoveryAlarms{window: 1}
		if tookEffect {
			want = testRecoveryAlarms{unseen: 1, admission: 1}
		}
		if told := device.events.recovery(); told != want {
			t.Errorf("took effect %t: told %+v, want %+v", tookEffect, told, want)
		}
		if tookEffect {
			offer := device.item(SidecarApprovalRecoveryUnseen)
			if offer.Position != a || !slices.Contains(offer.Decisions, SidecarDecisionRevoke) {
				t.Errorf("the person is offered %+v, of the recovery at %d", offer, a)
			}
			if items := testPendingOfKind(t, device.sidecar, SidecarApprovalRecoveryWindow); len(items) != 0 {
				t.Errorf("a window that is over is asked about: %+v", items)
			}
		} else if item := device.item(SidecarApprovalRecoveryWindow); !slices.Contains(item.Decisions, SidecarDecisionDeny) {
			t.Errorf("the person can't veto: %+v", item)
		}
	}
}

// A keychain that is locked takes no record, and the entry never comes again: the alarm waits for the keychain to open,
// or for the next entry where that comes first, and is told once.
func TestAnAlarmWaitsForALockedKeychain(t *testing.T) {
	for _, byEntry := range []bool{false, true} {
		world := newTestConfigVetoWorld(t)
		world.projection.endBefore(world.net.n)
		device := newTestVetoPhone(t, world, 0, 0)
		testConfigRollbackFollow(t, device.client, nil)
		t.Cleanup(device.sidecar.InstallAuthority(device.client.Authority()))

		device.instance.Lock()
		world.projection.endBefore(0)
		testConfigRollbackFollow(t, device.client, nil)
		if state := device.client.State(); state.n != world.net.n {
			t.Fatalf("the client stands at %d of %d", state.n, world.net.n)
		}
		if err := device.instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		if byEntry {
			world.net.admitMember(world.net.owner, testConfigId("another member"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
			world.publish()
			testConfigRollbackFollow(t, device.client, nil)
		}
		for range 2 {
			device.sidecar.raiseMissedAlarms()
		}
		if told := device.events.recovery(); told != (testRecoveryAlarms{window: 1}) {
			t.Errorf("by an entry %t: told %+v", byEntry, told)
		}
		device.item(SidecarApprovalRecoveryWindow)
	}
}

// A device that was off past api's retention point starts at a base: its rows alone say who was let in below it, and that
// the recovery it knew of took effect, whose offer still names the entry it took effect at.
func TestARecoveryThatABaseFoldedAlarms(t *testing.T) {
	for _, listening := range []bool{false, true} {
		world := newTestConfigVetoWorld(t)
		device := newTestVetoDevice(t, world, 0, 0)
		if told := device.events.recovery(); told != (testRecoveryAlarms{window: 1}) {
			t.Fatalf("at the proposal: %+v", told)
		}
		if !listening {
			device.sidecar.InstallAuthority(nil)
		}
		// the client's follower reads the log at a time of its own, so the device is off until api keeps the base alone
		world.projection.endBefore(world.net.n + 1)
		a := world.takesEffect()
		world.net.fold(world.net.owner, a, 2)
		world.publish()
		world.projection.retainFrom(world.net.n)
		testConfigRollbackFollow(t, device.client, nil)
		if state := device.client.State(); state.n != world.net.n || state.OldestRetained().n != state.n {
			t.Fatalf("the client starts at %d of %d", state.OldestRetained().n, world.net.n)
		}
		t.Cleanup(device.sidecar.InstallAuthority(device.client.Authority()))
		if told := device.events.recovery(); told != (testRecoveryAlarms{window: 1, unseen: 1, admission: 1}) {
			t.Errorf("listening %t: told %+v", listening, told)
		}
		if offer := device.item(SidecarApprovalRecoveryUnseen); offer.Position != a || *offer.SidecarId != world.thief.sidecarId {
			t.Errorf("listening %t: the person is offered %+v, of the recovery at %d", listening, offer, a)
		}
		if items := testPendingOfKind(t, device.sidecar, SidecarApprovalRecoveryWindow); len(items) != 0 {
			t.Errorf("listening %t: the window is asked about still", listening)
		}
	}
}

// The log tells an entry again as the callback told it.
func TestTheLogTellsItsEntriesAgainAsTheyWereTold(t *testing.T) {
	world := newTestConfigVetoWorld(t)
	world.projection.endBefore(world.net.n)
	client := world.phoneClient(true)
	testConfigRollbackFollow(t, client, nil)
	from := client.State().n
	world.projection.endBefore(0)
	testConfigRollbackFollow(t, client, nil)
	a := world.takesEffect()
	world.revoke(testConfigCompromise, a)
	testConfigRollbackFollow(t, client, nil)

	again := []*SidecarAuthorityEntry{}
	standing := client.Authority().ReplayEntries(from, func(entry *SidecarAuthorityEntry) { again = append(again, entry) })
	world.stateLock.Lock()
	told := slices.DeleteFunc(slices.Clone(world.entries), func(entry *SidecarAuthorityEntry) bool { return entry.Pin.GetVersion() <= from })
	world.stateLock.Unlock()
	if len(told) == 0 || uint64(len(told)) != world.net.n-from || len(again) != len(told) {
		t.Fatalf("%d entries told and %d again, of %d", len(told), len(again), world.net.n-from)
	}
	for i := range told {
		first, second := *told[i], *again[i]
		if !proto.Equal(first.Pin, second.Pin) || !proto.Equal(first.Signed, second.Signed) {
			t.Errorf("entry %d is told again as %v %v", first.Pin.GetVersion(), second.Pin, second.Signed)
		}
		first.Pin, second.Pin, first.Signed, second.Signed = nil, nil, nil, nil
		if !reflect.DeepEqual(first, second) {
			t.Errorf("entry %d: told %+v and again %+v", told[i].Pin.GetVersion(), first, second)
		}
	}
	if standing == nil || standing.Pin.GetVersion() != world.net.n || len(standing.Windows) != 0 || len(standing.AdminMemberIds) != 1 {
		t.Errorf("what stands: %+v", standing)
	}
}

// An act authority whose log tells its entries again.
type testReplayAuthority struct {
	*testActAuthority
	genesis []byte
	entries []*SidecarAuthorityEntry
	windows []SidecarRecoveryWindow
}

func (self *testReplayAuthority) LogGenesis() []byte {
	return self.genesis
}

func (self *testReplayAuthority) ReplayEntries(n uint64, callback SidecarAuthorityEntryFunction) *SidecarAuthorityEntry {
	for _, entry := range self.entries {
		if n < entry.Pin.GetVersion() {
			callback(entry)
		}
	}
	return &SidecarAuthorityEntry{Pin: self.Pin(), Applied: true, Windows: slices.Clone(self.windows)}
}

// Sequences an entry and tells the callbacks of it, as a client's follow does.
func (self *testReplayAuthority) follow(entry *SidecarAuthorityEntry) {
	self.entries = append(self.entries, entry)
	self.apply(entry)
}

// The entry at n that admits a new device under memberId, which an admin's device signed.
func testReplayAdmission(t *testing.T, n uint64, memberId Id) (*SidecarAuthorityEntry, Id) {
	admitted := NewId()
	chain := sha256.Sum256(admitted.Bytes())
	return &SidecarAuthorityEntry{Pin: &bridge.AuthPin{Version: n, Chain: chain[:]}, Applied: true,
		Effects: []*SidecarAuthorityEffect{alarmTestAdmit(t, admitted, memberId, alarmTestSigner(NewId()))}}, admitted
}

// A device that joins another store goes on in that store's log, whose positions start anew: it hears what that log let
// in under its person after its own admission, though its record names a later position of the log it left, and asks
// nothing more about a window there.
func TestAlarmsGoOnInTheLogADeviceJoins(t *testing.T) {
	world := newAlarmTestWorld(t)
	left := &testReplayAuthority{testActAuthority: world.authority, genesis: []byte("the log it leaves")}
	t.Cleanup(world.sidecar.InstallAuthority(left))
	proposalId := sha256.Sum256([]byte("a proposal in the log it leaves"))
	world.n += 1
	entry, _ := testReplayAdmission(t, world.n, NewId())
	entry.Windows = []SidecarRecoveryWindow{{ProposalId: proposalId[:], State: SidecarRecoveryWindowPending, Start: world.n, MemberId: world.memberId}}
	left.windows = entry.Windows
	left.follow(entry)
	if items := testPendingOfKind(t, world.sidecar, SidecarApprovalRecoveryWindow); len(items) != 1 {
		t.Fatalf("%d windows asked about", len(items))
	}

	joined := &testReplayAuthority{testActAuthority: newTestActAuthority(), genesis: []byte("the log it joins")}
	ownId := world.sidecar.currentIdentity().SidecarId
	joined.sidecars[ownId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: ownId.Bytes(), MemberId: world.memberId.Bytes(), AdmittedAt: 3}, MemberId: world.memberId}
	before, _ := testReplayAdmission(t, 2, world.memberId)
	after, afterId := testReplayAdmission(t, 5, world.memberId)
	joined.entries, joined.pin = []*SidecarAuthorityEntry{before, after}, after.Pin
	t.Cleanup(world.sidecar.InstallAuthority(joined))
	alarms := world.events.of(SidecarEventAdmissionAlarm)
	if len(alarms) != 1 || *alarms[0].SidecarId != afterId {
		t.Fatalf("told of %+v, want of %s alone", alarms, afterId)
	}
	if items := testPendingOfKind(t, world.sidecar, SidecarApprovalRecoveryWindow); len(items) != 0 {
		t.Errorf("a window of the log it left is asked about: %+v", items)
	}
	next, _ := testReplayAdmission(t, 6, world.memberId)
	joined.follow(next)
	if alarms := world.events.of(SidecarEventAdmissionAlarm); len(alarms) != 2 {
		t.Errorf("%d alarms after the joined log's next entry", len(alarms))
	}
}

// Core secrets whose writes of the alarm record fail, as a full disk's do.
type testAlarmSecrets struct {
	SidecarSecrets
	fail bool
}

func (self *testAlarmSecrets) Put(name string, value []byte) error {
	if self.fail && name == sidecarAlarmRecordName {
		return errors.New("the test's disk is full")
	}
	return self.SidecarSecrets.Put(name, value)
}

// A record that goes on failing keeps nobody from hearing an alarm, tells it once, and opens its item when it is kept.
func TestAnAlarmTheRecordRefusedIsToldOnce(t *testing.T) {
	world := newAlarmTestWorld(t)
	log := &testReplayAuthority{testActAuthority: world.authority, genesis: []byte("one log")}
	t.Cleanup(world.sidecar.InstallAuthority(log))
	secrets := &testAlarmSecrets{SidecarSecrets: world.sidecar.currentCoreSecrets(), fail: true}
	world.sidecar.stateLock.Lock()
	world.sidecar.coreSecrets = secrets
	world.sidecar.stateLock.Unlock()

	admittedIds := []Id{}
	for range 3 {
		world.n += 1
		entry, admittedId := testReplayAdmission(t, world.n, world.memberId)
		admittedIds = append(admittedIds, admittedId)
		log.follow(entry)
	}
	told := func() []Id {
		sidecarIds := []Id{}
		for _, event := range world.events.of(SidecarEventAdmissionAlarm) {
			sidecarIds = append(sidecarIds, *event.SidecarId)
		}
		return sidecarIds
	}
	if sidecarIds := told(); !slices.Equal(sidecarIds, admittedIds) {
		t.Fatalf("while the record fails: told of %v, want %v", sidecarIds, admittedIds)
	}
	if items := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm); len(items) != 0 {
		t.Fatalf("%d items of a record that was not kept", len(items))
	}
	secrets.fail = false
	world.sidecar.raiseMissedAlarms()
	if sidecarIds := told(); !slices.Equal(sidecarIds, admittedIds) {
		t.Errorf("once the record is kept: told of %v", sidecarIds)
	}
	if items := testPendingOfKind(t, world.sidecar, SidecarApprovalAdmissionAlarm); len(items) != 3 {
		t.Errorf("%d items once the record is kept", len(items))
	}
}

// An act of this device's person that waits for others is listed though its entry came before anyone listened.
func TestAnUnheardProposalOfOnesOwnIsListed(t *testing.T) {
	world, _, carried := newOwnProposalWorld(t)
	log := &testReplayAuthority{testActAuthority: world.authority.testActAuthority, genesis: []byte("one log")}
	t.Cleanup(world.sidecar.InstallAuthority(log))
	// the device ended before it kept what its post answered
	record, err := world.sidecar.loadAlarmRecord()
	if err != nil {
		t.Fatal(err)
	}
	record.Items = nil
	if err := world.sidecar.persistAlarmRecord(record); err != nil {
		t.Fatal(err)
	}
	world.sidecar.InstallAuthority(nil)
	world.n += 1
	chain := sha256.Sum256([]byte("the proposal's entry"))
	entry := &SidecarAuthorityEntry{Pin: &bridge.AuthPin{Version: world.n, Chain: chain[:]}, TimeMs: world.clock.Now().UnixMilli(), Applied: true}
	carried(entry)
	log.follow(entry)
	t.Cleanup(world.sidecar.InstallAuthority(log))
	if _, standing := ownProposalStanding(t, world.sidecar); standing.Outcome != SidecarProposalWaiting {
		t.Errorf("listed as %+v", standing)
	}
}
