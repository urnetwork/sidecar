package sidecar

// What a device missed of the log while it was off (config_client_replay.go), on a real log: each alarm of §5.6 told
// once the device stands again, by the entries its follower read before the alarms listened, or past api's retention
// point, where the log starts again at a base and no entry comes but the landing (tellLanded).

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A member's laptop over the test network's log, whose follower a test ends and starts again, the member's first device
// having admitted it. The network's owner is another person.
type missedAlarmWorld struct {
	*testConfigClientWorld
	laptop   *Sidecar
	events   *alarmTestEvents
	clock    *identityTestClock
	memberId Id
	first    testConfigDevice

	client *ConfigClient
	remove func()
}

func newMissedAlarmWorld(t *testing.T) *missedAlarmWorld {
	t.Helper()
	config := newTestConfigClientWorld(t)
	net := config.net
	world := &missedAlarmWorld{testConfigClientWorld: config, events: &alarmTestEvents{}, clock: &identityTestClock{current: time.UnixMilli(net.timeMs).UTC()}}
	world.memberId, world.first = net.consentedMember("m")
	device := net.device("m laptop", world.memberId)
	world.laptop = newTestCleanupSidecar(t, net.networkId, device.sidecarId)
	world.laptop.clock = world.clock
	admit := net.admission(device, nil, false, 0, 0)
	admit.IdentityPublicKey = bytes.Clone(world.laptop.currentIdentity().IdentityPublicKey)
	net.mustPost(world.first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	t.Cleanup(world.laptop.AddEventCallback(world.events.add))
	return world
}

// Starts the laptop: its follower reads the log to its end, and only then its authority is installed.
func (self *missedAlarmWorld) start() {
	self.t.Helper()
	self.publish()
	self.client = self.testConfigClientWorld.client(nil)
	self.caughtUp(self.client)
	self.remove = self.laptop.InstallAuthority(self.client.Authority())
	self.t.Cleanup(self.remove)
}

// Ends the laptop's follower, as its process does.
func (self *missedAlarmWorld) end() {
	self.remove()
	self.client.Close()
}

// The running laptop reads the log to its end.
func (self *missedAlarmWorld) follow() {
	self.t.Helper()
	self.publish()
	self.client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: self.net.n})
	self.caughtUp(self.client)
}

// api keeps the log from the newest base's retention point alone, which is past where the laptop stood.
func (self *missedAlarmWorld) retain() {
	self.t.Helper()
	point := self.net.log.State().RetentionPoint()
	if point <= self.client.Pin().GetVersion()+1 {
		self.t.Fatalf("the log is kept from %d and the laptop stands at %d", point, self.client.Pin().GetVersion())
	}
	self.projection.stateLock.Lock()
	defer self.projection.stateLock.Unlock()
	self.projection.retainedFrom = point
}

// The running laptop slept while bases folded everything since it stood, past what api keeps, and reads the log again.
func (self *missedAlarmWorld) wakesPastRetention() {
	self.t.Helper()
	net := self.net
	missed := net.n
	net.fold(net.owner, net.n, 2)
	net.admitMember(net.owner, testConfigId("somebody else"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, net.n, 3)
	self.retain()
	self.follow()
	if oldest := self.client.State().OldestRetained().n; self.client.Pin().GetVersion() != net.n || oldest < missed {
		self.t.Fatalf("the laptop stands at %d of %d and holds the log from %d, the entry at %d with it", self.client.Pin().GetVersion(), net.n, oldest, missed)
	}
}

// How many events of kind were raised so far.
func (self *missedAlarmWorld) raised(kind SidecarEventKind, want int) []SidecarEvent {
	self.t.Helper()
	events := self.events.of(kind)
	if len(events) != want {
		self.t.Fatalf("%d of %s, want %d", len(events), kind, want)
	}
	return events
}

// An admission under the member that none of their devices signed, made while their laptop was off, alarms once it
// stands, and once only; one that their other device signed does not. The approvals name the entry it landed at.
func TestAnAdmissionWhileTheDeviceWasOffAlarms(t *testing.T) {
	world := newMissedAlarmWorld(t)
	net := world.net
	world.start()
	world.raised(SidecarEventAdmissionAlarm, 0)
	world.end()

	own := net.device("m phone", world.memberId)
	net.admitDevice(world.first, own, 0)
	foreign := net.device("m unknown device", world.memberId)
	net.admitDevice(net.owner, foreign, 0)
	at := net.n
	net.admitMember(net.owner, testConfigId("somebody else"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.start()
	if alarms := world.raised(SidecarEventAdmissionAlarm, 1); alarms[0].SidecarId == nil || *alarms[0].SidecarId != foreign.sidecarId {
		t.Errorf("the alarm names %v", alarms[0].SidecarId)
	}
	world.raised(SidecarEventApprovalPending, 1)
	items := testPendingOfKind(t, world.laptop, SidecarApprovalAdmissionAlarm)
	if len(items) != 1 || items[0].Position != at || items[0].SidecarId == nil || *items[0].SidecarId != foreign.sidecarId ||
		items[0].ApprovalId != sidecarApprovalItemId(SidecarApprovalAdmissionAlarm, foreign.sidecarId.Bytes(), at) {
		t.Fatalf("the approvals: %+v, not one of the entry at %d", items, at)
	}

	world.end()
	world.start()
	world.raised(SidecarEventAdmissionAlarm, 1)

	// the entries that come by themselves go on from there
	next := net.device("m another unknown device", world.memberId)
	net.admitDevice(net.owner, next, 0)
	world.follow()
	world.raised(SidecarEventAdmissionAlarm, 2)
}

// A device let in under the member and revoked again, both while the laptop was off, is told once it stands, as every
// admission none of their devices signed is (§5.6), and asks nobody's consent, there being nothing left to consent to.
func TestADeviceRemovedWhileTheLaptopWasOffIsToldAndAsksNoConsent(t *testing.T) {
	world := newMissedAlarmWorld(t)
	net := world.net
	world.start()
	world.end()
	foreign := net.device("m unknown device", world.memberId)
	net.admitDevice(net.owner, foreign, 0)
	at := net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(foreign, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	world.start()
	if alarms := world.raised(SidecarEventAdmissionAlarm, 1); alarms[0].SidecarId == nil || *alarms[0].SidecarId != foreign.sidecarId {
		t.Errorf("the alarm names %v", alarms[0].SidecarId)
	}
	world.raised(SidecarEventApprovalPending, 0)
	if items := testPendingOfKind(t, world.laptop, SidecarApprovalAdmissionAlarm); len(items) != 1 || items[0].Position != at {
		t.Errorf("the approvals: %+v, not one of the entry at %d", items, at)
	}

	world.end()
	world.start()
	world.raised(SidecarEventAdmissionAlarm, 1)
}

// A new device hears of what its member's admissions brought since its own, and of nothing before.
func TestANewDeviceAlarmsOnNothingBeforeItsOwnAdmission(t *testing.T) {
	config := newTestConfigClientWorld(t)
	net := config.net
	memberId, first := net.consentedMember("m")
	net.admitDevice(net.owner, net.device("m earlier device", memberId), 0)
	device := net.device("m laptop", memberId)
	laptop := newTestCleanupSidecar(t, net.networkId, device.sidecarId)
	admit := net.admission(device, nil, false, 0, 0)
	admit.IdentityPublicKey = bytes.Clone(laptop.currentIdentity().IdentityPublicKey)
	net.mustPost(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	later := net.device("m later device", memberId)
	net.admitDevice(net.owner, later, 0)
	events := &alarmTestEvents{}
	t.Cleanup(laptop.AddEventCallback(events.add))
	config.publish()
	client := config.client(nil)
	config.caughtUp(client)
	t.Cleanup(laptop.InstallAuthority(client.Authority()))
	if alarms := events.of(SidecarEventAdmissionAlarm); len(alarms) != 1 || *alarms[0].SidecarId != later.sidecarId {
		t.Errorf("a new device's alarms: %+v", alarms)
	}
}

// A running laptop that slept past api's retention point hears of the admission by the landing itself, with no further
// entry, and its approvals can be read at the state it stands on.
func TestAnAdmissionPastRetentionAlarmsWhereTheLogStartsAgain(t *testing.T) {
	world := newMissedAlarmWorld(t)
	net := world.net
	world.start()
	landings := []*SidecarAuthorityEntry{}
	t.Cleanup(world.client.AddEntryCallback(func(entry *SidecarAuthorityEntry) { landings = append(landings, entry) }))
	foreign := net.device("m unknown device", world.memberId)
	net.admitDevice(net.owner, foreign, 0)
	net.fold(net.owner, net.n, 2)
	net.admitMember(net.owner, testConfigId("somebody else"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, net.n, 3)
	world.retain()
	world.follow()
	if len(landings) != 1 || !landings[0].Landed || landings[0].Kind != bridge.AuthEntryKindBase || landings[0].Pin.GetVersion() != net.n {
		t.Fatalf("the landing at %d: %+v", net.n, landings)
	}
	if alarms := world.raised(SidecarEventAdmissionAlarm, 1); *alarms[0].SidecarId != foreign.sidecarId {
		t.Errorf("the alarm names %s", alarms[0].SidecarId)
	}
	record, err := world.laptop.loadAlarmRecord()
	if err != nil || record.AppliedThrough != net.n {
		t.Errorf("the alarms stand at %+v of %d, %v", record, net.n, err)
	}

	net.admitDevice(net.owner, net.device("m another unknown device", world.memberId), 0)
	world.follow()
	if len(landings) != 2 || landings[1].Landed {
		t.Errorf("the entry after the landing: %+v", landings)
	}
	world.raised(SidecarEventAdmissionAlarm, 2)
}

// A new recovery code that another device of the member's bound while the laptop was off alarms once it stands, and so
// does the end of that code by the revocation of the device, each once.
func TestANewRecoveryCodeWhileTheDeviceWasOffAlarms(t *testing.T) {
	world := newMissedAlarmWorld(t)
	net := world.net
	key := testConfigRecovery(world.memberId, "m")
	net.mustPost(world.first, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	world.start()
	// the first code replaced none
	world.raised(SidecarEventRecoveryRebind, 0)
	world.end()

	rebound := testConfigRecovery(world.memberId, "m rebound")
	net.mustPost(world.first, bridge.SignedType_SIGNED_RECOVERY_REBIND, &protocol.RecoveryRebind{
		Header: net.header(), MemberId: world.memberId.Bytes(), PrevSha256: key.sha256(), SigningKeySha256: rebound.sha256(),
		Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE, SealedBody: []byte("sealed"),
	})
	reboundAt := net.n
	world.start()
	if alarms := world.raised(SidecarEventRecoveryRebind, 1); alarms[0].SidecarId == nil || *alarms[0].SidecarId != world.first.sidecarId {
		t.Errorf("the rebind's signer: %v", alarms[0].SidecarId)
	}
	world.end()

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(world.first, reboundAt))
	voidedAt := net.n
	world.start()
	world.raised(SidecarEventRecoveryRebind, 2)
	positions := map[uint64]bool{}
	for _, item := range testPendingOfKind(t, world.laptop, SidecarApprovalRecoveryRebind) {
		positions[item.Position] = true
	}
	if len(positions) != 2 || !positions[reboundAt] || !positions[voidedAt] {
		t.Errorf("the approvals are of the entries %v, not %d and %d", positions, reboundAt, voidedAt)
	}
	world.end()
	world.start()
	world.raised(SidecarEventRecoveryRebind, 2)
}

// A recovery by the owner's code, proposed at the tip: the device it lets in and the proposal's id.
func (self *missedAlarmWorld) recovery(key testConfigRecoveryKey, label string) (testConfigDevice, []byte) {
	self.t.Helper()
	recovered := self.net.device(label, key.memberId)
	proposed := self.net.postByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL,
		self.net.longProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.net.admission(recovered, nil, false, 0, 0)))
	if !proposed.Accepted() {
		self.t.Fatal(proposed.Refusal)
	}
	return recovered, bytes.Clone(proposed.StatementId[:])
}

// The recovery's window passed and it takes effect at the tip.
func (self *missedAlarmWorld) activated(proposalId []byte) {
	self.t.Helper()
	self.net.wait(72 * testConfigHourMs)
	self.clock.advance(72 * time.Hour)
	if verdict := self.net.activate(proposalId); !verdict.Accepted() {
		self.t.Fatal(verdict.Refusal)
	}
}

// A recovery proposed while the laptop was off shows its window once it stands, while a veto still helps; one it saw
// for the whole window ends with nothing to answer; one that began and took effect while it was off is told as unseen.
func TestARecoveryWhileTheDeviceWasOffIsTold(t *testing.T) {
	world := newMissedAlarmWorld(t)
	net := world.net
	key := testConfigRecovery(net.ownerMemberId, "owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	world.start()
	world.end()

	recovered, proposalId := world.recovery(key, "recovered device")
	world.start()
	if windows := world.raised(SidecarEventRecoveryWindow, 1); windows[0].SidecarId == nil || *windows[0].SidecarId != recovered.sidecarId {
		t.Errorf("the window's device: %v", windows[0].SidecarId)
	}
	if items := testPendingOfKind(t, world.laptop, SidecarApprovalRecoveryWindow); len(items) != 1 || !bytes.Equal(items[0].ProposalId, proposalId) {
		t.Fatalf("the approvals: %+v", items)
	}
	world.end()

	world.activated(proposalId)
	world.start()
	world.raised(SidecarEventRecoveryUnseen, 0)
	if items := testPendingOfKind(t, world.laptop, SidecarApprovalRecoveryWindow); len(items) != 0 {
		t.Errorf("a window that is over still asks: %+v", items)
	}
	world.end()

	unseen, proposalId := world.recovery(key, "another recovered device")
	world.activated(proposalId)
	world.start()
	if alarms := world.raised(SidecarEventRecoveryUnseen, 1); alarms[0].SidecarId == nil || *alarms[0].SidecarId != unseen.sidecarId {
		t.Errorf("the unseen recovery's device: %v", alarms[0].SidecarId)
	}
	world.raised(SidecarEventRecoveryWindow, 1)
}

// A recovery the laptop's person vetoed, whose veto never landed, is told though a base folded it past what api keeps: the
// recovered device stands in the rows, one revoked as lost meanwhile too, which its person may yet revoke for compromise.
func TestAVetoedRecoveryThatTookEffectPastRetentionIsTold(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		world := newMissedAlarmWorld(t)
		net := world.net
		key := testConfigRecovery(net.ownerMemberId, "owner")
		net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
		recovered, proposalId := world.recovery(key, "recovered device")
		world.start()
		world.raised(SidecarEventRecoveryWindow, 1)
		record, err := world.laptop.loadAlarmRecord()
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range record.Items {
			if item.ProposalId == hex.EncodeToString(proposalId) {
				if err := world.laptop.closeApprovalItem(item, SidecarDecisionDeny, false); err != nil {
					t.Fatal(err)
				}
			}
		}

		world.activated(proposalId)
		if revoked {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(recovered, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		}
		net.fold(net.owner, net.n, 2)
		net.admitMember(net.owner, testConfigId("somebody else"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		net.fold(net.owner, net.n, 3)
		world.retain()
		world.follow()
		if net.log.State().proposals[[32]byte(proposalId)] != nil {
			t.Fatal("the newest base still names the recovery")
		}
		if alarms := world.raised(SidecarEventRecoveryUnseen, 1); alarms[0].SidecarId == nil || *alarms[0].SidecarId != recovered.sidecarId {
			t.Errorf("revoked %t: the alarm names %v", revoked, alarms[0].SidecarId)
		}
		if items := testPendingOfKind(t, world.laptop, SidecarApprovalRecoveryUnseen); len(items) != 1 {
			t.Errorf("revoked %t: the approvals: %+v", revoked, items)
		}
	}
}

// The end of the member's recovery code by the revocation of the device that bound it alarms past api's retention point
// too, where the rows alone say it: the person goes on trusting a code that opens nothing any more.
func TestARecoveryCodeVoidedPastRetentionAlarms(t *testing.T) {
	world := newMissedAlarmWorld(t)
	net := world.net
	key := testConfigRecovery(world.memberId, "m")
	net.mustPost(world.first, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	boundAt := net.n
	world.start()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(world.first, boundAt))
	voidedAt := net.n
	world.wakesPastRetention()
	if alarms := world.raised(SidecarEventRecoveryRebind, 1); alarms[0].SidecarId == nil || *alarms[0].SidecarId != world.first.sidecarId {
		t.Errorf("the voided code's signer: %v", alarms[0].SidecarId)
	}
	if items := testPendingOfKind(t, world.laptop, SidecarApprovalRecoveryRebind); len(items) != 1 || items[0].Position != voidedAt {
		t.Errorf("the approvals: %+v, not one of the entry at %d", items, voidedAt)
	}
	world.end()
	world.start()
	world.raised(SidecarEventRecoveryRebind, 1)
}

// One tick lets in the devices of two recoveries the laptop's person vetoed in vain, and a base folds it past what api
// keeps: each is told, with an approval of its own.
func TestTwoRecoveriesThatOneTickActivatedPastRetentionAreTold(t *testing.T) {
	world := newMissedAlarmWorld(t)
	net := world.net
	key := testConfigRecovery(net.ownerMemberId, "owner")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	first, firstProposalId := world.recovery(key, "recovered device")
	second, secondProposalId := world.recovery(key, "another recovered device")
	world.start()
	world.raised(SidecarEventRecoveryWindow, 2)
	record, err := world.laptop.loadAlarmRecord()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range record.Items {
		if item.Kind == SidecarApprovalRecoveryWindow {
			if err := world.laptop.closeApprovalItem(item, SidecarDecisionDeny, false); err != nil {
				t.Fatal(err)
			}
		}
	}

	net.wait(72 * testConfigHourMs)
	world.clock.advance(72 * time.Hour)
	if verdict := net.tick(&bridge.ApiTick{ActivatedProposalIds: [][]byte{firstProposalId, secondProposalId}}); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	world.wakesPastRetention()
	recoveredIds := map[Id]bool{}
	for _, alarm := range world.raised(SidecarEventRecoveryUnseen, 2) {
		recoveredIds[*alarm.SidecarId] = true
	}
	if !recoveredIds[first.sidecarId] || !recoveredIds[second.sidecarId] {
		t.Errorf("told of %v", recoveredIds)
	}
	if items := testPendingOfKind(t, world.laptop, SidecarApprovalRecoveryUnseen); len(items) != 2 {
		t.Errorf("the approvals: %+v", items)
	}
}

// A device of the member's that left the store for an island of its own, and that somebody else's device admitted again
// under the same key, alarms past api's retention point too: its row goes on naming the first admission.
func TestADeviceLetInAgainPastRetentionAlarms(t *testing.T) {
	world := newMissedAlarmWorld(t)
	net := world.net
	phone := net.device("m phone", world.memberId)
	net.admitDevice(world.first, phone, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.owner))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, testReasonUnpaired))
	world.start()
	world.raised(SidecarEventAdmissionAlarm, 0)
	net.admitDevice(net.owner, phone, 0)
	admittedAt := net.n
	world.wakesPastRetention()
	if alarms := world.raised(SidecarEventAdmissionAlarm, 1); *alarms[0].SidecarId != phone.sidecarId {
		t.Errorf("the alarm names %s", alarms[0].SidecarId)
	}
	if items := testPendingOfKind(t, world.laptop, SidecarApprovalAdmissionAlarm); len(items) != 1 || items[0].Position != admittedAt {
		t.Errorf("the approvals: %+v, not one of the entry at %d", items, admittedAt)
	}
}
