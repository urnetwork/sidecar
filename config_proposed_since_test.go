//go:build !sidecar_http && !js && !ios_extension

// A device reported stolen days after it went: the log has folded the entries from then away, and a restarted device
// starts from as few.

package sidecar

import (
	"slices"
	"testing"
	"time"
)

// An owner's laptop whose log keeps no entry back to the loss of the owner's phone, after which whoever has the phone
// admitted a device of their own with it.
type testConfigOldLoss struct {
	world  *testConfigClientWorld
	owner  *Sidecar
	client *ConfigClient
	stolen testConfigDevice
	// when the phone was admitted, in ms, and lost
	admittedMs int64
	lostAt     time.Time
	planted    testConfigDevice
	// the entry that admitted it
	plantedAt uint64
}

// An owner's stolen phone that admitted a stranger's laptop so long ago that the log the device keeps begins after
// it.
func newTestConfigOldLoss(t *testing.T) *testConfigOldLoss {
	t.Helper()
	world := newTestConfigClientWorld(t)
	net := world.net
	loss := &testConfigOldLoss{world: world, stolen: net.device("owner phone", net.ownerMemberId)}
	net.admitDevice(net.owner, loss.stolen, 0)
	loss.admittedMs = net.timeMs
	loss.owner, loss.client = testServiceSettingsSidecar(t, world, "owner laptop", net.ownerMemberId)
	loss.lostAt = time.UnixMilli(net.timeMs + 1)
	loss.planted = net.device("a stranger's laptop", net.ownerMemberId)
	net.admitDevice(loss.stolen, loss.planted, 0)
	loss.plantedAt = net.n
	for version := range uint64(3) {
		net.fold(net.owner, net.n, version+2)
	}
	world.publish()
	if err := loss.client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	if from := loss.client.Log().keptFrom; from <= loss.plantedAt {
		t.Fatalf("the log keeps its entries from %d, back to the loss before %d", from, loss.plantedAt)
	}
	loss.owner.clock = &identityTestClock{current: time.UnixMilli(net.timeMs).UTC()}
	return loss
}

// The plan of the phone's compromise parks what was admitted with it since the loss, and says no time for a position whose
// entry is gone. From the first entry kept, it would leave that device standing with nobody told.
func TestCompromiseReachesALossOlderThanTheLogKeeps(t *testing.T) {
	loss := newTestConfigOldLoss(t)
	plan, err := loss.owner.PreviewDeviceRevoke(t.Context(), loss.stolen.sidecarId, DeviceRevokeCompromise, loss.lostAt, 0)
	if err != nil {
		t.Fatal(err)
	}
	if loss.plantedAt < plan.SinceN || !plan.SinceTime.IsZero() {
		t.Errorf("the plan starts at %d (%v), after the entry at %d", plan.SinceN, plan.SinceTime, loss.plantedAt)
	}
	if !slices.ContainsFunc(plan.Items, func(item DeviceRevokeItem) bool {
		return item.Effect == DeviceRevokeEffectPark && slices.Equal(item.Id, loss.planted.sidecarId.Bytes())
	}) {
		t.Errorf("the device admitted with the stolen phone is not in the plan: %+v", plan.Items)
	}
	own := loss.world.net.log.State().SidecarRow(loss.owner.currentIdentity().SidecarId).GetAdmittedAt()
	if plan.SinceN <= own {
		t.Errorf("the plan starts at %d, which takes in what this device knows to be older than the loss, at %d", plan.SinceN, own)
	}

	restarted := loss.world.client(nil)
	loss.world.caughtUp(restarted)
	if n, _, ok := restarted.Authority().ProposedSince(loss.lostAt); !ok || loss.plantedAt < n {
		t.Errorf("a restarted device proposes %d, %v", n, ok)
	}
}

// A log no longer than its replay ring remembers every statement. Past that it remembers those since an entry it can show
// to lie in the ring, and answers for none before.
func TestALogSaysSinceWhenItRemembersItsStatements(t *testing.T) {
	loss := newTestConfigOldLoss(t)
	log := loss.world.net.log
	if !log.remembersStatementsSince(0) {
		t.Fatal("a log shorter than its ring forgot a statement")
	}
	short := log.State()
	entries := log.keptEntries()
	newest := entries[len(entries)-1]
	for _, test := range []struct {
		// how far the ring's first entry lies past the newest kept one
		past       int
		atMs       int64
		remembered bool
	}{
		{past: 0, atMs: newest.entry.GetTimeMs(), remembered: true},
		{past: 1, atMs: newest.entry.GetTimeMs()},
		{past: 0, atMs: loss.admittedMs},
		{past: 1, atMs: short.timeMs + 1, remembered: true},
	} {
		log.state.Store(&ConfigState{n: newest.n + configStatementWindow - 1 + uint64(test.past), timeMs: short.timeMs, basePins: short.basePins, sidecars: short.sidecars})
		if remembered := log.remembersStatementsSince(test.atMs); remembered != test.remembered {
			t.Errorf("%+v: %t", test, remembered)
		}
	}
	authority := loss.client.Authority()
	if !authority.RemembersStatementsSince(loss.lostAt) {
		t.Error("the authority of a short log forgot a statement")
	}
}

// The list of devices says when each was admitted, however long ago.
func TestDevicesSayWhenOnesTheLogFoldedAwayWereAdmitted(t *testing.T) {
	loss := newTestConfigOldLoss(t)
	devices, err := loss.owner.Devices()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(devices, func(device MemberDevice) bool { return device.SidecarId == loss.stolen.sidecarId })
	if i < 0 || devices[i].AdmittedAt.UnixMilli() != loss.admittedMs {
		t.Errorf("the phone in the list: %+v, admitted at %d", devices, loss.admittedMs)
	}
}

// The network's first device came with its Genesis, by no entry: its row carries no time, and the list says when the
// network was founded.
func TestDevicesSayWhenTheFirstDeviceFoundedTheNetwork(t *testing.T) {
	loss := newTestConfigOldLoss(t)
	devices, err := loss.owner.Devices()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(devices, func(device MemberDevice) bool { return device.SidecarId == loss.world.net.owner.sidecarId })
	if i < 0 || devices[i].AdmittedAt.UnixMilli() != testConfigStartMs {
		t.Errorf("the first device in the list: %+v, the network founded at %d", devices, testConfigStartMs)
	}
	if at, known := (&ConfigAuthority{client: &ConfigClient{}}).EntryTime(0); known {
		t.Errorf("a client that read no log names %v", at)
	}
}
