//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The storage component runs the downgrade grace's source (storage_component.go, storage_grace_status.go; §20.7; owner
// decision 816; FS-136's device notices): the grace shows from each Opened to the lock, and a due warning is raised
// once on an Owner's device, which the newest verified config names as the store designation reads "an Owner's
// device", and on no other. On a fake clock over the test network's config. Synthetic values only.

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The owner's devices are an Owner's; an Admin's, a member's, the owner's read_only and paired devices and a device the
// config never admitted are not; and with no verified config installed, no device is.
func TestStorageGraceOwnerDeviceReadsTheVerifiedConfig(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	ownerPhone := net.device("owner phone", net.ownerMemberId)
	net.admitDevice(net.owner, ownerPhone, 0)
	ownerPage := net.device("owner page", net.ownerMemberId)
	net.admitDevice(net.owner, ownerPage, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	paired := net.admitPaired("owner paired device")
	admin := net.admitAdmin("admin")
	_, member := net.consentedMember("member")
	client := world.client(nil)
	world.publish()
	world.caughtUp(client)

	instance, _, _ := enrolledInstance(t)
	for _, c := range []struct {
		name   string
		device testConfigDevice
		owner  bool
	}{
		{name: "the owner's first device", device: net.owner, owner: true},
		{name: "the owner's second device", device: ownerPhone, owner: true},
		{name: "the owner's read_only device", device: ownerPage},
		{name: "the owner's paired device", device: paired},
		{name: "an Admin's device", device: admin},
		{name: "a member's device", device: member},
		{name: "a device the config never admitted", device: net.device("stranger", net.ownerMemberId)},
	} {
		sidecar := newTestStorageSidecar(t, instance, c.device.sidecarId)
		// the stranger's wait asks it for the token
		sidecar.sidecarApi = &SidecarApi{}
		if sidecar.storageGraceOwnerDevice() {
			t.Errorf("%s: an Owner's device with no verified config", c.name)
		}
		remove := sidecar.InstallAuthority(client.Authority())
		if got := sidecar.storageGraceOwnerDevice(); got != c.owner {
			t.Errorf("%s: an Owner's device %t, want %t", c.name, got, c.owner)
		}
		remove()
	}
}

// From Opened to Locked the grace's fields show; on an Owner's device the lapse's 30-day warning, due at the Open, is
// raised once and kept in grace.notices, a limits answer raising it no second time, while a member's device in the
// same grace keeps no key and raises one storage event fewer; past the lock the fields are gone.
func TestStorageComponentRunsTheGraceSource(t *testing.T) {
	world := newTestConfigClientWorld(t)
	_, member := world.net.consentedMember("member")
	client := world.client(nil)
	world.publish()
	world.caughtUp(client)

	end := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	graced := map[string]int{}
	for _, c := range []struct {
		name   string
		device testConfigDevice
		keys   int
	}{
		{name: "an Owner's device", device: world.net.owner, keys: 1},
		{name: "a member's device", device: member, keys: 0},
	} {
		// 29 days before a lapse's end: its 30-day warning is due, the 7-day one next
		clock := &testStorageClock{now: end.Add(-29 * testGraceDay)}
		instance, _, _ := enrolledInstance(t)
		sidecar := newTestGraceSidecar(t, instance, c.device.sidecarId, clock, StorageGraceKindLapse, end)
		t.Cleanup(sidecar.InstallAuthority(client.Authority()))
		events := recordStorageEvents(sidecar)
		component := newTestStorageComponent(t, sidecar, false)
		if state := sidecar.StorageStatus(); state.GraceKind != "" {
			t.Fatalf("%s: the grace shows before the Open: %+v", c.name, state)
		}

		component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
		state := sidecar.StorageStatus()
		if state.GraceKind != StorageGraceKindLapse || !state.GraceEnd.Equal(end) || !state.GraceWarning.Equal(end.Add(-7*testGraceDay)) {
			t.Fatalf("%s: once open: %+v", c.name, state)
		}
		store, _, err := sidecar.storageStateStore()
		if err != nil {
			t.Fatal(err)
		}
		notices, err := readStorageGraceNotices(store)
		if err != nil {
			t.Fatal(err)
		}
		if len(notices.Keys) != c.keys {
			t.Fatalf("%s: %d warnings kept, want %d", c.name, len(notices.Keys), c.keys)
		}
		component.limitsAnswered()
		graced[c.name] = len(graceEvents(events))

		component.Locked()
		if state := sidecar.StorageStatus(); state.GraceKind != "" || !state.GraceEnd.IsZero() {
			t.Fatalf("%s: the grace shows past the lock: %+v", c.name, state)
		}
		component.Close()
	}
	if graced["an Owner's device"] != graced["a member's device"]+1 {
		t.Fatalf("storage events carrying the grace %v: want the Owner's device's warning past the member's", graced)
	}
}

// A closed grace source raises nothing: a check its timer or a moved grace started before the Close finds it closed.
func TestStorageGraceStatusClosedRaisesNothing(t *testing.T) {
	end := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	clock := &testStorageClock{now: end.Add(-40 * testGraceDay)}
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestGraceSidecar(t, instance, NewId(), clock, StorageGraceKindLapse, end)
	events := recordStorageEvents(sidecar)
	status := NewStorageGraceStatus(sidecar, func() bool { return true })
	status.Close()
	// past the 30-day lead: the Close stopped its timer, and a check that comes after raises nothing
	clock.advance(11 * testGraceDay)
	status.Check()
	if got := len(graceEvents(events)); got != 0 {
		t.Fatalf("%d warnings after the Close", got)
	}
}
