//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"context"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A network from before the setting, with devices of its Owner's and of a member's whose hosts say their own zones, in ur
// daemon's shape.
type testTimeZoneWorld struct {
	*configFollowWorld
	network *sidecartest.AdmissionNet
	// Runs each commit of a head, nil for at once.
	commit func(ctx context.Context, commit func() error) error
}

// The config ref of one device, whose commits wait for their turn.
type testTimeZoneRef struct {
	sidecar.ConfigHeadRef
	world *testTimeZoneWorld
}

func (self *testTimeZoneRef) CommitConfigHead(ctx context.Context, push *sidecar.ConfigHeadPush) error {
	commit := func() error { return self.ConfigHeadRef.CommitConfigHead(ctx, push) }
	if self.world.commit == nil {
		return commit()
	}
	return self.world.commit(ctx, commit)
}

func newTestTimeZoneWorld(t *testing.T) *testTimeZoneWorld {
	t.Helper()
	world := &testTimeZoneWorld{configFollowWorld: newConfigFollowWorld(t, 1, func() *sidecar.SidecarConfigFollowerSettings {
		settings := sidecar.DefaultSidecarConfigFollowerSettings()
		settings.TrustFirstUse = true
		settings.TimeZoneDelayMax = 1
		return settings
	})}
	world.network = world.networks[0]
	world.wrapHeads = func(running *sidecar.Sidecar, heads sidecar.ConfigHeadReader) sidecar.ConfigHeadReader {
		ref := &testBlockFollowHeads{ConfigHeadReader: heads, world: world.configFollowWorld, running: running}
		return &testCarryConfirmedHeads{ConfigHeadReader: heads, ref: &testTimeZoneRef{ConfigHeadRef: ref, world: world}}
	}
	return world
}

// A device of memberId's that is set to zone, standing.
func (self *testTimeZoneWorld) device(name string, zone string, memberId sidecar.Id) (*sidecar.Sidecar, *sidecar.ConfigClient) {
	self.t.Helper()
	instance, err := self.net.StartInstance(name, &sidecartest.TestInstanceArgs{Start: self.follow, Settings: func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.DeviceTimeZone = func() string { return zone }
		return settings
	}})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(self.network.NetworkId(), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	self.network.AdmitSidecar(self.network.Owner(), running.Identity(), memberId, 0)
	return running, self.standing(running, self.network)
}

// Waits until one of the clients has a head with a time zone, which it may have written itself, and then until each has
// it. No client is told of a head before there is one: it would hold that api keeps it back.
func (self *testTimeZoneWorld) given(clients ...*sidecar.ConfigClient) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.ctx, configFollowTestTimeout)
	defer cancel()
	firstCtx, cancelFirst := context.WithCancel(ctx)
	defer cancelFirst()
	type given struct {
		version uint64
		err     error
	}
	first := make(chan given, len(clients))
	for _, client := range clients {
		go func() {
			for {
				version := client.Pin().GetVersion()
				if settings, known := client.State().HeadSettings(); known && settings.GetTimeZone() != nil {
					first <- given{version: client.Pin().GetVersion()}
					return
				}
				if _, err := client.WaitPast(firstCtx, version); err != nil {
					first <- given{err: err}
					return
				}
			}
		}()
	}
	head := <-first
	if head.err != nil {
		self.t.Fatalf("no device has a head with a time zone: %v", head.err)
	}
	for i, client := range clients {
		if state, err := client.WaitFor(ctx, head.version); err != nil {
			self.t.Fatalf("device %d is at %d and not at %d: %v", i, client.Pin().GetVersion(), head.version, err)
		} else if settings, known := state.HeadSettings(); !known || settings.GetTimeZone() == nil {
			self.t.Fatalf("device %d has no time zone at %d", i, client.Pin().GetVersion())
		}
	}
}

// Two devices of the Owner's, set to different zones, meet a network without one at the same time: both have a head to
// commit before either has. One zone stands, and both devices have it, whichever of them comes first.
func TestTwoDevicesGiveANetworkOneTimeZone(t *testing.T) {
	for _, firstWins := range []bool{true, false} {
		testTwoDevicesGiveOneTimeZone(t, firstWins)
	}
}

// firstWins is for the device that has its head first, which has planned it before the other one joined.
func testTwoDevicesGiveOneTimeZone(t *testing.T, firstWins bool) {
	t.Helper()
	world := newTestTimeZoneWorld(t)
	together, won, count, lock := make(chan struct{}), make(chan struct{}), 0, sync.Mutex{}
	waits := func(ctx context.Context, until chan struct{}) error {
		select {
		case <-until:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	world.commit = func(ctx context.Context, commit func() error) error {
		lock.Lock()
		count += 1
		at := count
		lock.Unlock()
		if 2 < at {
			return commit()
		}
		if at == 2 {
			close(together)
		}
		if err := waits(ctx, together); err != nil {
			return err
		}
		if (at == 1) == firstWins {
			defer close(won)
		} else if err := waits(ctx, won); err != nil {
			return err
		}
		return commit()
	}
	owner := world.network.Owner().MemberId
	laptop, laptopClient := world.device("laptop", "America/Chicago", owner)
	desk, deskClient := world.device("desk", "Europe/Berlin", owner)
	world.given(laptopClient, deskClient)
	one, two := laptop.TimeZone(), desk.TimeZone()
	if !one.IsNetworks || !two.IsNetworks || one.Name != two.Name || !one.Since.Equal(two.Since) || one.Name != "America/Chicago" && one.Name != "Europe/Berlin" {
		t.Fatalf("the laptop has %+v, the desk %+v", one, two)
	}

	// a person's change is every device's, and goes on being so while the others look again
	world.network.Sync()
	other := "Europe/Berlin"
	if one.Name == other {
		other = "America/Chicago"
	}
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	before := laptopClient.Pin().GetVersion()
	if err := laptop.SetTimeZone(ctx, other, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if after := laptopClient.Pin().GetVersion(); after <= before {
		t.Fatalf("the change is in no base: %d, then %d", before, after)
	}
	if _, err := deskClient.WaitFor(ctx, laptopClient.Pin().GetVersion()); err != nil {
		t.Fatal(err)
	}
	if one, two := laptop.TimeZone(), desk.TimeZone(); one.Name != other || two.Name != other || !two.IsNetworks {
		t.Errorf("after the change the laptop has %+v, the desk %+v", one, two)
	}
	// the zone that it has already is no new head
	before = laptopClient.Pin().GetVersion()
	if err := laptop.SetTimeZone(ctx, other, sidecar.SidecarActConfirmed); err != nil || laptopClient.Pin().GetVersion() != before {
		t.Errorf("the same zone again: %v, %d after %d", err, laptopClient.Pin().GetVersion(), before)
	}
}

// A member's device gives the network nothing, nor does an Owner's that says UTC. The first Owner's device that is set to
// a place does, whenever it comes.
func TestTheFirstOwnersDeviceWithAPlaceGivesTheTimeZone(t *testing.T) {
	world := newTestTimeZoneWorld(t)
	member := world.network.AdmitMember(world.network.Owner(), "Ines", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	owner := world.network.Owner().MemberId
	phone, phoneClient := world.device("phone", "Europe/Lisbon", member)
	server, _ := world.device("server", "UTC", owner)
	if zone := phone.TimeZone(); zone.IsNetworks || zone.Name != "Europe/Lisbon" {
		t.Errorf("the member's phone has %+v", zone)
	}
	if zone := server.TimeZone(); zone.IsNetworks || zone.Name != "UTC" {
		t.Errorf("the server has %+v", zone)
	}
	laptop, laptopClient := world.device("laptop", "America/Chicago", owner)
	world.given(laptopClient, phoneClient)
	for name, running := range map[string]*sidecar.Sidecar{"the laptop": laptop, "the member's phone": phone} {
		if zone := running.TimeZone(); !zone.IsNetworks || zone.Name != "America/Chicago" || zone.Since.IsZero() {
			t.Errorf("%s has %+v", name, zone)
		}
	}
}

// A first set-up that is cut short and finished in another zone keeps the zone that its sealed head has: the rows and the
// push that the network begins with are those of the first run.
func TestAFirstSetUpKeepsItsTimeZone(t *testing.T) {
	for _, landed := range []bool{false, true} {
		world := newTestAclWriterWorld(t)
		setUp := &testFirstSetUp{world: world, seams: &testBootstrapSeams{t: t, world: world}, secrets: testFirstDraftSecrets{}, timeZone: "America/Chicago"}
		cut := sidecar.ConfigBasePublisher(testBootstrapLostPublisher{})
		if landed {
			cut = testBootstrapDeafPublisher{world.publisher()}
		}
		if _, err := setUp.run(cut); err == nil {
			t.Fatal("a set-up whose base 1 got no answer ended")
		}
		setUp.timeZone = "Europe/Berlin"
		result, err := setUp.run(world.publisher())
		if err != nil || !result.Won || len(setUp.sealed) != 1 {
			t.Fatalf("landed %t: %d pushes sealed, %v", landed, len(setUp.sealed), err)
		}
		setUp.stands(t, result, sidecar.AuthFeaturesImplemented()&sidecar.AuthFeaturesFirstHeadForTest)
		if settings, known := result.State.HeadSettings(); !known || settings.GetTimeZone().GetName() != "America/Chicago" || settings.GetTimeZone().GetSetAtMs() == 0 {
			t.Errorf("landed %t: the network begins with %v", landed, settings.GetTimeZone())
		}
	}
}
