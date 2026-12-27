//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// A device's disk that another program may fill: it takes no new file while it is full.
type testRoomDisk struct {
	SidecarStoreBackend
	full atomic.Bool
}

func (self *testRoomDisk) CreateTemp() (SidecarStoreBackendFile, error) {
	if self.full.Load() {
		return nil, syscall.ENOSPC
	}
	return self.SidecarStoreBackend.CreateTemp()
}

// Each wait a loop on clock set since the last look, of which want is the only one.
func requireRoomWait(t *testing.T, clock *testConfigClock, want time.Duration) {
	t.Helper()
	select {
	case wait := <-clock.armed:
		if wait != want {
			t.Fatalf("the next try is in %s, want %s", wait, want)
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatalf("no next try is set, want one in %s", want)
	}
}

// A full disk stops more than the kept log's reading as a follower starts: the genesis of the store in use is kept
// first. The follower waits there too, a minute at most between tries and at once for a person who asks, and says why.
func TestConfigFollowerWaitsForRoomToNameItsStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		disk := &testRoomDisk{SidecarStoreBackend: NewSidecarMemoryBackend()}
		instance := newInstanceOn(t, disk, newFakeKeyStore())
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		enrollTestNetwork(t, instance, testNetworkId)
		thisId := NewId()
		device := newTestStorageSidecar(t, instance, thisId)
		device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: thisId})
		device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if ref := device.RefreshCurrentStore(); ref.Mode != StorageModeIsland || ref.GenesisSha256 != nil {
			t.Fatalf("the store in use before its genesis is kept: %+v", ref)
		}
		chain := bytes.Repeat([]byte{0x14}, 32)
		if err := trustFirstUseInSecrets(instance.secrets(testNetworkId, sidecarCoreSecretsNamespace), chain); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		clock := newTestConfigClock()
		started := clock.Now()
		follower := &SidecarConfigFollower{ctx: ctx, sidecar: device, settings: DefaultSidecarConfigFollowerSettings(), clock: clock,
			log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{}, state: NewMonitorValue(SidecarConfigFollowerWaiting),
			asked: make(chan struct{}, 1)}
		disk.full.Store(true)
		ended := make(chan error, 1)
		go func() {
			_, _, err := follower.startClientWithRetry(testNetworkId)
			ended <- err
		}()
		for _, wait := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute} {
			synctest.Wait()
			select {
			case err := <-ended:
				t.Fatalf("a full disk ended the follower's start: %v", err)
			default:
			}
			requireRoomWait(t, clock, wait)
			status := follower.Status()
			if status.State != SidecarConfigFollowerCatchingUp || status.Reason != sidecarConfigDiskFullReason || !status.FailingSince.Equal(started) {
				t.Fatalf("on a full disk the follower says %+v, failing since %s", status, started)
			}
			clock.Advance(wait)
		}
		synctest.Wait()

		disk.full.Store(false)
		follower.FollowNow()
		synctest.Wait()
		if _, inUse := device.StorageStoreRefs(); !bytes.Equal(inUse.GenesisSha256, chain) {
			t.Fatalf("with room again, asked for the log, the store in use is %+v", inUse)
		}
		// the island itself is not open here
		if reason := follower.Status().Reason; reason == sidecarConfigDiskFullReason {
			t.Fatalf("with room again the follower still says %q", reason)
		}
		cancel()
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Fatalf("the ended follower: %v", err)
		}
	})
}

// api's answers to a client whose disk has no room to lay a page out.
type testRoomProjection struct {
	ConfigProjectionReader
	full atomic.Bool
}

func (self *testRoomProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if self.full.Load() {
		return nil, storeFault(syscall.ENOSPC)
	}
	return self.ConfigProjectionReader.ReadConfigProjection(ctx, after)
}

// A client that already runs reads the log again within a minute of its disk having room, not the hour its waits double
// up to for a log it cannot reach.
func TestConfigClientReadsAgainSoonAfterAFullDisk(t *testing.T) {
	world := newTestConfigClientWorld(t)
	started := world.clock.Now()
	projection := &testRoomProjection{ConfigProjectionReader: world.projection}
	projection.full.Store(true)
	client := world.clientWith(nil, func(args *ConfigClientArgs) { args.Projection = projection })
	for _, wait := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute} {
		requireRoomWait(t, world.clock, wait)
		if since, err := client.followFailing(); !since.Equal(started) || !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("the follows fail since %s: %v, want since %s", since, err, started)
		}
		world.clock.Advance(wait)
	}
	requireRoomWait(t, world.clock, time.Minute)
	projection.full.Store(false)
	world.clock.Advance(time.Minute)
	world.caughtUp(client)
	requireRoomWait(t, world.clock, time.Hour)
	if since, err := client.followFailing(); !since.IsZero() || err != nil {
		t.Fatalf("a client that read the log again fails since %s: %v", since, err)
	}
}
