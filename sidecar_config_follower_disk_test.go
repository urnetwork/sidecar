//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// A config follower that starts with no room on its disk.

import (
	"context"
	"fmt"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device's disk that another program may fill: it takes no new file while it is full.
type configFollowTestDisk struct {
	sidecar.SidecarStoreBackend
	full atomic.Bool
	// one for a file it did not take
	refused chan struct{}
}

// No space, and told, while the disk is full.
func (self *configFollowTestDisk) CreateTemp() (sidecar.SidecarStoreBackendFile, error) {
	if self.full.Load() {
		select {
		case self.refused <- struct{}{}:
		default:
		}
		return nil, syscall.ENOSPC
	}
	return self.SidecarStoreBackend.CreateTemp()
}

// A device on a disk that filled after it stood, whose follower started again there and could not read the log it kept:
// the follower waits retryInterval before its next try. The answer's position is the one the device kept.
func startConfigFollowOnFullDisk(t *testing.T, retryInterval time.Duration) (*configFollowWorld, *sidecar.Sidecar, *configFollowTestDisk, uint64) {
	t.Helper()
	settings := func() *sidecar.SidecarConfigFollowerSettings {
		followerSettings := sidecar.DefaultSidecarConfigFollowerSettings()
		followerSettings.TrustFirstUse = true
		followerSettings.AnchorRetryInterval = retryInterval
		followerSettings.AnchorRetryMaxInterval = max(followerSettings.AnchorRetryMaxInterval, retryInterval)
		followerSettings.DiskRetryMaxInterval = max(followerSettings.DiskRetryMaxInterval, retryInterval)
		followerSettings.ConfigClient = sidecar.DefaultConfigClientSettings()
		followerSettings.ConfigClient.RetainFullTail = true
		return followerSettings
	}
	world := newConfigFollowWorld(t, 1, settings)
	disk := &configFollowTestDisk{SidecarStoreBackend: sidecar.NewSidecarMemoryBackend(), refused: make(chan struct{}, 1)}
	instance, err := world.net.StartInstance("laptop", &sidecartest.TestInstanceArgs{Start: world.follow, Backend: disk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	world.instance = instance
	network := world.networks[0]
	running := world.host(network, nil)
	// a log longer than the client reads in memory
	for index := range 48 {
		network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: network.Header(), RepoId: network.Id(fmt.Sprintf("repo %d", index)).Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		}))
	}
	kept := world.standing(running, network).Pin()
	running.ConfigFollower().Close()

	disk.full.Store(true)
	if err := world.follow(running); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	select {
	case <-disk.refused:
	case <-ctx.Done():
		t.Fatal("the follower asked nothing of the full disk")
	}
	if follower := running.ConfigFollower(); follower.Client() != nil || running.Admitted() {
		t.Fatal("the device judges by a log it could not read")
	}
	return world, running, disk, kept.GetVersion()
}

// A daemon that starts on a full disk can't lay out the log it keeps, so it judges nothing yet. It stands on that log
// by itself once there is room, with no restart: a refusal would have lasted as long as the daemon ran.
func TestConfigFollowerWaitsForRoomToReadTheLogItKeeps(t *testing.T) {
	world, running, disk, kept := startConfigFollowOnFullDisk(t, time.Millisecond)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	disk.full.Store(false)
	stood := make(chan error, 1)
	go func() {
		_, err := running.ConfigFollower().WaitStanding(ctx)
		stood <- err
	}()
	for {
		// each of the follower's waits, as it sets one
		_, added := world.net.Clock().WatchTimers()
		world.net.Clock().Advance(time.Millisecond)
		select {
		case err := <-stood:
			if err != nil {
				t.Fatalf("with room again: %v", err)
			}
			if pin := running.ConfigFollower().Client().Pin(); pin.GetVersion() < kept {
				t.Fatalf("the device stands at %d, below the %d it kept", pin.GetVersion(), kept)
			}
			return
		case <-added:
		}
	}
}

// Once there is room, a person who asks for something of the network gets it at once: the follower they wait for reads
// the log then, not at its next try, which is an hour off here.
func TestConfigFollowerReadsAtOnceForAPersonOnceThereIsRoom(t *testing.T) {
	world, running, disk, kept := startConfigFollowOnFullDisk(t, time.Hour)
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	disk.full.Store(false)
	running.ConfigFollower().FollowNow()
	client, err := running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		t.Fatalf("with room again, asked for the log: %v, %+v", err, running.ConfigFollower().Status())
	}
	if pin := client.Pin(); pin.GetVersion() < kept {
		t.Fatalf("the device stands at %d, below the %d it kept", pin.GetVersion(), kept)
	}
	if status := running.ConfigFollower().Status(); !status.FailingSince.IsZero() || status.Reason != "" {
		t.Fatalf("the follower that stands says %+v", status)
	}
}
