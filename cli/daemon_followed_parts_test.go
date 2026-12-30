// What the daemon builds over a network's config follower, and builds again: the bridge, with the approval gate that
// comes with it, after a build that failed, on the follower that takes another's place, and never for a device that left.

package cli

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A build of the network's bridge that fails as its follower stands is tried again by the daemon itself, and the
// network's approval gate comes with the one that succeeds. Before this the gate waited for the next `ur tun`.
func TestDaemonBuildsABridgeAgainAfterAFailure(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)

	refused := errors.New("the bridge does not build yet")
	built := make(chan error, 4)
	again, release := make(chan struct{}), make(chan struct{})
	build := newUrBridgeBuild(&urBridgeBuildArgs{
		StateDirectory: t.TempDir(), Settings: sidecar.DefaultSidecarSettings(), Log: sidecar.NewNoopLogger(),
	})
	count := 0
	settings := testUrTunSettings()
	settings.FollowRetryInterval = time.Millisecond
	bridges := newUrBridgeDaemon(world.ctx, &urBridgeDaemonArgs{
		Instance: "again",
		System:   world.system,
		Settings: settings,
		Build: func(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*urBridgeNetwork, error) {
			// under the daemon's operationLock
			count += 1
			if count == 1 {
				return nil, refused
			}
			close(again)
			<-release
			return build(ctx, networkId, running)
		},
		OnFollowBuilt: func(networkId sidecar.Id, err error) { built <- err },
	})
	t.Cleanup(bridges.close)
	bridges.follow(running, running.ConfigFollower())
	next := func() error {
		t.Helper()
		select {
		case err := <-built:
			return err
		case <-world.ctx.Done():
			t.Fatal("no build came")
			return nil
		}
	}
	if err := next(); !errors.Is(err, refused) {
		t.Fatalf("the first build: %v", err)
	}
	select {
	case <-again:
	case <-world.ctx.Done():
		t.Fatal("the daemon left the bridge unbuilt")
	}
	if _, err := running.ApprovalGate(); err == nil {
		close(release)
		t.Fatal("an approval gate stands without its bridge")
	}
	close(release)
	if err := next(); err != nil {
		t.Fatalf("the second build: %v", err)
	}
	if _, err := running.ApprovalGate(); err != nil {
		t.Fatalf("the network's approval gate: %v", err)
	}
}

// The follower a device's joining of another store starts has the parts over the one before it ended and built again,
// the bridge and its approval gate among them, since a closed follower answers neither. And a device that leaves takes
// its bridge with it.
func TestDaemonFollowsAJoinedStoreAndADeviceThatLeaves(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	networkId := network.NetworkId()
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)

	followers := []*sidecar.SidecarConfigFollower{}
	ends := 0
	parts := &urFollowedParts{running: running, start: func(follower *sidecar.SidecarConfigFollower) func() {
		followers = append(followers, follower)
		world.bridges.follow(running, follower)
		return func() { ends += 1 }
	}}
	first := running.ConfigFollower()
	parts.follow(first)
	before := world.awaitFollowBuilt(network)
	firstGate, err := running.ApprovalGate()
	if err != nil {
		t.Fatal(err)
	}
	// what is current stays
	world.bridges.endStale(networkId)
	if world.heldBridges()[networkId] != before || !before.current() {
		t.Fatal("a bridge whose follower stands was ended")
	}

	start, err := urConfigFollowerArgs(running, sidecar.NewNoopLogger(), parts.follow).PrepareStoreJoin()
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	if err := start(); err != nil {
		t.Fatal(err)
	}
	second := running.ConfigFollower()
	if len(followers) != 2 || second == nil || second == first || followers[1] != second || ends != 1 {
		t.Fatalf("the parts followed %d followers and ended %d times", len(followers), ends)
	}
	// a word of the follower before it, come late, changes nothing
	parts.follow(first)
	if len(followers) != 2 || ends != 1 {
		t.Fatal("the parts went back to a closed follower")
	}
	after := world.awaitFollowBuilt(network)
	if after == before || !after.current() || before.current() {
		t.Fatal("the bridge stayed on the closed follower")
	}
	if gate, err := running.ApprovalGate(); err != nil || gate == firstGate {
		t.Fatalf("the approval gate stayed on the closed follower: %v", err)
	}

	hosting := &urDaemonNetwork{
		daemon: world.daemon(running).daemon, bridges: world.bridges, further: running,
		stop: func(running *sidecar.Sidecar) {
			if err := running.CloseAndWait(world.ctx); err != nil {
				t.Error(err)
			}
		},
	}
	// what its record still tries to send as it closes has a limit on the network's clock
	stopTime := passTestTime(world.ctx, world.net)
	err = hosting.stopHosting(networkId)
	stopTime()
	if err != nil {
		t.Fatal(err)
	}
	if len(world.heldBridges()) != 0 {
		t.Fatal("the bridge of a device that left serves on")
	}
}
