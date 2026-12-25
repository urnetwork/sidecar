// What a daemon that started on a full disk opens by itself once there is room.

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The local git tier needs a directory of its own the first time. A disk with no room for it leaves the daemon without
// the tier only until there is: git's http and ssh hear of the mounts then, with no restart.
func TestUrLocalGitTierStartsOnceItsDiskHasRoom(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	newTestUrGit(t, world.ctx)
	const retryInterval = time.Second
	urDaemonClients.RetryInterval = retryInterval
	loaded := make(chan *sidecar.EvsMounts, 1)
	urDaemonClients.MountsLoaded = func(running *sidecar.Sidecar, mounts *sidecar.EvsMounts) { loaded <- mounts }
	// a file where the directory goes stands for the disk that takes none
	taken := filepath.Join(urDaemonClients.StateDirectory, urLocalGitHomeDirectoryName)
	if err := os.WriteFile(taken, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	engines := enginenet.NewEngines(t, world.net, nil)
	network := world.networks[0]
	engines.OpenNetwork(network.NetworkId())
	running := world.host(network, nil)
	world.standing(running, network)
	client, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Mounts(); err == nil {
		t.Fatal("the tier stands with no room for its directory")
	}
	if err := os.Remove(taken); err != nil {
		t.Fatal(err)
	}
	for {
		_, added := world.net.Clock().WatchTimers()
		world.net.Clock().Advance(retryInterval)
		select {
		case mounts := <-loaded:
			if kept, err := client.Mounts(); err != nil || kept != mounts {
				t.Fatalf("the tier served is not the client's: %v", err)
			}
			return
		case <-added:
		case <-world.ctx.Done():
			t.Fatal("the tier does not start though there is room")
		}
	}
}
