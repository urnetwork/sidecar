// What a daemon that started on a full disk opens by itself once there is room.

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// A start of the local git tier that comes after its network's clients ended, as a retry does while the device joins its
// network's own store, tells git's http and ssh of no mounts: those of the clients made after them are served by then.
func TestUrLocalGitTierOfEndedClientsIsServedNoMore(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	newTestUrGit(t, world.ctx)
	loaded := make(chan *sidecar.EvsMounts, 2)
	urDaemonClients.MountsLoaded = func(running *sidecar.Sidecar, mounts *sidecar.EvsMounts) { loaded <- mounts }
	engines := enginenet.NewEngines(t, world.net, nil)
	network := world.networks[0]
	engines.OpenNetwork(network.NetworkId())
	running := world.host(network, nil)
	world.standing(running, network)
	client, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	clients, err := urNetworkClientsOf(running)
	if err != nil {
		t.Fatal(err)
	}
	if err := clients.startLocalTier(client, &sidecar.EvsClientArgs{}); err != nil || len(loaded) != 2 {
		t.Fatalf("the tier starts again while its clients run: %v, told %d times", err, len(loaded))
	}
	<-loaded
	<-loaded
	clients.close()
	if err := clients.startLocalTier(client, &sidecar.EvsClientArgs{}); !errors.Is(err, errUrClientsClosed) || len(loaded) != 0 {
		t.Fatalf("the tier of ended clients: %v, told %d times", err, len(loaded))
	}
}

// A mount whose hooks cannot be written takes no push until they can, and holds back no other's opening: the start that
// follows opens a mount whose record was not read before, and git's http and ssh hear of it.
func TestUrLocalGitTierOpensPastHooksItCannotWrite(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	newTestUrGit(t, world.ctx)
	loaded := make(chan *sidecar.EvsMounts, 4)
	urDaemonClients.MountsLoaded = func(running *sidecar.Sidecar, mounts *sidecar.EvsMounts) { loaded <- mounts }
	engines := enginenet.NewEngines(t, world.net, nil)
	network := world.networks[0]
	engines.OpenNetwork(network.NetworkId())
	running := world.host(network, nil)
	world.standing(running, network)
	client, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	clients, err := urNetworkClientsOf(running)
	if err != nil {
		t.Fatal(err)
	}
	gkm, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	args, err := running.EvsClientArgs(gkm, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	record := func(repoId sidecar.Id) {
		writer, err := args.Store.Create("mounts/" + repoId.String())
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		if _, err := writer.Write([]byte("{}")); err != nil {
			t.Fatal(err)
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	mounts, err := client.Mounts()
	if err != nil {
		t.Fatal(err)
	}
	// a mount whose record alone is there is made again with its hooks
	made, first, second := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	record(made)
	if err := clients.startLocalTier(client, args); err != nil {
		t.Fatalf("a mount to make again: %v", err)
	}
	stands, open := mounts.Get(made)
	if !open {
		t.Fatal("a mount that was made again is not open")
	}
	// no folder can stand where the first's hooks go
	hooksDir := strings.Replace(stands.HooksDir, strings.ReplaceAll(made.String(), "-", ""), strings.ReplaceAll(first.String(), "-", ""), 1)
	if hooksDir == stands.HooksDir {
		t.Fatalf("the hooks of %s are in %s", made, hooksDir)
	}
	if err := os.WriteFile(hooksDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	record(first)
	if err := clients.startLocalTier(client, args); err == nil || !strings.Contains(err.Error(), first.String()) {
		t.Fatalf("a mount whose hooks cannot be written: %v", err)
	}
	if _, open := mounts.Get(first); !open {
		t.Fatal("the first mount is not open")
	}
	record(second)
	for range len(loaded) {
		<-loaded
	}
	if err := clients.startLocalTier(client, args); err == nil || !strings.Contains(err.Error(), first.String()) {
		t.Fatalf("the hooks that cannot be written: %v", err)
	}
	if _, open := mounts.Get(second); !open || len(loaded) != 1 {
		t.Fatalf("the second mount is open: %t, told %d times", open, len(loaded))
	}
}

// A clock whose waits of one length the test ends itself.
type testUrRetryClock struct {
	sidecar.RealClock
	interval time.Duration
	// one for each such wait
	waits chan struct{}
	ends  chan time.Time
}

func (self *testUrRetryClock) After(timeout time.Duration) <-chan time.Time {
	if timeout != self.interval {
		return self.RealClock.After(timeout)
	}
	self.waits <- struct{}{}
	return self.ends
}

// Hears the support log's one line as its ring opens.
type testUrRingLog struct {
	sidecar.Logger
	opened chan struct{}
}

func (self *testUrRingLog) Infof(format string, args ...any) {
	if strings.Contains(format, "the support log is on disk") {
		close(self.opened)
	}
}

// A support log whose disk has no room as the daemon starts keeps what happens in memory, answers ur support logs with
// it, and is on disk with all of it once there is room.
func TestUrSupportLogOpensOnceItsDiskHasRoom(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into any directory")
	}
	// a directory that takes nothing stands for the disk
	directory := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(directory, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(directory, 0o700) })
	settings := sidecar.DefaultSidecarSettings()
	clock := &testUrRetryClock{interval: settings.Support.OpenRetryInterval, waits: make(chan struct{}, 8), ends: make(chan time.Time)}
	settings.Clock = clock
	log := &testUrRingLog{Logger: sidecar.NewNoopLogger(), opened: make(chan struct{})}
	var stop func(reason sidecar.SupportLogStopReason)
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		var err error
		if stop, err = startUrSupportLog(daemon, directory, settings, false, true, log); err != nil {
			t.Fatal(err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	next := func() {
		t.Helper()
		select {
		case <-clock.waits:
		case <-ctx.Done():
			t.Fatal("the ring is not tried again")
		}
	}
	if settings.SupportLog == nil {
		t.Fatal("a daemon on a full disk has no support log")
	}
	next()
	shown := func() string {
		t.Helper()
		cli, _, stderr := newTestUrCli(started.socketPath)
		tty := &testTty{}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), []string{"ur", "support", "logs"}); code != urExitOk {
			t.Fatalf("ur support logs: %d, %s", code, stderr.String())
		}
		return tty.written.String()
	}
	shown()
	// still no room, then room
	clock.ends <- time.Time{}
	next()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	clock.ends <- time.Time{}
	select {
	case <-log.opened:
	case <-ctx.Done():
		t.Fatal("the ring does not open though there is room")
	}
	if written := shown(); !strings.Contains(written, "daemon.started") || !strings.Contains(written, "support_log.opened") {
		t.Fatalf("the ring that opened late lacks the daemon's start:\n%s", written)
	}
	stop(sidecar.SupportLogStopReasonClosed)
}
