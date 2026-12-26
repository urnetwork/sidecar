package cli

// What ur status reads through the daemon's own clients (daemon_status.go), on the composition ur daemon builds: no line
// says that the daemon has no client, the storage is counted with its paths, and an agent's shell gets no path.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestUrStatusReadsTheNetworksStorage(t *testing.T) {
	device := newTestUrRepoDevice(t, urStatusCoverageMethods, urStatusVersionlessMethods, urStatusPathEpochMethods)
	section := func(print func(ctx context.Context, cli *urCli)) string {
		t.Helper()
		cli, stdout, _ := newTestUrCli(filepath.Join(device.git.directory, "s"))
		print(device.world.ctx, cli)
		return stdout.String()
	}

	coverage := section(printUrStatusCoverage)
	if !strings.Contains(coverage, "ur keeps no full copy of a repo on another device yet") || strings.Contains(coverage, "unknown") {
		t.Errorf("the coverage section: %s", coverage)
	}

	clone := filepath.Join(t.TempDir(), "clone")
	device.git.must("", "clone", "-q", device.address, clone)
	device.git.must(clone, "config", "user.name", "first device")
	device.git.must(clone, "config", "user.email", device.running.Identity().ClientId.String()+"@ur.invalid")
	if err := os.WriteFile(filepath.Join(clone, "field-notes.txt"), []byte("counted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	device.git.must(clone, "add", "field-notes.txt")
	device.git.must(clone, "commit", "-q", "-m", "counted")
	device.git.must(clone, "push", "-q", "origin", "HEAD:refs/heads/main")

	if early := section(printUrStatusVersionless); strings.Contains(early, "no evs client") || strings.Contains(early, "reads no storage") {
		t.Errorf("the storage section: %s", early)
	}
	// a read that a loaded machine's store refused for now is tried again after a wait
	stop := passTestTime(device.world.ctx, device.world.net)
	defer stop()
	clients := testUrClientsOf(device.running)
	if _, counting := clients.storageCount.read(clients.now(), func() ([]string, bool) { return nil, false }); counting != nil {
		select {
		case <-counting:
		case <-device.world.ctx.Done():
			t.Fatal("the count never ended")
		}
	}
	if counted := section(printUrStatusVersionless); !strings.Contains(counted, ": counted ") || !strings.Contains(counted, device.repoId.String()) {
		t.Errorf("the storage section after the count: %s", counted)
	}
	if share := device.running.Status().IndexShare; share == nil || share.RepoCount == 0 {
		t.Errorf("the index share the network's line shows: %+v", share)
	}

	// nothing waits for new keys on a network that removed nobody
	if epochs := section(printUrStatusPathEpoch); epochs != "" {
		t.Errorf("the path epoch section: %s", epochs)
	}
}

// A count is made once for all who ask while it runs, stands for urStorageCountKeep, and is made again after that; one
// that didn't reach its end leaves what the last one found.
func TestUrStorageCountIsKept(t *testing.T) {
	count := &urStorageCount{}
	at := time.Date(2026, time.December, 26, 9, 0, 0, 0, time.UTC)
	runs := 0
	release := make(chan struct{})
	first := func() ([]string, bool) {
		runs += 1
		<-release
		return []string{"counted once"}, true
	}
	_, counting := count.read(at, first)
	if _, same := count.read(at, first); counting == nil || same != counting {
		t.Fatal("a second ask while one count runs started another")
	}
	close(release)
	<-counting
	if lines, again := count.read(at.Add(urStorageCountKeep-time.Second), first); again != nil || len(lines) != 1 || runs != 1 {
		t.Fatalf("within its time: %q, %d counts", lines, runs)
	}
	lines, again := count.read(at.Add(urStorageCountKeep), func() ([]string, bool) { return nil, false })
	if again == nil || len(lines) != 1 {
		t.Fatalf("past its time: %q", lines)
	}
	<-again
	if lines, _ := count.held(); len(lines) != 1 || lines[0] != "counted once" {
		t.Fatalf("after a count that was cut short: %q", lines)
	}
}

// The line under ur status and ur storage status names why this computer's own store isn't open, and nothing where it is.
func TestUrStorageNotOpenLines(t *testing.T) {
	if lines := urStorageNotOpenLines(""); lines != nil {
		t.Errorf("an open store: %q", lines)
	}
	seen := map[string]bool{}
	for _, code := range []string{
		sidecar.DaemonStorageNotOpenUnsupported, sidecar.DaemonStorageNotOpenHeld, sidecar.DaemonStorageNotOpenDiskFull,
		sidecar.DaemonStorageNotOpenUnreachable, sidecar.DaemonStorageNotOpenFailed,
	} {
		lines := urStorageNotOpenLines(code)
		if len(lines) != 1 || !strings.HasPrefix(lines[0], "not open:") || seen[lines[0]] {
			t.Errorf("%s: %q", code, lines)
		}
		seen[lines[0]] = true
	}
}
