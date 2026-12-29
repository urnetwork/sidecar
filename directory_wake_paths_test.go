//go:build !sidecar_http && !ios_extension

// What wakes a closed phone that keeps the whole directory, and the upkeep that waits for its person: the directory
// client's own part, which every build of it has. A phone that keeps no copy is directory_notice_wake_test.go's.

package sidecar_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A phone that keeps the whole directory is woken, while its app is closed, for what it leases while it is open: the targets
// it decides, and its own request until that is closed. A device that is suspended or removed is woken for none of it, and
// one that hasn't read the directory yet reads it first rather than let its request's lease go.
func TestDirectoryWakePathsAreWhatAnOpenDeviceLeases(t *testing.T) {
	env := newTestDecideEnv(t)
	repoPrefix, err := sidecar.DirectoryNoticePrefix(&protocol.RequestTarget{RepoId: env.repoId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	filed := env.mustFile(env.requester, env.ask())
	paths := func(device *testDirectoryDevice) []string {
		t.Helper()
		directoryId, paths, err := device.client.Requests().WakePathsForTest(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if want, _ := device.client.DirectoryId(); directoryId != want {
			t.Fatalf("paths of the directory %s", directoryId)
		}
		for _, path := range paths {
			if !sidecar.DirectoryLeasePathAllowed(path) {
				t.Fatalf("a phone would be woken for %q", path)
			}
		}
		return paths
	}
	if got := paths(env.approver); !slices.Contains(got, repoPrefix) || slices.Contains(got, filed.NoticePath) {
		t.Fatalf("the approver's phone is woken for %v", got)
	}
	// its first read in this process is its own
	if got := paths(env.requester); !slices.Contains(got, filed.NoticePath) || slices.Contains(got, repoPrefix) {
		t.Fatalf("the requester's phone is woken for %v", got)
	}
	// filed as the app is about to be closed: no sync reads it back first
	told := 0
	env.requester.client.Requests().FollowWakePathsForTest(func(ctx context.Context) { told += 1 })
	later := env.mustFile(env.requester, env.ask())
	if got := paths(env.requester); told != 1 || !slices.Contains(got, later.NoticePath) || !slices.Contains(got, filed.NoticePath) {
		t.Fatalf("after a second request the phone is woken for %v, told %d times", got, told)
	}
	env.mustDecide(env.approver, filed.RequestId, true)
	env.upkeep(env.requester)
	env.requester.mustSync(t)
	if got := paths(env.requester); slices.Contains(got, filed.NoticePath) || !slices.Contains(got, later.NoticePath) {
		t.Fatalf("the requester's phone is woken for %v, want the open request alone", got)
	}

	admission := env.world.directoryFixture.Sidecars[env.approver.writer.sidecarId]
	admission.SuspendedAt = env.world.directoryAuth.Tip().Pin().GetVersion() + 1
	env.world.publish()
	if got := paths(env.approver); len(got) != 0 {
		t.Fatalf("a suspended device's phone is woken for %v", got)
	}
	admission.SuspendedAt, admission.RevokedAt = 0, env.world.directoryAuth.Tip().Pin().GetVersion()+1
	env.world.publish()
	if got := paths(env.approver); len(got) != 0 {
		t.Fatalf("a removed device's phone is woken for %v", got)
	}
}

// While a wake alone lets the phone run, its loop reads the directory and writes nothing there: the upkeep comes with a read
// of its own once the person is back.
func TestDirectoryUpkeepWaitsForThePerson(t *testing.T) {
	world := newTestDirectoryWorldOn(t, testDirectoryOnFakes, nil)
	reader := world.reader(nil)
	upkeep := make(chan struct{}, 8)
	reader.client.AddSyncHookForTest(func(ctx context.Context) { upkeep <- struct{}{} })
	woken := sidecar.NewMonitorValue(true)
	reader.client.HoldUpkeep(func() (bool, <-chan struct{}) { return woken.Get() })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		reader.client.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	await := func(what string, came <-chan struct{}) {
		t.Helper()
		select {
		case <-came:
		case <-time.After(sidecar.ScaledForTest(10 * time.Second)):
			t.Fatalf("no %s", what)
		}
	}
	await("sync", reader.synced)
	if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if len(upkeep) != 0 {
		t.Fatal("a wake's read wrote")
	}
	woken.Set(false)
	// the read that brings it is a view's, so it waits as one does
	for len(upkeep) == 0 {
		if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(sidecar.DefaultSidecarSettings().Directory.ViewCoalesce)
		select {
		case <-reader.synced:
		case <-time.After(sidecar.ScaledForTest(50 * time.Millisecond)):
		}
	}
	await("upkeep", upkeep)
}
