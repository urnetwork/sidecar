//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar_test

// When a device looks after a repo's index with nobody asking: a daemon by its own timer and by hints, a phone only while
// its merge gate is open (repo_index.go).

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A format 2 git repo on a clock the test moves, the device whose index host the test runs, and what pushes files from
// another device, whose own companion push never comes.
func newRepoIndexTimedWorld(t *testing.T) (*evsgit.World, *evsgit.Device, func(message string, files map[string]*string)) {
	t.Helper()
	settings := gitTestWorldSettings(t)
	settings.Format2 = true
	settings.Clock = evsgit.FollowRealTime(t, sidecartest.NewFakeClock(time.Now()), 10*time.Millisecond)
	world := evsgit.NewWorld(t, settings)
	writer, keeper := world.Device("writer", nil), world.Device("keeper", nil)
	dir := writer.Clone()
	return world, keeper, func(message string, files map[string]*string) {
		t.Helper()
		writer.Commit(dir, message, files)
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(out)
		}
	}
}

// A daemon looks a minute after its start and leaves a push younger than 10 minutes to its committer's own companion;
// the next hour's look backfills it. A hint that the repo moved brings the look after it forward to when the push it
// told of is old enough.
func TestRepoIndexUpkeepRunsOnItsOwnTimer(t *testing.T) {
	world, keeper, push := newRepoIndexTimedWorld(t)
	first, second := "First note.\n", "Second note.\n"
	push("Begin", map[string]*string{"notes/one.md": &first})
	settings := sidecar.DefaultRepoIndexSettings()
	daemon := sidecar.RunRepoIndexForTest(t, keeper.Client, keeper.SidecarId, world.RepoId(), true, func() bool { return true })

	daemon.AwaitLook(t, func() { world.Jump(settings.StartWait) })
	if horizon, live := daemon.Indexed(t, sidecar.EvsMainRefName, true, "notes/one.md"); horizon != 0 || len(live) != 0 {
		t.Errorf("a push a minute old is indexed by another than its committer: horizon %d, text of %v", horizon, live)
	}
	daemon.AwaitLook(t, func() { world.Jump(settings.LookInterval) })
	_, found := repoIndexNames(t, keeper, world.RepoId(), true)
	if horizon, live := daemon.Indexed(t, sidecar.EvsMainRefName, true, "notes/one.md"); horizon != found.HeadVersion || len(live) != 1 {
		t.Errorf("an hour on the horizon is %d at head %d, with the text of %v", horizon, found.HeadVersion, live)
	}

	push("Add the second", map[string]*string{"notes/two.md": &second})
	_, found = repoIndexNames(t, keeper, world.RepoId(), true)
	daemon.AwaitHint(t, sidecar.EvsMainRefName, found.HeadVersion, func() { world.Jump(settings.TickInterval) })
	daemon.AwaitLook(t, func() { world.Jump(settings.Backfill.BackfillAge + settings.TickInterval) })
	if horizon, live := daemon.Indexed(t, sidecar.EvsMainRefName, true, "notes/one.md", "notes/two.md"); horizon != found.HeadVersion || len(live) != 2 {
		t.Errorf("after a hint the horizon is %d at head %d, with the text of %v", horizon, found.HeadVersion, live)
	}
}

// A phone does no upkeep while its merge gate is shut, on battery or a metered network, however long it runs. Charging
// on Wi-Fi it merges and backfills nothing: reading a repo's history whole is a desktop's work (DESIGN 11.14).
func TestRepoIndexUpkeepOnAPhoneWaitsForItsMergeGate(t *testing.T) {
	world, keeper, push := newRepoIndexTimedWorld(t)
	note := "A note from the desk.\n"
	push("Begin", map[string]*string{"notes/one.md": &note})
	settings := sidecar.DefaultRepoIndexSettings()
	charging := atomic.Bool{}
	phone := sidecar.RunRepoIndexForTest(t, keeper.Client, keeper.SidecarId, world.RepoId(), false, charging.Load)
	for range 3 {
		phone.AwaitStep(t, func() { world.Jump(settings.LookInterval) })
	}
	if phone.Looked() {
		t.Error("a phone on battery looked at the repo")
	}
	charging.Store(true)
	phone.AwaitLook(t, func() { world.Jump(settings.LookInterval) })
	if horizon, live := phone.Indexed(t, sidecar.EvsMainRefName, true, "notes/one.md"); horizon != 0 || len(live) != 0 {
		t.Errorf("a phone that charges backfilled: horizon %d, text of %v", horizon, live)
	}
}
