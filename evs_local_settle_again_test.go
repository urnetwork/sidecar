//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A local ref that did not follow evs when its version came, a full disk or a git command cut off having stopped it, or
// ConflictBranchCount conflict branches standing (DESIGN-DETAILS 8.2.7), follows at the next replay, though evs has
// nothing new of it and the daemon goes on: a clone or a fetch reads the local ref, and would show the old tip for as
// long as nobody pushes.

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Fails the first settle that reaches point, as a full disk would, answering the error it fails with.
func evsTestFailSettleOnce(t *testing.T, point string) error {
	t.Helper()
	full := errors.New("no space left on device")
	failed := false
	evsLocalApplyKillHook = func(at string) error {
		if at == point && !failed {
			failed = true
			return full
		}
		return nil
	}
	t.Cleanup(func() { evsLocalApplyKillHook = nil })
	return full
}

// The replay after the one whose settle failed brings the local ref to evs's tip.
func TestEvsLocalReplaySettlesARefWhoseSettleFailed(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	c2 := publisher.commit(map[string]string{"a.txt": "two\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	full := evsTestFailSettleOnce(t, "state")
	if err := device.engine.Replay(context.Background(), publisher.ref("main").refId); !errors.Is(err, full) {
		t.Fatalf("the replay on a full disk: %v", err)
	}
	if local := device.local("refs/heads/main"); local == nil || *local != c1 {
		t.Fatalf("main moved to %v though its settle failed", local)
	}
	device.replay("main")
	if local := device.local("refs/heads/main"); local == nil || *local != c2 {
		t.Fatalf("main stays at %v once there is room", local)
	}
	if ref := device.ref("main"); ref.Version != 2 || !evsOidEqual(ref.AppliedTip, &c2) {
		t.Fatalf("the record %+v", ref)
	}
	if conflicts := device.test.eventsOf(SidecarEventEvsConflict); len(conflicts) != 0 {
		t.Fatalf("conflicts %v", conflicts)
	}
}

// Once the person deleted the conflict branch that held a ref at its bound, the next replay settles it: the commits that
// waited on the local ref go to a conflict branch and the local ref follows evs.
func TestEvsLocalReplaySettlesOnceAConflictBranchWent(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c0 := publisher.commit(map[string]string{"a.txt": "zero\n"})
	if _, err := publisher.publish("main", &c0); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.test.client.settings.ConflictBranchCount = 1
	device.replay("main")
	tip := c0
	var local EvsGitOid
	for _, name := range []string{"first", "second"} {
		local = publisher.commit(map[string]string{"a.txt": name + " local\n"}, tip)
		device.hold(local)
		device.moveLocal("refs/heads/main", &local)
		// the publisher keeps the tip it is given, which the next round's commit must not write over
		published := publisher.commit(map[string]string{"a.txt": name + "\n"}, tip)
		if _, err := publisher.publish("main", &published); err != nil {
			t.Fatal(err)
		}
		device.replay("main")
		tip = published
	}
	if at := device.local("refs/heads/main"); at == nil || *at != local || !device.ref("main").SettleStopped {
		t.Fatalf("main at the bound is %v", at)
	}
	branches, err := device.engine.ConflictBranches(context.Background())
	if err != nil || len(branches) != 1 {
		t.Fatalf("the conflict branches %q %v", branches, err)
	}
	device.moveLocal(evsGitBranchPrefix+string(branches[0]), nil)
	device.replay("main")
	if at := device.local("refs/heads/main"); at == nil || *at != tip || device.ref("main").SettleStopped {
		t.Fatalf("main after a branch went is %v", at)
	}
	if branches, err = device.engine.ConflictBranches(context.Background()); err != nil || len(branches) != 1 {
		t.Fatalf("the conflict branches %q %v", branches, err)
	}
	if at := device.local(evsGitBranchPrefix + string(branches[0])); at == nil || *at != local {
		t.Fatalf("the commits that waited are at %v, not %v", at, local)
	}
}

// At a mount's start a ref that does not settle holds back no other, and is told.
func TestEvsLocalStartSettlesPastARefThatFails(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	device := newEvsTestDevice(t, publisher, "device b")
	names := []string{"main", "feature"}
	tips := map[string]EvsGitOid{}
	defer func() { evsLocalApplyKillHook = nil }()
	for _, name := range names {
		first := publisher.commit(map[string]string{"a.txt": name + "\n"})
		if _, err := publisher.publish(name, &first); err != nil {
			t.Fatal(err)
		}
		device.replay(name)
		tips[name] = publisher.commit(map[string]string{"a.txt": name + " two\n"}, first)
		tip := tips[name]
		if _, err := publisher.publish(name, &tip); err != nil {
			t.Fatal(err)
		}
		stopped := errors.New("stopped")
		// once the ref's record has the new tip, and before the settle that would take it
		evsLocalApplyKillHook = func(point string) error {
			if point == "state" {
				return stopped
			}
			return nil
		}
		if err := device.engine.Replay(context.Background(), publisher.ref(name).refId); !errors.Is(err, stopped) {
			t.Fatalf("%s: the replay a stop cut off: %v", name, err)
		}
		evsLocalApplyKillHook = nil
	}
	full := evsTestFailSettleOnce(t, "ref")
	restarted := newEvsGitSyncEngine(device.test.client, device.mount)
	if err := restarted.Start(context.Background()); !errors.Is(err, full) {
		t.Fatalf("the start: %v", err)
	}
	settled := func() int {
		count := 0
		for _, name := range names {
			tip := tips[name]
			if evsOidEqual(device.ref(name).AppliedTip, &tip) {
				count += 1
			}
		}
		return count
	}
	if count := settled(); count != 1 {
		t.Fatalf("%d of 2 refs are settled at a start where one failed", count)
	}
	for _, name := range names {
		if err := restarted.Replay(context.Background(), publisher.ref(name).refId); err != nil {
			t.Fatal(err)
		}
		if at := device.local("refs/heads/" + name); at == nil || *at != tips[name] {
			t.Fatalf("%s is at %v", name, at)
		}
	}
	if count := settled(); count != 2 {
		t.Fatalf("%d of 2 refs are settled after a replay of each", count)
	}
}

// A branch git cannot hold beside one that stands here, as feature/a beside feature, holds back itself alone: its later
// replays end well, so the mount goes on serving the others, and it follows evs once the name is free.
func TestEvsLocalReplayHoldsBackOnlyTheRefGitCannotName(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	device.moveLocal("refs/heads/feature", &c1)
	if _, err := publisher.publish("feature/a", &c1); err != nil {
		t.Fatal(err)
	}
	if err := device.engine.Replay(context.Background(), publisher.ref("feature/a").refId); !evsGitRefused(err) {
		t.Fatalf("the replay of a name git cannot hold: %v", err)
	}
	device.replay("feature/a")
	if local := device.local("refs/heads/feature/a"); local != nil {
		t.Fatalf("feature/a is at %v beside feature", local)
	}
	device.moveLocal("refs/heads/feature", nil)
	device.replay("feature/a")
	if local := device.local("refs/heads/feature/a"); local == nil || *local != c1 {
		t.Fatalf("feature/a is at %v once its name is free", local)
	}
}

// The lock a git stopped in the middle of an update left on a branch holds the branch back only as long as a git that
// runs may hold it: past that it is removed and the branch follows evs, with no restart of the daemon.
func TestEvsLocalUpdatePastALockAStoppedGitLeft(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	c2 := publisher.commit(map[string]string{"a.txt": "two\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	git := device.mount.git
	for _, name := range []string{filepath.Join("refs", "heads", "main.lock"), "packed-refs.lock"} {
		lock := filepath.Join(device.mount.BareDir, name)
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		bound := git.settings.GitCommandTimeout + git.settings.GitLockMargin
		young := git.clock.Now().Add(-bound / 2)
		if err := os.Chtimes(lock, young, young); err != nil {
			t.Fatal(err)
		}
		if removed, err := device.mount.removeOldRefLocks(); err != nil || removed {
			t.Fatalf("%s, which a git may still hold, is removed: %v %v", name, removed, err)
		}
		old := git.clock.Now().Add(-2 * bound)
		if err := os.Chtimes(lock, old, old); err != nil {
			t.Fatal(err)
		}
		if name == "packed-refs.lock" {
			// git takes it only to delete a ref
			if err := device.mount.updateRefs(context.Background(), []string{evsUpdateRefLine("refs/heads/main", nil, &c2)}); err != nil {
				t.Fatalf("a deletion past an old %s: %v", name, err)
			}
		} else {
			device.replay("main")
			if local := device.local("refs/heads/main"); local == nil || *local != c2 {
				t.Fatalf("main past an old %s is %v", name, local)
			}
		}
		if _, err := os.Stat(lock); !os.IsNotExist(err) {
			t.Fatalf("%s is still there: %v", name, err)
		}
	}
}
