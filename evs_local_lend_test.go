//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A mount whose main holds two commits, a clone of it with one commit more, and git in any directory.
func newTestLentClone(t *testing.T) (*EvsLocalRepo, string, string, func(dir string, args ...string) string) {
	t.Helper()
	git := evsTestGitRunner(t)
	run := func(dir string, args ...string) string {
		t.Helper()
		out, err := git.Run(context.Background(), dir, append([]string{"-c", "user.name=a", "-c", "user.email=a@team.example"}, args...)...)
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	test := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t))
	state := t.TempDir()
	mounts, err := NewEvsMounts(test.client, state, git)
	if err != nil {
		t.Fatal(err)
	}
	repoId := evsTestId("lent repo")
	if _, err := test.client.Repo(repoId).Mount(context.Background(), &EvsMountArgs{}); err != nil {
		t.Fatal(err)
	}
	mount, _ := mounts.Get(repoId)
	work := t.TempDir()
	run("", "init", "--quiet", "--initial-branch=main", work)
	commit := func(dir string, name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat(name+"\n", 100)), 0o644); err != nil {
			t.Fatal(err)
		}
		run(dir, "add", name)
		run(dir, "commit", "--quiet", "-m", name)
	}
	commit(work, "one")
	commit(work, "two")
	run(mount.BareDir, "fetch", "--quiet", work, "main:refs/heads/main")
	clone := filepath.Join(t.TempDir(), "clone")
	run("", "clone", "--quiet", "--no-local", mount.BareDir, clone)
	commit(clone, "own")
	return mount, filepath.Dir(filepath.Dir(mount.BareDir)), clone, run
}

// The objects in the clone's own packs and loose.
func testLentOwnCount(t *testing.T, run func(dir string, args ...string) string, clone string) int {
	t.Helper()
	count := 0
	for line := range strings.Lines(run(clone, "count-objects", "-v")) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), ": ")
		if name == "count" || name == "in-pack" {
			number, err := strconv.Atoi(value)
			if err != nil {
				t.Fatal(err)
			}
			count += number
		}
	}
	return count
}

// An agent may have the daemon mount a clone (ur mount add), and can write its config: the monitor that it names, which git asks
// as it packs what the clone keeps, does not run.
func TestEvsLentCloneRunsNoMonitor(t *testing.T) {
	mount, _, clone, run := newTestLentClone(t)
	marker, program := filepath.Join(t.TempDir(), "ran"), filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho ran >> '"+filepath.ToSlash(marker)+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// git hands it to a shell, to which a backslash isn't part of a name
	run(clone, "config", "core.fsmonitor", filepath.ToSlash(program))
	if lending, err := mount.LendStore(context.Background(), clone); err != nil || !lending.Lent {
		t.Fatalf("it came to %+v, %v", lending, err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Errorf("the daemon ran the clone's monitor: %v", err)
	}
	run(clone, "repack", "-A", "-d", "-l", "-q")
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("a person's own repack doesn't run it, so the test shows nothing: %v", err)
	}
}

// A clone borrows its pushed history, keeps its own commit, loses nothing to a prune after main was forced over on
// another device, and has everything again before the store goes.
func TestEvsLentCloneReadsEveryObject(t *testing.T) {
	mount, network, clone, run := newTestLentClone(t)
	for range 2 {
		if lending, err := mount.LendStore(context.Background(), clone); err != nil || !lending.Lent || lending.KeepsOwn != "" {
			t.Fatalf("it came to %+v, %v", lending, err)
		}
	}
	if count := testLentOwnCount(t, run, clone); count != 3 {
		t.Errorf("the clone holds %d objects of its own, not its one commit's three", count)
	}
	run(clone, "fsck", "--strict", "--connectivity-only")

	// another device forces main over, and a prune runs past every age
	first := run(mount.BareDir, "rev-list", "--max-parents=0", "refs/heads/main")
	last := run(mount.BareDir, "rev-parse", "refs/heads/main")
	run(mount.BareDir, "update-ref", "refs/heads/main", first)
	settings := *mount.sync.client.gitSettings()
	settings.StorePruneAge, settings.StoreForgetAge, settings.Clock = -time.Hour, 0, nil
	upkeep := func() *gitStoreUpkeepResult {
		t.Helper()
		store, err := openGitStore(mount.BareDir, &settings)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		result, err := store.upkeep(context.Background(), &gitStoreUpkeepArgs{prune: true, now: true})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := upkeep(); result.Pruned || result.PrunedCount != 0 || result.ForgottenCount != 0 {
		t.Errorf("a prune under a clone came to %+v", result)
	}
	run(clone, "fsck", "--strict", "--connectivity-only")
	if log := run(clone, "log", "--format=%s"); log != "own\ntwo\none" {
		t.Errorf("the clone's log: %q", log)
	}

	// the same prune takes it once no clone borrows
	if err := returnLentGitStores(network); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(clone, ".git", "objects", "info", "alternates")); !os.IsNotExist(err) {
		t.Errorf("it still borrows: %v", err)
	}
	if result := upkeep(); !result.Pruned || result.PrunedCount == 0 || result.ForgottenCount != 1 {
		t.Errorf("a prune under no clone came to %+v", result)
	}
	if _, err := mount.git.Run(context.Background(), mount.BareDir, "cat-file", "-e", last); err == nil {
		t.Error("the store still holds what nobody reaches")
	}

	// and the clone needs the store no more
	if err := os.RemoveAll(network); err != nil {
		t.Fatal(err)
	}
	run(clone, "fsck", "--strict", "--connectivity-only")
	if log := run(clone, "log", "--format=%s"); log != "own\ntwo\none" {
		t.Errorf("the clone's log without the store: %q", log)
	}
}

// A clone whose disk is away finds everything in the store when it is back within StoreForgetAge, whatever main lost
// meanwhile. One that stays away longer holds up no prune.
func TestEvsLentCloneAwayKeepsTheStore(t *testing.T) {
	mount, _, clone, run := newTestLentClone(t)
	if lending, err := mount.LendStore(context.Background(), clone); err != nil || !lending.Lent {
		t.Fatalf("it came to %+v, %v", lending, err)
	}
	first := run(mount.BareDir, "rev-list", "--max-parents=0", "refs/heads/main")
	run(mount.BareDir, "update-ref", "refs/heads/main", first)
	upkeep := func(forgetAge time.Duration) *gitStoreUpkeepResult {
		t.Helper()
		settings := *mount.sync.client.gitSettings()
		settings.StorePruneAge, settings.StoreForgetAge, settings.Clock = -time.Hour, forgetAge, nil
		store, err := openGitStore(mount.BareDir, &settings)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		result, err := store.upkeep(context.Background(), &gitStoreUpkeepArgs{prune: true, now: true})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	away := clone + "-away"
	if err := os.Rename(clone, away); err != nil {
		t.Fatal(err)
	}
	if result := upkeep(time.Hour); result.Pruned || result.PrunedCount != 0 || result.ForgottenCount != 0 {
		t.Errorf("a prune with the clone away came to %+v", result)
	}
	if err := os.Rename(away, clone); err != nil {
		t.Fatal(err)
	}
	run(clone, "fsck", "--strict", "--connectivity-only")
	if log := run(clone, "log", "--format=%s"); log != "own\ntwo\none" {
		t.Errorf("the clone's log: %q", log)
	}
	if err := os.Rename(clone, away); err != nil {
		t.Fatal(err)
	}
	if result := upkeep(0); !result.Pruned || result.PrunedCount == 0 || result.ForgottenCount != 1 {
		t.Errorf("a prune past the forget age came to %+v", result)
	}
}

// A clone that was moved, and a copy of one, are known by their own directories after a fetch, so a prune past the forget
// age takes nothing they read.
func TestEvsMovedCloneIsFollowed(t *testing.T) {
	mount, network, clone, run := newTestLentClone(t)
	if lending, err := mount.LendStore(context.Background(), clone); err != nil || !lending.Lent {
		t.Fatalf("it came to %+v, %v", lending, err)
	}
	moved, copied := clone+"-moved", clone+"-copied"
	if err := os.Rename(clone, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(copied, os.DirFS(moved)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		for _, dir := range []string{moved, copied} {
			if err := FollowLentClone(context.Background(), filepath.Join(dir, ".git")); err != nil {
				t.Fatal(err)
			}
		}
	}
	registered, err := os.ReadDir(filepath.Join(mount.BareDir, "ur", "worktrees"))
	if err != nil || len(registered) != 3 {
		t.Fatalf("%d clones are registered, not the old folder and the two that stand: %v", len(registered), err)
	}
	// one the store forgot while it was away is known again where it stood
	for _, registration := range registered {
		if err := os.Remove(filepath.Join(mount.BareDir, "ur", "worktrees", registration.Name())); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{moved, copied} {
		if err := FollowLentClone(context.Background(), filepath.Join(dir, ".git")); err != nil {
			t.Fatal(err)
		}
	}
	if registered, err = os.ReadDir(filepath.Join(mount.BareDir, "ur", "worktrees")); err != nil || len(registered) != 2 {
		t.Fatalf("%d clones are registered after the store forgot them, not 2: %v", len(registered), err)
	}
	run(mount.BareDir, "update-ref", "refs/heads/main", run(mount.BareDir, "rev-list", "--max-parents=0", "refs/heads/main"))
	settings := *mount.sync.client.gitSettings()
	settings.StorePruneAge, settings.StoreForgetAge, settings.Clock = -time.Hour, 0, nil
	store, err := openGitStore(mount.BareDir, &settings)
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.upkeep(context.Background(), &gitStoreUpkeepArgs{prune: true, now: true})
	store.Close()
	if err != nil || result.Pruned || result.PrunedCount != 0 {
		t.Errorf("a prune under the two came to %+v, %v", result, err)
	}
	if err := returnLentGitStores(network); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(network); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{moved, copied} {
		run(dir, "fsck", "--strict", "--connectivity-only")
		if log := run(dir, "log", "--format=%s"); log != "own\ntwo\none" {
			t.Errorf("%s's log: %q", filepath.Base(dir), log)
		}
	}
}

// What can't borrow keeps its own copy and says why, and nothing in it changes.
func TestEvsClonesThatKeepTheirOwn(t *testing.T) {
	mount, _, clone, run := newTestLentClone(t)
	root := t.TempDir()
	empty, shallow, partial, linked, other := filepath.Join(root, "empty"), filepath.Join(root, "shallow"), filepath.Join(root, "partial"), filepath.Join(root, "linked"), filepath.Join(root, "other")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	run("", "clone", "--quiet", "--no-local", "--depth=1", mount.BareDir, shallow)
	run("", "clone", "--quiet", "--no-local", mount.BareDir, partial)
	run(partial, "config", "remote.origin.promisor", "true")
	run(clone, "worktree", "add", "--quiet", "--detach", linked)
	run("", "clone", "--quiet", "--shared", clone, other)
	for dir, why := range map[string]string{empty: "", shallow: EvsKeepsOwnShallow, partial: EvsKeepsOwnPartial, linked: EvsKeepsOwnWorktree, other: EvsKeepsOwnBorrows} {
		lending, err := mount.LendStore(context.Background(), dir)
		if err != nil || lending.Lent || lending.KeepsOwn != why {
			t.Errorf("%s came to %+v, %v", filepath.Base(dir), lending, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git", "ur", "store")); err == nil {
			t.Errorf("%s was enrolled", filepath.Base(dir))
		}
	}
}
