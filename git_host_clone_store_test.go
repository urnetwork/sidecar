//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A lost git store filled again by a host's fetches, on the store tests' clock.

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A store that was lost and made anew has each branch's history again once that branch is fetched, whatever ran before.
// Until then it is pruned as ever, and what the worktree has stays.
func TestGitHostStoreMadeAnewIsFilledByEachBranchsFetch(t *testing.T) {
	ctx := context.Background()
	device := newTestGitHostDevice(t, false)
	clock := &gitStoreTestClock{now: time.Now()}
	device.settings.Clock = clock
	device.source.write("README.md", "one\n")
	device.source.commit("First")
	gitStock(t, device.source.dir, "branch", "side")
	device.source.write("README.md", "two\n")
	device.source.commit("Second")
	gitStock(t, device.source.dir, "switch", "-q", "side")
	device.source.write("side.md", "side\n")
	device.source.commit("Beside")
	device.publish("main:main", "side:side")
	repository, _, err := device.clone("work", "main")
	if err != nil {
		t.Fatal(err)
	}
	repository.Close()
	dir := filepath.Join(device.root, "work")
	command := func(run func(repository *GitRepository) error) {
		t.Helper()
		repository := device.open("work")
		defer repository.Close()
		if err := errors.Join(run(repository), repository.settle(ctx)); err != nil {
			t.Fatal(err)
		}
	}
	fetch := func(branch string) {
		t.Helper()
		command(func(repository *GitRepository) error {
			_, err := repository.Fetch(ctx, []string{branch})
			return err
		})
		gitStock(t, dir, "rev-list", "--objects", "--quiet", "origin/"+branch)
	}
	fetch("side")
	store := device.args("work").place.storeDirectory()
	prune := func(when string) {
		t.Helper()
		clock.now = clock.now.Add(device.settings.StorePruneAge + time.Hour)
		if result, err := gitStoreTestOpen(t, store, device.settings).upkeep(ctx, &gitStoreUpkeepArgs{prune: true, now: true}); err != nil || !result.Pruned {
			t.Errorf("%s: %+v, %v", when, result, err)
		}
	}
	if err := os.RemoveAll(store); err != nil {
		t.Fatal(err)
	}
	command(func(*GitRepository) error { return nil })
	prune("before a fetch")
	fetch("main")
	prune("between the two branches' fetches")
	gitStock(t, dir, "rev-list", "--objects", "--quiet", "origin/main")
	fetch("side")
	prune("after both")
	gitStock(t, dir, "fsck", "--full", "--strict", "--no-dangling")
	if state, err := device.open("work").readBorrowState(); err != nil || len(state.Refill) != 0 {
		t.Errorf("the store still lacks %v, %v", state, err)
	}
}
