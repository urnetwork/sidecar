//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The device's store at each step that moves or removes an object (DESIGN-COMPUTE §52.2; R-JJ-1, JJ-3): stopped at every
// barrier of a settle, a packing, a prune and an erase, another process that reads a borrowing worktree finds its whole
// history, and one that writes to another worktree beside a packing is not kept waiting.

package sidecar_test

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// Stock git's fsck passes over both worktrees at every barrier; the first pack replaced is replaced under a reader and
// a fetch.
func TestStoreHistoryStandsAtEveryStep(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Now())
	age := time.Duration(0)
	world, writer, bundled := newGitStoreWorld(t, func(settings *sidecar.GitSettings) {
		settings.Clock = clock
		settings.StoreLoosePackCount, settings.StoreLooseObjectCount, settings.StorePackCount = 6, 6, 1
		age = settings.StorePruneAge + settings.StorePruneInterval
	})
	dir := writer.Clone()
	push := func(label string, count int) {
		t.Helper()
		for at := range count {
			writer.Commit(dir, fmt.Sprintf("%s %d", label, at), map[string]*string{"a.txt": evsgit.Text(fmt.Sprintf("%s a %d\n", label, at)), "dir/b.txt": evsgit.Text(fmt.Sprintf("%s b %d\n", label, at))})
		}
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the push: %s", out)
		}
	}
	push("first", 4)
	runs := []*gitStoreRun{newGitStoreRun(t, bundled), newGitStoreRun(t, bundled)}
	for _, run := range runs {
		run.run("clone", gitWorldUrl(world))
		run.write("own.txt", "unpushed\n")
		run.run("add", "own.txt")
		run.run("commit", "-m", "unpushed")
	}

	stateLock := sync.Mutex{}
	passed := []string{}
	inside, raced := false, false
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if !strings.HasPrefix(name, "git.store_") && !strings.HasPrefix(name, "git.settle_") && name != "git.fetch_registered" {
			return
		}
		enter := func() (bool, bool) {
			stateLock.Lock()
			defer stateLock.Unlock()
			if inside {
				// a step of the fetch raced below
				return false, false
			}
			racing := name == "git.store_replaced" && !raced
			inside, raced, passed = true, raced || racing, append(passed, name)
			return true, racing
		}
		entered, racing := enter()
		if !entered {
			return
		}
		defer func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			inside = false
		}()
		for _, run := range runs {
			gitStock(t, run.dir, "fsck", "--full", "--strict", "--no-dangling")
		}
		if racing {
			// no lock is held but the packing one, so a reader and a writer go on beside it
			runs[1].run("log", "--oneline")
			runs[1].run("fetch")
		}
	}})
	defer sidecar.SetTestHooks(nil)

	for at := range 3 {
		push(fmt.Sprintf("later %d", at), 3)
		runs[0].run("fetch")
		runs[0].run("merge", "origin/main")
		runs[0].run("push", "origin", "main:side")
		if err := bundled.Client.UpkeepGitStores(t.Context()); err != nil {
			t.Fatal(err)
		}
		clock.Advance(age)
	}
	if err := bundled.Client.UpkeepGitStores(t.Context()); err != nil {
		t.Fatal(err)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	for _, name := range []string{"git.settle_registered", "git.settle_removed", "git.fetch_registered", "git.store_pack", "git.store_index", "git.store_replaced", "git.store_prune"} {
		if !slices.Contains(passed, name) {
			t.Errorf("no step passed %s, of %q", name, slices.Compact(slices.Clone(passed)))
		}
	}
	if !raced {
		t.Error("nothing ran beside a packing")
	}
	for _, run := range runs {
		gitStock(t, run.dir, "fsck", "--full", "--strict", "--no-dangling")
	}
}
