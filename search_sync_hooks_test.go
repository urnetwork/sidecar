//go:build sidecar_testhooks && !ios_extension

package sidecar

// SEARCH-M10-19's crash schedule (DESIGN-DETAILS 7.6's TestACrashResumesFromThePlan): a round killed at each of its
// barriers, replayed, fetched (a file), tables, swapped and retired, leaves a manifest whose runs and files exist; a
// fresh process over the same store finishes from its plan, and its snapshot is one version of the ref. And a background
// window beside a round that the engine's own loop runs.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// Kills the round at the named barrier of the world's ref, once.
func testSyncKillAt(t *testing.T, world *testSyncWorld, kill string) {
	key := searchSyncBarrierKey(world.repoId, world.refId)
	once := sync.Once{}
	SetTestHooks(&TestHooks{Barrier: func(name string, barrierKey string) {
		if barrierKey != key || name != kill {
			return
		}
		fired := false
		once.Do(func() { fired = true })
		if fired {
			panic(testIndexKill{barrier: name})
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
}

func TestACrashResumesFromThePlan(t *testing.T) {
	for _, barrier := range []string{"search.sync.replayed", "search.sync.fetched", "search.sync.tables", "search.sync.swapped", "search.sync.retired"} {
		world := newTestSyncWorld(t, false)
		world.push(t, evsTestId("writer a"), "a", 1)
		world.round(t)
		world.push(t, evsTestId("writer a"), "a again", 1)
		world.push(t, evsTestId("writer b"), "b", 1)
		world.push(t, evsTestId("writer c"), "c", 1)
		world.sync.args.readPathCount = 1
		testSyncKillAt(t, world, barrier)
		killed := testIndexKilled(func() {
			world.sync.RunRound(context.Background(), world.repoId, world.refId, false)
		})
		SetTestHooks(nil)
		if !killed {
			t.Fatalf("the round never reached %s", barrier)
		}
		// a process start: a cache and an engine afresh over the same store
		cache, err := NewSearchCache(context.Background(), world.cache.instance.Store(&world.cache.networkId), world.cache.settings, world.cache.clock, NewNoopLogger())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cache.Close)
		world.cache.cache = cache
		world.restart(t)
		world.round(t)
		snapshot := world.snapshot(t)
		world.assertOneVersion(t, snapshot)
		head, _ := world.head.ref.store(evsTestId("reader")).Head(context.Background())
		if snapshot.Pin().Version != head.version {
			t.Fatalf("killed at %s, the resumed round reached v%d of v%d", barrier, snapshot.Pin().Version, head.version)
		}
	}
}

// A background window that finds its ref's round running for the engine's loop ends only once that round has, and the
// one its own trigger left due after it, which holds what was pushed meanwhile; and it ends with its context though the
// round goes on.
func TestABackgroundWindowWaitsForTheRunningRound(t *testing.T) {
	for _, ends := range []bool{false, true} {
		world := newTestSyncWorld(t, false)
		world.push(t, evsTestId("writer a"), "a", 1)
		settings := world.cache.settings
		background, err := NewSearchBackground(world.sync, testNewSearchPolicy(t, settings, nil, world.cache.clock, &SearchConditions{DaemonHost: true}), world.cache.cache)
		if err != nil {
			t.Fatal(err)
		}
		reached, release, roundDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
		letGo := sync.OnceFunc(func() { close(release) })
		world.source.beforeFetch[0] = func() {
			close(reached)
			<-release
		}
		world.sync.Trigger(world.repoId, nil, SearchSyncForeground)
		go func() {
			defer close(roundDone)
			world.sync.RunDue(context.Background())
		}()
		<-reached
		// after the running round read the ref's head
		world.push(t, evsTestId("writer b"), "b", 1)

		deadlineCtx, cancelDeadline := context.WithTimeout(context.Background(), time.Hour)
		ctx, cancel := context.WithCancel(deadlineCtx)
		SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
			if name != "search.sync.window.waiting" {
				return
			}
			if ends {
				cancel()
			} else {
				letGo()
			}
		}})
		err = background.RunBackgroundSync(ctx)
		SetTestHooks(nil)
		if ends {
			if !errors.Is(err, context.Canceled) {
				t.Errorf("a window whose context ended answers %v", err)
			}
		} else {
			head, _ := world.head.ref.store(evsTestId("reader")).Head(context.Background())
			if snapshot, snapshotErr := world.sync.Snapshot(world.repoId, world.refId); err != nil || snapshotErr != nil {
				t.Errorf("the window ended before the ref's round did: %v, %v", err, snapshotErr)
			} else {
				if snapshot.Pin().Version != head.version {
					t.Errorf("the window ended with the ref at v%d of v%d", snapshot.Pin().Version, head.version)
				}
				snapshot.Release()
			}
		}
		letGo()
		<-roundDone
		cancel()
		cancelDeadline()
	}
}
