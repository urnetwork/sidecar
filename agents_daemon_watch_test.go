//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
)

type testDaemonAgentsSnapshotRepo struct {
	AgentsRepoAccess
	blockFresh func(context.Context) error
}

func (self testDaemonAgentsSnapshotRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if args.Fresh {
		return nil, self.blockFresh(ctx)
	}
	return self.AgentsRepoAccess.List(ctx, args)
}

func testDaemonAgentsBlockSnapshot(env *testAgentsPersonStateEnv) (<-chan struct{}, <-chan error) {
	entered := make(chan struct{})
	ended := make(chan error, 1)
	started := sync.OnceFunc(func() { close(entered) })
	var finished sync.Once
	repo := env.reader.args.Repo
	agentsRepoId := env.world.agentsRepo().repoId
	env.reader.args.Repo = func(repoId Id) AgentsRepoAccess {
		access := repo(repoId)
		if repoId != agentsRepoId {
			return access
		}
		return testDaemonAgentsSnapshotRepo{AgentsRepoAccess: access, blockFresh: func(ctx context.Context) error {
			started()
			var err error
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-env.ctx.Done():
				err = env.ctx.Err()
			}
			finished.Do(func() { ended <- err })
			return err
		}}
	}
	return entered, ended
}

func testDaemonAgentsBeginBlockedWatch(t *testing.T, hub *daemonAgentsHub, env *testAgentsPersonStateEnv) (func(), <-chan error, <-chan error) {
	t.Helper()
	entered, ended := testDaemonAgentsBlockSnapshot(env)
	sessionDone := make(chan struct{})
	disconnect := sync.OnceFunc(func() { close(sessionDone) })
	t.Cleanup(disconnect)
	result := make(chan error, 1)
	go func() {
		_, err := hub.wait(env.ctx, env.reader, sessionDone, "", false)
		result <- err
	}()
	select {
	case <-entered:
	case <-env.ctx.Done():
		t.Fatal("the first watch did not enter its snapshot")
	}
	return disconnect, result, ended
}

func testDaemonAgentsAwaitCanceled(t *testing.T, ctx context.Context, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the disconnected watch returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the disconnected watch stayed blocked")
	}
}

func TestDaemonAgentsWatchStartupDoesNotBlockAnotherNetwork(t *testing.T) {
	hub := newDaemonAgentsHub()
	slow, fast := newTestAgentsPersonStateEnv(t), newTestAgentsPersonStateEnv(t)
	disconnect, result, ended := testDaemonAgentsBeginBlockedWatch(t, hub, slow)
	type answer struct {
		reply *DaemonAgentsWatchReply
		err   error
	}
	other := make(chan answer, 1)
	go func() {
		reply, err := hub.wait(fast.ctx, fast.reader, nil, "", false)
		other <- answer{reply, err}
	}()
	select {
	case got := <-other:
		if got.err != nil || got.reply == nil || got.reply.Cursor == "" {
			t.Fatalf("the other network's first poll returned %+v, %v", got.reply, got.err)
		}
	case <-fast.ctx.Done():
		t.Fatal("the other network could not start its watch")
	}
	t.Cleanup(func() {
		fast.world.timers.Advance(2 * max(fast.world.settings.DaemonWatchWait, fast.world.settings.WatchPassMinInterval))
	})
	select {
	case err := <-ended:
		t.Fatalf("the first snapshot ended before disconnect: %v", err)
	default:
	}
	disconnect()
	testDaemonAgentsAwaitCanceled(t, slow.ctx, result)
	testDaemonAgentsAwaitCanceled(t, slow.ctx, ended)
	hub.stateLock.Lock()
	_, held := hub.watches[slow.reader]
	hub.stateLock.Unlock()
	if held {
		t.Fatal("the disconnected network kept its starting watch")
	}
}

func TestDaemonAgentsWatchStartupWaitsForLastCaller(t *testing.T) {
	hub := newDaemonAgentsHub()
	env := newTestAgentsPersonStateEnv(t)
	disconnect, result, ended := testDaemonAgentsBeginBlockedWatch(t, hub, env)
	other := hub.watchOf(env.reader)
	leave := sync.OnceFunc(func() { hub.leave(other) })
	t.Cleanup(leave)
	disconnect()
	testDaemonAgentsAwaitCanceled(t, env.ctx, result)
	select {
	case err := <-ended:
		t.Fatalf("the shared startup ended while held: %v", err)
	default:
	}
	leave()
	testDaemonAgentsAwaitCanceled(t, env.ctx, ended)
}
