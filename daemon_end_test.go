//go:build !js && !ios && !android && !sdk_mobile_bind && !windows

// The daemon's end at another ur's word, the hand over to its unit's daemon, and the deletion of a state no daemon has.

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Registers the end method, whose quiet is five seconds, over working.
func registerTestDaemonEnd(t *testing.T, daemon *Daemon, working func() bool) {
	t.Helper()
	if err := daemon.RegisterMethod(daemon.EndMethod(&DaemonEndArgs{Name: "synthetic.end", QuietTimeout: 5 * time.Second, Working: working})); err != nil {
		t.Fatal(err)
	}
}

// Requires that nothing holds the state's lock.
func requireDaemonLockFree(t *testing.T, stateDirectory string) {
	t.Helper()
	lock, err := LockDaemonState(stateDirectory)
	if err != nil || lock == nil {
		t.Fatalf("the ended daemon's lock: %v, %v", lock, err)
	}
	lock.Close()
}

// A daemon asked to end answers and then ends, whatever else it has open, and lets go of the instance. A container is
// refused, and a daemon that no ur spawned does not hand over.
func TestDaemonEndsWhenAsked(t *testing.T) {
	started := startTestDaemon(t, func(settings *DaemonSettings) { settings.Busy = func() bool { return true } })
	registerTestDaemonEnd(t, started.daemon, func() bool { return true })
	other := dialTestDaemon(t, started, DaemonModeControl)
	client := dialTestDaemon(t, started, DaemonModeControl)
	if _, err := LockDaemonState(started.stateDir); !errors.Is(err, ErrDaemonRunning) {
		t.Fatalf("a running daemon's state is locked with %v", err)
	}
	reply := &DaemonEndReply{}
	if err := client.Call(t.Context(), "synthetic.end", &DaemonEndParams{HandOver: true}, false, reply); err != nil || reply.Ends {
		t.Fatalf("a daemon that no ur spawned hands over: %v, %v", reply.Ends, err)
	}
	method, _ := started.daemon.method("synthetic.end")
	if _, err := method.Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, fromContainer: true}}); err == nil {
		t.Error("a container ends the daemon")
	}
	if err := client.Call(t.Context(), "synthetic.end", map[string]any{"synthetic": 1}, false, reply); err == nil {
		t.Error("a field the method does not know is taken")
	}
	select {
	case err := <-started.ran:
		started.ran <- err
		t.Fatalf("the daemon ended before it was asked to: %v", err)
	default:
	}
	if err := client.Call(t.Context(), "synthetic.end", nil, false, reply); err != nil || !reply.Ends {
		t.Fatalf("asked to end: %v, %v", reply.Ends, err)
	}
	client.Close()
	err := <-started.ran
	started.ran <- err
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Call(t.Context(), "synthetic.end", nil, false, reply); err == nil {
		t.Error("another session outlived the daemon")
	}
	requireDaemonLockFree(t, started.stateDir)
}

// A spawned daemon that mail keeps up hands over to its unit's daemon, but not under a person's open session, not within
// five seconds of one and not while a run works in it.
func TestDaemonHandsOverOnceQuiet(t *testing.T) {
	clock, working := newTokenTestClock(), atomic.Bool{}
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock, settings.AutoSpawned = clock, true
		settings.Busy = func() bool { return true }
	})
	daemon := started.daemon
	working.Store(true)
	looked := make(chan struct{}, 1)
	registerTestDaemonEnd(t, daemon, func() bool {
		select {
		case looked <- struct{}{}:
		default:
		}
		return working.Load()
	})
	client := dialTestDaemon(t, started, DaemonModeControl)
	reply := &DaemonEndReply{}
	for range 2 {
		if err := client.Call(t.Context(), "synthetic.end", &DaemonEndParams{HandOver: true}, false, reply); err != nil || !reply.Ends {
			t.Fatalf("a spawned daemon asked to hand over: %v, %v", reply.Ends, err)
		}
	}
	clock.Advance(time.Hour)
	if daemon.closeQuiet(5 * time.Second) {
		t.Fatal("the daemon ended under an open session")
	}
	client.Close()
	awaitTestDaemonSessionCount(t, daemon, 0)
	if daemon.closeQuiet(5 * time.Second) {
		t.Fatal("the daemon ended as a session closed")
	}
	// it looks each five seconds, and a run holds it
	for range 3 {
		advanceUntilSignalled(t, clock, looked, "the daemon looks no more whether it may hand over")
		if err := daemon.ctx.Err(); err != nil {
			t.Fatal("the daemon ended while a run worked in it")
		}
	}
	working.Store(false)
	err := advanceUntilSignalled(t, clock, started.ran, "a quiet daemon did not hand over")
	started.ran <- err
	if err != nil {
		t.Fatal(err)
	}
	if daemon.IdledOut() {
		t.Error("a daemon that its unit's took over from says that nothing used it")
	}
	requireDaemonLockFree(t, started.stateDir)
}

// Moves clock on by five seconds at a time until signalled does, answering what it gave: no wait on clock is for longer,
// so each is reached, and whatever arms the next has the clock moved on again.
func advanceUntilSignalled[T any](t *testing.T, clock *tokenTestClock, signalled <-chan T, absent string) (value T) {
	t.Helper()
	deadline := time.After(time.Minute)
	for {
		// taken before the clock moves, so a wait armed as it does is not left behind
		_, armed := clock.armed.Get()
		clock.Advance(5 * time.Second)
		select {
		case value = <-signalled:
			return value
		case <-armed:
		case <-deadline:
			t.Fatal(absent)
		}
	}
}

// A state is deleted whole under its lock, whose file goes last; one that cannot be deleted whole keeps its lock's file
// and what is left, for another try; and one that is not there is not made.
func TestRemoveDaemonState(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	if lock, err := LockDaemonState(directory); lock != nil || err != nil {
		t.Fatalf("no state: %v, %v", lock, err)
	}
	if err := RemoveDaemonState(directory, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(directory); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("asking for the lock of no state made one: %v", err)
	}
	held := filepath.Join(directory, "store", "held")
	if err := os.MkdirAll(held, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sidecar.json", "store/object", "store/held/object", "zz"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if 0 < os.Geteuid() {
		// a directory whose entries no one may take away
		if err := os.Chmod(held, 0o500); err != nil {
			t.Fatal(err)
		}
		lock, err := LockDaemonState(directory)
		if err != nil {
			t.Fatal(err)
		}
		if err := RemoveDaemonState(directory, lock); err == nil {
			t.Error("a state that could not be deleted reads deleted")
		}
		if _, err := os.Lstat(filepath.Join(directory, daemonLockFileName)); err != nil {
			t.Errorf("the lock's file went before the state: %v", err)
		}
		if err := os.Chmod(held, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	lock, err := LockDaemonState(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveDaemonState(directory, lock); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(directory); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the state is still there: %v", err)
	}
}

// What ended a daemon is told to what it closes under its lock, before Run answers it: the support log's last entry says
// that a daemon failed, and a closed one did not.
func TestDaemonErrIsWhatEndedRun(t *testing.T) {
	for _, failed := range []bool{true, false} {
		var daemon *Daemon
		told := make(chan error, 1)
		started := startTestDaemon(t, func(settings *DaemonSettings) {
			settings.BeforeUnlock = func() { told <- daemon.Err() }
		})
		daemon = started.daemon
		if failed {
			daemon.listener.Close()
		} else {
			daemon.Close()
		}
		err := <-started.ran
		started.ran <- err
		if at := <-told; (err != nil) != failed || !errors.Is(at, err) {
			t.Errorf("failed %v: Run answers %v, and what it closes is told %v", failed, err, at)
		}
	}
}

// A daemon that opened the lock's file just before a purge deleted it holds nothing once it locks it: with it, it would
// serve beside the next daemon, which makes and locks a new file. It takes the new one instead, or finds it held.
func TestDaemonLocksNoFileAPurgeDeleted(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	purge, err := acquireDaemonLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, daemonLockFileName)
	opened, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if current, err := lockDaemonFile(opened, path); current || !errors.Is(err, ErrDaemonRunning) {
		t.Fatalf("the lock a purge holds: %v, %v", current, err)
	}
	if err := RemoveDaemonState(directory, purge); err != nil {
		t.Fatal(err)
	}
	if current, err := lockDaemonFile(opened, path); current || err != nil {
		t.Fatalf("a deleted lock file is the instance's: %v, %v", current, err)
	}
	next, err := acquireDaemonLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if current, err := lockDaemonFile(opened, path); current || err != nil {
		t.Fatalf("a deleted lock file is the next daemon's: %v, %v", current, err)
	}
	if _, err := acquireDaemonLock(directory); !errors.Is(err, ErrDaemonRunning) {
		t.Fatalf("a second daemon beside the next one: %v", err)
	}
}
