//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !windows

// The instance lock of a daemon that starts while a purge ends.

package sidecar

import (
	"errors"
	"path/filepath"
	"testing"
)

// A purge deletes the lock's file after a starting daemon opened it and before the daemon locks it: the daemon takes the
// lock of the file it makes anew, which the next daemon finds held.
func TestDaemonTakesItsLockAgainPastAPurge(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	purge, err := acquireDaemonLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	openCount := 0
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name != "daemon_lock.opened" {
			return
		}
		if key != "" {
			t.Errorf("the barrier names %q, and a barrier's key holds no path (I-13)", key)
		}
		openCount += 1
		if openCount == 1 {
			if err := RemoveDaemonState(directory, purge); err != nil {
				t.Error(err)
			}
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	held, err := acquireDaemonLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if openCount != 2 {
		t.Errorf("the lock's file was opened %d times, want again after the purge", openCount)
	}
	if second, err := acquireDaemonLock(directory); !errors.Is(err, ErrDaemonRunning) {
		if err == nil {
			second.Close()
		}
		t.Fatalf("a second daemon beside the one that met the purge: %v", err)
	}
}
