//go:build !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"testing"
	"time"
)

// Waits until daemon holds count sessions, each open and close raising its activity.
func awaitTestDaemonSessionCount(t *testing.T, daemon *Daemon, count int) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		_, changed := daemon.activity.Get()
		open := func() int {
			daemon.stateLock.Lock()
			defer daemon.stateLock.Unlock()
			return len(daemon.sessions)
		}()
		if open == count {
			return
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("the daemon holds %d sessions, not %d", open, count)
		}
	}
}

// D-UPD-9's idle minute: a unit-run daemon is quiet once no session is open and none has opened or asked for the
// minute, never while a session is open, and a session that closes starts the minute again.
func TestDaemonQuietForAnUpdateRestart(t *testing.T) {
	clock := newTokenTestClock()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock = clock
	})
	daemon := started.daemon
	clock.Advance(time.Minute)
	if !daemon.Quiet(time.Minute) {
		t.Fatal("a daemon with nothing open for a minute is not quiet")
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	awaitTestDaemonSessionCount(t, daemon, 1)
	clock.Advance(2 * time.Hour)
	if daemon.Quiet(time.Minute) {
		t.Fatal("a daemon with a session open is quiet")
	}
	client.Close()
	awaitTestDaemonSessionCount(t, daemon, 0)
	clock.Advance(59 * time.Second)
	if daemon.Quiet(time.Minute) {
		t.Fatal("a daemon whose session closed under a minute ago is quiet")
	}
	clock.Advance(time.Second)
	if !daemon.Quiet(time.Minute) {
		t.Fatal("a daemon a minute past its last session is not quiet")
	}
}
