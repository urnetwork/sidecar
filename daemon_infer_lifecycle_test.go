//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// The daemon owns a model pull through the end of its writes, including through idle and explicit shutdown.

package sidecar

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
)

// The instance lock stays held through a canceled pull's cleanup and becomes available afterward.
func TestDaemonDrainsModelPullsBeforeUnlocking(t *testing.T) {
	canceled := make(chan struct{})
	released := make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	defer release()
	pulls := NewInferPulls(t.Context(), func(ctx context.Context, _ string, _ func(*InferPullProgress)) error {
		<-ctx.Done()
		close(canceled)
		<-released
		return ctx.Err()
	}, nil)
	t.Cleanup(pulls.Close)
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.BeforeUnlock = pulls.Close
	})
	pulls.Status("synthetic-model")
	started.daemon.Close()
	select {
	case <-canceled:
	case err := <-started.ran:
		started.ran <- err
		t.Fatalf("daemon returned before canceling the worker: %v", err)
	}
	owner, err := acquireDaemonLock(started.stateDir)
	if owner != nil {
		owner.Close()
	}
	if !errors.Is(err, ErrDaemonRunning) {
		t.Fatalf("a second writer could take the lock during cleanup: %v", err)
	}
	release()
	err = <-started.ran
	started.ran <- err
	if err != nil {
		t.Fatal(err)
	}
	owner, err = acquireDaemonLock(started.stateDir)
	if err != nil {
		t.Fatalf("lock after cleanup: %v", err)
	}
	owner.Close()
}

// A session can start a pull while an older idle check is in flight. The pull also keeps the daemon alive after
// the last session closes. A later idle period exits once the worker has finished.
func TestDaemonStaysUpForUnfollowedModelPull(t *testing.T) {
	clock := newTokenTestClock()
	released := make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	defer release()
	pulls := NewInferPulls(t.Context(), func(ctx context.Context, _ string, _ func(*InferPullProgress)) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-released:
			return nil
		}
	}, nil)
	t.Cleanup(pulls.Close)
	checked := make(chan struct{})
	resume := make(chan struct{})
	resumeIdle := sync.OnceFunc(func() { close(resume) })
	defer resumeIdle()
	var firstCheck sync.Once
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.AutoSpawned = true
		settings.Clock = clock
		settings.BeforeUnlock = pulls.Close
		settings.Busy = func() bool {
			running := pulls.Running()
			firstCheck.Do(func() {
				close(checked)
				<-resume
			})
			return running
		}
	})
	timeout := started.daemon.settings.Local.IdleExitTimeout
	clock.awaitArmed(t, 1)
	clock.Advance(timeout)
	<-checked
	connection, client := net.Pipe()
	defer connection.Close()
	defer client.Close()
	if !started.daemon.openSession(connection) {
		t.Fatal("daemon refused a session during the busy check")
	}
	pulls.Status("synthetic-model")
	started.daemon.closeSession(connection)
	resumeIdle()
	clock.awaitArmed(t, 2)
	clock.Advance(timeout)
	clock.awaitArmed(t, 3)

	release()
	status, err := pulls.Follow(t.Context(), "synthetic-model", nil, func(*InferPullStatus) error { return nil })
	if err != nil || status.State != InferPullDone {
		t.Fatalf("pull after session closed: %+v, %v", status, err)
	}
	clock.Advance(timeout)
	err = <-started.ran
	started.ran <- err
	if err != nil {
		t.Fatal(err)
	}
}
