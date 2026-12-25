//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// A device whose follower has not read the network's log: failing says for how long its reads have failed, zero for one
// that is at its first.
func newTestLogWaitSidecar(t *testing.T, failing time.Duration) (*Sidecar, *SidecarConfigFollower) {
	t.Helper()
	running := newTestSidecar(t)
	follower := &SidecarConfigFollower{sidecar: running, clock: running.clock, log: NewNoopLogger(),
		state: NewMonitorValue(SidecarConfigFollowerCatchingUp), asked: make(chan struct{}, 1)}
	if 0 < failing {
		follower.reason, follower.failingSince = sidecarConfigDiskFullReason, running.clock.Now().Add(-failing)
	}
	running.configFollower.Store(follower)
	return running, follower
}

// A call waits for the log as long as it may come, says after a moment that it waits and why, asks for a read now, and
// waits shortly for a log that this device has long failed to read. None of it is the request's own work.
func TestDaemonLogWaitIsSaidAndBounded(t *testing.T) {
	for _, test := range []struct {
		name    string
		failing time.Duration
		// when the follower refuses the log, zero for never
		refuses time.Duration
		waits   time.Duration
		says    *DaemonLogWait
	}{
		{name: "first read", waits: 20 * time.Second, says: &DaemonLogWait{TimeoutMs: 20000}},
		{name: "a read that ends soon", refuses: 500 * time.Millisecond, waits: 500 * time.Millisecond},
		{name: "a read that ends", refuses: 3 * time.Second, waits: 3 * time.Second, says: &DaemonLogWait{TimeoutMs: 20000}},
		{name: "reads that began to fail", failing: 10 * time.Second, waits: 20 * time.Second,
			says: &DaemonLogWait{TimeoutMs: 20000, Reason: sidecarConfigDiskFullReason}},
		{name: "reads that have long failed", failing: time.Hour, waits: 5 * time.Second,
			says: &DaemonLogWait{TimeoutMs: 5000, Reason: sidecarConfigDiskFullReason}},
	} {
		synctest.Test(t, func(t *testing.T) {
			running, follower := newTestLogWaitSidecar(t, test.failing)
			said := []*DaemonLogWait{}
			call := &DaemonCall{SessionDone: make(chan struct{}), Notify: func(method string, params any) error {
				if method != DaemonLogWaitMethod {
					return fmt.Errorf("%s says %s", test.name, method)
				}
				said = append(said, params.(*DaemonLogWait))
				return nil
			}}
			// a request that may work for two seconds
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			bound := newDaemonRequestBound(RealClock{}, 2*time.Second, cancel)
			defer bound.end()
			if 0 < test.refuses {
				// each wait here is on the bubble's clock, which moves once everything in the bubble waits
				RealClock{}.AfterFunc(test.refuses, func() { follower.state.Set(SidecarConfigFollowerRefused) })
			}
			started := time.Now()
			if err := running.AwaitLogStanding(withDaemonCall(withDaemonRequestBound(ctx, bound), call), nil); err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			if waited := time.Since(started); waited != test.waits {
				t.Fatalf("%s: waited %s, want %s", test.name, waited, test.waits)
			}
			synctest.Wait()
			if len(said) != 0 && test.says == nil || test.says != nil && (len(said) != 1 || *said[0] != *test.says) {
				t.Fatalf("%s: the caller heard %d waits, want %+v", test.name, len(said), test.says)
			}
			if len(follower.asked) != 1 {
				t.Fatalf("%s: the log was not asked for", test.name)
			}
			// the request's own two seconds begin only now
			<-RealClock{}.After(1900 * time.Millisecond)
			synctest.Wait()
			if ctx.Err() != nil {
				t.Fatalf("%s: the wait took the request's own time", test.name)
			}
			<-RealClock{}.After(200 * time.Millisecond)
			synctest.Wait()
			if ctx.Err() == nil {
				t.Fatalf("%s: the request has no bound after the wait", test.name)
			}
		})
	}
}

// A person who stops the command ends its wait at once, and the call is told, so what it was to do is not done.
func TestDaemonLogWaitEndsWithItsCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		running, follower := newTestLogWaitSidecar(t, 0)
		left := make(chan struct{})
		ctx := withDaemonCall(t.Context(), &DaemonCall{SessionDone: left})
		RealClock{}.AfterFunc(3*time.Second, func() { close(left) })
		started := time.Now()
		if err := running.AwaitLogStanding(ctx, nil); !errors.Is(err, errDaemonCallerLeft) || time.Since(started) != 3*time.Second {
			t.Fatalf("a caller that left after 3 s: %v after %s", err, time.Since(started))
		}
		// the log stands as the caller leaves: still nobody to act for
		RealClock{}.AfterFunc(time.Second, func() { follower.state.Set(SidecarConfigFollowerRefused) })
		if err := running.AwaitLogStanding(ctx, nil); !errors.Is(err, errDaemonCallerLeft) {
			t.Fatalf("a caller that had left: %v", err)
		}
		// no call: a git session, whose end is its context's
		ended, end := context.WithCancel(t.Context())
		end()
		follower.state.Set(SidecarConfigFollowerCatchingUp)
		if err := running.AwaitLogStanding(ended, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("an ended session's wait: %v", err)
		}
		if err := newTestSidecar(t).AwaitLogStanding(t.Context(), nil); err != nil {
			t.Fatalf("a device that follows no log waits: %v", err)
		}
	})
}

// What a person reads of a log this device has not read says what stops it.
func TestConfigFollowerUnreadReasonNamesWhatStopsIt(t *testing.T) {
	_, follower := newTestLogWaitSidecar(t, 0)
	require := func(what string, want string) {
		t.Helper()
		if got := follower.UnreadReason(); got != want {
			t.Fatalf("%s: %q, want %q", what, got, want)
		}
	}
	require("the first read", "it is reading it now, so ask again in a moment")
	follower.moveToFailing(SidecarConfigFollowerCatchingUp, "waiting for the store of the log: away")
	require("an unreachable store", "waiting for the store of the log: away")
	follower.client = &ConfigClient{wake: make(chan struct{}, 1), position: NewMonitorValue(uint64(0))}
	follower.client.noteFollowed(storeFault(syscall.ENOSPC))
	require("a disk that filled while the log was read", sidecarConfigDiskFullReason)
	follower.moveTo(SidecarConfigFollowerRefused, "another genesis")
	require("a refused log", "the network's log is refused here: another genesis")
	follower.state.Set(SidecarConfigFollowerStanding)
	require("a log that stands", "")
}
