//go:build !ios_extension && !sidecar_http

// A service call beside a statement of another program's, whose policy is not installed yet.
package sidecar

import (
	"errors"
	"testing"
	"time"
)

// The moment between a head and its policy is waited out. A device without a policy is refused at once, and one whose
// policy never comes is refused in the end.
func TestServiceCallWaitsForAnInstallingPolicy(t *testing.T) {
	settings := *DefaultOauthSettings()
	settings.ConnectionReadMovedTimeout, settings.ConnectionReadMovedInterval = time.Minute, time.Millisecond
	reads, unread := 0, 0
	component := &ServiceComponent{settings: &settings, clock: RealClock{}, policy: func() (*ComputePolicyView, error) {
		if reads += 1; reads <= unread {
			return nil, ErrComputePolicyUnread
		}
		return NewComputePolicyView(nil, true), nil
	}}
	component.policyInstalling = func() bool { return reads < unread }
	unread = 3
	if view, connect, err := component.connectPolicy(t.Context(), false); err != nil || view == nil || connect == nil || reads != 4 {
		t.Fatalf("a call beside a statement was judged after %d reads: %v", reads, err)
	}
	refused := func(what string, count int) {
		t.Helper()
		if _, _, err := component.connectPolicy(t.Context(), false); ServiceErrorCodeOf(err) != ServiceCodeRefused || !errors.Is(err, ErrComputePolicyUnread) || count != 0 && reads != count {
			t.Fatalf("%s was judged after %d reads: %v", what, reads, err)
		}
	}
	reads, unread = 0, 1000
	component.policyInstalling = func() bool { return false }
	refused("a call on a device without a policy", 2)
	reads, component.policyInstalling = 0, nil
	refused("a call on a device that can't say", 1)
	reads, unread = 0, 1<<30
	settings.ConnectionReadMovedTimeout = 20 * time.Millisecond
	component.policyInstalling = func() bool { return true }
	refused("a call whose policy never comes", 0)
	if reads < 2 {
		t.Fatalf("it was read %d times", reads)
	}
}
