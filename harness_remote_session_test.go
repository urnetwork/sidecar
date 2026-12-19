//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// A real signed person header on an in-memory link. Each endpoint has
// its own admission check. The host owns one registration.
func testRemoteSession(t *testing.T, handle HarnessRemoteHandler, grant *atomic.Bool, attached *atomic.Int32) (*HarnessRemoteSession, <-chan error) {
	t.Helper()
	header := testHarnessManageVerifiedHeader(t, HarnessAttachModeCarried, HarnessPersonOrigin())
	caller, receiver := NewHarnessAttachPipe(header, nil)
	authorize := func(want HarnessAttachLink) func(context.Context, HarnessAttachLink, Id) error {
		return func(ctx context.Context, link HarnessAttachLink, peer Id) error {
			if peer != header.SidecarId || link != want || (want == receiver && !grant.Load()) {
				return ErrHarnessRpcRefused
			}
			return ctx.Err()
		}
	}
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- ServeHarnessRemoteSession(t.Context(), &HarnessRemoteSessionArgs{Link: receiver, Authorize: authorize(receiver)}, handle)
	}()
	session, err := NewHarnessRemoteSession(t.Context(), &HarnessRemoteSessionArgs{
		Link: caller, Authorize: authorize(caller),
		OnOpen: func(_ *HarnessRemoteSession) (func(), error) {
			attached.Add(1)
			return func() { attached.Add(-1) }, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		session.Close()
		<-done
	})
	return session, done
}

// A revoked grant withholds the result of work already started. The
// caller detaches the registration and cannot submit a later operation.
func TestHarnessRemoteSessionGrant(t *testing.T) {
	var granted atomic.Bool
	var attached, handled atomic.Int32
	granted.Store(true)
	session, done := testRemoteSession(t, func(ctx context.Context, cmd *HarnessRpcCommand) (*HarnessRpcResponse, error) {
		if cmd.Origin == nil || cmd.Origin.Kind != HarnessOriginPerson || cmd.Type != HarnessRpcGetState {
			return nil, ErrHarnessRpcRefused
		}
		if handled.Add(1) == 2 {
			granted.Store(false)
		}
		return NewHarnessRpcSuccess(cmd.Id, cmd.Type, "state")
	}, &granted, &attached)
	if attached.Load() != 1 {
		t.Fatal("missing host registration")
	}
	other := NewHarnessRpcCommand("other", HarnessRpcGetState)
	if err := other.SetField("agent", "another"); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Call(t.Context(), other); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("a session command selected a different agent", err)
	}
	answer, err := session.Call(t.Context(), NewHarnessRpcCommand("one", HarnessRpcGetState))
	if err != nil || !answer.Success || string(answer.Data) != "\"state\"" || handled.Load() != 1 {
		t.Fatal("authorized response", answer, err)
	}
	answer, err = session.Call(t.Context(), NewHarnessRpcCommand("two", HarnessRpcGetState))
	if !errors.Is(err, ErrHarnessRpcClosed) || answer != nil || !errors.Is(<-done, ErrHarnessRpcRefused) {
		t.Fatal("released the result despite a revoked grant", answer, err)
	}
	session.Close()
	if attached.Load() != 0 || handled.Load() != 2 {
		t.Fatal("unexpected registration or dispatch after revocation")
	}
}

// The receiver checks a carried person's identity before accepting even
// the native handshake. The host never sees an operation on a run's link.
func TestHarnessRemoteSessionPersonOnly(t *testing.T) {
	for _, header := range []*HarnessAttachHeader{
		HarnessAttachUnknownHeader(NewId()),
		{SidecarId: NewId(), Mode: HarnessAttachModeCarried, Origin: HarnessRunOrigin(NewId(), NewId(), false)},
		{SidecarId: NewId(), Mode: HarnessAttachModeStamped},
		{Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
	} {
		caller, receiver := NewHarnessAttachPipe(header, nil)
		args := &HarnessRemoteSessionArgs{
			Link: receiver, Authorize: func(context.Context, HarnessAttachLink, Id) error { return nil },
		}
		caller.Close()
		err := ServeHarnessRemoteSession(t.Context(), args, func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error) {
			t.Fatal("dispatched outside the person's link")
			return nil, nil
		})
		if !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatal("unexpected origin accepted", err)
		}
	}
}

// Cancel while one response is pending. A canceled waiter does not close
// the active request. Canceling that request interrupts the blocking read.
func TestHarnessRemoteSessionCancellation(t *testing.T) {
	var granted atomic.Bool
	var attached atomic.Int32
	granted.Store(true)
	entered, release := make(chan struct{}), make(chan struct{})
	session, _ := testRemoteSession(t, func(ctx context.Context, cmd *HarnessRpcCommand) (*HarnessRpcResponse, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return NewHarnessRpcSuccess(cmd.Id, cmd.Type, "late")
	}, &granted, &attached)
	defer close(release)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	answer := make(chan error, 1)
	go func() {
		_, err := session.Call(ctx, NewHarnessRpcCommand("one", HarnessRpcGetState))
		answer <- err
	}()
	select {
	case <-entered:
	case err := <-answer:
		t.Fatal("first call did not reach the receiver", err)
	}
	waiter, stop := context.WithCancel(t.Context())
	stop()
	if _, err := session.Call(waiter, NewHarnessRpcCommand("two", HarnessRpcGetState)); !errors.Is(err, context.Canceled) || attached.Load() != 1 {
		t.Fatal("waiting cancellation ended the active call", err)
	}
	cancel()
	if err := <-answer; !errors.Is(err, context.Canceled) {
		t.Fatal("the pending read did not cancel", err)
	}
	if _, err := session.Call(t.Context(), NewHarnessRpcCommand("next", HarnessRpcGetState)); err == nil {
		t.Fatal("reused the canceled session")
	}
}
