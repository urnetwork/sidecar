package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Every way a get fails names its cause and what to do next, and an error that is none of them stands as it is.
func TestUrShareGetErrorNamesTheNextStep(t *testing.T) {
	for _, c := range []struct {
		err  error
		next string
	}{
		{err: sidecar.ErrShareStopped, next: "ur share get again"},
		{err: sidecar.ErrShareMismatch, next: "ur share get again"},
		{err: sidecar.ErrShareRefused, next: "ur share get again"},
		{err: fmt.Errorf("%w: no space left on device", sidecar.ErrShareOutput), next: "make room for it, and ur share get again"},
		{err: &net.OpError{Op: "dial", Net: "ur", Err: &sidecar.SocketCodeError{Err: sidecar.ErrSocketNoListener}}, next: "ask the sharer"},
		{err: sidecar.ErrShareSpent, next: "ask the sharer for a new link"},
		{err: sidecar.ErrShareChanged, next: "ask the sharer for a new link"},
		{err: sidecar.DaemonSocketSessionError(&sidecar.DaemonSocketSessionAnswer{Status: sidecar.DaemonSocketSessionNoNetwork}), next: "the sharer's network"},
	} {
		got := urShareGetError(c.err)
		if !errors.Is(got, c.err) || !strings.HasPrefix(got.Error(), c.err.Error()+": ") || !strings.Contains(got.Error(), c.next) {
			t.Errorf("%v: a person reads %q", c.err, got)
		}
	}
	if other := errors.New("the dial failed"); urShareGetError(other) != other {
		t.Error("another error was changed")
	}
}
