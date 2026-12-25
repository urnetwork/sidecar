package sidecar

// A read whose answer is lost where the browser's fetch reports failures as text alone.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
)

// A sidecar on a page reaches evs by the browser's fetch, whose failures are text alone: a read whose answer is lost
// there is asked for again as a native device's is, and one its caller or its deadline ended is not (SITE-3).
func TestEvsAnswerLostInABrowser(t *testing.T) {
	failed := func(err error) error {
		return fmt.Errorf("evs read: %w", storeTransportFailure{error: err})
	}
	cut := func(cause error) error {
		return failed(fmt.Errorf("%w: read: %w", ErrEvsReplyCut, cause))
	}
	fetch := errors.New("net/http: fetch() failed: TypeError: Failed to fetch")
	for _, test := range []struct {
		name          string
		err           error
		native, onWeb bool
	}{
		{name: "a failed fetch", err: failed(fetch), onWeb: true},
		{name: "a body the browser saw cut", err: cut(errors.New("network error")), onWeb: true},
		{name: "a body cut at its connection", err: cut(io.ErrUnexpectedEOF), native: true, onWeb: true},
		{name: "a connection that ended", err: failed(io.EOF), native: true, onWeb: true},
		// fetch dials for a page and tells it of no dial, so whatever else failed on the way counts as fetch's one failure does
		{name: "a store no dial reached", err: failed(&net.OpError{Op: "dial", Err: errors.New("refused")}), onWeb: true},
		{name: "a body its caller ended", err: cut(context.Canceled)},
		{name: "a body its deadline ended", err: cut(context.DeadlineExceeded)},
		{name: "a holder's device offline", err: failed(fmt.Errorf("%w: %w", ErrEvsHolderOffline, fetch))},
		{name: "a fetch that is no call to the store", err: fetch},
		{name: "a refusal", err: &EvsError{Status: 503}},
	} {
		if lost := (&evsHttp{}).answerLost(test.err); lost != test.native {
			t.Errorf("%s is a lost answer on a Mac: %t", test.name, lost)
		}
		if lost := (&evsHttp{fetches: true}).answerLost(test.err); lost != test.onWeb {
			t.Errorf("%s is a lost answer on a page: %t", test.name, lost)
		}
	}
}
