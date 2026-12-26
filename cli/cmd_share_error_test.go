package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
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

// ur share get itself says what to do next, both where no stream opens and where the stream ends short of the file.
func TestUrShareGetSaysWhatToDoNext(t *testing.T) {
	token, secret := sidecar.NewShareCredentials()
	linkText := sidecar.FormatShareLink("abcdefghij", token, sidecar.NewId(), secret)
	get := func(open func(ctx context.Context, hello *sidecar.DaemonHello) (sidecar.DaemonSessionStream, func(), error)) (int, string) {
		cli, _, stderr := newTestUrCli("/nonexistent")
		cli.openSocketSession = open
		code := cli.main(t.Context(), []string{"ur", "share", "get", linkText, filepath.Join(t.TempDir(), "got.bin")})
		return code, stderr.String()
	}

	code, said := get(func(context.Context, *sidecar.DaemonHello) (sidecar.DaemonSessionStream, func(), error) {
		return nil, nil, sidecar.DaemonSocketSessionError(&sidecar.DaemonSocketSessionAnswer{Status: sidecar.DaemonSocketSessionNoNetwork})
	})
	if code == urExitOk || !strings.Contains(said, "a link works only on devices of the sharer's network") {
		t.Errorf("with no stream: exit %d, %q", code, said)
	}

	near, far := testUrSocketPair(t)
	go func() {
		defer far.Close()
		// the getter's header, then an ok of a size and hash the sharer leaves before
		if _, err := io.ReadFull(far, make([]byte, 57)); err == nil {
			far.Write(append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 9}, bytes.Repeat([]byte{7}, 32)...))
		}
	}()
	code, said = get(func(context.Context, *sidecar.DaemonHello) (sidecar.DaemonSessionStream, func(), error) {
		return near, func() { near.Close() }, nil
	})
	if code == urExitOk || !strings.Contains(said, sidecar.ErrShareStopped.Error()+": ur share get again resumes it") {
		t.Errorf("with the sharer gone: exit %d, %q", code, said)
	}
}
