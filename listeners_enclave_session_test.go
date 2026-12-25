//go:build !ios_extension && !sidecar_http && !js

package sidecar

// "map it"'s root session over the real SSH exchange (listeners_enclave_session.go; DESIGN-COMPUTE §26.4's Enclaves,
// §12.8; ENC-1, SCOPE-5), T1: the recipient authenticates a person's root login and gets exactly the map's command, its
// words quoted, once; its exit and output come back; and a route that ends takes the waiting command with it.

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// That session over a test's control route, and the incarnation it serves.
func newTestListenersRootSession(t *testing.T) (*listenersSshRootSession, *testSshControlRoute, Id) {
	t.Helper()
	route := &testSshControlRoute{test: newTestSshCommand(t), t: t}
	incarnationId := route.test.host.device
	return &listenersSshRootSession{
		settings: route.test.caller.local.settings,
		resolve: func(ctx context.Context, asked Id) (sshReviewedRoute, error) {
			if asked != incarnationId {
				return nil, ErrListenersMapNoEntry
			}
			return route, nil
		},
	}, route, incarnationId
}

// A port map's command runs as root in the incarnation the session was opened for. Another incarnation, a route no
// longer current and a word that holds a line's end run nothing.
func TestListenersRootSessionRunsTheMapsCommandAsRoot(t *testing.T) {
	session, route, incarnationId := newTestListenersRootSession(t)
	argv := ListenersMapArgv(protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP, 53, netip.MustParseAddr("10.88.0.2"))
	route.test.backend.check = func(op *sshOperation, streams *sshCommandStreams) error {
		if op.user != "root" || op.operation != "exec" || op.exec.Command != "ur bridge expose :53=10.88.0.2:53 --udp" ||
			op.exec.Cwd != "" || len(op.exec.Stdin) != 0 {
			t.Errorf("the enclave was asked %+v", op)
		}
		_, outErr := streams.output.Write([]byte("exposed    port 53\n"))
		_, errErr := streams.stderr.Write([]byte("note\n"))
		return errors.Join(outErr, errErr)
	}
	// the guest's fake ends a checked command with 7
	run, err := session.RunAsRoot(t.Context(), incarnationId, argv)
	if err != nil || run.ExitCode != 7 || run.Output != "exposed    port 53\nnote\n" {
		t.Fatalf("the run: %+v %v", run, err)
	}
	route.test.backend.check = nil
	if run, err := session.RunAsRoot(t.Context(), incarnationId, argv); err != nil || run.ExitCode != 0 {
		t.Fatalf("a second map, under a key of its own: %+v %v", run, err)
	}
	if route.test.backend.calls != 2 {
		t.Fatalf("%d commands ran", route.test.backend.calls)
	}

	// another incarnation, a route no longer current and a word no command holds all run nothing
	if _, err := session.RunAsRoot(t.Context(), NewId(), argv); !errors.Is(err, ErrListenersMapNoEntry) {
		t.Fatalf("another incarnation: %v", err)
	}
	if _, err := session.RunAsRoot(t.Context(), incarnationId, []string{"ur", "a\nb"}); err == nil {
		t.Fatal("a command with a line's end ran")
	}
	if _, err := (&listenersSshRootSession{}).RunAsRoot(t.Context(), incarnationId, argv); !errors.Is(err, ErrListenersMapUnavailable) {
		t.Fatalf("with no SSH: %v", err)
	}
	if route.test.backend.calls != 2 {
		t.Fatalf("a refused map ran: %d commands", route.test.backend.calls)
	}
}

// A route whose command waits until it is ended, as an expose waiting for its approval does.
type testListenersWaitingRoute struct {
	revoked atomic.Bool
	waiting chan struct{}
}

// Whether the route stands: its caller is there and nothing revoked it.
func (self *testListenersWaitingRoute) current(ctx context.Context) bool {
	return ctx.Err() == nil && !self.revoked.Load()
}

// Tells that it waits, and is refused as it ends.
func (self *testListenersWaitingRoute) invoke(ctx context.Context, client *sshCommandClient) error {
	close(self.waiting)
	<-ctx.Done()
	return ErrSshCommandRefused
}

// The expose waits for the sponsor's approval, so the command waits too: a login withdrawn meanwhile ends it.
func TestListenersRootSessionEndsWithItsAuthority(t *testing.T) {
	route := &testListenersWaitingRoute{waiting: make(chan struct{})}
	settings := DefaultSshSettings()
	settings.CommandRecheckInterval = time.Millisecond
	session := &listenersSshRootSession{settings: settings, resolve: func(ctx context.Context, incarnationId Id) (sshReviewedRoute, error) {
		return route, nil
	}}
	done := make(chan error, 1)
	go func() {
		_, err := session.RunAsRoot(t.Context(), NewId(), []string{"ur", "bridge", "expose", ":80=10.88.0.2:80"})
		done <- err
	}()
	<-route.waiting
	select {
	case err := <-done:
		t.Fatalf("the command ended while its login stood: %v", err)
	default:
	}
	route.revoked.Store(true)
	select {
	case err := <-done:
		if !errors.Is(err, ErrSshCommandRefused) {
			t.Fatalf("a withdrawn login's command: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("a withdrawn login's command stayed")
	}
}

// Each word of a command reaches the shell as itself, whatever it holds, and no words are no command.
func TestListenersShellCommandQuotesEachWord(t *testing.T) {
	for _, row := range []struct {
		argv []string
		want string
	}{
		{argv: []string{"ur", "bridge", "expose", ":8000=10.88.0.2:8000", "--udp"}, want: "ur bridge expose :8000=10.88.0.2:8000 --udp"},
		{argv: []string{"echo", "", "a b", "it's", "$(id)", "x;y"}, want: `echo '' 'a b' 'it'\''s' '$(id)' 'x;y'`},
	} {
		if command, err := listenersShellCommand(row.argv); err != nil || command != row.want {
			t.Errorf("%q is %s (%v), want %s", row.argv, command, err, row.want)
		}
	}
	if _, err := listenersShellCommand(nil); err == nil {
		t.Error("no words are a command")
	}
}
