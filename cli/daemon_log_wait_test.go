package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A call that waits for the network's log says so to the person, and the wait is not taken from the time its own work
// has; a call that says nothing ends at its bound as before.
func TestUrCallOutlastsItsWaitForTheLog(t *testing.T) {
	const callTimeout = 2 * time.Second
	// closed once the daemon has the call that waits, and once that call is past its first bound
	waiting, past := make(chan struct{}), make(chan struct{})
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, waits := range []bool{true, false} {
			name := map[bool]string{true: "test.waits", false: "test.silent"}[waits]
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if waits {
					wait := &sidecar.DaemonLogWait{TimeoutMs: callTimeout.Milliseconds(), Reason: "this device's disk is full\x1b[2J"}
					if err := call.Notify(sidecar.DaemonLogWaitMethod, wait); err != nil {
						return nil, err
					}
					close(waiting)
				}
				select {
				case <-past:
					return "answered", nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, stderr := newTestUrCli(started.socketPath)
	cli.settings.CallTimeout = callTimeout
	answer := ""
	answered := make(chan error, 1)
	go func() { answered <- cli.callDaemon(t.Context(), "test.waits", nil, false, &answer) }()
	select {
	case <-waiting:
	case err := <-answered:
		t.Fatalf("a call that waits for the log ended before the log came: %q, %v", answer, err)
	}
	// a call that says nothing, begun after the one that waits: once it ends at its bound, the other is past its own
	silent, _, _ := newTestUrCli(started.socketPath)
	silent.settings.CallTimeout = callTimeout
	unanswered := ""
	if err := silent.callDaemon(t.Context(), "test.silent", nil, false, &unanswered); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a call past its bound: %q, %v", unanswered, err)
	}
	close(past)
	if err := <-answered; err != nil || answer != "answered" {
		t.Fatalf("a call that waits for the log: %q, %v", answer, err)
	}
	if said := stderr.String(); !strings.HasPrefix(said, "ur: waiting up to 2 s for this device to read the network's log: this device's disk is full") ||
		strings.Count(said, "\n") != 1 || strings.Contains(said, "\x1b") {
		t.Fatalf("the person reads %q", said)
	}
}

// Ctrl-C while a record command waits for the log leaves nothing behind: the daemon ends the wait and does not go on to
// what the command was to do. The answer that the log is unread says why.
func TestUrRecordCommandStoppedAsItWaitsDoesNothing(t *testing.T) {
	world := newTestUrFollowWorldWithSettings(t, 1, func() *sidecar.SidecarSettings {
		return testUrHostedDaemonSettings(sidecar.DefaultSidecarSettings())
	})
	network := world.networks[0]
	held := make(chan struct{})
	defer close(held)
	api, err := world.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	api.SetRouteGate(func(method string, path string) bool {
		if strings.HasPrefix(path, "/network/config/") {
			select {
			case <-held:
			case <-world.ctx.Done():
			}
		}
		return true
	})
	running := world.host(network, nil)
	hosted := world.daemon(running)
	target := &urDaemonNetwork{daemon: hosted.daemon}
	asked, ended := make(chan struct{}), make(chan error, 1)
	if err := hosted.daemon.RegisterMethod(&sidecar.DaemonMethod{Name: "test.record", Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		close(asked)
		_, _, err := target.standingRecord(ctx)
		ended <- err
		return nil, err
	}}); err != nil {
		t.Fatal(err)
	}
	cli, _, _ := newTestUrCli(hosted.socketPath)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go func() {
		<-asked
		stop()
	}()
	if err := cli.callDaemon(ctx, "test.record", nil, false, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("the stopped command: %v", err)
	}
	if err := <-ended; err == nil {
		t.Fatal("the daemon went on with a command its person stopped")
	}

	unread := &sidecar.DaemonMethod{Name: "test.unread", Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		return nil, sidecar.ErrRecordLogUnread
	}}
	_, err = urSayWhyUnread(target, []*sidecar.DaemonMethod{unread})[0].Handler(t.Context(), &sidecar.DaemonCall{})
	if !errors.Is(err, sidecar.ErrRecordLogUnread) || !strings.HasSuffix(err.Error(), ": "+running.ConfigFollower().UnreadReason()) ||
		running.ConfigFollower().UnreadReason() == "" {
		t.Fatalf("an unread log is answered %v", err)
	}
}
