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
	// test.waits has said that it waits; it may answer; the test is over
	asked, answers, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(ended)
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, waits := range []bool{true, false} {
			name := map[bool]string{true: "test.waits", false: "test.silent"}[waits]
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if waits {
					// as AwaitLogStanding, whose wait stands the daemon's own bound still
					if err := call.Notify(sidecar.DaemonNotifyRequestWaits, &sidecar.DaemonRequestWaits{Waiting: true}); err != nil {
						return nil, err
					}
					wait := &sidecar.DaemonLogWait{TimeoutMs: callTimeout.Milliseconds(), Reason: "this device's disk is full\x1b[2J"}
					if err := call.Notify(sidecar.DaemonLogWaitMethod, wait); err != nil {
						return nil, err
					}
					close(asked)
				}
				select {
				case <-map[bool]chan struct{}{true: answers, false: ended}[waits]:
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
	answer, waited := "", make(chan error, 1)
	go func() { waited <- cli.callDaemon(t.Context(), "test.waits", nil, false, &answer) }()
	select {
	case <-asked:
	case err := <-waited:
		t.Fatalf("a call that waits for the log ended before it could: %v", err)
	}
	// it is answered once a call begun after it, with a bound half as long again as its own, has run out of it
	longer, _, _ := newTestUrCli(started.socketPath)
	longer.settings.CallTimeout = callTimeout + callTimeout/2
	if err := longer.callDaemon(t.Context(), "test.silent", nil, false, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a call past its longer bound: %v", err)
	}
	close(answers)
	if err := <-waited; err != nil || answer != "answered" {
		t.Fatalf("a call that waits for the log: %q, %v", answer, err)
	}
	if said := stderr.String(); !strings.HasPrefix(said, "ur: waiting up to 2 s for this device to read the network's log: this device's disk is full") ||
		strings.Count(said, "\n") != 1 || strings.Contains(said, "\x1b") {
		t.Fatalf("the person reads %q", said)
	}
	if err := cli.callDaemon(t.Context(), "test.silent", nil, false, &answer); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a call past its bound: %v", err)
	}
}

// Ctrl-C while a record command, a prune of a harness's runs or a new team record waits for the log leaves nothing behind:
// the daemon ends the wait and does not go on to what the command was to do. The answer that the log is unread says why.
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
	for name, record := range map[string]func(ctx context.Context) error{
		"test.record": func(ctx context.Context) error {
			_, _, err := target.standingRecordOf(ctx, "")
			return err
		},
		"test.runs": func(ctx context.Context) error {
			_, err := urHarnessRunsRecord(ctx, running)
			return err
		},
		"test.record_new": func(ctx context.Context) error {
			_, err := target.fileNewTeamRecord(ctx, "")
			return err
		},
	} {
		asked, ended := make(chan struct{}), make(chan error, 1)
		if err := hosted.daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			close(asked)
			err := record(ctx)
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
		if err := cli.callDaemon(ctx, name, nil, false, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("%s, the stopped command: %v", name, err)
		}
		// the wait's own error: any other comes from what the command did after it
		if err := <-ended; err == nil || !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "the caller left") {
			t.Fatalf("%s: the daemon went on with a command its person stopped: %v", name, err)
		}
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
