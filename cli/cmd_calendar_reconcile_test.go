package main

// ur calendar reconcile (cmd_calendar_reconcile.go; MAILCAL-M13-07): the person's answer asked on /dev/tty before the
// Confirm method calendar.reconcile goes, applied or send, its approval sent as given and its event, counted from 1, by index; no terminal or a no
// sends nothing; neither or both of --applied and --send is a usage error; and the daemon refuses a harness's process.
// On a stand-in daemon's method, no goldens on disk.

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A stand-in calendar.reconcile, guarded as ur daemon guards it: what it was sent, and its answer.
type testUrReconcileStand struct {
	stateLock    sync.Mutex
	params       []*sidecar.DaemonCalendarReconcileParams
	confirmed    []bool
	underHarness bool
}

// A ur over a stand-in daemon serving the method, its terminal answering lines; nil lines leave it with none.
func (self *testUrReconcileStand) start(t *testing.T, lines []string) (*urCli, *testUrComputeOutput) {
	t.Helper()
	method := &sidecar.DaemonMethod{
		Name:    sidecar.DaemonMethodCalendarReconcile,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonCalendarReconcileParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.params = append(self.params, params)
			self.confirmed = append(self.confirmed, call.Confirmed)
			return &sidecar.CalendarWriteAnswer{Index: uint32(params.Index), State: "done"}, nil
		},
	}
	guarded := method.Handler
	method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		if self.underHarness {
			return nil, errUrCalendarUnderHarness
		}
		return guarded(ctx, call)
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: lines}
	if lines == nil {
		cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	} else {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}
}

// The answer goes only after the person's yes on /dev/tty, confirmed, with the approval, the index and applied or send;
// a no, no terminal, a usage error or a harness's process sends nothing that writes.
func TestUrCalendarReconcileConfirmed(t *testing.T) {
	approvalId := sidecar.NewId().String()
	stand := &testUrReconcileStand{}
	cli, output := stand.start(t, []string{"yes", "no", "yes"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "reconcile", approvalId, "2", "--applied"}); code != urExitOk ||
		!strings.Contains(output.stdout.String(), "event 2   done") {
		t.Fatalf("--applied: exit %d: %s%s", code, output.stdout.String(), output.stderr.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "calendar", "reconcile", approvalId, "1", "--send"}); code != urExitFailed {
		t.Errorf("a no: exit %d", code)
	}
	if code := cli.main(context.Background(), []string{"ur", "calendar", "reconcile", approvalId, "1", "--send"}); code != urExitOk {
		t.Errorf("--send: exit %d: %s", code, output.stderr.String())
	}
	stand.stateLock.Lock()
	params, confirmed := stand.params, stand.confirmed
	stand.stateLock.Unlock()
	if len(params) != 2 || !confirmed[0] || !confirmed[1] || params[0].ApprovalId != approvalId || params[0].Index != 1 ||
		!params[0].Applied || params[1].Index != 0 || params[1].Applied {
		t.Fatalf("sent %+v confirmed %v", params, confirmed)
	}
	for _, form := range [][]string{
		{"ur", "calendar", "reconcile", approvalId, "2"},
		{"ur", "calendar", "reconcile", "not-an-id", "2", "--applied"},
		{"ur", "calendar", "reconcile", approvalId, "x", "--send"},
		{"ur", "calendar", "reconcile", approvalId, "0", "--send"},
	} {
		if code := cli.main(context.Background(), form); code == urExitOk {
			t.Errorf("%v: exit %d", form, code)
		}
	}
	if !strings.Contains(output.stderr.String(), "Events are numbered from 1.") {
		t.Errorf("event 0: %s", output.stderr.String())
	}
	none := &testUrReconcileStand{}
	cli, _ = none.start(t, nil)
	if code := cli.main(context.Background(), []string{"ur", "calendar", "reconcile", approvalId, "2", "--applied"}); code != urExitFailed {
		t.Errorf("no terminal: exit %d", code)
	}
	harness := &testUrReconcileStand{underHarness: true}
	cli, _ = harness.start(t, []string{"yes"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "reconcile", approvalId, "2", "--applied"}); code == urExitOk {
		t.Errorf("under a harness: exit %d", code)
	}
	if len(none.params) != 0 || len(harness.params) != 0 {
		t.Errorf("sent %v, %v", none.params, harness.params)
	}
}
