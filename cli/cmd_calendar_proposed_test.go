package cli

// ur calendar proposed (cmd_calendar_proposed.go), on a stand-in daemon's methods: the listing, each answer as it is
// sent, the file, and that an agent's words reach the terminal without their controls.

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const testUrProposedRun = "01998f3e-0000-7000-8000-000000000001"

type testUrProposedOutput struct {
	stdout *bytes.Buffer
	stderr *bytes.Buffer
}

// A ur over a daemon with one session's two events, the answers it got, and the files it opened.
func startTestUrProposed(t *testing.T) (*urCli, *testUrProposedOutput, *[]string, *[]string) {
	t.Helper()
	answers, opened := &[]string{}, &[]string{}
	register := func(daemon *sidecar.Daemon, method *sidecar.DaemonMethod) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		register(daemon, &sidecar.DaemonMethod{Name: sidecar.DaemonMethodCalendarProposed, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.DaemonCalendarProposedReply{Events: []*sidecar.DaemonCalendarProposed{
				{Uid: "one", Event: &sidecar.CalendarProposal{Title: "Plan\x1b[2Jning", Start: "2026-12-29T10:00:00Z", End: "2026-12-29T11:00:00Z", Zone: "UTC"}, Ics: []byte("first")},
				{Uid: "two", State: sidecar.CalendarOfferDeclined, Event: &sidecar.CalendarProposal{Title: "Holiday", Start: "2026-12-30", End: "2026-12-31", AllDay: true}, Ics: []byte("second")},
			}}, nil
		}})
		register(daemon, &sidecar.DaemonMethod{Name: sidecar.DaemonMethodCalendarProposedAnswer, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonCalendarProposedAnswerParams{}
			if err := json.Unmarshal(call.Params, params); err != nil || !call.Confirmed {
				t.Errorf("an answer came as %s, confirmed %v: %v", call.Params, call.Confirmed, err)
			}
			*answers = append(*answers, params.Uid+":"+params.State)
			return struct{}{}, nil
		}})
	})
	open := urCalendarOpenFile
	t.Cleanup(func() { urCalendarOpenFile = open })
	urCalendarOpenFile = func(name string) error {
		data, err := os.ReadFile(name)
		*opened = append(*opened, string(data))
		return err
	}
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	return cli, &testUrProposedOutput{stdout: stdout, stderr: stderr}, answers, opened
}

func TestUrCalendarProposed(t *testing.T) {
	cli, output, answers, opened := startTestUrProposed(t)
	run := func(args ...string) int {
		output.stdout.Reset()
		output.stderr.Reset()
		return cli.main(t.Context(), append([]string{"ur", "calendar", "proposed", testUrProposedRun}, args...))
	}
	if code := run(); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	listed := output.stdout.String()
	if strings.Contains(listed, "\x1b") || !strings.Contains(listed, "1   Plan") || !strings.Contains(listed, "2   Holiday") || !strings.Contains(listed, "not wanted") {
		t.Errorf("the events print as %q", listed)
	}
	for _, args := range [][]string{{"1", "--add"}, {"1", "--no"}, {"2", "--undo"}, {"1", "--out=-"}} {
		if code := run(args...); code != urExitOk {
			t.Errorf("%v: exit %d: %s", args, code, output.stderr.String())
		}
	}
	if output.stdout.String() != "first" || len(*opened) != 1 || (*opened)[0] != "first" {
		t.Errorf("the output got %q, and the calendar app %q", output.stdout.String(), *opened)
	}
	if got := strings.Join(*answers, " "); got != "one:opened one:declined two: one:opened" {
		t.Errorf("the answers are %q", got)
	}
	// a file that is there is not written over, and nothing is answered for it
	name := filepath.Join(t.TempDir(), "event.ics")
	if code := run("2", "--out="+name); code != urExitOk {
		t.Errorf("exit %d: %s", code, output.stderr.String())
	}
	if code := run("1", "--out="+name); code == urExitOk {
		t.Error("a file was written over")
	}
	if data, err := os.ReadFile(name); err != nil || string(data) != "second" {
		t.Errorf("the file holds %q: %v", data, err)
	}
	if code := run("3", "--add"); code == urExitOk || len(*answers) != 5 {
		t.Errorf("an event that isn't there was answered: %q", *answers)
	}
}
