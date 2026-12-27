package main

// ur calendar's listing (cmd_calendar_list.go; MAILCAL-M13-10; D-MCP-23): the root's calendar.list over a real
// CalendarTools, its runs tainted by the pid the system reports for ur's socket before any link is opened, and a failed
// taint reading and printing nothing; the window's dates as the person's local midnights; untrusted event text
// sanitized on the terminal and escaped in json. Synthetic values only.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The order in which the listing tainted and opened, and the pids it tainted by.
type testUrCalendarListTrace struct {
	stateLock sync.Mutex
	steps     []string
	pids      []int
	taintErr  error
}

func (self *testUrCalendarListTrace) step(step string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.steps = append(self.steps, step)
}

func (self *testUrCalendarListTrace) recorded() ([]string, []int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.steps), slices.Clone(self.pids)
}

// One ics link, whose open is the first thing that would read a calendar: it records the step and refuses.
type testUrCalendarListLinks struct {
	trace *testUrCalendarListTrace
	entry *sidecar.CalendarLinkEntry
}

func (self *testUrCalendarListLinks) List(context.Context) ([]*sidecar.CalendarLinkEntry, error) {
	return []*sidecar.CalendarLinkEntry{self.entry}, nil
}

func (self *testUrCalendarListLinks) Open(context.Context, sidecar.Id) (*sidecar.CalendarLinkOpened, error) {
	self.trace.step("open")
	return nil, errors.New("this test opens no link")
}

// A ur whose daemon serves the root's calendar.list over a real CalendarTools on trace's link, its taint recorded.
func testUrCalendarListCli(t *testing.T, trace *testUrCalendarListTrace) (*urCli, *testUrComputeOutput) {
	t.Helper()
	links := &testUrCalendarListLinks{trace: trace, entry: &sidecar.CalendarLinkEntry{RepoId: sidecar.NewId(), Link: &sidecar.CalendarLink{
		Format: 1, Label: "holidays", Form: sidecar.CalendarLinkFormIcs, Url: "https://ics.calendar.example/holidays.ics",
	}}}
	policy := func(context.Context) (*sidecar.ComputeRoutePolicy, error) {
		return &sidecar.ComputeRoutePolicy{Enabled: true}, nil
	}
	transport, err := sidecar.NewCalendarTransport(&sidecar.CalendarTransportArgs{
		Egress: func() (*sidecar.ServiceEgress, error) { return nil, errors.New("this test dials nothing") },
		Policy: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return transport, nil },
		Policy:    policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	methods := sidecar.DaemonCalendarListMethods(&sidecar.DaemonCalendarListBackends{
		Tools: func(*sidecar.Sidecar) (*sidecar.CalendarTools, error) { return tools, nil },
		TaintAncestors: func(ctx context.Context, _ *sidecar.Sidecar, pid int) error {
			trace.stateLock.Lock()
			defer trace.stateLock.Unlock()
			trace.steps = append(trace.steps, "taint")
			trace.pids = append(trace.pids, pid)
			return trace.taintErr
		},
	})
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range methods {
			// the stand-in daemon hosts no network: the call is given a Sidecar the backends never read
			copied := *method
			handler := method.Handler
			copied.Network = false
			copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				hosted := *call
				hosted.Sidecar = &sidecar.Sidecar{}
				return handler(ctx, &hosted)
			}
			if err := daemon.RegisterMethod(&copied); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}
}

// D-MCP-23: the daemon taints the runs above ur by the pid the system reports for its socket, ur's own, before any link
// is opened; a taint that fails opens nothing and prints nothing.
func TestUrCalendarTaintsAncestors(t *testing.T) {
	trace := &testUrCalendarListTrace{}
	cli, output := testUrCalendarListCli(t, trace)
	if code := cli.main(context.Background(), []string{"ur", "calendar", "--from=2026-12-14", "--to=2026-12-21"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	steps, pids := trace.recorded()
	if !slices.Equal(steps, []string{"taint", "open"}) || !slices.Equal(pids, []int{os.Getpid()}) {
		t.Fatalf("the listing went %v, tainting by %v", steps, pids)
	}
	if !strings.Contains(output.stderr.String(), "holidays: not read: "+string(sidecar.CalendarCodeNoLink)) ||
		!strings.Contains(output.stdout.String(), "no events") {
		t.Fatalf("the output: %q, %q", output.stdout.String(), output.stderr.String())
	}

	failing := &testUrCalendarListTrace{taintErr: errors.New("synthetic taint failure")}
	cli, output = testUrCalendarListCli(t, failing)
	if code := cli.main(context.Background(), []string{"ur", "calendar"}); code == urExitOk {
		t.Fatal("a failed taint exited ok")
	}
	if steps, _ := failing.recorded(); !slices.Equal(steps, []string{"taint"}) {
		t.Fatalf("a failed taint went on: %v", steps)
	}
	if output.stdout.String() != "" {
		t.Fatalf("a failed taint printed %q", output.stdout.String())
	}
}

// A stand-in calendar.list answering result, recording each call's params.
func testUrCalendarListStand(t *testing.T, result *sidecar.CalendarListResult) (*urCli, *testUrComputeOutput, func() []json.RawMessage) {
	t.Helper()
	var stateLock sync.Mutex
	params := []json.RawMessage{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name: sidecar.DaemonMethodCalendarList,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				stateLock.Lock()
				defer stateLock.Unlock()
				params = append(params, append(json.RawMessage{}, call.Params...))
				return result, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}, func() []json.RawMessage {
		stateLock.Lock()
		defer stateLock.Unlock()
		return slices.Clone(params)
	}
}

// An event's text is untrusted: the terminal output drops its controls and json escapes them; the options map to the
// request, a date read as the person's local midnight.
func TestUrCalendarListPrintsSanitized(t *testing.T) {
	const title = "Standup\x1b[31m now‮gnp.exe"
	result := &sidecar.CalendarListResult{Kind: sidecar.CalendarToolList,
		Calendars: []*sidecar.CalendarListedCalendar{{Label: "personal", Writable: true, Default: true}},
		Events: []*sidecar.CalendarListedEvent{{Calendar: "personal", Uid: "standup@calendar.example", Title: title,
			Start: "2026-12-15T09:00:00Z", End: "2026-12-15T09:15:00Z", Location: "Room 2"}},
	}
	cli, output, params := testUrCalendarListStand(t, result)
	if code := cli.main(context.Background(), []string{"ur", "calendar", "--from=2026-12-15", "--to=2026-12-16T00:00:00Z",
		"--calendar=personal"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	for _, r := range output.stdout.String() {
		if r == 0x1b || r == '‮' {
			t.Fatalf("the terminal output holds %U: %q", r, output.stdout.String())
		}
	}
	if !strings.Contains(output.stdout.String(), "Standup") || !strings.Contains(output.stdout.String(), "[personal]") {
		t.Fatalf("the output: %q", output.stdout.String())
	}
	asked := params()
	request := &sidecar.DaemonCalendarListParams{}
	if len(asked) != 1 || json.Unmarshal(asked[0], request) != nil {
		t.Fatalf("the calls: %s", asked)
	}
	localMidnight := time.Date(2026, 12, 15, 0, 0, 0, 0, time.Local).Format(time.RFC3339)
	if request.Start != localMidnight || request.End != "2026-12-16T00:00:00Z" || request.Calendar != "personal" {
		t.Fatalf("the request: %+v", request)
	}

	cli, output, _ = testUrCalendarListStand(t, result)
	if code := cli.main(context.Background(), []string{"ur", "calendar", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	decoded := &sidecar.CalendarListResult{}
	if err := json.Unmarshal([]byte(output.stdout.String()), decoded); err != nil || len(decoded.Events) != 1 || decoded.Events[0].Title != title {
		t.Fatalf("the json output lost a character: %q %v", output.stdout.String(), err)
	}
	if strings.ContainsRune(output.stdout.String(), 0x1b) {
		t.Fatal("the json output holds a raw escape")
	}
}

// The window's ends: a date is local midnight, a time RFC 3339's; none from this midnight for the setting's window; an
// end not after the start, or a time that does not read, is refused before anything is asked.
func TestUrCalendarListWindow(t *testing.T) {
	zone := time.FixedZone("test", -6*60*60)
	now := time.Date(2026, 12, 14, 17, 30, 0, 0, zone)
	request, err := urCalendarListRequest(docopt.Opts{}, now, zone, 7*24*time.Hour)
	if err != nil || request.Start != "2026-12-14T00:00:00-06:00" || request.End != "2026-12-21T00:00:00-06:00" {
		t.Fatalf("the default window: %+v %v", request, err)
	}
	for _, options := range []docopt.Opts{
		{"--from": "2026-12-20", "--to": "2026-12-19"},
		{"--from": "tomorrow"},
		{"--to": "2026-13-01"},
	} {
		if _, err := urCalendarListRequest(options, now, zone, 7*24*time.Hour); err == nil {
			t.Errorf("%v was taken", options)
		}
	}
}
