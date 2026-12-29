package cli

// ur calendar link (cmd_calendar.go, cmd_calendar_link.go; MAILCAL-M13-04): a link's secret read only from /dev/tty,
// never argv, the environment or a pipe; the check shown there and the person's yes before the Confirm method saves;
// rm and default confirmed the same way; ls naming no secret or ics path; the daemon's guard refusing a harness's
// process. On a stand-in daemon's calendar methods, no goldens on disk.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The canary app password and ics address the tests type; neither may reach the terminal's output or ur's.
const (
	testUrCalendarPassword = "app-password-canary-91c2"
	testUrCalendarIcs      = "https://ics.calendar.example/calendar/ical/x/private-canary-55aa/basic.ics"
)

// A stand-in daemon's calendar methods: what each was sent, confirmed or not, and what each answers.
type testUrCalendarStand struct {
	stateLock sync.Mutex
	calls     []string
	confirmed []bool
	params    []json.RawMessage
	replies   map[string]any
	// whether the daemon reads the caller as under a harness
	underHarness bool
}

func (self *testUrCalendarStand) methods() []*sidecar.DaemonMethod {
	methods := []*sidecar.DaemonMethod{}
	for _, name := range []string{sidecar.DaemonMethodCalendarLinkLs, sidecar.DaemonMethodCalendarLinkCheck, sidecar.DaemonMethodCalendarLinkSet,
		sidecar.DaemonMethodCalendarLinkRm, sidecar.DaemonMethodCalendarLinkDefault} {
		methods = append(methods, &sidecar.DaemonMethod{
			Name: name,
			Confirm: name == sidecar.DaemonMethodCalendarLinkSet || name == sidecar.DaemonMethodCalendarLinkRm ||
				name == sidecar.DaemonMethodCalendarLinkDefault,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.calls = append(self.calls, name)
				self.confirmed = append(self.confirmed, call.Confirmed)
				self.params = append(self.params, append(json.RawMessage{}, call.Params...))
				return self.replies[name], nil
			},
		})
	}
	return urCalendarGuardMethods(methods)
}

func (self *testUrCalendarStand) recorded() ([]string, []bool, []json.RawMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls), slices.Clone(self.confirmed), slices.Clone(self.params)
}

// A stand whose check finds one writable Fastmail calendar, and whose save answers it saved.
func newTestUrCalendarStand() *testUrCalendarStand {
	chosen := &sidecar.CalendarLinkCheckCalendar{Url: "https://caldav.fastmail.example/dav/calendars/user/bo/personal/", Name: "Personal",
		Writable: true, Summary: "Personal (Fastmail): reads and adds events"}
	check := &sidecar.CalendarLinkCheck{Label: "personal", Form: sidecar.CalendarLinkFormCaldav, Host: "caldav.fastmail.example",
		Provider: "Fastmail", Hosts: []string{"caldav.fastmail.example"}, Calendars: []*sidecar.CalendarLinkCheckCalendar{chosen},
		Chosen: chosen, Reach: "a Fastmail app password opens your mail and contacts too unless it is limited to calendars",
		Notice: "A calendar link is a read-only address or a credential that writes.", Ready: true}
	return &testUrCalendarStand{replies: map[string]any{
		sidecar.DaemonMethodCalendarLinkCheck: check,
		sidecar.DaemonMethodCalendarLinkSet: &sidecar.CalendarLinkSaveResult{Check: check, Link: &sidecar.CalendarLinkView{
			Label: "personal", Form: sidecar.CalendarLinkFormCaldav, Host: "caldav.fastmail.example", Calendar: "Personal", Writable: true}},
		sidecar.DaemonMethodCalendarLinkRm:      &sidecar.CalendarLinkRemoved{Label: "personal", Revoke: "revoke it in Fastmail's Settings"},
		sidecar.DaemonMethodCalendarLinkDefault: &sidecar.CalendarLinkView{Label: "personal", Default: true},
		sidecar.DaemonMethodCalendarLinkLs: []*sidecar.CalendarLinkView{
			{Label: "holidays", Form: sidecar.CalendarLinkFormIcs, Host: "ics.calendar.example", Calendar: "Holidays", Egress: sidecar.AclComputeEgressAuto},
			{Label: "personal", Form: sidecar.CalendarLinkFormCaldav, Host: "caldav.fastmail.example", Calendar: "Personal", Writable: true,
				Default: true, Egress: sidecar.AclComputeEgressDirect},
		},
	}}
}

// A ur over a stand-in daemon serving stand's methods, its terminal answering lines; nil lines leave it with none.
func testUrCalendarCli(t *testing.T, stand *testUrCalendarStand, lines []string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: lines}
	if lines == nil {
		cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	} else {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	underHarness := urCalendarUnderHarness
	urCalendarUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return stand.underHarness }
	t.Cleanup(func() { urCalendarUnderHarness = underHarness })
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}, tty
}

// A secret is taken from no argv, environment or pipe: a password flag is a usage error, and with the secret in the
// environment or on stdin but no terminal, nothing is sent; a harness's process is refused by the daemon before the
// check runs, and a read_only device's save comes back refused.
func TestUrCalendarLinkSetRefusals(t *testing.T) {
	stand := newTestUrCalendarStand()
	cli, output, _ := testUrCalendarCli(t, stand, nil)
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "personal", "--caldav=caldav.fastmail.example",
		"--user=bo", "--password=" + testUrCalendarPassword}); code != urExitUsage {
		t.Errorf("a password in argv: exit %d", code)
	}
	cli.getenv = func(name string) string { return testUrCalendarPassword }
	cli.stdin = strings.NewReader(testUrCalendarPassword + "\n")
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "personal", "--caldav=caldav.fastmail.example", "--user=bo"}); code != urExitFailed ||
		!strings.Contains(output.stderr.String(), "terminal") {
		t.Errorf("the environment and a pipe with no terminal: exit %d: %s", code, output.stderr.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "holidays", "--ics"}); code != urExitFailed {
		t.Errorf("an ics link with no terminal: exit %d", code)
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Fatalf("calls with no terminal: %v", calls)
	}
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "work", "--google"}); code != urExitFailed ||
		!strings.Contains(output.stderr.String(), "terminal") {
		t.Errorf("--google with no terminal: exit %d: %s", code, output.stderr.String())
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Fatalf("calls of --google with no terminal: %v", calls)
	}

	harnessed := newTestUrCalendarStand()
	harnessed.underHarness = true
	cli, output, _ = testUrCalendarCli(t, harnessed, []string{testUrCalendarPassword, "yes"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "personal", "--caldav=caldav.fastmail.example", "--user=bo"}); code != urExitFailed ||
		!strings.Contains(output.stderr.String(), errUrCalendarUnderHarness.Error()) {
		t.Errorf("under a harness: exit %d: %s", code, output.stderr.String())
	}
	if calls, _, _ := harnessed.recorded(); len(calls) != 0 {
		t.Errorf("the daemon ran %v under a harness", calls)
	}

	readOnly := newTestUrCalendarStand()
	readOnly.replies[sidecar.DaemonMethodCalendarLinkSet] = &sidecar.DaemonCalendarRefusalReply{Refusal: &sidecar.DaemonCalendarRefusal{Code: sidecar.DaemonCalendarCodeRefused}}
	cli, output, _ = testUrCalendarCli(t, readOnly, []string{testUrCalendarPassword, "yes"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "personal", "--caldav=caldav.fastmail.example", "--user=bo"}); code != urExitFailed ||
		!strings.Contains(output.stderr.String(), "read_only") {
		t.Errorf("a read_only device: exit %d: %s", code, output.stderr.String())
	}
	if strings.Contains(output.stdout.String()+output.stderr.String(), testUrCalendarPassword) {
		t.Errorf("the password reached ur's output")
	}
}

// The password typed on the terminal goes to the check, what the check found is shown there with what else the
// password opens, and only the person's yes sends the Confirm method, with the calendar picked; a no saves nothing.
func TestUrCalendarLinkSetConfirmed(t *testing.T) {
	stand := newTestUrCalendarStand()
	// the network's rules let the check go the way that --egress asks for
	stand.replies[sidecar.DaemonMethodCalendarLinkCheck].(*sidecar.CalendarLinkCheck).Egress = sidecar.AclComputeEgressDirect
	cli, output, tty := testUrCalendarCli(t, stand, []string{testUrCalendarPassword, "yes"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "personal", "--caldav=caldav.fastmail.example",
		"--user=bo", "--egress=direct", "--default"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodCalendarLinkCheck, sidecar.DaemonMethodCalendarLinkSet}) || confirmed[0] || !confirmed[1] {
		t.Fatalf("called %v confirmed %v", calls, confirmed)
	}
	set := &sidecar.DaemonCalendarLinkParams{}
	if err := json.Unmarshal(params[1], set); err != nil {
		t.Fatal(err)
	}
	if set.Secret != testUrCalendarPassword || set.Label != "personal" || set.Form != sidecar.CalendarLinkFormCaldav || set.Username != "bo" ||
		set.Egress != sidecar.AclComputeEgressDirect || !set.Default || set.Calendar == "" {
		t.Errorf("set's params %+v", set)
	}
	shown := tty.written.String()
	for _, want := range []string{"Personal (Fastmail): reads and adds events", "caldav.fastmail.example", "limited to calendars",
		"read-only address or a credential that writes", "this device's own address"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the terminal lacks %q:\n%s", want, shown)
		}
	}
	if strings.Contains(shown+output.stdout.String(), testUrCalendarPassword) {
		t.Errorf("the password was echoed")
	}

	declined := newTestUrCalendarStand()
	cli, output, _ = testUrCalendarCli(t, declined, []string{testUrCalendarPassword, "no"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "personal", "--caldav=caldav.fastmail.example", "--user=bo"}); code != urExitFailed {
		t.Errorf("a no: exit %d", code)
	}
	if calls, _, _ := declined.recorded(); !slices.Equal(calls, []string{sidecar.DaemonMethodCalendarLinkCheck}) {
		t.Errorf("a no sent %v", calls)
	}
}

// rm and default each send their Confirm method only on a yes at the terminal; rm names where the provider revokes the
// app password; with no terminal neither is sent.
func TestUrCalendarLinkRmAndDefaultConfirmed(t *testing.T) {
	stand := newTestUrCalendarStand()
	cli, output, _ := testUrCalendarCli(t, stand, []string{"yes", "no", "yes"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "rm", "personal"}); code != urExitOk ||
		!strings.Contains(output.stdout.String(), "Fastmail's Settings") {
		t.Fatalf("rm: exit %d: %s%s", code, output.stdout.String(), output.stderr.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "default", "personal"}); code != urExitFailed {
		t.Errorf("default answered no: exit %d", code)
	}
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "default", "personal"}); code != urExitOk {
		t.Errorf("default: exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, _ := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodCalendarLinkRm, sidecar.DaemonMethodCalendarLinkDefault}) || !confirmed[0] || !confirmed[1] {
		t.Fatalf("called %v confirmed %v", calls, confirmed)
	}
	none := newTestUrCalendarStand()
	cli, _, _ = testUrCalendarCli(t, none, nil)
	for _, form := range [][]string{{"ur", "calendar", "link", "rm", "personal"}, {"ur", "calendar", "link", "default", "personal"}} {
		if code := cli.main(context.Background(), form); code != urExitFailed {
			t.Errorf("%v with no terminal: exit %d", form, code)
		}
	}
	if calls, _, _ := none.recorded(); len(calls) != 0 {
		t.Errorf("sent with no terminal: %v", calls)
	}
}

// ls names each link's label, provider host, form, access, default and egress, and nothing of an ics address but its
// host.
func TestUrCalendarLinkLsMasksIcs(t *testing.T) {
	stand := newTestUrCalendarStand()
	cli, output, _ := testUrCalendarCli(t, stand, nil)
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "ls"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	printed := output.stdout.String()
	for _, want := range []string{"holidays", "ics.calendar.example", "ics, reads, egress auto", "personal", "caldav, writes, egress direct, default"} {
		if !strings.Contains(printed, want) {
			t.Errorf("ls lacks %q:\n%s", want, printed)
		}
	}
	for _, never := range []string{"private-", "/calendar/ical", testUrCalendarIcs} {
		if strings.Contains(printed, never) {
			t.Errorf("ls names %q", never)
		}
	}
}
