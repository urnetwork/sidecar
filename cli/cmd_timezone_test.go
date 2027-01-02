// The time zone a person sees, changes and reads in a script.

package cli

// ur timezone (cmd_timezone.go): without a name it says which zone the network's times are in, whose it is and since when;
// with one it sends nothing with no terminal or on a no, and goes confirmed on a yes; a name that is no zone's asks nothing
// and gets the near ones; the zone that stands already and a device that may not set it ask nothing. A script at a terminal
// has the network's zone, and this device's own where no daemon says it.

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/timezone"
)

// A stand-in daemon's time zone: what each method was sent, and the zone that stands.
type testUrTimeZoneStand struct {
	stateLock sync.Mutex
	calls     []string
	reply     *urTimeZoneReply
}

// Record confirmed changes and return the most recent choice.
func (self *testUrTimeZoneStand) methods() []*sidecar.DaemonMethod {
	answer := func(name string, confirm bool) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urTimeZoneParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if confirm {
				self.calls = append(self.calls, params.Name)
				self.reply = &urTimeZoneReply{Name: params.Name, IsNetworks: true, SinceMs: 1_798_557_120_000, MayChange: true}
			}
			return self.reply, nil
		}}
	}
	return []*sidecar.DaemonMethod{answer(urMethodTimeZoneShow, false), answer(urMethodTimeZoneSet, true)}
}

// Take a snapshot of the changes the daemon received.
func (self *testUrTimeZoneStand) sent() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// Run the command against a daemon with a known initial reply.
func testUrTimeZoneCli(t *testing.T, reply *urTimeZoneReply) (*urCli, *testUrTimeZoneStand, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	stand := &testUrTimeZoneStand{reply: reply}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	return cli, stand, stdout, stderr
}

// A network setting and a device fallback identify their source.
func TestUrTimeZoneSaysWhichOneAndWhose(t *testing.T) {
	for _, check := range []struct {
		reply *urTimeZoneReply
		want  string
	}{
		{&urTimeZoneReply{Name: "America/Chicago", IsNetworks: true, SinceMs: 1_798_557_120_000}, "America/Chicago, the network's time zone since 2026-12-29T09:12:00-06:00\n"},
		{&urTimeZoneReply{Name: "Asia/Kolkata", MayChange: true}, "Asia/Kolkata, this device's own time zone. The network has none yet: ur timezone <name> sets one for all of its devices\n"},
		{&urTimeZoneReply{Name: "Asia/Kolkata"}, "Asia/Kolkata, this device's own time zone. The network has none yet, and an Owner or Admin sets one\n"},
		{&urTimeZoneReply{Name: "Asia/Kolkata", Unknown: "America/Later_Town", MayChange: true},
			"Asia/Kolkata, this device's own time zone. The network's is America/Later_Town, which this version of ur doesn't know: ur update gets a newer one\n"},
	} {
		cli, _, stdout, stderr := testUrTimeZoneCli(t, check.reply)
		if code := cli.main(t.Context(), []string{"ur", "timezone"}); code != urExitOk || stdout.String() != check.want {
			t.Errorf("exit %d: %q %q, not %q", code, stdout, stderr, check.want)
		}
	}
}

// Setting a valid zone requires an affirmative answer at the terminal.
func TestUrTimeZoneIsSetOnlyAfterAYes(t *testing.T) {
	cli, stand, stdout, _ := testUrTimeZoneCli(t, &urTimeZoneReply{Name: "Asia/Kolkata", IsNetworks: true, MayChange: true})
	args := []string{"ur", "timezone", "america/new", "york"}
	if code := cli.main(t.Context(), args); code != urExitFailed {
		t.Errorf("with no terminal: exit %d", code)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"no"}}, nil }
	if code := cli.main(t.Context(), args); code != urExitFailed || len(stand.sent()) != 0 {
		t.Errorf("on a no: exit %d, sent %q", code, stand.sent())
	}
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), args); code != urExitOk || !slices.Equal(stand.sent(), []string{"America/New_York"}) {
		t.Errorf("on a yes: exit %d, sent %q", code, stand.sent())
	}
	if question := tty.written.String(); !strings.Contains(question, "in America/New_York, on all of its devices?") {
		t.Errorf("the question is %q", question)
	}
	if want := "America/New_York, the network's time zone since 2026-12-29T10:12:00-05:00\n"; stdout.String() != want {
		t.Errorf("it printed %q, not %q", stdout, want)
	}
	// it stands already, so nothing is asked and nothing sent
	stdout.Reset()
	cli.openTty = nil
	if code := cli.main(t.Context(), args); code != urExitOk || len(stand.sent()) != 1 || !strings.HasSuffix(stdout.String(), " already\n") {
		t.Errorf("the zone that stands: exit %d, %q, sent %q", code, stdout, stand.sent())
	}
}

// Reject invalid or unauthorized changes before asking the person.
func TestUrTimeZoneAsksNothingItCannotSet(t *testing.T) {
	asked := func() (urTty, error) {
		t.Error("it asked")
		return &testTty{lines: []string{"yes"}}, nil
	}
	cli, stand, _, stderr := testUrTimeZoneCli(t, &urTimeZoneReply{Name: "Asia/Kolkata", IsNetworks: true, MayChange: true})
	cli.openTty = asked
	if code := cli.main(t.Context(), []string{"ur", "timezone", "Chicago"}); code != urExitFailed || !strings.Contains(stderr.String(), `there is no such time zone: "Chicago". Did you mean America/Chicago?`) {
		t.Errorf("a city alone: exit %d, %q", code, stderr)
	}
	member, memberStand, _, memberStderr := testUrTimeZoneCli(t, &urTimeZoneReply{Name: "Asia/Kolkata", IsNetworks: true})
	member.openTty = asked
	if code := member.main(t.Context(), []string{"ur", "timezone", "America/Chicago"}); code != urExitFailed || !strings.Contains(memberStderr.String(), "only an Owner or Admin sets") {
		t.Errorf("a member: exit %d, %q", code, memberStderr)
	}
	if sent := append(stand.sent(), memberStand.sent()...); len(sent) != 0 {
		t.Errorf("it sent %q", sent)
	}
}

// A clock that stands still.
type testUrStillClock struct {
	sidecar.Clock
	at time.Time
}

// The instant supplied to a terminal script.
func (self testUrStillClock) Now() time.Time { return self.at }

// At a terminal ur bash reads the clock in the network's zone, and asks for it only where a time is shown.
func TestAScriptAtATerminalHasTheNetworksZone(t *testing.T) {
	cli, _, stdout, _ := testUrTimeZoneCli(t, &urTimeZoneReply{Name: "America/Chicago", IsNetworks: true})
	clock := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
	cli.settings.ScriptClock, cli.settings.ScriptTemporary = testUrStillClock{Clock: sidecar.RealClock{}, at: clock}, t.TempDir()
	if code := cli.main(t.Context(), []string{"ur", "bash", "-c", "date '+%F %R %Z'; date -u +%F"}); code != urExitOk || stdout.String() != "2026-12-29 21:00 CST\n2026-12-30\n" {
		t.Errorf("exit %d: %q", code, stdout)
	}

	// no daemon has the methods, as an older one's
	older, out, notes := newTestUrCli(startTestUrDaemon(t, shortTestDirectory(t), nil).socketPath)
	older.settings.ScriptClock, older.settings.ScriptTemporary = testUrStillClock{Clock: sidecar.RealClock{}, at: clock}, t.TempDir()
	if code := older.main(t.Context(), []string{"ur", "bash", "-c", "date +%F; date +%F"}); code != urExitOk || out.String() != strings.Repeat(clock.In(timezone.DeviceLocation()).Format(time.DateOnly)+"\n", 2) || strings.Count(notes.String(), "this device's own time zone") != 1 {
		t.Errorf("device fallback: exit %d, %q, %q", code, out, notes)
	}
	if location, whose := older.scriptZone(t.Context(), ""); location.String() != timezone.DeviceLocation().String() || !strings.HasSuffix(whose, "this device's own time zone") {
		t.Errorf("without a network's it is %s, %q", location, whose)
	}
}
