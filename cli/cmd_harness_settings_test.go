// ur harness settings over a daemon that stands in for the vault: what it shows, what a change asks and sends, and that a
// no, an unknown value and a digest changed elsewhere write nothing.

package cli

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

type testUrHarnessSettingsDaemon struct {
	stateLock sync.Mutex
	defaults  sidecar.HarnessInstructions
	digest    *sidecar.ThreadWeekly
	sets      []*sidecar.HarnessInstructionsSetParams
	weeklies  []*sidecar.ThreadDaemonParams
	// the digest that another device sets once this one was shown
	digestThen *sidecar.ThreadWeekly
	reads      int
}

func newTestUrHarnessSettings(t *testing.T, answers ...string) (*testUrHarnessSettingsDaemon, *testTty, func(args ...string) (int, string, string)) {
	t.Helper()
	fake := &testUrHarnessSettingsDaemon{
		defaults: sidecar.HarnessInstructions{
			VaultId: sidecar.NewId(), Text: "Be brief.",
			Parallel: &sidecar.HarnessParallelDefaults{Hedge: sidecar.HarnessHedgeAuto, WhenBusy: sidecar.HarnessWhenBusyAuto},
			Deadline: &sidecar.HarnessDeadlineDefaults{DefaultMinutes: 60, ProposalCapMinutes: 30, NotifyFirstPass: true},
		},
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		handle := func(name string, confirm bool, handler func(call *sidecar.DaemonCall) (any, error)) {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.stateLock.Lock()
				defer fake.stateLock.Unlock()
				return handler(call)
			}}); err != nil {
				t.Fatal(err)
			}
		}
		handle(sidecar.HarnessDaemonMethodInstructionsShow, false, func(call *sidecar.DaemonCall) (any, error) { return &fake.defaults, nil })
		handle(sidecar.HarnessDaemonMethodInstructionsSet, true, func(call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.HarnessInstructionsSetParams{}
			fake.sets = append(fake.sets, params)
			return nil, decodeUrParams(call, params)
		})
		handle(sidecar.HarnessDaemonMethodMentor, true, func(call *sidecar.DaemonCall) (any, error) {
			return &sidecar.HarnessMentors{Default: "a-mentor"}, nil
		})
		handle(sidecar.ThreadDaemonList, false, func(call *sidecar.DaemonCall) (any, error) {
			fake.reads += 1
			if fake.digestThen != nil && 1 < fake.reads {
				fake.digest = fake.digestThen
			}
			return &sidecar.ThreadReview{Cursor: "c", Weekly: fake.digest}, nil
		})
		handle(sidecar.ThreadDaemonWeekly, true, func(call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.ThreadDaemonParams{}
			fake.weeklies = append(fake.weeklies, params)
			return nil, decodeUrParams(call, params)
		})
	})
	tty := &testTty{lines: answers}
	return fake, tty, func(args ...string) (int, string, string) {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(t.Context(), append([]string{"ur", "harness", "settings"}, args...))
		return code, stdout.String(), stderr.String()
	}
}

func TestUrHarnessSettingsShown(t *testing.T) {
	fake, _, run := newTestUrHarnessSettings(t)
	fake.digest = &sidecar.ThreadWeekly{Day: time.Wednesday, Hour: 7, Minute: 30}
	code, stdout, stderr := run()
	if code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"busy", "auto", "60 minutes", "30 minutes", "Wednesday 07:30", "a-mentor", "9 bytes"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
	if len(fake.sets) != 0 || len(fake.weeklies) != 0 {
		t.Fatal("a reading command wrote")
	}
}

func TestUrHarnessSettingsSaved(t *testing.T) {
	fake, tty, run := newTestUrHarnessSettings(t, "y")
	code, stdout, stderr := run("--when-busy=queue", "--deadline-minutes=90", "--proposal-minutes=45", "--first-pass=off", "--digest=mon 09:05")
	if code != urExitOk || !strings.Contains(stdout, "Change saved.") || !strings.Contains(tty.written.String(), "Save this for new runs?") {
		t.Fatalf("exit %d: %s%s", code, stdout, stderr)
	}
	if len(fake.sets) != 2 || len(fake.weeklies) != 1 {
		t.Fatalf("%d saves, %d digests", len(fake.sets), len(fake.weeklies))
	}
	parallel, deadline := fake.sets[0], fake.sets[1]
	if parallel.VaultId != fake.defaults.VaultId || parallel.Parallel == nil || parallel.Parallel.WhenBusy != sidecar.HarnessWhenBusyQueue ||
		parallel.Parallel.Hedge != sidecar.HarnessHedgeAuto || *parallel.BeforeParallel != *fake.defaults.Parallel || parallel.Deadline != nil || parallel.Text != nil {
		t.Fatalf("sessions: %+v", parallel)
	}
	if want := (sidecar.HarnessDeadlineDefaults{DefaultMinutes: 90, ProposalCapMinutes: 45}); deadline.Deadline == nil || *deadline.Deadline != want ||
		*deadline.BeforeDeadline != *fake.defaults.Deadline || deadline.Parallel != nil {
		t.Fatalf("deadlines: %+v", deadline)
	}
	if weekly := fake.weeklies[0].Weekly; weekly == nil || *weekly != (sidecar.ThreadWeekly{Day: time.Monday, Hour: 9, Minute: 5}) {
		t.Fatalf("digest: %+v", weekly)
	}
}

func TestUrHarnessSettingsSaysWhatHedgingCosts(t *testing.T) {
	fake, _, run := newTestUrHarnessSettings(t, "n")
	code, stdout, _ := run("--hedge=on")
	if code != urExitOk || !strings.Contains(stdout, "you pay for both") || !strings.Contains(stdout, "Nothing changed.") || len(fake.sets) != 0 {
		t.Fatalf("exit %d, %d saves: %s", code, len(fake.sets), stdout)
	}
}

func TestUrHarnessSettingsRefused(t *testing.T) {
	for _, arg := range []string{"--when-busy=later", "--hedge=maybe", "--deadline-minutes=0", "--proposal-minutes=x", "--first-pass=yes", "--digest=monday", "--digest=mo 09:00", "--digest=monday 25:00"} {
		fake, _, run := newTestUrHarnessSettings(t, "y")
		if code, stdout, _ := run(arg); code == urExitOk || len(fake.sets) != 0 || len(fake.weeklies) != 0 {
			t.Errorf("%s: exit %d: %s", arg, code, stdout)
		}
	}
	fake, tty, run := newTestUrHarnessSettings(t, "y")
	if code, stdout, _ := run("--when-busy=auto", "--digest=off"); code != urExitOk || !strings.Contains(stdout, "Nothing changes") || len(fake.sets) != 0 || tty.written.Len() != 0 {
		t.Errorf("the same values again: exit %d: %s", code, stdout)
	}
}

func TestUrHarnessSettingsDigestChangedElsewhere(t *testing.T) {
	fake, _, run := newTestUrHarnessSettings(t, "y")
	fake.digestThen = &sidecar.ThreadWeekly{Day: time.Friday, Hour: 18}
	code, _, stderr := run("--when-busy=queue", "--digest=monday 09:00")
	if code == urExitOk || len(fake.weeklies) != 0 || !strings.Contains(stderr, "saved: sessions") || !strings.Contains(stderr, "Friday 18:00") {
		t.Fatalf("exit %d, %d digests: %s", code, len(fake.weeklies), stderr)
	}
}
