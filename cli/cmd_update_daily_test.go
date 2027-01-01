// The daily check's focused tests (DESIGN-COMPUTE §45.10, §45.11; INTEGRATION.md's UPD-8 and UPD-9 entry points, in one
// process): each person's daemons step the schedule through urUpdater.dailyStep, as daemon_update.go's job does, on a
// test clock the test moves to each step's answer, against cmd_update_fixture_test.go's stand-ins; `ur update --daily`
// and `ur status` run from their argv. The end-to-end TestE2eUserUpd8 and TestE2eUserUpd9 in Linux containers stay
// the integration developer's.

package cli

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One daemon of a person's, stepping the daily check.
type testUpdateDaemon struct {
	world   *testUpdateWorld
	updater *urUpdater
	next    time.Time
}

// How many times ur asked for the newest release's statement.
func testUpdateStatementReads(requests []*http.Request) int {
	count := 0
	for _, request := range requests {
		if request.URL.Path == "/releases/latest/download/ur-release.json" {
			count += 1
		}
	}
	return count
}

// Checks every request names its file alone: a GET with User-Agent ur, no query and no other header (§45.11).
func checkTestUpdateRequestsNameNoOne(t *testing.T, requests []*http.Request) {
	t.Helper()
	for _, request := range requests {
		if request.Method != http.MethodGet || request.URL.RawQuery != "" || request.Header.Get("User-Agent") != "ur" {
			t.Errorf("a request names more than its file: %v", testUpdateRequestLines([]*http.Request{request}))
		}
		for name := range request.Header {
			if name != "User-Agent" && name != "Accept-Encoding" {
				t.Errorf("a request carries %s", name)
			}
		}
		if strings.Contains(request.URL.Path, testUpdateOld) {
			t.Errorf("a request names the running version: %s", request.URL.Path)
		}
	}
}

// Steps daemons, each at the time its last step answered or a WatchInterval after it, every world's clock moved to the
// step's time, until until; calls each check's time and its world to seen.
func stepTestUpdateDaemons(t *testing.T, daemons []*testUpdateDaemon, until time.Time, seen func(world *testUpdateWorld, at time.Time)) {
	t.Helper()
	for {
		var earliest *testUpdateDaemon
		for _, daemon := range daemons {
			if earliest == nil || daemon.next.Before(earliest.next) {
				earliest = daemon
			}
		}
		if !earliest.next.Before(until) {
			return
		}
		at := earliest.next
		for _, daemon := range daemons {
			daemon.world.clock = at
		}
		step := earliest.updater.dailyStep(context.Background())
		if step.err != nil {
			t.Fatalf("the step at %s: %v", at, step.err)
		}
		if step.checked && seen != nil {
			seen(earliest.world, at)
		}
		earliest.next = step.next
		if earliest.next.IsZero() || !at.Before(earliest.next) {
			earliest.next = at.Add(earliest.world.settings.WatchInterval)
		}
	}
}

// UPD-8: over 30 days each person's daemons check once a day, at a minute that differs from day to day, one of dana's
// two daemons checking for both; every request is a GET of a public file naming no one; and nothing is installed.
func TestUpdateDailyChecksOnceADayAtADrawnMinute(t *testing.T) {
	dana := newTestUpdateWorld(t, testUpdateOld)
	sam := newTestUpdateWorld(t, testUpdateOld)
	for _, world := range []*testUpdateWorld{dana, sam} {
		world.installScript(testUpdateOld)
		world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	}
	link := dana.linkTarget()
	daemons := []*testUpdateDaemon{
		{world: dana, updater: dana.updater(), next: testUpdateStart},
		{world: dana, updater: dana.updater(), next: testUpdateStart},
		{world: sam, updater: sam.updater(), next: testUpdateStart},
	}
	checks := map[*testUpdateWorld][]time.Time{}
	reads := map[*testUpdateWorld]int{}
	initialDownloads := map[*testUpdateWorld]int{}
	stepTestUpdateDaemons(t, daemons, testUpdateStart.Add(30*24*time.Hour), func(world *testUpdateWorld, at time.Time) {
		checks[world] = append(checks[world], at)
		// each check reads the statement once
		count := testUpdateStatementReads(world.github.recorded())
		asked := world.github.askedPaths()
		if count == 1 {
			// Only the first check reads the sums and signatures.
			initialDownloads[world] = len(asked) - 1
		} else if len(asked) != count+initialDownloads[world] {
			t.Fatalf("a repeat check read more than the statement: %v", asked)
		}
		if count != reads[world]+1 {
			t.Fatalf("a check at %s read the statement %d times", at, count-reads[world])
		}
		reads[world] = count
	})
	for name, world := range map[string]*testUpdateWorld{"dana": dana, "sam": sam} {
		days := map[string]int{}
		minutes := map[int]bool{}
		for i, at := range checks[world] {
			days[at.Format(time.DateOnly)] += 1
			if i == 0 {
				if testUpdateStart.Add(world.settings.StaleCheckWithin).Before(at) {
					t.Errorf("%s's first check is at %s, past the hour", name, at)
				}
				continue
			}
			minutes[at.Hour()*60+at.Minute()] = true
		}
		for day := 0; day < 30; day += 1 {
			date := testUpdateStart.Add(time.Duration(day) * 24 * time.Hour).Format(time.DateOnly)
			if days[date] != 1 {
				t.Errorf("%s checked %d times on %s", name, days[date], date)
			}
		}
		if len(minutes) < 20 {
			t.Errorf("%s's checks fell on %d minutes of the day in 30 days", name, len(minutes))
		}
		checkTestUpdateRequestsNameNoOne(t, world.github.recorded())
		for _, path := range world.github.askedPaths() {
			if strings.HasPrefix(filepath.Base(path), "ur-2") || strings.HasPrefix(filepath.Base(path), "ur_") {
				t.Errorf("%s's daily checks downloaded %s", name, path)
			}
		}
		if state := world.readState(); state.Floor != testUpdateNew || state.GoodAt.IsZero() || state.FailedCount != 0 {
			t.Errorf("%s's state after 30 days: %+v", name, state)
		}
	}
	if dana.linkTarget() != link {
		t.Fatal("a daily check moved the link")
	}
}

// One daemon's step while another holds the person's lock does nothing, and the holder's check stands for both.
func TestUpdateDailyCheckLockLetsOneDaemonCheck(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	first := world.updater()
	second := world.updater()
	// the first step draws the first check within the hour
	step := first.dailyStep(context.Background())
	if step.checked || step.err != nil || step.next.Before(testUpdateStart) || testUpdateStart.Add(time.Hour).Before(step.next) {
		t.Fatalf("the first step: %+v", step)
	}
	world.clock = step.next
	unlock, locked, err := first.lockState(false)
	if err != nil || !locked {
		t.Fatalf("the lock: %v %v", locked, err)
	}
	if held := second.dailyStep(context.Background()); held.checked || held.err != nil || !held.next.IsZero() {
		t.Fatalf("a step under another's lock: %+v", held)
	}
	if _, locked, _ := second.lockState(false); locked {
		t.Fatal("two daemons hold the lock")
	}
	unlock()
	if checked := first.dailyStep(context.Background()); !checked.checked || checked.err != nil {
		t.Fatalf("the check: %+v", checked)
	}
	// the other reads its result: its own step finds the next check a period away
	if after := second.dailyStep(context.Background()); after.checked || !world.clock.Add(time.Hour).Before(after.next) {
		t.Fatalf("the other daemon's step after the check: %+v", after)
	}
	if reads := testUpdateStatementReads(world.github.recorded()); reads != 1 {
		t.Fatalf("the statement read %d times", reads)
	}
}

// A check made while the computer's clock ran weeks ahead kept its own time and a next one just as far off. Once the clock
// is set right, the person's next daemon checks within the hour and then once a day, as if it had never checked; a
// next check drawn less than two periods off is an ordinary one, and stands.
func TestUpdateDailyCheckOutlivesAClockThatRanAhead(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	ahead := testUpdateStart.Add(40 * 24 * time.Hour)
	reads := func() int { return testUpdateStatementReads(world.github.recorded()) }
	stepTestUpdateDaemons(t, []*testUpdateDaemon{{world: world, updater: world.updater(), next: ahead}}, ahead.Add(2*time.Hour), nil)
	if state := world.readState(); reads() != 1 || state.CheckedAt.Before(ahead) || state.NextCheckAt.Before(ahead) {
		t.Fatalf("under the clock that ran ahead: %d checks, %+v", reads(), state)
	}

	checks := []time.Time{}
	stepTestUpdateDaemons(t, []*testUpdateDaemon{{world: world, updater: world.updater(), next: testUpdateStart}}, testUpdateStart.Add(5*24*time.Hour), func(world *testUpdateWorld, at time.Time) {
		checks = append(checks, at)
	})
	if len(checks) == 0 || testUpdateStart.Add(world.settings.StaleCheckWithin).Before(checks[0]) {
		t.Fatalf("with the clock set right at %s ur checked at %v, want within the hour", testUpdateStart, checks)
	}
	if len(checks) < 4 || 6 < len(checks) {
		t.Fatalf("ur checked %d times in the five days after: %v", len(checks), checks)
	}

	// a clock a few minutes ahead at the last check is no reason to check again
	drawn := world.readState().NextCheckAt
	world.clock = world.readState().CheckedAt.Add(-5 * time.Minute)
	if step := world.updater().dailyStep(context.Background()); step.checked || step.err != nil || !world.readState().NextCheckAt.Equal(drawn) {
		t.Fatalf("minutes before the last check: %+v, and the next is drawn for %s, not %s", step, world.readState().NextCheckAt, drawn)
	}
}

// A daemon that started while the computer's clock was years behind, as a board with no clock of its own does until the
// network sets it, or months ahead, keeps a schedule that far off for as long as it runs. Beside one that started right it
// checks no more than once a day, and neither takes the other's times for a clock's mistake.
func TestUpdateDailyCheckOnceADayBesideADaemonOfAWrongStart(t *testing.T) {
	for _, off := range []time.Duration{-56 * 365 * 24 * time.Hour, 90 * 24 * time.Hour} {
		for _, wrongAlone := range []bool{false, true} {
			world := newTestUpdateWorld(t, testUpdateOld)
			world.installScript(testUpdateOld)
			world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
			right, wrong := world.updater(), world.updater()
			checks := []time.Time{}
			for at := testUpdateStart; at.Before(testUpdateStart.Add(5 * 24 * time.Hour)); at = at.Add(10 * time.Minute) {
				world.clock = at
				steps := []*urUpdateDailyStep{wrong.dailyStepAt(context.Background(), at.Add(off), at)}
				if !wrongAlone {
					steps = append(steps, right.dailyStepAt(context.Background(), at, at))
				}
				for _, step := range steps {
					if step.err != nil {
						t.Fatalf("off by %s, at %s: %v", off, at, step.err)
					}
					if step.checked {
						checks = append(checks, at)
					}
				}
			}
			if len(checks) < 4 || 6 < len(checks) {
				t.Errorf("off by %s, alone %t, ur checked %d times in five days", off, wrongAlone, len(checks))
			}
		}
	}
}

// A state that cannot be written, as on a full disk, still says that the check is due: the daemon goes by the one it
// made, and does not make it again at every look. Once there is room the next check is kept.
func TestUpdateDailyCheckIsNotRepeatedWhereItCannotBeKept(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	updater := world.updater()
	ctx := context.Background()
	drawn := updater.dailyStep(ctx)
	if drawn.checked || drawn.err != nil {
		t.Fatalf("the first step: %+v", drawn)
	}
	t.Cleanup(func() { os.Chmod(world.state, 0o700) })
	if err := os.Chmod(world.state, 0o500); err != nil {
		t.Fatal(err)
	}
	world.clock = drawn.next
	checked := updater.dailyStep(ctx)
	if !checked.checked || checked.err == nil || !strings.Contains(checked.err.Error(), "the update state could not be kept") {
		t.Fatalf("the check: %+v", checked)
	}
	for range 5 {
		world.clock = world.clock.Add(world.settings.WatchInterval)
		if again := updater.dailyStep(ctx); again.checked || again.err != nil || !again.next.Equal(checked.next) {
			t.Fatalf("a look after it: %+v", again)
		}
	}
	if err := os.Chmod(world.state, 0o700); err != nil {
		t.Fatal(err)
	}
	world.clock = checked.next
	if next := updater.dailyStep(ctx); !next.checked || next.err != nil || !world.readState().CheckedAt.Equal(world.clock) {
		t.Fatalf("the next day's check: %+v", next)
	}
	if reads := testUpdateStatementReads(world.github.recorded()); reads != 2 {
		t.Fatalf("the latest statement was read %d times", reads)
	}
}

// Checks that fail where the state cannot be written, as on a full disk with the network down, are tried again after an
// hour, then after three, then at the next day's drawn minute all the same, not each hour until there is room. A state
// that another ur of the person's wrote since counts anew.
func TestUpdateDailyCheckCountsItsFailuresWhereTheyCannotBeKept(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	world.github.markLatest("")
	updater := world.updater()
	ctx := context.Background()
	step := updater.dailyStep(ctx)
	if step.checked || step.err != nil {
		t.Fatalf("the first step: %+v", step)
	}
	t.Cleanup(func() { os.Chmod(world.state, 0o700) })
	if err := os.Chmod(world.state, 0o500); err != nil {
		t.Fatal(err)
	}
	for i, delay := range []time.Duration{time.Hour, 3 * time.Hour} {
		world.clock = step.next
		if step = updater.dailyStep(ctx); !step.checked || step.err == nil || !step.next.Equal(world.clock.Add(delay)) {
			t.Fatalf("failure %d: %+v", i+1, step)
		}
	}
	world.clock = step.next
	tomorrow := world.clock.Truncate(24 * time.Hour).Add(24 * time.Hour)
	if step = updater.dailyStep(ctx); !step.checked || step.next.Before(tomorrow) {
		t.Fatalf("the third failure: %+v", step)
	}

	// there is room again, and the person's own ur writes the state: this daemon goes by it
	if err := os.Chmod(world.state, 0o700); err != nil {
		t.Fatal(err)
	}
	drawn := world.clock.Add(2 * time.Hour)
	if err := world.updater().changeState(func(state *urUpdateState) error {
		state.CheckedAt, state.NextCheckAt, state.FailedCount = world.clock, drawn, 1
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if step = updater.dailyStep(ctx); step.checked || step.err != nil || !step.next.Equal(drawn) {
		t.Fatalf("the look at the state written since: %+v", step)
	}
	world.clock = drawn
	if step = updater.dailyStep(ctx); !step.checked || !step.next.Equal(drawn.Add(3*time.Hour)) || world.readState().FailedCount != 2 {
		t.Fatalf("a second failure after it: %+v", step)
	}
}

// A failed check is tried again after an hour, then after three, then at the next day's drawn minute.
func TestUpdateDailyCheckRetriesAfterOneHourAndThreeHours(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	release := world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	world.github.markLatest("")
	updater := world.updater()
	step := updater.dailyStep(context.Background())
	world.clock = step.next
	failed := updater.dailyStep(context.Background())
	if !failed.checked || failed.err == nil || !failed.next.Equal(world.clock.Add(time.Hour)) {
		t.Fatalf("the first failure: %+v", failed)
	}
	world.clock = failed.next
	failed = updater.dailyStep(context.Background())
	if !failed.checked || failed.err == nil || !failed.next.Equal(world.clock.Add(3*time.Hour)) {
		t.Fatalf("the second failure: %+v", failed)
	}
	world.clock = failed.next
	failed = updater.dailyStep(context.Background())
	tomorrow := world.clock.Truncate(24 * time.Hour).Add(24 * time.Hour)
	if !failed.checked || failed.err == nil || failed.next.Before(tomorrow) || !failed.next.Before(tomorrow.Add(24*time.Hour)) {
		t.Fatalf("the third failure: %+v", failed)
	}
	if state := world.readState(); state.FailedCount != 0 || !state.GoodAt.IsZero() || !strings.Contains(state.Result, "no release of ur is published yet") {
		t.Fatalf("the state after three failures: %+v", state)
	}
	// ur status names the failure, and the next day's check passes once the file is back
	if lines := updater.statusLines(context.Background()); len(lines) != 1 || !strings.Contains(lines[0], "the last check, at ") || !strings.Contains(lines[0], "failed") {
		t.Fatalf("status lines: %q", lines)
	}
	world.github.markLatest(release.version)
	world.clock = failed.next
	passed := updater.dailyStep(context.Background())
	if !passed.checked || passed.err != nil {
		t.Fatalf("the next day's check: %+v", passed)
	}
	if reads := testUpdateStatementReads(world.github.recorded()); reads != 4 {
		t.Fatalf("the statement read %d times", reads)
	}
}

// A daemon that starts more than two days after the last check checks within the hour, whatever was drawn; a recent
// check keeps its drawn time.
func TestUpdateDailyCheckWithinTheHourAfterTwoDays(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	updater := world.updater()
	drawn := testUpdateStart.Add(20 * time.Hour)
	if err := updater.changeState(func(state *urUpdateState) error {
		state.CheckedAt = testUpdateStart.Add(-50 * time.Hour)
		state.NextCheckAt = drawn
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	step := updater.dailyStep(context.Background())
	if step.checked || step.next.Before(testUpdateStart) || testUpdateStart.Add(time.Hour).Before(step.next) {
		t.Fatalf("a stale state's step: %+v", step)
	}
	if err := updater.changeState(func(state *urUpdateState) error {
		state.CheckedAt = testUpdateStart.Add(-20 * time.Hour)
		state.NextCheckAt = drawn
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if step := updater.dailyStep(context.Background()); step.checked || !step.next.Equal(drawn) {
		t.Fatalf("a recent state's step: %+v", step)
	}
	if reads := testUpdateStatementReads(world.github.recorded()); reads != 0 {
		t.Fatalf("the statement read %d times", reads)
	}
}

// UPD-9: `ur update --daily off` stops a person's daily checks; /etc/ur/update.json stops everyone's and wins, and
// `--daily on` is refused naming it; `ur update --check` still checks; with the file gone, `--daily on` brings the next
// check within the day. An agent cannot change the setting.
func TestUpdateDailyOffStopsTheChecks(t *testing.T) {
	dana := newTestUpdateWorld(t, testUpdateOld)
	sam := newTestUpdateWorld(t, testUpdateOld)
	system := filepath.Join(t.TempDir(), "etc", "ur", "update.json")
	for _, world := range []*testUpdateWorld{dana, sam} {
		world.installScript(testUpdateOld)
		world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		world.settings.SystemConfigPath = system
		// a daemon whose checks are off looks again each hour here, for fewer steps over two weeks
		world.settings.WatchInterval = time.Hour
	}

	dana.harness = true
	if code, _, stderr := dana.update(nil, "--daily", "off"); code != urExitFailed || !strings.Contains(stderr, "only a person can install an update") {
		t.Fatalf("an agent's --daily off: %d %q", code, stderr)
	}
	dana.harness = false
	if code, stdout, stderr := dana.update(nil, "--daily", "off"); code != urExitOk || !strings.Contains(stdout, "no longer checks") {
		t.Fatalf("--daily off: %d %q %q", code, stdout, stderr)
	}
	if code, _, stderr := dana.update(nil, "--daily", "sometimes"); code != urExitFailed || !strings.Contains(stderr, "--daily takes on or off") {
		t.Fatalf("--daily sometimes: %d %q", code, stderr)
	}
	daemons := []*testUpdateDaemon{
		{world: dana, updater: dana.updater(), next: testUpdateStart},
		{world: sam, updater: sam.updater(), next: testUpdateStart},
	}
	samChecks := 0
	countSam := func(world *testUpdateWorld, at time.Time) {
		if world == sam {
			samChecks += 1
		}
	}
	week := testUpdateStart.Add(7 * 24 * time.Hour)
	stepTestUpdateDaemons(t, daemons, week, countSam)
	if reads := testUpdateStatementReads(dana.github.recorded()); reads != 0 {
		t.Fatalf("dana's daemons read the statement %d times with her checks off", reads)
	}
	samReads := testUpdateStatementReads(sam.github.recorded())
	if samReads != samChecks || samChecks < 7 {
		t.Fatalf("sam's daemon checked %d times in a week, reading the statement %d times", samChecks, samReads)
	}

	if err := os.MkdirAll(filepath.Dir(system), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(system, []byte(`{"daily": "off"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stepTestUpdateDaemons(t, daemons, week.Add(7*24*time.Hour), nil)
	if reads := testUpdateStatementReads(sam.github.recorded()); reads != samReads {
		t.Fatalf("sam's daemon read the statement %d times past the administrator's file", reads-samReads)
	}
	if code, _, stderr := sam.update(nil, "--daily", "on"); code != urExitFailed || !strings.Contains(stderr, system) {
		t.Fatalf("sam's --daily on under the file: %d %q", code, stderr)
	}
	// a person's own check still runs: one GET of the statement, exit 2 for the newer release
	before := testUpdateStatementReads(dana.github.recorded())
	if code, stdout, _ := dana.update(nil, "--check"); code != urUpdateExitNewer || !strings.Contains(stdout, "ur "+testUpdateNew+" is out") {
		t.Fatalf("dana's --check: %d %q", code, stdout)
	}
	if reads := testUpdateStatementReads(dana.github.recorded()); reads != before+1 {
		t.Fatalf("dana's --check read the statement %d times", reads-before)
	}
	// a file that is not on or off reads as off
	if err := os.WriteFile(system, []byte(`{"daily": "weekly"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if off, why := sam.updater().systemDailyOff(); !off || !strings.Contains(why, "cannot be read as on or off") {
		t.Fatalf("an unreadable file: %v %q", off, why)
	}

	if err := os.Remove(system); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := dana.update(nil, "--daily", "on"); code != urExitOk || !strings.Contains(stdout, "within the day") {
		t.Fatalf("--daily on: %d %q %q", code, stdout, stderr)
	}
	before = testUpdateStatementReads(dana.github.recorded())
	now := dana.clock
	daemons[0].next = now
	stepTestUpdateDaemons(t, daemons[:1], now.Add(24*time.Hour), nil)
	if reads := testUpdateStatementReads(dana.github.recorded()); reads != before+1 {
		t.Fatalf("dana's daemon read the statement %d times in the day after --daily on", reads-before)
	}
}

// `ur status` names a newer release from the person's state, with no network, and an expired statement in §45.7's
// words.
func TestUpdateStatusNamesANewerRelease(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	if code, _, _ := world.update(nil, "--check"); code != urUpdateExitNewer {
		t.Fatalf("--check exits %d", code)
	}
	daemon := startTestControlDaemon(t, &testUrDaemonTarget{}, nil)
	status := func() string {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.settings.Update = world.settings
		cli.updateHost = world.host
		if code := cli.main(context.Background(), []string{"ur", "status"}); code != urExitOk {
			t.Fatalf("status exits %d: %q", code, stderr.String())
		}
		return stdout.String()
	}
	requests := len(world.github.recorded())
	if out := status(); !strings.Contains(out, "update:     ur "+testUpdateNew+" is out (this is "+testUpdateOld+"): ur update\n") || strings.Count(out, "update:") != 1 {
		t.Fatalf("status:\n%s", out)
	}
	if len(world.github.recorded()) != requests {
		t.Fatal("ur status reached the stand-in")
	}
	world.clock = testUpdateStart.Add(61 * 24 * time.Hour)
	if out := status(); !strings.Contains(out, "update:     The newest signed release of ur is too old to rely on (it was good until 2027-02-08), ") {
		t.Fatalf("status past the expiry:\n%s", out)
	}
}

// §45.8: a daemon of another release refuses a newer ur's hello, and `ur status` says which runs which and that the
// daemon restarts when idle, in place of the daemon's status.
func TestUpdateStatusNamesADaemonOfAnotherRelease(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateNew)
	directory := shortTestDirectory(t)
	socketPath := filepath.Join(directory, "s")
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance:       "test",
		StateDirectory: directory,
		SocketPath:     socketPath,
		Local:          sidecar.DefaultSidecarSettings().LocalSettings,
		Ingest:         sidecartest.IngestFrom(os.Getpid()),
		Version:        testUpdateOld,
	})
	if err != nil {
		t.Fatal(err)
	}
	ran := make(chan struct{})
	go func() {
		defer close(ran)
		daemon.Run()
	}()
	t.Cleanup(func() {
		daemon.Close()
		<-ran
	})
	cli, stdout, stderr := newTestUrCli(socketPath)
	cli.settings.Update = world.settings
	cli.updateHost = world.host
	// no host is out of reach, so nothing but the daemon's release is the matter
	cli.hostList = func() (*sidecar.SidecarHostList, error) { return &sidecar.SidecarHostList{}, nil }
	if code := cli.main(context.Background(), []string{"ur", "status"}); code != urExitOk {
		t.Fatalf("status exits %d: %q", code, stderr.String())
	}
	if want := "daemon:     the daemon runs " + testUpdateOld + "; ur is " + testUpdateNew + ": it restarts when idle\n"; !strings.Contains(stdout.String(), want) {
		t.Fatalf("status:\n%s", stdout.String())
	}
	// and it points at doctor, which can restart it now
	if !strings.HasSuffix(stdout.String(), "\nur doctor checks this computer's setup and fixes what it can\n") {
		t.Fatalf("status names no doctor:\n%s", stdout.String())
	}
	// elsewhere no daemon restarts by itself, so the refusal stays an error
	world.host.goos = "darwin"
	cli, _, _ = newTestUrCli(socketPath)
	cli.settings.Update = world.settings
	cli.updateHost = world.host
	if code := cli.main(context.Background(), []string{"ur", "status"}); code != urExitFailed {
		t.Fatalf("status on macOS exits %d", code)
	}
}

// The console's hint line names a newer release once a day for each release, and a release newer still at once.
func TestUpdateConsoleHintOnceADayForEachRelease(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	cli, _, _ := newTestUrCli("")
	cli.settings.Update = world.settings
	cli.updateHost = world.host
	if hint := cli.takeUpdateHint(); hint != "" {
		t.Fatalf("a hint with nothing newer: %q", hint)
	}
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	if code, _, _ := world.update(nil, "--check"); code != urUpdateExitNewer {
		t.Fatalf("--check exits %d", code)
	}
	if hint := cli.takeUpdateHint(); hint != "ur "+testUpdateNew+" is out · ur update" {
		t.Fatalf("the hint: %q", hint)
	}
	world.clock = testUpdateStart.Add(23 * time.Hour)
	if hint := cli.takeUpdateHint(); hint != "" {
		t.Fatalf("a second hint the same day: %q", hint)
	}
	world.release(testUpdateNext, 1, world.clock.Add(-time.Minute), false)
	if code, _, _ := world.update(nil, "--check"); code != urUpdateExitNewer {
		t.Fatalf("--check exits %d", code)
	}
	if hint := cli.takeUpdateHint(); hint != "ur "+testUpdateNext+" is out · ur update" {
		t.Fatalf("a newer release's hint: %q", hint)
	}
	world.clock = world.clock.Add(24 * time.Hour)
	if hint := cli.takeUpdateHint(); hint != "ur "+testUpdateNext+" is out · ur update" {
		t.Fatalf("the next day's hint: %q", hint)
	}
}

// The first timer wakes a little late. A later daemon may see a corrected wall clock, but the job
// keeps scheduling by elapsed time and verifies any change to the statement, even at the same version.
func TestUpdateDailyDelayedTimerAndClockChange(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	release := world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	updater := world.updater()
	ctx := context.Background()
	draw := updater.dailyStep(ctx)
	world.clock = draw.next.Add(time.Millisecond)
	step := updater.dailyStep(ctx)
	if !step.checked || step.err != nil {
		t.Fatalf("missed the first check: %+v", step)
	}
	world.clock = world.clock.Add(-48 * time.Hour)
	if step := updater.dailyStepAt(ctx, draw.next.Add(time.Minute), world.clock); step.checked || step.err != nil {
		t.Fatalf("a clock jump triggered a check: %+v", step)
	}
	world.github.put(testUpdateFilePath(release.version, "ur-release.json"), append(release.statement, ' '))
	if next := updater.dailyStepAt(ctx, step.next, world.clock); !next.checked || next.err == nil {
		t.Fatalf("a changed statement passed without verification: %+v", next)
	}
}

// The daemon's transport routes HTTPS through the configured proxy, including during a check that fails.
func TestUpdateDailyHonorsHttpsProxy(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.settings.ReleasesBaseUrl = "https://releases.example/releases"
	world.environment["HTTPS_PROXY"] = world.github.server.URL
	world.host.random = func(int64) int64 { return 0 }
	step := world.updater().dailyStep(context.Background())
	requests := world.github.recorded()
	if !step.checked || step.err == nil || len(requests) != 1 || requests[0].Method != http.MethodConnect || requests[0].Host != "releases.example:443" {
		t.Fatalf("proxy requests %v, check %+v", testUpdateRequestLines(requests), step)
	}
}

// NO_PROXY leaves a host to the computer's own route here as it does for the daemon's dials (https_proxy.go), and a
// value ur cannot read as a proxy ends the check without repeating the value, which may hold a password.
func TestUpdateDailyHonorsNoProxy(t *testing.T) {
	for _, c := range []struct {
		noProxy map[string]string
		proxy   bool
	}{
		{map[string]string{"NO_PROXY": "other.example,releases.example"}, false},
		{map[string]string{"no_proxy": ".example"}, false},
		{map[string]string{"NO_PROXY": "other.example"}, true},
	} {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.environment["HTTPS_PROXY"] = "http://dana:word@proxy.example:3128"
		for name, value := range c.noProxy {
			world.environment[name] = value
		}
		request, err := http.NewRequest(http.MethodGet, "https://releases.example/releases/latest/download/ur-release.json", nil)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := world.updater().httpClient().Transport.(*http.Transport).Proxy(request)
		if err != nil || (proxy != nil) != c.proxy {
			t.Errorf("with %v the proxy is %v: %v", c.noProxy, proxy, err)
		}
	}
	world := newTestUpdateWorld(t, testUpdateOld)
	world.settings.ReleasesBaseUrl = "https://releases.example/releases"
	world.environment["HTTPS_PROXY"] = "http://dana:word%zz@proxy.example:3128"
	world.host.random = func(int64) int64 { return 0 }
	if step := world.updater().dailyStep(context.Background()); !step.checked || !errors.Is(step.err, errUrHttpsProxy) || strings.Contains(step.err.Error(), "word") || 0 < len(world.github.recorded()) {
		t.Errorf("a proxy that does not parse: %+v", step)
	}
}
