// The daemon's restart after an update (DESIGN-COMPUTE §45.8, D-UPD-9; UPD-1's daemon): a daemon watches ur's stable
// path and restarts on the release there at its next idle minute, within 24 hours whatever is open, or at once after
// `ur update --restart now`; through its unit, by ending, or not at all when run by hand. The steps run on a test clock
// the test moves; one test runs the job beside a real daemon, which it closes.

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What a daemon's job did to it.
type testUpdateRestarts struct {
	stateLock sync.Mutex
	quiet     bool
	commands  [][]string
	stops     []error
	runErr    error
}

func (self *testUpdateRestarts) setQuiet(quiet bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.quiet = quiet
}

// The job's arguments over these records, as unit, auto-spawned or run by hand.
func (self *testUpdateRestarts) args(unit bool, autoSpawned bool) *urDaemonUpdateArgs {
	return &urDaemonUpdateArgs{
		Unit:        unit,
		AutoSpawned: autoSpawned,
		Quiet: func(quiet time.Duration) bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.quiet
		},
		Stop: func(err error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.stops = append(self.stops, err)
		},
		Run: func(ctx context.Context, argv []string) ([]byte, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.commands = append(self.commands, slices.Clone(argv))
			return nil, self.runErr
		},
		Log: sidecar.NewNoopLogger(),
	}
}

func (self *testUpdateRestarts) counts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.commands), len(self.stops)
}

// A daemon's job in world, of instance default, on clock, which the world's ur reads too.
func newTestUpdateJob(t *testing.T, world *testUpdateWorld, clock *sidecartest.FakeClock, args *urDaemonUpdateArgs) *urDaemonUpdate {
	t.Helper()
	world.host.now = clock.Now
	args.Clock = clock
	cli, _, _ := newTestUrCli("")
	cli.instance = "default"
	cli.settings.Update = world.settings
	cli.updateHost = world.host
	job := newUrDaemonUpdate(cli, args)
	if job == nil {
		t.Fatal("a release's daemon has no update job")
	}
	return job
}

// D-UPD-9: once the link names another release, a unit-run daemon waits for its idle minute and then asks its unit to
// restart it, once; a daemon that started on the new release watches it and does nothing.
func TestUpdateDaemonRestartsAtItsIdleMinute(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	restarts := &testUpdateRestarts{}
	clock := sidecartest.NewFakeClock(world.clock)
	job := newTestUpdateJob(t, world, clock, restarts.args(true, false))
	if job.stablePath != filepath.Join(world.settings.ScriptBinDirectory, "ur") {
		t.Fatalf("the job watches %q", job.stablePath)
	}
	ctx := context.Background()
	job.step(ctx)
	if commands, stops := restarts.counts(); commands != 0 || stops != 0 {
		t.Fatal("a daemon restarted on its own release")
	}

	// ur update moves the link; the daemon has a session open
	if code, _, stderr := world.update(&testTty{lines: []string{"y"}}); code != urExitOk {
		t.Fatalf("the update: %d %q", code, stderr)
	}
	clock.Advance(time.Hour)
	job.step(ctx)
	if commands, _ := restarts.counts(); commands != 0 {
		t.Fatal("a daemon restarted with a session open")
	}
	restarts.setQuiet(true)
	clock.Advance(time.Minute)
	job.step(ctx)
	job.step(ctx)
	restarts.stateLock.Lock()
	commands := slices.Clone(restarts.commands)
	stops := len(restarts.stops)
	restarts.stateLock.Unlock()
	want := []string{"systemctl", "--user", "--no-block", "restart", "ur@default.service"}
	if len(commands) != 1 || !slices.Equal(commands[0], want) || stops != 0 {
		t.Fatalf("the restart ran %v and stopped the daemon %d times", commands, stops)
	}

	// the daemon its unit starts again runs the new release, and the link names it
	world.host.version = testUpdateNew
	restarted := &testUpdateRestarts{quiet: true}
	again := newTestUpdateJob(t, world, clock, restarted.args(true, false))
	again.step(ctx)
	if commands, stops := restarted.counts(); commands != 0 || stops != 0 {
		t.Fatal("the restarted daemon restarted again")
	}
}

// Past 24 hours a daemon restarts whatever is open; a link put back before then is no change; a unit whose restart
// cannot run ends the daemon with an error for its Restart=on-failure.
func TestUpdateDaemonRestartsWithin24Hours(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	restarts := &testUpdateRestarts{runErr: errors.New("no user bus")}
	clock := sidecartest.NewFakeClock(world.clock)
	job := newTestUpdateJob(t, world, clock, restarts.args(true, false))
	ctx := context.Background()

	// a release put in place and taken back again before the idle minute changes nothing
	world.installScript(testUpdateNew)
	job.step(ctx)
	world.installScript(testUpdateOld)
	job.step(ctx)
	if !job.changedAt.IsZero() {
		t.Fatal("a link put back still counts as another release")
	}
	world.installScript(testUpdateNew)
	job.step(ctx)
	clock.Advance(23*time.Hour + 59*time.Minute)
	job.step(ctx)
	if commands, stops := restarts.counts(); commands != 0 || stops != 0 {
		t.Fatal("a busy daemon restarted before 24 hours")
	}
	clock.Advance(time.Minute)
	job.step(ctx)
	restarts.stateLock.Lock()
	defer restarts.stateLock.Unlock()
	if len(restarts.commands) != 1 || len(restarts.stops) != 1 || restarts.stops[0] == nil || !strings.Contains(restarts.stops[0].Error(), "has been at") {
		t.Fatalf("the restart past 24 hours: %v %v", restarts.commands, restarts.stops)
	}
}

// A unit stops the daemon as soon as it is asked, often while the command that asked is still ending, and the stop ends
// that command: the daemon ends as any stopped one does, not with an error that its unit would count as a failure.
func TestUpdateDaemonStoppedByItsUnitWhileItAsks(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	restarts := &testUpdateRestarts{quiet: true}
	args := restarts.args(true, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	asked := 0
	args.Run = func(runCtx context.Context, argv []string) ([]byte, error) {
		asked += 1
		cancel()
		<-runCtx.Done()
		return nil, errors.New("signal: killed")
	}
	job := newTestUpdateJob(t, world, sidecartest.NewFakeClock(world.clock), args)
	world.installScript(testUpdateNew)
	job.step(ctx)
	if _, stops := restarts.counts(); asked != 1 || stops != 0 {
		t.Fatalf("the unit was asked %d times, and the daemon ended itself %d times", asked, stops)
	}
}

// `ur update --restart now` restarts each of the person's daemons that started before it at once, whatever is open:
// an auto-spawned one ends, and one run by hand keeps its release, saying so; a daemon started after it does nothing.
func TestUpdateRestartNowRestartsAtOnce(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateOld, 1, testUpdateStart.Add(-time.Hour), false)
	clock := sidecartest.NewFakeClock(world.clock)
	spawned := &testUpdateRestarts{}
	spawnedJob := newTestUpdateJob(t, world, clock, spawned.args(false, true))
	byHand := &testUpdateRestarts{}
	byHandJob := newTestUpdateJob(t, world, clock, byHand.args(false, false))
	ctx := context.Background()
	clock.Advance(time.Minute)

	world.harness = true
	if code, _, _ := world.update(nil, "--restart", "now"); code != urExitFailed {
		t.Fatalf("an agent's --restart now exits %d", code)
	}
	world.harness = false
	if code, _, stderr := world.update(nil, "--restart", "later"); code != urExitFailed || !strings.Contains(stderr, "--restart takes now") {
		t.Fatalf("--restart later: %d %q", code, stderr)
	}
	code, stdout, stderr := world.update(nil, "--restart", "now")
	if code != urExitOk || !strings.Contains(stdout, "ur "+testUpdateOld+" is the newest") || !strings.Contains(stdout, "Each of your daemons restarts within a minute") {
		t.Fatalf("--restart now: %d %q %q", code, stdout, stderr)
	}
	spawnedJob.step(ctx)
	byHandJob.step(ctx)
	spawnedJob.step(ctx)
	if commands, stops := spawned.counts(); commands != 0 || stops != 1 {
		t.Fatalf("the auto-spawned daemon ran %d commands and stopped %d times", commands, stops)
	}
	if commands, stops := byHand.counts(); commands != 0 || stops != 0 || !byHandJob.restarted {
		t.Fatalf("the daemon run by hand ran %d commands and stopped %d times", commands, stops)
	}
	clock.Advance(time.Minute)
	later := &testUpdateRestarts{}
	laterJob := newTestUpdateJob(t, world, clock, later.args(false, true))
	laterJob.step(ctx)
	if _, stops := later.counts(); stops != 0 {
		t.Fatal("a daemon started after --restart now restarted")
	}
}

// A `--restart now` asked for while the computer's clock ran ahead is dated after every daemon started once the clock is
// right. The daemon it was asked of has restarted; the ones after it stay, and still take a new ask.
func TestUpdateRestartNowAskedUnderAClockThatRanAhead(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateOld, 1, testUpdateStart.Add(-time.Hour), false)
	clock := sidecartest.NewFakeClock(world.clock)
	ctx := context.Background()
	now := world.host.now
	world.host.now = func() time.Time { return testUpdateStart.Add(30 * 24 * time.Hour) }
	if code, _, stderr := world.update(nil, "--restart", "now"); code != urExitOk {
		t.Fatalf("--restart now under the clock that ran ahead: %d %q", code, stderr)
	}
	world.host.now = now

	restarts := &testUpdateRestarts{}
	job := newTestUpdateJob(t, world, clock, restarts.args(false, true))
	for range 3 {
		clock.Advance(time.Minute)
		job.step(ctx)
	}
	if _, stops := restarts.counts(); stops != 0 {
		t.Fatalf("a daemon started after the ask ended %d times", stops)
	}
	if code, _, stderr := world.update(nil, "--restart", "now"); code != urExitOk {
		t.Fatalf("--restart now: %d %q", code, stderr)
	}
	job.step(ctx)
	if _, stops := restarts.counts(); stops != 1 {
		t.Fatalf("after a new ask the daemon ended %d times", stops)
	}
}

// A daemon that started while the computer's clock ran ahead takes `--restart now` asked for once it is right, though the
// ask is dated before its start, and takes it once.
func TestUpdateRestartNowReachesADaemonOfAClockThatRanAhead(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateOld, 1, testUpdateStart.Add(-time.Hour), false)
	clock := sidecartest.NewFakeClock(testUpdateStart.Add(30 * 24 * time.Hour))
	restarts := &testUpdateRestarts{}
	job := newTestUpdateJob(t, world, clock, restarts.args(false, true))
	ctx := context.Background()
	world.host.now = func() time.Time { return testUpdateStart }
	clock.Advance(time.Minute)
	job.step(ctx)
	if _, stops := restarts.counts(); stops != 0 {
		t.Fatalf("with nothing asked the daemon ended %d times", stops)
	}
	if code, _, stderr := world.update(nil, "--restart", "now"); code != urExitOk {
		t.Fatalf("--restart now: %d %q", code, stderr)
	}
	job.step(ctx)
	job.step(ctx)
	if _, stops := restarts.counts(); stops != 1 {
		t.Fatalf("the daemon ended %d times", stops)
	}
}

// UPD-9: a daemon whose next check was drawn long before draws it again at its first look after `ur update --daily on`,
// so the check comes within the day the command names, not once the time it had drawn has come.
func TestUpdateDaemonChecksWithinTheDayAfterDailyOn(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	// the last minute of whatever is drawn from
	world.host.random = func(n int64) int64 { return n - 1 }
	clock := sidecartest.NewFakeClock(world.clock)
	job := newTestUpdateJob(t, world, clock, (&testUpdateRestarts{}).args(true, false))
	ctx := context.Background()
	job.step(ctx)
	clock.Advance(world.readState().NextCheckAt.Sub(clock.Now()))
	job.step(ctx)
	drawn := world.readState().NextCheckAt
	if reads := testUpdateStatementReads(world.github.recorded()); reads != 1 || drawn.Sub(clock.Now()) <= world.settings.CheckPeriod {
		t.Fatalf("after %d checks the next is drawn for %s, at %s", reads, drawn, clock.Now())
	}

	for _, setting := range []string{"off", "on"} {
		if code, _, stderr := world.update(nil, "--daily", setting); code != urExitOk {
			t.Fatalf("--daily %s: %d %q", setting, code, stderr)
		}
	}
	on := clock.Now()
	clock.Advance(world.settings.WatchInterval)
	job.step(ctx)
	again := world.readState().NextCheckAt
	if again.IsZero() || again.After(on.Add(world.settings.CheckPeriod+world.settings.WatchInterval)) {
		t.Fatalf("the checks were turned on at %s, and the next is drawn for %s", on, again)
	}
	clock.Advance(again.Sub(clock.Now()))
	job.step(ctx)
	if reads := testUpdateStatementReads(world.github.recorded()); reads != 2 {
		t.Fatalf("the daemon read the latest statement %d times by %s, want a second time", reads, clock.Now())
	}
}

// A daemon's clock on a busy computer: time passes after each reading of it, before the daemon does anything more.
type testUpdateBusyClock struct {
	*sidecartest.FakeClock
	passes time.Duration
}

func (self *testUpdateBusyClock) Now() time.Time {
	now := self.FakeClock.Now()
	self.FakeClock.Advance(self.passes)
	return now
}

// UPD-9: the person's two daemons on a computer so busy that time passes within each step. Neither the one that drew the
// next check nor the one that read it checks before the drawn time, and the first to look after it does, once for both.
func TestUpdateDaemonsOfABusyComputerCheckAtTheDrawnTime(t *testing.T) {
	const passes = 400 * time.Millisecond
	for first := range 2 {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.installScript(testUpdateOld)
		world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		world.host.random = func(n int64) int64 { return n - 1 }
		clock := sidecartest.NewFakeClock(world.clock)
		ctx := context.Background()
		jobs := []*urDaemonUpdate{}
		for range 2 {
			job := newTestUpdateJob(t, world, clock, (&testUpdateRestarts{}).args(true, false))
			job.clock = &testUpdateBusyClock{FakeClock: clock, passes: passes}
			jobs = append(jobs, job)
		}
		// the first draws, and the second reads what it drew
		for _, job := range jobs {
			job.step(ctx)
		}
		drawn := world.readState().NextCheckAt
		clock.AdvanceTo(drawn.Add(-passes / 2))
		jobs[first].step(ctx)
		if reads := testUpdateStatementReads(world.github.recorded()); reads != 0 {
			t.Fatalf("daemon %d read the latest statement %d times before %s, the time drawn", first, reads, drawn)
		}
		jobs[first].step(ctx)
		jobs[1-first].step(ctx)
		if reads := testUpdateStatementReads(world.github.recorded()); reads != 1 {
			t.Fatalf("after %s, the time drawn, the daemons read the latest statement %d times, want once", drawn, reads)
		}
	}
}

// A build from source has no job. On another system than Linux a release's daemon runs no daily check, watches no path
// but the app's own, and restarts when the app asks.
func TestUpdateDaemonJobBySystem(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	cli, _, _ := newTestUrCli("")
	cli.settings.Update = world.settings
	cli.updateHost = world.host
	args := (&testUpdateRestarts{}).args(true, false)
	world.host.goos = "darwin"
	if job := newUrDaemonUpdate(cli, args); job == nil || job.daily || job.stablePath != "" {
		t.Fatalf("a macOS script install's job: %+v", job)
	}
	bundled := filepath.Join(world.root, "Applications/URnetwork.app"+world.settings.AppBundleSuffix)
	if err := os.MkdirAll(filepath.Dir(bundled), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundled, []byte("ur"), 0o755); err != nil {
		t.Fatal(err)
	}
	world.host.executable = func() (string, error) { return bundled, nil }
	if job := newUrDaemonUpdate(cli, args); job == nil || job.daily || job.stablePath != bundled {
		t.Fatalf("the macOS app's ur's job: %+v", job)
	}
	// a Windows daemon runs from a copy, and the installed ur is the one an update replaces
	world.host.goos = "windows"
	copied := (&testUpdateRestarts{}).args(false, true)
	copied.AppUr = bundled
	world.host.executable = func() (string, error) { return filepath.Join(world.root, "copy", "ur.exe"), nil }
	if job := newUrDaemonUpdate(cli, copied); job == nil || job.daily || job.stablePath != bundled {
		t.Fatalf("the Windows app's ur's job: %+v", job)
	}
	world.host.executable = func() (string, error) { return bundled, nil }
	world.host.goos = "linux"
	world.settings.AppBinPaths = []string{bundled}
	if job := newUrDaemonUpdate(cli, args); job == nil || job.daily || job.stablePath != bundled {
		t.Fatalf("the Linux app's ur's job: %+v", job)
	}
	world.host.version = ""
	if newUrDaemonUpdate(cli, args) != nil {
		t.Fatal("a source build's daemon has an update job")
	}
	if argv := unitRestartCommand("darwin", "default"); argv != nil {
		t.Fatalf("a LaunchAgent's restart: %v", argv)
	}
}

// The app's restart is one instance's, once.
func TestUpdateDaemonRestartsWhenTheAppAsks(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.installScript(testUpdateOld)
	clock := sidecartest.NewFakeClock(world.clock)
	restarts := &testUpdateRestarts{}
	job := newTestUpdateJob(t, world, clock, restarts.args(false, true))
	ask := func(instance string) {
		t.Helper()
		if err := job.updater.changeState(func(state *urUpdateState) error {
			state.InstanceRestartAt = map[string]time.Time{instance: clock.Now()}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	clock.Advance(time.Minute)
	ask("work")
	job.step(context.Background())
	if _, stops := restarts.counts(); stops != 0 {
		t.Fatal("another instance's restart ended this daemon")
	}
	ask("default")
	job.step(context.Background())
	job.step(context.Background())
	if _, stops := restarts.counts(); stops != 1 {
		t.Fatalf("the app's restart ended the daemon %d times", stops)
	}
	clock.Advance(time.Minute)
	later := &testUpdateRestarts{}
	newTestUpdateJob(t, world, clock, later.args(false, true)).step(context.Background())
	if _, stops := later.counts(); stops != 0 {
		t.Fatal("a daemon started after the app's restart restarted")
	}
}

// A daemon of the app's own ur ends with the app: idle, and once the path is empty for longer than an update leaves it.
// One of another ur's runs on, as it always has.
func TestUpdateDaemonEndsWithTheApp(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	path := filepath.Join(world.root, "urnetwork", "ur")
	install := func() {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("ur"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	install()
	world.host.executable = func() (string, error) { return path, nil }
	world.settings.AppBinPaths = []string{path}
	clock := sidecartest.NewFakeClock(world.clock)
	restarts, unit := &testUpdateRestarts{}, &testUpdateRestarts{}
	job, unitJob := newTestUpdateJob(t, world, clock, restarts.args(false, true)), newTestUpdateJob(t, world, clock, unit.args(true, false))
	step := func(want int, why string) {
		t.Helper()
		job.step(context.Background())
		unitJob.step(context.Background())
		if _, stops := restarts.counts(); stops != want {
			t.Fatalf("%s: ended %d times, not %d", why, stops, want)
		}
	}
	restarts.setQuiet(true)
	step(0, "in place")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	step(0, "just gone, as during an update")
	restarts.setQuiet(false)
	clock.Advance(world.settings.RestartIdleTimeout)
	step(0, "gone, with work open")
	restarts.setQuiet(true)
	step(1, "gone, and idle")
	if _, stops := unit.counts(); stops != 0 {
		t.Fatal("a unit's daemon ended with the app")
	}
}

// A real auto-spawned daemon of testUpdateOld in its own folder, with its job.
type testUpdateRunningDaemon struct {
	socketPath string
	daemon     *sidecar.Daemon
	updater    *urUpdater
	job        *urDaemonUpdateRun
	// what its Run answers
	ran chan error
	// a gateway call in flight, which the restart lets end before it closes the daemon: closed as the restart begins to
	// wait, and by the test as the call ends
	draining chan struct{}
	drained  chan struct{}
}

func startTestUpdateDaemon(t *testing.T, world *testUpdateWorld) *testUpdateRunningDaemon {
	t.Helper()
	world.installScript(testUpdateOld)
	world.host.now = time.Now
	directory := shortTestDirectory(t)
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance:       "test",
		StateDirectory: directory,
		SocketPath:     filepath.Join(directory, "s"),
		Local:          sidecar.DefaultSidecarSettings().LocalSettings,
		Ingest:         sidecartest.IngestFrom(os.Getpid()),
		Version:        testUpdateOld,
	})
	if err != nil {
		t.Fatal(err)
	}
	ran := make(chan error, 1)
	go func() {
		ran <- daemon.Run()
	}()
	cli, _, _ := newTestUrCli("")
	cli.instance = "test"
	cli.settings.Update = world.settings
	cli.updateHost = world.host
	draining, drained := make(chan struct{}), make(chan struct{})
	cli.getenv = func(name string) string { return world.environment[name] }
	job := startUrDaemonUpdate(context.Background(), cli, daemon, nil, nil, nil, func(ctx context.Context) {
		close(draining)
		select {
		case <-drained:
		case <-ctx.Done():
		}
	}, false, true, false, "", sidecar.NewNoopLogger())
	t.Cleanup(job.stop)
	return &testUpdateRunningDaemon{
		socketPath: filepath.Join(directory, "s"), daemon: daemon, updater: cli.updater(), job: job, ran: ran, draining: draining, drained: drained,
	}
}

// Waits for the daemon's end, which is one without an error and comes once the gateway's call in flight has ended.
func (self *testUpdateRunningDaemon) wantEnd(t *testing.T, why string) {
	t.Helper()
	select {
	case <-self.draining:
	case <-time.After(10 * time.Second):
		self.daemon.Close()
		<-self.ran
		t.Fatalf("%s, or the restart did not wait for the gateway's calls", why)
	}
	select {
	case err := <-self.ran:
		t.Fatalf("the daemon ended with a call in flight: %v", err)
	default:
	}
	close(self.drained)
	select {
	case err := <-self.ran:
		if err != nil || self.job.exitErr() != nil {
			t.Fatalf("the daemon ended with %v, its job with %v", err, self.job.exitErr())
		}
	case <-time.After(10 * time.Second):
		self.daemon.Close()
		<-self.ran
		t.Fatal(why)
	}
}

// A restart the person pressed in the app ends the daemon at that ur's next call, not at the daemon's next look, an hour
// away here.
func TestUpdateDaemonReadsAPressedRestartAtTheNextCall(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.settings.WatchInterval = time.Hour
	running := startTestUpdateDaemon(t, world)
	call := func(version string) error {
		client, err := sidecar.DialDaemon(t.Context(), running.socketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: version})
		if err == nil {
			client.Close()
		}
		return err
	}
	if err := call(testUpdateNew); err == nil {
		t.Fatal("another release was let in")
	}
	// nothing was asked: it serves on
	if err := call(testUpdateOld); err != nil {
		t.Fatal(err)
	}
	if err := running.updater.changeState(func(state *urUpdateState) error {
		state.InstanceRestartAt = map[string]time.Time{"test": time.Now()}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := call(testUpdateNew); err == nil {
		t.Fatal("another release was let in")
	}
	running.wantEnd(t, "the pressed restart waited for the daemon's next look")
}

// The job beside a real auto-spawned daemon: once the link names another release and no session is open, the job ends
// the daemon, which exits with no error, for the next ur to spawn the new release.
func TestUpdateDaemonJobEndsAnAutoSpawnedDaemon(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	world.settings.WatchInterval = 10 * time.Millisecond
	world.settings.RestartIdleTimeout = 0
	running := startTestUpdateDaemon(t, world)
	world.installScript(testUpdateNew)
	running.wantEnd(t, "the job did not end the daemon")
}
