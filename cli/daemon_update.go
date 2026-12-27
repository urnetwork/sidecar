// The daemon's update job (DESIGN-COMPUTE §45.8, §45.10; D-UPD-9, D-UPD-11; DESIGN §5.8): on a release's daemon, the
// restart once another release is at ur's stable path, and on Linux the person's daily check (cmd_update_daily.go).
//
//	watch     at its start the daemon notes the stable path that names it, /usr/local/bin/ur for a script install or
//	          /usr/bin/ur for a package's, and the file it resolves to then; where neither names it (a build from
//	          source, another install, or a unit that names a release's folder) it watches none, so it never restarts
//	          into a release its unit would not run. The URnetwork app's own ur (daemon_release.go) is watched where
//	          the app's package or bundle puts it, on macOS and Windows too, and checks for no release of its own: the
//	          app's update brings the next. On Windows the daemon runs from a copy of it (app_daemon_copy.go)
//	idle      once the stable path names another file, the daemon restarts at its next idle minute: no session open,
//	          so no harness session, git transfer or socket stream, and none for RestartIdleTimeout, no socket forward,
//	          share or storage job (the root's Daemon.Quiet), no Harness run open and no model pull; and once
//	          RestartTimeout, 24 h, has passed, whatever is open. A rollback before then is a change back, and nothing
//	          restarts
//	removed   an auto-spawned daemon of the app's own ur ends at an idle minute once the app is no longer there; the
//	          app's unit goes, and its daemon with it once idle (app_daemon_sign_in.go)
//	now       `ur update --restart now`'s time in the person's state, another than it held as this daemon started, or
//	          `ur app-daemon restart`'s for this instance, after this daemon started, restarts it at once
//	calls     however it ends, the daemon first lets the gateway's calls in flight end (DESIGN-COMPUTE §8.5)
//	how       a unit-run daemon asks its unit to restart it (unit.go's unitRestartCommand), and where that cannot run it
//	          ends with an error, which its unit's Restart=on-failure, or launchd's KeepAlive, starts again. Windows'
//	          logon task starts nothing again, so there a unit-run daemon restarts only when it is asked to, and the
//	          one that asks runs its task (cmd_app_daemon.go); an auto-spawned daemon ends, and the
//	          next ur that needs one spawns the new release; a daemon run by hand says once that it keeps its release
//	          until it is restarted
//
// One goroutine per daemon steps both at each WatchInterval, at the daily check's drawn time and when a ur of another
// release calls, on the daemon's clock, and ends with the daemon. Another person's daemon on the computer watches the
// same stable path and restarts at its own idle minute; until a daemon restarts, a newer ur's `ur status` names both
// releases (cmd_update_status.go).

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tuning"
)

// What the daemon gives its update job.
type urDaemonUpdateArgs struct {
	// The running daemon supplies api time directly, without opening a control session against itself.
	Daemon *sidecar.Daemon
	// The daemon runs from its unit (--unit), or was spawned by a ur (--auto-spawned); neither is a daemon run by hand.
	Unit        bool
	AutoSpawned bool
	// The app's installed ur this daemon runs a copy of (--app-ur), empty for none.
	AppUr string
	// The app's switch over what starts the daemon at sign-in, nil for none (app_daemon_sign_in.go).
	SignIn *urDaemonSignIn
	// Whether the daemon has had its idle minute of quiet: the root's Daemon.Quiet with the host's runs and transfers.
	Quiet func(quiet time.Duration) bool
	// Closed when a ur of another release next calls, which may have asked for a restart just before. Nil for never.
	OtherVersionHello func() <-chan struct{}
	// Ends the daemon, with err as its exit's error where it is not nil.
	Stop func(err error)
	// Runs a command of the unit's restart, answering its output.
	Run func(ctx context.Context, argv []string) ([]byte, error)
	// Nil is real time.
	Clock sidecar.Clock
	Log   sidecar.Logger
}

// One daemon's update job. Its fields are the job goroutine's alone.
type urDaemonUpdate struct {
	updater *urUpdater
	args    *urDaemonUpdateArgs
	clock   sidecar.Clock
	// when the daemon started, and the last `--restart now` the state held then, once known: a restart asked for before
	// it is no ask of this daemon, and any other is, whatever the computer's clock showed at the start or at the ask
	startedAt         time.Time
	restartAskedFor   time.Time
	restartAskedKnown bool
	// the stable path that named this daemon's release at its start, and the file it resolved to; empty for none
	stablePath string
	stableInfo os.FileInfo
	// since when the stable path names another file, zero while it names this daemon's
	changedAt time.Time
	// a daemon of the app's own ur, which goes with the app, and since when that ur is gone
	followsApp bool
	removedAt  time.Time
	// the person's daily check is this daemon's to run
	daily bool
	// the daemon has restarted, or said it keeps its release
	restarted bool
}

// The job of a daemon of cli's, nil for a build from source, which compares no release.
func newUrDaemonUpdate(cli *urCli, args *urDaemonUpdateArgs) *urDaemonUpdate {
	updater := cli.updater()
	if updater.host.version == "" {
		return nil
	}
	if args.Daemon != nil {
		updater.host.apiTime = func(context.Context) (time.Time, bool) {
			return urHostedApiClock(args.Daemon).current(updater.settings.ApiTimeLife)
		}
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	job := &urDaemonUpdate{updater: updater, args: args, clock: clock, startedAt: clock.Now()}
	if state, err := updater.readState(); err == nil {
		job.restartAskedFor, job.restartAskedKnown = state.RestartAt, true
	}
	executable, err := args.AppUr, error(nil)
	if executable == "" {
		executable, err = updater.host.executable()
	}
	appShipped := args.AppUr != "" || err == nil && urAppShipped(updater.host.goos, executable, updater.settings)
	job.daily = updater.host.goos == "linux" && !appShipped
	job.followsApp = appShipped && (args.AutoSpawned || args.SignIn != nil && args.SignIn.appUnit)
	if err == nil && (updater.host.goos == "linux" || (appShipped && !(updater.host.goos == "windows" && args.Unit))) {
		job.watchStablePath(executable)
	}
	return job
}

// Notes the stable path that names this daemon's release now: the script install's link, a package's /usr/bin/ur, or
// where the app put its own.
func (self *urDaemonUpdate) watchStablePath(executable string) {
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		resolved = executable
	}
	settings := self.updater.settings
	paths := append([]string{filepath.Join(settings.ScriptBinDirectory, "ur"), settings.PackageBinPath}, settings.AppBinPaths...)
	if self.updater.host.goos != "linux" || self.args.AppUr != "" {
		paths = []string{executable}
	}
	for _, path := range paths {
		target, err := filepath.EvalSymlinks(path)
		if err != nil || target != resolved {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		self.stablePath, self.stableInfo = path, info
		return
	}
}

// Whether the state's `--restart now`, at, was asked for since this daemon started. Of a state that could not be read at
// the start, the first one read tells by its time.
func (self *urDaemonUpdate) restartAsked(at time.Time) bool {
	if !self.restartAskedKnown {
		self.restartAskedKnown = true
		if !at.After(self.startedAt) {
			self.restartAskedFor = at
		}
	}
	return !at.IsZero() && !at.Equal(self.restartAskedFor)
}

// Why this daemon restarts now, empty while it does not: `--restart now` after its start; or another release at its
// stable path, at the idle minute or past RestartTimeout.
func (self *urDaemonUpdate) restartReason(now time.Time) string {
	if state, err := self.updater.readState(); err == nil {
		if self.restartAsked(state.RestartAt) {
			return "ur update --restart now asked for it"
		}
		if state.InstanceRestartAt[self.updater.cli.instance].After(self.startedAt) {
			return "the URnetwork app asked for it"
		}
	}
	if self.stablePath == "" {
		return ""
	}
	info, err := os.Stat(self.stablePath)
	if self.followsApp && errors.Is(err, os.ErrNotExist) {
		return self.removedReason(now)
	}
	self.removedAt = time.Time{}
	if err != nil || os.SameFile(info, self.stableInfo) {
		// the same release, or one put back before this daemon restarted; a path that is gone is no release to take
		self.changedAt = time.Time{}
		return ""
	}
	settings := self.updater.settings
	if self.changedAt.IsZero() {
		self.changedAt = now
		self.args.Log.Infof("[ur]another release of ur is at %s: this daemon restarts on it at its next idle minute", self.stablePath)
	}
	if self.args.Quiet(settings.RestartIdleTimeout) {
		return fmt.Sprintf("another release of ur is at %s, and this daemon had its idle minute", self.stablePath)
	}
	if settings.RestartTimeout <= now.Sub(self.changedAt) {
		return fmt.Sprintf("another release of ur has been at %s for %s", self.stablePath, urUpdateDistance(now.Sub(self.changedAt)))
	}
	return ""
}

// Why an auto-spawned daemon of the app's ends once the app was removed, empty while it does not: it is idle, and the
// path has been empty for longer than an update of the app leaves it so.
func (self *urDaemonUpdate) removedReason(now time.Time) string {
	if self.removedAt.IsZero() {
		self.removedAt = now
	}
	idle := self.updater.settings.RestartIdleTimeout
	if !self.gone(now) || !self.args.AutoSpawned || !self.args.Quiet(idle) {
		return ""
	}
	return fmt.Sprintf("the URnetwork app's ur is gone from %s, and this daemon had its idle minute", self.stablePath)
}

// Whether the app's ur has been gone for longer than an update of the app leaves it so.
func (self *urDaemonUpdate) gone(now time.Time) bool {
	return !self.removedAt.IsZero() && self.updater.settings.RestartIdleTimeout <= now.Sub(self.removedAt)
}

// Restarts this daemon for reason, as it runs: through its unit, by ending it, or not at all when run by hand.
func (self *urDaemonUpdate) restart(ctx context.Context, reason string) {
	self.restarted = true
	log := self.args.Log
	switch {
	case self.args.Unit:
		if argv := unitRestartCommand(self.updater.host.goos, self.updater.cli.instance); argv != nil {
			runCtx, cancel := context.WithTimeout(ctx, self.updater.settings.RestartCommandTimeout)
			output, err := self.args.Run(runCtx, argv)
			cancel()
			if err == nil || ctx.Err() != nil {
				// the unit stops this daemon and starts it again on the release it names. It may stop it before the
				// command has ended, which ends the command too: that is the restart asked for, and no failure
				log.Infof("[ur]restarting through the unit: %s", reason)
				return
			}
			log.Warningf("[ur]%s failed (%s: %s), so the daemon ends for its unit to start it again", strings.Join(argv, " "), err, strings.TrimSpace(string(output)))
		}
		self.args.Stop(fmt.Errorf("restarting on another release of ur: %s", reason))
	case self.args.AutoSpawned:
		log.Infof("[ur]ending, for the next ur to start the daemon again: %s", reason)
		self.args.Stop(nil)
	default:
		log.Warningf("[ur]%s; this daemon was started by hand, so it keeps its release until you restart it", reason)
	}
}

// One step: the restart's look, then the daily check's, which checks where its time has come. Answers when to step again.
func (self *urDaemonUpdate) step(ctx context.Context) time.Time {
	// Both clocks before anything else, the computer's first: whatever the step then takes on a busy computer, the daily
	// check is never made before its drawn time.
	wall := self.updater.host.now()
	now := self.clock.Now()
	if !self.restarted {
		if reason := self.restartReason(now); reason != "" {
			self.restart(ctx, reason)
		}
		if self.gone(now) {
			self.args.SignIn.removeGone(ctx)
		}
	}
	// the entry may have been changed outside the app, as in Windows' Task Manager
	self.args.SignIn.follow()
	// Keep the schedule on elapsed time even when the computer's wall clock jumps (§45.7).
	// Add restores the monotonic reading lost by truncating or persisting a drawn minute.
	scheduleNow := self.startedAt.Add(now.Sub(self.startedAt))
	next := now.Add(self.updater.settings.WatchInterval)
	// at every look, not only at the time drawn: `ur update --daily on` leaves the next check to be drawn again within
	// the day, and the time this daemon last drew may be two days off
	daily := &urUpdateDailyStep{}
	if self.daily {
		daily = self.updater.dailyStepAt(ctx, scheduleNow, wall)
	}
	if daily.err != nil {
		self.args.Log.Warningf("[ur]the daily update check: %s", daily.err)
	} else if daily.checked && self.args.Log.V(1).Enabled() {
		self.args.Log.Infof("[ur]the daily update check passed")
	}
	if !daily.next.IsZero() && daily.next.Sub(scheduleNow) < self.updater.settings.WatchInterval {
		next = now.Add(daily.next.Sub(scheduleNow))
	}
	return next
}

// Steps until ctx ends.
func (self *urDaemonUpdate) run(ctx context.Context) {
	for {
		// taken before the step, which then misses no request
		var otherVersionHello <-chan struct{}
		if self.args.OtherVersionHello != nil {
			otherVersionHello = self.args.OtherVersionHello()
		}
		next := self.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-otherVersionHello:
		case <-sidecar.ClockAfterAt(self.clock, next):
		}
	}
}

// A daemon's running update job: none on a system or build that has none.
type urDaemonUpdateRun struct {
	cancel context.CancelFunc
	done   chan struct{}

	stateLock sync.Mutex
	// the error the daemon ends with, set by a restart that ends it for its unit
	stopErr error
}

// Starts the update job of runUrDaemon's daemon: the root's quiet and each hosted Harness's runs, beside the model pulls
// and a running tuning, decide its idle minute, and a restart closes the daemon once drain has let the gateway's calls in flight end. None for
// an ephemeral daemon, whose state is in memory.
func startUrDaemonUpdate(ctx context.Context, cli *urCli, daemon *sidecar.Daemon, localInference *urLocalInference,
	tunes *tuning.Service, signIn *urDaemonSignIn, drain func(ctx context.Context), unit bool, autoSpawned bool, ephemeral bool, appUr string,
	log sidecar.Logger) *urDaemonUpdateRun {
	running := &urDaemonUpdateRun{}
	if ephemeral {
		return running
	}
	job := newUrDaemonUpdate(cli, &urDaemonUpdateArgs{
		Daemon:      daemon,
		Unit:        unit,
		AutoSpawned: autoSpawned,
		AppUr:       appUr,
		SignIn:      signIn,

		OtherVersionHello: daemon.OtherVersionHello,
		Quiet: func(quiet time.Duration) bool {
			return daemon.Quiet(quiet) && !localInference.pulling() && !tunes.Busy() && !urDaemonHarnessRunOpen(daemon)
		},
		Stop: func(err error) {
			func() {
				running.stateLock.Lock()
				defer running.stateLock.Unlock()
				running.stopErr = err
			}()
			drain(ctx)
			daemon.Close()
		},
		Run: urUpdateRunCommand,
		Log: log,
	})
	if job == nil {
		return running
	}
	ctx, running.cancel = context.WithCancel(ctx)
	running.done = make(chan struct{})
	go func() {
		defer close(running.done)
		job.run(ctx)
	}()
	return running
}

// Ends the job and waits for it.
func (self *urDaemonUpdateRun) stop() {
	if self.cancel == nil {
		return
	}
	self.cancel()
	<-self.done
}

// The error a restart ended the daemon with, nil for none.
func (self *urDaemonUpdateRun) exitErr() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stopErr
}

// Whether a Harness of a network the daemon hosts holds a run open.
func urDaemonHarnessRunOpen(daemon *sidecar.Daemon) bool {
	for _, network := range daemon.Sidecars() {
		if network.Sidecar.HarnessRunOpen() {
			return true
		}
	}
	return false
}
