// ur app-daemon (§5.8, §18.4's desktop rows): what the URnetwork app runs of the ur it came with, to find, start or
// restart the instance's daemon. It answers one JSON object on stdout, ids and releases, and is no command a person
// needs: theirs are ur status, ur install-daemon and ur update --restart now.
//
//	look      what runs now. Starts nothing
//	start     where no daemon answers, starts one as `ur status` would: the person's installed unit where there is one,
//	          whichever ur it names, else this ur's own auto-spawned daemon, which ends once nothing uses it. It
//	          installs no unit. An older ur than the one that last ran the instance starts nothing (daemon_release.go)
//	restart   ends a daemon of another release that would come back as this one, at the person's press in the app, and
//	          starts it. The daemon ends itself once it reads the request, at the next look here (daemon_update.go)
//	background  start, at the person's sign-in to Windows and after such a daemon ends by itself, for whichever release
//	          this ur is, and only while the app is to run in the background (app_daemon_sign_in.go)
//
// The macOS app, which is sandboxed, cannot run it: it has the system open ur.app, which then does start (urOpenedArgs).
//
// What answers is used only at the app's own release: the hello refuses any other. No daemon is replaced without the
// person's word, and there is never a second one: the instance's lock is one daemon's.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "app-daemon",
		usage:   "  ur app-daemon (look | start | restart) --app-version=<version>\n  ur app-daemon background",
		summary: "for the URnetwork app: find, start or restart the instance's daemon",
		run:     runUrAppDaemon,
	})
}

// urAppDaemonAnswer.Result. The app reads these (sdk's sidecar_daemon.go).
const (
	// A daemon of the app's release answers.
	urAppDaemonRunning = "running"
	// None answers.
	urAppDaemonNone = "none"
	// Another release answers, or this ur is another release than the app. Nothing was started.
	urAppDaemonOtherVersion = "other_version"
	// A newer release last ran the instance. Nothing was started.
	urAppDaemonNewerState = "newer_state"
)

type urAppDaemonAnswer struct {
	Result string `json:"result"`
	// The release of the ur that answers.
	UrVersion string `json:"ur_version"`
	// The release of the daemon that answers, or of the newer one that last ran the instance.
	DaemonVersion string `json:"daemon_version,omitempty"`
	// restart would bring up the app's release.
	Restart bool `json:"restart,omitempty"`
}

type urAppDaemon struct {
	cli        *urCli
	appVersion string
	// started at sign-in, by the switch and not by the app
	atSignIn bool
}

func runUrAppDaemon(ctx context.Context, cli *urCli, options docopt.Opts) error {
	appVersion, _ := options.String("--app-version")
	daemon := &urAppDaemon{cli: cli, appVersion: appVersion}
	command := daemon.look
	if start, _ := options.Bool("start"); start {
		command = daemon.start
	}
	if restart, _ := options.Bool("restart"); restart {
		command = daemon.restart
	}
	if background, _ := options.Bool("background"); background {
		daemon.appVersion = sidecar.Version
		daemon.atSignIn = true
		command = daemon.background
	}
	answer, err := command(ctx)
	if err != nil {
		return err
	}
	data, err := json.Marshal(answer)
	if err != nil {
		return err
	}
	cli.printf("%s\n", data)
	return nil
}

// What answers at the instance's socket now.
func (self *urAppDaemon) look(ctx context.Context) (*urAppDaemonAnswer, error) {
	answer := &urAppDaemonAnswer{Result: urAppDaemonNone, UrVersion: sidecar.Version}
	socketPath, err := self.cli.socketPath(self.cli.instance)
	if err != nil {
		return nil, err
	}
	client, err := self.cli.dialDaemon(ctx, socketPath, self.cli.hello(sidecar.DaemonModeControl))
	if err == nil {
		client.Close()
		answer.Result = urAppDaemonRunning
		if self.appVersion != sidecar.Version {
			answer.Result, answer.DaemonVersion = urAppDaemonOtherVersion, sidecar.Version
		}
		return answer, nil
	}
	var refusal *sidecar.DaemonHelloRefusal
	if errors.As(err, &refusal) {
		if refusal.Code != sidecar.DaemonHelloErrorVersionSkew {
			return nil, err
		}
		answer.Result, answer.DaemonVersion = urAppDaemonOtherVersion, refusal.Version
		answer.Restart = self.appVersion == sidecar.Version && self.comesBackAsThis(refusal.Version)
		return answer, nil
	}
	if errors.Is(err, sidecar.ErrDaemonSocketOwner) || errors.Is(err, os.ErrPermission) {
		// another person's: nothing is started beside it
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return answer, nil
}

// Whether the running daemon of daemonVersion restarts when it is asked to, and does so as this ur: its unit names this
// ur's path, or it was spawned and this ur, no older than it, spawns the next.
func (self *urAppDaemon) comesBackAsThis(daemonVersion string) bool {
	if sidecar.Version == "" {
		return false
	}
	stateDirectory, err := self.cli.stateDirectory(self.cli.instance)
	if err != nil {
		return false
	}
	release, err := readUrDaemonRelease(stateDirectory)
	if err != nil || release == nil || release.Version != daemonVersion || !release.Restarts {
		return false
	}
	path, err := urDaemonReleasePath()
	if err != nil {
		return false
	}
	if release.Unit {
		return release.Path == path
	}
	return release.allows(self.cli.instance, sidecar.Version, path) == nil
}

// Starts a daemon where none answers, and waits until one does.
func (self *urAppDaemon) start(ctx context.Context) (*urAppDaemonAnswer, error) {
	answer, err := self.look(ctx)
	if err != nil || answer.Result != urAppDaemonNone {
		return answer, err
	}
	if self.appVersion != sidecar.Version {
		answer.Result = urAppDaemonOtherVersion
		return answer, nil
	}
	if answers, err := self.cli.awaitDaemonLock(ctx); err != nil || answers {
		if err != nil {
			return nil, err
		}
		return self.look(ctx)
	}
	self.refreshSignIn(ctx)
	if self.startUnit(ctx) {
		if answer, err = self.await(ctx); err != nil || answer.Result != urAppDaemonNone {
			return answer, err
		}
	}
	if err := self.cli.checkDaemonRelease(); err != nil {
		var newer *urNewerStateError
		if !errors.As(err, &newer) {
			return nil, err
		}
		answer.Result, answer.DaemonVersion = urAppDaemonNewerState, newer.release.Version
		return answer, nil
	}
	if err := self.spawn(); err != nil {
		return nil, err
	}
	answer, err = self.await(ctx)
	if err == nil && answer.Result == urAppDaemonNone {
		return nil, errors.New("the daemon it started did not answer")
	}
	return answer, err
}

// Starts this ur's own auto-spawned daemon, from a copy where the system would not let the app's update replace the
// program of a running one.
func (self *urAppDaemon) spawn() error {
	args := []string{"--instance", self.cli.instance, "--auto-spawned"}
	if !self.atSignIn {
		// such a one the app may end to erase what is left here (app_daemon_left.go)
		args = append(args, "--app-started")
	}
	program, copied, err := self.copyProgram()
	if err != nil {
		return err
	}
	if copied == "" {
		return self.cli.spawnDaemon(args)
	}
	return self.cli.spawnCopy(exec.Command(copied, append(append([]string{"daemon"}, args...), "--app-ur="+program)...))
}

// start, where the app is to run in the background.
func (self *urAppDaemon) background(ctx context.Context) (*urAppDaemonAnswer, error) {
	signIn, err := newUrAppSignIn(self.cli)
	if err != nil {
		return nil, err
	}
	entry, err := signIn.read()
	if err != nil {
		return nil, err
	}
	if entry.state != urBackgroundOn {
		return &urAppDaemonAnswer{Result: urAppDaemonNone, UrVersion: sidecar.Version}, nil
	}
	return self.start(ctx)
}

// Points the app's sign-in entry at this ur where the one it names was moved away. What fails here fails for the entry
// alone: the daemon starts without it.
func (self *urAppDaemon) refreshSignIn(ctx context.Context) {
	signIn, err := newUrAppSignIn(self.cli)
	if err != nil {
		return
	}
	program, err := signIn.updater.host.executable()
	if err != nil {
		return
	}
	if err := signIn.refresh(ctx, program); err != nil {
		fmt.Fprintf(self.cli.stderr, "ur: what starts the daemon at sign-in is not brought up to date: %s\n", err)
	}
}

// Starts the person's installed unit of the instance. False where there is none, or it does not start.
func (self *urAppDaemon) startUnit(ctx context.Context) bool {
	env, err := self.cli.unitEnv()
	if err != nil {
		return false
	}
	runner := self.cli.unitRunner(self.cli)
	for _, command := range unitStartCommands(env, self.cli.instance) {
		if runner(ctx, command[0], command[1:]...) == nil {
			return true
		}
	}
	return false
}

// What answers within SpawnWaitTimeout.
func (self *urAppDaemon) await(ctx context.Context) (*urAppDaemonAnswer, error) {
	deadline := time.After(self.cli.settings.SpawnWaitTimeout)
	for {
		answer, err := self.look(ctx)
		if err != nil || answer.Result != urAppDaemonNone {
			return answer, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline:
			return answer, nil
		case <-time.After(self.cli.settings.SpawnRetryInterval):
		}
	}
}

// Asks a daemon of another release to end, and starts this one once it has.
func (self *urAppDaemon) restart(ctx context.Context) (*urAppDaemonAnswer, error) {
	answer, err := self.look(ctx)
	if err != nil {
		return nil, err
	}
	if answer.Result == urAppDaemonNone {
		return self.start(ctx)
	}
	if !answer.Restart {
		return answer, nil
	}
	updater := self.cli.updater()
	if err := updater.changeState(func(state *urUpdateState) error {
		if state.InstanceRestartAt == nil {
			state.InstanceRestartAt = map[string]time.Time{}
		}
		state.InstanceRestartAt[self.cli.instance] = updater.host.now()
		return nil
	}); err != nil {
		return nil, err
	}
	old := answer.DaemonVersion
	// its next look at the state, and its end
	deadline := time.After(updater.settings.WatchInterval + self.cli.settings.CloseTimeout + self.cli.settings.SpawnWaitTimeout)
	for {
		answer, err := self.look(ctx)
		if err != nil {
			return nil, err
		}
		if answer.Result == urAppDaemonNone {
			return self.start(ctx)
		}
		if answer.Result == urAppDaemonRunning || answer.DaemonVersion != old {
			return answer, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline:
			return nil, fmt.Errorf("the daemon of release %s did not end", old)
		case <-time.After(self.cli.settings.SpawnRetryInterval):
		}
	}
}

// The args of a ur that macOS opened from the URnetwork app's bundle: the app is sandboxed, so what it ran itself would be
// too, and it has the system open ur.app instead, which takes no args from a sandboxed app (sdk's SidecarDaemonStarter).
// Such a ur starts the daemon as `ur app-daemon start`, for the app of its own bundle and so its own release. Anything
// else runs as it was called.
func urOpenedArgs(args []string) []string {
	executable, err := urCommandExecutable()
	if err != nil || runtime.GOOS != "darwin" {
		return args
	}
	return urOpenedArgsOf(args, executable, os.Getppid(), defaultUrUpdateSettings())
}

// launchd, pid 1, is the parent of what the system opens; a terminal's ur has its shell.
func urOpenedArgsOf(args []string, executable string, parentPid int, settings *urUpdateSettings) []string {
	if len(args) != 1 || parentPid != 1 || !urAppShipped("darwin", executable, settings) {
		return args
	}
	return []string{args[0], "app-daemon", "start", "--app-version=" + sidecar.Version}
}

// What starts instance's installed unit, each tried until one runs: none where no unit is installed.
func unitStartCommands(env *unitEnv, instance string) [][]string {
	switch env.goos {
	case "linux", "darwin":
		// any path will do: only where the unit's file is matters
		plan, err := unitPlanFor(env, instance, "/ur", 0)
		if err != nil {
			return nil
		}
		if _, err := os.Stat(plan.path); err != nil {
			return nil
		}
		if env.goos == "linux" {
			return [][]string{{"systemctl", "--user", "start", filepath.Base(plan.path)}}
		}
		// loaded at login; an agent that was booted out is loaded again
		domain := "gui/" + strconv.Itoa(env.uid)
		return [][]string{{"launchctl", "kickstart", domain + "/" + unitLaunchAgentPrefix + instance}, {"launchctl", "bootstrap", domain, plan.path}}
	case "windows":
		// the task has no file: running one that is not there fails
		return [][]string{{"schtasks", "/Run", "/TN", unitTaskPrefix + instance}}
	}
	return nil
}
