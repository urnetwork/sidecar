// The URnetwork app's "Keep running in the background" (§5.8, §18.4; owner decision 1098): from then on the instance's
// daemon starts when the person signs in to the computer, and does not end when nothing uses it, as `ur install-daemon`
// does for the person's own ur. It is off until the person turns it on in the app. It runs the ur the app's package or
// bundle put there, by its path, so an update of the app keeps it.
//
//	linux     the instance's systemd user unit, enabled, without linger, and only while its program is there
//	macos     the instance's LaunchAgent, which launchd loads at the sign-in
//	windows   the person's Run value, which starts URnetwork.exe with urAppRunArgument: a ur started there would open a
//	          console window. The app runs `ur app-daemon background` and ends without opening. A daemon of it is an
//	          auto-spawned one that does not idle out
//	theirs    a unit that runs another ur is the person's own: shown as own_ur, and never changed
//	now       turning it on or off neither starts nor ends a daemon, so no work is cut. On: the daemon of the app that
//	          runs now starts the unit when it ends by itself (urDaemonSignIn.ended). Off: the unit's daemon ends once
//	          idle, as one the app started does
//	removed   once the app's ur is gone for longer than an update leaves it, its daemon takes the entry away
//
// The app asks the daemon for all of this: a sandboxed macOS app may write no LaunchAgent and run no ur.

package cli

import (
	"context"
	"errors"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// urDaemonBackgroundReply.State. The app reads these (sdk's sidecar_daemon_background.go).
const (
	// Not for this app: it came with no ur of its own, or the computer has no service manager to ask.
	urBackgroundNone = ""
	urBackgroundOff  = "off"
	urBackgroundOn   = "on"
	// The person's own ur starts the daemon.
	urBackgroundOwnUr = "own_ur"
)

// urDaemonBackgroundReply.Refusal.
const (
	// Not the app's to change, or not offered.
	urBackgroundRefusalState = "state"
	// This device is an indexer of a network, which `ur uninstall-daemon` retires first.
	urBackgroundRefusalIndexer = "indexer"
	urBackgroundRefusalFailed  = "failed"
)

const (
	// The Run value's name, beside the app's own "URnetwork", and what URnetwork.exe is started with. Both are in the
	// Windows app too (Common/Ids.h, App/SidecarStart.h, installer/Package.wxs).
	urAppRunValue    = "URnetwork sidecar"
	urAppRunArgument = "--start-sidecar"
	// the one instance the app uses
	urAppInstance = "default"
	// where macOS runs a downloaded app from until it is moved: a path of one launch
	urAppTranslocationFolder = "/AppTranslocation/"
)

// The programs Windows starts at the person's sign-in, HKCU's Run key, with Task Manager's word on each.
type urRunKey interface {
	// The command of the value, "" for none, and whether Task Manager switched it off.
	read(name string) (command string, disabled bool, err error)
	// Writes it, switched on.
	write(name string, command string) error
	// Removes it and Task Manager's record of it, and succeeds where there is none.
	remove(name string) error
}

// What starts the instance's daemon at the person's sign-in.
type urSignInEntry struct {
	state string
	// the ur it runs, where the state is on or off and there is an entry
	program string
}

// The entry of cli's instance.
type urAppSignIn struct {
	cli     *urCli
	env     *unitEnv
	updater *urUpdater
}

func newUrAppSignIn(cli *urCli) (*urAppSignIn, error) {
	env, err := cli.unitEnv()
	if err != nil {
		return nil, err
	}
	return &urAppSignIn{cli: cli, env: env, updater: cli.updater()}, nil
}

// The unit of program, which takes no gateway port: the daemon binds that itself.
func (self *urAppSignIn) plan(program string) (*unitPlan, error) {
	plan, err := unitPlanFor(self.env, self.cli.instance, program, 0)
	if err == nil && self.env.goos == "linux" {
		plan.content = systemdUserUnit(program, self.cli.instance, true, unitStopTimeout())
	}
	return plan, err
}

// The link `systemctl --user enable` makes for the unit at path.
func systemdEnabledPath(path string) string {
	return filepath.Join(filepath.Dir(path), "default.target.wants", filepath.Base(path))
}

// The entry as its file or registry value has it now. Windows' task of `ur install-daemon` is not in it (offered).
func (self *urAppSignIn) read() (*urSignInEntry, error) {
	entry := &urSignInEntry{state: urBackgroundOff}
	on := true
	switch self.env.goos {
	case "linux", "darwin":
		// any path will do: only where the unit's file is matters
		plan, err := self.plan("/ur")
		if err != nil {
			return nil, err
		}
		content, err := os.ReadFile(plan.path)
		if errors.Is(err, os.ErrNotExist) {
			return entry, nil
		}
		if err != nil {
			return nil, err
		}
		if self.env.goos == "darwin" {
			entry.program = launchAgentProgram(string(content))
			break
		}
		entry.program = systemdUnitProgram(string(content))
		_, err = os.Lstat(systemdEnabledPath(plan.path))
		on = err == nil
	case "windows":
		if self.env.runKey == nil {
			return entry, nil
		}
		command, disabled, err := self.env.runKey.read(urAppRunValue)
		if err != nil {
			return nil, err
		}
		if command == "" {
			return entry, nil
		}
		on = !disabled
		// "<folder>\URnetwork.exe" --start-sidecar, and ur.exe is beside it
		app, _, _ := strings.Cut(strings.TrimPrefix(command, `"`), `"`)
		entry.program = filepath.Join(filepath.Dir(app), urAppCopyProgramName)
	default:
		return entry, nil
	}
	switch {
	case self.env.goos != "windows" && !urAppShipped(self.env.goos, entry.program, self.updater.settings):
		entry.state, entry.program = urBackgroundOwnUr, ""
	case on:
		entry.state = urBackgroundOn
	}
	return entry, nil
}

// The program a systemd unit runs, "" for one this cannot name.
func systemdUnitProgram(unit string) string {
	for _, line := range strings.Split(unit, "\n") {
		command, ok := strings.CutPrefix(line, "ExecStart=")
		if !ok {
			continue
		}
		if quoted, ok := strings.CutPrefix(command, `"`); ok {
			program, _, _ := strings.Cut(quoted, `"`)
			return program
		}
		program, _, _ := strings.Cut(command, " ")
		return program
	}
	return ""
}

// The program a LaunchAgent runs, "" for one this cannot name.
func launchAgentProgram(plist string) string {
	_, arguments, _ := strings.Cut(plist, "<key>ProgramArguments</key>")
	_, first, _ := strings.Cut(arguments, "<string>")
	program, _, ok := strings.Cut(first, "</string>")
	if !ok {
		return ""
	}
	return html.UnescapeString(program)
}

// The entry's state for the app whose ur is program: none where the switch is not for it.
func (self *urAppSignIn) offered(ctx context.Context, program string) (string, error) {
	if !urAppShipped(self.env.goos, program, self.updater.settings) || strings.Contains(program, urAppTranslocationFolder) {
		return urBackgroundNone, nil
	}
	if _, err := self.plan(program); err != nil {
		return urBackgroundNone, nil
	}
	if self.env.goos == "windows" {
		// the Run value names no instance
		if self.env.runKey == nil || self.cli.instance != urAppInstance {
			return urBackgroundNone, nil
		}
		if _, err := self.updater.host.run(ctx, []string{"schtasks", "/Query", "/TN", unitTaskPrefix + self.cli.instance}); err == nil {
			return urBackgroundOwnUr, nil
		}
	}
	entry, err := self.read()
	if err != nil {
		return urBackgroundNone, err
	}
	if self.env.goos == "linux" && entry.state == urBackgroundOff {
		if _, err := self.updater.host.run(ctx, []string{"systemctl", "--user", "show", "--property=Version"}); err != nil {
			return urBackgroundNone, nil
		}
	}
	return entry.state, nil
}

// Writes the entry for program, on, or takes it away. No daemon starts or ends.
func (self *urAppSignIn) set(ctx context.Context, program string, on bool) error {
	if self.env.goos == "windows" {
		if self.env.runKey == nil {
			return errors.New("no Run key")
		}
		if !on {
			return self.env.runKey.remove(urAppRunValue)
		}
		app := filepath.Join(filepath.Dir(program), self.updater.settings.AppProgramName)
		return self.env.runKey.write(urAppRunValue, `"`+app+`" `+urAppRunArgument)
	}
	plan, err := self.plan(program)
	if err != nil {
		return err
	}
	runner := self.cli.unitRunner(self.cli)
	remove := func() error {
		if self.env.goos == "linux" {
			runner(ctx, "systemctl", "--user", "disable", filepath.Base(plan.path))
			// what it leaves where no systemd answers
			os.Remove(systemdEnabledPath(plan.path))
		}
		if err := os.Remove(plan.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if self.env.goos == "linux" {
			runner(ctx, "systemctl", "--user", "daemon-reload")
		}
		return nil
	}
	if !on {
		return remove()
	}
	if err := os.MkdirAll(filepath.Dir(plan.path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(plan.path, plan.content, 0o644); err != nil {
		return err
	}
	if self.env.goos != "linux" {
		return nil
	}
	err = runner(ctx, "systemctl", "--user", "daemon-reload")
	if err == nil {
		err = runner(ctx, "systemctl", "--user", "enable", filepath.Base(plan.path))
	}
	if err != nil {
		// not half on
		return errors.Join(err, remove())
	}
	return nil
}

// Points the entry at program, this app's ur, where it is on and the ur it names is gone, as after the app was moved.
func (self *urAppSignIn) refresh(ctx context.Context, program string) error {
	entry, err := self.read()
	if err != nil || entry.state != urBackgroundOn || entry.program == program {
		return err
	}
	if _, err := os.Stat(entry.program); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if state, err := self.offered(ctx, program); err != nil || state != urBackgroundOn {
		return err
	}
	return self.set(ctx, program, true)
}

// Takes the app's entry away where the ur it names is gone.
func (self *urAppSignIn) removeGone(ctx context.Context) error {
	entry, err := self.read()
	if err != nil || entry.program == "" {
		return err
	}
	if _, err := os.Stat(entry.program); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return self.set(ctx, entry.program, false)
}

// A running daemon's part in it: the app's two methods, whether it ends once idle, and what follows its end.
type urDaemonSignIn struct {
	signIn *urAppSignIn
	// the daemon's SetIdleExit
	setIdleExit func(idleExit bool)
	// the device's designations, which an entry taken away would leave with a dead indexer
	indexers    urIndexerTarget
	autoSpawned bool
	// it runs from the app's unit
	appUnit bool
	log     sidecar.Logger

	// one change at a time
	changeLock sync.Mutex
}

// The part of a daemon that has a state on disk, started from its unit or by a ur. Nil where the system has no unit.
func newUrDaemonSignIn(cli *urCli, setIdleExit func(idleExit bool), indexers urIndexerTarget, unit bool, autoSpawned bool, log sidecar.Logger) *urDaemonSignIn {
	signIn, err := newUrAppSignIn(cli)
	if err != nil {
		return nil
	}
	self := &urDaemonSignIn{signIn: signIn, setIdleExit: setIdleExit, indexers: indexers, autoSpawned: autoSpawned, log: log}
	if entry, err := signIn.read(); err == nil && unit && signIn.env.goos != "windows" {
		self.appUnit = entry.program != ""
	}
	self.follow()
	return self
}

// Sets whether the daemon ends once idle by the entry as it is now, which the person may have changed outside the app:
// one of the app's unit does once that is off, and Windows' own, which has no unit, does not while it is on.
func (self *urDaemonSignIn) follow() {
	if self == nil || !(self.appUnit || self.autoSpawned && self.signIn.env.goos == "windows") {
		return
	}
	entry, err := self.signIn.read()
	if err != nil {
		return
	}
	self.setIdleExit(entry.state == urBackgroundOff)
}

// Once the app's ur is gone for good: its entry goes too, and with that the unit's daemon, once idle.
func (self *urDaemonSignIn) removeGone(ctx context.Context) {
	if self == nil {
		return
	}
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	if err := self.signIn.removeGone(ctx); err != nil {
		self.log.Warningf("[ur]the URnetwork app is gone, and its sign-in entry stays: %s", err)
	}
	self.follow()
}

// The daemon ended by itself and holds nothing any more. One that ran beside the app's entry starts what that names, so
// the next is there without the app; and launchd, which would start its agent's again, is told to forget an agent that
// was turned off.
func (self *urDaemonSignIn) ended(ctx context.Context) {
	if self == nil {
		return
	}
	entry, err := self.signIn.read()
	if err != nil {
		return
	}
	cli, env := self.signIn.cli, self.signIn.env
	ctx, cancel := context.WithTimeout(ctx, self.signIn.updater.settings.RestartCommandTimeout)
	defer cancel()
	switch {
	case self.autoSpawned && entry.state == urBackgroundOn && env.goos == "windows":
		command := exec.Command(entry.program, "--instance="+cli.instance, "app-daemon", "background")
		if err := cli.spawnCopy(command); err != nil {
			self.log.Warningf("[ur]the next daemon is not started: %s", err)
		}
	case self.autoSpawned && entry.state == urBackgroundOn:
		runner := cli.unitRunner(cli)
		for _, command := range unitStartCommands(env, cli.instance) {
			if runner(ctx, command[0], command[1:]...) == nil {
				return
			}
		}
		self.log.Warningf("[ur]the unit that runs the next daemon does not start")
	case self.appUnit && entry.state == urBackgroundOff && env.goos == "darwin":
		cli.unitRunner(cli)(ctx, "launchctl", "bootout", "gui/"+strconv.Itoa(env.uid)+"/"+unitLaunchAgentPrefix+cli.instance)
	}
}

// The control methods the app's switch calls.
const (
	urMethodBackground    = "daemon.background"
	urMethodBackgroundSet = "daemon.background.set"
)

// Their params.
type urDaemonBackgroundParams struct {
	// The ur the app came with, absolute.
	AppUr string `json:"app_ur"`
	// daemon.background.set's.
	On bool `json:"on,omitempty"`
}

// Their reply: ids alone.
type urDaemonBackgroundReply struct {
	State string `json:"state"`
	// Why daemon.background.set changed nothing.
	Refusal string `json:"refusal,omitempty"`
}

func (self *urDaemonSignIn) methods() []*sidecar.DaemonMethod {
	if self == nil {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodBackground,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urDaemonBackgroundParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				state, err := self.signIn.offered(ctx, params.AppUr)
				if err != nil {
					self.log.Warningf("[ur]what starts the daemon at sign-in could not be read: %s", err)
				}
				return &urDaemonBackgroundReply{State: state}, nil
			},
		},
		{
			// the person's own press in the app
			Name:    urMethodBackgroundSet,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urDaemonBackgroundParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				return self.set(ctx, params), nil
			},
		},
	}
}

func (self *urDaemonSignIn) set(ctx context.Context, params *urDaemonBackgroundParams) *urDaemonBackgroundReply {
	self.changeLock.Lock()
	defer self.changeLock.Unlock()
	state, err := self.signIn.offered(ctx, params.AppUr)
	reply := &urDaemonBackgroundReply{State: state}
	switch {
	case err != nil:
		reply.Refusal = urBackgroundRefusalFailed
	case state != urBackgroundOn && state != urBackgroundOff:
		reply.Refusal = urBackgroundRefusalState
	case params.On == (state == urBackgroundOn):
	case !params.On:
		reply.Refusal, err = self.indexing()
	}
	if err == nil && reply.Refusal == "" && params.On != (state == urBackgroundOn) {
		if err = self.signIn.set(ctx, params.AppUr, params.On); err != nil {
			reply.Refusal = urBackgroundRefusalFailed
		}
		reply.State, _ = self.signIn.offered(ctx, params.AppUr)
		self.follow()
	}
	if err != nil {
		self.log.Warningf("[ur]what starts the daemon at sign-in is not changed: %s", err)
	}
	return reply
}

// Why the entry may not go: an indexer's daemon runs from its unit (CORE-M2-09), and a designation that cannot be read is
// never taken as none.
func (self *urDaemonSignIn) indexing() (string, error) {
	if self.indexers == nil {
		return "", nil
	}
	count, unknown := self.indexers.indexerDesignations()
	if 0 < count {
		return urBackgroundRefusalIndexer, nil
	}
	if unknown != "" {
		return urBackgroundRefusalFailed, errors.New(unknown)
	}
	return "", nil
}
