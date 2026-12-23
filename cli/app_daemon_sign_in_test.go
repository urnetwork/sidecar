// The app's "Keep running in the background" (app_daemon_sign_in.go), over a service manager and a Run key that the test
// stands in.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A person's computer with the app installed, on one system.
type testSignInWorld struct {
	t    *testing.T
	cli  *urCli
	env  *unitEnv
	host *urUpdateHost
	// the app's ur
	program string
	// commands that fail, by a part of them
	fail     string
	commands []string
	// Windows' values, and those Task Manager switched off
	values   map[string]string
	disabled map[string]bool
	// what the daemon was last told
	idleExit *bool
	started  [][]string
}

func newTestSignInWorld(t *testing.T, goos string) *testSignInWorld {
	t.Helper()
	t.Logf("the app on %s", goos)
	cli, _, _ := newTestUrCli("")
	cli.instance = urAppInstance
	root := t.TempDir()
	world := &testSignInWorld{t: t, cli: cli, values: map[string]string{}, disabled: map[string]bool{}}
	world.env = &unitEnv{goos: goos, home: root, uid: 501}
	settings := defaultUrUpdateSettings()
	switch goos {
	case "linux":
		world.program = filepath.Join(root, "lib", "ur")
		settings.AppBinPaths = []string{world.program, filepath.Join(root, "local", "ur")}
	case "darwin":
		world.program = filepath.Join(root, "Applications/URnetwork.app") + settings.AppBundleSuffix
	case "windows":
		world.program = filepath.Join(root, "Program Files", "URnetwork", "ur.exe")
		world.env.runKey = world
	}
	world.install(world.program)
	cli.settings.Update = settings
	cli.unitEnv = func() (*unitEnv, error) { return world.env, nil }
	world.host = newUrUpdateHost()
	world.host.goos = goos
	world.host.executable = func() (string, error) { return world.program, nil }
	world.host.run = func(ctx context.Context, argv []string) ([]byte, error) { return nil, world.run(argv) }
	cli.updateHost = world.host
	cli.unitRunner = func(*urCli) unitRunner {
		return func(ctx context.Context, name string, args ...string) error {
			return world.run(append([]string{name}, args...))
		}
	}
	cli.spawnCopy = func(command *exec.Cmd) error {
		world.started = append(world.started, command.Args)
		return nil
	}
	return world
}

func (self *testSignInWorld) install(program string) {
	self.t.Helper()
	if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
		self.t.Fatal(err)
	}
	for _, path := range []string{program, filepath.Join(filepath.Dir(program), "URnetwork.exe")} {
		if err := os.WriteFile(path, []byte("ur"), 0o755); err != nil {
			self.t.Fatal(err)
		}
	}
}

// What systemctl does to the unit's link, and schtasks with no task.
func (self *testSignInWorld) run(argv []string) error {
	command := strings.Join(argv, " ")
	self.commands = append(self.commands, command)
	if self.fail != "" && strings.Contains(command, self.fail) || argv[0] == "schtasks" && self.fail != "no failure" {
		return errors.New("synthetic failure")
	}
	link := systemdEnabledPath(self.unitPath())
	switch {
	case strings.Contains(command, " enable "):
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			return err
		}
		// enabled again, it says nothing
		os.Remove(link)
		return os.Symlink(self.unitPath(), link)
	case strings.Contains(command, " disable "):
		return os.Remove(link)
	}
	return nil
}

func (self *testSignInWorld) unitPath() string {
	plan, err := unitPlanFor(self.env, self.cli.instance, "/ur", 0)
	if err != nil {
		self.t.Fatal(err)
	}
	return plan.path
}

// See urRunKey.
func (self *testSignInWorld) read(name string) (string, bool, error) {
	return self.values[name], self.disabled[name], nil
}

// See urRunKey.
func (self *testSignInWorld) write(name string, command string) error {
	self.values[name] = command
	delete(self.disabled, name)
	return nil
}

// See urRunKey.
func (self *testSignInWorld) remove(name string) error {
	delete(self.values, name)
	delete(self.disabled, name)
	return nil
}

// The part of a daemon that runs from its unit, or was spawned.
func (self *testSignInWorld) daemon(unit bool, indexers urIndexerTarget) *urDaemonSignIn {
	return newUrDaemonSignIn(self.cli, func(idleExit bool) { self.idleExit = &idleExit }, indexers, unit, !unit, sidecar.NewNoopLogger())
}

// One of the app's calls, as the daemon serves it.
func (self *testSignInWorld) call(daemon *urDaemonSignIn, name string, params *urDaemonBackgroundParams) urDaemonBackgroundReply {
	self.t.Helper()
	for _, method := range daemon.methods() {
		if method.Name != name {
			continue
		}
		data, err := json.Marshal(params)
		if err != nil {
			self.t.Fatal(err)
		}
		reply, err := method.Handler(self.t.Context(), &sidecar.DaemonCall{Params: data})
		if err != nil {
			self.t.Fatal(err)
		}
		return *reply.(*urDaemonBackgroundReply)
	}
	self.t.Fatalf("no method %s", name)
	return urDaemonBackgroundReply{}
}

func (self *testSignInWorld) wantState(daemon *urDaemonSignIn, state string, why string) {
	self.t.Helper()
	if reply := self.call(daemon, urMethodBackground, &urDaemonBackgroundParams{AppUr: self.program}); reply != (urDaemonBackgroundReply{State: state}) {
		self.t.Fatalf("%s: %+v, not %q", why, reply, state)
	}
}

func (self *testSignInWorld) wantSet(daemon *urDaemonSignIn, on bool, want urDaemonBackgroundReply) {
	self.t.Helper()
	if reply := self.call(daemon, urMethodBackgroundSet, &urDaemonBackgroundParams{AppUr: self.program, On: on}); reply != want {
		self.t.Fatalf("set %v: %+v, not %+v", on, reply, want)
	}
}

// Off at first; on, it stays on for the next daemon; off again, nothing is left. No daemon is started or ended by it.
func TestBackgroundOnAndOff(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		world := newTestSignInWorld(t, goos)
		daemon := world.daemon(false, nil)
		world.wantState(daemon, urBackgroundOff, "at first")
		world.wantSet(daemon, true, urDaemonBackgroundReply{State: urBackgroundOn})
		world.wantState(world.daemon(false, nil), urBackgroundOn, "to the next daemon")
		world.wantSet(daemon, true, urDaemonBackgroundReply{State: urBackgroundOn})
		switch goos {
		case "linux":
			content, err := os.ReadFile(world.unitPath())
			if err != nil || !strings.Contains(string(content), "\nConditionFileIsExecutable="+world.program+"\n\n[Service]\n") ||
				!strings.Contains(string(content), `ExecStart="`+world.program+`" "daemon" "--instance" "default" "--unit"`) {
				t.Fatalf("the unit: %v\n%s", err, content)
			}
		case "windows":
			want := `"` + filepath.Join(filepath.Dir(world.program), "URnetwork.exe") + `" --start-sidecar`
			if world.values[urAppRunValue] != want {
				t.Fatalf("the Run value: %q", world.values[urAppRunValue])
			}
		}
		world.wantSet(daemon, false, urDaemonBackgroundReply{State: urBackgroundOff})
		for _, command := range world.commands {
			for _, word := range []string{"--now", " start ", "stop", "linger", "bootstrap", "bootout", "/Run"} {
				if strings.Contains(command, word) {
					t.Errorf("the switch ran %q", command)
				}
			}
		}
		left := []string{}
		filepath.Walk(filepath.Join(world.env.home, ".config"), func(path string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				left = append(left, path)
			}
			return nil
		})
		if _, err := os.Stat(world.unitPath() + "/."); goos == "darwin" && !errors.Is(err, os.ErrNotExist) || len(left) != 0 || len(world.values) != 0 {
			t.Fatalf("left: %v %v", left, world.values)
		}
	}
}

// A unit of the person's own ur is shown and never changed, and so is one that names no program, as a masked one.
func TestBackgroundLeavesThePersonsUnit(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		world := newTestSignInWorld(t, goos)
		contents := []string{""}
		if goos == "windows" {
			// their task is there
			world.fail = "no failure"
		} else {
			plan, err := unitPlanFor(world.env, urAppInstance, "/usr/local/bin/ur", 0)
			if err != nil {
				t.Fatal(err)
			}
			contents = append(contents, string(plan.content))
			if err := os.MkdirAll(filepath.Dir(plan.path), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, content := range contents {
			if goos != "windows" {
				if err := os.WriteFile(world.unitPath(), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			daemon := world.daemon(true, nil)
			world.wantState(daemon, urBackgroundOwnUr, "with their unit")
			for _, on := range []bool{true, false} {
				world.wantSet(daemon, on, urDaemonBackgroundReply{State: urBackgroundOwnUr, Refusal: urBackgroundRefusalState})
			}
			daemon.removeGone(t.Context())
			daemon.ended(t.Context())
			if goos == "windows" {
				if len(world.values) != 0 {
					t.Fatalf("the Run key: %v", world.values)
				}
			} else if left, err := os.ReadFile(world.unitPath()); err != nil || string(left) != content {
				t.Fatalf("their unit: %v\n%s", err, left)
			}
			if world.idleExit != nil && *world.idleExit {
				t.Fatal("the daemon of their unit was told to end once idle")
			}
		}
	}
}

// The switch is not offered, and a press changes nothing.
func (self *testSignInWorld) wantNotOffered(why string) {
	self.t.Helper()
	daemon := self.daemon(false, nil)
	self.wantState(daemon, urBackgroundNone, why)
	self.wantSet(daemon, true, urDaemonBackgroundReply{Refusal: urBackgroundRefusalState})
	if _, err := os.Stat(self.unitPath()); self.env.goos != "windows" && !errors.Is(err, os.ErrNotExist) || len(self.values) != 0 {
		self.t.Fatalf("%s: something was written", why)
	}
}

// Not offered: to an app with no ur of its own, on a computer whose systemd does not answer, to a bundle macOS runs from
// a passing path, and to an instance Windows' value cannot name.
func TestBackgroundNotOffered(t *testing.T) {
	world := newTestSignInWorld(t, "linux")
	world.program = "/usr/bin/ur"
	world.wantNotOffered("the person's ur")

	world = newTestSignInWorld(t, "linux")
	world.fail = "show"
	world.wantNotOffered("no systemd")

	world = newTestSignInWorld(t, "darwin")
	world.program = "/private/var/folders/x/AppTranslocation/y/d/URnetwork.app/Contents/Helpers/ur.app/Contents/MacOS/ur"
	world.wantNotOffered("a passing path")

	world = newTestSignInWorld(t, "windows")
	world.cli.instance = "other"
	world.wantNotOffered("another instance")
}

// A systemd that does not enable the unit leaves nothing behind, and the switch off.
func TestBackgroundNotHalfOn(t *testing.T) {
	world := newTestSignInWorld(t, "linux")
	world.fail = "enable"
	daemon := world.daemon(false, nil)
	world.wantSet(daemon, true, urDaemonBackgroundReply{State: urBackgroundOff, Refusal: urBackgroundRefusalFailed})
	if _, err := os.Stat(world.unitPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a unit is left: %v", err)
	}
}

// Switched off outside the app: `systemctl --user disable`, or Task Manager. The switch reads off, and on again it is.
func TestBackgroundSwitchedOffOutside(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		world := newTestSignInWorld(t, goos)
		daemon := world.daemon(false, nil)
		world.wantSet(daemon, true, urDaemonBackgroundReply{State: urBackgroundOn})
		if goos == "windows" {
			world.disabled[urAppRunValue] = true
		} else if err := world.run([]string{"systemctl", "--user", "disable", "ur@default.service"}); err != nil {
			t.Fatal(err)
		}
		world.wantState(daemon, urBackgroundOff, "switched off outside")
		world.wantSet(daemon, true, urDaemonBackgroundReply{State: urBackgroundOn})
	}
}

// An indexer's daemon keeps its unit, and one whose designations cannot be read is not taken for none.
func TestBackgroundStaysForAnIndexer(t *testing.T) {
	for _, c := range []struct {
		target  *testSignInIndexers
		refusal string
	}{
		{target: &testSignInIndexers{count: 1}, refusal: urBackgroundRefusalIndexer},
		{target: &testSignInIndexers{unknown: "no verified state"}, refusal: urBackgroundRefusalFailed},
	} {
		world := newTestSignInWorld(t, "linux")
		daemon := world.daemon(false, c.target)
		world.wantSet(daemon, true, urDaemonBackgroundReply{State: urBackgroundOn})
		world.wantSet(daemon, false, urDaemonBackgroundReply{State: urBackgroundOn, Refusal: c.refusal})
		*c.target = testSignInIndexers{}
		world.wantSet(daemon, false, urDaemonBackgroundReply{State: urBackgroundOff})
	}
}

type testSignInIndexers struct {
	count   int
	unknown string
}

func (self *testSignInIndexers) indexerDesignations() (int, string) { return self.count, self.unknown }

func (self *testSignInIndexers) retireIndexers(ctx context.Context) (int, error) {
	return 0, errors.New("the switch retires no indexer")
}

func (self *testSignInWorld) wantIdleExit(idleExit bool) {
	self.t.Helper()
	if self.idleExit == nil || *self.idleExit != idleExit {
		self.t.Fatalf("the daemon was not told %v for its idle exit", idleExit)
	}
}

// A daemon of the app's unit ends once idle when that is off. A spawned one does as it always did, and the unit follows
// it.
func TestBackgroundIdleExit(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		world := newTestSignInWorld(t, goos)
		spawned := world.daemon(false, nil)
		world.wantSet(spawned, true, urDaemonBackgroundReply{State: urBackgroundOn})
		if world.idleExit != nil {
			t.Fatal("a spawned daemon's idle exit was changed")
		}
		world.commands = nil
		spawned.ended(t.Context())
		start := "systemctl --user start ur@default.service"
		if goos == "darwin" {
			start = "launchctl kickstart gui/501/network.ur.ur.default"
		}
		if !slices.Equal(world.commands, []string{start}) {
			t.Fatalf("after the spawned daemon: %v", world.commands)
		}
		unit := world.daemon(true, nil)
		world.wantIdleExit(false)
		world.wantSet(unit, false, urDaemonBackgroundReply{State: urBackgroundOff})
		world.wantIdleExit(true)
		world.commands = nil
		unit.ended(t.Context())
		end := []string{}
		if goos == "darwin" {
			// launchd would start it again
			end = []string{"launchctl bootout gui/501/network.ur.ur.default"}
		}
		if !slices.Equal(world.commands, end) {
			t.Fatalf("after the unit's daemon: %v", world.commands)
		}
		world.commands = nil
		world.daemon(false, nil).ended(t.Context())
		if len(world.commands) != 0 {
			t.Fatalf("off, a spawned daemon was followed by %v", world.commands)
		}
	}
}

// On Windows, which has no unit, a spawned daemon ends once idle while the switch is off, and is followed by another while
// it is on.
func TestBackgroundIdleExitOnWindows(t *testing.T) {
	world := newTestSignInWorld(t, "windows")
	daemon := world.daemon(false, nil)
	world.wantIdleExit(true)
	world.wantSet(daemon, true, urDaemonBackgroundReply{State: urBackgroundOn})
	world.wantIdleExit(false)
	daemon.ended(t.Context())
	if len(world.started) != 1 || !slices.Equal(world.started[0], []string{world.program, "--instance=default", "app-daemon", "background"}) {
		t.Fatalf("after the daemon: %v", world.started)
	}
	// in Task Manager
	world.disabled[urAppRunValue] = true
	daemon.follow()
	world.wantIdleExit(true)
	daemon.ended(t.Context())
	if len(world.started) != 1 {
		t.Fatalf("off, a daemon was followed: %v", world.started)
	}
}

// The app was moved: its ur's next start points the entry at where it is now. One whose ur is still there stays.
func TestBackgroundFollowsTheApp(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		world := newTestSignInWorld(t, goos)
		world.wantSet(world.daemon(false, nil), true, urDaemonBackgroundReply{State: urBackgroundOn})
		signIn, err := newUrAppSignIn(world.cli)
		if err != nil {
			t.Fatal(err)
		}
		old := world.program
		moved := filepath.Join(world.env.home, "local", "ur")
		switch goos {
		case "darwin":
			moved = filepath.Join(world.env.home, "Apps/URnetwork.app") + world.cli.settings.Update.AppBundleSuffix
		case "windows":
			moved = filepath.Join(world.env.home, "Apps", "ur.exe")
		}
		world.install(moved)
		for _, gone := range []bool{false, true} {
			want := old
			if gone {
				want = moved
				if err := os.RemoveAll(filepath.Dir(old)); err != nil {
					t.Fatal(err)
				}
			}
			if err := signIn.refresh(t.Context(), moved); err != nil {
				t.Fatal(err)
			}
			if entry, err := signIn.read(); err != nil || entry.state != urBackgroundOn || entry.program != want {
				t.Fatalf("the old one gone %v: %+v, %v", gone, entry, err)
			}
		}
		// and once that is gone too, the entry goes
		world.daemon(false, nil).removeGone(t.Context())
		if entry, err := signIn.read(); err != nil || entry.state != urBackgroundOn {
			t.Fatalf("the app is there: %+v, %v", entry, err)
		}
		if err := os.RemoveAll(filepath.Dir(moved)); err != nil {
			t.Fatal(err)
		}
		world.daemon(false, nil).removeGone(t.Context())
		if entry, err := signIn.read(); err != nil || *entry != (urSignInEntry{state: urBackgroundOff}) {
			t.Fatalf("the app is gone: %+v, %v", entry, err)
		}
	}
}

// `ur app-daemon background`, at the sign-in to Windows: it starts a daemon only while the switch is on.
func TestAppDaemonBackground(t *testing.T) {
	world := newTestAppDaemonWorld(t)
	keys := newTestSignInWorld(t, "windows")
	env := keys.env
	world.cli.unitEnv = func() (*unitEnv, error) { return env, nil }
	world.cli.settings.Update = keys.cli.settings.Update
	world.unitErr = errors.New("no such task")
	daemon := &urAppDaemon{cli: world.cli, appVersion: testAppNewVersion}
	if answer, err := daemon.background(t.Context()); err != nil || answer.Result != urAppDaemonNone || world.spawns != 0 {
		t.Fatalf("off: %+v, %v, %d spawns", answer, err, world.spawns)
	}
	if err := keys.write(urAppRunValue, `"`+filepath.Join(filepath.Dir(keys.program), "URnetwork.exe")+`" `+urAppRunArgument); err != nil {
		t.Fatal(err)
	}
	if answer, err := daemon.background(t.Context()); err != nil || answer.Result != urAppDaemonRunning || world.spawns != 1 {
		t.Fatalf("on: %+v, %v, %d spawns", answer, err, world.spawns)
	}
}
