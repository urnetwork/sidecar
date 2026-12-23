// ur app-daemon's choices, over a dial and a service manager the test stands in (cmd_app_daemon.go). The real daemons
// are app_daemon_e2e_test.go's.

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	testAppOldVersion = "2026.12.1+100"
	testAppNewVersion = "2026.12.2+101"
)

// A computer of one instance: what its socket answers, its unit file and its state.
type testAppDaemonWorld struct {
	t   *testing.T
	cli *urCli
	// nil: a daemon of this release answers
	dialErr error
	// a unit's command, or a spawn, brings up a daemon
	unitStarts bool
	unitErr    error
	commands   [][]string
	spawns     int
}

func newTestAppDaemonWorld(t *testing.T) *testAppDaemonWorld {
	t.Helper()
	setTestUrVersion(t, testAppNewVersion)
	cli, _, _ := newTestUrCli("")
	cli.instance = "default"
	cli.settings.SpawnWaitTimeout = 20 * time.Millisecond
	root := t.TempDir()
	world := &testAppDaemonWorld{t: t, cli: cli, dialErr: fs.ErrNotExist}
	started := startTestUrDaemon(t, shortTestDirectory(t), nil)
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		if world.dialErr != nil {
			return nil, world.dialErr
		}
		return sidecar.DialDaemon(ctx, started.socketPath, hello)
	}
	cli.stateDirectory = func(instance string) (string, error) { return filepath.Join(root, "state"), nil }
	if err := os.Mkdir(filepath.Join(root, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	cli.unitEnv = func() (*unitEnv, error) {
		return &unitEnv{goos: "linux", home: root, xdgConfigHome: filepath.Join(root, "config")}, nil
	}
	cli.unitRunner = func(cli *urCli) unitRunner {
		return func(ctx context.Context, name string, args ...string) error {
			world.commands = append(world.commands, append([]string{name}, args...))
			if world.unitStarts {
				world.dialErr = nil
			}
			return world.unitErr
		}
	}
	cli.spawnDaemon = func(args []string) error {
		if !slices.Equal(args, []string{"--instance", "default", "--auto-spawned"}) {
			t.Errorf("spawned with %v", args)
		}
		world.spawns++
		world.dialErr = nil
		return nil
	}
	return world
}

func (self *testAppDaemonWorld) installUnit() {
	self.t.Helper()
	env, _ := self.cli.unitEnv()
	plan, err := unitPlanFor(env, "default", "/usr/bin/ur", 0)
	if err != nil {
		self.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(plan.path), 0o755); err != nil {
		self.t.Fatal(err)
	}
	if err := os.WriteFile(plan.path, plan.content, 0o644); err != nil {
		self.t.Fatal(err)
	}
}

func (self *testAppDaemonWorld) appDaemon() *urAppDaemon {
	return &urAppDaemon{cli: self.cli, appVersion: testAppNewVersion}
}

// The person's unit starts their daemon, and nothing is spawned beside it. Where it does not start, or brings up none,
// this ur's own daemon runs.
func TestAppDaemonStartsThePersonsUnit(t *testing.T) {
	for _, c := range []struct {
		name       string
		installed  bool
		unitStarts bool
		unitErr    error
		spawns     int
	}{
		{name: "no unit", spawns: 1},
		{name: "a unit that starts", installed: true, unitStarts: true},
		{name: "a unit that fails", installed: true, unitErr: errors.New("no user bus"), spawns: 1},
		{name: "a unit whose program is gone", installed: true, spawns: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := newTestAppDaemonWorld(t)
			world.unitStarts, world.unitErr = c.unitStarts, c.unitErr
			if c.installed {
				world.installUnit()
			}
			answer, err := world.appDaemon().start(t.Context())
			if err != nil || answer.Result != urAppDaemonRunning || world.spawns != c.spawns {
				t.Fatalf("%+v, %v, after %d spawns", answer, err, world.spawns)
			}
			want := [][]string{{"systemctl", "--user", "start", "ur@default.service"}}
			if !c.installed {
				want = nil
			}
			if !slices.EqualFunc(world.commands, want, slices.Equal) {
				t.Fatalf("the unit's commands: %v", world.commands)
			}
		})
	}
}

// Another person's listener, or a refusal that is not a version's, is an error: nothing starts beside it.
func TestAppDaemonStartsNothingBesideAStranger(t *testing.T) {
	for _, dialErr := range []error{sidecar.ErrDaemonSocketOwner, fs.ErrPermission, &sidecar.DaemonHelloRefusal{Code: "peer"}} {
		world := newTestAppDaemonWorld(t)
		world.dialErr = dialErr
		if answer, err := world.appDaemon().start(t.Context()); err == nil {
			t.Fatalf("over %v: %+v", dialErr, answer)
		}
		if world.spawns != 0 || len(world.commands) != 0 {
			t.Fatalf("over %v something started", dialErr)
		}
	}
}

// restart is offered only where the daemon would come back as this release.
func TestAppDaemonOffersARestart(t *testing.T) {
	path, err := urDaemonReleasePath()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		last   *urDaemonRelease
		offers bool
	}{
		{name: "no record"},
		{name: "spawned, older", last: &urDaemonRelease{Version: testAppOldVersion, Path: "/usr/bin/ur", Restarts: true}, offers: true},
		{name: "by hand", last: &urDaemonRelease{Version: testAppOldVersion, Path: "/usr/bin/ur"}},
		{name: "a record of another daemon", last: &urDaemonRelease{Version: "2026.11.1+1", Path: "/usr/bin/ur", Restarts: true}},
		{name: "another ur's unit", last: &urDaemonRelease{Version: testAppOldVersion, Path: "/usr/bin/ur", Unit: true, Restarts: true}},
		{name: "this ur's unit", last: &urDaemonRelease{Version: testAppOldVersion, Path: path, Unit: true, Restarts: true}, offers: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := newTestAppDaemonWorld(t)
			world.dialErr = &sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorVersionSkew, Version: testAppOldVersion}
			if c.last != nil {
				directory, _ := world.cli.stateDirectory("default")
				if err := writeUrDaemonRelease(directory, c.last); err != nil {
					t.Fatal(err)
				}
			}
			answer, err := world.appDaemon().look(t.Context())
			if err != nil || answer.Result != urAppDaemonOtherVersion || answer.DaemonVersion != testAppOldVersion || answer.Restart != c.offers {
				t.Fatalf("%+v, %v", answer, err)
			}
		})
	}
}

// What starts a unit on each system.
func TestUnitStartCommands(t *testing.T) {
	home := t.TempDir()
	if commands := unitStartCommands(&unitEnv{goos: "darwin", home: home, uid: 501}, "default"); commands != nil {
		t.Fatalf("with no LaunchAgent: %v", commands)
	}
	agent := filepath.Join(home, "Library", "LaunchAgents", "network.ur.ur.default.plist")
	if err := os.MkdirAll(filepath.Dir(agent), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for goos, want := range map[string][][]string{
		"darwin":  {{"launchctl", "kickstart", "gui/501/network.ur.ur.default"}, {"launchctl", "bootstrap", "gui/501", agent}},
		"windows": {{"schtasks", "/Run", "/TN", `URnetwork\ur-default`}},
	} {
		if commands := unitStartCommands(&unitEnv{goos: goos, home: home, uid: 501}, "default"); !slices.EqualFunc(commands, want, slices.Equal) {
			t.Errorf("%s: %v", goos, commands)
		}
	}
}

// Only a ur the system opened from the app's bundle starts a daemon by itself: a person's, or one with args, does as it
// is told.
func TestAppDaemonOfAnOpenedBundle(t *testing.T) {
	setTestUrVersion(t, testAppNewVersion)
	bundled := "/Applications/URnetwork.app/Contents/Helpers/ur.app/Contents/MacOS/ur"
	settings := defaultUrUpdateSettings()
	for _, c := range []struct {
		args       []string
		executable string
		parentPid  int
		opened     bool
	}{
		{[]string{bundled}, bundled, 1, true},
		{[]string{bundled}, bundled, 4242, false},
		{[]string{bundled, "status"}, bundled, 1, false},
		{[]string{"ur"}, "/usr/local/lib/ur/ur.app/Contents/MacOS/ur", 1, false},
	} {
		want := c.args
		if c.opened {
			want = []string{bundled, "app-daemon", "start", "--app-version=" + testAppNewVersion}
		}
		if got := urOpenedArgsOf(c.args, c.executable, c.parentPid, settings); !slices.Equal(got, want) {
			t.Errorf("%v at %s under %d: %v", c.args, c.executable, c.parentPid, got)
		}
	}
}
