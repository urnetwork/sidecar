// ur uninstall-daemon on a device that holds a store (owner decision 816; D-CORE-23; STORAGE-814 T23): a store
// designation standing refuses the uninstall until the store's move completes, asking for the move through ur storage
// migrate's wizard where one waits; and --purge names each store this device holds with its size, offers ur storage
// export, and deletes nothing until the person confirms the loss, a no or an unreadable store keeping everything.

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon target whose indexer designations, store designations and networks a test sets.
type testStoreUrDaemonTarget struct {
	testIndexerUrDaemonTarget
	stores   []string
	networks []urNetworkStatus
}

func (self *testStoreUrDaemonTarget) storeDesignations() ([]string, string) {
	return append([]string{}, self.stores...), ""
}

func (self *testStoreUrDaemonTarget) networkStatuses() []urNetworkStatus {
	return self.networks
}

func (self *testStoreUrDaemonTarget) localListeners() []sidecar.DaemonLocalListenerStatus {
	return nil
}

// A daemon serving ur's methods over target and the scripted storage methods.
func startTestStoreUrDaemon(t *testing.T, target *testStoreUrDaemonTarget, migrations *testUrMigrations) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, method := range migrations.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// A ur for the instance work whose unit is installed into a fresh home, its terminal answering lines.
func newTestStoreUninstallCli(t *testing.T, socketPath string, runner *testUnitRunner, lines ...string) (*urCli, *testTty, string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	cli := newUnitTestUrCli(t, socketPath, home, runner)
	tty := &testTty{lines: lines}
	cli.openTty = func() (urTty, error) { return tty, nil }
	env, _ := cli.unitEnv()
	if err := installDaemonUnit(context.Background(), env, runner.run, "work", executable, 0); err != nil {
		t.Fatal(err)
	}
	plan, err := unitPlanFor(env, "work", executable, 0)
	if err != nil {
		t.Fatal(err)
	}
	return cli, tty, plan.path
}

// A store designation standing refuses uninstall-daemon until the store's move completes: with no migration waiting
// it names the move; on a no to the move, or a wizard stopped before the move completes, it refuses with the unit
// standing and nothing retired; once the wizard's move completes and the designation is gone, the unit goes.
func TestUrUninstallDaemonRefusedWhileAStoreDesignationStands(t *testing.T) {
	scene := newTestUrMigrationScene()
	networkId := sidecar.NewId().String()
	pending := scene.migration(sidecar.SidecarMigrationPending, false, "", "")
	pending.Choices = pending.Choices[:1]
	done := scene.migration(sidecar.SidecarMigrationDone, false, "freed", "freed")
	for _, c := range []struct {
		name    string
		listed  []*sidecar.DaemonStorageMigration
		lines   []string
		refusal string
	}{
		{name: "no migration", listed: []*sidecar.DaemonStorageMigration{}, refusal: "store indexer"},
		{name: "ended migrations only", listed: []*sidecar.DaemonStorageMigration{done}, refusal: "ur storage migrate"},
		{name: "a no to the move", listed: []*sidecar.DaemonStorageMigration{pending}, lines: []string{"n"}, refusal: "until its move completes"},
		{name: "the wizard stopped", listed: []*sidecar.DaemonStorageMigration{pending}, lines: []string{"y", "n"}, refusal: "still holds the store"},
		{name: "moved", listed: []*sidecar.DaemonStorageMigration{pending}, lines: []string{"y", "y"}},
	} {
		runner := &testUnitRunner{}
		target := &testStoreUrDaemonTarget{testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner, designations: 1}, stores: []string{networkId}}
		migrations := &testUrMigrations{
			lists: [][]*sidecar.DaemonStorageMigration{c.listed},
			acts:  []*sidecar.DaemonStorageMigrateReply{{Migration: done}},
			// the move's end retires the store designation, as the store's move does
			afterAct: func(call *testUrStorageCall) {
				target.stores, target.designations = nil, 0
			},
		}
		daemon := startTestStoreUrDaemon(t, target, migrations)
		cli, tty, unitPath := newTestStoreUninstallCli(t, daemon.socketPath, runner, c.lines...)
		installed := len(runner.ran())
		stderr := &strings.Builder{}
		cli.stderr = stderr
		code := cli.main(context.Background(), []string{"ur", "--instance", "work", "uninstall-daemon"})
		after := runner.ran()[installed:]
		_, statErr := os.Stat(unitPath)
		if c.refusal == "" {
			if code != urExitOk || !errors.Is(statErr, os.ErrNotExist) || len(migrations.actsTaken()) != 1 {
				t.Errorf("%s: exit %d, %s, the unit %v, %d acts", c.name, code, stderr.String(), statErr, len(migrations.actsTaken()))
			}
			if !strings.Contains(tty.written.String(), "move it now with ur storage migrate's wizard?") {
				t.Errorf("%s: asked %q", c.name, tty.written.String())
			}
			continue
		}
		if code == urExitOk || !strings.Contains(stderr.String(), c.refusal) || statErr != nil {
			t.Errorf("%s: exit %d, %q, the unit %v", c.name, code, stderr.String(), statErr)
		}
		if len(after) != 0 {
			t.Errorf("%s: ran %v", c.name, after)
		}
		if acts := migrations.actsTaken(); len(acts) != 0 {
			t.Errorf("%s: %d acts", c.name, len(acts))
		}
	}
}

// --purge on a device holding its island names the store and its size and offers the export; a no to the loss, or to
// the purge itself, deletes nothing, signs nothing out and leaves the unit; a store whose state cannot be read stops
// the purge before any question; a yes to both signs out, removes the unit and deletes the state.
func TestUrUninstallDaemonPurgeDeclinedDeletesNothing(t *testing.T) {
	hosted := newTestUrHosted(t)
	holderId := sidecar.NewId()
	island := &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{
		Mode: "island", Holder: "desk", HolderId: &holderId, HolderThis: true, StoreBytes: 3 << 20,
	}}
	for _, c := range []struct {
		name   string
		status *sidecar.DaemonStorageReply
		// what a sign-out reads of the storage, "" for none
		signOut sidecar.SidecarLogoutStorageState
		// storage of another network that an earlier sign-out left
		kept   bool
		lines  []string
		purged bool
		failed bool
		warned bool
	}{
		{name: "a no to the loss", status: island, lines: []string{"n"}, warned: true},
		{name: "a no to the purge", status: island, lines: []string{"y", "n"}, warned: true},
		{name: "unreadable", status: &sidecar.DaemonStorageReply{Refusal: &sidecar.DaemonStorageRefusal{Code: sidecar.StorageRefusalRefused}}, failed: true},
		{name: "a yes to both", status: island, lines: []string{"y", "y"}, purged: true, warned: true},
		{name: "another device holds it", status: &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{Mode: "network", HolderId: &holderId}},
			lines: []string{"y"}, purged: true},
		{name: "others use it", status: island, signOut: sidecar.SidecarLogoutStorageShared, failed: true},
		{name: "who uses it can't be read", status: island, signOut: sidecar.SidecarLogoutStorageUnknown, failed: true},
		{name: "storage an earlier sign-out left", status: island, kept: true, failed: true},
		{name: "an older store left here", status: &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{Mode: "hosted"}},
			signOut: sidecar.SidecarLogoutStorageOwn, lines: []string{"n"}},
	} {
		networkId := sidecar.NewId()
		runner := &testUnitRunner{}
		target := &testStoreUrDaemonTarget{
			testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner},
			networks:                  []urNetworkStatus{{NetworkId: networkId, State: "running"}},
		}
		if c.kept {
			target.kept = []sidecar.SidecarKeptStorage{{NetworkId: sidecar.NewId(), KeptAtMs: 1}}
		}
		if c.signOut != "" {
			target.storage = &sidecar.SidecarLogoutStorage{State: c.signOut, StoreByteCount: 1 << 20}
		}
		migrations := &testUrMigrations{status: c.status}
		daemon := startTestStoreUrDaemon(t, target, migrations)
		// logout is network-scoped: the daemon hosts the network the purge signs out of (CORE-M3-05)
		if err := daemon.daemon.AddSidecar(networkId, hosted(networkId)); err != nil {
			t.Fatal(err)
		}
		cli, tty, unitPath := newTestStoreUninstallCli(t, daemon.socketPath, runner, c.lines...)
		state := filepath.Join(t.TempDir(), "state")
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		kept := filepath.Join(state, "store-object")
		if err := os.WriteFile(kept, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		cli.stdout, cli.stderr = stdout, stderr
		code := cli.main(context.Background(), []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"})
		_, unitErr := os.Stat(unitPath)
		_, stateErr := os.Stat(kept)
		target.stateLock.Lock()
		logouts := target.logouts
		target.stateLock.Unlock()
		if c.purged {
			if code != urExitOk || logouts != 1 || !errors.Is(stateErr, os.ErrNotExist) || !errors.Is(unitErr, os.ErrNotExist) {
				t.Errorf("%s: exit %d %s, %d logouts, state %v, unit %v", c.name, code, stderr.String(), logouts, stateErr, unitErr)
			}
		} else {
			if (code == urExitOk) == c.failed || logouts != 0 || stateErr != nil || unitErr != nil {
				t.Errorf("%s: exit %d %s, %d logouts, state %v, unit %v", c.name, code, stderr.String(), logouts, stateErr, unitErr)
			}
			if !c.failed && !strings.Contains(stdout.String(), "nothing changed") {
				t.Errorf("%s: stdout %q", c.name, stdout.String())
			}
		}
		refusal := "never deleted unseen"
		switch c.signOut {
		case sidecar.SidecarLogoutStorageShared:
			refusal = "others use the storage on this device"
		case sidecar.SidecarLogoutStorageUnknown:
			refusal = "can't read who else uses"
		}
		if c.failed && (tty.written.Len() != 0 || !strings.Contains(stderr.String(), refusal)) {
			t.Errorf("%s: asked %q, %q", c.name, tty.written.String(), stderr.String())
		}
		warned := strings.Contains(stdout.String(), "this device holds its island, 3 MiB, with no other copy") &&
			strings.Contains(stdout.String(), "ur storage export <dir> --network="+networkId.String()) &&
			strings.Contains(tty.written.String(), "Delete the 1 store(s) this device holds, 3 MiB of the network's data, for good?")
		if warned != c.warned {
			t.Errorf("%s: warned %v: stdout %q, tty %q", c.name, warned, stdout.String(), tty.written.String())
		}
	}
}

// --purge ends a daemon that no unit runs before it deletes the state under it, and keeps the state of one that doesn't
// end.
func TestUrUninstallDaemonPurgeEndsADaemonWithoutAUnit(t *testing.T) {
	for _, ends := range []bool{true, false} {
		runner := &testUnitRunner{}
		target := &testStoreUrDaemonTarget{testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner}}
		state := filepath.Join(shortTestDirectory(t), "state")
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		daemon := startTestUrDaemon(t, state, func(daemon *sidecar.Daemon) {
			if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
				t.Fatal(err)
			}
			if !ends {
				return
			}
			for _, method := range urDaemonEndMethods(&urDaemonNetwork{daemon: daemon}) {
				if err := daemon.RegisterMethod(method); err != nil {
					t.Fatal(err)
				}
			}
		})
		cli, _, unitPath := newTestStoreUninstallCli(t, daemon.socketPath, runner, "y")
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		if !ends {
			cli.settings.CloseTimeout = 300 * time.Millisecond
		}
		stderr := &strings.Builder{}
		cli.stderr = stderr
		code := cli.main(t.Context(), []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"})
		_, unitErr := os.Stat(unitPath)
		_, stateErr := os.Stat(state)
		if !errors.Is(unitErr, os.ErrNotExist) {
			t.Errorf("ends %t: the unit %v", ends, unitErr)
		}
		if ends {
			if code != urExitOk || !errors.Is(stateErr, os.ErrNotExist) {
				t.Errorf("exit %d, %q, state %v", code, stderr.String(), stateErr)
			}
			<-daemon.done
			continue
		}
		if code != urExitFailed || stateErr != nil || !strings.Contains(stderr.String(), "its state stays in "+state) {
			t.Errorf("a daemon that doesn't end: exit %d, %q, state %v", code, stderr.String(), stateErr)
		}
	}
}

// --purge while the URnetwork app runs the daemon in its own process stops before any question, with the state, the unit
// and the sign-ins as they are: the app would go on over a state that is gone.
func TestUrUninstallDaemonPurgeRefusedWhileTheAppRunsTheDaemon(t *testing.T) {
	asked := []string{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range []string{urMethodStatus, urMethodIndexerDesignations, urMethodLogout} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				asked = append(asked, name)
				return &urStatusReply{InApp: true}, nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	runner := &testUnitRunner{}
	cli, tty, unitPath := newTestStoreUninstallCli(t, daemon.socketPath, runner, "y", "y")
	state := t.TempDir()
	kept := filepath.Join(state, "daemon.lock")
	if err := os.WriteFile(kept, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cli.stateDirectory = func(string) (string, error) { return state, nil }
	stderr := &strings.Builder{}
	cli.stderr = stderr
	code := cli.main(t.Context(), []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"})
	_, unitErr := os.Stat(unitPath)
	_, stateErr := os.Stat(kept)
	if code != urExitFailed || !strings.Contains(stderr.String(), errUrPurgeInApp.Error()) || tty.written.Len() != 0 || unitErr != nil || stateErr != nil {
		t.Errorf("exit %d, %q, asked %q, unit %v, state %v", code, stderr.String(), tty.written.String(), unitErr, stateErr)
	}
	if len(asked) == 0 || slices.ContainsFunc(asked, func(name string) bool { return name != urMethodStatus }) {
		t.Errorf("the daemon was asked %v", asked)
	}
}
