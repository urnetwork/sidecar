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
	"github.com/urnetwork/sidecar/protocol"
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
		moving  bool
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
		{name: "it is being moved", status: island, signOut: sidecar.SidecarLogoutStorageUnknown, moving: true, failed: true},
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
			target.storage = &sidecar.SidecarLogoutStorage{State: c.signOut, StoreByteCount: 1 << 20, Moving: c.moving}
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
			if c.moving {
				refusal = "is being moved"
			}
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

// A daemon target that refuses its end.
type testStayingUrDaemonTarget struct {
	*testStoreUrDaemonTarget
}

func (self testStayingUrDaemonTarget) endsForGood() error {
	return errors.New("synthetic: it stays")
}

// --purge ends a daemon that no unit runs before it deletes the state under it, and keeps the state of one that doesn't
// end.
func TestUrUninstallDaemonPurgeEndsADaemonWithoutAUnit(t *testing.T) {
	for _, ends := range []bool{true, false} {
		runner := &testUnitRunner{}
		target := urDaemonTarget(&testStoreUrDaemonTarget{testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner}})
		if !ends {
			target = testStayingUrDaemonTarget{testStoreUrDaemonTarget: target.(*testStoreUrDaemonTarget)}
		}
		state := filepath.Join(shortTestDirectory(t), "state")
		if err := os.MkdirAll(state, 0o700); err != nil {
			t.Fatal(err)
		}
		daemon := startTestUrDaemon(t, state, func(daemon *sidecar.Daemon) {
			if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
				t.Fatal(err)
			}
		})
		cli, _, unitPath := newTestStoreUninstallCli(t, daemon.socketPath, runner, "y")
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		if !ends {
			cli.settings.DaemonEndTimeout = 300 * time.Millisecond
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

// A key store that is locked.
type testLockedKeyStore struct {
	sidecar.SidecarKeyStore
}

func (self *testLockedKeyStore) PutSecret(name string, value []byte) sidecar.SidecarKeyStoreStatus {
	return sidecar.SidecarKeyStoreLocked
}

func (self *testLockedKeyStore) GetSecret(name string) ([]byte, sidecar.SidecarKeyStoreStatus) {
	return nil, sidecar.SidecarKeyStoreLocked
}

func (self *testLockedKeyStore) DeleteSecret(name string) sidecar.SidecarKeyStoreStatus {
	return sidecar.SidecarKeyStoreLocked
}

// --purge deletes ur's item from the system's key store before the state that names it (§5.8, §5.9), and nobody else's; a
// key store that is locked keeps the state, so running it again finishes.
func TestUrUninstallDaemonPurgeDeletesTheKeyStoreItem(t *testing.T) {
	for _, locked := range []bool{false, true} {
		runner := &testUnitRunner{}
		target := &testStoreUrDaemonTarget{testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner}}
		daemon := startTestStoreUrDaemon(t, target, &testUrMigrations{})
		cli, _, _ := newTestStoreUninstallCli(t, daemon.socketPath, runner, "y")
		state := filepath.Join(t.TempDir(), "state")
		backend, err := sidecar.NewSidecarOsBackend(state)
		if err != nil {
			t.Fatal(err)
		}
		store := sidecar.NewSidecarMemoryKeyStore()
		if status := store.PutSecret("another program's", []byte("synthetic")); status != sidecar.SidecarKeyStoreOk {
			t.Fatal(status)
		}
		instance, err := sidecar.NewSidecarInstance(t.Context(), &sidecar.SidecarInstanceArgs{Backend: backend, KeyStore: store, Settings: sidecar.DefaultSidecarSettings()})
		if err != nil {
			t.Fatal(err)
		}
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		instance.Close()
		names, err := sidecar.SidecarUnlockItemNames(backend, sidecar.DefaultSidecarSettings().KeychainSettings)
		if err != nil || len(names) == 0 {
			t.Fatalf("the state names %v: %v", names, err)
		}
		if _, status := store.GetSecret(names[0]); status != sidecar.SidecarKeyStorePresent {
			t.Fatalf("the instance's item is %v", status)
		}
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		cli.systemKeyStore = func(string) (sidecar.SidecarKeyStore, error) {
			if locked {
				return &testLockedKeyStore{SidecarKeyStore: store}, nil
			}
			return store, nil
		}
		stderr := &strings.Builder{}
		cli.stdout, cli.stderr = &strings.Builder{}, stderr
		code := cli.main(context.Background(), []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"})
		_, status := store.GetSecret(names[0])
		_, stateErr := os.Stat(state)
		if locked {
			if code == urExitOk || status != sidecar.SidecarKeyStorePresent || stateErr != nil || !strings.Contains(stderr.String(), "unlock the key store and run it again") {
				t.Errorf("locked: exit %d %q, the item %v, the state %v", code, stderr.String(), status, stateErr)
			}
		} else if code != urExitOk || status != sidecar.SidecarKeyStoreAbsent || !errors.Is(stateErr, os.ErrNotExist) {
			t.Errorf("exit %d %q, the item %v, the state %v", code, stderr.String(), status, stateErr)
		}
		if _, status := store.GetSecret("another program's"); status != sidecar.SidecarKeyStorePresent {
			t.Errorf("another program's item is %v", status)
		}
	}
}

// --purge on an instance that signed an agent up names its wallet, whose network the daemon does not know, and asks
// about it by itself: a no, or a key store that is locked, keeps the wallet and its key; a yes deletes both. A wallet
// that does not read is asked about too. A key no purge can delete, its key store not answering or its item no longer
// named, is said to stay before the question.
func TestUrUninstallDaemonPurgeNamesTheAgentWallet(t *testing.T) {
	for _, c := range []struct {
		name    string
		lines   []string
		locked  bool
		damaged bool
		// the host has no key store now
		absent bool
		purged bool
		// the key outlives the purge, in words the person reads first
		stays string
		// the unit is gone though the state is kept
		stopped bool
	}{
		{name: "a no to the wallet", lines: []string{"n"}},
		{name: "a no to the purge", lines: []string{"y", "n"}},
		{name: "a yes to both", lines: []string{"y", "y"}, purged: true},
		{name: "locked", lines: []string{"y", "y"}, locked: true, stopped: true},
		{name: "a no to a damaged wallet", lines: []string{"n"}, damaged: true},
		{name: "a yes to a damaged wallet", lines: []string{"y", "y"}, damaged: true, purged: true, stays: "may stay there, under a name that starts with " + urAgentWalletItemPrefix},
		{name: "no key store", lines: []string{"y", "y"}, absent: true, purged: true, stays: "--purge leaves it there, as " + urAgentWalletItemPrefix},
	} {
		runner := &testUnitRunner{}
		target := &testStoreUrDaemonTarget{testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner}}
		daemon := startTestStoreUrDaemon(t, target, &testUrMigrations{})
		cli, tty, unitPath := newTestStoreUninstallCli(t, daemon.socketPath, runner, c.lines...)
		state := filepath.Join(t.TempDir(), "state")
		store := sidecar.NewSidecarMemoryKeyStore()
		wallet, _, _, err := urAgentWalletKey(urAgentFiles(state), store)
		if err != nil {
			t.Fatal(err)
		}
		walletPath := filepath.Join(state, urAgentDirectoryName, urAgentWalletName)
		named := wallet.WalletAddress
		if c.damaged {
			named = filepath.Dir(walletPath)
			if err := os.WriteFile(walletPath, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		cli.systemKeyStore = func(string) (sidecar.SidecarKeyStore, error) {
			if c.locked {
				return &testLockedKeyStore{SidecarKeyStore: store}, nil
			}
			if c.absent {
				return nil, nil
			}
			return store, nil
		}
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		cli.stdout, cli.stderr = stdout, stderr
		code := cli.main(context.Background(), []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"})
		if strings.Contains(stdout.String(), "its key is kept nowhere else") == (c.stays != "" || c.damaged) || !strings.Contains(stdout.String(), c.stays) {
			t.Errorf("%s: what becomes of the key reads %q", c.name, stdout.String())
		}
		if !strings.Contains(stdout.String(), named) || !strings.Contains(tty.written.String(), "Delete the agent's wallet") || !strings.Contains(tty.written.String(), named) {
			t.Errorf("%s: %s is not named: %q, %q", c.name, named, stdout.String(), tty.written.String())
		}
		_, walletErr := os.Stat(walletPath)
		_, unitErr := os.Stat(unitPath)
		_, status := store.GetSecret(wallet.KeyStoreItem)
		if c.purged {
			if code != urExitOk || !errors.Is(walletErr, os.ErrNotExist) || !errors.Is(unitErr, os.ErrNotExist) || (status == sidecar.SidecarKeyStoreAbsent) != (c.stays == "") {
				t.Errorf("%s: exit %d %q, the wallet %v, the unit %v, the key %v", c.name, code, stderr.String(), walletErr, unitErr, status)
			}
			continue
		}
		if walletErr != nil || status != sidecar.SidecarKeyStorePresent || (code == urExitOk) == c.stopped || errors.Is(unitErr, os.ErrNotExist) != c.stopped ||
			!c.stopped && !strings.Contains(stdout.String(), "nothing changed") {
			t.Errorf("%s: exit %d %q %q, the wallet %v, the unit %v, the key %v", c.name, code, stdout.String(), stderr.String(), walletErr, unitErr, status)
		}
	}
}

// A device that joined another's store still holds its island until its move: --purge names it with its size on disk and
// offers the move, and a no deletes nothing. A move that ended, every repo freed, leaves nothing to name, though the list
// of what each device listens on and the settings stay behind it; a repo that stayed in it is named, with the command that
// goes on with it: ur storage join, where the join is what left it, since ur storage migrate knows only moves that wait.
func TestUrUninstallDaemonPurgeNamesAnUnmovedIsland(t *testing.T) {
	networkId, sidecarId, holderId, repoId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	migration := func(state sidecar.SidecarMigrationState, source *sidecar.Id, step sidecar.SidecarMigrationStep) *sidecar.DaemonStorageMigration {
		return &sidecar.DaemonStorageMigration{MigrationId: sidecar.NewId(), State: string(state), Source: sidecar.DaemonStorageStore{Mode: "island", HolderId: source},
			Repos: []*sidecar.DaemonStorageMigrationRepo{{RepoId: repoId, Step: string(step)}}}
	}
	// each case's daemon hosts it, and asks it whether an agent calls
	hosted := newTestUrHosted(t)(networkId)
	skipped := migration(sidecar.SidecarMigrationDone, &sidecarId, sidecar.SidecarMigrationStepSkipped)
	freed := migration(sidecar.SidecarMigrationDone, &sidecarId, sidecar.SidecarMigrationStepFreed)
	came := migration(sidecar.SidecarMigrationDone, &sidecarId, sidecar.SidecarMigrationStepFreed)
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_LISTENERS, protocol.RepoKind_REPO_KIND_CONFIG} {
		came.Repos = append(came.Repos, &sidecar.DaemonStorageMigrationRepo{RepoId: sidecar.NewId(), Kind: kind.String(), Step: string(sidecar.SidecarMigrationStepSkipped)})
	}
	for _, c := range []struct {
		name   string
		listed []*sidecar.DaemonStorageMigration
		join   *sidecar.StorageJoinPage
		lines  []string
		named  bool
		// the command ur offers to keep it with
		keep   string
		purged bool
	}{
		{name: "waiting, a no", listed: []*sidecar.DaemonStorageMigration{{MigrationId: sidecar.NewId(), State: "pending", Source: sidecar.DaemonStorageStore{Mode: "island", HolderId: &sidecarId}}},
			join: &sidecar.StorageJoinPage{Stage: sidecar.StorageJoinPageAsk}, lines: []string{"n"}, named: true, keep: "ur storage migrate"},
		{name: "what the join could not bring", listed: []*sidecar.DaemonStorageMigration{skipped}, join: &sidecar.StorageJoinPage{Stage: sidecar.StorageJoinPageDone, SomeStays: true},
			lines: []string{"n"}, named: true, keep: "ur storage join"},
		{name: "what no join left", listed: []*sidecar.DaemonStorageMigration{skipped}, join: &sidecar.StorageJoinPage{}, lines: []string{"n"}, named: true},
		{name: "a skipped repo", listed: []*sidecar.DaemonStorageMigration{skipped}, lines: []string{"y", "y"}, named: true, purged: true},
		{name: "all came with the join", listed: []*sidecar.DaemonStorageMigration{came}, join: &sidecar.StorageJoinPage{Stage: sidecar.StorageJoinPageDone}, lines: []string{"y"}, purged: true},
		{name: "moved", listed: []*sidecar.DaemonStorageMigration{freed}, lines: []string{"y"}, purged: true},
		{name: "skipped, then moved", listed: []*sidecar.DaemonStorageMigration{skipped, freed}, lines: []string{"y"}, purged: true},
		{name: "the holder's own", listed: []*sidecar.DaemonStorageMigration{migration(sidecar.SidecarMigrationPending, &holderId, "")}, lines: []string{"y"}, purged: true},
	} {
		runner := &testUnitRunner{}
		target := &testStoreUrDaemonTarget{
			testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner},
			networks:                  []urNetworkStatus{{NetworkId: networkId, SidecarId: &sidecarId, State: "running"}},
		}
		daemon := startTestStoreUrDaemon(t, target, &testUrMigrations{
			status: &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{Mode: "network", HolderId: &holderId}},
			lists:  [][]*sidecar.DaemonStorageMigration{c.listed},
			join:   c.join,
		})
		if err := daemon.daemon.AddSidecar(networkId, hosted); err != nil {
			t.Fatal(err)
		}
		cli, tty, _ := newTestStoreUninstallCli(t, daemon.socketPath, runner, c.lines...)
		state := filepath.Join(t.TempDir(), "state")
		// its store, the second one a move makes beside it, and another network's, which is not in the size
		object := filepath.Join(state, "store", networkId.String(), "log", "object")
		for name, byteCount := range map[string]int{object: 2 * 1024 * 1024, filepath.Join(state, "store", networkId.String()+"-0123456789abcdef", "log", "object"): 1024 * 1024,
			filepath.Join(state, "store", sidecar.NewId().String(), "log", "object"): 5 * 1024 * 1024} {
			if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name, make([]byte, byteCount), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		cli.stdout, cli.stderr = stdout, stderr
		code := cli.main(context.Background(), []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"})
		if _, err := os.Stat(object); code != urExitOk || errors.Is(err, os.ErrNotExist) != c.purged {
			t.Errorf("%s: exit %d %s, the island %v", c.name, code, stderr.String(), err)
		}
		named := strings.Contains(stdout.String(), "this device still holds the store it used before, 3 MiB, which has not moved whole") &&
			strings.Contains(tty.written.String(), "Delete the 1 store(s) this device holds, 3 MiB of the network's data, for good?")
		if named != c.named {
			t.Errorf("%s: named %t: stdout %q, tty %q", c.name, named, stdout.String(), tty.written.String())
		}
		keep := ""
		if c.keep != "" {
			keep = ". To keep it, first run: " + c.keep + " --network=" + networkId.String()
		}
		if c.named && !strings.Contains(stdout.String(), "--purge deletes it"+keep+"\n") {
			t.Errorf("%s: the way to keep it is not %q: %q", c.name, c.keep, stdout.String())
		}
	}
}

// A daemon target that also reviews its networks' sign-outs.
type testReviewedStoreUrDaemonTarget struct {
	testStoreUrDaemonTarget
	review  *sidecar.SidecarLogoutReview
	failure error
	by      []string
}

func (self *testReviewedStoreUrDaemonTarget) reviewLogout(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutReview, map[sidecar.Id]string, error) {
	return self.review, nil, self.failure
}

func (self *testReviewedStoreUrDaemonTarget) logout(ctx context.Context, networkId sidecar.Id, params *urLogoutParams, pid int) error {
	self.by = append(self.by, params.ReviewSha256)
	return nil
}

// --purge names what each sign-out loses beside the stores before it asks, signs out by that review, and stops where the
// review fails.
func TestUrUninstallDaemonPurgeReviewsEachSignOut(t *testing.T) {
	networkId, notes := sidecar.NewId(), sidecar.NewId()
	// each case's daemon hosts it, and asks it whether an agent calls
	hosted := newTestUrHosted(t)(networkId)
	review := &sidecar.SidecarLogoutReview{
		OnlyCopies: []sidecar.SidecarLogoutRepo{{RepoId: notes, Kind: protocol.RepoKind_REPO_KIND_GENERAL}}, Queued: 2, ReviewSha256: "as shown",
	}
	for _, c := range []struct {
		name    string
		failure error
		answer  string
		by      []string
		told    string
	}{
		{name: "a yes", answer: "y", by: []string{"as shown"}},
		{name: "a no", answer: "n"},
		{name: "a review that fails", failure: errors.New("the migrations cannot be read"), told: "the migrations cannot be read"},
	} {
		runner := &testUnitRunner{}
		target := &testReviewedStoreUrDaemonTarget{
			testStoreUrDaemonTarget: testStoreUrDaemonTarget{
				testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner},
				networks:                  []urNetworkStatus{{NetworkId: networkId, State: "running"}},
			},
			review: review, failure: c.failure,
		}
		migrations := &testUrMigrations{status: &sidecar.DaemonStorageReply{Storage: &sidecar.DaemonStorageState{Mode: "hosted"}}}
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
				t.Fatal(err)
			}
			for _, method := range migrations.methods() {
				if err := daemon.RegisterMethod(method); err != nil {
					t.Fatal(err)
				}
			}
			if err := daemon.AddSidecar(networkId, hosted); err != nil {
				t.Fatal(err)
			}
		})
		cli, tty, _ := newTestStoreUninstallCli(t, daemon.socketPath, runner, c.answer)
		state := t.TempDir()
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		cli.stdout, cli.stderr = stdout, stderr
		code := cli.main(t.Context(), []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"})
		if (code == urExitOk) != (c.failure == nil) || !strings.Contains(stderr.String(), c.told) || !slices.Equal(target.by, c.by) {
			t.Errorf("%s: exit %d, signed out by %q: %s", c.name, code, target.by, stderr.String())
		}
		if c.failure != nil {
			if tty.written.Len() != 0 {
				t.Errorf("%s: asked %q", c.name, tty.written.String())
			}
			continue
		}
		for _, told := range []string{notes.String() + ", general", "ur storage migrate --network=" + networkId.String(), "2 change(s) written here"} {
			if !strings.Contains(stdout.String(), told) {
				t.Errorf("%s: %q is not told: %q", c.name, told, stdout.String())
			}
		}
	}
}
