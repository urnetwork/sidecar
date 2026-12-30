//go:build !windows

// The store that wraps U is chosen once (§5.9, D-CORE-15; keychain_noted.go): a Linux host whose session bus comes and
// goes never takes its other store's Absent for the loss of a device that is not lost. Over the state's real files and a
// daemon's own key store.

package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A desktop's session bus with its Secret Service, which a test takes away and brings back.
type testSessionBus struct {
	*memorySecretService
	away bool
	// no collection stands there to keep an item in
	bare bool
	// the collection is locked and names nothing it holds
	locked bool
	// the connections made
	connections int
}

// One connection, which ends as the bus goes away.
type testSessionBusConnection struct {
	bus *testSessionBus
}

func (self *testSessionBus) connect(ctx context.Context) (secretServiceConnection, error) {
	if self.away {
		return nil, errNoSecretService
	}
	self.connections += 1
	return &testSessionBusConnection{bus: self}, nil
}

func (self *testSessionBusConnection) get(name string) ([]byte, bool, bool, error) {
	if self.bus.locked {
		return nil, false, false, nil
	}
	return self.bus.memorySecretService.get(name)
}

func (self *testSessionBusConnection) closed() (bool, error) {
	if self.bus.bare {
		return false, errNoCollection
	}
	return self.bus.locked, nil
}

func (self *testSessionBusConnection) put(name string, value []byte) (bool, error) {
	if self.bus.bare || self.bus.locked {
		return true, nil
	}
	return self.bus.memorySecretService.put(name, value)
}

func (self *testSessionBusConnection) remove(name string) (bool, error) {
	if _, found := self.bus.items[name]; !found || self.bus.locked {
		return self.closed()
	}
	return self.bus.memorySecretService.remove(name)
}

func (self *testSessionBusConnection) bare() (bool, error) { return self.bus.bare, nil }

func (self *testSessionBusConnection) open(ctx context.Context, mayMake bool) error {
	return errors.New("the synthetic desktop shows no dialog")
}

func (self *testSessionBusConnection) close() {}

// A Linux instance's state, opened as its daemon opens it.
type testLinuxState struct {
	directory string
	backend   sidecar.SidecarStoreBackend
	bus       *testSessionBus
	// the network that enrolledTestLinuxState enrolls it in
	networkId sidecar.Id
	// the desktop can show the person a dialog
	showsDialogs bool
	// the last start's store
	store *notedKeyStore
}

func newTestLinuxState(t *testing.T) *testLinuxState {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "state")
	backend, err := sidecar.NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	return &testLinuxState{directory: directory, backend: backend, networkId: sidecar.NewId(), bus: &testSessionBus{memorySecretService: newMemorySecretService()}}
}

// A key store over the state's files and its desktop, as Linux's newOsKeyStore has it.
func (self *testLinuxState) keyStore() *notedKeyStore {
	files := &osKeyStoreDirectory{directory: filepath.Join(self.directory, urKeyStoreDirectoryName)}
	store := newNotedKeyStore(sidecar.NewNoopLogger(), files, 10*time.Second, self.bus.connect)
	store.showsDialogs = func() bool { return self.showsDialogs }
	return store
}

// The store that the state notes for U's wrap.
func (self *testLinuxState) noted() string {
	content, _ := os.ReadFile(filepath.Join(self.directory, urKeyStoreDirectoryName, osKeyStoreNoteFile))
	return string(content)
}

// The instance as a daemon that starts while the bus is away, or not, has it, and what its first unlock answered.
func (self *testLinuxState) start(t *testing.T, away bool) (*sidecar.SidecarInstance, osKeyStoreKind, error) {
	t.Helper()
	self.bus.away = away
	store, _ := daemonKeyStore(self.backend, sidecar.NewNoopLogger(), func() (sidecar.SidecarKeyStore, osKeyStoreKind, error) {
		self.store = self.keyStore()
		kind, _ := self.store.standing()
		return self.store, kind, nil
	})
	settings := sidecar.DefaultSidecarSettings()
	settings.Log = sidecar.NewNoopLogger()
	settings.KeychainSettings.AutoLockTimeout = 0
	instance, err := sidecar.NewSidecarInstance(t.Context(), &sidecar.SidecarInstanceArgs{Backend: self.backend, KeyStore: store, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	err = instance.Unlock(nil)
	kind, _ := self.store.standing()
	return instance, kind, err
}

// The files of the state and what they hold, the note and the key files among them.
func (self *testLinuxState) files(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(self.directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		files[strings.TrimPrefix(path, self.directory+"/")] = string(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// The state of a device enrolled in one network, its U wrapped by the store that a start with or without the bus takes.
func enrolledTestLinuxState(t *testing.T, away bool) *testLinuxState {
	t.Helper()
	state := newTestLinuxState(t)
	instance, _, err := state.start(t, away)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(sidecar.SidecarNetworkRecord{
		NetworkId: state.networkId, ClientId: sidecar.NewId(), SidecarId: sidecar.NewId(), ConnectInstanceId: sidecar.NewId(),
	}); err != nil {
		t.Fatal(err)
	}
	instance.Close()
	return state
}

// Requires that start answers the device it was: open, on the store of kind, with its one network.
func (self *testLinuxState) requireSameDevice(t *testing.T, when string, away bool, want osKeyStoreKind) {
	t.Helper()
	instance, kind, err := self.start(t, away)
	if state, _ := instance.State(); err != nil || state != sidecar.SidecarInstanceOpen || kind != want || len(instance.Networks()) != 1 {
		t.Errorf("%s the instance is %s on %s with %d networks, not open on %s with one: %v", when, state, kind, len(instance.Networks()), want, err)
	}
	instance.Close()
}

// A device whose U the desktop's Secret Service wraps, and whose daemon starts where none answers, as over ssh: it reads
// locked, never lost, takes no other store and changes nothing, and it opens as the same device, with the daemon still
// running, once the desktop is back.
func TestADaemonWithoutItsDesktopLosesNoDevice(t *testing.T) {
	state := enrolledTestLinuxState(t, false)
	if len(state.bus.items) != 1 {
		t.Fatalf("the Secret Service holds %d items", len(state.bus.items))
	}
	before := state.files(t)
	instance, kind, err := state.start(t, true)
	if reads, _ := instance.State(); !errors.Is(err, sidecar.ErrSidecarStoreLocked) || reads != sidecar.SidecarInstanceLocked || kind != osKeyStoreSecretService {
		t.Fatalf("with no session bus the instance is %s on %s: %v", reads, kind, err)
	}
	if _, wait := state.store.standing(); wait != osKeyStoreWaitUnreached {
		t.Errorf("the key store stands at %q", wait)
	}
	if refusal, _ := instance.StoreRefusal(); refusal != sidecar.SidecarKeyStoreLocked {
		t.Errorf("the key store's refusal reads %v", refusal)
	}
	if err := instance.ConfirmNewNetworkDevice(state.networkId, sidecar.SidecarSignIn{MemberId: sidecar.NewId(), ClientId: sidecar.NewId()}); err == nil {
		t.Error("a person may start over as a new device")
	}
	if after := state.files(t); !maps.Equal(after, before) {
		t.Errorf("the state changed: %v, not %v", slices.Sorted(maps.Keys(after)), slices.Sorted(maps.Keys(before)))
	}
	state.bus.away = false
	if err := instance.Unlock(nil); err != nil || len(instance.Networks()) != 1 {
		t.Errorf("with the desktop back the instance holds %d networks: %v", len(instance.Networks()), err)
	}
	instance.Close()
	state.requireSameDevice(t, "started on the desktop", false, osKeyStoreSecretService)
}

// A device enrolled with no desktop, whose daemon later starts in one: the key file goes on wrapping U, and the desktop's
// Secret Service is given nothing.
func TestADaemonOnADesktopKeepsItsKeyFile(t *testing.T) {
	state := enrolledTestLinuxState(t, true)
	state.requireSameDevice(t, "started on a desktop", false, osKeyStoreKeyFile)
	state.requireSameDevice(t, "started with no desktop again", true, osKeyStoreKeyFile)
	if len(state.bus.items) != 0 || state.bus.connections != 0 {
		t.Errorf("the Secret Service was connected to %d times and holds %d items", state.bus.connections, len(state.bus.items))
	}
}

// A state whose note is gone: the store that holds U's wrap is found and noted, and while the only one that can hold it is
// away, that is no loss either.
func TestAStateWithNoRecordedKeyStoreIsFound(t *testing.T) {
	for _, away := range []bool{false, true} {
		want := osKeyStoreSecretService
		if away {
			want = osKeyStoreKeyFile
		}
		state := enrolledTestLinuxState(t, away)
		if state.noted() != string(want) {
			t.Errorf("the choice of %s is noted as %q", want, state.noted())
		}
		if err := os.Remove(filepath.Join(state.directory, urKeyStoreDirectoryName, osKeyStoreNoteFile)); err != nil {
			t.Fatal(err)
		}
		if want == osKeyStoreSecretService {
			instance, _, err := state.start(t, true)
			reads, _ := instance.State()
			_, wait := state.store.standing()
			if !errors.Is(err, sidecar.ErrSidecarStoreLocked) || reads != sidecar.SidecarInstanceLocked || wait != osKeyStoreWaitUnknown || state.noted() != "" {
				t.Errorf("with neither store holding the wrap the instance is %s, the store at %q, noted as %q: %v", reads, wait, state.noted(), err)
			}
			instance.Close()
		}
		state.requireSameDevice(t, "with no note", false, want)
		if state.noted() != string(want) {
			t.Errorf("the store found, %s, is noted as %q", want, state.noted())
		}
	}
}

// A choice that wraps nothing yet binds nobody: a first start on a desktop whose keyring stays locked creates nothing, and
// the next, with no desktop, makes its key file.
func TestAnUnusedChoiceIsMadeAgain(t *testing.T) {
	state := newTestLinuxState(t)
	state.bus.locked = true
	instance, kind, err := state.start(t, false)
	if _, status := state.store.GetSecret("synthetic-item"); !errors.Is(err, sidecar.ErrSidecarStoreLocked) || kind != osKeyStoreSecretService || status != sidecar.SidecarKeyStoreLocked || state.noted() != "" {
		t.Fatalf("a desktop with a locked keyring has %s, which answers %v, noted as %q: %v", kind, status, state.noted(), err)
	}
	instance.Close()
	state.bus.locked = false
	instance, kind, err = state.start(t, true)
	if err != nil || kind != osKeyStoreKeyFile {
		t.Fatalf("the next start has %s: %v", kind, err)
	}
	instance.Close()
	instance, kind, err = state.start(t, false)
	if err != nil || kind != osKeyStoreKeyFile {
		t.Errorf("a start after the key file was made has %s: %v", kind, err)
	}
	instance.Close()
}

// A host reached over ssh whose user bus offers a Secret Service with nowhere to keep an item: the first start takes the
// key file, on which the device enrolls and stays, rather than a store that would take the choice and never the wrap. A
// Secret Service that holds the wrap already is not left for that, and a desktop that can show its dialog waits for the
// person, who makes the first keyring by it (owner decision 1134).
func TestAServiceThatKeepsNothingIsNotChosen(t *testing.T) {
	state := newTestLinuxState(t)
	state.bus.bare = true
	instance, kind, err := state.start(t, false)
	if reads, _ := instance.State(); err != nil || reads != sidecar.SidecarInstanceOpen || kind != osKeyStoreKeyFile {
		t.Fatalf("the first start is %s on %s: %v", reads, kind, err)
	}
	instance.Close()
	if len(state.bus.items) != 0 {
		t.Errorf("the Secret Service holds %d items", len(state.bus.items))
	}
	state.bus.bare = false
	if instance, kind, err := state.start(t, false); err != nil || kind != osKeyStoreKeyFile {
		t.Errorf("once the service keeps items a start has %s: %v", kind, err)
	} else {
		instance.Close()
	}

	wrapped := enrolledTestLinuxState(t, false)
	wrapped.bus.bare = true
	wrapped.requireSameDevice(t, "on the service that holds the wrap", false, osKeyStoreSecretService)

	desktop := newTestLinuxState(t)
	desktop.bus.bare, desktop.showsDialogs = true, true
	instance, kind, err = desktop.start(t, false)
	if _, wait := desktop.store.standing(); !errors.Is(err, sidecar.ErrSidecarStoreLocked) || kind != osKeyStoreSecretService || wait != osKeyStoreWaitClosed || desktop.noted() != "" {
		t.Errorf("a desktop with no keyring yet has %s at %q, noted as %q: %v", kind, wait, desktop.noted(), err)
	}
	instance.Close()
}

// A note that does not read, damaged or open to other users, is no licence to guess: while the store with the wrap is away
// nothing opens, is created or is deleted. What it said counts again once it reads, and with the store back the one that
// has the wrap is noted anew.
func TestAnUnreadableKeyStoreChoiceRefuses(t *testing.T) {
	for _, damage := range []func(path string) error{
		func(path string) error { return os.WriteFile(path, []byte("synthetic"), 0o600) },
		func(path string) error { return os.Chmod(path, 0o644) },
	} {
		state := enrolledTestLinuxState(t, false)
		note := filepath.Join(state.directory, urKeyStoreDirectoryName, osKeyStoreNoteFile)
		if err := damage(note); err != nil {
			t.Fatal(err)
		}
		before := state.files(t)
		instance, _, err := state.start(t, true)
		reads, _ := instance.State()
		if _, wait := state.store.standing(); !errors.Is(err, sidecar.ErrSidecarStoreLocked) || reads != sidecar.SidecarInstanceLocked || wait != osKeyStoreWaitUnknown {
			t.Errorf("the instance is %s, the store at %q: %v", reads, wait, err)
		}
		instance.Close()
		if after := state.files(t); !maps.Equal(after, before) {
			t.Errorf("the state changed: %v", after)
		}
		if err := errors.Join(os.WriteFile(note, []byte(osKeyStoreSecretService), 0o600), os.Chmod(note, 0o600)); err != nil {
			t.Fatal(err)
		}
		state.requireSameDevice(t, "with its note back", false, osKeyStoreSecretService)
		if err := damage(note); err != nil {
			t.Fatal(err)
		}
		state.requireSameDevice(t, "with a damaged note and the store back", false, osKeyStoreSecretService)
		if state.noted() != string(osKeyStoreSecretService) {
			t.Errorf("noted as %q", state.noted())
		}
	}
}

// An agent's wallet key goes to the Secret Service while it answers and can keep it, and else to a key file, and says
// nothing of U: a daemon that starts later still chooses.
func TestACallerWithItsOwnItemsChoosesNothing(t *testing.T) {
	wallet := urAgentWalletItemPrefix + "synthetic"
	for _, c := range []struct {
		name       string
		away, bare bool
		inKeyFile  bool
	}{
		{name: "on a desktop"},
		{name: "with no desktop", away: true, inKeyFile: true},
		// nobody is waited for, on a desktop either
		{name: "with nowhere to keep it", bare: true, inKeyFile: true},
	} {
		state := newTestLinuxState(t)
		state.bus.away, state.bus.bare, state.showsDialogs = c.away, c.bare, true
		store := state.keyStore()
		if status := store.PutSecret(wallet, []byte("synthetic key")); status != sidecar.SidecarKeyStoreOk {
			t.Errorf("%s: %v", c.name, status)
		}
		if value, status := store.GetSecret(wallet); string(value) != "synthetic key" || status != sidecar.SidecarKeyStorePresent {
			t.Errorf("%s it reads %q, %v", c.name, value, status)
		}
		if state.noted() != "" {
			t.Errorf("%s: noted as %q", c.name, state.noted())
		}
		_, onDisk := state.files(t)[urKeyStoreDirectoryName+"/"+osKeyStoreItemFile(wallet)]
		if onDisk != c.inKeyFile || (len(state.bus.items) == 0) != c.inKeyFile {
			t.Errorf("%s: on the disk %t, %d items in the Secret Service", c.name, onDisk, len(state.bus.items))
		}
		state.bus.bare = false
		instance, kind, err := state.start(t, false)
		if err != nil || kind != osKeyStoreSecretService {
			t.Errorf("%s, then a first start on a desktop: %s, %v", c.name, kind, err)
		}
		instance.Close()
	}
}

// An agent's wallet on a host with no key store of its own is whole in wallet.json, which opens its network from another
// computer, and `ur` names that file. A desktop's keyring holds the key alone.
func TestAnAgentsWalletIsWholeInItsFileWithoutAKeyStore(t *testing.T) {
	for _, c := range []struct {
		name       string
		away, bare bool
		inFile     bool
	}{
		{name: "on a desktop"},
		{name: "with no desktop", away: true, inFile: true},
		{name: "with nowhere to keep it", bare: true, inFile: true},
	} {
		state := newTestLinuxState(t)
		state.bus.away, state.bus.bare, state.showsDialogs = c.away, c.bare, true
		files := urAgentFiles(t.TempDir())
		wallet, key, stored, err := urAgentWalletKey(files, state.keyStore())
		if err != nil || stored {
			t.Fatalf("%s: stored before %t, %v", c.name, stored, err)
		}
		if (wallet.SecretKey != "") != c.inFile || (wallet.KeyStoreItem == "") != c.inFile || (wallet.keyPlace("wallet.json") == "wallet.json") != c.inFile {
			t.Errorf("%s: in the file %t, item %q, said to be in %s", c.name, wallet.SecretKey != "", wallet.KeyStoreItem, wallet.keyPlace("wallet.json"))
		}
		if _, twice := state.files(t)[urKeyStoreDirectoryName+"/"+osKeyStoreItemFile(urAgentWalletItemPrefix+wallet.WalletAddress)]; twice {
			t.Errorf("%s: ur's own key file has the key too", c.name)
		}
		again, sameKey, stored, err := urAgentWalletKey(files, state.keyStore())
		if err != nil || !stored || !sameKey.Equal(key) || again.WalletAddress != wallet.WalletAddress {
			t.Errorf("%s: the next run goes on with another wallet: %t, %v", c.name, stored, err)
		}
	}
}

// A wallet whose key an earlier `ur` put into its own key file, with the item's name alone in wallet.json, still opens
// and is left as it is, on a desktop too.
func TestAnAgentsWalletWithItsKeyInTheKeyFileStillOpens(t *testing.T) {
	for _, away := range []bool{true, false} {
		state := newTestLinuxState(t)
		state.bus.away = true
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		address := urAgentAddress(key)
		if status := state.keyStore().PutSecret(urAgentWalletItemPrefix+address, key); status != sidecar.SidecarKeyStoreOk {
			t.Fatal(status)
		}
		files := urAgentFiles(state.directory)
		content := `{"blockchain":"solana","wallet_address":"` + address + `","key_store_item":"` + urAgentWalletItemPrefix + address + `"}`
		if err := files.write(urAgentWalletName, []byte(content)); err != nil {
			t.Fatal(err)
		}
		before := state.files(t)
		state.bus.away = away
		wallet, opened, stored, err := urAgentWalletKey(files, state.keyStore())
		if err != nil || !stored || !opened.Equal(key) || wallet.WalletAddress != address {
			t.Errorf("no desktop %t: the wallet does not open: stored %t, %v", away, stored, err)
		}
		if after := state.files(t); !maps.Equal(after, before) {
			t.Errorf("no desktop %t: the wallet's files changed", away)
		}
	}
}

// A closed keyring refuses an agent's wallet, and no file stands in for it.
func TestAClosedKeyringPutsNoAgentsWalletInAFile(t *testing.T) {
	state := newTestLinuxState(t)
	state.bus.locked = true
	files := urAgentFiles(state.directory)
	if err := files.prepare(); err != nil {
		t.Fatal(err)
	}
	before := state.files(t)
	if wallet, _, _, err := urAgentWalletKey(files, state.keyStore()); err == nil || wallet != nil {
		t.Errorf("a closed keyring took the wallet %+v, %v", wallet, err)
	}
	if after := state.files(t); !maps.Equal(after, before) {
		t.Errorf("a closed keyring left %d files, not %d", len(after), len(before))
	}
}

// A platform whose key store does not open now, as macOS's framework that does not load: a device whose U it wraps reads
// failed and keeps everything, and a host that wrapped nothing yet goes on by the pass alone.
func TestAPlatformStoreThatDoesNotOpenIsNoLoss(t *testing.T) {
	for _, openErr := range []error{errors.New("synthetic"), nil} {
		unopened := func() (sidecar.SidecarKeyStore, osKeyStoreKind, error) { return nil, osKeyStorePass, openErr }
		state := enrolledTestLinuxState(t, false)
		store, kind := daemonKeyStore(state.backend, sidecar.NewNoopLogger(), unopened)
		if store == nil || kind != osKeyStoreUnavailable {
			t.Fatalf("a wrapped U is given %v, %s", store, kind)
		}
		if _, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStoreFailed {
			t.Errorf("a read answers %v", status)
		}
		if put, removed := store.PutSecret("synthetic-item", nil), store.DeleteSecret("synthetic-item"); put != sidecar.SidecarKeyStoreFailed || removed != sidecar.SidecarKeyStoreFailed {
			t.Errorf("a write answers %v, a delete %v", put, removed)
		}
		if store, kind := daemonKeyStore(newTestLinuxState(t).backend, sidecar.NewNoopLogger(), unopened); store != nil || kind != osKeyStorePass {
			t.Errorf("a first start is given %v, %s", store, kind)
		}
	}
}
