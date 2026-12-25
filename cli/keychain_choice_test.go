//go:build !windows

// The store that wraps U is chosen once (§5.9, D-CORE-15): a Linux host whose session bus comes and goes never asks its
// other store for the wrap, whose Absent would read as the loss of a device that is not lost.

package main

import (
	"errors"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A desktop's session bus with its Secret Service, which a test takes away and brings back.
type testSessionBus struct {
	*memorySecretService
	away bool
	// no collection stands there to keep an item in
	bare bool
	// the connections made
	connections int
}

// One connection, which ends as the bus goes away.
type testSessionBusConnection struct {
	*testSessionBus
}

func (self *testSessionBus) connect() (secretServiceConnection, error) {
	if self.away {
		return nil, errors.New("no session bus")
	}
	self.connections += 1
	return &testSessionBusConnection{testSessionBus: self}, nil
}

func (self *testSessionBusConnection) connected() bool { return !self.away }

func (self *testSessionBusConnection) close() {}

func (self *testSessionBusConnection) usable() error {
	if self.bare {
		return errors.New("no default collection")
	}
	return nil
}

// A Linux instance's state, opened as its daemon opens it.
type testLinuxState struct {
	directory string
	backend   sidecar.SidecarStoreBackend
	bus       *testSessionBus
}

func newTestLinuxState(t *testing.T) *testLinuxState {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "state")
	backend, err := sidecar.NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	return &testLinuxState{directory: directory, backend: backend, bus: &testSessionBus{memorySecretService: newMemorySecretService()}}
}

func (self *testLinuxState) choice() *osKeyStoreChoice {
	return &osKeyStoreChoice{
		Directory: filepath.Join(self.directory, urKeyStoreDirectoryName), KeyFileFallback: true, Backend: self.backend, Connect: self.bus.connect,
	}
}

// The instance as a daemon that starts while the bus is away, or not, has it, and what its first unlock answered.
func (self *testLinuxState) start(t *testing.T, away bool) (*sidecar.SidecarInstance, osKeyStoreKind, error) {
	t.Helper()
	self.bus.away = away
	store, kind := daemonKeyStore(self.backend, sidecar.NewNoopLogger(), self.choice().open)
	settings := sidecar.DefaultSidecarSettings()
	settings.Log = sidecar.NewNoopLogger()
	settings.KeychainSettings.AutoLockTimeout = 0
	instance, err := sidecar.NewSidecarInstance(t.Context(), &sidecar.SidecarInstanceArgs{Backend: self.backend, KeyStore: store, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	return instance, kind, instance.Unlock(nil)
}

// The files of the state and what they hold, the choice's record and the key files among them.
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
		NetworkId: sidecar.NewId(), ClientId: sidecar.NewId(), SidecarId: sidecar.NewId(), ConnectInstanceId: sidecar.NewId(),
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
// failed, never lost, takes no other store and changes nothing, and it opens as the same device, with the daemon still
// running, once the desktop is back.
func TestADaemonWithoutItsDesktopLosesNoDevice(t *testing.T) {
	state := enrolledTestLinuxState(t, false)
	if len(state.bus.items) != 1 {
		t.Fatalf("the Secret Service holds %d items", len(state.bus.items))
	}
	before := state.files(t)
	instance, kind, err := state.start(t, true)
	if reads, _ := instance.State(); !errors.Is(err, sidecar.ErrSidecarStoreFailed) || reads != sidecar.SidecarInstanceFailed || kind != osKeyStoreSecretService {
		t.Fatalf("with no session bus the instance is %s on %s: %v", reads, kind, err)
	}
	if refusal, _ := instance.StoreRefusal(); refusal != sidecar.SidecarKeyStoreFailed {
		t.Errorf("the key store's refusal reads %v", refusal)
	}
	if err := instance.ConfirmNewDevice(); err == nil {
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

// A state of a release that recorded no choice: the store that holds U's wrap is found and recorded, and while the only
// one that can hold it is away, that is no loss either.
func TestAStateWithNoRecordedKeyStoreIsFound(t *testing.T) {
	for _, away := range []bool{false, true} {
		want := osKeyStoreSecretService
		if away {
			want = osKeyStoreKeyFile
		}
		state := enrolledTestLinuxState(t, away)
		record := filepath.Join(state.directory, urKeyStoreDirectoryName, osKeyStoreChoiceName)
		recorded := func() string {
			content, _ := os.ReadFile(record)
			return string(content)
		}
		if recorded() != string(want) {
			t.Errorf("the choice of %s is recorded as %q", want, recorded())
		}
		if err := os.Remove(record); err != nil {
			t.Fatal(err)
		}
		if want == osKeyStoreSecretService {
			instance, kind, err := state.start(t, true)
			if reads, _ := instance.State(); !errors.Is(err, sidecar.ErrSidecarStoreFailed) || reads != sidecar.SidecarInstanceFailed || kind != want || recorded() != "" {
				t.Errorf("with neither store holding the wrap the instance is %s on %s, recorded as %q: %v", reads, kind, recorded(), err)
			}
			instance.Close()
		}
		state.requireSameDevice(t, "with no record", false, want)
		if recorded() != string(want) {
			t.Errorf("the store found, %s, is recorded as %q", want, recorded())
		}
	}
}

// A choice that wraps nothing yet binds nobody: a first start on a desktop whose keyring stays locked creates nothing, and
// the next, with no desktop, makes its key file.
func TestAnUnusedChoiceIsMadeAgain(t *testing.T) {
	state := newTestLinuxState(t)
	locked := &osKeyStoreChoice{Directory: state.choice().Directory, KeyFileFallback: true, Backend: state.backend, Connect: func() (secretServiceConnection, error) {
		return &testLockedSessionBusConnection{}, nil
	}}
	store, kind := daemonKeyStore(state.backend, sidecar.NewNoopLogger(), locked.open)
	if _, status := store.GetSecret("synthetic-item"); kind != osKeyStoreSecretService || status != sidecar.SidecarKeyStoreLocked {
		t.Fatalf("a desktop with a locked keyring has %s, which answers %v", kind, status)
	}
	instance, kind, err := state.start(t, true)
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
// Secret Service that holds the wrap already is not left for that.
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
}

// A Secret Service whose collection is locked.
type testLockedSessionBusConnection struct {
	fakeSecretService
}

func (self *testLockedSessionBusConnection) get(name string) ([]byte, bool, bool, error) {
	return nil, false, true, nil
}

func (self *testLockedSessionBusConnection) connected() bool { return true }

func (self *testLockedSessionBusConnection) close() {}

func (self *testLockedSessionBusConnection) usable() error { return nil }

// A record that does not read, damaged or open to other users, is no licence to guess: nothing opens, is created or is
// deleted, and what it said counts again once it reads.
func TestAnUnreadableKeyStoreChoiceRefuses(t *testing.T) {
	for _, damage := range []func(path string) error{
		func(path string) error { return os.WriteFile(path, []byte("synthetic"), 0o600) },
		func(path string) error { return os.Chmod(path, 0o644) },
	} {
		state := enrolledTestLinuxState(t, false)
		record := filepath.Join(state.directory, urKeyStoreDirectoryName, osKeyStoreChoiceName)
		if err := damage(record); err != nil {
			t.Fatal(err)
		}
		before := state.files(t)
		instance, kind, err := state.start(t, true)
		if reads, _ := instance.State(); !errors.Is(err, sidecar.ErrSidecarStoreFailed) || reads != sidecar.SidecarInstanceFailed || kind != osKeyStoreUnavailable {
			t.Errorf("the instance is %s on %s: %v", reads, kind, err)
		}
		instance.Close()
		if after := state.files(t); !maps.Equal(after, before) {
			t.Errorf("the state changed: %v", after)
		}
		if err := errors.Join(os.WriteFile(record, []byte(osKeyStoreSecretService), 0o600), os.Chmod(record, 0o600)); err != nil {
			t.Fatal(err)
		}
		state.requireSameDevice(t, "with its record back", false, osKeyStoreSecretService)
	}
}

// A caller with items of its own, a purge or the agent's wallet, is given the Secret Service while it answers and none
// otherwise, and leaves nothing on the disk.
func TestACallerWithItsOwnItemsChoosesNothing(t *testing.T) {
	bus := &testSessionBus{memorySecretService: newMemorySecretService()}
	directory := filepath.Join(t.TempDir(), "keystore")
	choice := &osKeyStoreChoice{Directory: directory, Connect: bus.connect}
	if store, kind, err := choice.open(); store == nil || kind != osKeyStoreSecretService || err != nil {
		t.Errorf("on a desktop: %v, %s, %v", store, kind, err)
	}
	bus.away = true
	if store, kind, err := choice.open(); store != nil || kind != osKeyStorePass || err != nil {
		t.Errorf("with no desktop: %v, %s, %v", store, kind, err)
	}
	if _, err := os.Lstat(directory); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the key store's directory: %v", err)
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

// A shell that names no session bus finds the user's own where systemd has one, and nothing where none stands.
func TestSessionBusAddress(t *testing.T) {
	directory := shortTestDirectory(t)
	withBus, without := filepath.Join(directory, "1"), filepath.Join(directory, "2")
	for _, made := range []string{withBus, without} {
		if err := os.Mkdir(made, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("unix", filepath.Join(withBus, "bus"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.WriteFile(filepath.Join(without, "bus"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		environment map[string]string
		runtime     string
		want        string
	}{
		{environment: map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/synthetic"}, runtime: withBus, want: "unix:path=/synthetic"},
		{runtime: withBus, want: "unix:path=" + withBus + "/bus"},
		{environment: map[string]string{"XDG_RUNTIME_DIR": withBus}, runtime: without, want: "unix:path=" + withBus + "/bus"},
		{runtime: without},
		{runtime: filepath.Join(directory, "3")},
	} {
		if address := sessionBusAddress(func(name string) string { return c.environment[name] }, c.runtime); address != c.want {
			t.Errorf("%v in %s: %q, not %q", c.environment, c.runtime, address, c.want)
		}
	}
}
