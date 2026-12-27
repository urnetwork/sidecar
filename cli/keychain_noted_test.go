// The noted key store (keychain_noted.go) under a real SidecarInstance: what a start reads with the store that holds the
// key, without it and with the other one.

package cli

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar"
)

// One computer: its state directory, its key store's files and its desktop's keyring.
type notedKeyStoreWorld struct {
	t       *testing.T
	backend sidecar.SidecarStoreBackend
	files   *fakeKeyStoreFiles
	keyring *notedTestKeyring
	// The last start's store.
	store *notedKeyStore
}

// A keyring in memory with what a test puts in its way.
type notedTestKeyring struct {
	*memorySecretService
	// what connecting answers
	err            error
	isClosed       bool
	getErr         error
	connectedCount int
	closedCount    int
	// The dialog's answer, which it waits for: true opens the keyring.
	answers chan bool
	// The dialogs shown, and those that were told to go.
	shownCount, dismissedCount atomic.Int32
	// Whether the last dialog could make a keyring.
	mayMake bool
}

// See secretServiceConnection.
func (self *notedTestKeyring) open(ctx context.Context, mayMake bool) error {
	self.shownCount.Add(1)
	self.mayMake = mayMake
	select {
	case self.isClosed = <-self.answers:
		self.isClosed = !self.isClosed
	case <-ctx.Done():
		self.dismissedCount.Add(1)
		return ctx.Err()
	}
	if self.isClosed {
		return errors.New("the synthetic dialog was closed")
	}
	return nil
}

func (self *notedTestKeyring) get(name string) ([]byte, bool, bool, error) {
	if self.getErr != nil || self.isClosed {
		return nil, false, false, self.getErr
	}
	return self.memorySecretService.get(name)
}

func (self *notedTestKeyring) closed() (bool, error) {
	return self.isClosed, nil
}

func (self *notedTestKeyring) bare() (bool, error) {
	return false, nil
}

func (self *notedTestKeyring) close() {
	self.closedCount += 1
}

func newNotedKeyStoreWorld(t *testing.T) *notedKeyStoreWorld {
	return &notedKeyStoreWorld{
		t:       t,
		backend: sidecar.NewSidecarMemoryBackend(),
		files:   &fakeKeyStoreFiles{files: map[string][]byte{}},
		keyring: &notedTestKeyring{memorySecretService: newMemorySecretService(), answers: make(chan bool)},
	}
}

// Starts ur on this computer and unlocks it with pass, nil for the key store alone.
func (self *notedKeyStoreWorld) start(pass []byte) (*sidecar.SidecarInstance, error) {
	self.t.Helper()
	self.store = newNotedKeyStore(nil, self.files, 10*time.Second, func(ctx context.Context) (secretServiceConnection, error) {
		if self.keyring.err != nil {
			return nil, self.keyring.err
		}
		self.keyring.connectedCount += 1
		return self.keyring, nil
	})
	settings := sidecar.DefaultSidecarSettings()
	settings.Log = sidecar.NewNoopLogger()
	settings.KeychainSettings.AutoLockTimeout = 0
	instance, err := sidecar.NewSidecarInstance(context.Background(), &sidecar.SidecarInstanceArgs{Backend: self.backend, KeyStore: self.store, Settings: settings})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(func() { instance.Close() })
	return instance, instance.Unlock(pass)
}

// A first start, after which an identity's keychain is on the disk.
func (self *notedKeyStoreWorld) enroll(pass []byte) {
	self.t.Helper()
	instance, err := self.start(nil)
	if err != nil {
		self.t.Fatal(err)
	}
	if pass != nil {
		if err := instance.ChangePass(nil, pass); err != nil {
			self.t.Fatal(err)
		}
	}
	instance.Close()
	file, _, err := self.backend.OpenAppend("net/" + sidecar.Id{1}.String() + "/keychain.wrap")
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := file.Write([]byte("synthetic")); err != nil {
		self.t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		self.t.Fatal(err)
	}
}

// Everything that holds a key or names one.
func (self *notedKeyStoreWorld) snapshot() map[string]string {
	self.t.Helper()
	snapshot := map[string]string{}
	for name, content := range self.files.files {
		snapshot["file/"+name] = string(content)
	}
	for name, content := range self.keyring.items {
		snapshot["keyring/"+name] = string(content)
	}
	entries, err := self.backend.List("unlock")
	if err != nil {
		self.t.Fatal(err)
	}
	for _, entry := range entries {
		file, err := self.backend.Open(entry.Name)
		if err != nil {
			self.t.Fatal(err)
		}
		content, err := io.ReadAll(file)
		file.Close()
		if err != nil {
			self.t.Fatal(err)
		}
		snapshot["state/"+entry.Name] = string(content)
	}
	return snapshot
}

func (self *notedKeyStoreWorld) requireStart(name string, want error, wantState sidecar.SidecarInstanceState, kind osKeyStoreKind, wait osKeyStoreWait) {
	self.t.Helper()
	instance, err := self.start(nil)
	state, _ := instance.State()
	if !errors.Is(err, want) || state != wantState {
		self.t.Errorf("%s: %s %v", name, state, err)
	}
	if gotKind, gotWait := self.store.standing(); gotKind != kind || gotWait != wait {
		self.t.Errorf("%s: it stands at %q %q", name, gotKind, gotWait)
	}
	instance.Close()
	if self.keyring.connectedCount != self.keyring.closedCount {
		self.t.Errorf("%s: %d connections, %d closed", name, self.keyring.connectedCount, self.keyring.closedCount)
	}
}

// A desktop's key is in the keyring and noted. Every start that doesn't get to it is Locked, names it and writes nothing;
// the next one from the desktop opens, with no act of the person's.
func TestAStartWithoutTheKeyringIsLockedNotLost(t *testing.T) {
	world := newNotedKeyStoreWorld(t)
	world.enroll(nil)
	if string(world.files.files[osKeyStoreNoteFile]) != string(osKeyStoreSecretService) || len(world.files.files) != 1 {
		t.Fatalf("noted %q in %d files", world.files.files[osKeyStoreNoteFile], len(world.files.files))
	}
	before := world.snapshot()
	for _, c := range []struct {
		name  string
		wait  osKeyStoreWait
		start func()
	}{
		{name: "no bus", wait: osKeyStoreWaitUnreached, start: func() { world.keyring.err = errNoSecretService }},
		{name: "a bus that fails", wait: osKeyStoreWaitFailed, start: func() { world.keyring.err = context.DeadlineExceeded }},
		{name: "a keyring that fails", wait: osKeyStoreWaitFailed, start: func() { world.keyring.getErr = errors.New("synthetic") }},
		// it names nothing it holds
		{name: "a closed keyring", wait: osKeyStoreWaitClosed, start: func() { world.keyring.isClosed = true }},
	} {
		c.start()
		world.requireStart(c.name, sidecar.ErrSidecarStoreLocked, sidecar.SidecarInstanceLocked, osKeyStoreSecretService, c.wait)
		if after := world.snapshot(); !reflect.DeepEqual(before, after) {
			t.Errorf("%s: something was written", c.name)
		}
		world.keyring.err, world.keyring.getErr, world.keyring.isClosed = nil, nil, false
		world.requireStart(c.name+", then the desktop", nil, sidecar.SidecarInstanceOpen, osKeyStoreSecretService, "")
	}
}

// The pass opens a start without the keyring and moves nothing into the key file, so the desktop's next start still has
// its key.
func TestAPassWithoutTheKeyringMovesNoKey(t *testing.T) {
	world := newNotedKeyStoreWorld(t)
	pass := []byte("synthetic pass")
	world.enroll(pass)
	before := world.snapshot()
	world.keyring.err = errNoSecretService
	instance, err := world.start(nil)
	if !errors.Is(err, sidecar.ErrSidecarStoreLocked) || !instance.PassOpens() {
		t.Fatalf("without the pass: %v, offered %t", err, instance.PassOpens())
	}
	if err := instance.Unlock(pass); err != nil {
		t.Fatalf("by the pass: %v", err)
	}
	instance.Close()
	if after := world.snapshot(); !reflect.DeepEqual(before, after) {
		t.Error("the pass wrote a key")
	}
	world.keyring.err = nil
	world.requireStart("the desktop", nil, sidecar.SidecarInstanceOpen, osKeyStoreSecretService, "")
}

// A server's key file goes on being the store once the computer has a keyring, open, closed or none.
func TestAKeyFileStaysTheStoreBesideAKeyring(t *testing.T) {
	world := newNotedKeyStoreWorld(t)
	world.keyring.err = errNoSecretService
	world.enroll(nil)
	if string(world.files.files[osKeyStoreNoteFile]) != string(osKeyStoreKeyFile) {
		t.Fatalf("noted %q", world.files.files[osKeyStoreNoteFile])
	}
	before := world.snapshot()
	world.requireStart("no keyring", nil, sidecar.SidecarInstanceOpen, osKeyStoreKeyFile, "")
	world.keyring.err = nil
	world.requireStart("a keyring", nil, sidecar.SidecarInstanceOpen, osKeyStoreKeyFile, "")
	world.keyring.isClosed = true
	world.requireStart("a closed keyring", nil, sidecar.SidecarInstanceOpen, osKeyStoreKeyFile, "")
	if after := world.snapshot(); !reflect.DeepEqual(before, after) {
		t.Error("something was written")
	}
	// a file or folder open to others is refused, and the key is where it was
	world.files.err = errOsKeyStoreLooseMode
	world.requireStart("a loose mode", sidecar.ErrSidecarStoreLocked, sidecar.SidecarInstanceLocked, osKeyStoreKeyFile, osKeyStoreWaitFailed)
}

// Without a note, or with one that doesn't read, the store that has the key is found and noted. With the key in neither
// nothing is lost and nothing is made.
func TestAMissingOrDamagedNoteIsPutRight(t *testing.T) {
	for _, note := range []string{"", "secret_servic", "key_file\n", "pass"} {
		for _, kind := range []osKeyStoreKind{osKeyStoreSecretService, osKeyStoreKeyFile} {
			world := newNotedKeyStoreWorld(t)
			if kind == osKeyStoreKeyFile {
				world.keyring.err = errNoSecretService
			}
			world.enroll(nil)
			world.keyring.err = nil
			setNote := func() {
				delete(world.files.files, osKeyStoreNoteFile)
				if note != "" {
					world.files.files[osKeyStoreNoteFile] = []byte(note)
				}
			}
			setNote()
			world.requireStart(string(kind)+" after "+note, nil, sidecar.SidecarInstanceOpen, kind, "")
			if string(world.files.files[osKeyStoreNoteFile]) != string(kind) {
				t.Errorf("%s after %q: noted %q", kind, note, world.files.files[osKeyStoreNoteFile])
			}
			// the key's own store is out of reach, so the other one has nothing
			setNote()
			if kind == osKeyStoreKeyFile {
				delete(world.files.files, keyFileOf(world))
			} else {
				world.keyring.err = errNoSecretService
			}
			before := world.snapshot()
			instance, err := world.start(nil)
			if state, _ := instance.State(); !errors.Is(err, sidecar.ErrSidecarStoreLocked) || state != sidecar.SidecarInstanceLocked {
				t.Errorf("%s out of reach after %q: %s %v", kind, note, state, err)
			}
			if _, wait := world.store.standing(); wait != osKeyStoreWaitUnknown {
				t.Errorf("%s out of reach after %q: it stands at %q", kind, note, wait)
			}
			if after := world.snapshot(); !reflect.DeepEqual(before, after) {
				t.Errorf("%s out of reach after %q: something was written", kind, note)
			}
		}
	}
}

// The key file's name, the one beside the note.
func keyFileOf(world *notedKeyStoreWorld) string {
	world.t.Helper()
	for name := range world.files.files {
		if name != osKeyStoreNoteFile {
			return name
		}
	}
	world.t.Fatal("no key file")
	return ""
}

// A note that names the wrong store costs nobody their key: the open store it names has none, the other has it.
func TestANoteThatDisagreesWithTheStoresIsPutRight(t *testing.T) {
	for _, kind := range []osKeyStoreKind{osKeyStoreSecretService, osKeyStoreKeyFile} {
		world := newNotedKeyStoreWorld(t)
		other := osKeyStoreKeyFile
		if kind == osKeyStoreKeyFile {
			world.keyring.err = errNoSecretService
			other = osKeyStoreSecretService
		}
		world.enroll(nil)
		world.keyring.err = nil
		world.files.files[osKeyStoreNoteFile] = []byte(other)
		world.requireStart("a wrong note", nil, sidecar.SidecarInstanceOpen, kind, "")
		if string(world.files.files[osKeyStoreNoteFile]) != string(kind) {
			t.Errorf("noted %q, want %q", world.files.files[osKeyStoreNoteFile], kind)
		}
	}
}

// Only the store that held the key, reached and open, says that it is gone.
func TestOnlyTheStoreThatHeldTheKeyLosesIt(t *testing.T) {
	desktop := newNotedKeyStoreWorld(t)
	desktop.enroll(nil)
	clear(desktop.keyring.items)
	desktop.requireStart("an emptied keyring", sidecar.ErrSidecarKeystoreLost, sidecar.SidecarInstanceLost, osKeyStoreSecretService, "")

	server := newNotedKeyStoreWorld(t)
	server.keyring.err = errNoSecretService
	server.enroll(nil)
	delete(server.files.files, keyFileOf(server))
	server.requireStart("a removed key file", sidecar.ErrSidecarKeystoreLost, sidecar.SidecarInstanceLost, osKeyStoreKeyFile, "")
	// a keyring that came later may have it, and can't say while it is closed
	server.keyring.err, server.keyring.isClosed = nil, true
	server.requireStart("beside a closed keyring", sidecar.ErrSidecarStoreLocked, sidecar.SidecarInstanceLocked, osKeyStoreSecretService, osKeyStoreWaitClosed)
}

// Each thing in the way has its sentence, which names the store and what to do, and the pass only where one is set.
func TestTheKeyStoresWaitSaysWhatToDo(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range []struct {
		kind osKeyStoreKind
		wait osKeyStoreWait
		want string
	}{
		{kind: osKeyStoreSecretService, wait: osKeyStoreWaitUnreached, want: "keyring"},
		{kind: osKeyStoreSecretService, wait: osKeyStoreWaitClosed, want: "keyring"},
		{kind: osKeyStoreSecretService, wait: osKeyStoreWaitFailed, want: "keyring"},
		{kind: osKeyStoreKeyFile, wait: osKeyStoreWaitFailed, want: "0600"},
		{kind: osKeyStoreKeyFile, wait: osKeyStoreWaitUnknown, want: "ur unlock"},
		{kind: osKeyStoreKeychain, wait: osKeyStoreWaitClosed, want: "your keychain, which is closed"},
		{kind: osKeyStoreKeychain, wait: osKeyStoreWaitFailed, want: "your keychain, which didn't answer"},
		{kind: osKeyStoreDpapi, wait: osKeyStoreWaitFailed, want: "Windows"},
	} {
		line := osKeyStoreWaitLine(c.kind, c.wait, false)
		if !strings.Contains(line, c.want) || strings.Contains(line, "pass") || seen[line] {
			t.Errorf("%s %s: %q", c.kind, c.wait, line)
		}
		seen[line] = true
		if withPass := osKeyStoreWaitLine(c.kind, c.wait, true); withPass != line+" Your pass opens it too." {
			t.Errorf("%s %s, with a pass: %q", c.kind, c.wait, withPass)
		}
	}
	if line := osKeyStoreWaitLine(osKeyStoreKeychain, "", true); line != "" {
		t.Errorf("with nothing in the way: %q", line)
	}
}

// Only a person's press shows the keyring's dialog. Every press while it stands gets its answer, and the next dialog
// needs another press.
func TestThePersonOpensTheKeyringInItsOwnDialog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newNotedKeyStoreWorld(t)
		world.enroll(nil)
		world.keyring.isClosed = true
		instance, err := world.start(nil)
		if !errors.Is(err, sidecar.ErrSidecarStoreLocked) {
			t.Fatalf("a closed keyring: %v", err)
		}
		// reads never ask
		instance.Unlock(nil)
		if world.keyring.shownCount.Load() != 0 {
			t.Fatal("a dialog nobody pressed for")
		}

		press := func() chan bool {
			opened := make(chan bool, 1)
			go func() { opened <- world.store.openByPerson(t.Context()) }()
			synctest.Wait()
			return opened
		}
		first, second := press(), press()
		if world.keyring.mayMake {
			t.Error("the noted key's keyring may be made anew")
		}
		if world.keyring.shownCount.Load() != 1 {
			t.Fatalf("%d dialogs for two presses", world.keyring.shownCount.Load())
		}
		world.keyring.answers <- false
		if <-first || <-second {
			t.Error("a closed dialog opened the keyring")
		}
		synctest.Wait()
		if world.keyring.shownCount.Load() != 1 {
			t.Error("a second dialog by itself")
		}
		if err := instance.Unlock(nil); !errors.Is(err, sidecar.ErrSidecarStoreLocked) {
			t.Errorf("after a closed dialog: %v", err)
		}

		third := press()
		world.keyring.answers <- true
		if !<-third || world.keyring.shownCount.Load() != 2 {
			t.Errorf("the next press, %d dialogs", world.keyring.shownCount.Load())
		}
		if err := instance.Unlock(nil); err != nil {
			t.Error(err)
		}
		// an open keyring has nothing to ask
		if world.store.openByPerson(t.Context()) || world.keyring.shownCount.Load() != 2 {
			t.Error("a dialog for an open keyring")
		}
		instance.Close()
	})
}

// The dialog goes with the last one who waits for it, and by itself after two minutes.
func TestTheKeyringsDialogEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newNotedKeyStoreWorld(t)
		world.enroll(nil)
		world.keyring.isClosed = true
		instance, _ := world.start(nil)
		defer instance.Close()
		press := func(ctx context.Context) chan bool {
			opened := make(chan bool, 1)
			go func() { opened <- world.store.openByPerson(ctx) }()
			synctest.Wait()
			return opened
		}
		firstCtx, leaveFirst := context.WithCancel(t.Context())
		secondCtx, leaveSecond := context.WithCancel(t.Context())
		first, second := press(firstCtx), press(secondCtx)
		leaveFirst()
		if <-first {
			t.Error("one who left was told that the keyring is open")
		}
		synctest.Wait()
		if world.keyring.dismissedCount.Load() != 0 {
			t.Error("the dialog went while one still waited")
		}
		leaveSecond()
		<-second
		synctest.Wait()
		if world.keyring.dismissedCount.Load() != 1 {
			t.Error("the dialog stayed with nobody waiting")
		}

		startTime := time.Now()
		if <-press(t.Context()) || time.Since(startTime) != osKeyStoreDialogTimeout {
			t.Errorf("ended after %s", time.Since(startTime))
		}
		synctest.Wait()
		if world.keyring.shownCount.Load() != 2 || world.keyring.dismissedCount.Load() != 2 {
			t.Errorf("%d shown, %d told to go", world.keyring.shownCount.Load(), world.keyring.dismissedCount.Load())
		}
	})
}

// A first start on a desktop with no keyring yet waits for a press, which may make one, and the key goes into it.
func TestAFirstStartMakesTheKeyringByAPress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newNotedKeyStoreWorld(t)
		world.keyring.isClosed = true
		instance, err := world.start(nil)
		defer instance.Close()
		if !errors.Is(err, sidecar.ErrSidecarStoreLocked) || world.files.files[osKeyStoreNoteFile] != nil || world.keyring.shownCount.Load() != 0 {
			t.Fatalf("before a press: %v, note %q", err, world.files.files[osKeyStoreNoteFile])
		}
		opened := make(chan bool, 1)
		go func() { opened <- world.store.openByPerson(t.Context()) }()
		world.keyring.answers <- true
		if !<-opened || !world.keyring.mayMake {
			t.Errorf("may make one: %t", world.keyring.mayMake)
		}
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		if note := string(world.files.files[osKeyStoreNoteFile]); note != string(osKeyStoreSecretService) || len(world.keyring.items) != 1 {
			t.Errorf("note %q, %d items", note, len(world.keyring.items))
		}
	})
}
