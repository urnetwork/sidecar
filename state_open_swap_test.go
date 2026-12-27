package sidecar

// The store on a medium that neither replaces nor removes a file somebody has open. Windows is one: Go opens a file
// there without FILE_SHARE_DELETE, so a rename over it and its removal are refused. Every other system lets both pass,
// so this medium refuses them everywhere.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
)

// Memory whose files stand while they are open. Safe for concurrent use.
type openSwapBackend struct {
	SidecarStoreBackend
	stateLock      sync.Mutex
	pathOpenCounts map[string]int
}

// What the medium answers for a file that is open.
var errOpenSwap = errors.New("the file is open")

func newOpenSwapBackend() *openSwapBackend {
	return &openSwapBackend{SidecarStoreBackend: NewSidecarMemoryBackend(), pathOpenCounts: map[string]int{}}
}

// Counts path as open until the function it answers is called, however often that is.
func (self *openSwapBackend) opened(path string) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pathOpenCounts[path] += 1
	return sync.OnceFunc(func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.pathOpenCounts[path] -= 1
	})
}

// Refuses what cannot be done to path while it is open.
func (self *openSwapBackend) requireClosed(what string, path string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if count := self.pathOpenCounts[path]; count != 0 {
		return fmt.Errorf("%s of %s, open %d times: %w", what, path, count, errOpenSwap)
	}
	return nil
}

func (self *openSwapBackend) Open(path string) (io.ReadCloser, error) {
	in, err := self.SidecarStoreBackend.Open(path)
	if err != nil {
		return nil, err
	}
	return &openSwapReader{ReadSeekCloser: in.(io.ReadSeekCloser), closed: self.opened(path)}, nil
}

func (self *openSwapBackend) OpenAppend(path string) (SidecarStoreBackendAppendFile, bool, error) {
	file, created, err := self.SidecarStoreBackend.OpenAppend(path)
	if err != nil {
		return nil, false, err
	}
	return &openSwapAppendFile{SidecarStoreBackendAppendFile: file, closed: self.opened(path)}, created, nil
}

func (self *openSwapBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &openSwapFile{SidecarStoreBackendFile: file, backend: self}, nil
}

func (self *openSwapBackend) Remove(path string) error {
	if err := self.requireClosed("the removal", path); err != nil {
		return err
	}
	return self.SidecarStoreBackend.Remove(path)
}

// A file open for reading.
type openSwapReader struct {
	io.ReadSeekCloser
	closed func()
}

func (self *openSwapReader) Close() error {
	self.closed()
	return self.ReadSeekCloser.Close()
}

// A file open for appending.
type openSwapAppendFile struct {
	SidecarStoreBackendAppendFile
	closed func()
}

func (self *openSwapAppendFile) Close() error {
	self.closed()
	return self.SidecarStoreBackendAppendFile.Close()
}

// A file on its way in.
type openSwapFile struct {
	SidecarStoreBackendFile
	backend *openSwapBackend
}

func (self *openSwapFile) Rename(path string) error {
	if err := self.backend.requireClosed("the replacement", path); err != nil {
		return err
	}
	return self.SidecarStoreBackendFile.Rename(path)
}

// An unlocked instance with one network on such a medium.
func newOpenSwapInstance(t *testing.T) (*SidecarInstance, *openSwapBackend) {
	t.Helper()
	backend := newOpenSwapBackend()
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	return instance, backend
}

// Every write of the keychain replaces keychain.ur, and copies the generation records it does not change from the file
// it replaces. That one was open until the write returned, so Windows took no write after the first such record.
func TestAKeychainWriteClosesTheFileItReplaces(t *testing.T) {
	instance, backend := newOpenSwapInstance(t)
	secrets := instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace)
	if !indexedKeychainRecord(gkmUpkeepSecretsNamespace + "/" + keychainReadFirst) {
		t.Fatal("a generation's record is resident, so no write copies it from the file")
	}
	put := func(name string, value string) error { return secrets.Put(name, []byte(value)) }
	if err := put(keychainReadFirst, "synthetic a1"); err != nil {
		t.Fatal(err)
	}
	if err := put(keychainReadSecond, "synthetic b1"); err != nil {
		t.Fatalf("a write beside one generation's record: %v", err)
	}
	if err := put(keychainReadFirst, "synthetic a2"); err != nil {
		t.Fatalf("a second write of a record: %v", err)
	}
	if err := put("agent-c/gen/00000000000000000001", "synthetic c1"); err != nil {
		t.Fatalf("a write beside two: %v", err)
	}
	if err := secrets.Delete("agent-c/gen/00000000000000000001"); err != nil {
		t.Fatalf("a removal: %v", err)
	}
	for name, want := range map[string]string{keychainReadFirst: "synthetic a2", keychainReadSecond: "synthetic b1"} {
		if value, err := secrets.Get(name); err != nil || string(value) != want {
			t.Errorf("%s reads %q, %v, not %q", name, value, err, want)
		}
	}

	// the medium does refuse a file that somebody holds
	held, err := backend.Open(networkFilePath(testNetworkId, keychainRecordsName))
	if err != nil {
		t.Fatal(err)
	}
	if err := put(keychainReadFirst, "synthetic a3"); !errors.Is(err, errOpenSwap) {
		t.Errorf("a write over a file held open: %v", err)
	}
	held.Close()
	if err := put(keychainReadFirst, "synthetic a3"); err != nil {
		t.Errorf("a write once it was closed: %v", err)
	}
}

// A rotation seals every file again under the new root, each time over the file it reads. That one was open at the swap,
// once for its bytes and once for the look that nobody else replaced it, and a log a third time by whoever told it from a
// sealed file, so no rotation ended on Windows.
func TestARotationClosesTheFilesItReplaces(t *testing.T) {
	instance, backend := newOpenSwapInstance(t)
	secrets := instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace)
	if err := secrets.Put(keychainReadFirst, []byte("synthetic a1")); err != nil {
		t.Fatal(err)
	}
	store := storeOf(t, instance, testNetworkId, "evs")
	content := sealTestPlaintext(2*sealChunkByteCount + 1)
	writeStoreFile(t, store, "file", content)
	opened, err := instance.keychainFor(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	wrap, err := instance.readKeychainWrap(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.flipUnlockKeyWithLock(mustUnlockWrap(t, instance), nil); err != nil {
		t.Fatal(err)
	}
	if err := instance.addRootWithLock(opened, wrap); err != nil {
		t.Fatal(err)
	}

	// each on its own, so that one refusal hides no other
	for _, path := range []string{"evs/file", keychainRecordsName} {
		if resealed, err := opened.resealFile(path); err != nil || !resealed {
			t.Errorf("%s: resealed %t, %v", path, resealed, err)
		}
	}
	if err := instance.RotateKeychain(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	requireRotationFinished(t, instance, backend, testNetworkId)
	requireStoreFile(t, store, "file", content)
	if value, err := secrets.Get(keychainReadFirst); err != nil || string(value) != "synthetic a1" {
		t.Errorf("the generation's record reads %q, %v", value, err)
	}
}

// The same of an append-only log, which a rotation moves record by record.
func TestARotationClosesTheLogItReplaces(t *testing.T) {
	backend := newOpenSwapBackend()
	instance, log := openTestLog(t, backend, "a")
	appendTestRecords(t, log, "one", "two")
	before := readBackend(t, backend, testLogPath("a"))
	if err := instance.RotateKeychain(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, readBackend(t, backend, testLogPath("a"))) {
		t.Fatal("the rotation left the log on its old root")
	}
	appendTestRecords(t, log, "three")
	requireRecords(t, readTestLog(t, log), "one", "two", "three")
}
