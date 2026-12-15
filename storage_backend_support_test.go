//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"errors"
	"io/fs"
	"slices"
	"sync"
	"testing"
)

func init() {
	registerSupportLogCanaryDriver("storage", testStorageBackendSupportLogCanary)
}

// A clean open and a reopen with usable notes are quiet. Each full scan and open failure is recorded, while two
// directory sync failures poison a held backend only once. The bundle names the events without fields.
func TestStorageBackendSupportLog(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	testStorageBackendSupportLogCanary(t, log)
	document := testSupportLogBundle(t, log, nil).Document
	var events []string
	for _, event := range document.Events {
		if event.Component == "storage" {
			events = append(events, event.Code+" "+event.Severity)
			if len(event.Fields) != 0 {
				t.Errorf("%s has fields %v", event.Code, event.Fields)
			}
		}
	}
	want := []string{
		"open_failed failed",
		"full_recovery_scan info", "open_failed failed",
		"full_recovery_scan info",
		"directory_sync_failed failed",
	}
	if !slices.Equal(events, want) {
		t.Errorf("storage events %q, want %q", events, want)
	}
	if refused := testSupportLogEvents(document, "support_log.field_refused"); len(refused) != 0 {
		t.Errorf("storage passed undeclared fields: %v", refused)
	}
}

// Drives actual backend opens and writes with canary directory names, keys, content and filesystem errors.
func testStorageBackendSupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	const directory = "CANARY-store-directory"
	storageFs, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultStorageBackendSettings()
	settings.SupportLog = log
	open := func(storageFs StorageFs) *StorageBackend {
		t.Helper()
		backend, err := OpenStorageBackend(storageFs, directory, nil, settings)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { backend.Close() })
		return backend
	}
	openFails := func(storageFs StorageFs, want error) {
		t.Helper()
		backend, err := OpenStorageBackend(storageFs, directory, nil, settings)
		if backend != nil {
			backend.Close()
			t.Fatal("the failed open returned a backend")
		}
		if !errors.Is(err, want) {
			t.Fatalf("open error %v, want %v", err, want)
		}
	}
	body := []byte(testSupportLogCanaryStrings[0])
	backend := open(storageFs)
	if err := backend.WriteControl(t.Context(), "migrate/CANARY-original-key", body); err != nil {
		t.Fatal(err)
	}
	openFails(storageFs, ErrStorageHeld)
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}

	// A changed slot size invalidates the layout and forces a full scan, including on retry.
	settings.IntentSlotByteCount *= 2
	syncError := &fs.PathError{Op: "sync", Path: testSupportLogCanaryStrings[2], Err: errors.New(testSupportLogCanaryStrings[8])}
	openFails(&storageSupportTestFs{
		StorageFs:     storageFs,
		syncDirectory: func(string) error { return syncError },
	}, syncError)
	if err := open(storageFs).Close(); err != nil {
		t.Fatal(err)
	}

	// Both writes reach the directory sync before either fails. They hold different keys in a directory that exists.
	keys := []string{"migrate/CANARY-first-key", "migrate/CANARY-second-key"}
	syncing := make(chan struct{}, len(keys))
	release := make(chan struct{})
	allowFailures := sync.OnceFunc(func() { close(release) })
	backend = open(&storageSupportTestFs{
		StorageFs: storageFs,
		syncDirectory: func(name string) error {
			if name == storageMigrateName {
				syncing <- struct{}{}
				<-release
				return syncError
			}
			return nil
		},
	})
	writes := make(chan error, len(keys))
	var group sync.WaitGroup
	defer func() {
		allowFailures()
		group.Wait()
	}()
	for _, key := range keys {
		group.Go(func() { writes <- backend.WriteControl(t.Context(), key, body) })
	}
	for range keys {
		select {
		case <-syncing:
		case err := <-writes:
			t.Fatalf("a write finished before syncing: %v", err)
		}
	}
	allowFailures()
	for range keys {
		if err := <-writes; !errors.Is(err, ErrStorageFailed) || !errors.Is(err, syncError) {
			t.Errorf("directory sync error %v, want %v and %v", err, ErrStorageFailed, syncError)
		}
	}
	if err := backend.Failure(); !errors.Is(err, syncError) {
		t.Errorf("backend failure %v, want %v", err, syncError)
	}
}

// A filesystem that lets the test fail a root's directory sync before delegating to the disk.
type storageSupportTestFs struct {
	StorageFs
	syncDirectory func(name string) error
}

func (self *storageSupportTestFs) OpenStorageRoot(directory string) (StorageRoot, error) {
	root, err := self.StorageFs.OpenStorageRoot(directory)
	if err != nil {
		return nil, err
	}
	return &storageSupportTestRoot{StorageRoot: root, syncDirectory: self.syncDirectory}, nil
}

type storageSupportTestRoot struct {
	StorageRoot
	syncDirectory func(name string) error
}

func (self *storageSupportTestRoot) SyncDirectory(name string) error {
	if err := self.syncDirectory(name); err != nil {
		return err
	}
	return self.StorageRoot.SyncDirectory(name)
}
