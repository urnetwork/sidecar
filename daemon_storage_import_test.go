//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// What an import holds up while it runs, and what the daemon does with one.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

// An export's folder that tells the test of each file before it opens.
type testStorageOpenFolder struct {
	StorageFolder
	opening func(name string)
}

// See StorageFolder.
func (self *testStorageOpenFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	self.opening(name)
	return self.StorageFolder.OpenFile(name)
}

// storage.import, confirmed and with params, from a daemon that hosts a new phone's Sidecar.
func dispatchTestStorageImport(t *testing.T, phone *storageRestoreTestPhone, params string) *daemonRpcResponse {
	t.Helper()
	daemon := newDaemonOn(t.Context(), &DaemonSettings{
		Instance: "default", StateDirectory: t.TempDir(), Local: DefaultSidecarSettings().LocalSettings,
		Ingest: cheapKeychainSettings().Ingest, Version: "synthetic-version", Clock: newTokenTestClock(),
	}, nopCloser{}, nil)
	method := daemonStorageMigrateMethodsByName(daemon)[DaemonMethodStorageImport]
	handler := method.Handler
	// the Sidecar is the test's own, which this daemon finds by no network
	method.Network = false
	method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
		call.Sidecar = phone.sidecar
		return handler(ctx, call)
	}
	if err := daemon.RegisterMethod(method); err != nil {
		t.Fatal(err)
	}
	line := `{"jsonrpc":"2.0","id":1,"method":"storage.import","ur_confirmed":true,"params":` + params + `}`
	session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, Version: "synthetic-version", PeerPid: int64(os.Getpid())}}
	return daemon.dispatch([]byte(line), session, daemon.runBounded)
}

// The daemon takes no export into use beside the storage of this device, where nobody would ask about the device that has the
// newer storage by now. storage.import only gives up what an import brought back.
func TestTheDaemonOnlyGivesAnImportUp(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	phone := newStorageRestoreTestPhone(t, loss)
	if response := dispatchTestStorageImport(t, phone, `{"dir":"/synthetic/export"}`); response.Error == nil {
		t.Fatalf("a folder: %+v", response)
	}
	phone.expectRestored("a folder was named", "")
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("imported", StorageRestoredWords)
	response := dispatchTestStorageImport(t, phone, `{"give_up":true}`)
	if response.Error != nil {
		t.Fatalf("the giving up: %+v", response.Error)
	}
	reply := &DaemonStorageImportReply{}
	if err := json.Unmarshal(response.Result, reply); err != nil || reply.Refusal != nil {
		t.Fatalf("the giving up answered %s, %v", response.Result, err)
	}
	phone.expectRestored("given up", "")
}

// The copy holds nothing else of the device up for as long as it runs: a look at which store opens goes on beside it,
// and the giving up of the store and the device's lock end it, the next import going on.
func TestAnImportsCopyHoldsNothingUp(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	phone := newStorageRestoreTestPhone(t, loss)
	// imports with during run once in the copy
	importing := func(during func()) error {
		ran := false
		err := phone.importExport(t.Context(), &testStorageOpenFolder{StorageFolder: loss.folder, opening: func(name string) {
			if !ran && phone.sidecar.StorageStatus().Restored != "" {
				ran = true
				during()
			}
		}})
		if !ran {
			t.Fatalf("the import copied nothing: %v", err)
		}
		return err
	}
	// runs act beside the copy until it ends the copy
	ending := func(act func()) func() {
		return func() {
			component := phone.component
			stopped := make(chan struct{})
			func() {
				component.stateLock.Lock()
				defer component.stateLock.Unlock()
				for copying := range component.restored.copies {
					stop := copying.stop
					copying.stop = func() {
						stop()
						close(stopped)
					}
				}
			}()
			go act()
			<-stopped
		}
	}

	if err := importing(func() { phone.component.reconcile() }); err != nil {
		t.Fatalf("an import with a look beside it: %v", err)
	}
	phone.expectRestored("a look beside the copy", StorageRestoredWords)
	if service, _ := phone.component.restoredService(); service == nil {
		t.Fatal("the restored store did not open once its copy was whole")
	}
	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}

	gaveUp := make(chan error, 1)
	if err := importing(ending(func() { gaveUp <- phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed) })); !errors.Is(err, ErrStorageRestoreStopped) {
		t.Fatalf("an import given up while it copied: %v", err)
	}
	if err := <-gaveUp; err != nil {
		t.Fatalf("giving up an import that copies: %v", err)
	}
	phone.expectRestored("given up", "")

	locked := make(chan struct{})
	if err := importing(ending(func() {
		defer close(locked)
		phone.component.Locked()
	})); !errors.Is(err, ErrStorageRestoreStopped) {
		t.Fatalf("an import on a device that locks: %v", err)
	}
	<-locked
	phone.reopen()
	phone.expectRestored("opened again", StorageRestoredUnfinished)
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	phone.expectRestored("the next import", StorageRestoredWords)
}

// The import counts as under way before it opens the store it copies into, so a look at which store opens that comes just
// then waits for no copy either.
func TestAnImportIsUnderWayBeforeItOpensItsStore(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	phone := newStorageRestoreTestPhone(t, loss)
	ran := false
	phone.component.fs = &testStorageOpenRoot{StorageFs: phone.disk, opening: func() {
		if ran || phone.sidecar.StorageStatus().Restored != StorageRestoredUnfinished {
			return
		}
		ran = true
		looked := make(chan struct{})
		go func() {
			defer close(looked)
			phone.component.syncRestored()
		}()
		ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
		defer cancel()
		select {
		case <-looked:
		case <-ctx.Done():
			t.Error("a look at which store opens waits for the whole copy")
		}
	}}
	if err := phone.importExport(t.Context(), loss.folder); err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("the import opened no store")
	}
	phone.expectRestored("a look as the import opened its store", StorageRestoredWords)
	if service, _ := phone.component.restoredService(); service == nil {
		t.Fatal("the restored store did not open once its copy was whole")
	}
}
