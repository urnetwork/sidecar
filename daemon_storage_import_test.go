//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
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

// A daemon that hosts a new phone's Sidecar, whose storage.import reads a lost store's export through opening, which is
// told whether the copy began and of the call's context. done ends the caller's session.
func dispatchTestStorageImport(t *testing.T, loss *storageRestoreTestLoss, phone *storageRestoreTestPhone, clock Clock, done <-chan struct{},
	opening func(ctx context.Context, copying bool)) *daemonRpcResponse {
	t.Helper()
	daemon := newDaemonOn(t.Context(), &DaemonSettings{
		Instance: "default", StateDirectory: t.TempDir(), Local: DefaultSidecarSettings().LocalSettings, Version: "synthetic-version", Clock: clock,
	}, nopCloser{}, nil)
	var callCtx context.Context
	daemonStorageJobsOf(daemon).newFolder = func(dir string) (StorageFolder, error) {
		return &testStorageOpenFolder{StorageFolder: loss.folder, opening: func(name string) {
			opening(callCtx, phone.sidecar.StorageStatus().Restored != "")
		}}, nil
	}
	method := daemonStorageMigrateMethodsByName(daemon)[DaemonMethodStorageImport]
	handler := method.Handler
	// the Sidecar is the test's own, which this daemon finds by no network
	method.Network = false
	method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
		callCtx = ctx
		call.Sidecar = phone.sidecar
		return handler(ctx, call)
	}
	if err := daemon.RegisterMethod(method); err != nil {
		t.Fatal(err)
	}
	line := `{"jsonrpc":"2.0","id":1,"method":"storage.import","ur_confirmed":true,"params":{"dir":"/synthetic/export"}}`
	session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, Version: "synthetic-version"}, done: done}
	return daemon.dispatch([]byte(line), session, daemon.runBounded)
}

// An import whose check and whose copy each outlast the request bound many times over brings the store back; one whose
// caller goes part way stops there, and the next goes on.
func TestDaemonStorageImportRunsAsLongAsItsExport(t *testing.T) {
	loss := newStorageRestoreTestLoss(t)
	phone := newStorageRestoreTestPhone(t, loss)

	clock := newTokenTestClock()
	checkCount, copyCount := 0, 0
	response := dispatchTestStorageImport(t, loss, phone, clock, nil, func(ctx context.Context, copying bool) {
		if copying {
			copyCount += 1
		} else {
			checkCount += 1
		}
		clock.Advance(2 * DefaultSidecarSettings().LocalSettings.RequestTimeout)
	})
	if response.Error != nil {
		t.Fatalf("after %d files checked and %d copied: %+v", checkCount, copyCount, response.Error)
	}
	reply := &DaemonStorageImportReply{}
	if err := json.Unmarshal(response.Result, reply); err != nil || reply.Refusal != nil || reply.Restored != StorageRestoredWords {
		t.Fatalf("the import answered %s, %v", response.Result, err)
	}
	if checkCount == 0 || copyCount == 0 {
		t.Fatalf("%d files opened in the check and %d in the copy", checkCount, copyCount)
	}
	phone.expectRestored("imported", StorageRestoredWords)
	if err := phone.sidecar.StorageRestoreGiveUp(t.Context(), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	left := false
	response = dispatchTestStorageImport(t, loss, phone, newTokenTestClock(), done, func(ctx context.Context, copying bool) {
		if copying && !left {
			left = true
			close(done)
			<-ctx.Done()
		}
	})
	if !left || response.Error == nil {
		t.Fatalf("an import whose caller left while it copied: %t, %+v", left, response)
	}
	phone.expectRestored("its caller gone", StorageRestoredUnfinished)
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

// A disk that tells of each store it opens.
type testStorageOpenRoot struct {
	StorageFs
	opening func()
}

// See StorageFs.
func (self *testStorageOpenRoot) OpenStorageRoot(directory string) (StorageRoot, error) {
	self.opening()
	return self.StorageFs.OpenStorageRoot(directory)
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
