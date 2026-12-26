//go:build js

// What a store does in a browser, whose Worker has no files: Go's fs there answers every call "not implemented on js"
// (wasm_exec.js), which node's, where this leg's tests run, does not. A run that asked for one failed in a browser
// alone, once a minute, and its store was never emptied of what it had moved.

package evsservice

import (
	"os"
	"syscall/js"
	"testing"
)

// Has fs answer as in a browser's Worker until the test ends: only writing to what is open works, which prints.
func browserHasNoFiles(t *testing.T) {
	t.Helper()
	nodeFs := js.Global().Get("fs")
	refuse := js.FuncOf(func(this js.Value, args []js.Value) any {
		err := js.Global().Get("Error").New("not implemented")
		err.Set("code", "ENOSYS")
		args[len(args)-1].Invoke(err)
		return nil
	})
	names := []string{"chmod", "chown", "fchmod", "fchown", "fstat", "fsync", "ftruncate", "lchown", "link", "lstat", "mkdir", "open", "read", "readdir",
		"readlink", "rename", "rmdir", "stat", "symlink", "truncate", "unlink", "utimes"}
	stood := map[string]js.Value{}
	for _, name := range names {
		stood[name] = nodeFs.Get(name)
		nodeFs.Set(name, refuse)
	}
	t.Cleanup(func() {
		for name, call := range stood {
			nodeFs.Set(name, call)
		}
		refuse.Release()
	})
	if file, err := os.CreateTemp("", "browser-"); err == nil {
		file.Close()
		os.Remove(file.Name())
		t.Fatal("this test's browser has files")
	}
}

// A store's batches move to their parcel and are freed. A run cut off after its records were read and before their
// parcel is written frees nothing, and the next one moves them.
func TestAStoreInABrowserFreesWhatItMoved(t *testing.T) {
	fixture := newEvacuateFixture(t, func(settings *EvacuatorSettings) { settings.SpoolDirectory = "" })
	place, recordBytes := fixture.commit("a")
	nextPlace, nextBytes := fixture.commit("b")
	batches := fixture.keys("meta-1", batchKeyPrefix)
	fixture.age()
	browserHasNoFiles(t)

	fixture.stopAt = BarrierEvacuateContainerPutBefore
	if _, err := fixture.run(); err == nil {
		t.Fatal("the cut run ended without an error")
	}
	if left := fixture.keys("meta-1", batchKeyPrefix); len(batches) == 0 || len(left) != len(batches) {
		t.Fatalf("the cut run left %d batches of %d", len(left), len(batches))
	}
	fixture.requireRecord(place, recordBytes)
	fixture.requireRecord(nextPlace, nextBytes)

	result := fixture.mustRun()
	if left := fixture.keys("meta-1", batchKeyPrefix); len(left) != 0 || result.KeptCount != 2 || result.MinuteWaitingCount != 0 {
		t.Fatalf("batches left %v after %+v", left, result)
	}
	fixture.requireRecord(place, recordBytes)
	fixture.requireRecord(nextPlace, nextBytes)
}

// After somebody was removed the store takes the map of the new paths, copies what it holds to them and drops the old
// ones.
func TestAStoreInABrowserCopiesToTheNewPaths(t *testing.T) {
	fixture := newPushFixture(t, nil)
	browserHasNoFiles(t)
	fixture.committedEpochTwo()
	fixture.awaitStepEights()
	before := fixture.entryAt(1, "a")
	result, err := RunPathEpochCopy(fixture.ctx, fixture.host.ServiceHost(), nil, fixture.copyArgs(2))
	if err != nil {
		t.Fatal(err)
	}
	if before.Absent() || result.MovedCount != 2 || result.DeletedCount != 2 || result.MovesLeft != 0 || !result.SourcesDropped {
		t.Fatalf("the copy: %+v", result)
	}
	if fixture.entryAt(2, "epoch 2", "a").Absent() || fixture.entryAt(2, "epoch 2", "late").Absent() || len(fixture.epochKeys(1)) != 0 {
		t.Fatalf("the old paths hold %q", fixture.epochKeys(1))
	}
}
