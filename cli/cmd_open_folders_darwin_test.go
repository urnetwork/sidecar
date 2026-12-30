//go:build darwin && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The release and fallback CLIs must both receive file-level changes.
// The test exercises the native stream on one temporary folder only.
package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A second watch confirms the missed change reached FSEvents before
// restart. The original watch must recover it from its stored cursor.
func TestUrFileFolderNativeReplay(t *testing.T) {
	if urFileFolderNative == nil {
		t.Fatal("no file event source on macOS")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := sidecartest.NewFakeStore()
	settings := sidecar.DefaultFileFindSettings()
	start := func(key, want string) (func(), func() func(), func()) {
		t.Helper()
		arrived := make(chan struct{}, 1)
		stop, checkpoint, err := urFileFolderNative(store.Root(), key, root, settings, func(name string) {
			if name == want {
				select {
				case arrived <- struct{}{}:
				default:
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		return stop, checkpoint, func() {
			t.Helper()
			select {
			case <-arrived:
			case <-time.After(sidecartest.Scaled(time.Minute)):
				t.Fatalf("missing file-level event for %s", want)
			}
		}
	}
	stop, checkpoint, live := start("watch", "live")
	if err := os.WriteFile(filepath.Join(root, "live"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	live()
	stop()
	checkpoint()()
	data, ok := store.Contents("watch-cursor")
	// as fileevents.Cursor is saved. The type itself stays out of reach: at a release sidecar's path ends in /vN and cli's
	// doesn't, so cli may not import what is internal there.
	var cursor struct {
		Volume [16]byte
		Event  uint64
	}
	if !ok || json.Unmarshal(data, &cursor) != nil || cursor.Volume == ([16]byte{}) || cursor.Event == 0 {
		t.Fatal("no saved volume and event")
	}
	closeObserver, _, observed := start("observer", "missed")
	if err := os.WriteFile(filepath.Join(root, "missed"), []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	observed()
	closeObserver()
	_, _, replay := start("watch", "missed")
	replay()
}
