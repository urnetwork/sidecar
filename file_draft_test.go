//go:build !ios_extension && !sidecar_http

// Restart recovery, crossing devices, empty edits and the restore window.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A test vault keeps a version and one opaque encoded object.
type testFileDraftVault struct {
	Clock
	now     time.Time
	id      Id
	data    []byte
	version uint64
	filed   bool
}

// The restore deadline advances without sleeping.
func (self *testFileDraftVault) Now() time.Time { return self.now }

// A thread id is the only lookup key.
func (self *testFileDraftVault) load(ctx context.Context, id Id) ([]byte, uint64, error) {
	if id != self.id {
		return nil, 0, ErrFileDraftChanged
	}
	return slices.Clone(self.data), self.version, nil
}

// Apply a checkpoint only to its base.
func (self *testFileDraftVault) replace(ctx context.Context, id Id, version uint64, data []byte) (uint64, error) {
	if version != self.version || self.id != (Id{}) && self.id != id {
		return 0, ErrFileDraftChanged
	}
	self.id = id
	self.version++
	self.data = slices.Clone(data)
	return self.version, nil
}

// The thread is visible once its checkpoint exists.
func (self *testFileDraftVault) file(ctx context.Context, id Id, name string) error {
	if id != self.id || self.data == nil || name == "" {
		return ErrFileDraftChanged
	}
	self.filed = true
	return nil
}

// Closed drafts retain data only when dropped.
func (self *testFileDraftVault) close(ctx context.Context, id Id, dropped bool) error {
	if id != self.id || (self.data != nil) != dropped {
		return ErrFileDraftChanged
	}
	self.filed = false
	return nil
}

// An empty edit recovers from a new checkpoint object. Device B cannot
// overwrite a newer checkpoint. A dropped edit is recoverable for 30 days.
func TestFileEditorDraftRecovery(t *testing.T) {
	ctx := context.Background()
	settings := DefaultFileEditorSettings()
	vault := &testFileDraftVault{now: time.Unix(1700000000, 0)}
	checkpoint := func() *fileDraftCheckpoint { return &fileDraftCheckpoint{vault: vault, clock: vault} }
	link := &protocol.FileLink{Where: 3, Who: 1, Kind: 7, SidecarId: newFileIdentity().Bytes(), FileId: newFileIdentity().Bytes(), Path: "notes.md"}
	base := &fileEditorVersion{data: []byte("old\r\n"), path: link.Path}
	hash := sha256.Sum256(base.data)
	link.Sha256 = hash[:]
	base.token = fileVersionToken(link)
	original := checkpoint()
	if err := original.write(ctx, base, link, nil, true); err != nil || !vault.filed {
		t.Fatalf("checkpoint %v", err)
	}
	resumed := checkpoint()
	held, edit, waiting, err := resumed.resume(ctx, vault.id, link, base.path, settings, false)
	if err != nil || !waiting || edit == nil || len(edit) != 0 || !slices.Equal(held.data, base.data) {
		t.Fatalf("reopen %v %q %v", err, edit, waiting)
	}
	if err := resumed.write(ctx, held, link, []byte("mine"), false); err != nil {
		t.Fatal(err)
	}
	if err := original.write(ctx, base, link, []byte("stale"), false); !errors.Is(err, ErrFileDraftChanged) {
		t.Fatalf("stale writer %v", err)
	}
	if err := resumed.finish(ctx, true); err != nil || vault.filed {
		t.Fatalf("drop %v", err)
	}
	vault.now = vault.now.Add(settings.RestoreDuration)
	if _, _, _, err := checkpoint().resume(ctx, vault.id, link, base.path, settings, true); !errors.Is(err, ErrFileDraftChanged) {
		t.Fatalf("past deadline %v", err)
	}
	vault.now = vault.now.Add(-time.Second)
	restored := checkpoint()
	if _, edit, waiting, err := restored.resume(ctx, vault.id, link, base.path, settings, true); err != nil || string(edit) != "mine" || waiting || !vault.filed {
		t.Fatalf("restore %q %v %v", edit, waiting, err)
	}
	link.FileId = newFileIdentity().Bytes()
	if _, _, _, err := checkpoint().resume(ctx, vault.id, link, base.path, settings, false); !errors.Is(err, ErrFileDraftChanged) {
		t.Fatalf("replacement target %v", err)
	}
	if err := restored.finish(ctx, false); err != nil || vault.data != nil || vault.filed {
		t.Fatalf("finish %v", err)
	}
}
