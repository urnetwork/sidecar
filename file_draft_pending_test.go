//go:build !ios_extension && !sidecar_http

// Synthetic restart and divergence of two devices sharing one draft.
package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

// The fake commits whole envelopes, just like the sealed store.
type testPendingFiles struct {
	entry *filePendingCheckpoint
}

// Readers never see uncommitted bytes.
func (self *testPendingFiles) read(id Id) (*filePendingCheckpoint, error) { return self.entry, nil }

// Publish the entire revision.
func (self *testPendingFiles) write(next *filePendingCheckpoint) error { self.entry = next; return nil }

// Simulate a successful durable deletion.
func (self *testPendingFiles) remove(id Id) error { self.entry = nil; return nil }

// Return only held identifiers.
func (self *testPendingFiles) list() ([]Id, error) {
	if self.entry == nil {
		return nil, nil
	}
	return []Id{self.entry.Id}, nil
}

// Fresh draft ids acquire their own CAS history.
type testOfflineVault struct {
	fileDraftVault
	away   bool
	shared map[Id]*testFileDraftVault
}

// A second device can still change the shared version.
func (self *testOfflineVault) replace(ctx context.Context, id Id, version uint64, data BlobSource) (uint64, error) {
	if self.away {
		return 0, ErrFileHostAway
	}
	if self.shared[id] == nil {
		self.shared[id] = &testFileDraftVault{}
	}
	return self.shared[id].replace(ctx, id, version, data)
}

// Reload the exact checkpoint following a stale version.
func (self *testOfflineVault) load(ctx context.Context, id Id) ([]byte, uint64, error) {
	return self.shared[id].load(ctx, id)
}

// Each draft closes on its own.
func (self *testOfflineVault) close(ctx context.Context, id Id, dropped bool) error {
	if self.away {
		return ErrFileHostAway
	}
	return self.shared[id].close(ctx, id, dropped)
}

// Simulate an unreachable thread store as well.
func (self *testOfflineVault) file(ctx context.Context, id Id, name string) error {
	if self.away {
		return ErrFileHostAway
	}
	return self.shared[id].file(ctx, id, name)
}

// Keep both drafts when a second device changed the vault while away.
func TestFileEditorOfflineVaultRestartAndConflict(t *testing.T) {
	ctx := t.Context()
	store := &testPendingFiles{}
	vault := &testOfflineVault{shared: map[Id]*testFileDraftVault{}}
	device, scope, id := newFileIdentity(), newFileIdentity(), newFileIdentity()
	reopen := func() *filePendingDrafts {
		return &filePendingDrafts{fileDraftVault: vault, store: store, claims: &fileDraftClaims{}, device: device, vault: scope}
	}
	editor := reopen()
	version, err := editor.replace(ctx, id, 0, BlobOf([]byte("original")))
	if err != nil {
		t.Fatal(err)
	}
	vault.away = true
	data, err := json.Marshal(&fileDraftBody{Format: 1, Id: hex.EncodeToString(id[:]), Path: "note.md", Edited: []byte("local"), Waiting: true})
	if err != nil {
		t.Fatal(err)
	}
	local, err := editor.replace(ctx, id, version, BlobOf(data))
	if err != nil || local == version {
		t.Fatalf("offline checkpoint %d %v", local, err)
	}
	if _, err := editor.replace(ctx, id, version, BlobOf([]byte("stale"))); !errors.Is(err, ErrFileDraftChanged) {
		t.Fatal("stale write was accepted")
	}
	if err := editor.file(ctx, id, "note.md"); err != nil {
		t.Fatal(err)
	}
	other := reopen()
	other.device = newFileIdentity()
	if _, _, err := other.load(ctx, id); !errors.Is(err, ErrFileDraftChanged) {
		t.Fatal("another device opened the local copy")
	}
	restarted := reopen()
	recovered, held, err := restarted.load(ctx, id)
	if err != nil || held != local || !bytes.Equal(recovered, data) {
		t.Fatal("lost local revision")
	}
	vault.away = false
	if _, err := vault.replace(ctx, id, version, BlobOf([]byte("theirs"))); err != nil {
		t.Fatal(err)
	}
	if err := restarted.upload(ctx, id); err != nil {
		t.Fatal(err)
	}
	if store.entry != nil || len(vault.shared) != 2 || string(vault.shared[id].data) != "theirs" {
		t.Fatal("overwritten crossing version")
	}
	for key, entry := range vault.shared {
		if key == id {
			continue
		}
		var copy fileDraftBody
		if !entry.filed || json.Unmarshal(entry.data, &copy) != nil || copy.Id != hex.EncodeToString(key[:]) || copy.Waiting || string(copy.Edited) != "local" {
			t.Fatal("missing separate local edit")
		}
	}
}

// A live editor must acquire the new shared CAS version before it can
// retry. An offline save that diverged is downgraded to an unsaved copy.
func TestFileEditorOfflineActivePublish(t *testing.T) {
	for _, crossing := range []bool{false, true} {
		ctx := t.Context()
		store := &testPendingFiles{}
		vault := &testOfflineVault{shared: map[Id]*testFileDraftVault{}}
		local := &filePendingDrafts{fileDraftVault: vault, store: store, claims: &fileDraftClaims{}, device: newFileIdentity(), vault: newFileIdentity()}
		id := newFileIdentity()
		version, err := local.replace(ctx, id, 0, BlobOf([]byte("first")))
		if err != nil {
			t.Fatal(err)
		}
		body := &fileDraftBody{Format: 1, Id: hex.EncodeToString(id[:]), Path: "note.md", Edited: []byte("mine"), Waiting: true}
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		vault.away = true
		revision, err := local.replace(ctx, id, version, BlobOf(data))
		if err != nil {
			t.Fatal(err)
		}
		active := &fileDraftCheckpoint{id: id, vault: local, version: revision - 1, body: body}
		if err := local.publish(ctx, id, active); !errors.Is(err, ErrFileDraftChanged) {
			t.Fatal("stale handle uploaded a newer checkpoint")
		}
		active.version = revision
		if err := local.publish(ctx, id, active); !errors.Is(err, ErrFileHostAway) {
			t.Fatal("offline upload should wait")
		}
		if active.version != revision || store.entry == nil {
			t.Fatal("interrupted upload dropped the local revision")
		}
		vault.away = false
		if crossing {
			if _, err := vault.replace(ctx, id, version, BlobOf([]byte("theirs"))); err != nil {
				t.Fatal(err)
			}
		}
		if err := local.publish(ctx, id, active); err != nil {
			t.Fatal(err)
		}
		if active.version&fileDraftLocalRevision != 0 || active.version == 0 || !active.filed || store.entry != nil || active.body.Waiting == crossing || (active.id != id) != crossing {
			t.Fatal("incorrect active revision or consent")
		}
		if crossing && string(vault.shared[id].data) != "theirs" {
			t.Fatal("destructive conflict")
		}
		if err := active.replace(ctx, active.body); err != nil {
			t.Fatal("fresh checkpoint rejected", err)
		}
	}
}
