//go:build !ios_extension && !sidecar_http

// Restart recovery, crossing devices, empty edits and the restore window.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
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
func (self *testFileDraftVault) replace(ctx context.Context, id Id, version uint64, data BlobSource) (uint64, error) {
	if version != self.version || self.id != (Id{}) && self.id != id {
		return 0, ErrFileDraftChanged
	}
	var whole []byte
	if data != nil {
		var err error
		if whole, err = RecordStreamBytes(data); err != nil {
			return 0, err
		}
	}
	self.id = id
	self.version++
	self.data = whole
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

// The object is the one encoding/json writes, from any place and in pieces of any size, and holds no copy of its texts.
func TestFileDraftBodyIsEncodedAsItIsRead(t *testing.T) {
	link := &protocol.FileLink{Where: 1, Who: 1, Kind: 7, Path: "notes/a <b> & \u2028c.md", Version: 3}
	for _, body := range []*fileDraftBody{
		{Format: 1, Id: "0f3c", File: link, Path: link.Path, Base: []byte("old\r\n"), Edited: []byte{}},
		{Format: 1, Id: "0f3c", File: link, Path: "ur://fixture/repo/\"quoted\"\\.md", Base: []byte{}, Edited: []byte("\x00\xff <new>"), Waiting: true},
		{Format: 1, Id: "0f3c", Base: []byte("four"), Edited: []byte("fifth"), DroppedMillis: 1700000000123},
		// An absent text stays absent, which a reader refuses.
		{Format: 1},
	} {
		wanted, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		source, err := body.source()
		if err != nil || source.Size() != int64(len(wanted)) {
			t.Fatalf("%d bytes, want %d: %v", source.Size(), len(wanted), err)
		}
		for off := range wanted {
			for size := 1; size <= len(wanted)-off; size++ {
				piece := make([]byte, size)
				if n, err := source.ReadAt(piece, int64(off)); n != size || err != nil && err != io.EOF || !bytes.Equal(piece, wanted[off:off+size]) {
					t.Fatalf("%d bytes at %d read as %q, %d and %v, want %q", size, off, piece, n, err, wanted[off:off+size])
				}
			}
		}
		if n, err := source.ReadAt(make([]byte, 1), source.Size()); n != 0 || err != io.EOF {
			t.Fatalf("past its end it reads %d bytes, %v", n, err)
		}
	}
	text := bytes.Repeat([]byte("a line\n"), 200000)
	result := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			source, err := (&fileDraftBody{Format: 1, Base: text, Edited: text}).source()
			if err != nil {
				b.Fatal(err)
			}
			if n, err := io.Copy(io.Discard, NewBlobReader(source)); err != nil || n != source.Size() {
				b.Fatalf("%d bytes, %v", n, err)
			}
		}
	})
	if took := result.AllocedBytesPerOp(); int64(len(text)/4) < took {
		t.Errorf("writing two texts of %d bytes took %d", len(text), took)
	}
	// the checkpoint hands its vault that body, not a copy of it
	result = testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		draft := &fileDraftCheckpoint{id: testConfigId("draft"), vault: &testReadingFileDraftVault{}}
		body := &fileDraftBody{Format: 1, Base: text, Edited: text}
		for range b.N {
			if err := draft.replace(b.Context(), body); err != nil {
				b.Fatal(err)
			}
		}
	})
	if took := result.AllocedBytesPerOp(); int64(len(text)/4) < took {
		t.Errorf("a checkpoint of two texts of %d bytes took %d", len(text), took)
	}
}

// A vault that reads each draft to its end and keeps none.
type testReadingFileDraftVault struct {
	fileDraftVault
}

// The next version, once the body was read.
func (self *testReadingFileDraftVault) replace(ctx context.Context, id Id, version uint64, data BlobSource) (uint64, error) {
	if _, err := io.Copy(io.Discard, NewBlobReader(data)); err != nil {
		return 0, err
	}
	return version + 1, nil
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

// Take theirs keeps the person's text as the draft it is. What they type next, a save of it included, is a draft of its
// own, so the kept one is still there, and open, after it.
func TestFileEditorKeptDraftIsNotWrittenOver(t *testing.T) {
	ctx := t.Context()
	vault := &testOfflineVault{shared: map[Id]*testFileDraftVault{}}
	store := &fileOpenStore{checkpoint: &fileDraftCheckpoint{vault: vault}}
	base := &fileEditorVersion{data: []byte("old"), path: "notes.md"}
	hash := sha256.Sum256(base.data)
	base.link = &protocol.FileLink{Where: 3, Who: 1, Kind: 7, SidecarId: NewId().Bytes(), FileId: NewId().Bytes(), Path: "notes.md", Sha256: hash[:]}
	base.token = fileVersionToken(base.link)
	if err := store.draft(ctx, base, []byte("mine"), false); err != nil {
		t.Fatal(err)
	}
	kept := store.checkpoint.id
	store.keep()
	if err := store.draft(ctx, base, []byte("next"), false); err != nil {
		t.Fatal(err)
	}
	next := store.checkpoint.id
	if next == kept || len(vault.shared) != 2 {
		t.Fatalf("the next edit is draft %s of %d, over the kept %s", next, len(vault.shared), kept)
	}
	if err := store.checkpoint.finish(ctx, false); err != nil {
		t.Fatal(err)
	}
	if body, err := fileDraftDecode(vault.shared[kept].data, kept, base.link, base.path, DefaultFileEditorSettings(), time.Now()); err != nil || string(body.Edited) != "mine" || !vault.shared[kept].filed || vault.shared[next].filed {
		t.Fatalf("the kept draft holds %+v, %v", body, err)
	}
}

// Text the file has from somebody else is their version, never recorded as the person's save.
func TestFileEditorSettlesOnlyThePersonsSave(t *testing.T) {
	// a store with no sidecar has no record to write to
	store := &fileOpenStore{}
	if err := store.settle(t.Context(), &fileEditorVersion{}, &fileEditorVersion{writer: "build-helper"}); err != nil {
		t.Fatal(err)
	}
}
