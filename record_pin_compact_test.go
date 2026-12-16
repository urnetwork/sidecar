//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"io"
	"slices"
	"testing"
)

// Run after the real chunk reader has released its enrollment admission.
// The verified bytes are in the display's buffer, still inside ReadAt.
type testPinNoteStore struct {
	SidecarStore
	after func()
}

func (self *testPinNoteStore) Open(name string) (io.ReadCloser, error) {
	input, err := self.SidecarStore.Open(name)
	if err != nil {
		return nil, err
	}
	return &testPinNoteFile{ReadCloser: input, after: self.after}, nil
}

type testPinNoteFile struct {
	io.ReadCloser
	after func()
}

func (self *testPinNoteFile) Close() error {
	err := self.ReadCloser.Close()
	self.after()
	return err
}

func TestRecordPinPayloadCompactDisplay(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
		func(t *testing.T) {
			t.Logf("case %v", string(mode))
			limits := recordPayloadArchiveLimits{rows: 2, bytes: 8192, notePageBytes: 8192}
			host, g, streams, auth := testPinPayloadWithLimits(t, mode, limits)
			reader, id := g.reader, g.logId
			log := reader.readLog(id)
			pages := enrolledRecordPages{reader: reader}
			note := streams.more[0]
			header, err := note.Header()
			if err != nil {
				t.Fatal(err)
			}
			if log.notes == nil || host.records.record != nil || host.records.pinSession != g.pinHost {
				t.Fatal("wrong owner or exposed record")
			}
			for i, state := range []RecordEntryState{RecordEntryArchived, RecordEntryLive} {
				streams.version = uint64(i + 1)
				if err := g.sync(t.Context()); err != nil {
					t.Fatal(err)
				}
				testPinPayloadVersion(t, reader, id, streams.version)
				rows, total, err := pages.DisplayPage(t.Context(), id, 1, 1)
				if err != nil || total != i+4 || len(rows) != 1 || rows[0].State != state || len(rows[0].Body) == 0 ||
					g.rows[1].entry.Header != log.notes.header || rows[0].Header == log.notes.header ||
					!bytes.Equal(rows[0].Header.Bytes, header.Bytes) || rows[0].Header.LeafHash() != note.Leaf {
					t.Fatalf("wrong durable note at version %d: %v", streams.version, err)
				}
			}
			reader.noteErased(id, []Id{note.EntryId}, nil)
			prior, total, err := pages.DisplayPage(t.Context(), id, 1, 1)
			if err != nil || total != 5 || len(prior) != 1 || prior[0].State != RecordEntryErased ||
				prior[0].Body != nil || g.rows[1].committed != nil || !slices.Equal(streams.after, []uint64{0, 1}) || auth.decisions != 3 {
				t.Fatalf("wrong withdrawn note or replayed stream: %v", err)
			}

			// No body read can catch shutdown on an erased note. The
			// page's final currency check must reject even a full chunk.
			blob := g.rows[1].headers
			if blob.Size() > blobChunkByteCount {
				t.Fatal("fixture needs a single sealed header chunk")
			}
			closes := 0
			blob.store = &testPinNoteStore{SidecarStore: blob.store, after: func() {
				closes++
				testPinPayloadStop(t, host)
			}}
			if rows, count, err := pages.DisplayPage(t.Context(), id, 1, 1); rows != nil || count != 0 || err != ErrBlobClosed || closes != 1 {
				t.Fatalf("display survived retirement: %v, closes %d", err, closes)
			}
			if err := g.wait(t.Context()); err != nil || g.reader != nil || host.records.pinSession != nil ||
				prior[0].Header.LeafHash() != note.Leaf {
				t.Fatalf("failed retirement or damaged a detached header: %v", err)
			}
			testDisplayRefused(t, t.Context(), pages, id, ErrSidecarClosed)
		}(t)
	}
}
