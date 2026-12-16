//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Failed physical removal leaves ciphertext on scratch. A new run cannot open the old slot.
type mergeTranscriptScratch struct {
	SidecarStore
	keep bool
}

func (self *mergeTranscriptScratch) Remove(name string) error {
	if self.keep {
		return errMergeOrderStop
	}
	return self.SidecarStore.Remove(name)
}

func TestRecordMergeTranscriptRelease(t *testing.T) {
	ctx := t.Context()
	scratch := scratchStoreOf(newEvsTestStore(t))
	budget := NewBlobBudget(0)
	store := &mergeTranscriptScratch{SidecarStore: scratch, keep: true}
	data, err := newRecordMergeTranscript(store, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer data.close()
	key := bytes.Repeat([]byte{0x61}, RecordKeyByteCount)
	salt := bytes.Repeat([]byte{0x62}, RecordSaltByteCount)
	writer := Id{42}
	header := &StoredRecordHeader{Header: &protocol.RecordHeader{WriterSidecarId: writer[:], Seq: 7, TimeMillis: -4}, Bytes: []byte("test")}
	payload := bytes.Repeat([]byte{0x17}, blobChunkByteCount+7)
	if err := data.add(ctx, header, BlobOf(payload), key, salt); err != nil {
		t.Fatal(err)
	}
	second := data.size
	if err := data.add(ctx, header, BlobOf([]byte{9}), nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := data.finish(); err != nil {
		t.Fatal(err)
	}
	if data.blob.chunkCount != 2 || data.count != 2 {
		t.Fatal("expected two records spanning two chunks")
	}
	raw, err := RecordStreamBytes(data.blob)
	if err != nil || bytes.Contains(raw, key) || bytes.Contains(raw, salt) {
		t.Fatalf("exposed slot or failed scratch read: %v", err)
	}
	row, entry, err := data.read(0)
	if err != nil {
		t.Fatal(err)
	}
	if row.Writer != writer || row.Seq != 7 || row.Time != -4 || row.Leaf != header.LeafHash() ||
		!bytes.Equal(entry.key, key) || !bytes.Equal(entry.salt, salt) {
		t.Fatal("locator or key changed")
	}
	entry.clear()
	if !bytes.Equal(entry.key, make([]byte, len(key))) || !bytes.Equal(entry.salt, make([]byte, len(salt))) {
		t.Fatal("slot copies survived release")
	}
	if got, err := RecordStreamBytes(entry.entry); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("entry changed: %v", err)
	}
	row, erased, err := data.read(second)
	if err != nil || row.Ordinal != uint64(second) || erased.key != nil || erased.salt != nil || erased.entry.Size() != 1 {
		t.Fatalf("header-only frame changed: %v", err)
	}
	for _, offset := range []int64{-1, 1, data.size - 1} {
		if _, _, err := data.read(offset); err == nil {
			t.Fatalf("accepted offset %d", offset)
		}
	}
	if err := data.close(); !errors.Is(err, errMergeOrderStop) || data.key != ([32]byte{}) {
		t.Fatalf("failed removal lost its error or kept its key: %v", err)
	}
	if _, err := entry.entry.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("borrowed view survived release: %v", err)
	}
	other, err := newRecordMergeTranscript(store, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	other.blob, other.size = BlobOf(raw), int64(len(raw))
	if _, _, err := other.read(0); err == nil {
		t.Fatal("another run opened the slot")
	}
	for i := range data.blob.chunkCount {
		name := blobChunkName(data.blob.name, i)
		file, err := scratch.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(file)
		if err != nil || !bytes.Equal(got, raw[i*blobChunkByteCount:min(len(raw), (i+1)*blobChunkByteCount)]) {
			t.Fatal("unexpected retained chunk")
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := scratch.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRecordMergeLeafIndex(t *testing.T) {
	scratch := scratchStoreOf(newEvsTestStore(t))
	store := &mergeOrderScratch{SidecarStore: scratch}
	run := &recordVaultMerge{scratch: store, budget: NewBlobBudget(0), limits: &RecordMergeSettings{OrderRunEntryCount: 2}}
	set := run.newLeafSet()
	defer set.close()
	for _, i := range []byte{9, 2, 5, 7, 3, 4, 1, 8, 6} {
		leaf := [sha256.Size]byte{i}
		if added, err := set.add(t.Context(), leaf); err != nil || !added {
			t.Fatalf("insert %d: %t %v", i, added, err)
		}
	}
	for i := byte(1); i <= 9; i += 1 {
		if added, err := set.add(t.Context(), [sha256.Size]byte{i}); err != nil || added {
			t.Fatalf("duplicate %d: %t %v", i, added, err)
		}
	}
	if set.pages[2] == nil || len(set.buffer) != 1 || set.count != 9 {
		t.Fatal("expected eight stored leaves and one pending")
	}
	store.fail = "read"
	if added, err := set.add(t.Context(), [sha256.Size]byte{10}); !errors.Is(err, errMergeOrderStop) || added || set.count != 9 {
		t.Fatalf("lookup failure became a miss: %t %v", added, err)
	}
	store.fail = "remove acknowledgement"
	if err := set.close(); !errors.Is(err, errMergeOrderStop) {
		t.Fatalf("lost a close failure: %v", err)
	}
	if files, err := scratch.List(blobDirectory); err != nil || len(files) != 0 || run.budget.left.Load() != 0 {
		t.Fatalf("retained scratch: %d %v", len(files), err)
	}
}
