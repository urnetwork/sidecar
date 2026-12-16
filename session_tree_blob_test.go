//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"io"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

type sessionTreeTestStore struct {
	SidecarStore
	opened []string
}

func (store *sessionTreeTestStore) Open(name string) (io.ReadCloser, error) {
	store.opened = append(store.opened, name)
	return store.SidecarStore.Open(name)
}

// Compare tree and full reads of the same stored body, including sections and a two-piece part.
func TestSessionTreeStoredPieceParity(t *testing.T) {
	store := &sessionTreeTestStore{SidecarStore: blobStoreOf(newEvsTestStore(t))}
	content := bytes.Repeat([]byte("a"), recordBodyWholeByteCount+257)
	for _, test := range []struct {
		name      string
		offset    int
		multiple  bool
		summarize bool
	}{
		{name: "single", summarize: true},
		{name: "section", offset: blobChunkByteCount + 11, summarize: true},
		{name: "split prefix", offset: blobChunkByteCount - 7},
		{name: "two pieces", multiple: true},
	} {
		ids := [][]byte{NewId().Bytes()}
		var last []byte
		if test.multiple {
			last = []byte(" and the rest")
			ids = append(ids, NewId().Bytes())
		}
		text := bytes.Join([][]byte{content, last}, nil)
		sum := sha256.Sum256(text)
		part := &protocol.SessionPart{Pointer: "/text", Size: uint64(len(text)), Sha256: sum[:], BlobEntryIds: ids}
		piece := &protocol.SessionBlobBody{Count: uint32(len(ids)), PartSha256: sum[:], Content: content}
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(piece)
		if err != nil {
			t.Fatal(err)
		}
		data := wire
		if test.offset != 0 {
			data = append(make([]byte, test.offset), wire...)
			data = append(data, 1, 2, 3)
		}
		blob := blobTestWrite(t, store, NewBlobBudget(0), data, blobChunkByteCount)
		entry := &RecordReadEntry{BodyBlob: blob, CommittedBlob: blob}
		if test.offset != 0 {
			entry.BodyBlob = BlobSection(blob, int64(test.offset), int64(len(wire)))
		}
		store.opened = nil
		tree := sessionViewOptions{treeParts: sessionTreeParts{}}
		body := tree.blobBody(entry)
		opened := store.opened
		store.opened = nil
		full := sessionViewOptions{}
		owned := full.blobBody(entry)
		if len(opened) == 0 || !slices.Equal(opened, store.opened) || !proto.Equal(owned, piece) {
			t.Fatalf("%s had different reads or the source lost its contents", test.name)
		}
		summary := tree.treeDigests[body]
		if (summary != nil) != test.summarize {
			t.Fatalf("%s had unexpected digest selection", test.name)
		}
		if summary != nil {
			if len(body.GetContent()) != 0 || summary.size != len(content) || summary.sum != sum {
				t.Fatal("tree retained content or lost the measured size or digest")
			}
		} else if !proto.Equal(body, owned) {
			t.Fatal("the full decode changed")
		}
		pieces := []*protocol.SessionBlobBody{body}
		if test.multiple {
			pieces = append(pieces, &protocol.SessionBlobBody{PartSha256: sum[:], Count: 2, Index: 1, Content: last})
		}
		if kept, err := sessionPartCheck(part, pieces, false, tree.treeDigests); err != nil || kept != nil {
			t.Fatalf("tree check retained %d bytes or failed with %v", len(kept), err)
		}
		pieces[0] = owned
		if assembled, err := SessionPartAssemble(part, pieces); err != nil || !bytes.Equal(assembled, text) {
			t.Fatalf("full assembly differed or failed with %v", err)
		}
	}
}
