//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A node and its same_as share the tree's part counts even when the last piece is unavailable.
func TestSessionTreeChecksPartsWithoutKeepingBytes(t *testing.T) {
	first, last, root, other := NewId(), NewId(), NewId(), NewId()
	text := []byte("a result in two pieces")
	hash := sha256.Sum256(text)
	part := &protocol.SessionPart{Pointer: "/text", Size: uint64(len(text)), Sha256: hash[:], BlobEntryIds: [][]byte{first.Bytes(), last.Bytes()}}
	ref, err := sessionPartRefText(part)
	if err != nil {
		t.Fatal(err)
	}
	item := []byte(`{"text":` + string(ref) + `}`)
	itemHash := sessionItemSha256(item)
	chain := sessionChainSha256(nil, itemHash[:])
	body := &protocol.SessionEntryBody{NodeId: root.Bytes(), Type: uint32(SessionNodeMessage), Item: item, Parts: []*protocol.SessionPart{part},
		ItemSha256: itemHash[:], ChainSha256: chain[:]}
	same := &protocol.SessionEntryBody{NodeId: other.Bytes(), Type: uint32(SessionNodeMessage), SameAs: root.Bytes(),
		ItemSha256: itemHash[:], ChainSha256: chain[:]}
	blobs := map[Id]*SessionReadBlob{
		first: {Body: &protocol.SessionBlobBody{PartSha256: hash[:], Count: 2, Content: text[:9]}},
		last:  {Body: &protocol.SessionBlobBody{PartSha256: hash[:], Index: 1, Count: 2, Content: text[9:]}},
	}
	check := func(parts sessionTreeParts) *SessionRunView {
		t.Helper()
		view := &SessionRunView{Nodes: []*SessionReadNode{{Body: body, Seq: 1}, {Body: same, Seq: 2}}, Blobs: blobs, nodeIds: map[Id]*SessionReadNode{}}
		reader := &SessionReader{}
		if err := reader.check(t.Context(), view, sessionViewOptions{treeParts: parts}); err != nil {
			t.Fatal(err)
		}
		for _, node := range view.Nodes {
			if node.Invalid != nil {
				t.Fatal(node.Invalid)
			}
			if parts != nil && node.PartBytes != nil {
				t.Fatal("tree view retained assembled parts")
			}
		}
		return view
	}
	for _, pruned := range []int{0, 1} {
		if pruned == 1 {
			delete(blobs, last)
		}
		parts := sessionTreeParts{}
		tree := sessionTreeRows(check(parts), parts)
		full := check(nil)
		if len(tree) != 2 || !reflect.DeepEqual(tree, sessionTreeOf(full)) {
			t.Fatal("tree differs from the full view")
		}
		for _, row := range tree {
			if row.PartCount != 1 || row.PrunedPartCount != pruned {
				t.Fatalf("unexpected part counts in %+v", row)
			}
		}
		content, held := full.Nodes[0].PartBytes[part.GetPointer()]
		if held != (pruned == 0) || (held && !bytes.Equal(content, text)) {
			t.Fatal("full view lost part contents or reported unavailable bytes")
		}
		if held {
			content[0] ^= 1
			if sha256.Sum256(text) != hash {
				t.Fatal("assembled part aliases its source")
			}
		}
	}
}
