//go:build !ios_extension && !sidecar_http

// Preserve the signed link across a fork while the caller still renders
// the original Pi bytes, with no local metadata in the export.
package sidecar

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A same_as that mentions the same name after a replacement has its own
// file id. The fork takes its id and the earlier node's original item.
func TestFileLinkForkSameItem(t *testing.T) {
	run, device, old, current := NewId(), NewId(), NewId(), NewId()
	node := func(id Id) *SessionReadNode {
		link := &protocol.FileLink{Kind: 1, Who: 1, Where: 2, SidecarId: device.Bytes(), FileId: id.Bytes(), Path: "subdir/notes.md", Written: "notes.md", Length: 8}
		return &SessionReadNode{Body: &protocol.SessionEntryBody{NodeId: NewId().Bytes(), Links: []*protocol.FileLink{link}, ChainSha256: make([]byte, 32)}}
	}
	item, read := node(old), node(current)
	item.Body.Item = []byte(`{"role":"user","content":"notes.md"}`)
	read.Body.SameAs = item.Body.NodeId
	journal := &harnessSessionJournal{runs: map[Id]*harnessSessionRun{}}
	path := []*sessionContinueNode{{runId: run, key: "prior", read: read, itemNode: item}}
	if err := journal.adopt(path); err != nil {
		t.Fatal(err)
	}
	held, ok := journal.heldNode(run, "prior")
	if !ok || len(held.journaled.links) != 1 || !bytes.Equal(held.journaled.links[0].FileId, current[:]) || !bytes.Equal(held.journaled.Item, item.Body.Item) {
		t.Fatal("fork lost its signed identity or substituted the earlier one")
	}
	read.Body.Links[0].Path = "after"
	if held.journaled.links[0].Path != "subdir/notes.md" {
		t.Fatal("borrowed the reader's link")
	}
	data, err := json.Marshal(held.journaled)
	if err != nil || bytes.Contains(data, []byte("subdir")) {
		t.Fatalf("link crossed the export boundary: %v", err)
	}
}
