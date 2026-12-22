//go:build !ios_extension && !sidecar_http

// Synthetic session branches and calls. No harness session, tool, model,
// provider or live vault participates.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A read follows only its own branch, even when later runs copy an
// item or continue its ancestry. Scan the calls before their inputs.
func TestScrubHistoryReads(t *testing.T) {
	settings := DefaultScrubSettings()
	settings.HistoryPageCount = 1
	query := []byte("violet")
	first, second, root, child, sister, other, copyId, blobId := NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	var entries []*RecordReadEntry
	add := func(run Id, kind RecordKind, body proto.Message) Id {
		encoded, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		entry := &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{RunId: run.Bytes(), Kind: uint32(kind), TimeMillis: 9}}, Body: encoded}
		entries = append(entries, entry)
		return entry.EntryId
	}
	call := func(run Id, provider, route, label string, context *protocol.CallContext) {
		add(run, RecordKindModelCall, &protocol.ModelCallBody{StartedMillis: 7, Provider: provider, Model: "violet", Route: route, Attestation: &protocol.AttestationResult{Label: label}, Context: context})
	}
	viaChild := &protocol.CallContext{InputNodeId: child.Bytes(), Exact: true}
	call(first, "direct", "direct", "A1", viaChild)
	call(first, "platform", "tee", "AP", viaChild)
	call(first, "verified", "tee", "A1", viaChild)
	call(first, "local", "local", "", viaChild)
	call(first, "sibling", "direct", "", &protocol.CallContext{InputNodeId: sister.Bytes(), OutputNodeIds: [][]byte{root.Bytes()}, Exact: true})
	call(first, "system", "direct", "", &protocol.CallContext{SystemNodeId: root.Bytes(), Exact: true})
	call(first, "copy", "direct", "", &protocol.CallContext{InputNodeId: copyId.Bytes(), Exact: true})
	call(second, "continued", "direct", "", &protocol.CallContext{InputNodeId: other.Bytes()})
	call(second, "unrelated", "direct", "", viaChild)
	call(first, "params", "direct", "", &protocol.CallContext{Params: []byte(`{"arg":"violet"}`), Exact: true})
	call(first, "large", "direct", "", &protocol.CallContext{InputNodeId: blobId.Bytes(), Exact: true})
	add(first, RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: root.Bytes(), Item: []byte(`{"text":"vio\u006cet"}`)})
	add(first, RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: child.Bytes(), ParentNodeId: root.Bytes(), Item: []byte(`{"text":"blue"}`)})
	add(first, RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: sister.Bytes(), SameAs: child.Bytes()})
	add(first, RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: copyId.Bytes(), SameAs: root.Bytes()})
	add(second, RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: other.Bytes(), ParentNodeId: child.Bytes(), ParentRunId: first.Bytes()})
	blob := add(first, RecordKindSessionBlob, &protocol.SessionBlobBody{Content: query})
	add(first, RecordKindSessionEntry, &protocol.SessionEntryBody{NodeId: blobId.Bytes(), Parts: []*protocol.SessionPart{{BlobEntryIds: [][]byte{blob.Bytes()}}}})
	preview := &RedactionPreview{Caveats: []RedactionCaveat{{
		Sent: RedactionSentTo{RunId: &first, Kind: "model", Label: "none", Provider: "direct", Model: "violet", AtMs: 7},
	}}}
	page := func(_ context.Context, from, limit int) ([]*RecordReadEntry, int, error) {
		return entries[from:min(len(entries), from+limit)], len(entries), nil
	}
	if err := preview.scanHistory(t.Context(), query, settings, page, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"direct", "platform", "system", "copy", "continued", "params", "large"}
	if len(preview.Caveats) != len(want) {
		t.Fatalf("wrong reads %+v", preview.Caveats)
	}
	for i, caveat := range preview.Caveats {
		if caveat.Sent.Provider != want[i] || caveat.Possible != (want[i] == "continued") || caveat.Sent.AtMs != 7 || (caveat.Sent.Label == "AP") != (want[i] == "platform") {
			t.Fatalf("wrong attribution %+v", caveat)
		}
	}
	if data, err := json.Marshal(preview); err != nil || bytes.Contains(data, query) {
		t.Fatal("query in destination")
	}
}

// Corrupted parent pointers cannot loop or defeat cancellation.
func TestScrubHistoryCycle(t *testing.T) {
	first, second := scrubHistoryNode{node: NewId()}, scrubHistoryNode{node: NewId()}
	start := map[scrubHistoryNode]bool{first: true}
	edges := map[scrubHistoryNode][]scrubHistoryNode{first: {second}, second: {first}}
	if found, err := scrubHistoryReach(t.Context(), start, edges); err != nil || len(found) != 2 {
		t.Fatal("cycle walk", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := scrubHistoryReach(ctx, start, edges); err != context.Canceled {
		t.Fatal("cancellation", err)
	}
}
