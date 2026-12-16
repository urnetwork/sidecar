//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Context entries may precede a run, and later entries replace only the fields they carry.
func TestSessionSizesSnapshot(t *testing.T) {
	storage, log := testSessionHoldStorage()
	reader := storage.record.reader
	run, agent, writer, prior := NewId(), NewId(), NewId(), NewId()
	row := func(kind RecordKind, at int64) *RecordReadEntry {
		header := &protocol.RecordHeader{Kind: uint32(kind), RunId: run.Bytes(), TimeMillis: at, WriterSidecarId: writer.Bytes()}
		return &RecordReadEntry{Header: &StoredRecordHeader{Header: header}, SignedBytes: []byte("ab")}
	}
	contextRow := func(body *protocol.ContextBody) *RecordReadEntry {
		entry := row(RecordKindContext, 100)
		var err error
		if entry.Body, err = proto.Marshal(body); err != nil {
			t.Fatal(err)
		}
		return entry
	}
	start := contextRow(&protocol.ContextBody{Stage: 1, AgentLabel: "early", Model: "first"})
	link := contextRow(&protocol.ContextBody{Stage: 2, Model: "last", ContinuesRunId: prior.Bytes()})
	label := contextRow(&protocol.ContextBody{Stage: 2, AgentLabel: "updated"})
	label.Sealed = []byte("outer envelope")
	other := contextRow(&protocol.ContextBody{Stage: 1, AgentLabel: "other"})
	other.Header.Header.RunId = NewId().Bytes()
	stream := row(RecordKindContext, 100)
	stream.CommittedBlob = BlobOf(other.Body)
	defer stream.CommittedBlob.Close()
	stream.BodyBlob = stream.CommittedBlob
	broken := row(RecordKindContext, 100)
	broken.Body = []byte{0xff}
	node := row(RecordKindSessionEntry, 7)
	node.BodyApart = true
	node.Copies = []*RecordEntryCopy{{BodyByteCount: 99}, {BodyVersion: 2, BodyByteCount: 80}, {BodyVersion: 7, BodyByteCount: 700}}
	blob := row(RecordKindSessionBlob, 2)
	blob.Header.Header.AgentId = agent.Bytes()
	blob.Header.Header.WriterSidecarId = NewId().Bytes()
	blob.Body, blob.Sealed = []byte("body"), []byte("wrapped")
	dropped, withheld, expired := row(RecordKindSessionEntry, 3), row(RecordKindSessionBlob, 8), row(RecordKindSessionBlob, 5)
	dropped.State, withheld.State, expired.State = RecordEntryDropped, RecordEntryWithheld, RecordEntryExpired
	badId := row(RecordKindSessionEntry, 100)
	badId.Header.Header.RunId = []byte{1}
	log.ordered = []*RecordReadEntry{start, link, node, blob, dropped, withheld, expired, badId, other}
	storage.harness = func() *Harness {
		if !reader.stateLock.TryLock() {
			t.Fatal("queried the harness with the reader locked")
		}
		defer reader.stateLock.Unlock()
		log.ordered = append(log.ordered, label, stream, broken)
		return nil
	}
	sizes := &SessionSizes{LogId: log.logId}
	if err := storage.sizeRuns(sizes, &SessionSizesFilter{AgentLabel: "updated"}); err != nil {
		t.Fatal(err)
	}
	var vault int64
	for _, entry := range reader.Entries(log.logId) {
		vault += sessionEntryByteCount(entry)
	}
	clear(link.Body)
	clear(label.Body)
	clear(node.Header.Header.WriterSidecarId)
	clear(blob.Header.Header.AgentId)
	if sizes.VaultByteCount != vault || sizes.NodeByteCount != 84 || sizes.BlobByteCount != 13 ||
		len(sizes.Runs) != 1 || len(sizes.ByAgent) != 1 || len(sizes.ByDevice) != 1 {
		t.Fatalf("unexpected totals or groups %+v, want vault %d", sizes, vault)
	}
	got := sizes.Runs[0]
	if got.RunId != run || got.WriterSidecarId != writer || got.AgentId == nil || *got.AgentId != agent ||
		got.AgentLabel != "updated" || got.Model != "last" || got.ContinuesRunId == nil || *got.ContinuesRunId != prior ||
		got.FirstMillis != 2 || got.LastMillis != 8 || got.NodeCount != 2 || got.BlobCount != 3 ||
		got.DroppedCount != 1 || got.WithheldCount != 1 || got.ErasedCount != 1 {
		t.Fatalf("unexpected run %+v", got)
	}
}

func TestSessionSizesReserved(t *testing.T) {
	storage, log := testSessionHoldStorage()
	log.payloadReserved = true
	sizes := &SessionSizes{LogId: log.logId}
	if err := storage.sizeRuns(sizes, &SessionSizesFilter{}); err != errRecordPayloadMode {
		t.Fatalf("reserved log returned %v", err)
	}
}
