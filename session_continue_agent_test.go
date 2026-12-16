//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A continuation considers the first entry for each node in view order.
// A zero agent ID of the right length still ends the search.
func TestSessionContinueAgentOrder(t *testing.T) {
	storage, log := testSessionHoldStorage()
	continuation := &SessionContinue{reader: storage.record.SessionReader()}
	writer, other := Id{1}, Id{2}
	first, duplicate, next := Id{3}, Id{4}, Id{5}
	row := func(id Id, agent []byte) *RecordReadEntry {
		return &RecordReadEntry{
			EntryId: id,
			Header:  &StoredRecordHeader{Header: &protocol.RecordHeader{AgentId: agent}},
		}
	}
	view := &SessionRunView{LogId: log.logId, Nodes: []*SessionReadNode{
		{WriterSidecarId: other, EntryId: Id{6}},
		{WriterSidecarId: writer, EntryId: Id{7}},
		{WriterSidecarId: writer, EntryId: Id{8}},
		{WriterSidecarId: writer, EntryId: Id{9}},
	}}
	for _, tc := range []struct {
		agent []byte
		want  Id
	}{
		{agent: nil, want: next},
		{agent: first[:len(first)-1], want: next},
		{agent: append(first.Bytes(), 1), want: next},
		{agent: make([]byte, len(first)), want: Id{}},
		{agent: first.Bytes(), want: first},
	} {
		log.ordered = []*RecordReadEntry{
			row(Id{6}, other.Bytes()), row(Id{9}, next.Bytes()),
			row(Id{8}, tc.agent), row(Id{8}, duplicate.Bytes()),
		}
		log.ordered[2].State = RecordEntryForked
		if got := continuation.agentOf(view, writer); got != tc.want {
			t.Fatalf("first agent %x gave %v, want %v", tc.agent, got, tc.want)
		}
	}
	view.LogId = NewId()
	if got := continuation.agentOf(view, writer); got != (Id{}) {
		t.Fatalf("absent log gave %v", got)
	}
}
