//go:build !js && !ios_extension

package sidecar

import (
	"bytes"
	"encoding/binary"
	"runtime"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Measure the archive hook alone. The verified reader and its retained bodies are already live at
// the baseline. A vault with default retention archives nothing, regardless of the number of notes.
func TestRecordRetentionMarkWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	record := &SidecarRecord{reader: reader, writer: &recordWriter{clock: newRecordTestClock()}}
	retention := record.Retention()
	logId := Id{1}
	log := reader.readLog(logId)
	note := &protocol.CoordinationBody{Text: strings.Repeat("n", DefaultRecordBodySettings().CoordinationTextByteCount)}
	body, err := proto.Marshal(note)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 * evsTestWorkingSetByteCount / len(body) {
		id := Id{}
		binary.BigEndian.PutUint64(id[:], uint64(i+1))
		log.ordered = append(log.ordered, &RecordReadEntry{
			LogId: logId, EntryId: id, State: RecordEntryLive, Body: bytes.Clone(body),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindNote), Seq: uint64(i + 1)}},
		})
	}
	var archived []Id
	growth := evsHeapGrowthWhile(t, func() {
		archived = retention.mark(logId)
	})
	if len(archived) != 0 || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("mark archived %d ids and grew the heap by %d bytes", len(archived), growth)
	}
	// The previous mark took this snapshot of every entry before filtering by policy.
	var snapshot []*RecordReadEntry
	control := evsHeapGrowthWhile(t, func() {
		snapshot = reader.Entries(logId)
	})
	runtime.KeepAlive(snapshot)
	runtime.KeepAlive(record)
	if control <= evsTestWorkingSetByteCount {
		t.Fatalf("taking a copy of the entire log grew the heap by only %d bytes", control)
	}
}
