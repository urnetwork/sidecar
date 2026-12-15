//go:build !ios_extension && !sidecar_http && !js

// A live run's hold uses one reader snapshot and keeps only run dependencies across status calls.
package sidecar

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A vault already read, with no background sync.
func testSessionHoldStorage() (*SessionStorage, *recordReadLog) {
	auth := &testRecordVaultAuth{fuzzRecordAuth: &fuzzRecordAuth{writerId: NewId(), logId: NewId()}, memberId: NewId()}
	writer := &recordWriter{sidecarId: auth.writerId, authFunc: func() RecordAuthView { return auth }}
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	return &SessionStorage{record: &SidecarRecord{writer: writer, reader: reader}}, reader.readLog(auth.logId)
}

// A status lookup that can change the vault before answering.
type testSessionHoldStatus func(agentId Id, runId Id) (AgentState, error)

func (self testSessionHoldStatus) RunState(ctx context.Context, agentId Id, runId Id) (AgentState, error) {
	return self(agentId, runId)
}

// A failed status lookup keeps the run and its original continuation. A change during the lookup
// takes effect at the next pass, and blobs stay outside the hold.
func TestSessionLiveHoldSnapshot(t *testing.T) {
	storage, log := testSessionHoldStorage()
	run, agent, first, next := NewId(), NewId(), NewId(), NewId()
	row := func(kind RecordKind, runId Id) *RecordReadEntry {
		return &RecordReadEntry{Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(kind), RunId: runId.Bytes()}}}
	}
	link := func(to Id) []byte {
		body, err := proto.Marshal(&protocol.ContextBody{Stage: 2, ContinuesRunId: to.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	node := row(RecordKindSessionEntry, run)
	node.Header.Header.AgentId = agent.Bytes()
	restatement := row(RecordKindContext, run)
	restatement.Body = link(first)
	blob := row(RecordKindSessionBlob, run)
	oldNode, newNode := row(RecordKindSessionEntry, first), row(RecordKindSessionEntry, next)
	log.ordered = []*RecordReadEntry{node, blob, oldNode, newNode, restatement}
	replacement := link(next)
	calls := 0
	storage.live = testSessionHoldStatus(func(agentId Id, runId Id) (AgentState, error) {
		if agentId != agent || runId != run {
			t.Fatal("status lookup for another run or agent")
		}
		reader := storage.record.reader
		if !reader.stateLock.TryLock() {
			t.Fatal("status lookup ran under the reader lock")
		}
		defer reader.stateLock.Unlock()
		calls += 1
		copy(restatement.Body, replacement)
		return "", errors.New("status unavailable")
	})
	for pass := range 2 {
		hold, err := storage.LiveHold(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if calls != pass+1 || !hold(node) || hold(blob) || hold(oldNode) != (pass == 0) || hold(newNode) != (pass == 1) {
			t.Fatalf("pass %d lost the original path or held an unrelated entry", pass)
		}
	}
}

// The reader already holds many signed headers for a single run. Even a copy filtered to just
// session entries would exceed the bound.
func TestSessionLiveHoldWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	storage, log := testSessionHoldStorage()
	run, agent := NewId(), NewId()
	storage.live = testSessionHoldStatus(func(agentId Id, runId Id) (AgentState, error) {
		return AgentStateWorking, nil
	})
	const count = 16 * 1024
	for i := range count {
		log.ordered = append(log.ordered, &RecordReadEntry{
			EntryId: Id{byte(i >> 8), byte(i)}, SignedBytes: make([]byte, 512),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(RecordKindSessionEntry), RunId: run.Bytes(), AgentId: agent.Bytes(),
			}},
		})
	}
	valid := true
	growth := evsHeapGrowthWhile(t, func() {
		for range 8 {
			hold, err := storage.LiveHold(t.Context())
			valid = valid && err == nil && hold(log.ordered[0])
		}
	})
	if !valid || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("live hold valid %v, heap growth %d", valid, growth)
	}
	var snapshot []*RecordReadEntry
	control := evsHeapGrowthWhile(t, func() {
		snapshot = storage.record.reader.Entries(log.logId)
	})
	runtime.KeepAlive(snapshot)
	runtime.KeepAlive(storage)
	if control <= evsTestWorkingSetByteCount {
		t.Fatalf("full reader snapshot grew the heap by only %d bytes", control)
	}
}
