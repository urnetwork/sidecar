//go:build !ios_extension && !sidecar_http

// PAR-11. Both the hosted writer and the holder route must keep admitting
// locally durable turns while an earlier push is still waiting for an answer.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Hold a store response open until a test releases it or the pump stops.
type testSessionSlowStore struct {
	sidecar.RecordStreams
	started chan struct{}
	release chan struct{}
	once    sync.Once
	failure error
}

// Signal that the store holds a live push before accepting further turns.
func (self *testSessionSlowStore) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	self.once.Do(func() { close(self.started) })
	select {
	case <-self.release:
		return nil, self.failure
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Verify every node and its chain after twenty turns and a restart.
func TestSessionParallelTurnsRemainDurable(t *testing.T) {
	for _, kind := range []string{"hosted", "holder"} {
		t.Run(kind, func(t *testing.T) {
			world := newTestSessionJournalWorld(t, nil, nil)
			run := testSessionRun()
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			tap := world.device.tap
			slow := &testSessionSlowStore{RecordStreams: tap.RecordStreams, started: make(chan struct{}), release: make(chan struct{}), failure: errTestRecordEvsDown}
			if kind == "holder" {
				slow.failure = &sidecar.EvsHolderOfflineError{HolderId: sidecar.NewId(), Holder: "store", Since: world.world.clock.Now(), Err: sidecar.ErrStorageHolderOffline}
			}
			tap.RecordStreams = slow
			written := world.journalNodes(run, testSessionMessage("start", "", "system", "Start the task."))
			flushed := make(chan error, 1)
			go func() { flushed <- world.record.Flush(ctx) }()
			select {
			case <-slow.started:
			case err := <-flushed:
				t.Fatalf("the first push did not reach the store: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			for i := range 20 {
				key := fmt.Sprintf("step%d", i)
				result := world.journalNodes(run, testSessionMessage(key, written[len(written)-1].Key, "assistant", fmt.Sprintf("Completed step %d.", i)))
				if err := world.journal.TurnEnd(ctx, run.RunId); err != nil {
					t.Fatal(err)
				}
				if len(result) != 1 || result[0].Entry == nil || result[0].Entry.Seq != uint64(i+2) {
					t.Fatalf("turn %d did not journal in order", i)
				}
				written = append(written, result[0])
			}
			if len(world.world.storedEntries(world.device.sidecarId)) != 0 {
				t.Fatal("a newer entry passed the waiting push")
			}
			close(slow.release)
			if err := <-flushed; !errors.Is(err, slow.failure) || ctx.Err() != nil {
				t.Fatalf("turns waited on the outstanding push: %v", err)
			}
			tap.RecordStreams = slow.RecordStreams
			world.open(nil)
			nodes, _, entries := world.stored()
			if len(nodes) != len(written) || len(entries) != len(written) {
				t.Fatalf("after restart got %d nodes and %d entries for %d local records", len(nodes), len(entries), len(written))
			}
			for i, node := range written {
				body := nodes[node.NodeId]
				if body == nil || !bytes.Equal(body.GetChainSha256(), node.ChainSha256[:]) ||
					i > 0 && !bytes.Equal(body.GetParentNodeId(), written[i-1].NodeId.Bytes()) {
					t.Fatalf("turn %d did not keep its recorded chain", i)
				}
			}
		})
	}
}
