//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The write queue's working set (§11.15's 4 MiB working set, R-EVS-14; owner decisions 814 and 815; FS-130's 3 GiB of
// queued writes): a 12 MiB write queued away from the holder, its content copied from the caller into the write's
// blob and from there into the cache as the queue's chunks, and its delivery once the holder is back, each chunk read
// back and checked into the write's one blob budget, sealed, uploaded and posted, each grow the heap by less than
// evsTestWorkingSetByteCount: no queued content is held whole in memory. The writer's sealed store is on disk and evs
// is the write tests' stand-in (newEvsWriteWorkingSetWriter), which keeps no segment it takes. It runs in a
// stopped-world child (evsHeapProbeInChild); a working-set test, deferred from the correctness runs.

package sidecar

import (
	"context"
	"testing"
)

func TestEvsQueueWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	writer, evs, _ := newEvsWriteWorkingSetWriter(t)
	// a queued write names its store by the holder and its Genesis, so the holder has one, as newEvsQueueTestWriter's
	holder := &evsQueueTestHolder{next: &evsTestTransport{handler: evs}, holderId: evsTestId("holder"), genesis: [32]byte{1}}
	queueWriter := &evsQueueTestWriter{evsTestWriter: writer, holder: holder}
	queueWriter.hold(t)
	holder.goAway()
	const path = "queued.bin"
	writer.server.know(path)
	content := newEvsWriteWorkingSetContent("queued", 12*1024*1024+321)

	var result *EvsWriteResult
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		result, err = writer.repo.Write(ctx, &EvsWriteArgs{Path: path, Content: content.reader(), Size: content.Size()})
	})
	if err != nil || result.Queued == nil {
		t.Fatalf("the queued write: %+v, %v", result, err)
	}
	t.Logf("queuing %d bytes grew the heap %d bytes", content.Size(), growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Fatalf("queuing %d bytes grew the heap %d bytes", content.Size(), growth)
	}
	if usage, err := writer.test.client.CacheUsage(); err != nil || usage.QueuedByteCount < content.Size() {
		t.Fatalf("the cache holds %+v of the queue, %v", usage, err)
	}

	holder.comeBack()
	growth = evsHeapGrowthWhile(t, func() {
		err = writer.test.client.DeliverQueue(ctx)
	})
	if err != nil {
		t.Fatalf("the delivery: %v", err)
	}
	t.Logf("delivering %d bytes grew the heap %d bytes", content.Size(), growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Fatalf("delivering %d bytes grew the heap %d bytes", content.Size(), growth)
	}
	queueWriter.requireCommittedOnceInOrder(t, result.Queued.QueueId)
}
