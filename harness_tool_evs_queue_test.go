//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A Harness's evs write while the store's holder is away.

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// R-HARN-13. While the device that holds the store is away a Harness's write waits in the write queue, reads back
// untrusted, takes a later write behind it by its queue_id, and lands once and in order when the holder is back. An
// approved import's write never queues.
func TestHarnessEvsWriteQueuesWhileTheHolderIsAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	stood := writer.commit(t, "notes.md", []byte("Monday\n"))
	world, _ := newHarnessEvsRepoWorld(t, writer.world.repoId, writer.repo)
	write := func(content, base string) (*harnessEvsWriteOut, error) {
		t.Helper()
		result, err := world.call(t, HarnessToolEvsWrite, fmt.Sprintf(`{"repo":%q,"path":"notes.md","content":%q,%s}`, writer.world.repoId, content, base))
		if err != nil {
			return nil, err
		}
		out := &harnessEvsWriteOut{}
		harnessDesignTestEnvelope(t, result, out)
		return out, nil
	}
	onStood := fmt.Sprintf(`"base_version":%d`, stood.PathVersion)
	writer.holder.goAway()
	first, err := write("Tuesday\n", onStood)
	if err != nil || first.Status != "queued" || first.QueueId == "" || first.QueueCount != 1 || first.Version != 0 || first.PushId != "" {
		t.Fatalf("a write with the holder away answered %+v, %v", first, err)
	}
	if world.run.Tainted() {
		t.Fatal("the write tainted its run")
	}

	result, err := world.call(t, HarnessToolEvsRead, fmt.Sprintf(`{"repo":%q,"path":"notes.md"}`, writer.world.repoId))
	if err != nil {
		t.Fatal(err)
	}
	read := &harnessEvsReadOut{}
	harnessDesignTestEnvelope(t, result, read)
	if read.State != "queued" || read.QueueId != first.QueueId || read.Version != 0 || read.TimeMillis != 0 || !world.run.Tainted() {
		t.Fatalf("the queued write reads back as %+v, tainted %t", read, world.run.Tainted())
	}

	if _, err := write("Wednesday\n", onStood); !errors.Is(err, errHarnessEvsConflict) {
		t.Fatalf("a write past the queued one answered %v", err)
	}
	if _, err := write("Wednesday\n", fmt.Sprintf(`"base_version":%d,"base_queue_id":%q`, stood.PathVersion, first.QueueId)); !errors.Is(err, errHarnessEvsQueueBase) {
		t.Fatalf("a write on two bases answered %v", err)
	}
	second, err := write("Wednesday\n", fmt.Sprintf(`"base_version":0,"base_queue_id":%q`, first.QueueId))
	if err != nil || second.Status != "queued" || second.QueueCount != 2 {
		t.Fatalf("a write on the queued one answered %+v, %v", second, err)
	}

	writer.holder.comeBack()
	writer.deliverAll(t, 1, false)
	queueIds := []Id{}
	for _, out := range []*harnessEvsWriteOut{first, second} {
		queueId, err := ParseId(out.QueueId)
		if err != nil {
			t.Fatal(err)
		}
		queueIds = append(queueIds, queueId)
	}
	writer.requireCommittedOnceInOrder(t, queueIds...)
	writer.requireRead(t, "notes.md", []byte("Wednesday\n"))

	writer.holder.goAway()
	plan := &harnessEvsWritePlan{repoId: writer.world.repoId, path: "notes.md", base: stood.PathVersion + 2, content: []byte("Thursday\n")}
	ctx := context.WithValue(t.Context(), evsExecutionCheckKey{}, func() error { return nil })
	if written, err := harnessEvsWriteFile(ctx, writer.repo, plan, nil, false, false); !errors.Is(err, ErrEvsHolderOffline) || writer.test.client.QueueCount() != 0 {
		t.Fatalf("an import's write with the holder away answered %+v, %v", written, err)
	}
}
