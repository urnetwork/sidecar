//go:build sidecar_testhooks && !sidecar_http

package sidecar_test

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// A newer cached ref cannot hide an earlier signed commit whose sequence is already published. A reader
// that still reads the older cached head keeps its other progress and retries after reconnecting.
func TestDirectorySyncReplaysCommitDuringHeadCacheLag(t *testing.T) {
	world := newTestDirectoryWorldOn(t, testDirectoryOnEvs, nil)
	a, b, unchanged := world.writer(), world.writer(), world.writer()
	world.publish()
	for _, writer := range []*testDirectoryWriter{a, b, unchanged} {
		writer.push(1)
	}
	reader := world.reader(nil)
	reader.mustSync(t)
	checkpoint := func() *sidecar.DirectoryStoreState {
		t.Helper()
		store := sidecar.NewDirectoryStore(reader.store)
		if err := store.Load(world.directoryId); err != nil {
			t.Fatal(err)
		}
		return store.State()
	}
	before := checkpoint()
	if before.Sequence == 0 || len(reader.client.Entries()) != 3 {
		t.Fatalf("the first sync holds %d entries at sequence %d", len(reader.client.Entries()), before.Sequence)
	}
	cards := world.cardsFor(world.readerId)
	list := func(ctx context.Context, movedAfter uint64) *sidecar.DirectoryRefListing {
		t.Helper()
		listing, err := cards.Refs(ctx, world.directoryId, movedAfter)
		if err != nil {
			t.Fatal(err)
		}
		return listing
	}
	steady := list(t.Context(), before.Sequence)
	if steady.All || len(steady.Refs) != 0 || steady.Sequence != before.Sequence {
		t.Fatalf("idle listing at %d: %+v", before.Sequence, steady)
	}

	// The existing record world waits for all Step8s before returning push replies, so append both
	// through the normal authenticated path in the background and wait for their own cache barriers.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	aRef, err := world.evs.clients[world.readerId].Repo(world.directoryId).RefIdOf(ctx, sidecar.RecordStreamRefName(a.sidecarId))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	bRef, err := world.evs.clients[world.readerId].Repo(world.directoryId).RefIdOf(ctx, sidecar.RecordStreamRefName(b.sidecarId))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	repoKey := sidecar.EvsKeyId(world.directoryId)
	aKey, bKey := repoKey+":"+sidecar.EvsKeyId(aRef), repoKey+":"+sidecar.EvsKeyId(bRef)
	aHeld, bCached, resume := make(chan struct{}), make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		switch {
		case name == evsservice.BarrierHeadCacheWriteBefore && key == aKey:
			close(aHeld)
			<-resume
		case name == evsservice.BarrierHeadCacheWriteAfter && key == bKey:
			close(bCached)
		}
	}})
	var appends sync.WaitGroup
	t.Cleanup(func() {
		release()
		sidecar.SetTestHooks(nil)
		cancel()
		done := make(chan struct{})
		go func() {
			appends.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("signed appends did not return after the cache hold was released")
		}
	})
	type outcome struct {
		commit *sidecar.RecordStreamCommit
		err    error
	}
	appendPush := func(writer *testDirectoryWriter) <-chan outcome {
		t.Helper()
		push := writer.sealPush()
		streams := world.streamsFor(writer.sidecarId)
		result := make(chan outcome, 1)
		appends.Go(func() {
			commit, err := streams.Append(ctx, world.directoryId, push)
			result <- outcome{commit: commit, err: err}
		})
		return result
	}
	waitFor := func(ready <-chan struct{}, result <-chan outcome) {
		t.Helper()
		select {
		case <-ready:
		case out := <-result:
			t.Fatalf("append returned before its cache barrier: %+v %v", out.commit, out.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	aResult := appendPush(a)
	waitFor(aHeld, aResult)
	aSequence, err := evsservice.ReadPushSequence(ctx, world.evs.host.Redis, world.directoryId)
	if err != nil || aSequence <= before.Sequence {
		t.Fatalf("A's allocated sequence %d after %d: %v", aSequence, before.Sequence, err)
	}
	bResult := appendPush(b)
	waitFor(bCached, bResult)

	lagged := list(ctx, before.Sequence)
	checkLag := func(listing *sidecar.DirectoryRefListing) {
		t.Helper()
		if !listing.All || len(listing.Refs) != 3 || listing.Sequence <= aSequence {
			t.Fatalf("the listing during cache lag: %+v", listing)
		}
		refs := map[sidecar.Id]*sidecar.DirectoryRef{}
		for _, ref := range listing.Refs {
			refs[ref.WriterSidecarId] = ref
		}
		gotA, gotB, gotUnchanged := refs[a.sidecarId], refs[b.sidecarId], refs[unchanged.sidecarId]
		if gotA == nil || gotA.Version != 2 || gotA.Sequence != 0 ||
			gotB == nil || gotB.Version != 2 || gotB.Sequence <= aSequence ||
			gotUnchanged == nil || gotUnchanged.Version != 1 || gotUnchanged.Sequence == 0 {
			t.Fatalf("lagged, published and unchanged refs: %+v %+v %+v", gotA, gotB, gotUnchanged)
		}
	}
	checkLag(lagged)
	checkLag(list(ctx, lagged.Sequence))

	if err := reader.client.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	partial := checkpoint()
	if partial.Sequence != 0 || partial.StreamVersions[a.sidecarId] != 1 ||
		partial.StreamVersions[b.sidecarId] != 2 || partial.StreamVersions[unchanged.sidecarId] != 1 {
		t.Fatalf("the checkpoint after reading a stale head: %+v", partial)
	}
	release()
	for _, result := range []<-chan outcome{aResult, bResult} {
		select {
		case out := <-result:
			if out.err != nil || out.commit == nil || out.commit.Version != 2 {
				t.Fatalf("signed append result: %+v %v", out.commit, out.err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	restarted, err := sidecar.NewDirectoryClient(&sidecar.DirectoryClientArgs{
		SidecarId:  world.readerId,
		Store:      reader.store,
		Cards:      world.restartedCardsFor(world.readerId),
		Streams:    func() sidecar.RecordStreams { return world.streamsFor(world.readerId) },
		Auth:       world.directoryView,
		RecordAuth: world.recordView,
		Clock:      world.clock,
		Settings:   sidecar.DefaultSidecarSettings().Directory,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	after := checkpoint()
	if after.Sequence != lagged.Sequence || after.StreamVersions[a.sidecarId] != 2 ||
		after.StreamVersions[b.sidecarId] != 2 || after.StreamVersions[unchanged.sidecarId] != 1 {
		t.Fatalf("the resumed checkpoint: %+v", after)
	}
	for _, entry := range restarted.Entries() {
		header := entry.Header.Header
		if header.GetSeq() != 2 || !bytes.Equal(header.GetWriterSidecarId(), a.sidecarId.Bytes()) {
			continue
		}
		body := &protocol.CoordinationBody{}
		if err := proto.Unmarshal(entry.Body, body); err != nil || body.GetText() != "a note in the directory" ||
			entry.State != sidecar.RecordEntryLive || len(entry.SignedBytes) == 0 {
			t.Fatalf("the replayed signed note: state %s, body %q, error %v", entry.State, body.GetText(), err)
		}
		return
	}
	t.Fatal("the reopened copy did not verify A's second signed note")
}
