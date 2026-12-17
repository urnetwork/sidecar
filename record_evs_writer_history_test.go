//go:build !js && !ios_extension

package sidecar

import (
	"bytes"
	"errors"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An actual signed, owned RECORD ref as served by read and log, with no writer state at the reader.
func testRecordWriterHistory(t *testing.T) *evsTestWorld {
	t.Helper()
	world := newEvsTestWorld(t)
	world = world.otherRef(RecordStreamRefName(world.signer.sidecarId))
	world.owned = true
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_RECORD
	return world
}

// A fresh binding with a chosen maximum number of statements per log request.
func testRecordHistoryReader(t *testing.T, world *evsTestWorld, store SidecarStore, pageCount int) *RecordEvsStreams {
	t.Helper()
	reader := evsTestReaderThrough(t, world, world, store, world.gkm, world.signer.sidecarId)
	reader.client.settings.MovedFoldPageCount = pageCount
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: reader.client, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	return streams
}

// The third push is based on version one, on the other side of a log page. Even a genuine signature and an
// agreeing final head must not make a false base valid. That history must never become the local pin.
func TestRecordWriterHistoryChecksBasesAcrossPages(t *testing.T) {
	for _, name := range []string{"valid", "dishonest"} {
		func(t *testing.T) {
			t.Logf("case %v", name)
			world := testRecordWriterHistory(t)
			world.push(&evsTestChange{path: "e/0/0/1", content: []byte("first")})
			world.push(&evsTestChange{path: "e/0/0/2", content: []byte("second")})
			world.nextBaseVersion = 1
			world.push(&evsTestChange{path: "e/0/0/3", content: []byte("third")})
			last := world.commits[2]
			if name == "dishonest" {
				last.parsed.Push.BaseChain = world.commits[1].chain[:]
				last.parsed = evsTestResign(t, world.signer, last.parsed.Push)
				last.statement = last.parsed.Bytes
				last.chain = EvsChainNext(world.commits[1].chain, Id(last.parsed.Push.GetPushId()), last.parsed.Sha256)
			}
			streams := testRecordHistoryReader(t, world, newEvsTestStore(t), 2)
			counter, err := RecordStreamCounter(t.Context(), streams, world.repoId, world.signer.sidecarId)
			pin, found, pinErr := streams.client.pins.Pin(world.repoId, world.refId)
			if pinErr != nil {
				t.Fatal(pinErr)
			}
			if world.logPageCount != 2 {
				t.Fatalf("read %d log pages, want 2", world.logPageCount)
			}
			if name == "dishonest" {
				if !errors.Is(err, ErrEvsChainBroken) || found || counter != 0 {
					t.Fatalf("accepted false base, counter %d, pin %+v, error %v", counter, pin, err)
				}
			} else if err != nil || counter != 3 || !found || pin.Version != 3 || pin.Chain != last.chain {
				t.Fatalf("valid history, counter %d, pin %+v, error %v", counter, pin, err)
			}
		}(t)
	}
}

// Failing the statement spill prevents the pin. Failing the later change spill may leave a verified pin,
// but cannot release any writer state. Both failures must drop every scratch chunk and permit a fresh retry.
func TestRecordWriterHistorySpillFailureRetriesFromTheHead(t *testing.T) {
	world := testRecordWriterHistory(t)
	world.push(&evsTestChange{path: "e/0/0/1", content: []byte("first")})
	streams := testRecordHistoryReader(t, world, newEvsTestStore(t), 2)
	scratch := &blobTestFailingStore{SidecarStore: newEvsTestStore(t)}
	streams.store = scratch
	for allowed := range 3 {
		scratch.createsLeft = allowed
		counter, err := RecordStreamCounter(t.Context(), streams, world.repoId, world.signer.sidecarId)
		if allowed < 2 {
			if !errors.Is(err, errBlobTestStore) || counter != 0 {
				t.Fatalf("%d writes allowed, counter %d, error %v", allowed, counter, err)
			}
		} else if err != nil || counter != 1 {
			t.Fatalf("retry returned counter %d, error %v", counter, err)
		}
		if pin, found, err := streams.client.pins.Pin(world.repoId, world.refId); err != nil || found != (allowed > 0) {
			t.Fatalf("%d writes allowed, pin %+v, error %v", allowed, pin, err)
		}
		if held := blobTestChunkFiles(t, scratch); held != 0 {
			t.Fatalf("%d scratch chunks remained after %d writes allowed", held, allowed)
		}
	}
}

// A cold direct writer reads every version. Each authenticated payload is small, their combined metadata
// alone exceeds the working set. The previous replay retained all those payloads through the entry pass.
func TestRecordWriterColdHistoryWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := testRecordWriterHistory(t)
	writer := world.signer.sidecarId
	env := &RecordSealEnv{Chain: NewRecordChainStore(testRecordStore(t), writer), Sign: world.signer.sign}
	const versions = 192
	var newest *RecordSealedEntry
	var byteCount int
	for i := range versions {
		path, err := RecordStreamPath(uint64(i + 1))
		if err != nil {
			t.Fatal(err)
		}
		newest, err = RecordSeal(env, testRecordNoteArgs(world.repoId, path))
		if err != nil {
			t.Fatal(err)
		}
		slot := NewId()
		world.nextMetadata = bytes.Repeat([]byte{byte(i + 1)}, 48*1024)
		world.push(&evsTestChange{path: path, content: newest.EntryBytes(&slot, 0)})
		byteCount += len(world.commits[i].built.Payload)
	}
	if byteCount <= 2*evsTestWorkingSetByteCount {
		t.Fatalf("fixture contains only %d bytes", byteCount)
	}
	streams := testRecordHistoryReader(t, world, newEvsWriteWorkingSetStore(t).store, 8)
	var head *RecordChainHead
	var found bool
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		head, found, err = RecordStreamChainHead(t.Context(), streams, world.repoId, writer, world.signer.publicKey())
	})
	runtime.KeepAlive(world)
	runtime.KeepAlive(env)
	runtime.KeepAlive(streams)
	if err != nil || !found || head.Seq != versions || head.Leaf != newest.Leaf {
		t.Fatalf("cold writer head %+v, found %t, error %v", head, found, err)
	}
	if growth > evsTestWorkingSetByteCount {
		t.Fatalf("cold writer replay of %d bytes grew the live heap by %d bytes", byteCount, growth)
	}
	t.Logf("cold writer replay of %d bytes grew the live heap by %d bytes", byteCount, growth)
}
