//go:build !ios_extension && !js && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Use the same unwrapped OS backend the binding selects.
func recordInitialDisk(t *testing.T) SidecarStore {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	return storeOf(t, instance, testNetworkId, evsComponentName)
}

// Both readers see the same signed history. A later push contributes only a body listing.
func TestRecordInitialReplayMatchesCollector(t *testing.T) {
	world := testRecordWriterHistory(t)
	world.push(
		&evsTestChange{path: "e/0/0/2", content: []byte("second")},
		&evsTestChange{path: "e/0/0/1", content: []byte("first")},
	)
	world.push(&evsTestChange{path: "s/0/0/1", content: []byte("listed")})
	world.push(&evsTestChange{path: "e/0/0/3", content: []byte("third")})
	store := recordInitialDisk(t)
	streams := testRecordHistoryReader(t, world, store, 2)
	writer := world.signer.sidecarId
	staged, err := streams.initialVersions(t.Context(), streams, world.repoId, writer)
	if err != nil || staged == nil {
		t.Fatalf("stage returned %T, %v", staged, err)
	}
	defer staged.close()
	versions, err := streams.ReadStream(t.Context(), world.repoId, writer, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseRecordStreamVersions(versions)
	if len(versions) != 3 || len(versions[1].Bodies) != 1 || len(versions[1].Entries) != 0 {
		t.Fatalf("unexpected collected versions %v", versions)
	}
	index := 0
	var loan BlobSource
	ahead, err := staged.walk(t.Context(), func(got *RecordStreamVersion, entries []BlobSource) (bool, error) {
		if index >= len(versions) {
			t.Fatal("extra version")
		}
		want := *versions[index]
		if len(entries) != len(want.Entries) || len(entries) != len(got.Entries) {
			t.Fatalf("wrong count at %d", index)
		}
		for i, entry := range want.Entries {
			if got.Entries[i].Path != entry.Path || got.Entries[i].Entry != nil {
				t.Fatalf("wrong borrowed entry at %d, %d", index, i)
			}
			data, err := RecordStreamBytes(entry.Entry)
			if err != nil {
				t.Fatal(err)
			}
			loan = entries[i]
			have, err := RecordStreamBytes(loan)
			if err != nil || !bytes.Equal(data, have) {
				t.Fatalf("wrong bytes at %d, %d, %v", index, i, err)
			}
		}
		left := *got
		left.Entries, want.Entries = nil, nil
		if !reflect.DeepEqual(left, want) {
			t.Fatalf("metadata mismatch at %d", index)
		}
		index++
		return false, nil
	})
	if err != nil || ahead || index != len(versions) {
		t.Fatalf("walk stopped at %d with ahead %t and error %v", index, ahead, err)
	}
	if err := staged.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := loan.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("borrow outlived replay, %v", err)
	}
	if data, err := RecordStreamBytes(versions[0].Entries[0].Entry); err != nil || string(data) != "first" {
		t.Fatalf("collector lost its own blob, %v", err)
	}
}

// A valid prefix followed by an unserved segment never produces a cursor. A fresh read can retry.
func TestRecordInitialReplayTerminalFailure(t *testing.T) {
	world := testRecordWriterHistory(t)
	world.push(&evsTestChange{path: "e/0/0/1", content: []byte("first")})
	world.push(&evsTestChange{path: "e/0/0/2", content: []byte("last"), segment: true})
	store := recordInitialDisk(t)
	streams := testRecordHistoryReader(t, world, store, 2)
	world.stateLock.Lock()
	world.missingObjects = true
	world.stateLock.Unlock()
	staged, err := streams.stageInitialVersions(t.Context(), world.repoId, world.signer.sidecarId)
	if staged != nil || !errors.Is(err, ErrEvsObjectMissing) || blobTestChunkFiles(t, store) != 0 {
		t.Fatalf("bad partial result %T, %v", staged, err)
	}
	world.stateLock.Lock()
	world.missingObjects = false
	world.stateLock.Unlock()
	staged, err = streams.stageInitialVersions(t.Context(), world.repoId, world.signer.sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	visits := 0
	ahead, err := staged.walk(t.Context(), func(*RecordStreamVersion, []BlobSource) (bool, error) {
		visits++
		return true, nil
	})
	if err != nil || !ahead || visits != 1 {
		t.Fatalf("ahead stopped after %d visits with %v", visits, err)
	}
	if err := staged.close(); err != nil || blobTestChunkFiles(t, store) != 0 {
		t.Fatalf("closing retry, %v", err)
	}
}

// The candidate slot order must survive. Removal-only changes need no reconstruction. The
// restored entry bytes and token order are independent of the lifetime of the checked payload.
func TestRecordInitialReplayCheckedInputs(t *testing.T) {
	replay := newRecordReplayTest(t)
	store := newEvsTestStore(t)
	stage := newRecordInitialReplay(store)
	defer stage.close()
	a, b := Id{1}, Id{2}
	file := replay.file("e/0/0/2", 0, 1)
	want := bytes.Clone(file.EntryVersion)
	payload := &EvsCheckedPayload{
		NewObjects: []*EvsNewObject{
			{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT, Id: a[:]},
			{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT, Id: b[:]},
		},
		Changes: []*EvsCheckedChange{file, {Change: &protocol.EvsChange{}}},
	}
	if err := stage.keep(t.Context(), 4, payload); err != nil {
		t.Fatal(err)
	}
	clear(file.EntryVersion)
	clear(file.TokenPath)
	clear(a[:])
	if err := stage.rewind(); err != nil {
		t.Fatal(err)
	}
	got, err := stage.next(t.Context(), 4)
	if err != nil || len(got.NewObjects) != 2 || recordIdOf(got.NewObjects[0].Id) != (Id{1}) || recordIdOf(got.NewObjects[1].Id) != b {
		t.Fatalf("lost slot candidates, %v", err)
	}
	seen := 0
	for change, err := range stage.writes(t.Context(), got) {
		if err != nil || !bytes.Equal(change.EntryVersion, want) || !bytes.Equal(change.TokenPath.Bytes(), replay.tokens("e/0/0/2").Bytes()) {
			t.Fatalf("lost checked write, %v", err)
		}
		seen++
	}
	if seen != 1 {
		t.Fatalf("replayed %d writes", seen)
	}
	if err := stage.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := stage.close(); err != nil || blobTestChunkFiles(t, store) != 0 {
		t.Fatalf("empty transcript cleanup, %v", err)
	}
}

// No local probe starts for an unqualified store or a wrapper. A fresh empty head owns an
// empty, readable transcript without taking any payload or changing the stream replay cache.
func TestRecordInitialReplaySelectionAndEmpty(t *testing.T) {
	world := testRecordWriterHistory(t)
	osStore := recordInitialDisk(t)
	streams := testRecordHistoryReader(t, world, osStore, 2)
	wrapper := &struct{ *RecordEvsStreams }{RecordEvsStreams: streams}
	if got, err := streams.initialVersions(t.Context(), wrapper, world.repoId, world.signer.sidecarId); got != nil || err != nil {
		t.Fatalf("accepted a wrapper, %T %v", got, err)
	}
	memory := &RecordEvsStreams{store: &sealedStore{instance: &SidecarInstance{backend: NewSidecarMemoryBackend()}}}
	if got, err := memory.initialVersions(t.Context(), memory, world.repoId, world.signer.sidecarId); got != nil || err != nil {
		t.Fatalf("accepted heap storage, %T %v", got, err)
	}
	stage, err := streams.initialVersions(t.Context(), streams, world.repoId, world.signer.sidecarId)
	if err != nil || stage == nil {
		t.Fatalf("empty stream, %T %v", stage, err)
	}
	defer stage.close()
	ahead, err := stage.walk(t.Context(), func(*RecordStreamVersion, []BlobSource) (bool, error) {
		t.Fatal("visited an empty stream")
		return false, nil
	})
	if err != nil || ahead || len(streams.streamKeyReplays) != 0 {
		t.Fatalf("empty replay had effects, %v", err)
	}
}

// The input blob is transferred before writing the first byte. Every failure must release it
// and remove partial chunks. A successful long entry is a borrowed section across chunk edges.
func TestRecordInitialReplayOwnsInput(t *testing.T) {
	for allowed := range 4 {
		store := &blobTestFailingStore{SidecarStore: blobStoreOf(newEvsTestStore(t)), createsLeft: allowed}
		stage := newRecordInitialReplay(store)
		if err := stage.rewind(); err != nil {
			t.Fatal(err)
		}
		data := bytes.Repeat([]byte{23}, 2*blobChunkByteCount+15)
		input := BlobOf(data)
		err := stage.entry(t.Context(), 9, input)
		if _, readErr := input.ReadAt(make([]byte, 1), 0); !errors.Is(readErr, ErrBlobClosed) {
			t.Fatalf("input retained after %d creates", allowed)
		}
		if err == nil {
			err = stage.end(&RecordStreamVersion{
				Version: 9, Chain: make([]byte, 32), AuthPin: &bridge.AuthPin{Version: 7, Chain: make([]byte, 32)},
			})
		}
		if err == nil {
			err = stage.seal(t.Context())
		}
		if allowed < 3 {
			if !errors.Is(err, errBlobTestStore) {
				t.Fatalf("allowed %d creates, got %v", allowed, err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			// Once the initial read has returned, canceled context must not bypass a local
			// failure. The next walk must still finish cleanly when the visitor succeeds.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = stage.walk(ctx, func(_ *RecordStreamVersion, entries []BlobSource) (bool, error) {
				got, err := RecordStreamBytes(entries[0])
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("cross-chunk replay, %v", err)
				}
				return false, errBlobTestStore
			})
			if err != errBlobTestStore {
				t.Fatalf("visitor error changed, %v", err)
			}
			_, err = stage.walk(ctx, func(*RecordStreamVersion, []BlobSource) (bool, error) {
				return false, nil
			})
			if err != nil {
				t.Fatalf("clean end changed, %v", err)
			}
		}
		if err := stage.close(); err != nil || blobTestChunkFiles(t, store) != 0 {
			t.Fatalf("cleanup after %d creates, %v", allowed, err)
		}
	}
}
