//go:build !js

// Where a config head keeps its files (owner decision 815): each file version the evs reader reads is a blob of its
// own whose budget is none, so all of it is in the sealed store, and the replay, the cache and every head answered
// hold its size, its SHA-256 and the blob. A blob that does not read is the head's unavailable file, never its absence,
// and marks the version, which the cache stops answering and the next read rebuilds; a blob is closed, its chunks
// removed, once nothing holds its version. A head made from bytes holds them, and a head derived from it shares what
// it does not change. It shares evs_config_head_working_set_test.go's helpers, so js, which builds neither, has none.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
)

// The chunk files of the blobs a store holds.
func evsConfigHeadTestBlobChunks(t *testing.T, store SidecarStore) []string {
	t.Helper()
	entries, err := blobStoreOf(store).List(blobDirectory)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names
}

// A network's settings read whole on a device that never read them, though every push of theirs was carried to this
// store by a move: a device that joins after it, or one whose kept log is gone, has nothing else to start from.
func TestEvsConfigHeadReadsPushesThatAMoveCarriedIn(t *testing.T) {
	ctx := context.Background()
	world := newEvsTestWorld(t)
	names := []byte("names from before the move")
	version, chain := evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, map[string][]byte{ConfigHeadNamesPath: names})
	world.carried = true
	_, reader := evsConfigHeadTestReader(t, world, newEvsReadWorkingSetReplies(t, world), newEvsTestStore(t))

	head, err := reader.ReadConfigHead(ctx, version, chain[:])
	if err != nil {
		t.Fatal(err)
	}
	if data, err := head.ReadFile(ConfigHeadNamesPath); err != nil || !bytes.Equal(data, names) {
		t.Fatalf("the names read %q, %v", data, err)
	}
}

func TestEvsConfigHeadKeepsEachFileInABlobOnDisk(t *testing.T) {
	ctx := context.Background()
	world := newEvsTestWorld(t)
	names, policy := []byte("names kept on disk"), []byte(`{"a policy kept on disk"}`)
	version, chain := evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, map[string][]byte{ConfigHeadNamesPath: names, ConfigHeadPolicyPath: policy})
	store := newEvsTestStore(t)
	replies := newEvsReadWorkingSetReplies(t, world)
	_, reader := evsConfigHeadTestReader(t, world, replies, store)

	head, err := reader.ReadConfigHead(ctx, version, chain[:])
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{ConfigHeadNamesPath: names, ConfigHeadPolicyPath: policy} {
		file := head.files[path]
		if file == nil || file.blob == nil || !file.blob.stored || file.blob.held != 0 || file.data != nil {
			t.Fatalf("%s is not kept on disk alone", path)
		}
		if data, err := head.ReadFile(path); err != nil || !bytes.Equal(data, want) {
			t.Fatalf("%s read %q, %v", path, data, err)
		}
	}
	if !head.HasFile(ConfigHeadNamesPath) || head.HasFile(ConfigHeadTagsPath) || head.ByteCount() != int64(len(names)+len(policy))+head.files[ConfigHeadGenesisPath].size {
		t.Fatal("the head does not tell its files from what it keeps of them")
	}
	if data, err := head.ReadFile(ConfigHeadTagsPath); err != nil || data != nil {
		t.Fatalf("a file the head holds none of read %q, %v", data, err)
	}

	// a blob that no longer reads is the file unavailable, and marks the version
	head.files[ConfigHeadNamesPath].blob.Close()
	if data, err := head.ReadFile(ConfigHeadNamesPath); !errors.Is(err, ErrConfigHeadUnavailable) || data != nil {
		t.Fatalf("a closed blob read %q, %v", data, err)
	}
	file, err := head.OpenFile(ConfigHeadNamesPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(file); !errors.Is(err, ErrConfigHeadUnavailable) {
		t.Fatalf("a closed blob streamed: %v", err)
	}
	file.Close()
	if !head.unreadable() {
		t.Fatal("the version whose blob failed is not marked")
	}

	// the cache no longer answers that head, and the next read rebuilds the version from evs into a blob of its own
	again, err := reader.ReadConfigHead(ctx, version, chain[:])
	if err != nil {
		t.Fatal(err)
	}
	if again == head || again.files[ConfigHeadNamesPath].blob == head.files[ConfigHeadNamesPath].blob {
		t.Fatal("the cache answered the head whose blob failed")
	}
	if data, err := again.ReadFile(ConfigHeadNamesPath); err != nil || !bytes.Equal(data, names) {
		t.Fatalf("the version read again reads %q, %v", data, err)
	}

	// a head derived from it shares the files it does not change, and holds the one it does
	edited, err := again.WithFile(ConfigHeadTagsPath, []byte("tags"))
	if err != nil {
		t.Fatal(err)
	}
	if edited.files[ConfigHeadPolicyPath] != again.files[ConfigHeadPolicyPath] || edited.files[ConfigHeadTagsPath].blob != nil {
		t.Fatal("the edited head copied a file it did not change, or keeps the one it did on disk")
	}
	if !edited.sameFile(again, ConfigHeadPolicyPath) || edited.sameFile(again, ConfigHeadTagsPath) || !configHeadsEqual(again, again) || configHeadsEqual(again, edited) {
		t.Fatal("the heads' files compare by their hashes as their bytes do")
	}

	// nothing holds either version once the heads, the cache and the replay let them go: each collection queues the
	// blobs' cleanups, which run as this goroutine yields
	head, again, edited, reader, file = nil, nil, nil, nil, nil
	chunks := evsConfigHeadTestBlobChunks(t, store)
	for attempt := 0; 0 < len(chunks) && attempt < 1000; attempt += 1 {
		runtime.GC()
		runtime.Gosched()
		chunks = evsConfigHeadTestBlobChunks(t, store)
	}
	if 0 < len(chunks) {
		t.Fatalf("%d blob chunks stay once nothing holds them", len(chunks))
	}
}

// Lose the first scratch chunk opened at the selected side of a durable pin. A new pin store reads
// the sealed pin file for the decision, so a value cached by the reader cannot arm this fault.
type evsConfigLogFaultStore struct {
	SidecarStore
	armed func() bool
	fired bool
}

func (self *evsConfigLogFaultStore) Open(name string) (io.ReadCloser, error) {
	if !self.fired && strings.HasPrefix(name, blobDirectory) && self.armed() {
		self.fired = true
		if err := self.SidecarStore.Remove(name); err != nil {
			return nil, err
		}
		return nil, ErrSidecarStoreFailed
	}
	return self.SidecarStore.Open(name)
}

// As with an unavailable payload after Pin, losing a transcript withholds the config head. Retry
// reconstructs from the original server log, even after losing all scratch and the client itself.
// A different log at the same version cannot replace the pinned history during recovery.
func TestEvsConfigHeadTranscriptFailureAroundDurablePin(t *testing.T) {
	ctx := t.Context()
	genesis := newTestConfigNet(t).signedGenesis
	names := []byte("pinned config names")
	world := newEvsTestWorld(t)
	version, chain := evsConfigHeadTestPush(t, world, genesis, map[string][]byte{ConfigHeadNamesPath: names})
	for _, afterPin := range []bool{false, true} {
		store := newEvsTestStore(t)
		reopen := func(source *evsTestWorld) (*evsTestClient, *EvsConfigHeadReader) {
			return evsConfigHeadTestReader(t, source, newEvsReadWorkingSetReplies(t, source), store)
		}
		durable := func() bool {
			pin, held, err := NewEvsPinStore(store, DefaultEvsSettings()).Pin(world.repoId, world.refId)
			if err != nil || held && (pin.Version != version || pin.Chain != chain) {
				t.Fatalf("durable pin afterPin=%t, held %t, error %v", afterPin, held, err)
			}
			return held
		}
		initial, reader := reopen(world)
		fault := &evsConfigLogFaultStore{SidecarStore: blobStoreOf(store), armed: func() bool { return durable() == afterPin }}
		// The pin store keeps its original durable store. Only this read's blob path sees the fault.
		initial.client.args.Store = fault
		subscriber := initial.client.subscriber
		id := evsTestId("config observer")
		subscriber.subscriptions[id] = &evsSubscriptionState{id: id, repoId: world.repoId}
		head, err := reader.ReadConfigHead(ctx, version, chain[:])
		if !fault.fired || head != nil || !errors.Is(err, ErrSidecarStoreFailed) || !errors.Is(err, ErrConfigHeadUnavailable) {
			t.Fatalf("afterPin=%t, lost scratch %t, got head %t, error %v", afterPin, fault.fired, head != nil, err)
		}
		if durable() != afterPin || reader.replay != nil || len(reader.cachedHeads) != 0 || len(evsConfigHeadTestBlobChunks(t, store)) != 0 {
			t.Fatalf("afterPin=%t, wrong pin or retained a partial replay, cache or scratch", afterPin)
		}
		mark := subscriber.refMarks[evsRefKey{repoId: world.repoId, refId: world.refId}]
		if !afterPin && mark != nil || afterPin && (mark == nil || !mark.owed || mark.versionStatements[version] == nil || mark.versionStatements[version].Chain != chain) {
			t.Fatalf("afterPin=%t, subscription did not match the verified pin", afterPin)
		}
		initial.client.Close()

		if afterPin {
			other := newEvsTestWorld(t)
			otherVersion, otherChain := evsConfigHeadTestPush(t, other, genesis, map[string][]byte{ConfigHeadNamesPath: []byte("another history")})
			if otherVersion != version || otherChain == chain {
				t.Fatal("the other log did not produce a fork at the same version")
			}
			fork, reject := reopen(other)
			served, err := reject.ReadConfigHead(ctx, version, chain[:])
			if served != nil || !errors.Is(err, ErrConfigHeadUnavailable) || len(fork.eventsOf(SidecarEventHeadAlarm)) == 0 || !durable() {
				t.Fatalf("fork recovery, got head %t, error %v", served != nil, err)
			}
			fork.client.Close()
		}

		before := world.logPageCount
		again, recovered := reopen(world)
		head, err = recovered.ReadConfigHead(ctx, version, chain[:])
		if err != nil || head == nil || world.logPageCount <= before || !durable() {
			t.Fatalf("afterPin=%t, recovery from a fresh log, got head %t, error %v", afterPin, head != nil, err)
		}
		if data, err := head.ReadFile(ConfigHeadNamesPath); err != nil || !bytes.Equal(data, names) {
			t.Fatalf("afterPin=%t, recovered another file, error %v", afterPin, err)
		}
		again.client.Close()
	}
}
