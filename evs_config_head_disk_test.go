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
