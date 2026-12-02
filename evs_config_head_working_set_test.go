//go:build !js

// The config head's working set (owner decision 815; §11.15's evs working set row, R-EVS-14: never a whole file over
// 1 MiB in RAM, and at most 4 MiB in the iOS app process): a head's files are streamed from disk and never held, and
// its fold history is walked one fold at a time.
//
//	reader   a head of five files of 8 to 16 MiB, 60 MiB in all, each 4 MiB chunk records as a writer keeps a file
//	         that large, read over evs onto a sealed store on disk and held by the head, the reader's cache and its
//	         replay, read again from the cache, and each file streamed back from disk, by SHA-256 the bytes pushed,
//	         grows the heap by less than evsTestWorkingSetByteCount
//	history  a head of 48 folds of about 1 MiB each, walked by the anchor's check and by AclNewestRepoVersioning,
//	         grows the heap by less than evsTestWorkingSetByteCount, where taking every record at once holds them all
//
// evs is the stand-in (evs_world_test.go), its replies rendered by a warm-up read and served from there
// (evsReadWorkingSetReplies), so the stand-in's own buffers count against nothing. It streams through files, which js
// has none of.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"runtime"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// byteCount bytes of a config file at path, drawn from a ChaCha8 stream the path seeds.
func evsConfigHeadTestContent(t *testing.T, path string, byteCount int) []byte {
	t.Helper()
	content := make([]byte, byteCount)
	if _, err := io.ReadFull(rand.NewChaCha8(sha256.Sum256([]byte("config head on disk "+path))), content); err != nil {
		t.Fatal(err)
	}
	return content
}

// Pushes a head of the genesis and the files given, and answers its version and chain value: the root's rows, the
// genesis inline and each file in a segment in one push, then each file past EvsChunked as a writer keeps it (§11.7's
// large files), 4 MiB chunk records each in a segment, in a push of its own.
func evsConfigHeadTestPush(t *testing.T, world *evsTestWorld, signedGenesis []byte, files map[string][]byte) (uint64, [sha256.Size]byte) {
	t.Helper()
	paths := slices.Sorted(maps.Keys(files))
	changes := []*evsTestChange{
		{path: "", children: append([]string{ConfigHeadGenesisPath}, paths...)},
		{path: ConfigHeadGenesisPath, content: signedGenesis},
	}
	chunked := []string{}
	for _, path := range paths {
		if EvsChunked(uint64(len(files[path]))) {
			chunked = append(chunked, path)
			continue
		}
		changes = append(changes, &evsTestChange{path: path, content: files[path], segment: true})
	}
	world.push(changes...)
	keys := evsTestKeys(t, world.repoId, world.generation)
	for _, path := range chunked {
		content, fileId := files[path], NewEvsSlotId()
		locators := []*protocol.EvsLocator{}
		for _, chunk := range evsChunkBounds(int64(len(content))) {
			body := content[chunk.Offset : chunk.Offset+chunk.Length]
			header := evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHUNK, world.generation, body)
			locators = append(locators, world.segmentRecord(keys, fileId, header, body))
		}
		world.pushEntry(path, func(pushId Id, baseVersion uint64, version uint64) []byte {
			return world.chainEntry(content, fileId, locators, pushId, baseVersion, version)
		})
	}
	return world.head()
}

// A config head reader of world over replies, on store.
func evsConfigHeadTestReader(t *testing.T, world *evsTestWorld, replies *evsReadWorkingSetReplies, store SidecarStore) (*evsTestClient, *EvsConfigHeadReader) {
	t.Helper()
	test := evsReadWorkingSetReader(t, world, replies, store)
	reader, err := NewEvsConfigHeadReader(&EvsConfigHeadReaderArgs{Repo: test.client.Repo(world.repoId)})
	if err != nil {
		t.Fatal(err)
	}
	return test, reader
}

// Each path of head, streamed from wherever the head keeps it into its SHA-256.
func evsConfigHeadTestDigests(head *ConfigHead, paths []string) (map[string][sha256.Size]byte, error) {
	digests := map[string][sha256.Size]byte{}
	for _, path := range paths {
		file, err := head.OpenFile(path)
		if err != nil {
			return nil, err
		}
		if file == nil {
			return nil, fmt.Errorf("the head holds no %s", path)
		}
		digest := sha256.New()
		_, err = io.Copy(digest, file)
		file.Close()
		if err != nil {
			return nil, err
		}
		digests[path] = [sha256.Size]byte(digest.Sum(nil))
	}
	return digests, nil
}

// Owner decision 815: reading a head of 60 MiB of files and holding it, then reading every file of it back, never
// grows the heap by evsTestWorkingSetByteCount.
func TestEvsConfigHeadReadWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	world := newEvsTestWorld(t)
	signedGenesis := newTestConfigNet(t).signedGenesis
	byteCounts := map[string]int{
		ConfigHeadPolicyPath: 8 << 20,
		ConfigHeadTagsPath:   10 << 20,
		ConfigHeadRulesPath:  12 << 20,
		ConfigHeadNamesPath:  14 << 20,
		ConfigHeadLabelsPath: 16 << 20,
	}
	paths := slices.Sorted(maps.Keys(byteCounts))
	want := map[string][sha256.Size]byte{}
	totalByteCount := 0
	version, chain := func() (uint64, [sha256.Size]byte) {
		files := map[string][]byte{}
		for path, byteCount := range byteCounts {
			files[path] = evsConfigHeadTestContent(t, path, byteCount)
			want[path] = sha256.Sum256(files[path])
			totalByteCount += byteCount
		}
		return evsConfigHeadTestPush(t, world, signedGenesis, files)
	}()

	// a warm-up reader renders every reply the measured one asks for, on a store in memory
	replies := newEvsReadWorkingSetReplies(t, world)
	warm, warmReader := evsConfigHeadTestReader(t, world, replies, newEvsTestStore(t))
	warmHead, err := warmReader.ReadConfigHead(ctx, version, chain[:])
	if err != nil {
		t.Fatalf("warming up: %v", err)
	}
	if digests, err := evsConfigHeadTestDigests(warmHead, paths); err != nil || !maps.Equal(digests, want) {
		t.Fatalf("warming up read other files: %v", err)
	}
	replies.render(false)

	store := evsReadWorkingSetDiskStore(t)
	_, reader := evsConfigHeadTestReader(t, world, replies, store)
	var head *ConfigHead
	var read map[string][sha256.Size]byte
	var readErr error
	growth := evsHeapGrowthWhile(t, func() {
		if head, readErr = reader.ReadConfigHead(ctx, version, chain[:]); readErr != nil {
			return
		}
		var again *ConfigHead
		if again, readErr = reader.ReadConfigHead(ctx, version, chain[:]); readErr == nil && again != head {
			readErr = errors.New("the second read did not answer the cached head")
		}
		if readErr == nil {
			read, readErr = evsConfigHeadTestDigests(head, paths)
		}
	})
	runtime.KeepAlive(world)
	runtime.KeepAlive(replies)
	runtime.KeepAlive(warm)
	runtime.KeepAlive(warmHead)
	if readErr != nil {
		t.Fatal(readErr)
	}
	t.Logf("reading and holding a head of %d bytes, then streaming its files back, grew the heap by at most %d bytes", totalByteCount, growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the head's read grew the heap by %d bytes, past %d", growth, evsTestWorkingSetByteCount)
	}
	if !maps.Equal(read, want) {
		t.Error("the head's files read back as other bytes")
	}
	runtime.KeepAlive(head)
	runtime.KeepAlive(reader)
}

// Owner decision 815: walking a head's 48 folds of about 1 MiB each, by the anchor's check and by
// AclNewestRepoVersioning, never grows the heap by evsTestWorkingSetByteCount; taking all 48 MiB of records at once
// would.
func TestConfigHeadHistoryWalkWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const foldCount, recordCount, bodyByteCount = 48, 1024, 1000
	signedGenesis := newTestConfigNet(t).signedGenesis
	files := map[string][]byte{ConfigHeadGenesisPath: signedGenesis}
	body := make([]byte, bodyByteCount)
	random := rand.NewChaCha8(sha256.Sum256([]byte("config head history walk")))
	n := uint64(0)
	for index := uint64(1); index <= foldCount; index += 1 {
		fold := &protocol.ConfigFold{After: n, FoldedThrough: n + recordCount}
		for range recordCount {
			n += 1
			random.Read(body)
			record := &protocol.ConfigRecord{N: n, TimeMs: testConfigStartMs + int64(n), Kind: bridge.AuthEntryKindTick, Body: slices.Clone(body)}
			if n%2 == 0 {
				id := sha256.Sum256(record.Body)
				record.Kind, record.Id = bridge.AuthEntryKindStatement, id[:]
			}
			fold.Records = append(fold.Records, record)
		}
		foldBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(fold)
		if err != nil {
			t.Fatal(err)
		}
		files[ConfigFoldPath(index)] = foldBytes
	}
	head, err := NewConfigHead(files)
	if err != nil {
		t.Fatal(err)
	}
	files = nil
	check := &ConfigHeadCheck{
		Header:       &bridge.ProjectionHeader{FoldedThrough: n},
		GenesisChain: bridge.GenesisChain(signedGenesis),
		// no entry held, so every record is chained from the genesis and none compared
		FoldedFrom: n + 2,
	}
	for _, walk := range []struct {
		name string
		walk func() error
	}{
		{name: "the anchor's check", walk: func() error {
			_, err := checkConfigAnchor(head, check)
			return err
		}},
		{name: "the newest RepoVersioning", walk: func() error {
			newest, err := AclNewestRepoVersioning(head, nil, evsTestId("versioned repo"))
			if err == nil && newest != nil {
				err = errors.New("a RepoVersioning in a history of none")
			}
			return err
		}},
	} {
		var walkErr error
		growth := evsHeapGrowthWhile(t, func() {
			walkErr = walk.walk()
		})
		if walkErr != nil {
			t.Fatalf("%s: %v", walk.name, walkErr)
		}
		t.Logf("%s over %d folds of %d records grew the heap by at most %d bytes", walk.name, foldCount, recordCount, growth)
		if evsTestWorkingSetByteCount <= growth {
			t.Errorf("%s grew the heap by %d bytes, past %d", walk.name, growth, evsTestWorkingSetByteCount)
		}
	}
	runtime.KeepAlive(head)
}
