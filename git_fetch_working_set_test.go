//go:build !ios_extension && !sidecar_http && !js

// The bundled git's working set (R-EVS-14; §11's evs working set row: never a delta base over 1 MiB in RAM, and at
// most 4 MiB in the iOS app process; owner decision 815): a fetch of a history whose diff applies to a base blob of
// several MiB, and a lazy fetch of that diff's blob, each grow the heap by less than 4 MiB, the base copied from the
// worktree's objects into a Blob rather than read whole. The readers' sealed stores are on disk and evs's replies are
// kept from a warm-up run (evsTestDiskReader, evsTestKeptReplies), as in export's working-set test, so the heap shows
// what the fetch holds, not the stand-ins' work. Each runs in a stopped-world child (evsHeapProbeInChild).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The file each history holds: under the 8 MiB chunk threshold, so its versions are one record and take diffs.
const gitTestWorkingSetByteCount = 6 * 1024 * 1024

// main's history on the stand-in: c1 holds big.bin; the next push carries c2a, whose version of it only a history diff
// on c1's blob carries, and c2. The stand-in keeps its sealed segments, and the plaintext is gone once it is made.
type gitTestWorkingSetHistory struct {
	world *evsTestWorld
	tip   EvsGitOid
	// c1's blob, the diff's base, and c2a's, the diff's, with its SHA-256
	baseOid      EvsGitOid
	middleOid    EvsGitOid
	middleSha256 [sha256.Size]byte
}

func newGitTestWorkingSetHistory(t *testing.T) *gitTestWorkingSetHistory {
	t.Helper()
	if EvsChunked(gitTestWorkingSetByteCount) {
		t.Fatal("the file is chunks, which take no diff")
	}
	world := newEvsTestWorld(t)
	email := evsTestId("world client").String() + evsCommitterDomain
	// trees and commits only: each version's blob oid is hashed from its bytes, so no store holds them
	history := &evsTestGitHistory{t: t, store: newEvsTestGitStore(), email: email}
	base := make([]byte, gitTestWorkingSetByteCount)
	if _, err := io.ReadFull(newBlobTestSource("git working set", gitTestWorkingSetByteCount), base); err != nil {
		t.Fatal(err)
	}
	middle := bytes.Clone(base)
	copy(middle[gitTestWorkingSetByteCount/2:], "the middle version")
	tip := bytes.Clone(middle)
	copy(tip[gitTestWorkingSetByteCount-64:], "the tip's version")
	held := &gitTestWorkingSetHistory{
		world: world, baseOid: gitBlobOid(base), middleOid: gitBlobOid(middle), middleSha256: sha256.Sum256(middle),
	}
	c1, sealed1 := history.commit(history.tree(map[string]EvsGitOid{"big.bin": held.baseOid}, nil), email)
	world.pushGitUpdate(&evsTestGitUpdate{
		refName: EvsMainRefName, newTip: &c1, commits: []*protocol.EvsSealedCommit{sealed1},
		changes: []*evsTestChange{{path: "big.bin", content: base, segment: true}},
	})
	c2a, sealed2a := history.commit(history.tree(map[string]EvsGitOid{"big.bin": held.middleOid}, nil), email, c1)
	c2, sealed2 := history.commit(history.tree(map[string]EvsGitOid{"big.bin": gitBlobOid(tip)}, nil), email, c2a)
	world.pushGitUpdate(&evsTestGitUpdate{
		oldTip: &c1, newTip: &c2, commits: []*protocol.EvsSealedCommit{sealed2a, sealed2},
		history: []*evsTestHistoryBlob{{content: middle, base: base}},
		changes: []*evsTestChange{{path: "big.bin", content: tip, segment: true}},
	})
	held.tip = c2
	return held
}

// A new worktree on disk whose remote is repoId, sparse under prefix unless it is "", connected to reader's client
// with every push trusted.
func gitTestEvsRepository(t *testing.T, repoId Id, reader *evsTestClient, sparse string) *GitRepository {
	t.Helper()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFileSystem() })
	remote := (&GitRemoteUrl{Network: "test", RepoId: repoId}).String()
	repository, err := InitGitRepository(context.Background(), &GitInitArgs{FileSystem: fileSystem, Remote: remote, Sparse: sparse})
	if err != nil {
		t.Fatal(err)
	}
	trusted := func(ctx context.Context, signerSidecarId Id, provenance *EvsPushProvenance) bool {
		return true
	}
	if err := repository.Connect(&GitEvsArgs{Evs: reader.client, Trust: trusted}); err != nil {
		t.Fatal(err)
	}
	return repository
}

// The diff's blob, held loose, streamed back through its oid check and held to its SHA-256.
func (self *gitTestWorkingSetHistory) checkMiddle(t *testing.T, objects *GitObjectStore) {
	t.Helper()
	if !objects.Local(self.middleOid) {
		t.Fatal("the history diff's blob is not held")
	}
	kind, size, reader, err := objects.OpenGitObject(context.Background(), self.middleOid)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	digest := sha256.New()
	copied, err := io.Copy(digest, reader)
	if err != nil || kind != evsGitBlobKind || size != gitTestWorkingSetByteCount || copied != size ||
		!bytes.Equal(digest.Sum(nil), self.middleSha256[:]) {
		t.Fatalf("the history diff's blob: a %s of %d bytes, %d read, %v", kind, size, copied, err)
	}
}

// A fetch of main into a full worktree replays c1, its 6 MiB blob, and the push after it, whose history diff applies to
// that blob, within evsTestWorkingSetByteCount of heap, the base copied from the worktree's objects into a Blob; c2a's
// blob reads back by its SHA-256. Before the base streamed, the fetch read it whole (GitObjectStore.ReadGitObject).
func TestGitFetchWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	held := newGitTestWorkingSetHistory(t)
	replies := newEvsTestKeptReplies(t, held.world)
	// a fetch by a new reader into a new worktree, and the heap's growth while it ran when measured
	fetchOnce := func(measured bool) (*GitRepository, uint64) {
		t.Helper()
		repository := gitTestEvsRepository(t, held.world.repoId, evsTestDiskReader(t, held.world, replies, evsTestId("fetcher")), "")
		var result *GitFetchResult
		var fetchErr error
		fetch := func() {
			result, fetchErr = repository.Fetch(ctx, []string{string(EvsMainRefName)})
		}
		growth := uint64(0)
		if measured {
			growth = evsHeapGrowthWhile(t, fetch)
		} else {
			fetch()
		}
		if fetchErr != nil {
			t.Fatal(fetchErr)
		}
		if len(result.Refs) != 1 || result.Refs[0].Tip == nil || *result.Refs[0].Tip != held.tip || len(result.Refs[0].Refused) != 0 {
			t.Fatalf("fetched %+v", result.Refs)
		}
		return repository, growth
	}
	// the warm-up renders evs's replies, and the measured fetch is served them
	fetchOnce(false)
	replies.render(false)
	repository, growth := fetchOnce(true)
	held.checkMiddle(t, repository.Objects())
	t.Logf("the fetch's heap grew %d bytes past where it began", growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the fetch's working set reached %d bytes", growth)
	}
}

// A sparse worktree's fetch defers every blob; its checkout's lazy fetch of c1's blob holds it, and the lazy fetch of
// c2a's, measured, applies the history diff to it within evsTestWorkingSetByteCount of heap, the base copied from the
// worktree's objects into a Blob; c2a's blob reads back by its SHA-256. Before the base streamed, the lazy fetch read
// it whole.
func TestGitLazyFetchWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	held := newGitTestWorkingSetHistory(t)
	replies := newEvsTestKeptReplies(t, held.world)
	// the fetches by a new reader into a new sparse worktree, and the heap's growth while the diff's ran when measured
	fetchOnce := func(measured bool) (*GitRepository, uint64) {
		t.Helper()
		reader := evsTestDiskReader(t, held.world, replies, evsTestId("lazy fetcher"))
		repository := gitTestEvsRepository(t, held.world.repoId, reader, "docs")
		if _, err := repository.Fetch(ctx, []string{string(EvsMainRefName)}); err != nil {
			t.Fatal(err)
		}
		objects := repository.Objects()
		if !objects.Promised(held.baseOid) || !objects.Promised(held.middleOid) {
			t.Fatal("the sparse fetch held a blob it defers")
		}
		if err := objects.FetchPromised(ctx, []EvsGitOid{held.baseOid}); err != nil {
			t.Fatal(err)
		}
		var fetchErr error
		fetch := func() {
			fetchErr = objects.FetchPromised(ctx, []EvsGitOid{held.middleOid})
		}
		growth := uint64(0)
		if measured {
			growth = evsHeapGrowthWhile(t, fetch)
		} else {
			fetch()
		}
		if fetchErr != nil {
			t.Fatal(fetchErr)
		}
		return repository, growth
	}
	fetchOnce(false)
	replies.render(false)
	repository, growth := fetchOnce(true)
	held.checkMiddle(t, repository.Objects())
	t.Logf("the lazy fetch's heap grew %d bytes past where it began", growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the lazy fetch's working set reached %d bytes", growth)
	}
}
