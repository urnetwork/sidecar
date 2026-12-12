//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The cache's working set (§11.15's 4 MiB working set, R-EVS-14; owner decisions 814 and 815; D-EVS-76): a read that
// caches a 6 MiB file, its segment range copied into the sealed mirror, and the read of it from the cache while the
// holder is away, its range taken back into the read's blobs and reconstructed, each grow the heap by less than
// evsTestWorkingSetByteCount, every copy streamed through a Blob rather than held whole. The reader's sealed store is
// on disk and evs's replies are kept from a warm-up read (evsTestDiskReader, evsTestKeptReplies), as in export's
// working-set test. It runs in a stopped-world child (evsHeapProbeInChild).

package sidecar

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

// The holder's transport as the probe's reader meets it: kept replies while the holder answers, EVS_HOLDER_OFFLINE
// once it is away.
type evsMirrorCacheProbeHolder struct {
	replies  http.RoundTripper
	holderId Id

	stateLock sync.Mutex
	away      bool
}

func (self *evsMirrorCacheProbeHolder) HintHolderId() Id {
	return self.holderId
}

// The probe's endpoint keeps the same authenticated test store through the partition.
func (self *evsMirrorCacheProbeHolder) HintStoreGenesis() [sha256.Size]byte {
	return sha256.Sum256([]byte("working set fixture"))
}

func (self *evsMirrorCacheProbeHolder) FeedHints(ctx context.Context, lane *PushHolderLane, opened func()) (func(), error) {
	return func() {}, nil
}

func (self *evsMirrorCacheProbeHolder) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	away := self.away
	self.stateLock.Unlock()
	if away {
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, &EvsHolderOfflineError{HolderId: self.holderId, Holder: "desk", Since: time.Unix(1_800_000_000, 0), Err: ErrStorageHolderOffline}
	}
	return self.replies.RoundTrip(request)
}

func (self *evsMirrorCacheProbeHolder) goAway() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = true
}

// A 6 MiB file in one segment, under the 8 MiB chunk threshold, so it is one record: the read that caches it and the
// read of it from the cache, each measured, stay within evsTestWorkingSetByteCount and read the file back by its
// SHA-256. A copy held whole would hold 6 MiB.
func TestEvsMirrorCacheWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const fileByteCount = 6 * 1024 * 1024
	if EvsChunked(fileByteCount) {
		t.Fatal("the file is chunks")
	}
	ctx := context.Background()
	world := newEvsTestWorld(t)
	content := make([]byte, fileByteCount)
	if _, err := io.ReadFull(newBlobTestSource("cache working set", fileByteCount), content); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(content)
	world.push(&evsTestChange{path: "big.bin", content: content, segment: true})
	content = nil
	replies := newEvsTestKeptReplies(t, world)
	// a reader of the store another device holds, on disk, the holder's answers kept
	reader := func(id Id) (*evsTestClient, *evsMirrorCacheProbeHolder) {
		t.Helper()
		test := evsTestDiskReader(t, world, replies, id)
		holder := &evsMirrorCacheProbeHolder{replies: replies, holderId: evsTestId("holder")}
		if err := test.client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: holder, PeerAuthenticated: true}); err != nil {
			t.Fatal(err)
		}
		return test, holder
	}
	read := func(test *evsTestClient, args *EvsReadArgs) (*EvsFileInfo, [32]byte, error) {
		hash := sha256.New()
		info, err := test.client.Repo(world.repoId).ReadHead(ctx, args, hash)
		var sum [32]byte
		copy(sum[:], hash.Sum(nil))
		return info, sum, err
	}
	// the warm-up renders every reply the measured reads take
	warm, _ := reader(evsTestId("warm-up reader"))
	if _, sum, err := read(warm, &EvsReadArgs{Path: "big.bin"}); err != nil || sum != want {
		t.Fatalf("the warm-up read: %v", err)
	}
	replies.render(false)

	test, holder := reader(evsTestId("measured reader"))
	var info *EvsFileInfo
	var sum [32]byte
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		info, sum, err = read(test, &EvsReadArgs{Path: "big.bin"})
	})
	if err != nil || sum != want || info.Offline != nil {
		t.Fatalf("the read that caches: %+v, %v", info, err)
	}
	if usage, err := test.client.CacheUsage(); err != nil || usage.ByteCount < fileByteCount {
		t.Fatalf("the cache after the read %+v, %v", usage, err)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Fatalf("the read that caches grew the heap by %d bytes, past %d", growth, evsTestWorkingSetByteCount)
	}

	holder.goAway()
	growth = evsHeapGrowthWhile(t, func() {
		info, sum, err = read(test, &EvsReadArgs{Path: "big.bin", NoWait: true})
	})
	if err != nil || sum != want || info.Offline == nil {
		t.Fatalf("the read from the cache: %+v, %v", info, err)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Fatalf("the read from the cache grew the heap by %d bytes, past %d", growth, evsTestWorkingSetByteCount)
	}
}
