// gkm's store suite (KEYS-M2-17; §10.6, D-TEST-2): the conditional writes gkm's engine and reconciler rest on, run on
// a metadata cluster, so the store gkm's T2 tests ran on and the one production runs hold to one contract. T2 runs it
// on FakeBlobs (gkmservice's store_test.go), and server's T3 on server.FileClusters over the local stack's MinIO
// (server/gkm's run_test.go).
//
// The cases are §10.6's rows as the store sees them:
//
//	one claim    racing If-None-Match creates of gen/<g>: one wins, every other answers ErrBlobPrecondition and reads
//	             back the winner, and the winner's own retry reads back its bytes, which gkm answers as success
//	reader key   rk/<sidecar_id> rewritten If-Match on the etag a read found: a write on a stale etag is refused, and
//	             If-None-Match creates it when absent; deleted, it reads 404, and a delete of a key already gone is no
//	             error
//	ladder       gen/<g>'s 20-digit keys list in number order, page by page from any start-after
//	shred        every key under a group's prefix deleted a page at a time, twice, the second finding nothing
//
// It cannot import gkmservice, whose tests import this package, so the target carries gkm's own key builders. Every
// write carries a write class on its ctx, as a budget's grant would, since a server's clusters may refuse one that
// does not. Keys are fresh ids each run, so runs on a shared store do not meet.

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// What RunGkmStoreSuite runs on: one metadata cluster and gkm's key builders.
type GkmStoreSuiteTarget struct {
	Cluster sidecar.BlobCluster
	// gkmservice's key builders: gen/<g>, the owner marker and the group's prefix, and rk/<sidecar_id>.
	GenerationKey    func(groupId sidecar.Id, generation uint64) string
	GenerationPrefix func(groupId sidecar.Id) string
	GroupOwnerKey    func(groupId sidecar.Id) string
	GroupPrefix      func(groupId sidecar.Id) string
	ReaderKeyKey     func(sidecarId sidecar.Id) string
	// How many writers race in the race cases: 8 when not positive.
	RaceCount int
}

// Runs every case on target.
func RunGkmStoreSuite(t testing.TB, target *GkmStoreSuiteTarget) {
	t.Helper()
	if target == nil || target.Cluster == nil || target.GenerationKey == nil || target.GenerationPrefix == nil ||
		target.GroupOwnerKey == nil || target.GroupPrefix == nil || target.ReaderKeyKey == nil {
		t.Fatal("gkm's store suite needs a cluster and every key builder")
	}
	raceCount := target.RaceCount
	if raceCount <= 0 {
		raceCount = 8
	}
	// every write as a budget's grant would carry it
	ctx := sidecar.WithWriteClass(t.Context(), sidecar.WriteClassP1)
	gkmStoreSuiteOneClaim(t, ctx, target, raceCount)
	gkmStoreSuiteReaderKey(t, ctx, target)
	gkmStoreSuiteLadder(t, ctx, target)
	gkmStoreSuiteShred(t, ctx, target)
}

// key's bytes, nil for none; a failure that is no 404 fails the test.
func gkmStoreSuiteRead(t testing.TB, ctx context.Context, cluster sidecar.BlobCluster, key string) []byte {
	t.Helper()
	object, err := cluster.Get(ctx, key)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		return nil
	}
	if err != nil {
		t.Fatalf("read %s: %v", key, err)
	}
	defer object.Body.Close()
	body := bytes.Buffer{}
	if _, err := body.ReadFrom(object.Body); err != nil {
		t.Fatalf("read %s: %v", key, err)
	}
	return body.Bytes()
}

// Races count If-None-Match creates of key, each its own bytes, and answers which index won and every error.
func gkmStoreSuiteRace(ctx context.Context, cluster sidecar.BlobCluster, key string, count int, body func(i int) []byte) (winners []int, errs []error) {
	var waitGroup sync.WaitGroup
	start := make(chan struct{})
	results := make([]error, count)
	for i := range count {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			<-start
			_, results[i] = cluster.PutIfNoneMatch(ctx, key, body(i), nil)
		}()
	}
	close(start)
	waitGroup.Wait()
	for i, err := range results {
		switch {
		case err == nil:
			winners = append(winners, i)
		case !errors.Is(err, sidecar.ErrBlobPrecondition):
			errs = append(errs, err)
		}
	}
	return winners, errs
}

// §10.6's one claim a generation on the store: one racing create of gen/<g> wins, the losers read back the winner, and
// the winner's retry of its own bytes reads back equal bytes.
func gkmStoreSuiteOneClaim(t testing.TB, ctx context.Context, target *GkmStoreSuiteTarget, raceCount int) {
	t.Helper()
	groupId := sidecar.NewId()
	key := target.GenerationKey(groupId, 2)
	claim := func(i int) []byte { return []byte(fmt.Sprintf("claim %d of generation 2", i)) }
	winners, errs := gkmStoreSuiteRace(ctx, target.Cluster, key, raceCount, claim)
	if len(errs) != 0 {
		t.Fatalf("one claim: %v", errs)
	}
	if len(winners) != 1 {
		t.Fatalf("one claim: %d creates of gen/2 won", len(winners))
	}
	held := gkmStoreSuiteRead(t, ctx, target.Cluster, key)
	if !bytes.Equal(held, claim(winners[0])) {
		t.Fatalf("one claim: gen/2 does not hold the winner")
	}
	if _, err := target.Cluster.PutIfNoneMatch(ctx, key, claim(winners[0]), nil); !errors.Is(err, sidecar.ErrBlobPrecondition) {
		t.Errorf("one claim: the winner's retry: %v", err)
	}
	if !bytes.Equal(gkmStoreSuiteRead(t, ctx, target.Cluster, key), claim(winners[0])) {
		t.Errorf("one claim: a retry moved gen/2")
	}
	gkmStoreSuiteCleanUp(t, ctx, target, groupId)
}

// §10.6's ReaderKeys row on the store: created If-None-Match when absent, then rewritten If-Match, a write on a stale
// etag refused; deleted, it reads 404, and a delete of a key already gone answers no error.
func gkmStoreSuiteReaderKey(t testing.TB, ctx context.Context, target *GkmStoreSuiteTarget) {
	t.Helper()
	key := target.ReaderKeyKey(sidecar.NewId())
	firstEtag, err := target.Cluster.PutIfNoneMatch(ctx, key, []byte("reader key 1"), nil)
	if err != nil {
		t.Fatalf("reader key: the first write: %v", err)
	}
	if _, err := target.Cluster.PutIfNoneMatch(ctx, key, []byte("reader key 1 again"), nil); !errors.Is(err, sidecar.ErrBlobPrecondition) {
		t.Errorf("reader key: a second create: %v", err)
	}
	secondEtag, err := target.Cluster.PutIfMatch(ctx, key, firstEtag, []byte("reader key 2"), nil)
	if err != nil {
		t.Fatalf("reader key: a rewrite on its etag: %v", err)
	}
	if secondEtag == firstEtag {
		t.Errorf("reader key: a rewrite kept its etag")
	}
	if _, err := target.Cluster.PutIfMatch(ctx, key, firstEtag, []byte("a late reader key"), nil); !errors.Is(err, sidecar.ErrBlobPrecondition) {
		t.Errorf("reader key: a rewrite on a stale etag: %v", err)
	}
	if !bytes.Equal(gkmStoreSuiteRead(t, ctx, target.Cluster, key), []byte("reader key 2")) {
		t.Errorf("reader key: a stale rewrite moved the key")
	}
	info, err := target.Cluster.Head(ctx, key)
	if err != nil || info.Etag != secondEtag {
		t.Errorf("reader key: the etag a read finds is not the newest write's: %v", err)
	}
	if err := target.Cluster.Delete(ctx, key); err != nil {
		t.Fatalf("reader key: the delete: %v", err)
	}
	if held := gkmStoreSuiteRead(t, ctx, target.Cluster, key); held != nil {
		t.Errorf("reader key: a deleted key still reads")
	}
	if err := target.Cluster.Delete(ctx, key); err != nil {
		t.Errorf("reader key: a delete of a key already gone: %v", err)
	}
}

// gen/'s ladder on the store: 20-digit keys list in number order, page by page, from any start-after.
func gkmStoreSuiteLadder(t testing.TB, ctx context.Context, target *GkmStoreSuiteTarget) {
	t.Helper()
	groupId := sidecar.NewId()
	const generationCount = 12
	// written out of order, as racing rotators of distant generations would not, but a listing must not care
	for _, generation := range []uint64{10, 2, 11, 1, 3, 12, 4, 9, 5, 8, 6, 7} {
		if _, err := target.Cluster.PutIfNoneMatch(ctx, target.GenerationKey(groupId, generation), []byte("gen "+strconv.FormatUint(generation, 10)), nil); err != nil {
			t.Fatalf("ladder: gen/%d: %v", generation, err)
		}
	}
	prefix := target.GenerationPrefix(groupId)
	listed := []string{}
	startAfter := ""
	for range generationCount {
		page, more, err := target.Cluster.List(ctx, prefix, startAfter, 5)
		if err != nil {
			t.Fatalf("ladder: list: %v", err)
		}
		for _, info := range page {
			listed = append(listed, info.Key)
		}
		if !more || len(page) == 0 {
			break
		}
		startAfter = page[len(page)-1].Key
	}
	if len(listed) != generationCount {
		t.Fatalf("ladder: listed %d generations of %d", len(listed), generationCount)
	}
	for i, key := range listed {
		if key != target.GenerationKey(groupId, uint64(i+1)) {
			t.Fatalf("ladder: listing %d is %s", i, key)
		}
	}
	page, _, err := target.Cluster.List(ctx, prefix, target.GenerationKey(groupId, 10), 5)
	if err != nil || len(page) != 2 || page[0].Key != target.GenerationKey(groupId, 11) {
		t.Errorf("ladder: a listing after gen/10: %v", err)
	}
	gkmStoreSuiteCleanUp(t, ctx, target, groupId)
}

// §11.12's shred on the store: every key under a group's prefix deleted a page at a time, and a repeat, ten minutes
// on, finds nothing and errs on nothing.
func gkmStoreSuiteShred(t testing.TB, ctx context.Context, target *GkmStoreSuiteTarget) {
	t.Helper()
	groupId := sidecar.NewId()
	keys := []string{target.GenerationKey(groupId, 1), target.GenerationKey(groupId, 2), target.GenerationKey(groupId, 3), target.GroupOwnerKey(groupId)}
	for _, key := range keys {
		if _, err := target.Cluster.PutIfNoneMatch(ctx, key, []byte("an object of the group"), nil); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		gkmStoreSuiteDeletePrefix(t, ctx, target.Cluster, target.GroupPrefix(groupId))
	}
	page, _, err := target.Cluster.List(ctx, target.GroupPrefix(groupId), "", 10)
	if err != nil || len(page) != 0 {
		t.Errorf("shred: %d keys left: %v", len(page), err)
	}
}

// Deletes every key under prefix, two at a time.
func gkmStoreSuiteDeletePrefix(t testing.TB, ctx context.Context, cluster sidecar.BlobCluster, prefix string) {
	t.Helper()
	startAfter := ""
	for {
		page, more, err := cluster.List(ctx, prefix, startAfter, 2)
		if err != nil {
			t.Fatalf("delete %s: %v", prefix, err)
		}
		for _, info := range page {
			if err := cluster.Delete(ctx, info.Key); err != nil {
				t.Fatalf("delete %s: %v", info.Key, err)
			}
		}
		if !more || len(page) == 0 {
			return
		}
		startAfter = page[len(page)-1].Key
	}
}

// Deletes what a case left of a group, so a real store keeps nothing of a run.
func gkmStoreSuiteCleanUp(t testing.TB, ctx context.Context, target *GkmStoreSuiteTarget, groupId sidecar.Id) {
	t.Helper()
	gkmStoreSuiteDeletePrefix(t, ctx, target.Cluster, target.GroupPrefix(groupId))
}
