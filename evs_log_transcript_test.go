// A sealed catch-up has a public head result and a private subscriber result. The public one carries
// each exact envelope. A subscriber only needs its checked changes and chain, including across pages.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Count only scratch chunks in this test client's sealed store.
func evsTestTranscriptChunks(t *testing.T, client *EvsClient) int {
	t.Helper()
	entries, err := blobStoreOf(client.args.Store).List(blobDirectory)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// Walk two short pages, then serve the same verified changes through the subscriber. It must release
// the envelopes without changing either the original reads or the publicly returned head.
func TestEvsLogTranscriptKeepsPublicEnvelopesAndDeliveryChanges(t *testing.T) {
	world := newEvsTestWorld(t)
	for i := range 3 {
		world.push(&evsTestChange{path: fmt.Sprint("file", i), content: []byte("one")})
	}
	client := world.reader(t, evsTestId("reader")).client
	client.settings.LogRequestStatementCount = 2
	start := EvsChainStart(world.repoId, world.refId)
	head := world.headSummaryWithLock()
	read := &EvsHeadRead{
		RepoId: world.repoId, RefId: world.refId, Head: head, FromChain: start, Behind: 1,
		Statements: []*protocol.EvsReadStatement{{Version: 3, Statement: world.commits[2].statement}},
	}
	before := evsTestTranscriptChunks(t, client)
	full, err := client.verifier.VerifyHead(t.Context(), read)
	if err != nil || full.Gap || len(full.Statements) != 3 || world.logPageCount != 2 {
		t.Fatalf("head read, %d pages, error %v", world.logPageCount, err)
	}
	key := evsRefKey{repoId: world.repoId, refId: world.refId}
	held, gap, err := client.subscriber.walkLog(t.Context(), key, 0, start, 3)
	if err != nil || gap || len(held) != 3 {
		t.Fatalf("subscriber read, %d statements, gap %t, error %v", len(held), gap, err)
	}
	for i, served := range full.Statements {
		for _, delivery := range []*EvsVerifiedStatement{held[i], evsDeliveryStatement(served)} {
			if delivery.Statement.Bytes != nil || delivery.Statement.Signed != nil ||
				delivery.Chain != served.Chain || delivery.Statement.Sha256 != served.Statement.Sha256 ||
				!proto.Equal(delivery.Statement.Push, served.Statement.Push) || len(delivery.Statement.Changes) != len(served.Statement.Changes) {
				t.Fatalf("delivery lost checked fields or retained an envelope at %d", i+1)
			}
		}
		if !bytes.Equal(served.Statement.Bytes, world.commits[i].statement) || served.Statement.Verify(world.signer.publicKey()) != nil {
			t.Fatalf("the public head lost its signed statement at %d", i+1)
		}
	}
	if after := evsTestTranscriptChunks(t, client); after != before {
		t.Fatalf("chunks before %d, after %d", before, after)
	}
}

// Several pages use multiple sealed chunks. A gap after a full chunk, a failed read, cancellation
// and an ordinary close all release scratch. No partial transcript may be used to verify a head.
func TestEvsLogTranscriptReleasesPartialAndCompleteRanges(t *testing.T) {
	world := newEvsTestWorld(t)
	for i := range 24 {
		world.push(&evsTestChange{path: fmt.Sprint("file", i), content: []byte("entry")})
	}
	client := world.reader(t, evsTestId("reader")).client
	client.settings.LogRequestStatementCount = 7
	read := &EvsHeadRead{RepoId: world.repoId, RefId: world.refId, Head: world.headSummaryWithLock(), Behind: 1}
	before := evsTestTranscriptChunks(t, client)
	var total int64
	for _, commit := range world.commits {
		total += int64(len(commit.statement))
	}
	if total <= blobChunkByteCount {
		t.Fatal("fixture fits a single chunk")
	}
	blob, gap, err := client.verifier.pageLog(t.Context(), read, client.settings.CatchUpByteCount-total+1)
	if err != nil || !gap || blob != nil || evsTestTranscriptChunks(t, client) != before {
		t.Fatalf("one short, transcript %t, gap %t, error %v", blob != nil, gap, err)
	}
	blob, gap, err = client.verifier.pageLog(t.Context(), read, client.settings.CatchUpByteCount-total)
	if err != nil || gap || blob == nil {
		t.Fatalf("exact credit, gap %t, error %v", gap, err)
	}
	defer blob.Close()
	if !blob.stored || blob.chunkCount < 2 || evsTestTranscriptChunks(t, client) <= before {
		t.Fatal("no sealed chunks")
	}
	cursor := newEvsLogCursor(blob)
	defer cursor.reader.Close()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := cursor.next(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled read: %v", err)
	}
	if _, err := cursor.restore(t.Context(), evsLogPlacement{version: 1}); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("changed digest: %v", err)
	}
	cursor.reader.Close()
	if err := blob.Close(); err != nil || evsTestTranscriptChunks(t, client) != before {
		t.Fatalf("closing transcript: %v", err)
	}
}
