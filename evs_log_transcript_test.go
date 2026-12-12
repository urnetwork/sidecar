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
	// Lose the abort's removals after the first full chunk. Preserve the original gap and report
	// cleanup once, even if several independent files could not be removed.
	fault := &evsLogRemoveFault{SidecarStore: blobStoreOf(client.args.Store), persistent: true}
	log := &evsLogCleanupLogger{Logger: client.log}
	client.args.Store, client.log = fault, log
	blob, gap, err = client.verifier.pageLog(t.Context(), read, client.settings.CatchUpByteCount-total+1)
	entries, listErr := fault.List(blobDirectory)
	if err != nil || listErr != nil || !gap || blob != nil || len(entries) == 0 || fault.calls != 2*len(entries) || log.count != 1 {
		t.Fatalf("abort, gap %t, %d removals, %d warnings, %d chunks, errors %v %v", gap, fault.calls, log.count, len(entries), err, listErr)
	}
	for _, entry := range entries {
		if err := fault.SidecarStore.Remove(entry.Name); err != nil {
			t.Fatal(err)
		}
	}
}

// A public walk keeps each exact statement. A private witness walk raises the same chain and
// delivers the checked changes, including after a retry of a previously incomplete range.
func TestEvsLogTranscriptWitnessAndPublicWalk(t *testing.T) {
	world := newEvsTestWorld(t)
	for i := range 3 {
		world.push(&evsTestChange{path: fmt.Sprint("file", i), content: []byte("one")})
	}
	client := world.reader(t, evsTestId("reader")).client
	client.settings.LogRequestStatementCount = 1
	start := EvsChainStart(world.repoId, world.refId)
	version, chain := world.head()
	before := evsTestTranscriptChunks(t, client)
	walked, err := client.verifier.Walk(t.Context(), world.repoId, world.refId, 0, start, version)
	if err != nil || len(walked) != 3 || world.logPageCount != 3 || evsTestTranscriptChunks(t, client) != before {
		t.Fatalf("walk, %d statements, %d pages, error %v", len(walked), world.logPageCount, err)
	}
	id := evsTestId("witness observer")
	key := evsRefKey{repoId: world.repoId, refId: world.refId}
	client.subscriber.subscriptions[id] = &evsSubscriptionState{id: id, repoId: world.repoId}
	through := &protocol.RefHead{RepoId: world.repoId.Bytes(), RefId: world.refId.Bytes(), Version: version, Chain: chain[:]}
	world.omitVersion = 2
	if result, err := client.CatchUpRef(t.Context(), through); result != HeadCheckCatchUpForked || !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("incomplete witness result %v, error %v", result, err)
	}
	if _, ok, err := client.pins.Pin(world.repoId, world.refId); err != nil || ok || client.subscriber.refMarks[key] != nil || evsTestTranscriptChunks(t, client) != before {
		t.Fatalf("incomplete witness left a pin, mark, scratch or error %v", err)
	}
	world.omitVersion = 0
	if result, err := client.CatchUpRef(t.Context(), through); result != HeadCheckCaughtUp || err != nil {
		t.Fatalf("complete witness result %v, error %v", result, err)
	}
	mark := client.subscriber.refMarks[key]
	if mark == nil || !mark.owed || evsTestTranscriptChunks(t, client) != before {
		t.Fatal("complete witness lost the delivery or kept scratch")
	}
	for i, full := range walked {
		if !bytes.Equal(full.Statement.Bytes, world.commits[i].statement) || full.Statement.Verify(world.signer.publicKey()) != nil {
			t.Fatalf("public envelope lost at version %d", full.Version)
		}
		held := mark.versionStatements[full.Version]
		if held == nil || held.Statement.Signed != nil || held.Statement.Bytes != nil ||
			held.Chain != full.Chain || !proto.Equal(held.Statement.Push, full.Statement.Push) {
			t.Fatalf("witness delivery mismatch at version %d", full.Version)
		}
	}
}

// Force an idempotent removal to fail once or until the read finishes.
type evsLogRemoveFault struct {
	SidecarStore
	persistent bool
	calls      int
}

func (self *evsLogRemoveFault) Remove(name string) error {
	self.calls++
	if self.calls == 1 || self.persistent {
		return ErrSidecarStoreFailed
	}
	return self.SidecarStore.Remove(name)
}

// Only this test client's synchronous transcript cleanup emits a warning.
type evsLogCleanupLogger struct {
	Logger
	count int
}

func (self *evsLogCleanupLogger) Warningf(format string, args ...any) {
	self.count++
}

// Retrying one removal is safe. A persistent removal failure reports the abandoned sealed chunk
// without discarding the verified result or changing the history pinned by a successful witness.
func TestEvsLogTranscriptRemovalRetryKeepsWitnessPin(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "file", content: []byte("one")})
	version, chain := world.head()
	through := &protocol.RefHead{RepoId: world.repoId.Bytes(), RefId: world.refId.Bytes(), Version: version, Chain: chain[:]}
	for _, persistent := range []bool{false, true} {
		client := world.reader(t, evsTestId("reader")).client
		fault := &evsLogRemoveFault{SidecarStore: blobStoreOf(client.args.Store), persistent: persistent}
		log := &evsLogCleanupLogger{Logger: client.log}
		client.args.Store, client.log = fault, log
		if result, err := client.CatchUpRef(t.Context(), through); err != nil || result != HeadCheckCaughtUp || fault.calls != 2 {
			t.Fatalf("persistent %t, %d removals, result %v, error %v", persistent, fault.calls, result, err)
		}
		if pin, ok, err := client.pins.Pin(world.repoId, world.refId); err != nil || !ok || pin.Version != version || pin.Chain != chain {
			t.Fatalf("persistent %t, lost the pin, error %v", persistent, err)
		}
		entries, err := fault.List(blobDirectory)
		if err != nil || len(entries) != log.count || persistent && log.count != 1 || !persistent && log.count != 0 {
			t.Fatalf("persistent %t, %d warnings, %d abandoned chunks, error %v", persistent, log.count, len(entries), err)
		}
		for _, entry := range entries {
			if err := fault.SidecarStore.Remove(entry.Name); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Public verification leaves a checkable envelope. A private file read still has the original wire
// bytes for DROP proofs and caching. Metadata reads keep the verified push through the pin only.
func TestEvsLogTranscriptPrivateHeadRetention(t *testing.T) {
	world := newEvsTestWorld(t)
	for i := range 3 {
		world.push(&evsTestChange{path: fmt.Sprint("file", i), content: []byte("one")})
	}
	world.window = 1
	client := world.reader(t, evsTestId("reader")).client
	client.settings.LogRequestStatementCount = 1
	before := evsTestTranscriptChunks(t, client)
	version, chain := world.head()
	last := world.commits[version-1].statement
	read := &EvsHeadRead{
		RepoId: world.repoId, RefId: world.refId, Head: world.headSummaryWithLock(),
		FromChain: EvsChainStart(world.repoId, world.refId), Behind: 1,
		Statements: []*protocol.EvsReadStatement{{Version: version, Statement: bytes.Clone(last)}},
	}
	budget := client.settings.CatchUpByteCount
	for _, gap := range []bool{false, true} {
		count := len(world.commits)
		if gap {
			client.settings.CatchUpByteCount = int64(len(last))
			count = 1
		}
		for _, keep := range []evsWalkRetention{evsKeepEnvelopes, evsKeepWire, evsKeepChanges} {
			head, err := client.verifier.verifyHead(t.Context(), read, keep, 0)
			if err != nil || head.Gap != gap || head.Chain != chain || len(head.Statements) != count {
				t.Fatalf("retention %d, gap %t, error %v", keep, gap, err)
			}
			for _, held := range head.Statements {
				commit := world.commits[held.Version-1]
				statement := held.Statement
				if !proto.Equal(statement.Push, commit.parsed.Push) || statement.Sha256 != commit.parsed.Sha256 ||
					(statement.Signed != nil) != (keep == evsKeepEnvelopes) ||
					keep == evsKeepChanges && statement.Bytes != nil || keep != evsKeepChanges && !bytes.Equal(statement.Bytes, commit.statement) {
					t.Fatalf("retention %d, gap %t, wrong fields at %d", keep, gap, held.Version)
				}
			}
			if !bytes.Equal(read.Statements[0].GetStatement(), last) || evsTestTranscriptChunks(t, client) != before {
				t.Fatal("verification changed the caller's window or left scratch")
			}
		}
	}
	client.settings.CatchUpByteCount = budget
	id := evsTestId("metadata observer")
	client.subscriber.subscriptions[id] = &evsSubscriptionState{id: id, repoId: world.repoId}
	head, err := client.Repo(world.repoId).readHeadSummary(t.Context(), world.refId, true)
	if err != nil || head.Statements != nil || head.Version != version || head.Chain != chain || !head.pinned || head.Gap {
		t.Fatalf("private head, error %v", err)
	}
	mark := client.subscriber.refMarks[evsRefKey{repoId: world.repoId, refId: world.refId}]
	if mark == nil || !mark.owed || len(mark.versionStatements) != len(world.commits) {
		t.Fatal("the metadata read did not hand the verified changes to the subscriber before releasing them")
	}
}

// Public file info needs only the verified metadata. Its private path still carries the exact wire
// statement for holder caching. A write plan can return its head publicly and keeps both signed forms.
func TestEvsLogTranscriptPathReadAndPlan(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "file", content: []byte("one")})
	reader := world.reader(t, evsTestId("reader"))
	if got, _, err := evsTestRead(t, reader, world, "file"); err != nil || string(got) != "one" {
		t.Fatalf("first read %q, error %v", got, err)
	}
	repo := reader.client.Repo(world.repoId)
	for _, plan := range []bool{false, true} {
		version := world.push(&evsTestChange{path: "file", content: []byte(fmt.Sprint("next", plan))})
		var result *evsReadResult
		var err error
		if plan {
			result, err = repo.readWithin(t.Context(), world.refId, []string{"file"}, 0, true, reader.client.newBlobBudget())
		} else {
			result, err = repo.read(t.Context(), world.refId, []string{"file"}, 0, true)
		}
		if err != nil {
			t.Fatalf("plan %t, error %v", plan, err)
		}
		result.objects.close()
		held, ok := result.head.StatementAt(version)
		if !ok || held.Statement != result.replies[0].Statement ||
			!bytes.Equal(held.Statement.Bytes, world.commits[version-1].statement) || (held.Statement.Signed != nil) != plan {
			t.Fatalf("plan %t, wrong envelope at version %d", plan, version)
		}
	}
}

// A private file read can release unrelated envelopes even when the served version is in the
// middle of the log, outside the reply's window. Its later changes still disprove a stale reply.
func TestEvsLogTranscriptSinglePathKeepsOnlyServedWire(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "file", content: []byte("first")})
	reader := world.reader(t, evsTestId("reader"))
	if _, _, err := evsTestRead(t, reader, world, "file"); err != nil {
		t.Fatal(err)
	}
	world.window = 1
	reader.client.settings.LogRequestStatementCount = 1
	world.push(&evsTestChange{path: "before", content: []byte("unrelated")})
	served := world.push(&evsTestChange{path: "file", content: []byte("second")})
	world.push(&evsTestChange{path: "after", content: []byte("unrelated")})
	repo := reader.client.Repo(world.repoId)
	before := evsTestTranscriptChunks(t, reader.client)
	result, err := repo.read(t.Context(), world.refId, []string{"file"}, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	result.objects.close()
	if result.head.Gap || len(result.head.Statements) != 3 || world.logPageCount != 3 ||
		evsTestTranscriptChunks(t, reader.client) != before {
		t.Fatalf("private walk, %d versions in %d pages, gap %t", len(result.head.Statements), world.logPageCount, result.head.Gap)
	}
	for _, held := range result.head.Statements {
		commit := world.commits[held.Version-1]
		statement := held.Statement
		if statement.Signed != nil || statement.Sha256 != commit.parsed.Sha256 || held.Chain != commit.chain ||
			!proto.Equal(statement.Push, commit.parsed.Push) || len(statement.Changes) != len(commit.parsed.Changes) {
			t.Fatalf("lost a checked field at version %d", held.Version)
		}
		if held.Version == served {
			if statement != result.replies[0].Statement || !bytes.Equal(statement.Bytes, commit.statement) {
				t.Fatal("the holder lost the exact statement of the served version")
			}
		} else if statement.Bytes != nil {
			t.Fatalf("kept unrelated wire at version %d", held.Version)
		}
	}
	world.push(&evsTestChange{path: "file", content: []byte("third")})
	world.serveVersion["file"] = 2
	if _, _, err := evsTestRead(t, reader, world, "file"); !errors.Is(err, ErrEvsEntryRefused) {
		t.Fatalf("the walk missed a later change, error %v", err)
	}
}

// A drop can be placed by digest without a supplied version. A directory can carry several
// deltas. Neither can select just one commit. Exercise the fallback on a gap's own window too.
func TestEvsLogTranscriptSinglePathGapAndDrop(t *testing.T) {
	world := newEvsTestWorld(t)
	for i := range 3 {
		world.push(&evsTestChange{path: fmt.Sprint("file", i), content: []byte("one")})
	}
	client := world.reader(t, evsTestId("reader")).client
	client.settings.CatchUpByteCount = 1
	repo := client.Repo(world.repoId)
	start := EvsChainStart(world.repoId, world.refId)
	version := &protocol.EvsIndexVersion{CommitVersion: 2}
	for _, path := range []*protocol.EvsReadPathReply{
		{Version: version},
		{Version: version, State: protocol.EvsReadPathState_EVS_READ_PATH_DROP_PENDING},
		{Version: version, Deltas: []*protocol.EvsIndexVersion{{CommitVersion: 1}}},
		{Removal: &protocol.EvsRemovalMarker{RemovalVersion: 2}},
	} {
		reply := &evsReadReply{head: world.headSummaryWithLock(), paths: []*protocol.EvsReadPathReply{path}}
		for i, commit := range world.commits {
			reply.statements = append(reply.statements, &protocol.EvsReadStatement{Version: uint64(i + 1), Statement: commit.statement})
		}
		head, err := repo.verifyReplyHead(t.Context(), world.refId, reply, 0, start, nil, evsKeepWire)
		if err != nil || !head.Gap || len(head.Statements) != len(world.commits) || reply.statements != nil {
			t.Fatalf("gap or private window, error %v", err)
		}
		for _, held := range head.Statements {
			needed := path.GetState() != 0 || path.GetRemoval() != nil || len(path.GetDeltas()) != 0 || held.Version == 2
			statement := held.Statement
			if statement.Signed != nil || needed && !bytes.Equal(statement.Bytes, world.commits[held.Version-1].statement) ||
				!needed && statement.Bytes != nil {
				t.Fatalf("state %v, version %d, needed wire %t", path.GetState(), held.Version, needed)
			}
		}
	}
}

// Simulate a full scratch store without affecting the pin store or transport.
type evsLogNoScratch struct {
	SidecarStore
	attempts int
}

func (self *evsLogNoScratch) Create(name string) (SidecarStoreWriter, error) {
	self.attempts++
	return nil, ErrSidecarStoreFailed
}

// Public Walk necessarily returns both complete forms. It can still run when the sealed scratch
// area is unavailable. A private transcript failure must withhold the witness and preserve its pin.
func TestEvsLogTranscriptPublicResultsWithoutScratch(t *testing.T) {
	world := newEvsTestWorld(t)
	for i := range 3 {
		world.push(&evsTestChange{path: fmt.Sprint("file", i), content: []byte("one")})
	}
	client := world.reader(t, evsTestId("reader")).client
	blocked := &evsLogNoScratch{SidecarStore: blobStoreOf(client.args.Store)}
	client.args.Store = blocked
	client.settings.LogRequestStatementCount = 1
	version, chain := world.head()
	start := EvsChainStart(world.repoId, world.refId)
	walked, err := client.verifier.Walk(t.Context(), world.repoId, world.refId, 0, start, version)
	if err != nil || len(walked) != 3 || blocked.attempts != 0 {
		t.Fatalf("walk, %d statements, %d scratch attempts, error %v", len(walked), blocked.attempts, err)
	}
	for i, held := range walked {
		if !bytes.Equal(held.Statement.Bytes, world.commits[i].statement) || held.Statement.Verify(world.signer.publicKey()) != nil {
			t.Fatalf("changed public statement at %d", held.Version)
		}
	}
	read := &EvsHeadRead{
		RepoId: world.repoId, RefId: world.refId, Head: world.headSummaryWithLock(), FromChain: start, Behind: 1,
		Statements: []*protocol.EvsReadStatement{{Version: version, Statement: world.commits[version-1].statement}},
	}
	full, err := client.verifier.VerifyHead(t.Context(), read)
	if err != nil || full.Gap || len(full.Statements) != len(walked) || blocked.attempts != 0 {
		t.Fatalf("head, %d scratch attempts, error %v", blocked.attempts, err)
	}
	for i, held := range full.Statements {
		if !bytes.Equal(held.Statement.Bytes, walked[i].Statement.Bytes) || held.Statement.Verify(world.signer.publicKey()) != nil {
			t.Fatalf("changed head statement at %d", held.Version)
		}
	}
	through := &protocol.RefHead{RepoId: world.repoId.Bytes(), RefId: world.refId.Bytes(), Version: version, Chain: chain[:]}
	if result, err := client.CatchUpRef(t.Context(), through); result != HeadCheckCatchUpUnserved ||
		!errors.Is(err, ErrSidecarStoreFailed) || blocked.attempts == 0 {
		t.Fatalf("private transcript, result %v, %d scratch attempts, error %v", result, blocked.attempts, err)
	}
	if _, held, err := client.pins.Pin(world.repoId, world.refId); held || err != nil {
		t.Fatalf("witness advanced a pin on scratch failure, error %v", err)
	}
}
