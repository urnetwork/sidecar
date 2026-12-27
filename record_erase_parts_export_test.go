//go:build !sidecar_http && !ios_extension

package sidecar

// Lets the tests outside the package index a run's card and its turns as a push does, for the index's part of an
// erasure.

import (
	"context"
	"crypto/sha256"
	"math"
	"slices"
)

// PushRun indexes runId's card and every turn of it in the stream of streamSidecarId, whose ref is refId, as reader
// reads the stream now, in writerId's files, a push each: the turns' doc_keys, by key.
func (self *RecordEraseTestIndex) PushRun(reader *RecordReader, logId Id, streamSidecarId Id, refId Id, runId Id, writerId Id) [][16]byte {
	self.t.Helper()
	ctx := context.Background()
	head := uint64(0)
	streams, _ := reader.Streams(logId)
	for _, stream := range streams {
		if stream.StreamSidecarId == streamSidecarId && 0 < len(stream.Pushes) {
			head = stream.Pushes[len(stream.Pushes)-1].Version
		}
	}
	stream := newIndexRecordReaderStream(reader, logId, self.logKind, streamSidecarId, refId)
	epoch := self.view().head.indexEpoch
	erased := func(*indexRecordEntry) bool { return false }
	card, _, err := searchRunCard(ctx, stream, runId, head, epoch, erased, DefaultIndexRecordSettings(), self.world.settings)
	if err != nil || card == nil {
		self.t.Fatalf("no card to index: %v", err)
	}
	entries, err := stream.Entries(ctx, head)
	if err != nil {
		self.t.Fatal(err)
	}
	turns, err := indexTurnDocuments(&indexRunCardArgs{
		logKind: self.logKind, entries: entries, runId: runId, epoch: epoch, erasedAtEpoch: erased, settings: DefaultIndexRecordSettings(), format: self.world.settings,
	}, card)
	if err != nil {
		self.t.Fatal(err)
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		self.t.Fatal(err)
	}
	keys := [][16]byte{}
	for _, document := range append([]*IndexDocument{card}, turns...) {
		prepared, err := document.prepare(normalizer, true, refId, self.world.settings)
		if err != nil {
			self.t.Fatal(err)
		}
		view := self.view()
		guard, err := indexNewEpochGuard(view)
		if err != nil {
			self.t.Fatal(err)
		}
		key := self.DocKey(refId, document.Name)
		plan, err := indexPlanHead(ctx, &indexHeadPlanArgs{
			view: view, root: view.writeRoot(), writer: writerId, signedTimeMs: self.world.at.UnixMilli(),
			tables: indexLinkedTables(), mayMerge: false,
			pending: []*indexPendingDocument{{kind: indexEntryFull, key: key, version: document.Version, keys: prepared.keys, row: prepared.row}},
		})
		if err != nil {
			self.t.Fatal(err)
		}
		if plan.mergeFirst || plan.mergeInPush {
			self.t.Fatalf("a push that cannot commit by itself: %+v", plan)
		}
		push, err := guard.push(indexPushIndex, self.world.at.UnixMilli(), plan.files(), plan.removals())
		if err != nil {
			self.t.Fatal(err)
		}
		if _, err := self.world.ref.store(writerId).Commit(ctx, push); err != nil {
			self.t.Fatal(err)
		}
		if document != card {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, compareIndexKeys)
	return keys
}

// The next count CLOSUREs answer that the eraser's allowance is spent.
func (self *RecordEraseTestIndex) RefuseClosures(count int) {
	self.evs.stateLock.Lock()
	defer self.evs.stateLock.Unlock()
	for range count {
		self.evs.closureRefusals = append(self.evs.closureRefusals, &indexRefusal{kind: indexRefusalRetry, retryAfter: 1})
	}
}

// Has each index file that holds one of keys read as one that breaks its format, until read is called.
func (self *RecordEraseTestIndex) Unread(keys [][16]byte) (read func()) {
	self.t.Helper()
	listed := indexEraseListed{}
	for _, key := range keys {
		listed[key] = math.MaxUint64
	}
	ref := self.world.ref
	ref.stateLock.Lock()
	defer ref.stateLock.Unlock()
	held := map[*testIndexFile][]byte{}
	for path, versions := range ref.headStateWithLock().files {
		parsed, ok := indexParsePath(path, true)
		if !ok || !indexPathHoldsDocuments(parsed.kind) {
			continue
		}
		stored := versions[len(versions)-1]
		holds, err := indexHolds(parsed, stored.plaintext, listed, self.world.settings)
		if err != nil {
			self.t.Fatal(err)
		}
		if holds {
			held[stored] = stored.plaintext
		}
	}
	if len(held) == 0 {
		self.t.Fatal("no index file holds the documents")
	}
	for stored, plaintext := range held {
		stored.plaintext = make([]byte, len(plaintext))
		stored.version.contentSha256 = sha256.Sum256(stored.plaintext)
	}
	return func() {
		ref.stateLock.Lock()
		defer ref.stateLock.Unlock()
		for stored, plaintext := range held {
			stored.plaintext, stored.version.contentSha256 = plaintext, sha256.Sum256(plaintext)
		}
	}
}

// How many documents of erasureId, its parts' among them, the set lists, and under how many ids.
func (self *RecordEraseTestIndex) ErasureParts(erasureId Id) (documentCount int, idCount int) {
	self.t.Helper()
	erasureSet := self.view().erasureSet
	listed := indexErasurePartsListed(erasureSet, erasureId)
	if own := indexErasureOf(erasureSet, erasureId); own != nil {
		listed = append(listed, own)
	}
	for _, erasure := range listed {
		documentCount += len(erasure.GetDocs())
	}
	return documentCount, len(listed)
}

// What every eraser of the record runs by from here; SetSettingsForTest holds for one eraser alone.
func (self *SidecarRecord) SetEraserSettingsForTest(settings *RecordEraserSettings) {
	self.erasingState().settings = settings
}
