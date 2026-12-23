//go:build !ios_extension

// One record stream as its own writer indexes it (§11.14's companion row; DESIGN-DETAILS 1.2.6 and 15.2.9;
// DESIGN-COMPUTE §39.10; SEARCH-M10-14): the content ref and the run cards of a companion push that W_R, the stream's
// one writer, builds from its own replica of the log. Nothing is journaled: a stream's entries are created once and
// never change, so the units 1.2.6's journal would hold are read again from the log, and this writer's own coverage row
// in ur/index says which of them it still owes, a restart or a lost push included.
//
//	head       the log's reader brought to evs's heads, then the stream's newest verified push
//	pushes     each push of the stream, its changes the entries it created there. All are this writer's
//	reads      a build lists what the stream gained past the row and the entries of the runs those belong to, without
//	           a body, and copies the text of one run at a time, never the whole log (record_reader_stream.go)
//	documents  each entry the log indexes, and a card and turns for each run that moved, folded a run at a time. A
//	           run's bodies held apart (DESIGN-COMPUTE §24.5) are read for its fold and dropped after it
//	bound      a build takes at most BuildRunCount runs: its pin stops below the first push past them, as below a
//	           blocked document, and the next build goes on from there, so an old log is indexed in steps, each kept
//
// A body this device cannot fetch now, one its writer holds back at a cap among them, leaves its words out: the run's
// next entry folds the card again. What reads a body, a prompt or a path goes into no log or error (I-13). One build at
// a time: the backfiller calls Pushes, BlockedFrom, State and Cards in that order.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A record stream's paths asked for: its index holds no names, and a whole build reads its log by IndexRecordLog.
var errIndexRecordNames = errors.New("index record stream asked for its names")

// What the content reads of a log past IndexRecordLog's own reads: *RecordReader's.
type indexRecordMovedReader interface {
	// The entries of the stream's versions in (after, through] and every other the stream holds of their runs, none with
	// a body.
	streamMoved(logId Id, streamSidecarId Id, after uint64, through uint64) []*RecordReadEntry
	// The stream's entries of runId through version through, with the bodies held here; for no run, those of no run at
	// versions in (after, through]. Of kinds, or of every kind for none.
	streamRunEntries(logId Id, streamSidecarId Id, runId Id, after uint64, through uint64, kinds ...RecordKind) []*RecordReadEntry
	// Shows visit each session entry of runId whose body is held apart and unread, with its body.
	visitRunBodies(ctx context.Context, logId Id, runId Id, visit func(entry *RecordReadEntry) error) error
}

var _ indexRecordMovedReader = (*RecordReader)(nil)

// What a content is of.
type indexRecordContentArgs struct {
	log    *IndexRecordLog
	reader indexRecordMovedReader
	// W_R, this device, and R's ref_id.
	streamSidecarId Id
	refId           Id
	// Nil takes the defaults.
	settings *IndexRecordContentSettings
}

// One stream's content ref and card seam for its own writer's builds.
type indexRecordContent struct {
	args     *indexRecordContentArgs
	settings *IndexRecordContentSettings
	moved    *indexRecordMoved
}

var _ indexContentRef = (*indexRecordContent)(nil)
var _ indexBackfillCards = (*indexRecordContent)(nil)

// What one build read of the stream, and what it folded of it.
type indexRecordMoved struct {
	after   uint64
	through uint64
	// Without their bodies.
	entries []*RecordReadEntry
	// Each entry path the stream gained past after, with its version.
	pathVersions map[string]uint64
	// Set by BlockedFrom: each entry document by path, and the cards and turns with the version each run last moved at.
	pathDocuments map[string]*IndexDocument
	cards         []*IndexDocument
	cardVersions  []uint64
	// The first push past the build's runs, 0 for none.
	cutVersion uint64
}

// A content over args.
func newIndexRecordContent(args *indexRecordContentArgs) (*indexRecordContent, error) {
	if args == nil || args.log == nil || args.reader == nil || args.streamSidecarId == (Id{}) || args.refId == (Id{}) {
		return nil, errIndexRecordArgs
	}
	settings := args.settings
	if settings == nil {
		settings = DefaultIndexRecordContentSettings()
	}
	copied := *args
	return &indexRecordContent{args: &copied, settings: settings}, nil
}

// See indexContentRef.
func (self *indexRecordContent) RefId() Id {
	return self.args.refId
}

// The stream as the reader holds it, nil for one it holds no push of.
func (self *indexRecordContent) stream() *RecordReadStream {
	streams, _ := self.args.log.reader.Streams(self.args.log.logId)
	for _, stream := range streams {
		if stream.StreamSidecarId == self.args.streamSidecarId && stream.RefId == self.args.refId && 0 < len(stream.Pushes) {
			return stream
		}
	}
	return nil
}

// Brings the log to evs's heads and answers the stream's newest verified push (1.2.6's step 3).
func (self *indexRecordContent) Head(ctx context.Context) (*indexContentHead, error) {
	self.moved = nil
	if err := self.args.log.reader.Sync(ctx, self.args.log.logId); err != nil {
		return nil, err
	}
	stream := self.stream()
	if stream == nil {
		return &indexContentHead{}, nil
	}
	newest := stream.Pushes[len(stream.Pushes)-1]
	return &indexContentHead{version: newest.Version, signedTimeMs: newest.TimeMillis}, nil
}

// What the stream gained in (after, through], read once a build.
func (self *indexRecordContent) movedIn(after uint64, through uint64) *indexRecordMoved {
	if self.moved != nil && self.moved.after == after && self.moved.through == through {
		return self.moved
	}
	moved := &indexRecordMoved{
		after: after, through: through, pathVersions: map[string]uint64{},
		entries: self.args.reader.streamMoved(self.args.log.logId, self.args.streamSidecarId, after, through),
	}
	for _, entry := range moved.entries {
		for _, entryCopy := range self.copies(entry) {
			if after < entryCopy.Version && entryCopy.Version <= through {
				moved.pathVersions[entryCopy.Path] = entryCopy.Version
			}
		}
	}
	self.moved = moved
	return moved
}

// An entry's copies in this stream.
func (self *indexRecordContent) copies(entry *RecordReadEntry) []*RecordEntryCopy {
	return slices.DeleteFunc(slices.Clone(entry.Copies), func(entryCopy *RecordEntryCopy) bool {
		return entryCopy.StreamSidecarId != self.args.streamSidecarId
	})
}

// See indexContentRef.
func (self *indexRecordContent) Pushes(ctx context.Context, afterVersion uint64, throughVersion uint64) ([]*indexContentPush, error) {
	stream := self.stream()
	if stream == nil {
		return nil, nil
	}
	versionChanges := map[uint64][]*indexContentChange{}
	moved := self.movedIn(afterVersion, throughVersion)
	for path, version := range moved.pathVersions {
		versionChanges[version] = append(versionChanges[version], &indexContentChange{path: path})
	}
	pushes := []*indexContentPush{}
	for _, push := range stream.Pushes {
		if push.Version <= afterVersion || throughVersion < push.Version {
			continue
		}
		pushes = append(pushes, &indexContentPush{
			version: push.Version, signedTimeMs: push.TimeMillis, signer: self.args.streamSidecarId, changes: versionChanges[push.Version],
		})
	}
	return pushes, nil
}

// An entry's document at the version that created its path, none for a kind the log does not index, a card source
// among them: its words are in the run's card and turns. An entry path is written once.
func (self *indexRecordContent) State(ctx context.Context, path string, refVersion uint64) (*indexContentState, error) {
	moved := self.moved
	if moved == nil || moved.through != refVersion {
		return nil, errIndexRecordBehind
	}
	version, held := moved.pathVersions[path]
	if !held {
		return &indexContentState{}, nil
	}
	state := &indexContentState{version: version, commitVersion: version, documents: []*IndexDocument{}, once: true}
	if document := moved.pathDocuments[path]; document != nil {
		state.documents, state.tainted = []*IndexDocument{document}, document.Tainted
	}
	return state, nil
}

// A record stream has no names partition and takes no whole build here.
func (self *indexRecordContent) Paths(ctx context.Context, refVersion uint64, visit func(path string, byteCount uint64) error) error {
	return errIndexRecordNames
}

// Step 2a, the log's.
func (self *indexRecordContent) ReadErasures(ctx context.Context) error {
	return self.args.log.ReadErasures(ctx)
}

// Folds what moved, and answers the lowest version the build may not reach: a blocked document's, or the first push
// past the build's runs.
func (self *indexRecordContent) BlockedFrom(ctx context.Context, refId Id, afterVersion uint64, pin uint64, epoch uint64, set *protocol.IndexErasureSet) (uint64, error) {
	moved := self.movedIn(afterVersion, pin)
	moved.pathDocuments, moved.cards, moved.cardVersions = map[string]*IndexDocument{}, nil, nil
	runs := self.runsOf(moved)
	blocked := moved.cutVersion
	through := pin
	if blocked != 0 {
		through = blocked - 1
	}
	erasures := newIndexRecordErasures(self.args.log.heldErasures(), set)
	fold := func(entries []*RecordReadEntry) error {
		source, err := newIndexRecordSource(&indexRecordSourceArgs{
			stream: &indexRecordMovedStream{content: self, entries: entries}, epoch: epoch, erasures: erasures,
			settings: self.args.log.settings, format: self.args.log.format,
		})
		if err != nil {
			return err
		}
		built, err := source.build(ctx, pin)
		if err != nil {
			return err
		}
		for _, document := range built.entries {
			// a run's older entries are folded into its card and stand in the index already
			if afterVersion < document.Version {
				moved.pathDocuments[string(document.Name)] = document
			}
		}
		moved.cards = append(moved.cards, built.cards...)
		moved.cardVersions = append(moved.cardVersions, built.cardCs...)
		take := func(version uint64) {
			if afterVersion < version && version <= pin && (blocked == 0 || version < blocked) {
				blocked = version
			}
		}
		for runId := range built.blockedRuns {
			for _, version := range built.runVersions[runId] {
				take(version)
			}
		}
		for _, version := range built.blockedEntry {
			take(version)
		}
		return nil
	}
	log := self.args.log
	kinds := indexRecordReadKinds(log.logKind)
	if err := fold(self.args.reader.streamRunEntries(log.logId, self.args.streamSidecarId, Id{}, afterVersion, through, kinds...)); err != nil {
		return 0, err
	}
	for _, run := range runs {
		entries := self.args.reader.streamRunEntries(log.logId, self.args.streamSidecarId, run.runId, 0, pin, kinds...)
		// a run that moves again past the build's last push gets its card from a later build, so no text held apart is
		// read for it now
		if moved.cutVersion == 0 || run.newest < moved.cutVersion {
			if err := self.readApart(ctx, run.runId, entries); err != nil {
				return 0, err
			}
		}
		if err := fold(entries); err != nil {
			return 0, err
		}
	}
	return blocked, nil
}

// Whether the last build stopped below version+1 by its own bound, so that the next goes on from there.
func (self *indexRecordContent) stoppedAt(version uint64) bool {
	return self.moved != nil && self.moved.cutVersion != 0 && self.moved.cutVersion == version+1
}

// See indexBackfillCards.
func (self *indexRecordContent) Cards(ctx context.Context, refId Id, versions []uint64, pin uint64, epoch uint64, set *protocol.IndexErasureSet) ([]*IndexDocument, error) {
	moved := self.moved
	if moved == nil || moved.through != pin || moved.pathDocuments == nil {
		return nil, errIndexRecordBehind
	}
	documents := []*IndexDocument{}
	for index, document := range moved.cards {
		if slices.Contains(versions, moved.cardVersions[index]) {
			documents = append(documents, document)
		}
	}
	return documents, nil
}

// One run that moved.
type indexRecordMovedRun struct {
	runId Id
	// The first version past the build's row that moved it, and the newest a source of its card holds.
	first  uint64
	newest uint64
}

// The runs that moved, in the order each first did; sets where the build stops, below the first push that moves a run
// past BuildRunCount.
func (self *indexRecordContent) runsOf(moved *indexRecordMoved) []*indexRecordMovedRun {
	sources := indexRunCardSources(self.args.log.logKind)
	held := map[Id]*indexRecordMovedRun{}
	runs := []*indexRecordMovedRun{}
	for _, entry := range moved.entries {
		runId, ok := recordEntryRunId(entry)
		if !ok {
			continue
		}
		run := held[runId]
		if run == nil {
			run = &indexRecordMovedRun{runId: runId}
			held[runId] = run
			runs = append(runs, run)
		}
		source := slices.Contains(sources, entry.Kind())
		for _, entryCopy := range self.copies(entry) {
			if moved.through < entryCopy.Version {
				continue
			}
			if source {
				run.newest = max(run.newest, entryCopy.Version)
			}
			if moved.after < entryCopy.Version && (run.first == 0 || entryCopy.Version < run.first) {
				run.first = entryCopy.Version
			}
		}
	}
	slices.SortFunc(runs, func(a *indexRecordMovedRun, b *indexRecordMovedRun) int {
		return cmp.Or(cmp.Compare(a.first, b.first), a.runId.Cmp(b.runId))
	})
	moved.cutVersion = 0
	if limit := self.settings.BuildRunCount; 0 < limit && limit < len(runs) {
		// a push that moves several runs is taken whole, so every build passes at least one push
		past := max(runs[limit].first, runs[0].first+1)
		if place := slices.IndexFunc(runs, func(run *indexRecordMovedRun) bool { return past <= run.first }); 0 <= place {
			moved.cutVersion = runs[place].first
			runs = runs[:place]
		}
	}
	return runs
}

// Reads the bodies of a run's entries that its writer filed apart and this device has not read, into entries, for one
// fold alone: the reader keeps none.
func (self *indexRecordContent) readApart(ctx context.Context, runId Id, entries []*RecordReadEntry) error {
	places := map[Id]int{}
	if slices.Contains(indexRunCardSources(self.args.log.logKind), RecordKindSessionEntry) {
		for place, entry := range entries {
			if entry.State == RecordEntryDeferred {
				places[entry.EntryId] = place
			}
		}
	}
	if len(places) == 0 {
		return nil
	}
	return self.args.reader.visitRunBodies(ctx, self.args.log.logId, runId, func(entry *RecordReadEntry) error {
		if place, ok := places[entry.EntryId]; ok {
			// the reader clears what it showed once this returns
			entries[place].Body, entries[place].State = slices.Clone(entry.Body), RecordEntryLive
			entries[place].BodyInvalid, entries[place].BodyGeneric = entry.BodyInvalid, entry.BodyGeneric
		}
		return nil
	})
}

// The stream one fold reads: the entries given it, as IndexRecordSource reads a stream.
type indexRecordMovedStream struct {
	content *indexRecordContent
	entries []*RecordReadEntry
}

// See indexRecordStream.
func (self *indexRecordMovedStream) LogKind() protocol.RepoKind {
	return self.content.args.log.logKind
}

// See indexRecordStream.
func (self *indexRecordMovedStream) RefId() Id {
	return self.content.args.refId
}

// See indexRecordStream.
func (self *indexRecordMovedStream) Entries(ctx context.Context, refVersion uint64) ([]*indexRecordEntry, error) {
	log := self.content.args.log
	stream := newIndexRecordReaderStream(log.reader, log.logId, log.logKind, self.content.args.streamSidecarId, self.content.args.refId)
	entries := []*indexRecordEntry{}
	for _, entry := range self.entries {
		entries = stream.appendCopies(entries, entry, refVersion)
	}
	return entries, nil
}
