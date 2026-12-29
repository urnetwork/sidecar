//go:build !ios_extension

// Companion pushes (§11.14's companion row, §11.11's index row; R-EVS-21, D-EVS-49, FI-18, FS-74, FS-108; DESIGN-DETAILS
// 1.2.6's companion build, 1.2.7's fences and 1.7's note for SEARCH-M10-14; SEARCH-M10-14): for git-mode refs and
// record streams the index rides ur/index, where each committer publishes what its journal owes in a head of its own.
//
// A build, whose order is its fence (R5):
//
//	1 t = now, the push's signed time, taken before any read
//	2 ur/index's head from evs: base b, index_epoch, the erasure set, the writer's own files in the bucket of t; units
//	  journaled below the set's listed_since lose their key sets, extracted again below (the epoch guard)
//	3 for each content ref with a committed unit, its head read from evs, never a cache: the pin p_R
//	4 due: every committed unit with c <= p_R; per doc_key the unit with the highest c gives the document, dropped
//	  when superseded (R at p_R holds its path at a higher version or removed at a higher one, or R was deleted or
//	  re-created since), covered (a horizon row for R at the base is at or above c), erased (the erasure set lists it
//	  at or above its version) or ignored (EVS1-M6-04's judge ignores the unit's push under the repo's prefix
//	  rules, DESIGN-DETAILS 16.7's scope note); a ref DELETE gives a ref tombstone, the newest of a ref
//	5 plan(b, this writer, t, the documents left, coverage) (1.2.3), coverage the rows of this writer's newest head
//	  with {R, p_R, horizon false} for each R of step 3, raised even where every unit was dropped, so an ignored or
//	  superseded push stops reading as unindexed
//	6 sent within IndexPushLife of t: on its commit every due unit leaves; on 409 for a path, 409 INDEX_EPOCH, a 429
//	  or the life passing, the units are committed again and the build starts over at step 1, never resending a
//	  push as built
//
// Cadence (QD-511): a build at most once a Search.CompanionInterval while a unit is committed, at once when the
// committed units' entries would fill the writer's head, and before the device sleeps or exits (Flush). A build that
// leaves nothing and raises no row sends nothing, since a push of ur/index is charged to the content it indexes
// (§11.13). A unit whose put the bound stripped is extracted again from R's text at p_R, or dropped to be backfilled.
//
// A git-mode ref (indexNamedContent; DESIGN-COMPUTE §39.5) asks more of a build:
//
//	whole     its units name paths, each entered as it stands at p_R, every chunk of it, if the unit's push is still the
//	          one that changed it last
//	missed    a push of this writer that no unit holds, by the ref's own log, is journaled and the build started over: one
//	          that a crash kept from the journal, or from before this device journaled at all. One that only just
//	          committed is left to the push itself, which knows what it moved (CompanionJournalWait), and the build ends
//	          below it. So the writer's row never says that the index holds a push that it does not
//	names     the ref's names partition takes what the units' pushes changed in the same push, a moved file under the
//	          identity it had
//	horizon   where every push up to p_R is in the index, the ref's horizon goes there too: a reader looks at no push
//	          below it
//	bound     past CompanionBuildByteCount of entries a build pushes what it has, with no row and no name, and goes on
//	behind    a ref more than CompanionLogCount versions past what the index holds, and a partition larger than a device
//	          that may not merge reads (CompanionNamesByteCount), waits for a backfill (errIndexCompanionBehind)
//
// Not here: a record log's card markers, step 2a's erasure-ref read at a new epoch, and again units (DESIGN-DETAILS
// 15.2.9), which wait on SEARCH-M10-28's cards; a sent unit whose outcome a restart cannot settle by push id returns to
// committed and is published again, its entries the same versions. Barriers evs.index.companion.built and .pushed,
// keyed <repo>:<ref>. Safe for concurrent use: one build at a time.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A build refused CompanionAttemptCount times: its units stay committed for the next.
	errIndexCompanionRefused = errors.New("index companion push refused")
	// A push past DirectBytes merges in the push, which pads under K_index_g, and no key source was given.
	errIndexCompanionPadKey = errors.New("index companion push merging with no pad key")
	// Every unit follows a push of this writer that has yet to journal its own.
	errIndexCompanionJournaling = errors.New("index companion push waiting for a journal")
	// The index is further behind than a companion push makes up for: its units wait for a backfill.
	errIndexCompanionBehind = errors.New("index is further behind than a companion push makes up for")
)

// What a companion builder builds with.
type indexCompanionArgs struct {
	journal *IndexJournal
	// ur/index's store, and the content refs its units name, by ref_id.
	store    indexRefStore
	contents func(refId Id) indexContentRef
	// EVS1-M6-04's judge for a content ref; nil judges nothing ignored.
	prefixVerdict func(refId Id) indexPrefixVerdict
	repoId        Id
	indexRefId    Id
	repoKind      protocol.RepoKind
	groupInbox    bool
	writer        Id
	isAdmin       func(file *indexFileVersion) bool
	tables        indexTables
	mayMerge      func() bool
	// K_index_g of the generation a merge inside the push pads under; nil refuses such a push, which waits.
	padKey   func(ctx context.Context) (*indexPadKey, error)
	refKey   []byte
	settings *SidecarSearchSettings
	format   *IndexFormatSettings
	clock    Clock
	log      Logger
}

// One repo's companion builder. Construct with newIndexCompanion.
type IndexCompanion struct {
	args *indexCompanionArgs
	// One build at a time.
	buildLock sync.Mutex

	stateLock  sync.Mutex
	lastPushAt time.Time
	dueNow     bool
}

// A builder over args.
func newIndexCompanion(args *indexCompanionArgs) (*IndexCompanion, error) {
	if args == nil || args.journal == nil || args.store == nil || args.contents == nil || args.isAdmin == nil ||
		args.settings == nil || args.format == nil || args.writer == (Id{}) {
		return nil, fmt.Errorf("%w: a companion needs its journal, store, contents, admins and settings", ErrSearchCacheArgs)
	}
	if args.settings.CompanionInterval <= 0 || args.settings.CompanionAttemptCount <= 0 {
		return nil, fmt.Errorf("%w: the companion's settings", ErrSearchCacheArgs)
	}
	copied := *args
	copied.clock = clockOrReal(args.clock)
	copied.log = loggerOrDefault(args.log)
	return &IndexCompanion{args: &copied}, nil
}

// The barrier key of ur/index: <repo>:<ref>, an opaque id with no slash (testhook.go; I-13).
func (self *IndexCompanion) barrierKey() string {
	return self.args.repoId.String() + ":" + self.args.indexRefId.String()
}

// Journals a unit (IndexJournal.Committed), and makes a build due at once when the committed units' entries would
// fill the writer's head.
func (self *IndexCompanion) Committed(unit *indexJournalUnit) error {
	if err := self.args.journal.Committed(unit); err != nil {
		return err
	}
	byteCount := 0
	err := self.args.journal.each(func(held *indexJournalUnit) (bool, error) {
		if held.state != indexJournalCommitted {
			return true, nil
		}
		for _, document := range held.documents {
			entry := &indexEntry{kind: indexEntryTombstone, key: document.key, version: document.version}
			if !document.remove && !document.refTombstone && document.keys != nil {
				entry = &indexEntry{kind: indexEntryFull, key: document.key, version: document.version, row: document.row, keys: document.keys}
			}
			encoded, err := entry.appendEncoded(nil, true, self.args.format)
			if err != nil {
				return false, err
			}
			byteCount += len(encoded)
		}
		return byteCount < self.args.format.SlotMaxByteCount, nil
	})
	if err != nil {
		return err
	}
	if self.args.format.SlotMaxByteCount <= byteCount {
		self.stateLock.Lock()
		self.dueNow = true
		self.stateLock.Unlock()
	}
	return nil
}

// Whether a unit is committed.
func (self *IndexCompanion) pending() (bool, error) {
	found := false
	err := self.args.journal.each(func(unit *indexJournalUnit) (bool, error) {
		found = unit.state == indexJournalCommitted
		return !found, nil
	})
	return found, err
}

// Builds when one is due: a committed unit and a CompanionInterval since the last push, or at once when the head
// would fill. Answers whether it built.
func (self *IndexCompanion) Tick(ctx context.Context) (bool, error) {
	pending, err := self.pending()
	if err != nil || !pending {
		return false, err
	}
	self.stateLock.Lock()
	due := self.dueNow || self.lastPushAt.IsZero() || !self.args.clock.Now().Before(self.lastPushAt.Add(self.args.settings.CompanionInterval))
	self.stateLock.Unlock()
	if !due {
		return false, nil
	}
	return true, self.build(ctx)
}

// Builds now if any unit is committed: before the device sleeps or exits.
func (self *IndexCompanion) Flush(ctx context.Context) error {
	pending, err := self.pending()
	if err != nil || !pending {
		return err
	}
	return self.build(ctx)
}

// When the next build is due, the zero time for none pending.
func (self *IndexCompanion) NextDue() (time.Time, error) {
	pending, err := self.pending()
	if err != nil || !pending {
		return time.Time{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.dueNow || self.lastPushAt.IsZero() {
		return self.args.clock.Now(), nil
	}
	return self.lastPushAt.Add(self.args.settings.CompanionInterval), nil
}

// One build, started over after each refusal it rebuilds after, at most CompanionAttemptCount times.
func (self *IndexCompanion) build(ctx context.Context) error {
	self.buildLock.Lock()
	defer self.buildLock.Unlock()
	for attempt := 0; attempt < self.args.settings.CompanionAttemptCount; attempt += 1 {
		done, more, err := self.attempt(ctx)
		if err != nil || done {
			return err
		}
		if more {
			// a push went out, so the next build is no attempt at the same one
			attempt = -1
		}
	}
	return fmt.Errorf("%w: refused %d times", errIndexCompanionRefused, self.args.settings.CompanionAttemptCount)
}

// A content ref's work in one build.
type indexCompanionRef struct {
	content indexContentRef
	pin     uint64
	verdict indexPrefixVerdict
	// A git-mode ref's: its names' reader, the horizon the build may raise it to, and the units whose pushes the build
	// covers, by version.
	named   indexNamedContent
	horizon uint64
	units   map[uint64]*indexJournalUnit
}

// Where a file that the ref's units moved was before the first of them, nil for one that none moved, and whether they
// made it there. A name made anew after a move is another file.
func (self *indexCompanionRef) movedFrom(name string) (*indexJournalMove, bool) {
	units := slices.SortedFunc(maps.Values(self.units), func(a *indexJournalUnit, b *indexJournalUnit) int { return cmp.Compare(b.version, a.version) })
	var from *indexJournalMove
	for _, unit := range units {
		if move := unit.moves[name]; move != nil {
			from, name = move, move.From
			continue
		}
		if slices.ContainsFunc(unit.documents, func(document *indexJournalDocument) bool { return document.name == name && document.created }) {
			return from, true
		}
	}
	return from, false
}

// Journals the pushes of this writer that no unit holds, and answers whether it found any: the ref's log says what the
// writer signed past the index's own rows. It sets how far the index holds every push of the ref once this build is in.
func (self *IndexCompanion) takeMissed(ctx context.Context, root *indexViewRoot, refId Id, ref *indexCompanionRef, units []*indexJournalUnit) (bool, error) {
	args := self.args
	horizon, rows := indexCoverageRows(root, refId)
	// what a backfill or another writer said is said again: a reader looks at the newest bucket's slots alone
	ref.horizon = horizon
	after, whole := horizon, true
	limit := uint64(max(0, args.settings.CompanionLogCount))
	if own := rows[args.writer]; limit < ref.pin-min(ref.pin, after) && after < own {
		// the versions below the writer's own row are its own business no more
		after, whole = own, false
	}
	if ref.pin <= after {
		return false, nil
	}
	if limit < ref.pin-after {
		return false, errIndexCompanionBehind
	}
	journaled := map[uint64]bool{}
	for _, unit := range units {
		if unit.refId == refId {
			journaled[unit.version] = true
		}
	}
	missed := map[uint64]bool{}
	first := ref.pin + 1
	youngMs := args.clock.Now().Add(-args.settings.CompanionJournalWait).UnixMilli()
	if err := ref.named.Signers(ctx, after, ref.pin, func(version uint64, signer Id, signedTimeMs int64) {
		switch {
		case version <= rows[signer]:
		case signer != args.writer:
			first = version
		case journaled[version]:
		case youngMs < signedTimeMs:
			// the push that made it is still at its journal, which alone says what it moved: this build ends below it
			ref.pin, first = version-1, min(first, version)
			clear(missed)
		default:
			missed[version] = true
		}
	}); err != nil {
		return false, err
	}
	if limit := args.settings.CompanionMissedCount; 0 < limit && limit < len(missed) && (args.mayMerge == nil || !args.mayMerge()) {
		return false, errIndexCompanionBehind
	}
	if len(missed) != 0 {
		found, err := ref.named.Units(ctx, args.refKey, missed)
		if err != nil {
			return false, err
		}
		for _, unit := range found {
			if err := args.journal.Committed(unit); err != nil {
				return false, err
			}
		}
		return true, nil
	}
	if whole && horizon < first-1 {
		ref.horizon = first - 1
	}
	return false, nil
}

// One build and its push: whether the journal is done, or whether a push took a part of it; neither, with no error, to
// build again.
func (self *IndexCompanion) attempt(ctx context.Context) (done bool, more bool, err error) {
	args := self.args
	// 1: the push's signed time, before any read
	signedTime := args.clock.Now()
	// 2: ur/index at its head
	view, err := indexLoadView(ctx, &indexViewArgs{
		store: args.store, repoId: args.repoId, refId: args.indexRefId, repoKind: args.repoKind, groupInbox: args.groupInbox, companion: true,
		isAdmin: args.isAdmin, settings: args.format,
	})
	if errors.Is(err, errIndexCollected) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	guard, err := indexNewEpochGuard(view)
	if err != nil {
		return false, false, err
	}
	if view.newerFormat {
		return false, false, errIndexMergeNewerFormat
	}
	root := view.writeRoot()
	if args.mayMerge == nil || !args.mayMerge() {
		byteCount := 0
		for _, file := range root.namesShardFiles {
			byteCount += file.byteCount
		}
		if limit := args.settings.CompanionNamesByteCount; 0 < limit && limit < int64(byteCount) {
			return false, false, errIndexCompanionBehind
		}
	}
	// units begun below the set's listed_since are extracted again from the text, or dropped (the epoch guard)
	if _, err := guard.rebuildJournal(args.journal); err != nil {
		return false, false, err
	}
	units, err := args.journal.units()
	if err != nil {
		return false, false, err
	}
	committed := []*indexJournalUnit{}
	for _, unit := range units {
		if unit.state == indexJournalCommitted {
			committed = append(committed, unit)
		}
	}
	if root.settingsUnread {
		// what is to publish stays, since the index may be on
		return false, false, ErrEvsIndexSettingsUnread
	}
	if root.off() {
		// an index turned off holds nothing to publish; the build that turns it on indexes from the text
		seqs := []uint64{}
		for _, unit := range committed {
			seqs = append(seqs, unit.seq)
		}
		return true, false, args.journal.remove(seqs)
	}
	// 3: each content ref's pin, read after the index
	refs := map[Id]*indexCompanionRef{}
	refIds := []Id{}
	for _, unit := range committed {
		if refs[unit.refId] != nil {
			continue
		}
		content := args.contents(unit.refId)
		if content == nil {
			continue
		}
		head, err := content.Head(ctx)
		if err != nil {
			return false, false, err
		}
		ref := &indexCompanionRef{content: content, pin: head.version}
		if args.prefixVerdict != nil {
			ref.verdict = args.prefixVerdict(unit.refId)
		}
		if ref.named, _ = content.(indexNamedContent); ref.named != nil {
			ref.units = map[uint64]*indexJournalUnit{}
			missed, err := self.takeMissed(ctx, root, unit.refId, ref, units)
			if err != nil || missed {
				return false, false, err
			}
		}
		refs[unit.refId] = ref
		refIds = append(refIds, unit.refId)
	}
	slices.SortFunc(refIds, func(a Id, b Id) int { return compareIndexKeys(a, b) })
	// 4: what is due, and what of it leaves unpublished
	horizons := indexCompanionHorizons(root)
	due := []*indexJournalUnit{}
	dropped := []uint64{}
	newest := map[[indexIdByteCount]byte]*indexCompanionDocument{}
	refTombstones := map[Id]*indexJournalDocument{}
	// the normalizer is this build's; the headers name args.tables, as a backfill's do
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return false, false, err
	}
	for _, unit := range committed {
		ref := refs[unit.refId]
		if ref == nil || ref.pin < unit.version {
			continue
		}
		due = append(due, unit)
		if horizon := horizons[unit.refId]; unit.version <= horizon {
			// covered: a backfill indexed that push, or found it superseded
			dropped = append(dropped, unit.seq)
			continue
		}
		ignored, err := self.ignored(ctx, ref, unit)
		if err != nil {
			return false, false, err
		}
		if ignored {
			// a version this device ignores is indexed by no one; the row raised below counts its push
			dropped = append(dropped, unit.seq)
			continue
		}
		if ref.units != nil {
			ref.units[unit.version] = unit
		}
		for _, document := range unit.documents {
			if document.done {
				continue
			}
			if document.refTombstone {
				refId := Id(document.key)
				if held := refTombstones[refId]; held == nil || held.version < document.version {
					refTombstones[refId] = document
				}
				continue
			}
			if held := newest[document.key]; held == nil || held.unit.version < unit.version {
				newest[document.key] = &indexCompanionDocument{unit: unit, document: document}
			}
		}
	}
	if len(due) == 0 {
		// each waits for a push that is still at its journal (takeMissed)
		return false, false, errIndexCompanionJournaling
	}
	pending := []*indexPendingDocument{}
	entering := &indexBackfillBuild{
		backfiller: &IndexBackfiller{args: indexBackfillArgs{refKey: args.refKey, groupInbox: args.groupInbox}},
		view:       view, root: root, normalizer: normalizer,
	}
	byteCount, enteredCount := 0, 0
	partial := false
	entered := map[[indexIdByteCount]byte]bool{}
	binaries := map[string]bool{}
	keys := [][indexIdByteCount]byte{}
	for key := range newest {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, compareIndexKeys)
	ahead := map[Id][]string{}
	for _, key := range keys {
		if held := newest[key]; !guard.erased(held.document.key, held.document.version) && !held.document.remove {
			ahead[held.unit.refId] = append(ahead[held.unit.refId], held.document.name)
		}
	}
	for refId, paths := range ahead {
		indexReadAhead(refs[refId].content, paths)
	}
	for _, key := range keys {
		held := newest[key]
		document, unit := held.document, held.unit
		ref := refs[unit.refId]
		if guard.erased(document.key, document.version) {
			continue
		}
		if limit := args.settings.CompanionBuildByteCount; document.whole && 0 < limit && limit <= byteCount {
			partial = true
			break
		}
		state, err := ref.content.State(ctx, document.name, ref.pin)
		if err != nil {
			return false, false, err
		}
		if document.whole {
			entered[key] = true
			if state.version == 0 || state.commitVersion != unit.version || state.unopenable ||
				indexExcluded(indexPlace{repoKind: args.repoKind, groupInbox: args.groupInbox, path: document.name}) {
				continue
			}
			binary, err := indexContentBinary(state, args.format)
			if err != nil {
				return false, false, err
			}
			if binary {
				binaries[document.name] = true
			}
			if err := entering.enter(ctx, unit.refId, document.name, state); err != nil {
				return false, false, err
			}
			for _, entry := range entering.pending[enteredCount:] {
				byteCount += indexPendingByteCount(entry)
			}
			enteredCount = len(entering.pending)
			continue
		}
		if state.version != document.version || state.removed != document.remove {
			// superseded at the pin: the newer version is its own committer's, or a backfill's
			continue
		}
		pendingDocument, err := self.pendingOf(ctx, unit, document, state, normalizer)
		if err != nil {
			return false, false, err
		}
		if pendingDocument != nil {
			pending = append(pending, pendingDocument)
		}
	}
	pending = append(pending, entering.pending...)
	for refId, document := range refTombstones {
		pending = append(pending, &indexPendingDocument{kind: indexEntryRefTombstone, key: [indexIdByteCount]byte(refId), version: document.version})
	}
	// 5: the plan, every slot it writes carrying the writer's rows raised to the pins
	rows := []*protocol.IndexCoverage{}
	for _, refId := range refIds {
		rows = append(rows, &protocol.IndexCoverage{RefId: refId.Bytes(), Version: refs[refId].pin})
		if horizon := refs[refId].horizon; horizon != 0 {
			rows = append(rows, &protocol.IndexCoverage{RefId: refId.Bytes(), Version: horizon, Horizon: true})
		}
	}
	if partial {
		// the index does not hold all of any version yet
		rows = nil
	}
	ownRows := indexWriterNewestRows(root, args.writer)
	coverage := indexRaiseCoverage(ownRows, rows)
	seqs := indexUnitSeqs(due)
	if len(pending) == 0 && partial {
		return false, true, args.journal.published(seqs, entered, binaries)
	}
	if len(pending) == 0 && indexCoverageEqual(ownRows, coverage) {
		// nothing to publish and no row to raise: nothing sent, the units' versions already covered
		return true, false, args.journal.remove(append(dropped, indexUnitSeqs(due)...))
	}
	plan, err := indexPlanHead(ctx, &indexHeadPlanArgs{
		view: view, root: root, writer: args.writer, signedTimeMs: signedTime.UnixMilli(), tables: args.tables,
		pending: pending, mayMerge: args.mayMerge != nil && args.mayMerge(), coverage: coverage,
	})
	if err != nil {
		return false, false, err
	}
	if plan.mergeFirst {
		return false, false, errIndexNoFreeSlot
	}
	files, removals := plan.files(), plan.removals()
	if plan.mergeInPush {
		if args.padKey == nil {
			return false, false, errIndexCompanionPadKey
		}
		padKey, err := args.padKey(ctx)
		if err != nil {
			return false, false, err
		}
		files, removals, err = indexMergeHeadPlan(ctx, view, root, plan, padKey, args.tables)
		if err != nil {
			return false, false, indexRerunCollected(err)
		}
	}
	folds := []*indexNamesFold{}
	for _, refId := range refIds {
		ref := refs[refId]
		if partial || args.padKey == nil || ref.named == nil || len(ref.units) == 0 || args.repoKind != protocol.RepoKind_REPO_KIND_GENERAL {
			continue
		}
		versions := map[uint64]bool{}
		for version, unit := range ref.units {
			versions[version] = true
			for _, document := range unit.documents {
				if document.binary {
					binaries[document.name] = true
				}
			}
		}
		fold, err := indexNamesFoldOf(ctx, ref.content, ref.named, args.refKey, versions, refTombstones[refId] != nil)
		if err != nil {
			return false, false, indexRerunCollected(err)
		}
		fold.binaries, fold.movedFrom = binaries, ref.movedFrom
		folds = append(folds, fold)
	}
	if len(folds) != 0 {
		padKey, err := args.padKey(ctx)
		if err != nil {
			return false, false, err
		}
		names, removed, err := view.foldNames(ctx, args.refKey, folds, normalizer, padKey)
		if err != nil {
			return false, false, indexRerunCollected(err)
		}
		files = append(files, names...)
		removals = append(removals, removed...)
	}
	testHookBarrier("evs.index.companion.built", self.barrierKey())
	// 6: sent within the push's life, its units sent until the outcome is known
	push, err := guard.push(indexPushIndex, signedTime.UnixMilli(), files, removals)
	if err != nil {
		return false, false, err
	}
	if err := args.journal.setState(seqs, indexJournalSent, push.pushId); err != nil {
		return false, false, err
	}
	_, err = indexSendPush(ctx, args.store, push, signedTime, args.clock, args.format.PushLife)
	switch {
	case isIndexRefusal(err, indexRefusalConflict), isIndexRefusal(err, indexRefusalIndexEpoch),
		isIndexRefusal(err, indexRefusalRetry), errors.Is(err, errIndexPushLifePassed):
		// committed again, and built again from step 1: a push refused TIME_AHEAD is never resent as built
		return false, false, args.journal.setState(seqs, indexJournalCommitted, Id{})
	case err != nil:
		if stateErr := args.journal.setState(seqs, indexJournalCommitted, Id{}); stateErr != nil {
			return false, false, stateErr
		}
		return false, false, err
	}
	if partial {
		if err := args.journal.setState(seqs, indexJournalCommitted, Id{}); err != nil {
			return false, false, err
		}
		return false, true, args.journal.published(seqs, entered, binaries)
	}
	if err := args.journal.remove(append(dropped, seqs...)); err != nil {
		return false, false, err
	}
	self.stateLock.Lock()
	self.lastPushAt = args.clock.Now()
	self.dueNow = false
	self.stateLock.Unlock()
	testHookBarrier("evs.index.companion.pushed", self.barrierKey())
	return true, false, nil
}

// The unit giving one doc_key's document in a build.
type indexCompanionDocument struct {
	unit     *indexJournalUnit
	document *indexJournalDocument
}

// Whether EVS1-M6-04's judge ignores the unit's push under the repo's prefix rules: one call a unit.
func (self *IndexCompanion) ignored(ctx context.Context, ref *indexCompanionRef, unit *indexJournalUnit) (bool, error) {
	if ref.verdict == nil {
		return false, nil
	}
	pushes, err := ref.content.Pushes(ctx, unit.version-1, unit.version)
	if err != nil || len(pushes) == 0 {
		return false, err
	}
	push := pushes[0]
	for _, change := range push.changes {
		verdict, err := ref.verdict(ctx, push, change)
		if err != nil {
			return false, err
		}
		if verdict.Outcome == AclPrefixIgnored {
			return true, nil
		}
	}
	return false, nil
}

// One due document as the plan takes it: a put's entry as the journal holds it, or extracted again from R's text at
// the pin where the bound stripped it; a removal's tombstone. Nil for a stripped put whose text the device cannot read,
// which a backfill covers.
func (self *IndexCompanion) pendingOf(ctx context.Context, unit *indexJournalUnit, document *indexJournalDocument, state *indexContentState, normalizer *indexNormalizer) (*indexPendingDocument, error) {
	if document.remove {
		return &indexPendingDocument{kind: indexEntryTombstone, key: document.key, version: document.version}, nil
	}
	if document.keys != nil {
		return &indexPendingDocument{kind: indexEntryFull, key: document.key, version: document.version, keys: document.keys, row: document.row}, nil
	}
	if state.content == nil {
		return nil, nil
	}
	var found *indexPendingDocument
	kind := indexExtractorKind(indexPlace{repoKind: self.args.repoKind, groupInbox: self.args.groupInbox, path: document.name})
	streamArgs := &indexStreamArgs{
		template:   &IndexDocument{Kind: kind, Name: []byte(document.name), Version: document.version, Tainted: state.tainted, Outside: state.outside},
		byteCount:  state.byteCount,
		normalizer: normalizer,
		companion:  true,
		refId:      unit.refId,
		settings:   self.args.format,
		emit: func(extracted *indexStreamDocument) error {
			if extracted.chunk == document.chunk && !extracted.skipped {
				found = &indexPendingDocument{kind: indexEntryFull, key: document.key, version: document.version, keys: extracted.keys, row: extracted.row}
			}
			return nil
		},
	}
	if kind == IndexDocMail {
		return nil, nil
	}
	if _, err := indexExtractFileStream(streamArgs, state.content); err != nil {
		return nil, err
	}
	return found, nil
}

// About what a pending document takes in memory: its key set, and little else.
func indexPendingByteCount(document *indexPendingDocument) int {
	return indexIdByteCount + 4*len(document.keys)
}

// The highest horizon row for each content ref over every slot of the root at the base: a backfill's (§11.14's
// coverage row).
func indexCompanionHorizons(root *indexViewRoot) map[Id]uint64 {
	horizons := map[Id]uint64{}
	for _, bucket := range root.buckets {
		for _, writer := range bucket.writers {
			for _, slot := range slices.Concat(writer.slots, writer.large) {
				for _, row := range slot.slot.header.Coverage {
					refId, err := IdFromBytes(row.RefId)
					if err == nil && row.Horizon {
						horizons[refId] = max(horizons[refId], row.Version)
					}
				}
			}
		}
	}
	return horizons
}

// Whether two coverage row lists say the same.
func indexCoverageEqual(a []*protocol.IndexCoverage, b []*protocol.IndexCoverage) bool {
	return slices.EqualFunc(a, b, func(x *protocol.IndexCoverage, y *protocol.IndexCoverage) bool {
		return bytes.Equal(x.RefId, y.RefId) && x.Version == y.Version && x.Horizon == y.Horizon
	})
}

// The sequences of units.
func indexUnitSeqs(units []*indexJournalUnit) []uint64 {
	seqs := make([]uint64, 0, len(units))
	for _, unit := range units {
		seqs = append(seqs, unit.seq)
	}
	return seqs
}
