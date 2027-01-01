//go:build !ios_extension

// The index files of the network's general repos that this device keeps (§11.14's companion, devices and runner rows;
// DESIGN-COMPUTE §39.5; FILE-5): one host a device, bound beside the record's (record_index.go).
//
//	companion  each push this device makes to a branch of a git repo, by the bundled git, stock git, a thread or a tag's
//	           branch alike (EvsGitPublish), is journaled as it commits: the paths it changed, and where a file it moved
//	           was. A companion push on ur/index brings their text and names there at once, and at most every
//	           CompanionInterval after, on any device a git pushes from, a phone too. What a stop leaves is in the
//	           journal, which the next start reads
//	upkeep     a desktop's and the daemon's: the schedule's merges, roll-ups and backfills (indexer_search.go) of every
//	           general repo it writes, a git repo's ur/index or a file-mode repo's own index, soon after a hint that the
//	           repo moved, once BackfillAge has passed, and every LookInterval. A phone runs merges and roll-ups while it
//	           charges on Wi-Fi, and no backfill but, where no indexer serves the repo, the drops'
//	drops      a DROP of a file-mode ref has what the index still holds of its versions taken out (evs_index_drop.go):
//	           in the DROP's own push by a signer that holds the index (BindSearchWrites), else by the upkeep, 10 min on
//	not        with the index off; an inbox; a repo with prefix rules, whose finds read no
//	           partition; a tag, whose names nobody asks for; and a branch laid over another's tip, which holds its own
//	           changes alone, so no index of it could give all its names
//	failure    is tried again after the interval, and never held against a push: the journal is written after evs took
//	           the push, and its error is only logged
//
// No path, name or text goes into a log line (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Finds what the changes of a push moved, by new path; the bundled git's own pairing (evs_index_names_git.go).
var evsGitMoves func(ctx context.Context, changes []*EvsGitPathChange, source EvsGitBlobSource) (map[string]string, error)

// Whether a designation of this device names search (search_remote_eligible.go); nil on a build that serves none.
var repoIndexServesSearch func(state *ConfigState, selfId Id, services func(indexer ConfigIndexer) ([]protocol.IndexerService, bool)) bool

// One committed push of a git-mode ref, as the device that made it knows it.
type evsGitPublished struct {
	repoId       Id
	refId        Id
	version      uint64
	signedTimeMs int64
	deletesRef   bool
	plan         *EvsWritePlan
	changes      []*EvsGitPathChange
	source       EvsGitBlobSource
}

// Sets who hears of each push of a git ref the client commits, nil for nobody.
func (self *EvsClient) setGitPublished(published func(ctx context.Context, push *evsGitPublished)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.gitPublished = nil
	if published != nil {
		self.gitPublished = func(ctx context.Context, push any) {
			if push, ok := push.(*evsGitPublished); ok {
				published(ctx, push)
			}
		}
	}
}

// Tells it.
func (self *EvsClient) noteGitPublished(ctx context.Context, push *evsGitPublished) {
	published := func() func(ctx context.Context, push any) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.gitPublished
	}()
	if published != nil {
		published(ctx, push)
	}
}

// What a host runs on.
type repoIndexArgs struct {
	client *EvsClient
	// This device, at each build.
	self func() Id
	// The general repos this device writes, and whether the network's state could be read.
	repos func() ([]Id, bool)
	// Whether the index may be written at all now.
	admits func() bool
	// Whether this device may merge now; whether it is a desktop's or a daemon's; whether it is an indexer that serves
	// search; and whether another serves a repo.
	mayMerge      func() bool
	desktop       func() bool
	indexer       func() bool
	indexerServes func(repoId Id) bool
	// Takes the documents of each git push, which this device's own searches read until ur/index holds the push (§11.14's
	// companion row); nil keeps none.
	committed func(write *searchLocalWrite)
	search    *SidecarSearchSettings
	// Nil takes the defaults.
	settings *RepoIndexSettings
	clock    Clock
	log      Logger
}

// One repo's index work.
type repoIndexRepo struct {
	journal *IndexJournal
	// The last caller queued for this repo. A nonempty queue keeps the
	// repo alive while the store is being opened or written.
	tail chan struct{}
	// When the journal's units go out next, zero while it holds none, and when they last did.
	dueAt    time.Time
	pushedAt time.Time
	// When the repo is looked at next, and the versions its refs' hints named as it was last.
	lookAt time.Time
	hinted uint64
	// The drops of the repo's file ref whose rewrite this process has seen done.
	drops *indexDropBackfill
}

// The index host of a device. See the file header.
type repoIndexHost struct {
	args     *repoIndexArgs
	settings *RepoIndexSettings
	wake     chan struct{}
	done     chan struct{}
	// Held while a build runs: one at a time, a Flush's among them.
	building chan struct{}

	stateLock sync.Mutex
	repos     map[Id]*repoIndexRepo
	begun     bool
	startedAt time.Time
}

// A host over args, whose work Run does.
func newRepoIndexHost(args *repoIndexArgs) (*repoIndexHost, error) {
	if args == nil || args.client == nil || args.self == nil || args.repos == nil || args.admits == nil || args.mayMerge == nil ||
		args.desktop == nil || args.indexer == nil || args.indexerServes == nil || args.search == nil {
		return nil, errInvalidSettings
	}
	copied := *args
	copied.clock, copied.log = clockOrReal(args.clock), loggerOrDefault(args.log)
	settings := args.settings
	if settings == nil {
		settings = DefaultRepoIndexSettings()
	}
	if settings.TickInterval <= 0 || settings.LookInterval <= 0 || args.search.CompanionInterval <= 0 || args.search.CompanionJournalWait <= 0 {
		return nil, errInvalidSettings
	}
	return &repoIndexHost{
		args: &copied, settings: settings, wake: make(chan struct{}, 1), done: make(chan struct{}), building: make(chan struct{}, 1),
		repos: map[Id]*repoIndexRepo{}, startedAt: copied.clock.Now(),
	}, nil
}

// Does what is due until ctx ends.
func (self *repoIndexHost) Run(ctx context.Context) {
	defer close(self.done)
	for ctx.Err() == nil {
		next := self.step(ctx)
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
		case <-self.wake:
		case <-ClockAfterAt(self.args.clock, next):
		}
	}
}

// Queue work in arrival order on one repo. The shared lock protects the
// map and the schedule. No journal read, append or wait runs under it.
func (self *repoIndexHost) withRepo(repoId Id, use func(repo *repoIndexRepo, opened bool) error) error {
	done := make(chan struct{})
	repo, previous := func() (*repoIndexRepo, chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		repo := self.repos[repoId]
		if repo == nil {
			repo = &repoIndexRepo{drops: indexNewDropBackfill(nil), lookAt: self.startedAt.Add(max(0, self.settings.StartWait))}
			self.repos[repoId] = repo
		}
		previous := repo.tail
		repo.tail = done
		return repo, previous
	}()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if repo.tail == done {
			repo.tail = nil
			if repo.journal == nil {
				delete(self.repos, repoId)
			}
		}
		close(done)
	}()
	if previous != nil {
		<-previous
	}
	opened := repo.journal == nil
	if opened {
		journal, err := newIndexJournal(self.args.client.args.Store, repoId, self.args.search, DefaultIndexFormatSettings())
		if err != nil {
			return err
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			repo.journal = journal
		}()
	}
	return use(repo, opened)
}

// Takes in the repos this device writes, those whose journal an earlier process left units in as due, and answers
// whether the network's state could be read.
func (self *repoIndexHost) begin() bool {
	repoIds, read := self.args.repos()
	if !read {
		return false
	}
	for _, repoId := range repoIds {
		known := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.repos[repoId] != nil
		}()
		if known {
			continue
		}
		err := self.withRepo(repoId, func(repo *repoIndexRepo, opened bool) error {
			if opened && repo.journal.pending() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				repo.dueAt = self.args.clock.Now()
			}
			return nil
		})
		if err != nil {
			self.args.log.Infof("[index]repo %s's journal does not open: %s", repoId, err)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a repo this device writes no more
	for repoId, repo := range self.repos {
		if !slices.Contains(repoIds, repoId) && repo.dueAt.IsZero() && repo.tail == nil {
			delete(self.repos, repoId)
		}
	}
	return true
}

// Journals a push this device committed and wakes the host. The caller's push stands whatever this comes to.
func (self *repoIndexHost) published(ctx context.Context, push *evsGitPublished) {
	if !self.args.admits() {
		return
	}
	if err := self.journal(ctx, push); err != nil {
		self.args.log.Infof("[index]a push to repo %s waits for a backfill: %s", push.repoId, err)
	}
}

// See published.
func (self *repoIndexHost) journal(ctx context.Context, push *evsGitPublished) error {
	state, err := self.args.client.verifier.config()
	if err != nil || !repoIndexed(state.Repo(push.repoId)) {
		return err
	}
	repoKey, err := self.args.client.args.Gkm.EnsureWritable(ctx, push.repoId)
	if err != nil {
		return err
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		return err
	}
	unit := &indexJournalUnit{refId: push.refId, version: push.version, signedTimeMs: push.signedTimeMs, stripped: true}
	if push.deletesRef {
		unit.documents = append(unit.documents, &indexJournalDocument{key: [indexIdByteCount]byte(push.refId), version: push.version, refTombstone: true})
	}
	planned := map[string]*EvsPlannedPath{}
	for _, path := range push.plan.Paths {
		planned[path.Path] = path
		if path.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY || path.Path == "" {
			continue
		}
		key, err := indexDocKey(refKey, push.refId, []byte(path.Path), 0)
		if err != nil {
			return err
		}
		unit.documents = append(unit.documents, &indexJournalDocument{key: key, name: path.Path, whole: true, created: !path.Remove && path.BaseEntryVersion == 0})
	}
	if evsGitMoves != nil {
		moveCtx, cancel := context.WithCancel(ctx)
		stopTimer := ClockAfterFuncAtAsync(self.args.clock, self.args.clock.Now().Add(self.settings.MoveTimeout), cancel)
		moved, err := evsGitMoves(moveCtx, push.changes, push.source)
		stopTimer()
		cancel()
		if err != nil {
			self.args.log.Infof("[index]a push to repo %s may have moved more files than its index knows: %s", push.repoId, err)
		}
		for path, from := range moved {
			if source := planned[from]; source != nil && source.BaseEntryVersion != 0 {
				if unit.moves == nil {
					unit.moves = map[string]*indexJournalMove{}
				}
				unit.moves[path] = &indexJournalMove{From: from, Version: source.BaseEntryVersion, CommitVersion: source.PrevCommitVersion}
			}
		}
	}
	if self.args.committed != nil {
		if write, err := self.localWrite(ctx, push, refKey); err != nil {
			self.args.log.Infof("[index]a push to repo %s is searchable here once its index holds it: %s", push.repoId, err)
		} else if write != nil {
			self.args.committed(write)
		}
	}
	return self.appendJournal(push.repoId, unit)
}

// Schedule a commit after the file reaches the journal. An interrupted
// write may have made it to disk and must get a chance to drain too.
func (self *repoIndexHost) appendJournal(repoId Id, unit *indexJournalUnit) error {
	return self.withRepo(repoId, func(repo *repoIndexRepo, opened bool) error {
		err := repo.journal.Committed(unit)
		if err != nil && !repo.journal.pending() {
			return err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if repo.dueAt.IsZero() {
			repo.dueAt = self.args.clock.Now()
			if after := repo.pushedAt.Add(self.args.search.CompanionInterval); !repo.pushedAt.IsZero() && repo.dueAt.Before(after) {
				repo.dueAt = after
			}
		}
		select {
		case self.wake <- struct{}{}:
		default:
		}
		return err
	})
}

// The documents of a git push from the texts this device just committed, each at the version the push gave its path, with
// a tombstone for each document the path no longer has: what the companion push will say of them. Nil for a deleted ref,
// and for a push whose texts pass Search.CompanionBuildByteCount, which coverage counts as not yet searchable.
func (self *repoIndexHost) localWrite(ctx context.Context, push *evsGitPublished, refKey []byte) (*searchLocalWrite, error) {
	if push.deletesRef || push.source == nil {
		return nil, nil
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return nil, err
	}
	changes := map[string]*EvsGitPathChange{}
	for _, change := range push.changes {
		changes[change.Path] = change
	}
	settings := DefaultIndexFormatSettings()
	remaining := int64(self.args.search.CompanionBuildByteCount)
	write := &searchLocalWrite{repoId: push.repoId, refId: push.refId, version: push.version, signedTimeMs: push.signedTimeMs}
	// a text's documents, and how many it has
	extract := func(path string, version uint64, oid EvsGitOid) (map[uint32]*indexStreamDocument, uint32, error) {
		text := &bytes.Buffer{}
		if _, err := push.source.CopyBlob(ctx, oid, &repoIndexTextWriter{out: text, remaining: &remaining}); err != nil {
			return nil, 0, err
		}
		documents, count := map[uint32]*indexStreamDocument{}, uint32(0)
		readable, err := indexExtractFileStream(&indexStreamArgs{
			template:   &IndexDocument{Kind: IndexDocFile, Name: []byte(path), Version: version, Tainted: push.plan.Tainted},
			byteCount:  uint64(text.Len()),
			normalizer: normalizer,
			companion:  true,
			refId:      push.refId,
			settings:   settings,
			emit: func(document *indexStreamDocument) error {
				count = max(count, document.chunk+1)
				if !document.skipped {
					documents[document.chunk] = document
				}
				return nil
			},
		}, bytes.NewReader(text.Bytes()))
		if err != nil || !readable {
			return nil, 0, err
		}
		return documents, count, nil
	}
	for _, planned := range push.plan.Paths {
		if planned.Path == "" || planned.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			continue
		}
		change := changes[planned.Path]
		if change == nil {
			return nil, nil
		}
		version := planned.Version
		if planned.Remove {
			version = planned.BaseEntryVersion + 1
		}
		var documents map[uint32]*indexStreamDocument
		var count, stood uint32
		if !planned.Remove {
			documents, count, err = extract(planned.Path, version, change.Oid)
		}
		if err == nil && change.Stood == protocol.EvsEntryKind_EVS_ENTRY_FILE {
			_, stood, err = extract(planned.Path, planned.BaseEntryVersion, change.StoodOid)
		}
		if errors.Is(err, errRepoIndexTextBound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for chunk := range max(count, stood) {
			key, err := indexDocKey(refKey, push.refId, []byte(planned.Path), chunk)
			if err != nil {
				return nil, err
			}
			switch document := documents[chunk]; {
			case document != nil:
				write.pending = append(write.pending, &indexPendingDocument{kind: indexEntryFull, key: key, version: version, keys: document.keys, row: document.row})
			case chunk < stood:
				write.pending = append(write.pending, &indexPendingDocument{kind: indexEntryTombstone, key: key, version: version})
			}
		}
	}
	return write, nil
}

// A push's texts pass what one build of its documents reads.
var errRepoIndexTextBound = errors.New("repo index: the push's texts pass the bound of one build")

// Takes a text within what remains of the bound, and refuses the rest.
type repoIndexTextWriter struct {
	out       *bytes.Buffer
	remaining *int64
}

// Takes data whole or refuses it whole, so that no text comes cut.
func (self *repoIndexTextWriter) Write(data []byte) (int, error) {
	if *self.remaining < int64(len(data)) {
		return 0, errRepoIndexTextBound
	}
	*self.remaining -= int64(len(data))
	return self.out.Write(data)
}

// Does everything due now and answers when to go on.
func (self *repoIndexHost) step(ctx context.Context) time.Time {
	if !self.begin() {
		return self.args.clock.Now().Add(self.settings.TickInterval)
	}
	upkeep := self.args.desktop() || self.args.mayMerge()
	repoIds := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		repoIds := []Id{}
		for repoId := range self.repos {
			repoIds = append(repoIds, repoId)
		}
		slices.SortFunc(repoIds, func(a Id, b Id) int { return a.Cmp(b) })
		return repoIds
	}()
	next := self.args.clock.Now().Add(self.settings.LookInterval)
	if upkeep && len(repoIds) != 0 {
		next = self.args.clock.Now().Add(self.settings.TickInterval)
	}
	for _, repoId := range repoIds {
		if ctx.Err() != nil {
			return next
		}
		companion, look := self.due(repoId, upkeep)
		if companion || look {
			release, err := self.holdBuilds(ctx)
			if err != nil {
				return next
			}
			if companion {
				self.settle(ctx, repoId)
			}
			if look {
				self.look(ctx, repoId)
			}
			release()
		}
		if dueAt := self.nextOf(repoId, upkeep); !dueAt.IsZero() && dueAt.Before(next) {
			next = dueAt
		}
	}
	return next
}

// Whether a repo's journal and its upkeep are due. A hint that the repo moved brings the look forward to when a push no
// companion covered is old enough to backfill.
func (self *repoIndexHost) due(repoId Id, upkeep bool) (bool, bool) {
	now := self.args.clock.Now()
	hinted := self.args.client.hintedThrough(repoId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repo := self.repos[repoId]
	if repo == nil {
		return false, false
	}
	if repo.hinted != hinted {
		repo.hinted = hinted
		if lookAt := now.Add(self.backfillSettings().BackfillAge + self.settings.TickInterval); lookAt.Before(repo.lookAt) {
			repo.lookAt = lookAt
		}
	}
	return !repo.dueAt.IsZero() && !now.Before(repo.dueAt), upkeep && !now.Before(repo.lookAt)
}

// When a repo's next work is due, the zero time for none.
func (self *repoIndexHost) nextOf(repoId Id, upkeep bool) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repo := self.repos[repoId]
	switch {
	case repo == nil:
		return time.Time{}
	case !upkeep || !repo.dueAt.IsZero() && repo.dueAt.Before(repo.lookAt):
		return repo.dueAt
	}
	return repo.lookAt
}

// The backfills' settings.
func (self *repoIndexHost) backfillSettings() *IndexBackfillSettings {
	if self.settings.Backfill != nil {
		return self.settings.Backfill
	}
	return DefaultIndexBackfillSettings()
}

// Waits for the builds' turn; the function it answers ends it.
func (self *repoIndexHost) holdBuilds(ctx context.Context) (func(), error) {
	select {
	case self.building <- struct{}{}:
		return func() { <-self.building }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Pushes what every journal holds now, for a device that stops or an app that leaves the foreground.
func (self *repoIndexHost) Flush(ctx context.Context) error {
	release, err := self.holdBuilds(ctx)
	if err != nil {
		return err
	}
	defer release()
	// Include appends already queued when this flush began. A later
	// publication can use the next flush or its scheduled push.
	owed := func() map[Id]chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		owed := map[Id]chan struct{}{}
		for repoId, repo := range self.repos {
			if !repo.dueAt.IsZero() || repo.tail != nil {
				owed[repoId] = repo.tail
			}
		}
		return owed
	}()
	for repoId, tail := range owed {
		if tail != nil {
			select {
			case <-tail:
			case <-ctx.Done():
				return ctx.Err()
			}
			if self.nextOf(repoId, false).IsZero() {
				continue
			}
		}
		self.settle(ctx, repoId)
	}
	return ctx.Err()
}

// One companion push of a repo's journal, tried again after CompanionInterval where it fails.
func (self *repoIndexHost) settle(ctx context.Context, repoId Id) {
	err := self.pushCompanion(ctx, repoId)
	wait := self.args.search.CompanionInterval
	if errors.Is(err, errIndexCompanionJournaling) {
		wait = self.args.search.CompanionJournalWait
	} else if err != nil && ctx.Err() == nil {
		self.args.log.Infof("[index]repo %s's index files wait: %s", repoId, err)
	}
	// Order the empty check with a concurrent append so a late commit
	// always has a scheduled push.
	if updateErr := self.withRepo(repoId, func(repo *repoIndexRepo, opened bool) error {
		pending := err != nil || repo.journal.pending()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		now := self.args.clock.Now()
		repo.dueAt = now.Add(wait)
		if err == nil {
			repo.pushedAt = now
			if !pending {
				repo.dueAt = time.Time{}
			}
		}
		return nil
	}); updateErr != nil {
		self.args.log.Infof("[index]the journal could not be read after the push: %s", updateErr)
	}
}

// See settle.
func (self *repoIndexHost) pushCompanion(ctx context.Context, repoId Id) error {
	if !self.args.admits() {
		return nil
	}
	journal := func() *IndexJournal {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if repo := self.repos[repoId]; repo != nil {
			return repo.journal
		}
		return nil
	}()
	if journal == nil {
		return nil
	}
	build, err := self.open(ctx, repoId, true)
	if err != nil || build == nil {
		return err
	}
	defer build.close()
	companion, err := newIndexCompanion(&indexCompanionArgs{
		journal: journal, store: build.store, contents: func(refId Id) indexContentRef { return build.content(refId) },
		repoId: repoId, indexRefId: build.indexRefId, repoKind: protocol.RepoKind_REPO_KIND_GENERAL, writer: build.writer,
		isAdmin: build.isAdmin, tables: indexLinkedTables(), mayMerge: self.args.mayMerge, padKey: build.padKey, refKey: build.refKey,
		settings: self.args.search, format: build.format, clock: self.args.clock, log: self.args.log,
	})
	if err != nil {
		return err
	}
	err = companion.Flush(ctx)
	if errors.Is(err, errIndexNoFreeSlot) && self.args.mayMerge() {
		merger, mergerErr := build.merger(self.args.clock)
		if mergerErr != nil {
			return mergerErr
		}
		if err := indexMergeDue(ctx, merger, self.args.clock); err != nil {
			return err
		}
		err = companion.Flush(ctx)
	}
	return err
}

// The schedule's pass over a repo's index, and when to look again.
func (self *repoIndexHost) look(ctx context.Context, repoId Id) {
	err := self.upkeep(ctx, repoId)
	if err != nil && ctx.Err() == nil {
		self.args.log.Infof("[index]repo %s's index upkeep waits: %s", repoId, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if repo := self.repos[repoId]; repo != nil {
		repo.lookAt = self.args.clock.Now().Add(self.settings.LookInterval)
	}
}

// See look.
func (self *repoIndexHost) upkeep(ctx context.Context, repoId Id) error {
	client := self.args.client
	if !self.args.admits() {
		return nil
	}
	refIds, git, err := client.Repo(repoId).indexedRefs(ctx, nil)
	if err != nil {
		return err
	}
	if len(refIds) == 0 {
		return nil
	}
	build, err := self.open(ctx, repoId, git)
	if err != nil || build == nil {
		return err
	}
	defer build.close()
	merger, err := build.merger(self.args.clock)
	if err != nil {
		return err
	}
	roller, err := indexNewRoller(&indexRollerArgs{
		store: build.store, repoId: repoId, refId: build.indexRefId, repoKind: protocol.RepoKind_REPO_KIND_GENERAL, companion: git,
		isAdmin: build.isAdmin, format: build.format, padKey: build.padKey, tables: indexLinkedTables(), clock: self.args.clock, runner: build.writer,
	})
	if err != nil {
		return err
	}
	contents := []indexContentRef{}
	for _, refId := range refIds {
		contents = append(contents, build.content(refId))
	}
	var drops *indexDropBackfill
	err = self.withRepo(repoId, func(repo *repoIndexRepo, opened bool) error {
		drops = repo.drops
		return nil
	})
	if err != nil {
		return err
	}
	backfiller, err := indexNewBackfiller(&indexBackfillArgs{
		store: build.store, repoId: repoId, refId: build.indexRefId, repoKind: protocol.RepoKind_REPO_KIND_GENERAL, companion: git,
		isAdmin: build.isAdmin, format: build.format, settings: self.backfillSettings(), tables: indexLinkedTables(), clock: self.args.clock,
		writer: build.writer, refKey: build.refKey, contents: contents, mayMerge: self.args.mayMerge(), padKey: build.padKey,
		drops: drops,
	})
	if err != nil {
		return err
	}
	device := indexSearchDevicePhone
	switch {
	case self.args.indexer():
		device = indexSearchDeviceIndexer
	case self.args.desktop():
		device = indexSearchDeviceDesktop
	}
	schedule := indexNewSchedule(self.settings.Schedule, self.args.clock)
	ref := schedule.add(&indexScheduleRefArgs{
		merger: merger, roller: roller, device: device, self: build.writer, mayRun: self.args.mayMerge, backfill: backfiller,
		indexerServes: func() bool { return self.args.indexerServes(repoId) },
	})
	if err := build.noteCommits(ctx, merger, ref); err != nil {
		return err
	}
	errs := []error{}
	for _, tick := range schedule.tick(ctx) {
		errs = append(errs, tick.errs...)
	}
	if device == indexSearchDevicePhone && !self.args.indexerServes(repoId) {
		// the network may have no other writer that would take an erased file's postings out (§11.14's drop row)
		if _, err := backfiller.backfillDrops(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// The content refs that one index of the repo covers, and whether they are git refs, whose one index is ur/index: a
// file-mode ref alone, the one named or main for nil, or else every branch, no tag, overlay or inbox among them. None
// where the repo lists no such ref, and none for ur/index or ur/lfs by name, which are refs of files that hold no text.
func (self *EvsRepo) indexedRefs(ctx context.Context, refName []byte) ([]Id, bool, error) {
	if len(refName) == 0 {
		refName = EvsMainRefName
	}
	if EvsReservedRefOf(refName) != EvsReservedRefNone {
		return nil, false, nil
	}
	listing, err := self.ListRefs(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	mainRefId, err := self.RefIdOf(ctx, EvsMainRefName)
	if err != nil {
		return nil, false, err
	}
	namedRefId, err := self.RefIdOf(ctx, refName)
	if err != nil {
		return nil, false, err
	}
	keys := newEvsReadKeys(self)
	refIds := []Id{}
	for _, head := range listing.Refs {
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil || head.GetDeleted() || head.GetBase() != nil || head.GetRefKind() != protocol.EvsRefKind_EVS_REF_SHARED {
			continue
		}
		switch {
		case head.GetRefMode() == protocol.EvsRefMode_EVS_REF_GIT:
			if refId != mainRefId {
				name, err := self.listedRefName(ctx, keys, refId, head)
				if err != nil {
					return nil, false, err
				}
				if name == nil || bytes.HasPrefix(name, []byte(evsGitTagRefPrefix)) {
					continue
				}
			}
			refIds = append(refIds, refId)
		case refId == namedRefId && head.GetRefMode() == protocol.EvsRefMode_EVS_REF_FILE:
			return []Id{refId}, false, nil
		}
	}
	return refIds, true, nil
}

// What one build of a repo's index runs on: its store, keys and content, on the repo's current key.
type repoIndexBuild struct {
	repo       *EvsRepo
	store      *indexEvsStore
	indexRefId Id
	writer     Id
	refKey     []byte
	padKey     func(ctx context.Context) (*indexPadKey, error)
	isAdmin    func(file *indexFileVersion) bool
	format     *IndexFormatSettings
	contents   []*indexEvsContent
}

// A repo's build, on ur/index for a git repo; nil where this device is none now.
func (self *repoIndexHost) open(ctx context.Context, repoId Id, git bool) (*repoIndexBuild, error) {
	client := self.args.client
	repo := client.Repo(repoId)
	writer := self.args.self()
	if writer == (Id{}) {
		return nil, nil
	}
	repoKey, err := client.args.Gkm.EnsureWritable(ctx, repoId)
	if err != nil {
		return nil, err
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		return nil, err
	}
	isAdmin, err := repo.indexAdmins()
	if err != nil {
		return nil, err
	}
	if isAdmin == nil {
		// a state with no access list counts no settings version
		isAdmin = func(*indexFileVersion) bool { return false }
	}
	store := newIndexEvsStore(repo, nil, git)
	refId, err := store.refId(ctx)
	if err != nil {
		return nil, err
	}
	return &repoIndexBuild{
		repo: repo, store: store, indexRefId: refId, writer: writer, refKey: bytes.Clone(refKey), isAdmin: isAdmin, format: DefaultIndexFormatSettings(),
		padKey: func(ctx context.Context) (*indexPadKey, error) { return indexNewPadKey(repoKey) },
	}, nil
}

// Ends the build's reads.
func (self *repoIndexBuild) close() {
	for _, content := range self.contents {
		content.close()
	}
}

// The index at its head.
func (self *repoIndexBuild) view(ctx context.Context) (*indexView, error) {
	return indexLoadView(ctx, &indexViewArgs{
		store: self.store, repoId: self.repo.repoId, refId: self.indexRefId, repoKind: protocol.RepoKind_REPO_KIND_GENERAL,
		companion: self.store.companion, isAdmin: self.isAdmin, settings: self.format,
	})
}

// The content of a ref of the repo, which knows a removed path by the names the index holds.
func (self *repoIndexBuild) content(refId Id) *indexEvsContent {
	for _, content := range self.contents {
		if content.refId == refId {
			return content
		}
	}
	content := newIndexEvsContent(self.repo, refId, func(ctx context.Context) ([]string, error) {
		view, err := self.view(ctx)
		if err != nil {
			return nil, err
		}
		_, held, err := view.readNames(ctx, self.refKey)
		if err != nil {
			return nil, err
		}
		names := []string{}
		for key, file := range held {
			if key == indexNameKey(self.refKey, refId, file.Path) {
				names = append(names, file.Path)
			}
		}
		slices.SortFunc(names, strings.Compare)
		return names, nil
	})
	if !self.store.companion {
		content.indexed = func(ctx context.Context) ([]string, error) {
			view, err := self.view(ctx)
			if err != nil {
				return nil, err
			}
			return indexViewPaths(ctx, view)
		}
	}
	self.contents = append(self.contents, content)
	return content
}

// The merger of the repo's index.
func (self *repoIndexBuild) merger(clock Clock) (*IndexMerger, error) {
	return indexNewMerger(&indexMergerArgs{
		store: self.store, repoId: self.repo.repoId, refId: self.indexRefId, repoKind: protocol.RepoKind_REPO_KIND_GENERAL, companion: self.store.companion,
		isAdmin: self.isAdmin, format: self.format, padKey: self.padKey, tables: indexLinkedTables(), clock: clock,
	})
}

// Tells the schedule when this device last committed an index push, which its own slots say across restarts.
func (self *repoIndexBuild) noteCommits(ctx context.Context, merger *IndexMerger, ref *indexScheduleRef) error {
	view, err := merger.loadView(ctx)
	if err != nil {
		return err
	}
	for _, bucket := range view.writeRoot().buckets {
		if writer := bucket.writer(self.writer); writer != nil {
			for _, slot := range writer.slots {
				ref.Committed(slot.file.signedTimeMs)
			}
		}
	}
	return nil
}

// Merges every bucket due, which frees a writer's slots.
func indexMergeDue(ctx context.Context, merger *IndexMerger, clock Clock) error {
	view, err := merger.loadView(ctx)
	if err != nil {
		return err
	}
	root := view.writeRoot()
	for _, startDay := range indexMergeDueBuckets(view, root, clock.Now().UnixMilli()) {
		if _, err := merger.Merge(ctx, root.number, startDay); err != nil {
			return err
		}
	}
	return nil
}

// Keeps the index files of the network's general repos through client until the function answered is called.
func (self *Sidecar) bindRepoIndex(ctx context.Context, client *EvsClient) (func(), error) {
	services := ConfigIndexerServicesOpener(self.configRepoKeyAt(ctx, client))
	host, err := newRepoIndexHost(&repoIndexArgs{
		client: client,
		self: func() Id {
			if identity := self.currentIdentity(); identity != nil {
				return identity.SidecarId
			}
			return Id{}
		},
		repos: self.writtenGeneralRepos, admits: func() bool { return self.searchOf().writes.Load() },
		committed: self.searchOf().local.commit,
		mayMerge:  self.mayMergeIndexes,
		desktop:   self.searchDaemonHost,
		indexer: func() bool {
			state, err := self.configState()
			identity := self.currentIdentity()
			return err == nil && identity != nil && repoIndexServesSearch != nil && repoIndexServesSearch(state, identity.SidecarId, services)
		},
		indexerServes: func(repoId Id) bool { return self.searchIndexerServes(ctx, client, repoId) },
		search:        self.settings.Search, settings: self.settings.RepoIndex, clock: self.clock, log: self.log,
	})
	if err != nil {
		return nil, err
	}
	client.setGitPublished(host.published)
	flush := host.Flush
	self.flushRepoIndex.Store(&flush)
	ctx, cancel := context.WithCancel(ctx)
	go host.Run(ctx)
	return func() {
		client.setGitPublished(nil)
		self.flushRepoIndex.CompareAndSwap(&flush, nil)
		cancel()
		<-host.done
	}, nil
}

// Whether this device is a desktop's or a daemon's host.
func (self *Sidecar) searchDaemonHost() bool {
	conditions, _ := self.SearchConditions()
	foreground, _ := self.SearchForeground()
	return searchConditionsOf(conditions, foreground, self.settings.Search.RemoteServe).DaemonHost
}

// Whether an indexer serves the repo for search and writes it, so keeps its index (§11.14's runner row), by the
// network's verified state. One that only reads the repo writes no index file.
func (self *Sidecar) searchIndexerServes(ctx context.Context, client *EvsClient, repoId Id) bool {
	state, err := self.configState()
	identity := self.currentIdentity()
	if err != nil || identity == nil {
		return false
	}
	writerIds := state.RepoWriters(repoId)
	return slices.ContainsFunc(state.SearchIndexersFor(identity.SidecarId, repoId, ConfigIndexerServicesOpener(self.configRepoKeyAt(ctx, client))), func(indexerId Id) bool {
		return slices.Contains(writerIds, indexerId)
	})
}

// Whether this device holds the repo's index whole, so its DROP rewrites it (evs_index_drop.go): a daemon's host does,
// and so does a device that no indexer serves the repo for, whose own searches download the index (§11.14).
func (self *Sidecar) holdsSearchIndex(ctx context.Context, client *EvsClient, repoId Id) bool {
	return self.searchDaemonHost() || !self.searchIndexerServes(ctx, client, repoId)
}

// The general repos this device's verified state lets it write, and whether there is such a state.
func (self *Sidecar) writtenGeneralRepos() ([]Id, bool) {
	identity := self.currentIdentity()
	state, err := self.configState()
	if err != nil || identity == nil {
		return nil, false
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, false
	}
	repoIds := []Id{}
	for _, row := range acl.Rows().GetRepos() {
		repoId, err := IdFromBytes(row.GetRepoId())
		if err != nil {
			continue
		}
		repo := state.Repo(repoId)
		if repoIndexed(repo) && slices.Contains(state.RepoWriters(repoId), identity.SidecarId) {
			repoIds = append(repoIds, repoId)
		}
	}
	return repoIds, true
}

// Whether a host keeps the repo's index: a general one, but an inbox and one with prefix rules.
func repoIndexed(repo *protocol.AclRepo) bool {
	return repo != nil && repo.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && !AclRepoIsInbox(repo) && len(repo.GetPrefixRules()) == 0
}

// The config repo's key of a generation, for what a designation seals (mail_indexer.go).
func (self *Sidecar) configRepoKeyAt(ctx context.Context, client *EvsClient) func(generation uint64) *EvsRepoKey {
	return func(generation uint64) *EvsRepoKey {
		state, err := self.configState()
		if err != nil {
			return nil
		}
		configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
		if err != nil {
			return nil
		}
		key, err := client.args.Gkm.RepoKey(ctx, configRepoId, generation)
		if err != nil {
			return nil
		}
		return key
	}
}
