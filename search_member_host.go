//go:build !ios_extension

// A member's local search uses the same EVS client, verified config and sealed key store as its file reads.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One live per-network search binding. The daemon may bind it before its clients have opened.
type memberSearchHost struct {
	running   *Sidecar
	ctx       context.Context
	clients   func() (*EvsClient, error)
	buildLock sync.Mutex
	engine    *SearchEngine
	syncer    *SearchSync
	source    *memberSearchSource
	// Ends what ties the engine to its client's hints, to the network's log and to this device's own pushes; set with
	// engine.
	stopWrites func()
	// Filled when a round found a git-mode ref, whose index is another ref (learnGit); nil hears of none.
	learned chan struct{}
	// the network's log moved, or its follower stands: the cache is looked through for repos this device no longer reads
	readsMoved chan struct{}
	// ERASEs may name what the cache holds (search_member_erase.go): the wake of the loop that takes it out, and under
	// the lock the repos asked for since, or every repo
	erasuresMoved  chan struct{}
	erasureLock    sync.Mutex
	erasureRepoIds map[Id]bool
	erasureAll     bool

	mailSyncLock sync.Mutex
	// Ends with the read of the mail table that searches started (syncMail); nil where none runs.
	mailSynced chan struct{}
	// when the read that mailSynced ends began
	mailSyncStartedAt time.Time
}

// Binds the hosted network's existing clients. The cache and queries open on first use, after enrollment.
func (self *Sidecar) BindMemberSearch(ctx context.Context, clients func() (*EvsClient, error)) {
	if clients == nil {
		return
	}
	host := &memberSearchHost{running: self, ctx: ctx, clients: clients, learned: make(chan struct{}, 1),
		readsMoved: make(chan struct{}, 1), erasuresMoved: make(chan struct{}, 1)}
	search := self.searchOf()
	search.stateLock.Lock()
	search.member = host
	search.stateLock.Unlock()
	go host.run()
	go host.runErasures()
	context.AfterFunc(ctx, func() {
		host.buildLock.Lock()
		defer host.buildLock.Unlock()
		if host.engine != nil {
			host.stopWrites()
			host.engine.Close()
			host.syncer.Close()
		}
		search.stateLock.Lock()
		defer search.stateLock.Unlock()
		if search.member == host {
			search.member = nil
		}
	})
}

// Query-time record opening only reads an already-held generation. Other key operations refuse.
type memberSearchKeys struct {
	gkmRefusingClient
	running *Sidecar
}

// Opens only a key generation already held by this member.
func (self memberSearchKeys) RepoKey(ctx context.Context, repo Id, generation uint64) (*EvsRepoKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if key := self.running.GkmHeldKey(repo, generation); key != nil {
		return key, nil
	}
	return nil, ErrGkmKeyMissing
}

// Opens this network's engine once its published config and its bound clients agree.
func (self *memberSearchHost) open() (*SearchEngine, error) {
	self.buildLock.Lock()
	defer self.buildLock.Unlock()
	if self.ctx.Err() != nil {
		return nil, ErrSidecarSearchUnavailable
	}
	if self.engine != nil {
		return self.engine, nil
	}
	running := self.running
	follower := running.ConfigFollower()
	if follower == nil {
		return nil, ErrSidecarSearchUnavailable
	}
	config := follower.Client()
	if config == nil || !running.Admitted() {
		return nil, ErrSidecarSearchUnavailable
	}
	evs, err := self.clients()
	if err != nil {
		return nil, err
	}
	if evs == nil {
		return nil, ErrSidecarSearchUnavailable
	}
	record, err := running.Record()
	if err != nil {
		return nil, err
	}
	source := &memberSearchSource{host: self, evs: evs, record: record}
	if source.state() == nil {
		return nil, ErrSidecarSearchUnavailable
	}
	cache, err := running.SearchCache()
	if err != nil {
		return nil, err
	}
	state, err := running.SearchState()
	if err != nil {
		return nil, err
	}
	settings := running.settings.Search
	policy, err := NewSearchPolicy(&SearchPolicyArgs{Settings: settings, State: state, Clock: running.clock, AllCacheByteCount: running.SearchAllCacheByteCount, Conditions: func() SearchConditions {
		conditions, _ := running.SearchConditions()
		foreground, _ := running.SearchForeground()
		return searchConditionsOf(conditions, foreground, settings.RemoteServe)
	}})
	if err != nil {
		return nil, err
	}
	// the leases of the indexes it follows are kept in the client's rounds (search_member_lease.go)
	if err := evs.StartSubscriptions(); err != nil {
		return nil, err
	}
	limits := DefaultEvsFormatSettings()
	format := DefaultIndexFormatSettings()
	syncer, err := newSearchSync(&searchSyncArgs{cache: cache, settings: settings, format: format, clock: running.clock, log: running.log,
		events: running.searchEvents(), readPathCount: limits.ReadMaxPathCount, readByteCount: limits.ReadStreamMaxByteCount, budget: policy, receiptState: state})
	if err != nil {
		return nil, err
	}
	source.syncer, source.policy = syncer, policy
	source.lease = func(repoId Id, ref *SearchScopeRef) *memberSearchLease {
		return self.leaseIndex(evs, syncer, repoId, ref.indexId(), ref.Companion)
	}
	local := running.searchOf().local
	engine, err := NewSearchEngine(&SearchEngineArgs{Settings: settings, Cache: cache, Sync: syncer, Policy: policy, Format: format, Scope: source, Gkm: memberSearchKeys{running: running},
		Scan: source.scan, Text: source.text, Tail: source.tail, Members: source.memberSidecars, Join: source, Display: source.display, Local: local.layer, Uncovered: source.uncovered, Newer: source.newer, Redactions: running.activeRedactions,
		Dropped: func(repoId *Id) {
			local.drop(repoId)
			evs.searchTexts.drop(repoId)
		}, Events: running.searchEvents(), Clock: running.clock, Log: running.log})
	if err != nil {
		syncer.Close()
		return nil, err
	}
	// a deletion of what the cache holds of a repo takes this device's own pushes there with it, and the indexes that
	// its agents' searches keep
	removeHooks, err := cache.AddDeleteHooks(&SearchDeleteHooks{Forget: source.forget, EndRepo: func(repoId Id) {
		local.forget(repoId)
		evs.searchIndexes.forget(repoId)
		evs.searchTexts.forget(repoId)
	}})
	if err != nil {
		engine.Close()
		syncer.Close()
		return nil, err
	}
	// the first hint for a repo in a quiet Search.HintCoalesce starts its round at once (owner decision 450)
	evs.setSearchHint(func(repoId Id) { syncer.Trigger(repoId, nil, SearchSyncHint) })
	// Each entry of the network's log may take a read away. The cache of what is gone goes on run's goroutine.
	removeEntries := config.AddEntryCallback(func(*SidecarAuthorityEntry) { self.askReads() })
	removeErased := evs.addErasedListener(func(repoId Id) { self.askErasures(&repoId) })
	self.stopWrites = func() {
		evs.setSearchHint(nil)
		removeEntries()
		removeErased()
		removeHooks()
	}
	syncer.Start(self.ctx)
	self.engine, self.syncer, self.source = engine, syncer, source
	self.askReads()
	self.askErasures(nil)
	return engine, nil
}

// Asks run to look through the cache, without waiting.
func (self *memberSearchHost) askReads() {
	select {
	case self.readsMoved <- struct{}{}:
	default:
	}
}

// Drops the cache of every repo this device lost the read of, once the engine is open.
func (self *memberSearchHost) dropLostReads() {
	if _, err := self.open(); err != nil {
		return
	}
	self.buildLock.Lock()
	source := self.source
	self.buildLock.Unlock()
	source.dropLostReads(self.ctx)
}

// The record retention and the file view belong to the same authorized member.
type memberSearchSource struct {
	host       *memberSearchHost
	evs        *EvsClient
	syncer     *SearchSync
	policy     *SearchPolicy
	followLock sync.Mutex
	followed   map[[2]Id]bool
	// under followLock: the repos the cache may hold files of, nil until its names are read, which finds what a run
	// before this one left
	cached map[Id]bool
	// The git-mode refs a round found, whose text is searched through ur/index: a ref's mode never changes, and a restart
	// learns it again. Under followLock.
	git map[[2]Id]bool
	// Leases a newly followed index; nil keeps none. The leases held are under followLock.
	lease  func(repoId Id, ref *SearchScopeRef) *memberSearchLease
	leases map[[2]Id]*memberSearchLease
	record *SidecarRecord
	// the erasure loop's alone: the ERASEs applied past the place the cache's record stands at (search_member_erase.go)
	erasedPast map[Id]*memberSearchErasedPast
	// the flags of the mailbox a share opens to a quick burner (search_member_mail.go), under sharedLock
	sharedLock sync.Mutex
	sharedJoin *MailSearchJoin
}

// Refuses pending, closed, locked, replaced or freshly revoked identities.
func (self *memberSearchSource) state() *ConfigState {
	running := self.host.running
	search := running.searchOf()
	search.stateLock.Lock()
	current := search.member == self.host
	search.stateLock.Unlock()
	if !current || self.host.ctx.Err() != nil || !running.Admitted() {
		return nil
	}
	if state, _ := running.instance.State(); state != SidecarInstanceOpen {
		return nil
	}
	follower := running.ConfigFollower()
	if follower == nil {
		return nil
	}
	client := follower.Client()
	if client == nil {
		return nil
	}
	state := client.State()
	id := running.Identity()
	if state == nil || id == nil || id.NetworkId != self.evs.NetworkId() || state.NetworkId() != id.NetworkId ||
		id.SidecarId != self.record.writer.sidecarId || !bytes.Equal(state.IdentityKey(id.SidecarId), id.IdentityPublicKey) {
		return nil
	}
	return state
}

// Resolves a historical writer to the member its verified admission names, including retired devices.
func (self *memberSearchSource) memberSidecars(member Id) []Id {
	state := self.state()
	if state == nil || member == (Id{}) {
		return nil
	}
	var ids []Id
	for _, id := range state.SidecarIds() {
		if writer, ok := state.searchWriterMember(id); ok && writer == member {
			ids = append(ids, id)
		}
	}
	return ids
}

// A historical writer belongs to its signed member, or to the sponsor its tagged admission names.
func (self *ConfigState) searchWriterMember(sidecar Id) (Id, bool) {
	row := self.SidecarRow(sidecar)
	member := row.GetMemberId()
	if len(member) == 0 {
		member = row.GetSponsor()
	}
	id, err := IdFromBytes(member)
	return id, err == nil
}

// Every ref is named by local verified evidence and scoped to the reader that holds it.
func (self *memberSearchSource) Repos(ctx context.Context) ([]*SearchScopeRepo, error) {
	return self.repos(ctx, nil)
}

// A remote serving cursor may carry the indexer's current authority for
// one mailbox, and serves this member's own mail by servedMail. Local queries
// and all sync rounds use Repos, whose nil mailboxes hold mail by heldMail.
func (self *memberSearchSource) repos(ctx context.Context, mailboxes map[Id]memberSearchMailboxSeat) ([]*SearchScopeRepo, error) {
	state := self.state()
	if state == nil {
		return nil, ErrSidecarSearchUnavailable
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	subject := AclSidecarSubject(self.record.writer.sidecarId)
	now := self.host.running.clock.Now()
	var repos []*SearchScopeRepo
	live := map[[2]Id]bool{}
	for _, id := range acl.RepoIds() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		row := acl.Repo(id)
		if row == nil || row.Kind == protocol.RepoKind_REPO_KIND_SECRET {
			continue
		}
		rights := acl.EvsAccess(subject, id, AclTokenAudienceEvs, now).Rights
		repo := &SearchScopeRepo{RepoId: id, Kind: row.Kind, GroupInbox: AclRepoIsInbox(row), Readable: rights.Has(AclEvsRead), DepositOnly: !rights.Has(AclEvsRead) && rights.Has(AclEvsDeposit)}
		repo.acceptRow = func(row *indexRow) bool { return memberSearchIndexRow(repo, row) }
		if !repo.Readable && memberSearchConsentPending(acl, self.record.writer.sidecarId, row) {
			// listed so that the person learns why it is missing, and nothing of it is read
			repo.ConsentPending = true
			repo.valid = func() bool {
				current, _ := self.currentRepo(id)
				return current != nil && memberSearchConsentPending(current, self.record.writer.sidecarId, current.Repo(id))
			}
			repos = append(repos, repo)
			continue
		}
		if !repo.Readable && !repo.DepositOnly {
			continue
		}
		repos = append(repos, repo)
		repo.valid = func() bool {
			current, held := self.currentRepo(id)
			return current != nil && memberSearchRepoStands(row, rights, current.Repo(id), held)
		}
		if !repo.Readable || indexRepoExcluded(repo.Kind) {
			continue
		}
		history := self.host.running.historyView(self.record, id, repo.Kind)
		if history != nil {
			if history.unavailable {
				continue
			}
			authorized := repo.valid
			repo.valid = func() bool { return authorized() && history.valid() }
			repo.privateScan = history.localOnly()
		}
		repo.ReceiptRequired = aclRepoKindOwnerBound(repo.Kind) && !rights.Has(AclEvsWrite)
		repo.Refs, err = self.refs(repo, len(row.GetPrefixRules()) == 0, live)
		if err != nil {
			return nil, err
		}
		if repo.GroupInbox || repo.Kind == protocol.RepoKind_REPO_KIND_MAILBOX {
			if mailboxes != nil && mailboxes[id] == nil {
				holdMailboxRefs(repo, self.servedMail(id))
			} else {
				self.holdMailbox(repo, state, mailboxes[id])
			}
		}
		if memberSearchCompanion(repo.Kind) && slices.ContainsFunc(repo.Refs, func(ref *SearchScopeRef) bool { return !ref.Unbuilt && !ref.IndexOff }) {
			rows, valid := self.recordIndexRows(ctx, repo)
			if valid == nil {
				for _, ref := range repo.Refs {
					ref.Unbuilt = true
				}
			} else {
				authorized := repo.valid
				repo.valid = func() bool { return authorized() && valid() }
				repo.acceptRow = func(row *indexRow) bool { return memberSearchIndexRow(repo, row) && rows(row) }
			}
		}
		if repo.Kind == protocol.RepoKind_REPO_KIND_DIRECTORY {
			age, policy := self.directoryAge(ctx, id)
			repo.SearchableAge = age
			for _, ref := range repo.Refs {
				if policy == nil {
					ref.Unbuilt = true
				}
			}
			if policy != nil {
				authorized := repo.valid
				repo.valid = func() bool { return authorized() && policy() }
			}
		}
	}
	// A revoked grant or withdrawn ref cannot remain a scheduled or control-visible sync target.
	self.followLock.Lock()
	if self.state() == state {
		for key := range self.followed {
			if !live[key] {
				self.syncer.Unfollow(key[0], key[1])
				delete(self.followed, key)
				if lease := self.leases[key]; lease != nil {
					lease.end()
					delete(self.leases, key)
				}
			}
		}
	} else {
		// the log moved meanwhile, and this read of it may have followed a repo again after its cache went
		self.host.askReads()
	}
	self.followLock.Unlock()
	return repos, nil
}

// Deletes every cached index file of a repo this device no longer reads (§5.9's delete row, D-CORE-16), as a share or
// grant taken back or run out leaves it, or the repo's deletion: its files, derived data and masks, what the sync holds
// of it, and the searches open on it. It judges by the network's newest verified log alone. A read refused for want of a
// key is no lost read, and neither is a suspension or a parked device, whose reads return when it is lifted. Only the
// cache goes, which a later read fetches again; the repo itself is never touched. A repo whose drop failed is tried again
// at the next look.
func (self *memberSearchSource) dropLostReads(ctx context.Context) {
	log := self.host.running.log
	cache := self.syncer.args.cache
	self.followLock.Lock()
	known := self.cached != nil
	self.followLock.Unlock()
	if !known {
		repoIds, err := cache.RepoIds()
		if err != nil {
			log.Warningf("[search]the cache's repos were not read: %s", err)
			return
		}
		self.followLock.Lock()
		if self.cached == nil {
			self.cached = map[Id]bool{}
		}
		for _, repoId := range repoIds {
			self.cached[repoId] = true
		}
		for key := range self.followed {
			self.cached[key[0]] = true
		}
		self.followLock.Unlock()
	}
	state := self.state()
	if state == nil {
		return
	}
	acl, err := state.Acl()
	if err != nil {
		return
	}
	self.followLock.Lock()
	repoIds := slices.SortedFunc(maps.Keys(self.cached), Id.Cmp)
	self.followLock.Unlock()
	for _, repoId := range memberSearchLostReads(acl, self.record.writer.sidecarId, repoIds, self.host.running.clock.Now()) {
		if ctx.Err() != nil {
			return
		}
		// a round running on the repo ends first, so it stores nothing after the drop
		err := self.syncer.dropAndReset(&repoId, func() error { return cache.ApplyLostRead(ctx, repoId, nil) })
		if err != nil {
			log.Warningf("[search]the cache of a repo no longer read was not dropped whole: %s", err)
			continue
		}
		self.followLock.Lock()
		delete(self.cached, repoId)
		self.followLock.Unlock()
	}
}

// Of repoIds, those acl gives the device no read of at now; none where the device itself is suspended or parked.
func memberSearchLostReads(acl *AclState, sidecarId Id, repoIds []Id, now time.Time) []Id {
	subject := AclSidecarSubject(sidecarId)
	lost := []Id{}
	for _, repoId := range repoIds {
		access := acl.EvsAccess(subject, repoId, AclTokenAudienceEvs, now)
		switch {
		case access.Reason == AclReasonSuspended || access.Reason == AclReasonParked:
			return nil
		case !access.Rights.Has(AclEvsRead):
			lost = append(lost, repoId)
		}
	}
	return lost
}

// Forgets the follows of a repo whose cached files a lost read deletes, or of one index ref of it (SearchDeleteHooks).
func (self *memberSearchSource) forget(repoId Id, refId *Id) {
	self.followLock.Lock()
	defer self.followLock.Unlock()
	for key := range self.followed {
		if key[0] == repoId && (refId == nil || key[1] == *refId) {
			self.syncer.Unfollow(key[0], key[1])
			delete(self.followed, key)
			if lease := self.leases[key]; lease != nil {
				lease.end()
				delete(self.leases, key)
			}
		}
	}
}

// The config's access rows as they stand now, and this device's rights to the repo there; nil where this device answers
// no search.
func (self *memberSearchSource) currentRepo(id Id) (*AclState, AclEvsRights) {
	state := self.state()
	if state == nil {
		return nil, 0
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, 0
	}
	return acl, acl.EvsAccess(AclSidecarSubject(self.record.writer.sidecarId), id, AclTokenAudienceEvs, self.host.running.clock.Now()).Rights
}

// Whether a repo still stands as a search opened it. This device reads it as before, or may only leave things there as
// before; it owes the owner receipts now if it did then; and the row has no more path rules than then, since rows only
// ever gain them. A config entry about anything else ends no search (D-MCP-25), as one lands whenever a device is
// admitted, a repo is made or an indexer is chosen.
func memberSearchRepoStands(opened *protocol.AclRepo, openedRights AclEvsRights, current *protocol.AclRepo, rights AclEvsRights) bool {
	if current == nil || len(current.GetPrefixRules()) != len(opened.GetPrefixRules()) {
		return false
	}
	if rights.Has(AclEvsRead) != openedRights.Has(AclEvsRead) {
		return false
	}
	if !openedRights.Has(AclEvsRead) {
		return rights.Has(AclEvsDeposit)
	}
	return !aclRepoKindOwnerBound(opened.GetKind()) || rights.Has(AclEvsWrite) == openedRights.Has(AclEvsWrite)
}

// Whether repo is bound to the member this device was admitted for, who has not consented to the device yet: another
// member's admin admitted it, and none of the member's own devices has confirmed it (owner decision 126).
func memberSearchConsentPending(acl *AclState, sidecarId Id, repo *protocol.AclRepo) bool {
	ownerId, err := IdFromBytes(repo.GetOwnerMemberId())
	if err != nil || !aclRepoKindOwnerBound(repo.GetKind()) {
		return false
	}
	sidecar := acl.sidecarState(sidecarId)
	return sidecar != nil && sidecar.memberId == ownerId && !sidecar.tagged && !sidecar.ephemeral && !sidecar.revoked &&
		!sidecar.hasConsent
}

// Checks row shape against this verified repo's document class before ranking or opening its text.
func memberSearchIndexRow(repo *SearchScopeRepo, row *indexRow) bool {
	if row == nil || row.locator == "" || indexExcluded(indexPlace{repoKind: repo.Kind, groupInbox: repo.GroupInbox, path: row.locator}) {
		return false
	}
	if repo.GroupInbox || repo.Kind == protocol.RepoKind_REPO_KIND_MAILBOX {
		_, _, ok := searchJoinMailPath(row.locator)
		return ok && row.docKind == IndexDocMail
	}
	switch repo.Kind {
	case protocol.RepoKind_REPO_KIND_GENERAL:
		return row.docKind == IndexDocFile
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_TEAM_RECORD, protocol.RepoKind_REPO_KIND_RECORD:
		if row.docKind == IndexDocDerived && indexRunCardLog(repo.Kind) {
			if repo.Kind == protocol.RepoKind_REPO_KIND_VAULT && row.fields[indexFieldFirstRegistered] == "turn" {
				run, node, ok := strings.Cut(strings.TrimPrefix(row.locator, "turn/"), "/")
				return ok && strings.HasPrefix(row.locator, "turn/") && len(run) == 2*len(Id{}) && len(node) == 2*len(Id{}) &&
					strings.Trim(run+node, "0123456789abcdef") == "" && row.fields[indexFieldFirstRegistered+4] == run
			}
			id, ok := strings.CutPrefix(row.locator, indexRunCardPrefix)
			if !ok || len(id) != 2*len(Id{}) || strings.Trim(id, "0123456789abcdef") != "" ||
				row.fields[indexFieldFirstRegistered] != RecordKindRun.String() || row.fields[indexFieldFirstRegistered+4] != id {
				return false
			}
			return repo.Kind != protocol.RepoKind_REPO_KIND_TEAM_RECORD || row.fields[indexFieldTitle] == "" &&
				row.fields[indexFieldFirstRegistered+6] == "" && row.fields[indexFieldFirstRegistered+7] == "" && row.fields[indexFieldFirstRegistered+8] == ""
		}
		kind, known := RecordKindNamed(row.fields[indexFieldFirstRegistered])
		_, stream := RecordStreamPathCounter(row.locator)
		return row.docKind == IndexDocRecord && stream && known && indexRecordIndexesEntry(repo.Kind, kind)
	case protocol.RepoKind_REPO_KIND_DIRECTORY:
		// Cards and repo files produce announcement documents named a/<announcement> or a/<writer><announcement>.
		ids, ok := strings.CutPrefix(row.locator, directoryIndexAnnouncementPrefix)
		return row.docKind == IndexDocDerived && ok && (len(ids) == 2*len(Id{}) || len(ids) == 4*len(Id{})) &&
			strings.Trim(ids, "0123456789abcdef") == ""
	}
	return false
}

// QD-1138 uses the directory's signed coordination policy for every indexed card. Only a complete local read
// establishes which policy stands. A new reader revision expires every page opened at the preceding cut.
func (self *memberSearchSource) directoryAge(ctx context.Context, repo Id) (time.Duration, func() bool) {
	_, directory := recordTeamLogs(self.record.writer.auth())
	if directory == nil || *directory != repo {
		return 0, nil
	}
	reader := self.record.Reader()
	log, revision, _ := self.wholeLog(ctx, repo)
	if log == nil {
		return 0, nil
	}
	retention := self.record.Retention()
	policies, err := retention.observer().readGoverning(ctx, repo)
	if err != nil || policies[RecordClassCoordination] == nil {
		return 0, nil
	}
	age := memberSearchAge(policies[RecordClassCoordination].SearchableDays, retention.settings.Day)
	// a sync that changes nothing the policy reads leaves the revision, and ends nothing (record_reader.go's search row)
	valid := func() bool {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		return log.viewRevision == revision
	}
	if !valid() {
		return 0, nil
	}
	return age, valid
}

// Held generation one derives K_ref directly, without testing or authenticating any remote endpoint.
func (self *memberSearchSource) refKey(repo Id) (*EvsRefKey, error) {
	key := self.host.running.GkmHeldKey(repo, 1)
	if key == nil {
		return nil, nil
	}
	return NewEvsRefKey(key)
}

// Only these classes keep an index on a named content ref of their own.
func memberSearchDefaultFileRef(kind protocol.RepoKind) string {
	switch kind {
	case protocol.RepoKind_REPO_KIND_DIRECTORY:
		return string(DirectoryCardsRefName())
	case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_MAILBOX:
		return string(EvsMainRefName)
	}
	return ""
}

// Record streams have a single shared index, with each row naming its content ref.
func memberSearchCompanion(kind protocol.RepoKind) bool {
	return indexRunCardLog(kind) || kind == protocol.RepoKind_REPO_KIND_RECORD
}

// Notes that a round found a git-mode ref, and has the scope looked at again.
func (self *memberSearchSource) learnGit(repo, ref Id) {
	learned := func() bool {
		self.followLock.Lock()
		defer self.followLock.Unlock()
		key := [2]Id{repo, ref}
		if self.git[key] {
			return false
		}
		if self.git == nil {
			self.git = map[[2]Id]bool{}
		}
		self.git[key] = true
		return true
	}()
	if learned {
		select {
		case self.host.learned <- struct{}{}:
		default:
		}
	}
}

// Whether a round found the ref in git mode.
func (self *memberSearchSource) isGit(repo, ref Id) bool {
	self.followLock.Lock()
	defer self.followLock.Unlock()
	return self.git[[2]Id{repo, ref}]
}

// Returns the physical cache ref of a verified stream or git-mode ref. Other content refs have their own index.
func (self *memberSearchSource) indexId(repo, ref Id) Id {
	state := self.state()
	if state == nil || state.Repo(repo) == nil {
		return Id{}
	}
	if !memberSearchCompanion(state.Repo(repo).GetKind()) && !self.isGit(repo, ref) {
		return ref
	}
	key, err := self.refKey(repo)
	if err != nil || key == nil {
		return Id{}
	}
	index, err := EvsRefId(key, EvsIndexRefName)
	if err != nil {
		return Id{}
	}
	return index
}

// The signed record reader knows each stream's name. The pins and sealed observations name ordinary file refs.
func (self *memberSearchSource) refs(repo *SearchScopeRepo, unrestricted bool, live map[[2]Id]bool) ([]*SearchScopeRef, error) {
	key, err := self.refKey(repo.RepoId)
	if err != nil || key == nil {
		return nil, err
	}
	refs := map[Id]*SearchScopeRef{}
	add := func(id Id, name string, def bool) {
		if id == (Id{}) || name == "" || (name == string(EvsIndexRefName) || name == string(EvsLfsRefName)) {
			return
		}
		verified, err := EvsRefId(key, []byte(name))
		if err != nil || verified != id {
			return
		}
		ref := &SearchScopeRef{RefId: id, Name: name, Default: def, Unbuilt: true}
		ref.git = self.isGit(repo.RepoId, id)
		if memberSearchCompanion(repo.Kind) || ref.git {
			ref.Companion = true
			ref.indexRef, err = EvsRefId(key, EvsIndexRefName)
			if err != nil {
				return
			}
		}
		refs[id] = ref
	}
	defaultFileRef := memberSearchDefaultFileRef(repo.Kind)
	if memberSearchCompanion(repo.Kind) && !repo.privateScan {
		index, err := EvsRefId(key, EvsIndexRefName)
		if err != nil {
			return nil, err
		}
		if unrestricted {
			// Schedule the shared index even before this device has read a stream. Replay discovers signed stream heads.
			live[[2]Id{repo.RepoId, index}] = true
			if err := self.follow(repo, &SearchScopeRef{Companion: true, indexRef: index}); err != nil {
				return nil, err
			}
		}
		state := self.state()
		if state == nil {
			return nil, ErrSidecarSearchUnavailable
		}
		pins, err := self.evs.pins.Pins(&repo.RepoId)
		if err != nil {
			return nil, err
		}
		pinned := make(map[Id]bool, len(pins))
		for _, pin := range pins {
			pinned[pin.RefId] = pin.Version > 0
		}
		for _, writer := range state.SidecarIds() {
			name := RecordStreamRefName(writer)
			id, err := EvsRefId(key, name)
			if err == nil && pinned[id] {
				add(id, string(name), writer == self.record.writer.sidecarId)
			}
		}
	}
	if memberSearchRecordKind(repo.Kind) {
		reader := self.record.Reader()
		reader.stateLock.Lock()
		if log := reader.logs[repo.RepoId]; log != nil && log.complete {
			for writer, ref := range log.streamRefIds {
				add(ref, string(RecordStreamRefName(writer)), defaultFileRef == "" && writer == self.record.writer.sidecarId)
			}
		}
		reader.stateLock.Unlock()
	}
	if defaultFileRef != "" {
		pins, err := self.evs.pins.Pins(&repo.RepoId)
		if err != nil {
			return nil, err
		}
		for _, p := range pins {
			add(p.RefId, defaultFileRef, true)
		}
		self.evs.pins.stateLock.Lock()
		if state := self.evs.pins.repoIdRepos[repo.RepoId]; state != nil {
			for _, r := range state.reads {
				if r.search != nil {
					add(r.RefId, r.search.RefName, r.search.RefName == defaultFileRef)
				}
			}
		}
		self.evs.pins.stateLock.Unlock()
	}
	if unrestricted && !repo.privateScan && defaultFileRef != "" && (!memberSearchRecordKind(repo.Kind) || self.seatedMailbox(repo)) {
		id, err := EvsRefId(key, []byte(defaultFileRef))
		if err != nil {
			return nil, err
		}
		if refs[id] == nil {
			// a repo this device has never read is synced as the others are (§16.10's sync row): no query scans it before,
			// and the first round's verified head pins it
			live[[2]Id{repo.RepoId, id}] = true
			if err := self.follow(repo, &SearchScopeRef{RefId: id, Name: defaultFileRef, Default: true}); err != nil {
				return nil, err
			}
		}
	}
	out := make([]*SearchScopeRef, 0, len(refs))
	for _, r := range refs {
		if unrestricted && !repo.privateScan && (r.Companion || defaultFileRef != "" && (!memberSearchRecordKind(repo.Kind) || r.Name == defaultFileRef)) {
			live[[2]Id{repo.RepoId, r.indexId()}] = true
			if err := self.follow(repo, r); err != nil {
				return nil, err
			}
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b *SearchScopeRef) int {
		if a.Default != b.Default {
			if a.Default {
				return -1
			}
			return 1
		}
		return a.RefId.Cmp(b.RefId)
	})
	return out, nil
}

// Whether this device keeps the index's all synced now, by the policy and within its cap (§18.4's caps row): the bytes
// are read only under one, and a cache that does not say them keeps none, since every byte fetched is paid for.
func (self *memberSearchSource) keepsAll(repoId Id, indexId Id) bool {
	byteCount := int64(0)
	if 0 < self.policy.AllCacheByteCount() {
		var err error
		if byteCount, err = self.syncer.allByteCount(repoId, indexId); err != nil {
			return false
		}
	}
	return self.policy.KeepsAll(repoId, byteCount)
}

// Follow does no network work itself: a newly followed index is leased and synced in the background, and every later
// round waits for a sync trigger. A verified cache manifest chooses index or scan.
func (self *memberSearchSource) follow(repo *SearchScopeRepo, ref *SearchScopeRef) error {
	indexId := ref.indexId()
	key := [2]Id{repo.RepoId, indexId}
	self.followLock.Lock()
	if nonWriter, followed := self.followed[key]; !followed || nonWriter != repo.ReceiptRequired {
		if followed {
			self.syncer.Unfollow(repo.RepoId, indexId)
		}
		nonWriter, deposit := searchReceiptFollowArgs(repo, self.record.Receipts().Deposit)
		source := &memberIndexSource{member: self, store: newIndexEvsStore(self.evs.Repo(repo.RepoId), []byte(ref.Name), ref.Companion), contentRef: indexId, kind: repo.Kind, nonWriter: nonWriter}
		source.store.searchMetadata = nonWriter
		err := self.syncer.Follow(&searchSyncRefArgs{repoId: repo.RepoId, refId: indexId, repoKind: repo.Kind, groupInbox: repo.GroupInbox, companion: ref.Companion, source: source, nonWriter: nonWriter, depositReceipt: deposit,
			keepLatest: func() bool { return self.policy.KeepsLatest(repo.Kind) }, keepAll: func() bool { return self.keepsAll(repo.RepoId, indexId) },
			mayErase: func(signer Id, when int64) bool {
				state := self.state()
				if state == nil {
					return false
				}
				acl, err := state.Acl()
				return err == nil && indexAclAdmins(acl, repo.RepoId)(&indexFileVersion{signerSidecarId: signer, signedTimeMs: when})
			}})
		if err != nil {
			self.followLock.Unlock()
			return err
		}
		if self.followed == nil {
			self.followed = make(map[[2]Id]bool)
		}
		self.followed[key] = nonWriter
		if self.cached != nil {
			self.cached[repo.RepoId] = true
		}
		if self.lease != nil && self.leases[key] == nil && self.policy.KeepsLatest(repo.Kind) {
			if self.leases == nil {
				self.leases = map[[2]Id]*memberSearchLease{}
			}
			self.leases[key] = self.lease(repo.RepoId, ref)
		}
	}
	self.followLock.Unlock()
	snapshot, err := self.syncer.Snapshot(repo.RepoId, indexId)
	if errors.Is(err, errSearchSyncReceipt) {
		repo.receiptSkipped = true
		return nil
	}
	if errors.Is(err, ErrEvsIndexSettingsUnread) {
		ref.SettingsUnread = true
		return nil
	}
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	if snapshot == nil {
		return nil
	}
	defer snapshot.Release()
	held := snapshot.Pin()
	// This device's own reads and pushes move the pin past the index between two rounds, and a round moves a log's own
	// index past the version held until it has fetched the new one. The index then still answers for what it holds,
	// coverage counting a file ref's versions past it (uncovered), rather than leaving the whole repo out.
	// It answers for no other history: at its own version the chains agree, and a ref a reseed ever lowered is read by
	// an index at its pin alone.
	pin, found, err := self.evs.pins.Pin(repo.RepoId, indexId)
	if err != nil || !found || pin.Version < held.Version || pin.Version == held.Version && pin.Chain != held.Chain ||
		held.Version < pin.Version && pin.Loss != nil {
		return nil
	}
	local := self.host.running.searchOf().local
	if !ref.Companion {
		local.cover(repo.RepoId, indexId, held.Version)
	} else if ref.git {
		local.cover(repo.RepoId, ref.RefId, memberStreamIndexedThrough(snapshot.manifest, ref))
	}
	// a page and a hit stand while the ref stays where the search found it
	opened := *pin
	current := func() bool {
		pin, found, err := self.evs.pins.Pin(repo.RepoId, indexId)
		return err == nil && found && pin.Version == opened.Version && pin.Chain == opened.Chain
	}
	ref.valid = current
	if repo.ReceiptRequired {
		ref.valid = func() bool { return current() && !self.syncer.receiptSkipped(repo.RepoId, indexId) }
	}
	for _, f := range snapshot.manifest.Files {
		if f.State != SearchManifestHeld {
			continue
		}
		parsed, ok := indexParsePath(f.Path, ref.Companion)
		if !ok {
			continue
		}
		switch parsed.kind {
		case indexPathSettings:
			settings, err := indexDecodeSettings(f.Small)
			if err == nil {
				ref.IndexOff = settings.Off
			}
		case indexPathSlot, indexPathLargeEntry, indexPathBucketShard, indexPathAllShard:
			ref.Unbuilt = false
		}
	}
	if ref.Companion {
		// one index serves every stream: what it holds of another says nothing of this one
		ref.indexedThrough = memberStreamIndexedThrough(snapshot.manifest, ref)
		ref.Unbuilt = ref.indexedThrough == 0
		ref.heldWhole = !ref.git && !repo.ReceiptRequired
	}
	return nil
}

// The version of a record stream its log's index covers: a horizon's, or the row of the stream's one writer, who
// alone knows what it left out.
func memberStreamIndexedThrough(manifest *SearchManifest, ref *SearchScopeRef) uint64 {
	through := uint64(0)
	for _, file := range manifest.Files {
		if file.State != SearchManifestHeld {
			continue
		}
		parsed, ok := indexParsePath(file.Path, true)
		if !ok {
			continue
		}
		for _, row := range file.Coverage {
			if row.RefId == ref.RefId && (row.Horizon || string(RecordStreamRefName(Id(parsed.writerSidecarId))) == ref.Name) {
				through = max(through, row.Version)
			}
		}
	}
	return through
}

// How many versions of a file-mode or git-mode ref past heldVersion, the version its searched index is whole at, this device knows
// of and cannot search: through its pin, which its own reads and pushes move, or the newest hint, less its own pushes
// the local layer holds (§16.10's coverage row; owner decision 450). A record log's streams are counted by none: their
// index's rows name what they cover, and an entry no index takes would read as a change still to come.
func (self *memberSearchSource) uncovered(repoId Id, refId Id, heldVersion uint64) int {
	known := self.evs.hintedVersion(repoId, refId)
	if pin, found, err := self.evs.pins.Pin(repoId, refId); err == nil && found {
		known = max(known, pin.Version)
	}
	if known <= heldVersion {
		return 0
	}
	return max(0, int(known-heldVersion)-self.host.running.searchOf().local.coveredCount(repoId, refId, heldVersion, known))
}

// Whether this device knows a document of a file-mode ref to have changed or gone since the version its index holds:
// from the ref's complete names at the pin where it holds them, else from its own read of the path. Nil where the
// index is at the pin, which leaves nothing newer to know. It fetches nothing (I-19).
func (self *memberSearchSource) newer(repoId Id, refId Id, heldVersion uint64) func(path string, version uint64) bool {
	pin, found, err := self.evs.pins.Pin(repoId, refId)
	if err != nil || !found || pin.Version <= heldVersion {
		return nil
	}
	names := self.pinnedNames(repoId, pin)
	return func(path string, version uint64) bool {
		if names != nil {
			newest, held := names[path]
			return !held || version < newest
		}
		record, ok, err := self.evs.pins.ReadRecord(repoId, refId, path)
		return err == nil && ok && version < record.EntryVersion
	}
}

// Enrollment and scheduled refreshes discover newly pinned refs independently of queries.
func (self *memberSearchHost) run() {
	wake := make(chan struct{}, 1)
	stop := self.running.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventState {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
	})
	defer stop()
	timer := self.running.clock.After(self.running.settings.Search.ResyncInterval)
	_, foregroundChange := self.running.SearchForeground()
	awaiting := false
	for {
		reason := SearchSyncResync
		select {
		case <-self.ctx.Done():
			return
		case <-self.readsMoved:
			self.dropLostReads()
			continue
		case <-wake:
		case <-self.learned:
		case <-foregroundChange:
			foreground, changed := self.running.SearchForeground()
			foregroundChange = changed
			if !foreground {
				continue
			}
			reason = SearchSyncForeground
		case <-timer:
			timer = self.running.clock.After(self.running.settings.Search.ResyncInterval)
		}
		engine, err := self.open()
		if err != nil {
			if follower := self.running.ConfigFollower(); follower != nil && !awaiting {
				// a device that starts again looks through its cache once it knows what it reads
				awaiting = true
				go func() {
					if _, err := follower.WaitStanding(self.ctx); err == nil {
						self.askReads()
					}
				}()
			}
			continue
		}
		// a grant that ran out since the last look moved no log
		self.dropLostReads()
		self.askErasures(nil)
		if err := engine.refreshScope(self.ctx, nil); err == nil {
			engine.args.Sync.triggerAll(reason)
		}
	}
}
