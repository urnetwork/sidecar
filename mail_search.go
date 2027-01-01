//go:build !ios_extension

// Mail search on a device (§15.7's search index row and Reads, §16.10; R-MAIL-17, D-MAIL-16, I-19; MAIL-M10-03): mail's
// SearchJoinSource, and MailClient.Search over the member's mailbox and the group repos its r/ references name.
//
//	join      MailSearchJoin answers a hit's seen, flagged, labels and trash from f/ and its spam from the person's
//	          verdict, else i/'s spam_score against the mailbox's threshold, exactly as the message list decides them
//	          (MailView), and nothing of them is stored in the index. It answers from a table in memory: about 19 bytes
//	          a message, its labels beside it where it has any
//	sync      the table is read by Sync, every month the mailbox holds through the same stores the list reads, before
//	          a search starts and never because a query chose a message, so what a search asks shows evs nothing
//	          (I-19). A sync inside RefreshInterval of the last reads nothing unless Invalidate said a write landed. The
//	          interval says when a search that starts has the table read again, which is judged once, as it starts, and
//	          ends none that is under way: its cursor lives as long as any other's (QD-1718), and ends once a write
//	          lands or a sync reads another table.
//	          A message past MessageMaxCount, oldest months first, and a message of a month a sync could not read,
//	          joins as unknown and stays, as search_join.go says of a message the device holds no i/ entry for
//	search    MailClient.Search runs one search on the bound engine (MailBinding.Search, which *Sidecar answers) over
//	          the mailbox and those group repos, leaving out spam and trash unless asked, and gives only mail's hits.
//	          A phone's hit is confirmed by the engine against i/'s subject, address and snippet through
//	          SearchDisplay, and the rest stay possible, labeled so (search_confirm.go). "Search more" asks scope all
//	          with the network's remote mode, so the engine's eligibility (§11.14, FI-24) decides which designated
//	          indexer may see the query: the member's mailbox only on their own consented devices. Without it the
//	          search stays on this device
//
// Nothing here logs a query, a hit, a path or an address (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

var (
	// No engine is bound: the host installed none, or the client is bound to no Sidecar.
	ErrMailSearchUnavailable = errors.New("mail search: no search engine is bound")
	// A search with no query.
	ErrMailSearchInvalid = errors.New("mail search: no query")
)

// The join's tunables.
type MailSearchSettings struct {
	// How long a synced table answers before the next search reads the mailbox's i/ and f/ again: 30 s. A search that
	// has started keeps its table past it. A write this device hears of (Invalidate) is read at the next search
	// whatever the time.
	RefreshInterval time.Duration
	// The most messages the table holds, newest months first: 1,000,000, about 19 MiB. A message past it joins as
	// unknown.
	MessageMaxCount int
	// The most messages of one repo that a search without its index looks through, newest first: 20,000, whose senders,
	// subjects and first words take about 15 MiB while the table stands. The search says how far back it got.
	ScanMessageMaxCount int
	// The longest that reading them takes: 5 s, within a search's 15.
	ScanTimeout time.Duration
}

// The defaults, a fresh value each call.
func DefaultMailSearchSettings() *MailSearchSettings {
	return &MailSearchSettings{
		RefreshInterval:     30 * time.Second,
		MessageMaxCount:     1000 * 1000,
		ScanMessageMaxCount: 20 * 1000,
		ScanTimeout:         5 * time.Second,
	}
}

// Whether every value is in range.
func (self *MailSearchSettings) valid() bool {
	return self != nil && 0 <= self.RefreshInterval && 0 < self.MessageMaxCount && 0 <= self.ScanMessageMaxCount && 0 <= self.ScanTimeout
}

// What a row keeps of a message's flags.
const (
	mailSearchJoinSeen uint8 = 1 << iota
	mailSearchJoinFlagged
	mailSearchJoinTrash
	mailSearchJoinSpam
)

// One message of the table: 19 bytes.
type mailSearchJoinRow struct {
	id Id
	// the repo holding it, as an index into its month's sources
	source uint16
	flags  uint8
}

// One month of the table.
type mailSearchJoinMonth struct {
	// by id
	rows []mailSearchJoinRow
	// the mailbox, then the group repos the month's r/ references name
	sources []Id
	// the labels of the messages that have any, each sorted
	labels map[Id][]string
	// the messages that name or carry a file (mail_file_names.go)
	files map[Id]*mailFileRow
}

// Whether other holds the same messages of the same repos, with the same flags and labels.
func (self *mailSearchJoinMonth) answersAs(other *mailSearchJoinMonth) bool {
	return slices.Equal(self.rows, other.rows) && slices.Equal(self.sources, other.sources) && maps.EqualFunc(self.labels, other.labels, slices.Equal)
}

// What a join is built on.
type MailSearchJoinArgs struct {
	// The stores the member's message list reads: the join reads the same i/, r/ and f/ through a view of its own, so
	// a list being paged keeps its months.
	View *MailViewArgs
	// Nil takes DefaultMailSearchSettings.
	Settings *MailSearchSettings
	// Nil is real time.
	Clock Clock
}

// Mail's SearchJoinSource over one member's message list. See the file header.
type MailSearchJoin struct {
	// the args the join was built on, which name the list it follows
	source   *MailViewArgs
	reader   *MailView
	settings *MailSearchSettings
	clock    Clock

	// held across a sync's reads, so two searches starting together read once; never held with stateLock
	syncLock sync.Mutex

	stateLock sync.Mutex
	months    map[MailYearMonth]*mailSearchJoinMonth
	// the group repos the table's months name, sorted
	groupIds []Id
	synced   bool
	syncedAt time.Time
	// a write landed since the last sync began
	stale bool
	// the last sync passed over what only the store's holder, away, can give, so the next one reads again
	away bool
	// messages the last sync left out past MessageMaxCount, and the newest month among them, 0 for none
	leftOut      int
	leftOutMonth MailYearMonth
	// the group repos that the references name and the last sync couldn't read, sorted
	unreadGroupIds []Id
	// what a search without an index reads of each repo, of this table alone (search_member_mail_scan.go)
	scans map[Id]*mailSearchScan
	// whom the person wrote to, as mailSentToKey keeps an address
	sentTo map[uint64]bool
	// Changes with what the table answers, so cursors cannot retain an earlier view.
	revision uint64
}

// A join over args' stores, holding nothing until it syncs.
func NewMailSearchJoin(args *MailSearchJoinArgs) (*MailSearchJoin, error) {
	if args == nil || args.View == nil || args.View.Mailbox == nil || args.View.Settings == nil {
		return nil, fmt.Errorf("%w: a mailbox's view", ErrMailClientInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailSearchSettings()
	}
	if !settings.valid() {
		return nil, fmt.Errorf("%w: the mail search join's bounds", errInvalidSettings)
	}
	clock := clockOrReal(args.Clock)
	view := *args.View
	reader := NewMailView(&view)
	reader.keepsFiles = true
	return &MailSearchJoin{
		source: args.View, reader: reader, settings: settings, clock: clock, months: map[MailYearMonth]*mailSearchJoinMonth{},
	}, nil
}

// Says a write landed in the mailbox or one of its group repos, so the next Sync reads again.
func (self *MailSearchJoin) Invalidate() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stale = true
	self.scans = nil
	self.revision++
}

// Whether the table still answers a search that starts now.
func (self *MailSearchJoin) fresh() bool {
	return self.start() != nil
}

// The table for a search that starts now: nil where it is past its age or a write landed since it was read.
func (self *MailSearchJoin) start() *mailSearchTable {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.standsWithLock() || self.settings.RefreshInterval <= self.clock.Now().Sub(self.syncedAt) {
		return nil
	}
	return &mailSearchTable{join: self, repoIds: append([]Id{self.reader.args.MailboxId}, self.groupIds...), revision: self.revision}
}

// Whether the table still answers a search that has started: no write that this device heard of ended it, however old
// it is.
func (self *MailSearchJoin) stands() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.standsWithLock()
}

// stands, for a caller that holds stateLock.
func (self *MailSearchJoin) standsWithLock() bool {
	return self.synced && !self.stale && !self.away
}

// Whether a write landed since the last whole read began, so that another read finds what that one didn't.
func (self *MailSearchJoin) overtaken() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.synced && self.stale
}

// What the join answered as a search started: a landed write and a sync that reads another table end it, and the
// table's age and a sync that reads the same do not (QD-1718).
type mailSearchTable struct {
	join *MailSearchJoin
	// the mailbox, then the group repos its references name
	repoIds  []Id
	revision uint64
}

// Whether the join still answers the same.
func (self *mailSearchTable) stands() bool {
	self.join.stateLock.Lock()
	defer self.join.stateLock.Unlock()
	return self.join.revision == self.revision && self.join.standsWithLock()
}

// Reads the table: every month's i/, r/ and f/, whatever any search asks. A failed read keeps the table as it was
// and is the caller's error, so a search starts on a join that is whole or not at all. A read that finds the same
// ends no search that has started.
func (self *MailSearchJoin) Sync(ctx context.Context) error {
	self.syncLock.Lock()
	defer self.syncLock.Unlock()
	if self.fresh() {
		return self.readErased(ctx, self.Repos())
	}
	// a write that lands while this reads is the next sync's; a table that is no more than old stands meanwhile
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.synced = self.standsWithLock()
		self.stale = false
	}()
	self.reader.Invalidate()
	defer self.reader.Invalidate()
	monthNames, err := self.reader.listMonths(ctx)
	if err != nil {
		return err
	}
	months := map[MailYearMonth]*mailSearchJoinMonth{}
	groupIds, unreadGroupIds := []Id{}, []Id{}
	leftOutMonth := MailYearMonth(0)
	sentTo := map[uint64]bool{}
	messageCount, leftOut := 0, 0
	// a month passed over what only the store's holder, away, can give, so the next sync reads again
	away := false
	for _, month := range monthNames {
		built, err := self.reader.buildMonth(ctx, month)
		if err != nil {
			return err
		}
		maps.Copy(sentTo, built.sentTo)
		unreadGroupIds = append(unreadGroupIds, built.unreadGroupIds...)
		away = away || built.away != nil
		if self.settings.MessageMaxCount < messageCount+len(built.keys) {
			leftOut += len(built.keys)
			leftOutMonth = max(leftOutMonth, month)
			continue
		}
		messageCount += len(built.keys)
		joinMonth := &mailSearchJoinMonth{rows: make([]mailSearchJoinRow, 0, len(built.keys)), sources: built.sources, files: built.files}
		for _, position := range built.byId {
			key := built.keys[position]
			flags := built.flags.flags(key.id)
			row := mailSearchJoinRow{id: key.id, source: key.source}
			if flags.Seen {
				row.flags |= mailSearchJoinSeen
			}
			if flags.Flagged {
				row.flags |= mailSearchJoinFlagged
			}
			if flags.Trash {
				row.flags |= mailSearchJoinTrash
			}
			if self.reader.spam(key, flags) {
				row.flags |= mailSearchJoinSpam
			}
			if 0 < len(flags.Labels) {
				if joinMonth.labels == nil {
					joinMonth.labels = map[Id][]string{}
				}
				joinMonth.labels[key.id] = flags.Labels
			}
			joinMonth.rows = append(joinMonth.rows, row)
		}
		months[month] = joinMonth
		for _, repoId := range built.sources[1:] {
			if !slices.Contains(groupIds, repoId) {
				groupIds = append(groupIds, repoId)
			}
		}
	}
	slices.SortFunc(groupIds, mailIdCompare)
	slices.SortFunc(unreadGroupIds, mailIdCompare)
	if err := self.readErased(ctx, append([]Id{self.source.MailboxId}, groupIds...)); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !maps.EqualFunc(self.months, months, (*mailSearchJoinMonth).answersAs) {
		self.revision++
	}
	self.months, self.groupIds, self.leftOut, self.sentTo = months, groupIds, leftOut, sentTo
	self.leftOutMonth, self.unreadGroupIds, self.scans = leftOutMonth, slices.Compact(unreadGroupIds), nil
	self.synced, self.syncedAt, self.away = true, self.clock.Now(), away
	return nil
}

// Refreshes the signed tombstones for every source during bulk sync, independently
// of the query and even while the cached flags and scores remain current.
func (self *MailSearchJoin) readErased(ctx context.Context, repoIds []Id) error {
	for _, repoId := range repoIds {
		if _, err := self.reader.readErased(ctx, repoId); err != nil {
			return err
		}
	}
	return nil
}

// The repos a member's mail search covers, as the last sync read them: the mailbox, then the group repos its r/
// references name, sorted.
func (self *MailSearchJoin) Repos() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]Id{self.reader.args.MailboxId}, self.groupIds...)
}

// The messages the last sync left out past MessageMaxCount, which join as unknown.
func (self *MailSearchJoin) LeftOut() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leftOut
}

// See SearchJoinSource: the table's answer, from memory alone. A message of another repo than the one the table
// holds it in is not this one.
func (self *MailSearchJoin) MailFlags(ctx context.Context, repoId Id, month MailYearMonth, messageId Id) (*SearchMailFlags, bool, error) {
	if self.reader.knownErased(repoId, messageId) {
		return &SearchMailFlags{Erased: true}, true, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	joinMonth := self.months[month]
	if joinMonth == nil {
		return nil, false, nil
	}
	index, found := slices.BinarySearchFunc(joinMonth.rows, messageId, func(row mailSearchJoinRow, target Id) int {
		return mailIdCompare(row.id, target)
	})
	if !found {
		return nil, false, nil
	}
	row := joinMonth.rows[index]
	if int(row.source) >= len(joinMonth.sources) || joinMonth.sources[row.source] != repoId {
		return nil, false, nil
	}
	return &SearchMailFlags{
		Seen:    row.flags&mailSearchJoinSeen != 0,
		Flagged: row.flags&mailSearchJoinFlagged != 0,
		Trash:   row.flags&mailSearchJoinTrash != 0,
		Spam:    row.flags&mailSearchJoinSpam != 0,
		Labels:  slices.Clone(joinMonth.labels[messageId]),
	}, true, nil
}

// The mailbox's join, built once a view: a mailbox whose view was made again, at a new binding, takes a new join.
func (self *MailClient) searchJoin() (*MailSearchJoin, error) {
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	view, err := self.view()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if join := self.searchJoins[mailboxId]; join != nil && join.source == view.args {
		return join, nil
	}
	join, err := NewMailSearchJoin(&MailSearchJoinArgs{View: view.args, Settings: self.settings.Search, Clock: self.clock})
	if err != nil {
		return nil, err
	}
	if self.searchJoins == nil {
		self.searchJoins = map[Id]*MailSearchJoin{}
	}
	self.searchJoins[mailboxId] = join
	return join, nil
}

// Says a write landed in the mailbox or a group repo, so the next search's join reads again.
func (self *MailClient) invalidateSearchJoin() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, join := range self.searchJoins {
		join.Invalidate()
	}
}

// The client's joins as the engine asks them: whichever mailbox's table holds the message.
type mailClientSearchJoin struct {
	client *MailClient
}

// See SearchJoinSource: the first of the client's tables that holds the message answers.
func (self *mailClientSearchJoin) MailFlags(ctx context.Context, repoId Id, month MailYearMonth, messageId Id) (*SearchMailFlags, bool, error) {
	joins := func() []*MailSearchJoin {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		joins := make([]*MailSearchJoin, 0, len(self.client.searchJoins))
		for _, join := range self.client.searchJoins {
			joins = append(joins, join)
		}
		return joins
	}()
	for _, join := range joins {
		if flags, held, err := join.MailFlags(ctx, repoId, month, messageId); err != nil || held {
			return flags, held, err
		}
	}
	return nil, false, nil
}

// Mail's joins for SearchEngineArgs.Join: the host building the network's engine passes it, and it answers from the
// tables this client's searches synced, whatever mailbox the client is bound to by then.
func (self *MailClient) SearchJoinSource() SearchJoinSource {
	return &mailClientSearchJoin{client: self}
}

// Mail's display fields for SearchEngineArgs.Display: a message's i/ entry through the member's message list, for
// the mailbox and the group repos its r/ references name, which a host without the text confirms a hit against.
func (self *MailClient) SearchDisplay() *SearchMailDisplay {
	return &SearchMailDisplay{View: func(repoId Id) *MailView {
		// A hit may only select a view already held. Even a mailbox lookup can need a new binding.
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if view := self.views[repoId]; view != nil {
			return view
		}
		for mailboxId, join := range self.searchJoins {
			if slices.Contains(join.Repos(), repoId) {
				return self.views[mailboxId]
			}
		}
		return nil
	}}
}

// What a search of the mail wherever it is (mail_find.go) is held to. Every value must be positive.
type MailFindSettings struct {
	// The most hits of one answer: 200. More than that is Limited.
	MaxCount int
	// The longest a search takes where the mail is: 15 s, within a remote call's 30.
	Timeout time.Duration
	// The longest text: 512 bytes, the engine's own bound.
	TextMaxByteCount int
	// The most repos named: 256.
	RepoMaxCount int
	// The most of one kept message's text that is looked through, from its start: 4 MiB.
	KeptTextMaxByteCount int
	// The most bytes of a kept message's text around a match that a hit shows: 160.
	SnippetByteCount int
}

// The search settings used when none are set.
func DefaultMailFindSettings() *MailFindSettings {
	return &MailFindSettings{
		MaxCount: 200, Timeout: 15 * time.Second, TextMaxByteCount: 512, RepoMaxCount: 256, KeptTextMaxByteCount: 4 * 1024 * 1024, SnippetByteCount: 160,
	}
}

// Whether the settings exist and every limit is positive.
func (self *MailFindSettings) valid() bool {
	return self != nil && 0 < self.MaxCount && 0 < self.Timeout && 0 < self.TextMaxByteCount && 0 < self.RepoMaxCount &&
		0 < self.KeptTextMaxByteCount && 0 < self.SnippetByteCount
}

// The search settings, or the defaults when none are set.
func (self *MailClient) findSettings() *MailFindSettings {
	if self.settings.Find == nil {
		return DefaultMailFindSettings()
	}
	return self.settings.Find
}

// What a mail search asks.
type MailSearchArgs struct {
	// §16.10's query.
	Text string
	// Spam and trash, which a search leaves out unless asked.
	IncludeSpam  bool
	IncludeTrash bool
	// Zero: unbounded.
	Since time.Time
	Until time.Time
	// Near hits even when 3 or more exact hits exist.
	Fuzzy bool
	// "Search more": the whole mailbox, which a designated indexer the engine finds eligible may answer for a host
	// that keeps no all partition. Without it the search covers the latest buckets on this device alone.
	More bool
	// With More, all may be fetched past §18.4's 25 MiB on a metered link.
	AllowMetered bool
	// Hits a page. Zero: the engine's.
	PageSize int
}

// Gives a search's mail hits alone: a group repo is a general repo, which may hold other documents.
type mailSearchSource struct {
	stream *SearchStream
	// what the engine wasn't asked for, since this device couldn't read it
	leftOut *SearchLeftOut
}

// The engine's next page with every hit that is not mail left out, its progress and its end as the engine gave them.
func (self *mailSearchSource) Next() ([]SearchHit, SearchProgress, bool, error) {
	page, progress, done, err := self.stream.Next()
	progress.LeftOut = progress.LeftOut.With(self.leftOut)
	if err != nil {
		return nil, progress, done, err
	}
	kept := make([]SearchHit, 0, len(page))
	for _, hit := range page {
		if hit.DocKind == int(IndexDocMail) {
			kept = append(kept, hit)
		}
	}
	return kept, progress, done, nil
}

// Ends the engine's search.
func (self *mailSearchSource) Close() {
	self.stream.Close()
}

// The engine bound, and the mailbox's join synced for a search that starts now.
func (self *MailClient) searchParts(ctx context.Context) (func(ctx context.Context, request *SearchRequest) (*SearchStream, error), *MailSearchJoin, error) {
	binding, _, err := self.bound()
	if err != nil {
		return nil, nil, err
	}
	if binding.Search == nil {
		return nil, nil, ErrMailSearchUnavailable
	}
	join, err := self.searchJoin()
	if err != nil {
		return nil, nil, err
	}
	if err := join.Sync(ctx); err != nil {
		return nil, nil, err
	}
	return binding.Search, join, nil
}

// The member's own mail repos on this device, for a search that names them, the mail's table read first as Search reads
// it. ErrMailOnReceiver where the mail is another device's.
func (self *MailClient) SearchRepos(ctx context.Context) ([]Id, error) {
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	if remote != nil {
		return nil, &MailOnReceiverError{Receiver: remote.place.Receiver}
	}
	_, join, err := self.searchParts(ctx)
	if err != nil {
		return nil, err
	}
	return join.Repos(), nil
}

// The groups of the person's whose messages their mailbox names and this device couldn't read at the join's last sync. A
// group they may read no more is none of them.
func (self *MailClient) searchUnreadGroups(join *MailSearchJoin) []Id {
	join.stateLock.Lock()
	groupIds := slices.Clone(join.unreadGroupIds)
	join.stateLock.Unlock()
	if len(groupIds) == 0 {
		return nil
	}
	_, _, state, err := self.state()
	if err != nil {
		return groupIds
	}
	subject, now := AclSidecarSubject(self.sidecarId), self.clock.Now()
	return slices.DeleteFunc(groupIds, func(groupId Id) bool {
		return !state.EvsAccess(subject, groupId, AclTokenAudienceEvs, now).Rights.Has(AclEvsRead)
	})
}

// What no search over the join's repos can find: the mail of a group that couldn't be read. nil for nothing.
func (self *MailClient) searchLeftOut(join *MailSearchJoin) *SearchLeftOut {
	if len(self.searchUnreadGroups(join)) == 0 {
		return nil
	}
	return &SearchLeftOut{Unread: true}
}

// One search of the member's mail (§15.7): the mailbox and the group repos they read, spam and trash left out unless
// asked, each hit verified, confirmed or possible as the engine labels it. The caller closes the stream.
func (self *MailClient) Search(ctx context.Context, args *MailSearchArgs) (*SearchStream, error) {
	if args == nil || args.Text == "" {
		return nil, ErrMailSearchInvalid
	}
	search, join, err := self.searchParts(ctx)
	if err != nil {
		return nil, err
	}
	request := &SearchRequest{
		Text: args.Text, Repos: join.Repos(), Scope: SearchLatest, Since: args.Since, Until: args.Until, Fuzzy: args.Fuzzy,
		Remote: SearchRemoteOff, PageSize: args.PageSize, IncludeSpam: args.IncludeSpam, IncludeTrash: args.IncludeTrash,
	}
	if args.More {
		// the network's remote mode, which Search resolves: the engine asks only an indexer FI-24 allows
		request.Scope, request.Remote, request.AllowMetered = SearchAll, "", args.AllowMetered
	}
	stream, err := search(ctx, request)
	if err != nil {
		return nil, err
	}
	return NewSearchStream(&mailSearchSource{stream: stream, leftOut: self.searchLeftOut(join)}), nil
}

// The engine for IMAP SEARCH's text terms (mail_imap_search.go): the bound search, the mailbox's join synced first so
// the folder's spam and trash are joined as the folder lists them.
func (self *MailClient) imapSearch(ctx context.Context, request *SearchRequest) (*SearchStream, error) {
	search, _, err := self.searchParts(ctx)
	if err != nil {
		return nil, err
	}
	return search(ctx, request)
}
