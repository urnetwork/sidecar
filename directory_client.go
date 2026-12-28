// The team directory's client on one sidecar (RECORD-M6-13): its copy (directory_store.go), its sync
// (directory_sync.go), the cadence §16.11's desktops row sets, and the bindings every later directory task builds on.
// Sidecar.Directory answers it in a team network whose directory exists, and nil otherwise, where the tools answer
// FAILED_PRECONDITION naming a personal network or a directory not made yet (plan-RECORD-small-readings #8).
//
//	cadence   a sync at once, then every SessionSyncInterval while the daemon serves a harness session in the
//	          network, else every IdleSyncInterval, and at each view or search, coalesced over ViewCoalesce
//	verify    a reader of its own (RECORD-M3-03's) over the copy, judging the directory as any log: no entry shows
//	          before its header, right and chain verify, and an unknown kind shows generically
//	lost read once DirectoryAuthView says this sidecar is no longer admitted, or evs refuses its read, the copy is
//	          deleted with the reader's state (§5.9), and every call answers ErrDirectoryReadLost until it reads again
//	read_only the console's page Worker reads and refuses every write: on the sidecar_http leg the client is built
//	          apart from any component, by NewDirectoryClient, and its writes refuse whatever the args say
//	leases    only notice prefixes and paths, never the cards ref (D-MCP-31)
//
// What a sync fetches is folded by DirectoryFold after each sync (RECORD-M6-14), which List and Get read, and a phone's
// view fetches apart from the sync (directory_phone.go). The writes go through the record writer for entries (repo
// items here, RECORD-M6-15; runs, workers, requests and decisions RECORD-M6-16 to -19) and through PutCard and
// RemoveCard for notices. An admin device that finds a team with no directory files its RepoCreate through
// TEAM-M6-10's FileTeamDirectory: a create marked private does so first (directory_private.go, QD-748), and nothing
// here files one at a sync yet.
//
// Safe for concurrent use. Locks: syncLock, then stateLock, then a fold's own; none is held across a call out but
// syncLock across a sync's own I/O.

package sidecar

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A sync that panicked, which its log line tells more of.
var errDirectorySyncPanicked = errors.New("directory: the sync panicked")

// What a DirectoryClient reads and writes with.
type DirectoryClientArgs struct {
	// The local support ring. Nil records no events.
	SupportLog SupportLogWriter
	SidecarId  Id
	// §5.9's directory/ under file class search; a memory store on phones, which keep the copy only while the view is
	// open.
	Store SidecarStore
	// Separate sealed scratch namespace for native open views. A client without one keeps views in memory.
	ViewStore SidecarStore
	// The directory's evs: DirectoryCardsUnavailable when nil, until RECORD-M3-12 and EVS1-M6-01 bind one.
	Cards DirectoryCards
	// The record's streams, for the directory's erasure ref; nil is RecordStreamsUnavailable.
	Streams func() RecordStreams
	// §7.9's and §8's state now as the directory asks it; nil, and a nil answer, read as DirectoryAuthUnavailable.
	Auth func() DirectoryAuthView
	// The same state as the record's reader asks it, for verifying entries; nil reads as RecordAuthUnavailable.
	RecordAuth func() RecordAuthView
	// Whether the daemon serves a harness session in the network now; nil reads no.
	SessionActive func() bool
	// Called after each sync the loop runs, with its outcome, with no lock held; nil for none.
	AfterSync func(err error)
	// record_alarm's sink for what the reader finds; nil drops alarms.
	Alarm          func(alarm *RecordAlarm)
	Clock          Clock
	Settings       *SidecarDirectorySettings
	RecordSettings *SidecarRecordSettings
	// The page Worker's client: reads, refusing every write. The sidecar_http leg forces it.
	ReadOnly bool
	Log      Logger
	// The record's writer, through which every directory entry this client files is appended; nil refuses each write
	// with ErrDirectoryNoWriter.
	Writer RecordWriter
	// §16.7's redactor, which every identifier and prose field passes before it is signed (§16.11's redaction row);
	// nil makes one of the client's own, which hashes PII.
	Redactor *Redactor
	// Whether a config label names the repo (§8.8), for the warning a repo marked private takes; nil reads every repo
	// as possibly labeled, so the warning is never missed.
	RepoLabeled func(repoId Id) bool
	// The display name this device knows for a repo (prose), which a repo predating the directory is announced under
	// (§16.11's default row): "" for none, and nil knows none, so the item names the repo by its kind and id until an
	// admin announces it at a higher version.
	RepoDisplayName func(repoId Id) string
	// Announces nothing that no person chose to show: no run, and no repo for predating the directory
	// (SidecarDirectorySettings.AnnounceUnasked, which Sidecar.DirectoryClient reads).
	HoldUnasked bool
	// The repos that the person whose device this is noted as not shown to their team, as their vault holds them now
	// (git_repository_unshown.go): an error where that can't be read, and nil where nobody notes any.
	UnshownRepos func(ctx context.Context) (map[Id]bool, error)
	// Each run's taint, which a run's item carries as written (directory_run.go, RECORD-M6-16); nil reads every run
	// tainted.
	Runs RecordRunView
	// Where SetRuns keeps the member's value: a DirectoryRunsConfig, held as any since the forwarding leg links none; nil
	// keeps none.
	RunsConfig any
	// The network the directory is of, which every card and repo file names (directory_card.go): zero judges none of
	// them, and writes none.
	NetworkId Id
	// Sidecar.Sign, which signs this sidecar's card and its repo files under purpose directory; nil writes none.
	Sign func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error)
}

// One network's team directory on this sidecar.
type DirectoryClient struct {
	support       vaultSupport
	sidecarId     Id
	store         *DirectoryStore
	adapter       *directoryStreams
	recordAuth    func() RecordAuthView
	alarm         func(alarm *RecordAlarm)
	clock         Clock
	settings      *SidecarDirectorySettings
	recordSet     *SidecarRecordSettings
	sessionActive func() bool
	afterSync     func(err error)
	readOnly      bool
	log           Logger
	wake          chan struct{}
	writer        RecordWriter
	redactor      *Redactor
	repoLabeled   func(repoId Id) bool
	// what a repo predating the directory is announced under (DirectoryClientArgs.RepoDisplayName), nil for none
	repoDisplayName func(repoId Id) string
	holdUnasked     bool
	// the person's notes (DirectoryClientArgs.UnshownRepos), nil for none
	unshownRepos func(ctx context.Context) (map[Id]bool, error)
	// each run's taint, for a run's item (DirectoryClientArgs.Runs)
	runView RecordRunView
	// the network every card and repo file names, and the signer of this sidecar's (DirectoryClientArgs)
	networkId Id
	sign      func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error)

	// for a view's own copy, which binds no evs of its own, the evs its phone's client is bound to, asked of a loss alone
	// (directory_loss.go); nil asks this client's
	lossCards func() DirectoryCards

	syncLock sync.Mutex
	// the record reader over the copy, replaced at a lost read
	reader *RecordReader
	// whether evs could not answer the last sync's look at a stream it listed below the copy (directory_loss.go)
	lookFailed bool

	stateLock sync.Mutex
	cards     DirectoryCards
	authFunc  func() DirectoryAuthView
	// a view or search asked for a sync since the last one
	viewPending bool
	// when the last sync started, Unix milliseconds; 0 before any
	lastSyncMillis int64
	// the directory that a sync of this process has read to its end, zero for none
	readId Id
	// See HoldUpkeep, nil for never
	upkeepHeld func() (held bool, changed <-chan struct{})
	// no loop syncs this client, so what a person asks is synced for first (syncForAsk)
	syncOnAsk bool
	// the fold of the directory read now, nil until one is asked for and after a lost read
	fold *DirectoryFold
	// the highest version of each repo's item this client wrote, until the copy reads it back
	repoWrittenVersions map[Id]uint64
	// the repos of which a reading of the person's notes showed none (directoryUnshownPass)
	repoUnnoted map[Id]bool
	// this sidecar's run announcements (directory_run.go, which no ios_extension leg links), made at the first Runs:
	// held as any, so this file, which the forwarding leg links, names none of their types
	runs any
	// where SetRuns keeps the member's value (DirectoryClientArgs.RunsConfig), a DirectoryRunsConfig
	runsConfig any
	// the client's other parts by name, each made at its first use and held as any for the same reason: the worker
	// item (directory_worker.go), the requests (directory_request.go) and the decisions (directory_decide.go)
	parts map[string]any
	// what each part runs after a sync the loop finished without error, in the order added
	syncHooks []func(ctx context.Context)

	viewStore      SidecarStore
	viewStoreLock  sync.Mutex
	viewStoreReady bool
}

// A client over args. Nothing is read until its first Sync.
func NewDirectoryClient(args *DirectoryClientArgs) (*DirectoryClient, error) {
	if args == nil || args.Store == nil || args.Settings == nil {
		return nil, fmt.Errorf("%w: a directory client needs a store and settings", ErrDirectoryCardsUnavailable)
	}
	streams := args.Streams
	if streams == nil {
		streams = func() RecordStreams { return RecordStreamsUnavailable{} }
	}
	recordAuth := args.RecordAuth
	if recordAuth == nil {
		recordAuth = func() RecordAuthView { return RecordAuthUnavailable{} }
	}
	cards := args.Cards
	if cards == nil {
		cards = DirectoryCardsUnavailable{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	recordSettings := args.RecordSettings
	if recordSettings == nil {
		recordSettings = defaultSidecarRecordSettings()
	}
	redactor := args.Redactor
	if redactor == nil {
		var err error
		if redactor, err = NewRedactor(cryptorand.Reader); err != nil {
			return nil, err
		}
	}
	runView := args.Runs
	if runView == nil {
		runView = RecordRunViewMissing{}
	}
	store := NewDirectoryStore(args.Store)
	self := &DirectoryClient{
		support:       vaultSupport{log: args.SupportLog},
		sidecarId:     args.SidecarId,
		store:         store,
		viewStore:     args.ViewStore,
		adapter:       &directoryStreams{store: store, streams: streams},
		recordAuth:    recordAuth,
		alarm:         args.Alarm,
		clock:         clockOrReal(args.Clock),
		settings:      args.Settings,
		recordSet:     recordSettings,
		sessionActive: args.SessionActive,
		afterSync:     args.AfterSync,
		readOnly:      args.ReadOnly || directoryLegReadOnly,
		log:           log,
		wake:          make(chan struct{}, 1),
		writer:        args.Writer,
		redactor:      redactor,
		repoLabeled:   args.RepoLabeled,
		cards:         cards,
		authFunc:      args.Auth,

		repoDisplayName: args.RepoDisplayName,
		holdUnasked:     args.HoldUnasked,
		unshownRepos:    args.UnshownRepos,
		runView:         runView,
		runsConfig:      args.RunsConfig,
		networkId:       args.NetworkId,
		sign:            args.Sign,

		repoWrittenVersions: map[Id]uint64{},
		repoUnnoted:         map[Id]bool{},
		parts:               map[string]any{},
	}
	self.reader = self.newReader()
	return self, nil
}

// format 2's card and repo file versions for a fold of this client's, set by directory_card.go, which no ios_extension
// leg links: each new file judged by its path's rules, then every accepted one's items. Nil folds entries alone.
var directoryFoldFiles func(client *DirectoryClient, fold *DirectoryFold) []*directoryVersion

// Whether repoId's r/ file waits to be judged, set with directoryFoldFiles.
var directoryRepoFileWaits func(client *DirectoryClient, repoId Id) bool

// Where a Sidecar's directory client keeps the member's claims value (DirectoryClientArgs.RunsConfig), set by
// directory_runs_config.go, which neither the ios_extension nor the sidecar_http leg links. Nil keeps none.
var directoryRunsConfigOf func(sidecar *Sidecar) any

// §16.11's readers row for the directory's ERASEs, set by directory_revoke.go, which no ios_extension leg links: the
// ERASEs the reader takes, those of a directory admin, the rest alarming. Nil takes every one.
var directoryErasureJudge func(client *DirectoryClient, repoId Id, erasures []*RecordStreamErasure) ([]*RecordStreamErasure, error)

// What a reader does with the entries a sync verified once they are folded, set by directory_removal.go, which neither
// the ios_extension nor the sidecar_http leg links: §16.11's moderation row's alarm on the moderated member's devices.
// Called with syncLock held, so it reads only what it is given. Nil does nothing.
var directoryAfterRead func(client *DirectoryClient, directoryId Id, entries []*RecordReadEntry)

// The copy as the client's reader reads it: the adapter, with the erasure ref's ERASEs judged by directoryErasureJudge
// before the reader takes them.
type directoryReaderStreams struct {
	*directoryStreams
	client *DirectoryClient
}

// Saves the raw batch's position, including refused statements, only after the judge has kept the accepted notes.
// A failed journal write leaves the same batch available to this reader or a restarted one.
func (self directoryReaderStreams) ReadErasures(ctx context.Context, repoId Id, afterVersion uint64) ([]*RecordStreamErasure, error) {
	erasures, err := self.directoryStreams.ReadErasures(ctx, repoId, afterVersion)
	if err != nil || len(erasures) == 0 {
		return erasures, err
	}
	accepted := erasures
	if directoryErasureJudge != nil {
		accepted, err = directoryErasureJudge(self.client, repoId, erasures)
		if err != nil {
			return nil, err
		}
	}
	var through uint64
	for _, erasure := range erasures {
		through = max(through, erasure.Version)
	}
	if err := self.store.NoteErasureVersion(through); err != nil {
		return nil, err
	}
	return accepted, nil
}

// The client's part of name, made by build at its first ask and kept: nil when build answers nil, which is asked
// again at the next call. build runs under the client's stateLock, so it calls nothing of the client's: a build that
// does goes through composedPart.
func (self *DirectoryClient) part(name string, build func() any) any {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if part, ok := self.parts[name]; ok {
		return part
	}
	part := build()
	if part != nil {
		self.parts[name] = part
	}
	return part
}

// A part whose build asks the client for its other parts or adds a hook.
type directoryComposedPart struct {
	// one build at a time; the client's stateLock is only ever taken under it, never the other way
	buildLock sync.Mutex
	// what build answered, nil until it answers one
	made any
}

// part for such a build, which part itself cannot run: it builds under the stateLock those calls take.
func (self *DirectoryClient) composedPart(name string, build func() any) any {
	composed := self.part(name, func() any { return &directoryComposedPart{} }).(*directoryComposedPart)
	composed.buildLock.Lock()
	defer composed.buildLock.Unlock()
	if composed.made == nil {
		composed.made = build()
	}
	return composed.made
}

// Adds what a part runs after each sync the loop finished without error, with no lock held.
func (self *DirectoryClient) addSyncHook(hook func(ctx context.Context)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.syncHooks = append(self.syncHooks, hook)
}

// Runs the parts' hooks after a sync.
func (self *DirectoryClient) runSyncHooks(ctx context.Context) {
	hooks := func() []func(ctx context.Context) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return append([]func(ctx context.Context){}, self.syncHooks...)
	}()
	for _, hook := range hooks {
		hook(ctx)
	}
}

// A reader over the copy, its pins in the copy's own store. A push pin before what the state retains is judged at the
// state, since a repo item's announce entry stands with no age bound and a device that starts after it still reads it
// (§16.11's repo file row, FS-101); the fold holds each kind to its own rule after.
func (self *DirectoryClient) newReader() *RecordReader {
	return NewRecordReader(&RecordReaderArgs{
		SidecarId:        self.sidecarId,
		Store:            self.store.store,
		Streams:          func() RecordStreams { return directoryReaderStreams{directoryStreams: self.adapter, client: self} },
		Auth:             self.recordAuth,
		Alarm:            self.alarm,
		Clock:            self.clock,
		Settings:         self.recordSet,
		Log:              self.log,
		UnretainedAtHead: true,
	})
}

// The fold of the directory this client reads now: a new one for another directory, and after a lost read.
func (self *DirectoryClient) currentFold() *DirectoryFold {
	directoryId, _ := self.DirectoryId()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fold == nil || self.fold.DirectoryId() != directoryId {
		self.fold = NewDirectoryFold(directoryId, self.alarm)
		if directoryFoldFiles != nil {
			self.fold.files = func(fold *DirectoryFold) []*directoryVersion { return directoryFoldFiles(self, fold) }
		}
	}
	return self.fold
}

// The redactor every write passes.
func (self *DirectoryClient) redactorNow() *Redactor {
	return self.redactor
}

// Binds the directory's evs and its view of the authorization state as they land. A nil argument keeps the current
// binding.
func (self *DirectoryClient) Bind(cards DirectoryCards, auth func() DirectoryAuthView) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if cards != nil {
			self.cards = cards
		}
		if auth != nil {
			self.authFunc = auth
		}
	}()
	self.signal()
}

// While held says so, a sync reads and the loop leaves the upkeep after it: what this device writes in the directory of its
// own accord comes with a sync of its own once held has changed. For a phone that a wake alone lets run.
func (self *DirectoryClient) HoldUpkeep(held func() (held bool, changed <-chan struct{})) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.upkeepHeld = held
}

// Whether the sync is held for upkeep now, and a channel that closes when that changes.
func (self *DirectoryClient) upkeepWaits() (bool, <-chan struct{}) {
	held := func() func() (bool, <-chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.upkeepHeld
	}()
	if held == nil {
		return false, nil
	}
	return held()
}

// Whether this process has read directoryId once.
func (self *DirectoryClient) hasRead(directoryId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.readId == directoryId
}

// The authorization state now, failing closed.
func (self *DirectoryClient) auth() DirectoryAuthView {
	authFunc := func() func() DirectoryAuthView {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.authFunc
	}()
	if authFunc != nil {
		if auth := authFunc(); auth != nil {
			return auth
		}
	}
	return DirectoryAuthUnavailable{}
}

// The directory's evs bound now.
func (self *DirectoryClient) boundCards() DirectoryCards {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.cards
}

// The network's directory now, false in a personal network or before the directory exists.
func (self *DirectoryClient) DirectoryId() (Id, bool) {
	return self.auth().Directory()
}

// The directory this sidecar reads now: ErrDirectoryNone without one, and ErrDirectoryReadLost, the copy deleted,
// once the state no longer admits this sidecar.
func (self *DirectoryClient) readableDirectory() (Id, error) {
	auth := self.auth()
	directoryId, ok := auth.Directory()
	if !ok {
		return Id{}, ErrDirectoryNone
	}
	standing, err := auth.SignerStanding(self.sidecarId, auth.Pin())
	if err != nil {
		return Id{}, err
	}
	switch standing {
	case DirectoryStandingUnadmitted, DirectoryStandingRevoked, DirectoryStandingExpired:
		return Id{}, self.loseRead(directoryId, fmt.Errorf("this sidecar is %s", standing))
	}
	return directoryId, nil
}

// Deletes the copy and the reader's state: this sidecar no longer reads the directory (§5.9). The caller holds
// syncLock.
func (self *DirectoryClient) loseRead(directoryId Id, cause error) error {
	if err := self.dropCopy(); err != nil {
		return err
	}
	self.log.Infof("[directory]%s: the read is lost, its copy deleted", recordChainIdText(directoryId))
	return fmt.Errorf("%w: %w", ErrDirectoryReadLost, cause)
}

// Deletes the copy, and what this client holds of it with it. The caller holds syncLock.
func (self *DirectoryClient) dropCopy() error {
	if err := self.store.Reset(); err != nil {
		return err
	}
	self.reader = self.newReader()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fold = nil
	self.readId = Id{}
	clear(self.repoWrittenVersions)
	return nil
}

// The directory's entries this copy verified, in read order (RecordReader.Entries), for RECORD-M6-14's fold.
func (self *DirectoryClient) Entries() []*RecordReadEntry {
	directoryId, ok := self.DirectoryId()
	if !ok {
		return nil
	}
	self.syncLock.Lock()
	reader := self.reader
	self.syncLock.Unlock()
	return reader.Entries(directoryId)
}

// The directory's streams this copy holds, each with its ref (RecordReader.Streams): what a search hit's copy is named
// under (record_query by hit, RecordQueryArgs.Copy).
func (self *DirectoryClient) Streams() []*RecordReadStream {
	directoryId, ok := self.DirectoryId()
	if !ok {
		return nil
	}
	self.syncLock.Lock()
	reader := self.reader
	self.syncLock.Unlock()
	streams, _ := reader.Streams(directoryId)
	return streams
}

// The cards ref's files this copy holds, in path order: the notices at M6.
func (self *DirectoryClient) Cards() []*DirectoryCardFile {
	return self.store.Cards()
}

// Writes a file of the cards ref by path CAS: ErrDirectoryReadOnly on a read_only client.
func (self *DirectoryClient) PutCard(ctx context.Context, write *DirectoryCardWrite) (uint64, error) {
	if self.readOnly {
		return 0, ErrDirectoryReadOnly
	}
	directoryId, ok := self.DirectoryId()
	if !ok {
		return 0, ErrDirectoryNone
	}
	return self.boundCards().PutCard(ctx, directoryId, write)
}

// Removes a file of the cards ref by path CAS: ErrDirectoryReadOnly on a read_only client.
func (self *DirectoryClient) RemoveCard(ctx context.Context, write *DirectoryCardWrite) error {
	if self.readOnly {
		return ErrDirectoryReadOnly
	}
	directoryId, ok := self.DirectoryId()
	if !ok {
		return ErrDirectoryNone
	}
	return self.boundCards().RemoveCard(ctx, directoryId, write)
}

// Leases a notice prefix or a notice's path, never the cards ref (D-MCP-31); each hint wakes the loop to sync.
func (self *DirectoryClient) Lease(prefix string) (func(), error) {
	if !DirectoryLeasePathAllowed(prefix) {
		return nil, fmt.Errorf("%w: %q", ErrDirectoryLeaseRefused, prefix)
	}
	directoryId, ok := self.DirectoryId()
	if !ok {
		return nil, ErrDirectoryNone
	}
	return self.boundCards().Lease(directoryId, prefix, func(repoId Id) { self.ViewSync() })
}

// Asks for a sync for a view or a search, which the loop coalesces over ViewCoalesce. Nothing of the view reaches evs
// (I-19).
func (self *DirectoryClient) ViewSync() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.viewPending = true
	}()
	self.signal()
}

// Whether each ask syncs first, for a host that runs no loop: an app's, which keeps the directory only as fresh as what
// the person last asked of it.
func (self *DirectoryClient) setSyncOnAsk(on bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.syncOnAsk = on
}

// Whether what a person asks is synced for first, since no loop syncs this client.
func (self *DirectoryClient) syncsOnAsk() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.syncOnAsk
}

// Syncs and runs the parts' upkeep before a person's ask where no loop does, once a ViewCoalesce for a list and at once
// for an act (fresh). A sync that fails leaves the ask the copy as it stands.
func (self *DirectoryClient) syncForAsk(ctx context.Context, fresh bool) {
	nowMillis := self.clock.Now().UnixMilli()
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.syncOnAsk || (!fresh && self.lastSyncMillis != 0 && nowMillis < self.lastSyncMillis+self.settings.ViewCoalesce.Milliseconds()) {
			return false
		}
		self.lastSyncMillis = nowMillis
		self.viewPending = false
		return true
	}()
	if !due {
		return
	}
	err := func() (err error) {
		// the person sees the copy as it stands, whatever a member wrote since
		defer self.endPanickedSync(&err)
		if err := self.Sync(ctx); err != nil {
			return err
		}
		self.runSyncHooks(ctx)
		return nil
	}()
	if err != nil {
		self.log.Infof("[directory]the sync before an ask: %s", err)
	}
}

// Deferred around a sync and what follows it: a panic in it, over what members wrote in the directory, is a sync that
// stopped, with errDirectorySyncPanicked in err.
func (self *DirectoryClient) endPanickedSync(err *error) {
	if panicked := recover(); panicked != nil {
		self.log.Warningf("[directory]a sync panicked: %v\n%s", panicked, debug.Stack())
		*err = errDirectorySyncPanicked
	}
}

// One alarm through the record's sink.
func (self *DirectoryClient) raise(reason SidecarRecordAlarm, logId Id, sidecarId *Id) {
	if self.alarm != nil {
		self.alarm(&RecordAlarm{Reason: reason, LogId: logId, SidecarId: sidecarId})
	}
}

// Wakes the loop without waiting.
func (self *DirectoryClient) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// The interval to the next scheduled sync: SessionSyncInterval while a harness session is served, else
// IdleSyncInterval.
func (self *DirectoryClient) interval() time.Duration {
	if self.sessionActive != nil && self.sessionActive() {
		return self.settings.SessionSyncInterval
	}
	return self.settings.IdleSyncInterval
}

// When the next sync is due, Unix milliseconds: the schedule's, or a view's once ViewCoalesce has passed since the
// last sync.
func (self *DirectoryClient) dueMillis() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lastSyncMillis == 0 {
		return 0
	}
	due := self.lastSyncMillis + self.interval().Milliseconds()
	if self.viewPending {
		due = min(due, self.lastSyncMillis+self.settings.ViewCoalesce.Milliseconds())
	}
	return due
}

// Syncs on §16.11's cadence until ctx ends: see the file's header. A second Run waits for the first to return. No sync
// starts once ctx has ended, a wake the due time's timer gave as ctx ended included, so the schedule keeps its last
// sync and AfterSync hears of none past the end, and an ended ctx asks the clock for nothing.
func (self *DirectoryClient) Run(ctx context.Context) {
	owed := false
	// select takes either of its ready cases at random: a wake taken as ctx ended reads as the end
	for ctx.Err() == nil {
		nowMillis := self.clock.Now().UnixMilli()
		if due := self.dueMillis(); due <= nowMillis {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.lastSyncMillis = nowMillis
				self.viewPending = false
			}()
			err := self.syncAndKeep(ctx, &owed)
			if self.afterSync != nil {
				self.afterSync(err)
			}
			continue
		}
		var changed <-chan struct{}
		if owed {
			if owed, changed = self.upkeepWaits(); !owed {
				changed = nil
				self.ViewSync()
			}
		}
		// for the next sync's due time itself (QD-1425); signal never blocks, so a due already reached may signal here
		stop := ClockAfterFuncAt(self.clock, time.UnixMilli(self.dueMillis()), self.signal)
		select {
		case <-ctx.Done():
		case <-self.wake:
		case <-changed:
		}
		stop()
	}
}

// One sync of the loop and what follows it. A panic in it, over what members wrote in the directory, is a sync that
// stopped: the next one is due as after any other, and the daemon, or the app, and its other networks run on.
// While the upkeep is held (HoldUpkeep) it reads alone, and owed says so.
func (self *DirectoryClient) syncAndKeep(ctx context.Context, owed *bool) (err error) {
	defer self.endPanickedSync(&err)
	if err := self.Sync(ctx); err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[directory]a sync stopped: %s", err)
		}
		return err
	}
	// a wake's sync reads alone: what this device writes comes as its person does
	if *owed, _ = self.upkeepWaits(); *owed {
		return nil
	}
	// what this device's repo rights call for once it has read the directory (RECORD-M6-15)
	if _, err := self.MaintainRepos(ctx); err != nil {
		self.log.Infof("[directory]repo items: %s", err)
	}
	if !self.readOnly && self.writer != nil {
		if err := self.reconcileRuns(); err != nil {
			self.log.Infof("[directory]run items: %s", err)
		}
	}
	// the worker item's upkeep, the requests' repair and receipts and the decisions' resume
	self.runSyncHooks(ctx)
	return nil
}

// The network's team directory: nil in a personal network, before its directory exists, before the record does, and
// while nothing binds the authorization state (plan-RECORD-small-readings #8). DirectoryClient answers the client
// whatever the network, for binding it and running its component.
func (self *Sidecar) Directory() *DirectoryClient {
	client, err := self.DirectoryClient()
	if err != nil {
		return nil
	}
	if _, ok := client.DirectoryId(); !ok {
		return nil
	}
	return client
}

// The network's directory client, built once with the record (Sidecar.Record), whose writer it appends through, and
// §5.9's directory/ under file class search; its evs and authorization state stay unbound until DirectoryClient.Bind.
func (self *Sidecar) DirectoryClient() (*DirectoryClient, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	store, err := self.LocalStore().Directory(directoryComponentName, directoryFileClass)
	if err != nil {
		return nil, err
	}
	viewStore, err := self.LocalStore().Directory("directory-views", directoryFileClass)
	if err != nil {
		return nil, err
	}
	networkId := self.knownNetworkId()
	if networkId == nil {
		return nil, ErrSidecarStoreLocked
	}
	// the spool's redactor, whose PII setting is the harness config's; the client makes its own without one
	var redactor *Redactor
	if spool, err := self.Spool(); err == nil {
		redactor = spool.Redactor()
	}
	var runsConfig any
	if directoryRunsConfigOf != nil {
		runsConfig = directoryRunsConfigOf(self)
	}
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	self.records.forNetworkWithLock(*networkId)
	if self.records.directory != nil {
		return self.records.directory, nil
	}
	client, err := NewDirectoryClient(&DirectoryClientArgs{
		SupportLog:     self.settings.SupportLog,
		SidecarId:      record.writer.sidecarId,
		Store:          store,
		ViewStore:      viewStore,
		Streams:        record.writer.boundStreams,
		RecordAuth:     record.writer.auth,
		Alarm:          record.writer.alarm,
		Clock:          self.settings.ClockOrReal(),
		Settings:       self.settings.Directory,
		HoldUnasked:    !self.settings.Directory.AnnounceUnasked,
		UnshownRepos:   self.unshownRepos,
		RecordSettings: self.settings.Record,
		Log:            self.log,
		Writer:         record.Writer(),
		Redactor:       redactor,
		Runs:           self,
		RunsConfig:     runsConfig,
		NetworkId:      *networkId,
		Sign:           self.Sign,
	})
	if err != nil {
		return nil, err
	}
	self.records.directory = client
	return client, nil
}
