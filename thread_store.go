//go:build !ios_extension && !sidecar_http

// The person's open threads in their vault (DESIGN-COMPUTE §36.5): record kind 61, each change a version naming the
// one it replaces, the newest holding, as kind 58's programs do.
//
//	write     only to the member's own vault stream, by one of their own devices (recordProgramKind's route): never
//	          deposited, never in a team record, never by record_append or an agent's own write; the draft names the
//	          run that filed it, so a tainted run's words read flagged (§7.5's thread_file); a version never spools,
//	          since the next one names it by its entry id
//	read      every verified kind-61 entry of the vault, and the versions this store wrote that the reader does not
//	          show yet; a body that does not read as §36.5's thread is passed over, never shown as one it is not
//	newest    the version no other version of its thread replaces; two devices that change a thread apart from each
//	          other leave two, which thread_join.go makes one of, marked forked until the next version written settles
//	          them
//	file      one thread for one thing (Thread.Key): a filing that meets a counted thread of the same key adds a
//	          version to it, keeping its id; one that meets a dropped thread standing as it was is not filed again
//	          (§36.9's again); otherwise a new thread opens
//
// Safe for concurrent use: writeLock orders this store's versions, so each names the newest it read; listeners run
// outside every lock.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One version of a thread as the vault holds it.
type ThreadVersion struct {
	Thread  *Thread
	EntryId Id
	// the version it replaces, nil for the first
	Replaces *Id
	// the versions beside that one it settles (thread_join.go)
	Joins []Id
	// as the newest: the thread's other versions that none replaces, which the next one written settles
	Beside          []Id
	WriterSidecarId Id
	TimeMillis      int64
	// its store took it long before the time it names, so its writer's clock ran ahead (RecordReadEntry.Skewed)
	Skewed bool
	// the entry's header is tainted: its words show as untrusted text, and reading them taints a run first
	Flagged bool
	// what this and Beside come to, which no entry holds yet where the thread is open (thread_join.go)
	Forked bool
	// written by this store, not yet read back from the vault
	Pending bool
	// Distinct runs reporting an open problem, newest first, from the thread's sealed versions (§42.15).
	ProblemRunIds []Id
}

// The caller, the pending overlay and every subscriber own separate copies.
func (self *ThreadVersion) clone() *ThreadVersion {
	copied := *self
	copied.Thread = self.Thread.Clone()
	copied.ProblemRunIds = slices.Clone(self.ProblemRunIds)
	copied.Joins, copied.Beside = slices.Clone(self.Joins), slices.Clone(self.Beside)
	if self.Replaces != nil {
		id := *self.Replaces
		copied.Replaces = &id
	}
	return &copied
}

// What one filing came to.
type ThreadFiling struct {
	Version *ThreadVersion
	// a thread opened by this filing, not one it met
	Opened bool
	// a dropped thread standing as it was, which is not filed again (§36.9's again): Version is the dropped one
	KeptDropped bool
	// the work of a container's branch that the person's Finish merged, standing as it was there, which is not filed
	// again: Version is the finished one
	KeptFinished bool
	// a thread open before the agent's work began, which its filing met and left as it was: Version is that thread
	KeptOpen bool
}

// How a version is written.
type ThreadPutArgs struct {
	Thread *Thread
	// the newest version it replaces, nil for a thread's first
	Replaces *ThreadVersion
	// observed for the daemon's or the Harness's own filing, approver for the person's act (§36.12, §36.13)
	Source RecordSource
}

// How a thread is filed (§36.10's filed, §36.7's scan).
type ThreadFileArgs struct {
	Thread *Thread
	Source RecordSource
	// the agent filed it with thread_file: its title, why, next step and default win over a finding's
	Agent bool
	// when the agent's run or session began, Unix milliseconds: another's thread that was open before then stands as it
	// is (§36.14); 0 where that is not known
	StartedMillis int64
	// found in an enclave's container, whose refs may not hold the merge a Finish on the person's device published
	// (thread_finish_container.go): what they finished at this very state is not filed again
	Container bool
}

// Where a store's versions are kept: the member's vault (threadRecordLog), or a test's.
type threadVersionLog interface {
	// Every version the log verified, by entry id, each body read as a thread, and an error reading further beside
	// them; the second error is a failure to read at all.
	read(ctx context.Context, settings *ThreadSettings) (map[Id]*ThreadVersion, error, error)
	// Appends one version durably, which replaces replaces and joins: its entry id and the writer's id.
	append(ctx context.Context, thread *Thread, replaces *Id, joins []Id, source RecordSource) (Id, Id, error)
	// Sends what was appended now, not with the log's next push.
	flush(ctx context.Context) error
	// This device, which writes what is appended here.
	writerId() Id
}

// The person's threads over their verified vault record.
type ThreadStore struct {
	log threadVersionLog
	// The owner list and its current grant for a detached read.
	history  func() (*RedactionList, error)
	settings *ThreadSettings
	clock    Clock

	// held across a read and the write it decides, never with stateLock
	writeLock sync.Mutex

	stateLock sync.Mutex
	// the versions this store wrote, by entry id, until the reader shows them
	written      map[Id]*ThreadVersion
	listeners    map[int]func(*ThreadVersion)
	nextListener int
}

// A store over the record. The member's vault is resolved each time it is used.
func NewThreadStore(record *SidecarRecord, settings *ThreadSettings, clock Clock) (*ThreadStore, error) {
	if record == nil || record.writer == nil {
		return nil, ErrThreadVaultUnavailable
	}
	log := &threadRecordLog{record: record}
	// The host's epoch redactor carries its settings and the person's redaction list.
	// A standalone record without a host redactor still uses all the secret and PII rules.
	if spool, ok := record.writer.spool.(interface{ Redactor() *Redactor }); ok {
		log.redactor = spool.Redactor()
		if log.redactor == nil {
			return nil, ErrThreadVaultUnavailable
		}
	} else {
		record.stateLock.Lock()
		defer record.stateLock.Unlock()
		if record.threadRedactor == nil {
			redactor, err := NewRedactor(cryptorand.Reader)
			if err != nil {
				return nil, err
			}
			record.threadRedactor = redactor
		}
		log.redactor = record.threadRedactor
	}
	store := newThreadStoreOn(log, settings, clock)
	store.history = log.historyList
	return store, nil
}

// A store over log.
func newThreadStoreOn(log threadVersionLog, settings *ThreadSettings, clock Clock) *ThreadStore {
	return &ThreadStore{
		log: log, settings: threadSettingsOr(settings), clock: clockOrReal(clock),
		written: map[Id]*ThreadVersion{}, listeners: map[int]func(*ThreadVersion){},
	}
}

// The member's vault as a store's log.
type threadRecordLog struct {
	record   *SidecarRecord
	redactor *Redactor
}

// Redact the words in a private copy before matching a filing or appending a version.
// The pending overlay and local subscribers see the same protected text as a second device.
// Existing markers pass unchanged. Paths and object identifiers keep their operational meaning.
func (self *ThreadStore) redactWords(thread *Thread) {
	log, ok := self.log.(*threadRecordLog)
	if !ok {
		return
	}
	redact := func(field *string, maxCharCount int) {
		if field == &thread.Where.Message && thread.askedFinding() != nil {
			// a finding's rule and place, whose file stands as written among the thread's paths too. The person's yes is
			// matched to the finding by them, so a marker in their place would leave it without effect
			return
		}
		if *field == "" || !threadTextValid(*field, maxCharCount) {
			// Existing bounds still reject a malformed or overlong field.
			return
		}
		text, matches := log.redactor.RedactKind(RecordKindThread, []byte(*field))
		if !bytes.Equal([]byte(*field), text) {
			*field = log.cut(string(text), maxCharCount)
		}
		for range matches {
			log.record.writer.countGap(thread.Source.RunId, RecordCoverageGapRedaction)
		}
	}
	settings := self.settings
	redact(&thread.Title, settings.TitleMaxCharCount)
	redact(&thread.Why, settings.WhyMaxCharCount)
	redact(&thread.Next, settings.NextMaxCharCount)
	redact(&thread.DefaultChoice, settings.DefaultMaxCharCount)
	if thread.Kind == ThreadKindQuestion || thread.What == ThreadWhatStash {
		// a stash's own words, which name nothing: its commit does
		redact(&thread.Where.Message, settings.WhereMaxCharCount)
	}
	if thread.Close != nil {
		redact(&thread.Close.Text, settings.WhyMaxCharCount)
		redact(&thread.Close.Who, settings.WhereMaxCharCount)
	}
}

// text cut as threadTextCut cuts it, what is too long to stand whole read by the vault's redactor first: what File redacts
// afterwards could not tell the beginning of a value. runId is the thread's run, whose coverage counts it.
func (self *ThreadStore) Words(runId *Id, text string, maxCharCount int) string {
	if utf8.RuneCountInString(text) <= maxCharCount {
		return threadTextCut(text, maxCharCount)
	}
	words, count := self.cutWords(text, maxCharCount)
	if log, ok := self.log.(*threadRecordLog); ok {
		for range count {
			log.record.writer.countGap(runId, RecordCoverageGapRedaction)
		}
	}
	return words
}

// Words for a text read again at every pass, which no run's coverage counts. A short one is redacted here too: each pass
// holds it to what File kept, and another text than that is a change it would write every time.
func (self *ThreadStore) cutRead(text string, maxCharCount int) string {
	words, _ := self.cutWords(text, maxCharCount)
	return words
}

// Whether field, a thread's, is what File kept of text.
func (self *ThreadStore) holds(field string, text string, maxCharCount int) bool {
	if field == threadTextCut(text, maxCharCount) {
		return true
	}
	kept, _ := self.cutWords(text, maxCharCount)
	return threadWordsUnkeyed(field) == threadWordsUnkeyed(kept)
}

// text, a thread's words as some device kept them, without the hash in each marker. That hash is under the key of the
// device that wrote it: each has its own until the person's devices share one, and a new one after a rotation, so the
// same words kept by two of them are told apart by nothing else.
func threadWordsUnkeyed(text string) string {
	return threadMarkerHash().ReplaceAllString(text, "${1}${2}")
}

// A marker's hash, whole or as far as threadTextCut left it.
var threadMarkerHash = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(\[REDACTED:[a-z0-9-]+):[0-9a-f]{1,8}(\]|…$)`)
})

// text as File keeps it, redacted and then cut, and the values the redactor met in it.
func (self *ThreadStore) cutWords(text string, maxCharCount int) (string, int) {
	log, ok := self.log.(*threadRecordLog)
	if !ok {
		return threadTextCut(text, maxCharCount), 0
	}
	clean, matches := log.redactor.RedactKind(RecordKindThread, []byte(text))
	return log.cut(string(clean), maxCharCount), len(matches)
}

// line as a tool of an attached session answers it: a value the person has not answered for, which a thread holds as
// written, is its marker, since a result with one token in it is refused whole.
func (self *ThreadStore) toolLine(line string) (string, error) {
	log, ok := self.log.(*threadRecordLog)
	if !ok || log.redactor.activeList() == nil {
		return line, nil
	}
	clean, _, err := log.redactor.projectDetached([]byte(line))
	return string(clean), err
}

// text's first maxCharCount characters as threadTextCut cuts them, text redacted already: before a value that would stand
// there in part.
func (self *threadRecordLog) cut(text string, maxCharCount int) string {
	cut := threadTextCut(text, maxCharCount)
	whole := threadTextCut(text, len(text)+1)
	if cut == whole || cut == "" {
		return cut
	}
	at := len(strings.TrimSuffix(cut, "…"))
	if end := self.redactor.WholeEnd([]byte(whole), at); end < at {
		return whole[:end] + "…"
	}
	return cut
}

// The device this store writes for, zero for a store with no record.
func (self *ThreadStore) threadDevice() Id {
	if log, ok := self.log.(*threadRecordLog); ok {
		return log.record.writer.sidecarId
	}
	return Id{}
}

// The store's settings.
func (self *ThreadStore) Settings() *ThreadSettings {
	return self.settings
}

// Calls arrived as entries reach this device's copy of the person's vault, its own among them.
func (self *threadRecordLog) arrivals(arrived func()) (func(), error) {
	vaultId, err := self.vault()
	if err != nil {
		return nil, err
	}
	return self.record.writer.boundStreams().Subscribe(vaultId, func(Id) { arrived() }), nil
}

// Calls listener with each version this store writes, outside every lock; the returned function removes it.
func (self *ThreadStore) AddListener(listener func(*ThreadVersion)) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := self.nextListener
	self.nextListener += 1
	self.listeners[key] = listener
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.listeners, key)
	}
}

// The person's own vault, which their consented devices and their agents' enclaves write.
func (self *threadRecordLog) vault() (Id, error) {
	writer := self.record.writer
	auth := writer.auth()
	vaultId, ok := recordThreadVault(auth, writer.sidecarId)
	if !ok {
		return Id{}, recordVaultWaiting(auth, writer.sidecarId, ErrThreadVaultUnavailable)
	}
	return vaultId, nil
}

// See threadVersionLog.
func (self *threadRecordLog) writerId() Id {
	return self.record.writer.sidecarId
}

// This device, the writer of its versions.
func (self *ThreadStore) Writer() Id {
	return self.log.writerId()
}

// Calls arrived after each sync of the vault that brought the person's Drop, written by another of their devices, of an
// action that waits on this one (§36.13), until the answer is called. It runs with the log's sync lock held, so arrived
// only takes note of it. A store over no record hears of none.
func (self *ThreadStore) WatchDrops(arrived func()) func() {
	log, ok := self.log.(*threadRecordLog)
	if !ok {
		return func() {}
	}
	writerId := log.writerId()
	var readLock sync.Mutex
	// how far the threads of the vault were looked through
	var readLogId Id
	readCount := 0
	return log.record.WatchSyncs(func(logId Id) {
		if vaultId, err := log.vault(); err != nil || vaultId != logId {
			return
		}
		entries := func() []*RecordReadEntry {
			readLock.Lock()
			defer readLock.Unlock()
			if readLogId != logId {
				readLogId, readCount = logId, 0
			}
			entries, count := log.record.Reader().EntriesOfKinds(logId, readCount, RecordKindThread)
			readCount = count
			return entries
		}()
		if slices.ContainsFunc(entries, func(entry *RecordReadEntry) bool {
			if bytes.Equal(entry.Header.Header.GetWriterSidecarId(), writerId[:]) || entry.State.KeyGone() {
				return false
			}
			body := &protocol.ThreadBody{}
			return entry.Body == nil || proto.Unmarshal(entry.Body, body) == nil && ThreadWhat(body.GetWhat()) == ThreadWhatParkedCall &&
				ThreadState(body.GetState()) == ThreadStateDropped && bytes.Equal(body.GetSource().GetSidecarId(), writerId[:])
		}) {
			arrived()
		}
	})
}

// The key of the time past which a context's reads of the threads no longer wait for the vault, on the machine's clock
// as a context's own deadline is.
type threadSyncDeadline struct{}

// ctx for the reads a run waits on: from RunSyncTimeout on, they go by the threads this device holds, as they do with
// the vault out of reach, so a slow store holds up neither the run's end nor the person's next message (D-PAR-10).
func threadRunContext(ctx context.Context, settings *ThreadSettings) context.Context {
	return context.WithValue(ctx, threadSyncDeadline{}, RealClock{}.Now().Add(settings.RunSyncTimeout))
}

// Every thread's newest version, by thread id. A vault this device cannot reach now reads what it holds, and the
// error says so beside it.
func (self *ThreadStore) List(ctx context.Context) ([]*ThreadVersion, error) {
	newest, syncErr, err := self.newest(ctx)
	if err != nil {
		return nil, err
	}
	versions := []*ThreadVersion{}
	for _, version := range newest {
		if version != nil {
			versions = append(versions, version)
		}
	}
	slices.SortFunc(versions, func(a *ThreadVersion, b *ThreadVersion) int {
		return a.Thread.Id.Cmp(b.Thread.Id)
	})
	return versions, syncErr
}

// The newest version of one thread.
func (self *ThreadStore) Get(ctx context.Context, id Id) (*ThreadVersion, error) {
	newest, _, err := self.newest(ctx)
	if err != nil {
		return nil, err
	}
	version := newest[id]
	if version == nil {
		return nil, ErrThreadNotFound
	}
	return version, nil
}

// Sends one version to the vault and answers it as the vault then holds it. An effect outside the record waits for this
// (RECORD.md section 9's write-ahead acts), since what this device wrote is pending until the record's next push.
func (self *ThreadStore) land(ctx context.Context, id Id, revision Id) (*ThreadVersion, error) {
	flushErr := self.log.flush(ctx)
	newest, syncErr, err := self.newest(ctx)
	if err != nil {
		return nil, err
	}
	held := newest[id]
	if held == nil || held.EntryId != revision {
		return nil, ErrThreadReviewChanged
	}
	if held.Pending || syncErr != nil {
		// only this version is judged: the flush may have failed for another log alone
		return nil, errors.Join(ErrThreadVaultUnavailable, flushErr, syncErr)
	}
	return held, nil
}

// Every thread's newest version, the reader's sync error apart from a failure to read at all.
// A nil value reserves the identity of a withheld version until a verified safe replacement arrives.
func (self *ThreadStore) newest(ctx context.Context) (map[Id]*ThreadVersion, error, error) {
	versions, syncErr, err := self.versions(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	newest := threadNewestVersions(versions)
	if err := self.projectThreads(newest); err != nil {
		return nil, nil, err
	}
	return newest, syncErr, nil
}

// Verified versions plus this store's pending writes. A report requires the run's entire
// history, including closed versions and superseded filings.
func (self *ThreadStore) versions(ctx context.Context, reportRun *Id) (map[Id]*ThreadVersion, error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var versions map[Id]*ThreadVersion
	var syncErr, err error
	if log, ok := self.log.(*threadRecordLog); ok && reportRun != nil {
		versions, syncErr, err = log.readForReport(ctx, self.settings, reportRun)
	} else {
		versions, syncErr, err = self.log.read(ctx, self.settings)
	}
	if err != nil {
		return nil, nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for entryId, version := range self.written {
			if _, read := versions[entryId]; read {
				// the reader has it: the overlay keeps it no longer
				delete(self.written, entryId)
				continue
			}
			versions[entryId] = version.clone()
		}
	}()
	return versions, syncErr, nil
}

// The version of each thread that no other version of it replaces, or what several come to (thread_join.go).
func threadNewestVersions(versions map[Id]*ThreadVersion) map[Id]*ThreadVersion {
	replaced := map[Id]bool{}
	for _, version := range versions {
		for _, parent := range version.parents() {
			if predecessor := versions[parent]; predecessor != nil && predecessor.Thread.Id == version.Thread.Id {
				replaced[parent] = true
			}
		}
	}
	unreplaced := map[Id][]*ThreadVersion{}
	for entryId, version := range versions {
		if !replaced[entryId] {
			unreplaced[version.Thread.Id] = append(unreplaced[version.Thread.Id], version)
		}
	}
	newest := map[Id]*ThreadVersion{}
	for threadId, ends := range unreplaced {
		newest[threadId] = threadJoined(versions, ends)
	}
	// Keep the authenticated history on the device instead of storing a second list in the body.
	for _, held := range newest {
		if held.Thread.Kind != ThreadKindProblem {
			continue
		}
		held.ProblemRunIds = nil
		seenEntries := map[Id]bool{}
		seenRuns := map[Id]bool{}
		for next := append([]Id{held.EntryId}, held.Beside...); 0 < len(next); {
			version := versions[next[0]]
			next = next[1:]
			if version == nil || version.Thread.Id != held.Thread.Id || seenEntries[version.EntryId] {
				continue
			}
			seenEntries[version.EntryId] = true
			if run := version.Thread.Source.RunId; run != nil && !seenRuns[*run] {
				seenRuns[*run] = true
				held.ProblemRunIds = append(held.ProblemRunIds, *run)
			}
			next = append(next, version.parents()...)
		}
	}
	return newest
}

// Appends one version of a thread to the person's vault, durable in the writer's journal when this returns.
func (self *ThreadStore) Put(ctx context.Context, args *ThreadPutArgs) (*ThreadVersion, error) {
	var notify func()
	defer func() {
		if notify != nil {
			notify()
		}
	}()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	if args != nil && args.Thread != nil && args.Thread.Id != (Id{}) {
		// A caller cannot turn a redactor id into a different thread by
		// omitting the predecessor or supplying its own copy.
		newest, _, err := self.newest(ctx)
		if err != nil {
			return nil, err
		}
		if held, present := newest[args.Thread.Id]; present && (held == nil || held.Thread.What == ThreadWhatRedacted) {
			return nil, ErrThreadInvalid
		}
	}
	return self.putWithLock(ctx, &notify, args)
}

// Put with writeLock held.
func (self *ThreadStore) putWithLock(ctx context.Context, notify *func(), args *ThreadPutArgs) (*ThreadVersion, error) {
	// Only a durable list change can open or close a redactor question.
	if args != nil && (args.Thread != nil && args.Thread.What == ThreadWhatRedacted ||
		args.Replaces != nil && (args.Replaces.Thread == nil || args.Replaces.Thread.What == ThreadWhatRedacted)) {
		return nil, ErrThreadInvalid
	}
	return self.appendWithLock(ctx, notify, args)
}

// Append after checking the origin of a change. The caller holds writeLock.
func (self *ThreadStore) appendWithLock(ctx context.Context, notify *func(), args *ThreadPutArgs) (*ThreadVersion, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if args == nil || args.Thread == nil {
		return nil, fmt.Errorf("%w: no thread", ErrThreadInvalid)
	}
	thread := args.Thread.Clone()
	if thread.State != ThreadStateOpen {
		// a later decision or the evidence settled what a drop still waited for
		thread.DropMillis = 0
	}
	if err := thread.validate(self.settings); err != nil {
		return nil, err
	}
	if err := self.prepareThread(thread); err != nil {
		return nil, err
	}
	var replaces *Id
	var joins []Id
	if args.Replaces != nil {
		if (args.Replaces.Thread.What == ThreadWhatEditorDraft) != (thread.What == ThreadWhatEditorDraft) {
			return nil, fmt.Errorf("%w: a draft id belongs only to that draft", ErrThreadInvalid)
		}
		if args.Replaces.Thread.Id != thread.Id {
			return nil, fmt.Errorf("%w: a version replacing another thread's", ErrThreadInvalid)
		}
		entryId := args.Replaces.EntryId
		replaces, joins = &entryId, slices.Clone(args.Replaces.Beside)
	}
	source := args.Source
	if source == RecordSourceUnknown {
		source = RecordSourceObserved
	}
	var problemRuns []Id
	if thread.Kind == ThreadKindProblem {
		if thread.Close != nil && source != RecordSourceApprover {
			return nil, ErrThreadInvalid
		}
		problemRuns = []Id{*thread.Source.RunId}
		if args.Replaces != nil {
			for _, run := range args.Replaces.ProblemRunIds {
				if run != *thread.Source.RunId {
					problemRuns = append(problemRuns, run)
				}
			}
		}
		thread.Where.Count = uint32(len(problemRuns))
	}
	entryId, writerId, err := self.log.append(ctx, thread, replaces, joins, source)
	if err != nil {
		return nil, err
	}
	version := &ThreadVersion{
		Thread: thread, EntryId: entryId, Replaces: replaces, Joins: joins, WriterSidecarId: writerId,
		TimeMillis: self.clock.Now().UnixMilli(), Pending: true, ProblemRunIds: problemRuns,
	}
	if recordLog, ok := self.log.(*threadRecordLog); ok && thread.Source.RunId != nil {
		version.Flagged = recordLog.record.writer.runs.RunTainted(*thread.Source.RunId)
	}
	listeners := func() []func(*ThreadVersion) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.written[version.EntryId] = version
		return slices.Collect(maps.Values(self.listeners))
	}()
	*notify = func() {
		for _, listener := range listeners {
			fresh := version.clone()
			if self.projectThread(fresh.Thread) == nil {
				listener(fresh)
			}
		}
	}
	fresh := version.clone()
	if err := self.projectThread(fresh.Thread); err != nil {
		return nil, err
	}
	return fresh, nil
}

// Files a thread (§36.10's filed, §36.7's scan), one thread for one thing: see the file header. A filing with no id
// takes a new one where it opens a thread.
func (self *ThreadStore) File(ctx context.Context, args *ThreadFileArgs) (*ThreadFiling, error) {
	if args == nil || args.Thread == nil {
		return nil, fmt.Errorf("%w: no thread", ErrThreadInvalid)
	}
	if args.Thread.What == ThreadWhatRedacted {
		return nil, ErrThreadInvalid
	}
	if args.Agent && args.Thread.What == ThreadWhatWorkspace {
		return nil, fmt.Errorf("%w: only an observed workspace can identify a preserved branch", ErrThreadInvalid)
	}
	if args.Thread.What == ThreadWhatEditorDraft && (args.Agent || !args.Thread.isEditorDraft()) {
		return nil, fmt.Errorf("%w: a draft must name the person's own sealed document", ErrThreadInvalid)
	}
	var notify func()
	defer func() {
		if notify != nil {
			notify()
		}
	}()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	filing := args.Thread.Clone()
	var reportRun *Id
	if filing.Kind == ThreadKindProblem && len(filing.Where.Fingerprint) != 0 {
		reportRun = filing.Source.RunId
		if reportRun == nil || !args.Agent || args.Source != RecordSourceObserved {
			return nil, ErrThreadInvalid
		}
	}
	versions, syncErr, err := self.versions(ctx, reportRun)
	if err != nil {
		return nil, err
	}
	if err := self.prepareThread(filing); err != nil {
		return nil, err
	}
	if reportRun != nil {
		if syncErr != nil {
			return nil, syncErr
		}
		replay, err := self.problemReplayWithLock(versions, filing)
		if err != nil {
			return nil, err
		}
		if replay != nil {
			if err := self.projectThread(replay.Version.Thread); err != nil {
				return nil, err
			}
			return replay, nil
		}
	}
	newest := threadNewestVersions(versions)
	if err := self.projectThreads(newest); err != nil {
		return nil, err
	}
	now := self.clock.Now().UnixMilli()
	if existing, present := newest[filing.Id]; present && (existing == nil || existing.Thread.What == ThreadWhatRedacted) {
		return nil, ErrThreadInvalid
	}
	if existing := newest[filing.Id]; existing != nil &&
		(existing.Thread.What == ThreadWhatEditorDraft) != (filing.What == ThreadWhatEditorDraft) {
		return nil, fmt.Errorf("%w: a draft id belongs only to that draft", ErrThreadInvalid)
	}
	key, device := filing.Key(), self.threadDevice()
	var counted, dropped, finished *ThreadVersion
	for _, version := range newest {
		if version == nil || version.Thread.Key() != key || threadElsewhere(version, device) {
			continue
		}
		switch {
		case version.Thread.State.Counted():
			if counted == nil || counted.Thread.OpenedMillis < version.Thread.OpenedMillis {
				counted = version
			}
		case version.Thread.State == ThreadStateDropped:
			if dropped == nil || dropped.TimeMillis < version.TimeMillis {
				dropped = version
			}
		case version.Thread.mergedByPerson() && version.Thread.sameStateAs(filing):
			finished = version
		}
	}
	if counted != nil {
		if args.Agent && threadStandsBefore(counted.Thread, filing, args.StartedMillis) {
			return &ThreadFiling{Version: counted, KeptOpen: true}, nil
		}
		merged, changed := threadMergeFiling(counted.Thread, filing, args.Agent, now, self.settings)
		if filing.Kind == ThreadKindProblem && filing.Source.RunId != nil && (reportRun != nil || merged.Source.RunId == nil || *merged.Source.RunId != *filing.Source.RunId) {
			merged.Source = filing.Source
			merged.ActivityMillis, merged.SeenMillis = now, now
			changed = true
		}
		if !changed && !counted.Forked {
			return &ThreadFiling{Version: counted}, nil
		}
		version, err := self.putWithLock(ctx, &notify, &ThreadPutArgs{Thread: merged, Replaces: counted, Source: args.Source})
		if err != nil {
			return nil, err
		}
		return &ThreadFiling{Version: version}, nil
	}
	if dropped != nil && dropped.Thread.sameStateAs(filing) && !threadNewPull(dropped.Thread, filing) && (filing.Kind != ThreadKindProblem || filing.Source.RunId != nil && slices.Contains(dropped.ProblemRunIds, *filing.Source.RunId)) {
		return &ThreadFiling{Version: dropped, KeptDropped: true}, nil
	}
	if finished != nil && args.Container {
		return &ThreadFiling{Version: finished, KeptFinished: true}, nil
	}
	if filing.Id == (Id{}) {
		filing.Id = NewId()
	}
	if filing.State == 0 {
		filing.State = ThreadStateOpen
	}
	if filing.WaitsOn == 0 {
		filing.WaitsOn = ThreadWaitsOnPerson
	}
	if filing.OpenedMillis == 0 {
		filing.OpenedMillis = now
	}
	// a scan knows when the work it found last moved, which a clock behind the commit's can't put in the future
	if filing.ActivityMillis <= 0 || now < filing.ActivityMillis {
		filing.ActivityMillis = now
	}
	filing.SeenMillis = now
	if args.Agent {
		filing.Found = false
	}
	if threadLocalWork(filing) && filing.Source.SidecarId == nil && device != (Id{}) {
		// the folder stays this device's, whichever device writes the thread's next version
		filing.Source.SidecarId = &device
	}
	version, err := self.putWithLock(ctx, &notify, &ThreadPutArgs{Thread: filing, Source: args.Source})
	if err != nil {
		return nil, err
	}
	return &ThreadFiling{Version: version, Opened: true}, nil
}

// Whether the person's own Finish published this work's merge, which the enclave that holds the branch may not read
// (thread_finish_container.go).
func (self *Thread) mergedByPerson() bool {
	return self.Kind == ThreadKindWork && self.State == ThreadStateFinished && self.Close != nil &&
		self.Close.By == ThreadCloserPerson && self.Close.Evidence == ThreadEvidenceReachable
}

// Whether held was open before the work began whose agent files filing, and is not that agent's or its session's own. No
// agent acts on such a thread unasked (§36.14). One the person has a run finish or go on with is asked for, and a problem
// is every run's to report.
func threadStandsBefore(held *Thread, filing *Thread, startedMillis int64) bool {
	if startedMillis <= held.OpenedMillis || held.State == ThreadStateFinishing || filing.Kind == ThreadKindProblem {
		return false
	}
	same := func(a *Id, b *Id) bool { return a != nil && b != nil && *a == *b }
	mine, its := &filing.Source, &held.Source
	return !same(mine.RunId, its.RunId) && !same(mine.AgentId, its.AgentId) &&
		(mine.Session == "" || mine.Session != its.Session || mine.Harness != its.Harness)
}

// Whether filing names a pull request that dropped, a thread of the same branch, did not: the person dropped the branch
// alone, or another request of it, and hears of this one though the branch has not moved.
func threadNewPull(dropped *Thread, filing *Thread) bool {
	return filing.What == ThreadWhatPullRequest &&
		(dropped.What != ThreadWhatPullRequest || threadPullNumber(dropped.Where.PullRequest) != threadPullNumber(filing.Where.PullRequest))
}

// What a filing adds to the counted thread it meets, and whether that is a change worth a version: the agent's words
// over a finding's; a finding's state (its tip, count, paths and what it is) over an earlier one's, with the title and
// next step the scan gives it where no agent wrote them, though what a Finish that stopped says stands until the work
// moves (§36.14); a found mark cleared once the agent files it; seen refreshed once a day. A pull request and its branch
// being one thread, a finding of the branch alone leaves the pull request and whom it waits on as the host last said.
func threadMergeFiling(held *Thread, filing *Thread, agent bool, nowMillis int64, settings *ThreadSettings) (*Thread, bool) {
	merged := held.Clone()
	changed := false
	set := func(into *string, value string) {
		if value != "" && *into != value {
			*into = value
			changed = true
		}
	}
	if agent {
		set(&merged.Title, filing.Title)
		set(&merged.Why, filing.Why)
		set(&merged.Next, filing.Next)
		set(&merged.DefaultChoice, filing.DefaultChoice)
		if merged.Found {
			merged.Found = false
			changed = true
		}
	}
	where := &filing.Where
	pull := !agent && filing.What == ThreadWhatPullRequest && filing.Kind == merged.Kind
	branchOfPull := !agent && !pull && merged.What == ThreadWhatPullRequest && filing.Kind == merged.Kind && filing.Kind == ThreadKindWork
	if !agent {
		// an agent files its thread with a why; a scan gives none
		own := merged.Kind == ThreadKindWork && merged.Why == "" && !branchOfPull && merged.State != ThreadStateFinishing
		if merged.Title == "" || own {
			set(&merged.Title, filing.Title)
		}
		if merged.Next == "" || own && !(merged.finishStopped() && merged.sameStateAs(filing)) {
			set(&merged.Next, filing.Next)
		}
	}
	whatChanged := false
	if !agent && filing.What != 0 && filing.What != merged.What && filing.Kind == merged.Kind && !branchOfPull {
		merged.What = filing.What
		whatChanged = true
		changed = true
	}
	if pull && threadPullNumber(where.PullRequest) != threadPullNumber(merged.Where.PullRequest) {
		merged.Where.PullRequest = where.PullRequest
		changed = true
	}
	if !agent && merged.State == ThreadStateGoneUnmerged && !branchOfPull {
		// the branch stands again, or its pull request is open again
		merged.State, merged.Close = ThreadStateOpen, nil
		changed = true
	}
	if where.Oid != nil && (merged.Where.Oid == nil || *merged.Where.Oid != *where.Oid) {
		oid := *where.Oid
		merged.Where.Oid = &oid
		changed = true
	}
	if len(where.Fingerprint) != 0 && !bytes.Equal(merged.Where.Fingerprint, where.Fingerprint) {
		merged.Where.Fingerprint = bytes.Clone(where.Fingerprint)
		changed = true
	}
	if approvalIds := threadApprovalIds(merged.Where.ApprovalIds, where.ApprovalIds); !agent && !slices.Equal(approvalIds, merged.Where.ApprovalIds) {
		merged.Where.ApprovalIds = approvalIds
		changed = true
	}
	if where.Count != 0 && where.Count != merged.Where.Count {
		merged.Where.Count = where.Count
		changed = true
	}
	if len(where.Paths) != 0 && !slices.Equal(where.Paths, merged.Where.Paths) {
		merged.Where.Paths = slices.Clone(where.Paths)
		changed = true
	}
	if where.AtRisk != merged.Where.AtRisk && !agent {
		merged.Where.AtRisk = where.AtRisk
		changed = true
	}
	if filing.Unverified != merged.Unverified && !agent {
		merged.Unverified = filing.Unverified
		changed = true
	}
	if !agent && filing.WaitsOn != 0 && filing.WaitsOn != merged.WaitsOn && !branchOfPull {
		merged.WaitsOn = filing.WaitsOn
		changed = true
	}
	if changed {
		at := nowMillis
		if !agent && 0 < filing.ActivityMillis && (!whatChanged || pull) {
			// the work's own last move, a new commit's time, not when the scan came by
			at = min(filing.ActivityMillis, nowMillis)
		}
		merged.ActivityMillis = max(merged.ActivityMillis, at)
	}
	// Refreshing the remote refs is an observation, not activity by the person.
	if !agent && where.RefsReadMillis != merged.Where.RefsReadMillis {
		merged.Where.RefsReadMillis = where.RefsReadMillis
		changed = true
	}
	if changed || time.Duration(nowMillis-merged.SeenMillis)*time.Millisecond >= settings.SeenRefresh {
		merged.SeenMillis = nowMillis
		return merged, true
	}
	return merged, false
}

// Writes a change to one thread's newest version: change edits a copy, and a change that leaves it as it was writes
// nothing.
func (self *ThreadStore) Change(ctx context.Context, id Id, source RecordSource, change func(thread *Thread) error) (*ThreadVersion, error) {
	return self.changeReviewed(ctx, id, nil, source, change)
}

// Pin a person's decision to the complete, unsplit version they actually saw (settle). Observations from the scanner
// may still be filed while offline. A destructive action always needs a fresh read, including its sync result.
func (self *ThreadStore) changeReviewed(ctx context.Context, id Id, revision *Id, source RecordSource, change func(thread *Thread) error) (*ThreadVersion, error) {
	var notify func()
	defer func() {
		if notify != nil {
			notify()
		}
	}()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	newest, syncErr, err := self.newest(ctx)
	if err != nil {
		return nil, err
	}
	if revision != nil && syncErr != nil {
		return nil, syncErr
	}
	held := newest[id]
	if held == nil {
		return nil, ErrThreadNotFound
	}
	if revision != nil && (held.Forked && held.Thread.State.Counted() || held.EntryId != *revision || held.Thread.What == ThreadWhatRedacted) {
		return nil, ErrThreadReviewChanged
	}
	changed := held.Thread.Clone()
	if err := change(changed); err != nil {
		return nil, err
	}
	changed.Id = held.Thread.Id
	if proto.Equal(threadBodyOf(changed, nil), threadBodyOf(held.Thread, nil)) {
		return held, nil
	}
	return self.putWithLock(ctx, &notify, &ThreadPutArgs{Thread: changed, Replaces: held, Source: source})
}

// Closes a thread on its evidence, or by the person's act, as state (finished or dropped); a thread already closed is
// left as it is.
func (self *ThreadStore) Close(ctx context.Context, id Id, state ThreadState, close *ThreadClose, source RecordSource) (*ThreadVersion, error) {
	if (state != ThreadStateFinished && state != ThreadStateDropped) || close == nil {
		return nil, fmt.Errorf("%w: a close is finished or dropped, with who, when and the evidence", ErrThreadInvalid)
	}
	return self.Change(ctx, id, source, func(thread *Thread) error {
		if !thread.State.Counted() {
			return nil
		}
		copied := *close
		thread.State, thread.Close = state, &copied
		thread.ActivityMillis = max(thread.ActivityMillis, close.AtMillis)
		return nil
	})
}

// Whether err says the vault could not take or give threads now, rather than that a thread broke a rule.
func ThreadVaultUnavailable(err error) bool {
	return errors.Is(err, ErrThreadVaultUnavailable) || errors.Is(err, errRecordUnrouted)
}

// Every verified kind-61 entry of the vault whose body reads as a thread.
func (self *threadRecordLog) read(ctx context.Context, settings *ThreadSettings) (map[Id]*ThreadVersion, error, error) {
	return self.readForReport(ctx, settings, nil)
}

// Erased or invalid entries still belong to their original run. Never reconstruct a report
// quota from a partial history, and never retain an extra copy past vault erasure.
func (self *threadRecordLog) readForReport(ctx context.Context, settings *ThreadSettings, reportRun *Id) (map[Id]*ThreadVersion, error, error) {
	vaultId, err := self.vault()
	if err != nil {
		return nil, nil, err
	}
	reader := self.record.Reader()
	syncCtx, cancel := ctx, context.CancelFunc(func() {})
	if deadline, ok := ctx.Value(threadSyncDeadline{}).(time.Time); ok && reportRun == nil {
		syncCtx, cancel = context.WithDeadline(ctx, deadline)
	}
	syncErr := reader.Sync(syncCtx, vaultId)
	cancel()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if reportRun != nil && slices.ContainsFunc(reader.shownEntriesOfKinds(vaultId, RecordKindThread), func(entry *RecordReadEntry) bool {
		// a report of the run whose writer's right was not judged counts, and nothing says for how much
		return entry.Right != RecordEntryRightJudged && bytes.Equal(entry.Header.Header.GetRunId(), reportRun[:])
	}) {
		return nil, nil, ErrThreadVaultUnavailable
	}
	entries, _ := reader.EntriesOfKinds(vaultId, 0, RecordKindThread)
	versions := map[Id]*ThreadVersion{}
	for _, entry := range entries {
		required := reportRun != nil && (entry.Header == nil || bytes.Equal(entry.Header.Header.GetRunId(), reportRun[:]))
		// a version a redaction rewrote stands, with its markers (record_redacted.go)
		if entry.Header == nil || entry.Body == nil || entry.BodyInvalid || entry.State.KeyGone() && entry.State != RecordEntryRedacted {
			if required {
				return nil, nil, ErrThreadVaultUnavailable
			}
			continue
		}
		body := &protocol.ThreadBody{}
		if proto.Unmarshal(entry.Body, body) != nil {
			if required {
				return nil, nil, ErrThreadVaultUnavailable
			}
			continue
		}
		thread, replaces, err := threadFromBody(body, settings)
		if err != nil {
			if required {
				return nil, nil, ErrThreadVaultUnavailable
			}
			continue
		}
		writerId, err := IdFromBytes(entry.Header.Header.GetWriterSidecarId())
		if err != nil {
			if required {
				return nil, nil, ErrThreadVaultUnavailable
			}
			continue
		}
		if reportRun != nil && thread.Kind == ThreadKindProblem && (required || *thread.Source.RunId == *reportRun) &&
			(!required || *thread.Source.RunId != *reportRun || len(thread.Where.Fingerprint) == 0) {
			return nil, nil, ErrThreadVaultUnavailable
		}
		versions[entry.EntryId] = &ThreadVersion{
			Thread: thread, EntryId: entry.EntryId, Replaces: replaces, Joins: threadJoinsOf(body), WriterSidecarId: writerId,
			TimeMillis: entry.Header.Header.GetTimeMillis(), Skewed: entry.Skewed, Flagged: entry.Flagged,
		}
	}
	return versions, syncErr, nil
}

// Appends one version to the member's own vault stream, journaled directly: never spooled, since the next version
// names it by its entry id. The run that filed it binds the entry, so its taint reads as the header's.
func (self *threadRecordLog) append(ctx context.Context, thread *Thread, replaces *Id, joins []Id, source RecordSource) (Id, Id, error) {
	vaultId, err := self.vault()
	if err != nil {
		return Id{}, Id{}, err
	}
	draft := &RecordDraft{
		Kind:   RecordKindThread,
		Source: source,
		Body:   threadBodyOf(thread, replaces, joins...),
		LogId:  &vaultId,
	}
	if thread.Source.RunId != nil {
		// the run that filed it binds the entry, so its taint reads as the header's (thread_file's untrusted text)
		runId := *thread.Source.RunId
		draft.RunId = &runId
	} else {
		draft.NoSession = true
	}
	refs, err := self.record.writer.Append(draft)
	if err != nil {
		return Id{}, Id{}, err
	}
	if len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != vaultId {
		return Id{}, Id{}, ErrThreadVaultUnavailable
	}
	return refs[0].EntryId, self.record.writer.sidecarId, nil
}

// See threadVersionLog. The record's own push goes on beside it.
func (self *threadRecordLog) flush(ctx context.Context) error {
	return self.record.Flush(ctx)
}
