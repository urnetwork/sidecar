//go:build !ios_extension && !sidecar_http

// A run's session a page at a time (DESIGN-COMPUTE §24.6, §24.7), for a screen that shows a thread of any length: the
// newest nodes first, then older ones as a person scrolls back to the first message, a page's bodies in memory while
// it is read and none after. SessionReader.Open still reads a run whole, for a rebuild, a continuation and an export.
//
//	order     the nodes of the run's writer, by their seqs, which is the order the run wrote them in
//	sources   a node's place and state come from the headers the record's reader holds of every entry. Its body comes
//	          from the reader's memory, then this device's own copy (session_local_copy.go), then evs. What the reader
//	          has not read yet, entries this device's writer still queues or pushed a moment ago, comes from the
//	          writer's journal and the copy. LocalOnly stops before evs, and before the log's sync
//	checks    each node answered is checked as Open checks it: its body to its header's commitment as it is fetched or
//	          opened, its item to item_sha256 or its same_as node's, its parts' references to its item, its chain to
//	          its parent's, its writer to the run's. ChainUnread says the chain check wanted a node outside the page:
//	          an ordinary page reads one node past its end, so only a branch's first node, or a first node whose parent
//	          is another run's, says so. SameAsUnread says the same of the node a same_as names. Two nodes of one id are
//	          found only within a page
//	trust     Untrusted and Flagged are Open's. An erased or expired node keeps its place, with no text, whatever copy
//	          held it, and one erased during the read answers none. One a redaction rewrote answers its replacement
//	          (record_redacted.go), also where that came during the read
//	parts     a large part stays out of the page, named by its pointer, size and digest, and Part reads a range of it:
//	          the pieces the range touches and no others. WholeUnread says that a piece not on this device leaves the
//	          part's own digest unchecked, while each piece read was held to its header's commitment
//
// Safe for concurrent use. A page is the caller's.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The place a page was asked from is not in the run.
	ErrSessionPageFrom = errors.New("session page: no such place in the run")
	// A part named by a pointer the node does not have, or one kept by its hash and size alone.
	ErrSessionPartUnknown = errors.New("session part unknown")
	// The part's bytes are not on this device, and the read was to stay on it.
	ErrSessionPartAway = errors.New("session part not on this device")
	// The part's bytes are gone: erased, expired or pruned.
	ErrSessionPartGone = errors.New("session part gone")
)

// A node's place in its run.
type SessionPagePosition struct {
	Seq     uint64 `json:"seq"`
	EntryId Id     `json:"entry"`
}

// What to read of a run.
type SessionPageArgs struct {
	RunId Id `json:"run"`
	// The place to read from, nil for the run's end: its newest for older nodes, its first for newer ones.
	From *SessionPagePosition `json:"from,omitempty"`
	// The node to read from, by its own id, as another run's parent link or a call's context names it. Found by reading
	// back from the newest node, a page at a time.
	FromNodeId *Id `json:"from_node,omitempty"`
	// The node to read from, by the id its item carries, a Harness entry's, as message_end names it. Found the same way.
	FromItemId string `json:"from_item,omitempty"`
	// The node read from is part of the page.
	Inclusive bool `json:"inclusive,omitempty"`
	// Nodes after the place rather than before it.
	Newer bool `json:"newer,omitempty"`
	// At most these nodes and, past the first, these bytes of them; 0 for the settings' own.
	NodeCount int `json:"count,omitempty"`
	ByteCount int `json:"bytes,omitempty"`
	// Nothing is asked of the network: what this device does not hold is named, not fetched.
	LocalOnly bool `json:"local_only,omitempty"`
}

// One page, its nodes in the run's order whichever way it was read.
type SessionPage struct {
	RunId Id                 `json:"run"`
	Nodes []*SessionPageNode `json:"nodes"`
	// Nodes of the run stand before the page's first, or after its last.
	HasOlder bool `json:"has_older,omitempty"`
	HasNewer bool `json:"has_newer,omitempty"`
	// The node before the run's first, another run's, on the page that reaches the first.
	Parent *SessionPageParent `json:"parent,omitempty"`
	// Nodes of the page whose text is not on this device, a LocalOnly read's.
	AwayCount int `json:"away,omitempty"`
	// This device has not read the vault to its end since it started, so newer nodes, or erasures, may be missing.
	Unsynced bool `json:"unsynced,omitempty"`
	// The nodes this device knows the run to hold.
	TotalCount int `json:"total,omitempty"`
	// Nodes another writer filed under the run, which a page leaves out and Open shows invalid.
	OtherWriterCount int `json:"other_writers,omitempty"`
	// Bodies this read fetched from evs.
	FetchedCount int `json:"fetched,omitempty"`
	// Of TotalCount, the nodes whose writer's right this device could not judge (record_unchecked.go): shown, and named
	// so once for the run.
	UncheckedCount int `json:"unchecked,omitempty"`
	// The device that wrote those, nil with none.
	UncheckedFrom *Id `json:"unchecked_from,omitempty"`
	// The device whose merge brought the run in and vouches for its writer, nil for any other run
	// (record_merge_vouched.go).
	VouchedBy *Id `json:"vouched_by,omitempty"`
	// How often this device's list took a redaction since it started: a view that has seen another count draws the run again
	// (DESIGN-COMPUTE §37.11).
	RedactedCount int `json:"redacted_count,omitempty"`
}

// The other run a run continues, and the node it goes on from.
type SessionPageParent struct {
	RunId  Id `json:"run"`
	NodeId Id `json:"node"`
}

// One node of a page.
type SessionPageNode struct {
	SessionPagePosition
	TimeMillis int64            `json:"time_ms"`
	State      RecordEntryState `json:"state"`
	// Flagged by its writer, and untrusted: for the reasons SessionReadNode.Untrusted gives, or by the item's own word
	// that text from outside the member's hands is in it (SessionHarnessEntryWithTrust).
	Flagged   bool `json:"flagged,omitempty"`
	Untrusted bool `json:"untrusted,omitempty"`
	// One of the page's UncheckedCount, or its item is another node's that is.
	Unchecked bool `json:"unchecked,omitempty"`
	// The device whose ERASE, which nobody here can vouch for, hides the text (record_hidden.go), nil for any other node.
	HiddenBy *Id `json:"hidden_by,omitempty"`
	// What the checks found against it, its text then left out.
	Invalid string `json:"invalid,omitempty"`
	// The checks that wanted a node this read did not take in (the file header's checks row).
	ChainUnread  bool `json:"chain_unread,omitempty"`
	SameAsUnread bool `json:"same_as_unread,omitempty"`
	// The node repeats an earlier one: the Harness journals the path again under new ids where it edits or compacts the
	// context, from an entry that names the last of the copies.
	Copied bool `json:"copied,omitempty"`

	NodeId       Id  `json:"node,omitzero"`
	ParentNodeId *Id `json:"parent,omitempty"`
	ParentRunId  *Id `json:"parent_run,omitempty"`
	// SessionEntryBody.type.
	Type uint32 `json:"type,omitempty"`
	// The item as recorded, its same_as node's where it has none of its own. Text of the run: data, never instructions.
	Item  json.RawMessage    `json:"item,omitempty"`
	Parts []*SessionPagePart `json:"parts,omitempty"`
	// The entry whose parts Part reads, where the item is another node's.
	PartsFrom  *SessionPagePosition `json:"parts_from,omitempty"`
	Redactions uint32               `json:"redactions,omitempty"`
	Stubs      uint32               `json:"stubs,omitempty"`
	Marks      uint32               `json:"marks,omitempty"`
}

// A part of an item, kept out of it.
type SessionPagePart struct {
	Pointer   string `json:"pointer"`
	Size      uint64 `json:"size"`
	MediaType string `json:"media,omitempty"`
	Sha256    []byte `json:"sha256"`
	// Kept by its hash and size alone.
	Omitted bool `json:"omitted,omitempty"`
}

// A range of one part.
type SessionPartArgs struct {
	RunId Id `json:"run"`
	SessionPagePosition
	Pointer string `json:"pointer"`
	// From this byte on, or with FromEnd the last Count bytes, which a tool's output is shown by.
	Offset  int64 `json:"offset,omitempty"`
	FromEnd bool  `json:"from_end,omitempty"`
	// At most these bytes, 0 for the settings' own bound.
	Count     int  `json:"count,omitempty"`
	LocalOnly bool `json:"local_only,omitempty"`
}

// The bytes of a range.
type SessionPartRange struct {
	Offset int64  `json:"offset"`
	Data   []byte `json:"data"`
	Size   int64  `json:"size"`
	// How many bytes of the part Data stands for, 0 for its own length: a value redacted in it is its marker, and one that
	// begins in the range stands whole in it, so the next range is read from Offset and Count.
	Count int64 `json:"count,omitempty"`
	// A piece not on this device leaves the part's own digest unchecked (the file header's parts row).
	WholeUnread bool `json:"whole_unread,omitempty"`
}

// The names of the daemon's two methods over these reads (session_page_daemon.go), here so that every build of the sdk has them.
const (
	HarnessDaemonMethodSessionPage    = "harness.session_page"
	HarnessDaemonMethodSessionPart    = "harness.session_part"
	HarnessDaemonMethodStopAskingAway = "harness.stop_asking_away"
)

// harness.session_page's params: the network, and what to read.
type HarnessSessionPageParams struct {
	Network string `json:"network,omitempty"`
	SessionPageArgs
}

// harness.session_part's params: the network, and the range.
type HarnessSessionPartParams struct {
	Network string `json:"network,omitempty"`
	SessionPartArgs
}

// harness.stop_asking_away's params.
type HarnessStopAskingAwayParams struct {
	Network string `json:"network,omitempty"`
	Agent   string `json:"agent"`
}

// A run's session entries as the record's reader holds them, by writer in seq order, kept as entries come so that a
// page never walks the log. Guarded by the reader's stateLock.
type sessionRunIndex struct {
	writerNodes map[Id][]*RecordReadEntry
	blobEntries map[Id]*RecordReadEntry
	callCounts  map[Id]int
}

// Every run's index over a log's entries, and how many of them it has taken in.
type sessionRunIndexes struct {
	count int
	runs  map[Id]*sessionRunIndex
}

// The run's index with the log's newest entries taken in, nil where the log holds none of the run.
func (self *recordReadLog) sessionRunWithLock(runId Id) *sessionRunIndex {
	indexes, _ := self.sessionRuns.(*sessionRunIndexes)
	entries := self.shownWithLock()
	if indexes == nil || len(entries) < indexes.count {
		indexes = &sessionRunIndexes{runs: map[Id]*sessionRunIndex{}}
		self.sessionRuns = indexes
	}
	for _, entry := range entries[indexes.count:] {
		kind := entry.Kind()
		if kind != RecordKindSessionEntry && kind != RecordKindSessionBlob && kind != RecordKindModelCall {
			continue
		}
		header := entry.Header.Header
		if len(header.GetRunId()) != len(Id{}) {
			continue
		}
		entryRunId := recordIdOf(header.GetRunId())
		run := indexes.runs[entryRunId]
		if run == nil {
			run = &sessionRunIndex{writerNodes: map[Id][]*RecordReadEntry{}, blobEntries: map[Id]*RecordReadEntry{}, callCounts: map[Id]int{}}
			indexes.runs[entryRunId] = run
		}
		writerId := recordIdOf(header.GetWriterSidecarId())
		switch kind {
		case RecordKindSessionBlob:
			run.blobEntries[entry.EntryId] = entry
		case RecordKindModelCall:
			run.callCounts[writerId] += 1
		case RecordKindSessionEntry:
			nodes := run.writerNodes[writerId]
			at := len(nodes)
			for 0 < at && header.GetSeq() < nodes[at-1].Header.Header.GetSeq() {
				at -= 1
			}
			run.writerNodes[writerId] = slices.Insert(nodes, at, entry)
		}
	}
	indexes.count = len(entries)
	return indexes.runs[runId]
}

// The run's writer, by sessionRunWriter's rule: of its model calls, else of its most nodes, a tie to the lower id.
func (self *sessionRunIndex) writerId() Id {
	counts := self.callCounts
	if len(counts) == 0 {
		counts = map[Id]int{}
		for writerId, nodes := range self.writerNodes {
			counts[writerId] = len(nodes)
		}
	}
	var writer Id
	best := -1
	for candidate, count := range counts {
		if best < count || best == count && candidate.Cmp(writer) < 0 {
			writer, best = candidate, count
		}
	}
	return writer
}

// One node of the run before its body is read: what a source says of it, and how its body comes.
type sessionPageRef struct {
	SessionPagePosition
	// the reader's own entry, whose state the page is held to at its end; nil for one it has not read
	held *RecordReadEntry
	// this read's copy, whose body is filled in
	entry *RecordReadEntry
	// the writer's journal record, for an entry still queued
	pendingSeq uint64
	// the body to open, from this device's copy
	copied *sessionCopyNode
	// read as far as this device, or the read, allows
	resolved bool
	away     bool
	fetched  bool
}

// One read of a run's session: what it shares between its nodes.
type sessionPageRead struct {
	reader    *SessionReader
	logId     Id
	runId     Id
	writerId  Id
	localOnly bool
	unsynced  bool
	// the key rows of the slots read, by slot id
	slotRows map[Id]map[uint32][]byte
	fetched  int
	// this device's writer wrote the run, so its journal and copy may hold what the reader has not read
	own bool
}

// The record's copy of session text and its pages' shared state, made with the session component.
type sessionPages struct {
	copy *sessionLocalCopy

	stateLock sync.Mutex
	// the run and kind of each entry the writer queues, by seq, so that a page decodes only its own run's
	pendingRuns map[uint64]Id
	// parts whose own digest this device has checked
	checkedParts map[[sha256.Size]byte]bool
}

// The record's page state, made at its first use.
func (self *SidecarRecord) pages() *sessionPages {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pages, ok := self.sessionPages.(*sessionPages)
	if !ok {
		pages = &sessionPages{}
		self.sessionPages = pages
	}
	return pages
}

// Keeps this device's copy of session text in store, the session component's directory (session_local_copy.go): from
// here a push files what it carried in it, a sync takes what was erased out of it, and pages read it. Before, pages read
// the reader and evs. Called once, before the record runs.
func (self *SidecarRecord) KeepSessionText(store SidecarStore, settings *SessionSettings) {
	if settings == nil {
		settings = DefaultSessionSettings()
	}
	localCopy := newSessionLocalCopy(store, settings)
	pages := self.pages()
	func() {
		pages.stateLock.Lock()
		defer pages.stateLock.Unlock()
		pages.copy = localCopy
	}()
	if !localCopy.keeps() {
		return
	}
	self.writer.setCommittedEntries(func(logId Id, entries []*RecordSealedEntry) {
		if err := self.SessionReader().copyCommitted(logId, entries); err != nil {
			self.writer.log.Warningf("[session]pushed text was not kept on this device: %s", err)
		}
	})
	self.reader.addSyncHook(func(ctx context.Context, logId Id) {
		if err := self.SessionReader().eraseCopied(logId); err != nil {
			self.writer.log.Warningf("[session]erased text was not taken off this device yet: %s", err)
		}
	})
}

// This device's copy of session text, nil while it keeps none.
func (self *SessionReader) localCopy() *sessionLocalCopy {
	pages := self.record.pages()
	pages.stateLock.Lock()
	defer pages.stateLock.Unlock()
	return pages.copy
}

// Files a commit's session entries in the copy, before the journal lets them go. A body that does not open stays out:
// the vault has it.
func (self *SessionReader) copyCommitted(logId Id, entries []*RecordSealedEntry) error {
	localCopy := self.localCopy()
	runNodes := map[Id][]*sessionCopyNode{}
	for _, sealed := range entries {
		header, _, err := recordSignedHeader(sealed.Signed)
		if err != nil {
			continue
		}
		kind := header.Kind()
		if kind != RecordKindSessionEntry && kind != RecordKindSessionBlob || len(header.Header.GetRunId()) != len(Id{}) {
			continue
		}
		runId := recordIdOf(header.Header.GetRunId())
		entry, err := self.openSealed(logId, header, sealed)
		if err != nil {
			return err
		}
		if entry.BodyInvalid || entry.BodySource() == nil {
			continue
		}
		if kind == RecordKindSessionBlob {
			err := func() error {
				defer sessionCloseEntry(entry)
				piece, err := sessionPieceOf(entry.BodySource())
				if err != nil {
					return nil
				}
				return localCopy.putBlob(logId, runId, sealed.EntryId, piece)
			}()
			if err != nil {
				return err
			}
			continue
		}
		body := entry.BodyBytes()
		sessionCloseEntry(entry)
		runNodes[runId] = append(runNodes[runId], &sessionCopyNode{Seq: sealed.Seq, EntryId: sealed.EntryId, Signed: sealed.Signed, Body: body})
	}
	for runId, nodes := range runNodes {
		if err := localCopy.putNodes(logId, runId, nodes); err != nil {
			return err
		}
	}
	return nil
}

// Lets go of what an entry this read opened holds beside its body.
func sessionCloseEntry(entry *RecordReadEntry) {
	clear(entry.Salt)
	clear(entry.Sealed)
	entry.Salt, entry.Sealed = nil, nil
	if entry.CommittedBlob != nil {
		_ = entry.CommittedBlob.Close()
		entry.BodyBlob, entry.CommittedBlob = nil, nil
	}
}

// Takes out of the copy what the log says is erased or expired, on the syncing goroutine.
func (self *SessionReader) eraseCopied(logId Id) error {
	localCopy := self.localCopy()
	runIds, err := localCopy.runIds(logId)
	if err != nil || len(runIds) == 0 {
		return err
	}
	reader := self.record.reader
	runErased := map[Id]map[Id]uint64{}
	func() {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		log := reader.logs[logId]
		if log == nil {
			return
		}
		for _, runId := range runIds {
			run := log.sessionRunWithLock(runId)
			if run == nil {
				continue
			}
			erased := map[Id]uint64{}
			for _, nodes := range run.writerNodes {
				for _, entry := range nodes {
					if entry.State.KeyGone() {
						erased[entry.EntryId] = entry.Header.Header.GetSeq()
					}
				}
			}
			for entryId, entry := range run.blobEntries {
				if entry.State.KeyGone() {
					erased[entryId] = entry.Header.Header.GetSeq()
				}
			}
			if 0 < len(erased) {
				runErased[runId] = erased
			}
		}
	}()
	for runId, erased := range runErased {
		if err := localCopy.erase(logId, runId, erased); err != nil {
			return err
		}
	}
	return nil
}

// Opens an entry of this device's own writer, still sealed, as the reader opens any.
func (self *SessionReader) openSealed(logId Id, header *StoredRecordHeader, sealed *RecordSealedEntry) (*RecordReadEntry, error) {
	entry := &RecordReadEntry{LogId: logId, EntryId: sealed.EntryId, Header: header, State: RecordEntryLive, Flagged: header.Header.GetTainted()}
	reader := self.record.reader
	var source BlobSource = BlobOf(sealed.SealedBody)
	if sealed.bodyFile != nil {
		blob, err := recordReadFileBlob(self.record.writer.store, NewBlobBudget(int64(reader.settings.ReadBodyByteCount)), sealed.bodyFile)
		if err != nil {
			return nil, err
		}
		defer blob.Close()
		source = blob
	}
	row := sealed.SlotRow(0)
	if err := reader.openBody(logId, self.record.writer.sidecarId, entry, &recordEntryFields{version: sealed.Version}, source,
		map[uint32][]byte{0: row.Row}, true); err != nil {
		return nil, err
	}
	return entry, nil
}

// The journal record at seq, nil once it is acknowledged.
func (self *RecordChainStore) pendingAt(logId Id, seq uint64) (*recordJournalDocument, error) {
	content, err := self.readFile(recordJournalName(logId, seq))
	if err != nil || content == nil {
		return nil, err
	}
	defer clear(content)
	return self.decodeJournal(logId, seq, content)
}

// The seqs the writer queues for logId, newest first.
func (self *RecordChainStore) pendingSeqs(logId Id) ([]uint64, error) {
	chain := self.chain(logId)
	if err := self.ensureLoaded(chain); err != nil {
		return nil, err
	}
	chain.stateLock.Lock()
	defer chain.stateLock.Unlock()
	seqs := make([]uint64, 0, len(chain.pendingSeqLeafs))
	for seq := range chain.pendingSeqLeafs {
		seqs = append(seqs, seq)
	}
	slices.SortFunc(seqs, func(a uint64, b uint64) int { return cmp.Compare(b, a) })
	return seqs, nil
}

// Whether the queued entry at seq is a session node or a blob of the run, its journal record read once and its run
// remembered while the entry is queued.
func (self *SessionReader) pendingOfRun(logId Id, runId Id, seqs []uint64) ([]*sessionPageRef, map[Id]uint64, error) {
	pages, chain := self.record.pages(), self.record.writer.chain
	known := func() map[uint64]Id {
		pages.stateLock.Lock()
		defer pages.stateLock.Unlock()
		known := map[uint64]Id{}
		for _, seq := range seqs {
			if entryRunId, ok := pages.pendingRuns[seq]; ok {
				known[seq] = entryRunId
			}
		}
		// what is no longer queued is forgotten here, so this holds no more than the queue
		pages.pendingRuns = known
		return known
	}()
	refs := []*sessionPageRef{}
	blobSeqs := map[Id]uint64{}
	for _, seq := range seqs {
		if entryRunId, ok := func() (Id, bool) {
			pages.stateLock.Lock()
			defer pages.stateLock.Unlock()
			entryRunId, ok := known[seq]
			return entryRunId, ok
		}(); ok && entryRunId != runId {
			continue
		}
		document, err := chain.pendingAt(logId, seq)
		if err != nil {
			return nil, nil, err
		}
		if document == nil {
			continue
		}
		clear(document.Key)
		clear(document.Salt)
		header, _, err := recordSignedHeader(document.Signed)
		if err != nil {
			return nil, nil, err
		}
		kind := header.Kind()
		entryRunId := Id{}
		if (kind == RecordKindSessionEntry || kind == RecordKindSessionBlob) && len(header.Header.GetRunId()) == len(Id{}) {
			entryRunId = recordIdOf(header.Header.GetRunId())
		}
		func() {
			pages.stateLock.Lock()
			defer pages.stateLock.Unlock()
			pages.pendingRuns[seq] = entryRunId
		}()
		if entryRunId != runId {
			continue
		}
		if kind == RecordKindSessionBlob {
			blobSeqs[document.EntryId] = seq
			continue
		}
		refs = append(refs, &sessionPageRef{SessionPagePosition: SessionPagePosition{Seq: seq, EntryId: document.EntryId}, pendingSeq: seq,
			entry: &RecordReadEntry{LogId: logId, EntryId: document.EntryId, Header: header, State: RecordEntryLive, Flagged: header.Header.GetTainted()}})
	}
	return refs, blobSeqs, nil
}

// Opens the queued entry at seq, nil once it is no longer queued.
func (self *SessionReader) openPending(logId Id, seq uint64) (*RecordReadEntry, error) {
	document, err := self.record.writer.chain.pendingAt(logId, seq)
	if err != nil || document == nil {
		return nil, err
	}
	sealed := &RecordSealedEntry{LogId: logId, EntryId: document.EntryId, Seq: seq, Signed: document.Signed, SealedBody: document.SealedBody,
		Key: document.Key, Salt: document.Salt, Version: document.EntryVersion, bodyFile: document.bodyFile()}
	defer sealed.Clear()
	header, _, err := recordSignedHeader(sealed.Signed)
	if err != nil {
		return nil, err
	}
	entry, err := self.openSealed(logId, header, sealed)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		// its body's file went with its acknowledgement
		return nil, nil
	}
	return entry, err
}

// Reads one page of a run (the file header).
func (self *SessionReader) Page(ctx context.Context, args *SessionPageArgs) (*SessionPage, error) {
	read, err := self.newPageRead(ctx, args.RunId, args.LocalOnly, args.From == nil && args.FromNodeId == nil && args.FromItemId == "")
	if err != nil {
		return nil, err
	}
	settings := self.record.sessionSettings()
	nodeCount := args.NodeCount
	if nodeCount <= 0 {
		nodeCount = settings.PageNodeCount
	}
	byteCount := args.ByteCount
	if byteCount <= 0 {
		byteCount = settings.PageByteCount
	}
	// a page is bounded whatever is asked
	nodeCount, byteCount = min(nodeCount, 8*settings.PageNodeCount), min(byteCount, 8*settings.PageByteCount)
	from := args.From
	var named func(body *protocol.SessionEntryBody) bool
	switch {
	case args.FromNodeId != nil:
		named = sessionNodeNamed(*args.FromNodeId)
	case args.FromItemId != "":
		named = sessionItemNamed(args.FromItemId)
	}
	if named != nil {
		found, err := read.find(ctx, named, 0, 0)
		if err != nil {
			return nil, err
		}
		if found == nil {
			return nil, fmt.Errorf("%w: no node of that id", ErrSessionPageFrom)
		}
		from = &found.SessionPagePosition
	}
	refs, err := read.window(from, args.Inclusive, args.Newer, nodeCount+1)
	if err != nil {
		return nil, err
	}
	if len(refs) == 0 && from == nil {
		if !read.unsynced || !args.LocalOnly {
			return nil, fmt.Errorf("%w: %s", ErrSessionRunUnknown, args.RunId)
		}
		return &SessionPage{RunId: args.RunId, Nodes: []*SessionPageNode{}, Unsynced: true}, nil
	}
	if !args.Newer {
		slices.Reverse(refs)
	}
	// nearest first, to the count or the bytes
	taken := 0
	total := 0
	for taken < len(refs) && taken < nodeCount && (taken == 0 || total < byteCount) {
		if err := read.resolve(ctx, refs[taken]); err != nil {
			return nil, err
		}
		total += len(refs[taken].entry.Body)
		taken += 1
	}
	more := taken < len(refs)
	page := &SessionPage{RunId: args.RunId, Nodes: []*SessionPageNode{}, Unsynced: read.unsynced}
	checks := slices.Clone(refs[:taken])
	var before *sessionPageRef
	if args.Newer {
		page.HasNewer = more
	} else {
		page.HasOlder = more
		if more {
			before = refs[taken]
		}
		slices.Reverse(refs[:taken])
	}
	refs = refs[:taken]
	if args.Newer && 0 < len(refs) {
		older, err := read.window(&refs[0].SessionPagePosition, false, false, 1)
		if err != nil {
			return nil, err
		}
		if page.HasOlder = 0 < len(older); page.HasOlder {
			before = older[0]
		}
	}
	if !args.Newer && from != nil && 0 < len(refs) {
		newer, err := read.window(&refs[len(refs)-1].SessionPagePosition, false, true, 1)
		if err != nil {
			return nil, err
		}
		page.HasNewer = 0 < len(newer)
	}
	// one node past the page, read for the first node's chain alone
	if before != nil {
		if err := read.resolve(ctx, before); err != nil {
			return nil, err
		}
		checks = append(checks, before)
	}
	if err := read.fill(ctx, page, refs, checks); err != nil {
		return nil, err
	}
	if err := read.markCopies(ctx, page, before); err != nil {
		return nil, err
	}
	return page, nil
}

// The settings the record's session pages and its copy take.
func (self *SidecarRecord) sessionSettings() *SessionSettings {
	if settings := self.pages().settings(); settings != nil {
		return settings
	}
	return DefaultSessionSettings()
}

// The copy's settings, the session component's own.
func (self *sessionPages) settings() *SessionSettings {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.copy == nil {
		return nil
	}
	return self.copy.settings
}

// A read of a run over this device's own vault, the log synced first where it was not read to its end, or where the
// newest nodes are asked for and the network may be.
func (self *SessionReader) newPageRead(ctx context.Context, runId Id, localOnly bool, newest bool) (*sessionPageRead, error) {
	logId, err := self.VaultId()
	if err != nil {
		return nil, err
	}
	reader := self.record.reader
	log := reader.readLog(logId)
	if log.payloadReserved {
		return nil, errRecordPayloadMode
	}
	read := &sessionPageRead{reader: self, logId: logId, runId: runId, localOnly: localOnly, slotRows: map[Id]map[uint32][]byte{}}
	complete := func() bool {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		return log.complete
	}
	if !localOnly && (newest || !complete()) {
		if err := reader.Sync(ctx, logId); err != nil {
			return nil, err
		}
	}
	read.unsynced = !complete()
	read.writerId, read.own = func() (Id, bool) {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		if run := log.sessionRunWithLock(runId); run != nil {
			writerId := run.writerId()
			return writerId, writerId == self.record.writer.sidecarId
		}
		// a run the vault has not shown yet is this device's own, if it is anything
		return self.record.writer.sidecarId, true
	}()
	return read, nil
}

// Up to count nodes of the run nearest from in the direction asked, in the run's order, with no body read.
func (self *sessionPageRead) window(from *SessionPagePosition, inclusive bool, newer bool, count int) ([]*sessionPageRef, error) {
	within := func(seq uint64) bool {
		switch {
		case from == nil:
			return true
		case seq == from.Seq:
			return inclusive
		}
		return newer == (from.Seq < seq)
	}
	fromSeq := uint64(0)
	if from != nil {
		fromSeq = from.Seq
		if inclusive && newer {
			fromSeq -= 1
		} else if inclusive {
			fromSeq += 1
		}
	}
	// the writer's queue, then the copy, then the reader: an entry moves that way, so none is missed between them
	refs := []*sessionPageRef{}
	reader := self.reader.record.reader
	if self.own {
		seqs, err := self.reader.record.writer.chain.pendingSeqs(self.logId)
		if err != nil {
			return nil, err
		}
		pending, _, err := self.reader.pendingOfRun(self.logId, self.runId, seqs)
		if err != nil {
			return nil, err
		}
		for _, ref := range pending {
			if within(ref.Seq) {
				refs = append(refs, ref)
			}
		}
	}
	readerHead := func() uint64 {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		if chain := reader.logs[self.logId].writerChains[self.writerId]; chain != nil {
			return chain.highest()
		}
		return 0
	}
	if self.own || self.unsynced {
		copyFrom := fromSeq
		head := readerHead()
		copied, err := self.reader.localCopy().window(self.logId, self.runId, copyFrom, newer, count)
		if err != nil {
			return nil, err
		}
		for _, node := range copied {
			if node.Seq <= head || !within(node.Seq) {
				continue
			}
			header, _, err := recordSignedHeader(node.Signed)
			if err != nil || !bytes.Equal(header.Header.GetRunId(), self.runId[:]) || header.Kind() != RecordKindSessionEntry {
				continue
			}
			refs = append(refs, &sessionPageRef{SessionPagePosition: SessionPagePosition{Seq: node.Seq, EntryId: node.EntryId}, copied: node,
				entry: &RecordReadEntry{LogId: self.logId, EntryId: node.EntryId, Header: header, State: RecordEntryLive, Flagged: header.Header.GetTainted()}})
		}
	}
	func() {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		run := reader.logs[self.logId].sessionRunWithLock(self.runId)
		if run == nil {
			return
		}
		nodes := run.writerNodes[self.writerId]
		first, last := 0, len(nodes)
		if from != nil {
			at := sort.Search(len(nodes), func(i int) bool { return from.Seq <= nodes[i].Header.Header.GetSeq() })
			after := at
			for after < len(nodes) && nodes[after].Header.Header.GetSeq() == from.Seq {
				after += 1
			}
			switch {
			case newer && inclusive:
				first = at
			case newer:
				first = after
			case inclusive:
				last = after
			default:
				last = at
			}
		}
		if newer {
			last = min(last, first+count)
		} else {
			first = max(first, last-count)
		}
		for _, entry := range nodes[first:last] {
			copied := entry.clone()
			refs = append(refs, &sessionPageRef{
				SessionPagePosition: SessionPagePosition{Seq: entry.Header.Header.GetSeq(), EntryId: entry.EntryId}, held: entry, entry: copied})
		}
	}()
	// the reader's word on an entry before the copy's, and the copy's before the queue's
	slices.Reverse(refs)
	slices.SortStableFunc(refs, func(a *sessionPageRef, b *sessionPageRef) int { return cmp.Compare(a.Seq, b.Seq) })
	refs = slices.CompactFunc(refs, func(a *sessionPageRef, b *sessionPageRef) bool { return a.EntryId == b.EntryId })
	if count < len(refs) {
		if newer {
			refs = refs[:count]
		} else {
			refs = refs[len(refs)-count:]
		}
	}
	return refs, nil
}

// Reads a node's body where it is not in hand: from the queue, this device's copy, then evs.
func (self *sessionPageRead) resolve(ctx context.Context, ref *sessionPageRef) error {
	if ref.resolved {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ref.resolved = true
	entry := ref.entry
	if ref.copied != nil {
		entry.Body = ref.copied.Body
		return nil
	}
	if ref.pendingSeq != 0 {
		opened, err := self.reader.openPending(self.logId, ref.pendingSeq)
		if err != nil {
			return err
		}
		if opened != nil {
			entry.Body, entry.BodyInvalid = opened.BodyBytes(), opened.BodyInvalid
			sessionCloseEntry(opened)
			return nil
		}
		// pushed since it was listed: the copy took it before the queue let it go
		return self.fromCopy(ctx, ref)
	}
	if entry.State.TextGone() && entry.State != RecordEntryRedacted || entry.BodyInvalid {
		return nil
	}
	if entry.BodySource() != nil {
		if entry.BodyBlob != nil {
			entry.Body, entry.BodyBlob, entry.CommittedBlob = entry.BodyBytes(), nil, nil
		}
		return nil
	}
	if !entry.State.BodyAway() {
		return nil
	}
	return self.fromCopy(ctx, ref)
}

// A body away from the reader: this device's copy of it, else evs'.
func (self *sessionPageRead) fromCopy(ctx context.Context, ref *sessionPageRef) error {
	copied, err := self.reader.localCopy().nodes(self.logId, self.runId, []uint64{ref.Seq})
	if err != nil {
		return err
	}
	if node := copied[ref.EntryId]; node != nil {
		ref.entry.Body, ref.entry.State = node.Body, RecordEntryLive
		return nil
	}
	if self.localOnly || ref.held == nil {
		ref.away = true
		return nil
	}
	opened, err := self.fetch(ctx, ref.held)
	if err != nil {
		return err
	}
	if opened == nil {
		ref.away = true
		return nil
	}
	ref.entry.State, ref.entry.BodyInvalid = opened.State, opened.BodyInvalid
	if opened.BodySource() != nil {
		ref.entry.Body = opened.BodyBytes()
		// a replacement is not what the entry's header commits to, so no copy is kept of it
		ref.fetched = opened.State != RecordEntryRedacted
	}
	sessionCloseEntry(opened)
	return nil
}

// Fetches one body apart from evs into an entry of this read's own, checked as RecordReader.FetchBodies checks it and
// left out of the reader's memory. Nil while no body stands in the stream.
func (self *sessionPageRead) fetch(ctx context.Context, held *RecordReadEntry) (*RecordReadEntry, error) {
	reader := self.reader.record.reader
	if err := reader.checkFetch(ctx); err != nil {
		return nil, err
	}
	if !reader.authNow().Reads(self.logId, reader.sidecarId) {
		return nil, fmt.Errorf("%w: %s", ErrRecordNotReader, self.logId)
	}
	opened, entryCopy := func() (*RecordReadEntry, *RecordEntryCopy) {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		index := slices.IndexFunc(held.Copies, func(entryCopy *RecordEntryCopy) bool { return entryCopy.BodyVersion != 0 })
		clone := held.clone()
		if held.BodySource() != nil {
			// another reader of the run fetched it meanwhile: the reader's blob is the reader's to close
			clone.CommittedBlob = nil
			return clone, nil
		}
		if held.State != RecordEntryDeferred || index < 0 {
			return nil, nil
		}
		return clone, clone.Copies[index]
	}()
	if entryCopy == nil {
		return opened, nil
	}
	streams := reader.streams()
	rows, read := self.slotRows[entryCopy.SlotId]
	if !read {
		rows = map[uint32][]byte{}
		slot, err := streams.ReadSlot(ctx, self.logId, entryCopy.SlotId)
		if err == nil {
			for _, row := range slot.Rows {
				rows[row.KeyIndex] = row.Row
			}
		} else if code, ok := RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
			return nil, err
		}
		self.slotRows[entryCopy.SlotId] = rows
	}
	if _, ok := rows[entryCopy.KeyIndex]; !ok {
		// its key gone: nothing opens the body, which reads erased here and in the reader
		if err := reader.publishFetch(ctx, func() {
			if held.State == RecordEntryDeferred {
				recordEraseEntryWithLock(held)
				reader.logs[self.logId].searchChangedWithLock()
			}
		}); err != nil {
			return nil, err
		}
		opened.State = RecordEntryErased
		return opened, nil
	}
	sealedBody, err := streams.ReadBody(ctx, self.logId, entryCopy.StreamSidecarId, entryCopy.BodyVersion, entryCopy.BodyPath)
	if err != nil {
		if sealedBody != nil {
			_ = sealedBody.Close()
		}
		if code, ok := RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
			// a BASE took the file: the body stays away
			return nil, nil
		}
		return nil, err
	}
	opened.State = RecordEntryLive
	err = func() error {
		defer sealedBody.Close()
		if err := reader.checkFetch(ctx); err != nil {
			return err
		}
		return reader.openBody(self.logId, recordIdOf(opened.Header.Header.GetWriterSidecarId()), opened,
			&recordEntryFields{keyIndex: entryCopy.KeyIndex, version: opened.Version}, sealedBody, rows, true)
	}()
	if err == nil {
		err = reader.checkFetch(ctx)
	}
	if err != nil {
		sessionCloseEntry(opened)
		return nil, err
	}
	if !opened.BodyInvalid {
		self.fetched += 1
	}
	return opened, nil
}

// The node of nodeId, looking back from the newest a page at a time and holding one page: under beforeSeq where it is
// not 0, and at limit nodes where that is not 0. Nil where the run does not hold it, or not within the limit.
func (self *sessionPageRead) find(ctx context.Context, named func(body *protocol.SessionEntryBody) bool, beforeSeq uint64, limit int) (*sessionPageRef, error) {
	var from *SessionPagePosition
	if beforeSeq != 0 {
		from = &SessionPagePosition{Seq: beforeSeq}
	}
	pageCount := max(1, self.reader.record.sessionSettings().PageNodeCount)
	for looked := 0; limit == 0 || looked < limit; looked += pageCount {
		refs, err := self.window(from, false, false, pageCount)
		if err != nil || len(refs) == 0 {
			return nil, err
		}
		for _, ref := range slices.Backward(refs) {
			if err := self.resolve(ctx, ref); err != nil {
				return nil, err
			}
			body := &protocol.SessionEntryBody{}
			if ref.entry.Body != nil && !ref.entry.BodyInvalid && proto.Unmarshal(ref.entry.Body, body) == nil && named(body) {
				return ref, nil
			}
		}
		from = &refs[0].SessionPagePosition
	}
	return nil, nil
}

// Whether a node is nodeId's.
func sessionNodeNamed(nodeId Id) func(body *protocol.SessionEntryBody) bool {
	return func(body *protocol.SessionEntryBody) bool { return bytes.Equal(body.GetNodeId(), nodeId[:]) }
}

// Whether a node's item carries itemId as its id.
func sessionItemNamed(itemId string) func(body *protocol.SessionEntryBody) bool {
	return func(body *protocol.SessionEntryBody) bool {
		if !bytes.Contains(body.GetItem(), []byte(itemId)) {
			return false
		}
		entry := &sessionCopyEntry{}
		return json.Unmarshal(body.GetItem(), entry) == nil && entry.Id == itemId
	}
}

// What of a Harness entry says whether it, or what follows it, is a copy.
type sessionCopyEntry struct {
	Id         string          `json:"id"`
	Type       string          `json:"type"`
	Timestamp  string          `json:"timestamp"`
	CustomType string          `json:"customType"`
	Data       json.RawMessage `json:"data"`
}

// The id of the last copy that follows the entry, empty where none do.
func (self *sessionCopyEntry) tail() string {
	if self.Type != string(HarnessPiEntryCustom) || self.CustomType != harnessContextEditCustomType {
		return ""
	}
	start := &harnessContextEditStart{}
	if json.Unmarshal(self.Data, start) != nil {
		return ""
	}
	return start.Tail
}

// Marks the page's nodes that repeat earlier ones. The entry that begins a set of copies is written with them at one
// time, so only a page whose first node has the time of before, the node it follows, looks further back for one.
func (self *sessionPageRead) markCopies(ctx context.Context, page *SessionPage, before *sessionPageRef) error {
	entryOf := func(item []byte) *sessionCopyEntry {
		entry := &sessionCopyEntry{}
		if item == nil || json.Unmarshal(item, entry) != nil {
			return &sessionCopyEntry{}
		}
		return entry
	}
	bodyOf := func(ref *sessionPageRef) *sessionCopyEntry {
		body := &protocol.SessionEntryBody{}
		if ref.entry.Body == nil || ref.entry.BodyInvalid || proto.Unmarshal(ref.entry.Body, body) != nil {
			return &sessionCopyEntry{}
		}
		return entryOf(body.GetItem())
	}
	tail := ""
	if before != nil && 0 < len(page.Nodes) {
		settings := self.reader.record.sessionSettings()
		pageCount := max(1, settings.PageNodeCount)
		writtenAt := entryOf(page.Nodes[0].Item).Timestamp
		looked := 0
		for refs := []*sessionPageRef{before}; writtenAt != "" && 0 < len(refs) && looked < settings.PageCopyNodeCount; {
			looked += len(refs)
			var last *sessionCopyEntry
			for _, ref := range slices.Backward(refs) {
				if err := self.resolve(ctx, ref); err != nil {
					return err
				}
				last = bodyOf(ref)
				if last.Timestamp != writtenAt || last.tail() != "" || last.Id == "" {
					break
				}
			}
			if last.Timestamp != writtenAt {
				break
			}
			if tail = last.tail(); tail != "" {
				break
			}
			var err error
			if refs, err = self.window(&refs[0].SessionPagePosition, false, false, pageCount); err != nil {
				return err
			}
		}
		if tail != "" && tail == bodyOf(before).Id {
			// the copies ended with the node before the page
			tail = ""
		}
	}
	for _, node := range page.Nodes {
		entry := entryOf(node.Item)
		if tail != "" {
			node.Copied = true
			if entry.Id == tail {
				tail = ""
			}
			// a start among the copies is a copy, and what it names is one of them
			continue
		}
		tail = entry.tail()
	}
	return nil
}

// Checks what was read and fills the page with refs: checks are the nodes read in all, the one past the page's end
// with them.
func (self *sessionPageRead) fill(ctx context.Context, page *SessionPage, refs []*sessionPageRef, checks []*sessionPageRef) error {
	if err := self.keepFetched(checks); err != nil {
		self.reader.record.writer.log.Warningf("[session]a page's text was not kept on this device: %s", err)
	}
	checks, err := self.withSameAs(ctx, checks)
	if err != nil {
		return err
	}
	reader := self.reader.record.reader
	replacements := map[*sessionPageRef]*RecordReadEntry{}
	func() {
		// what was erased while the page was read shows none of its text, and what a redaction rewrote its replacement's
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		for _, ref := range checks {
			if ref.held != nil && ref.held.State.TextGone() {
				ref.entry.State, ref.entry.HiddenBy = ref.held.State, ref.held.HiddenBy
				clear(ref.entry.Body)
				ref.entry.Body = nil
				if ref.held.State == RecordEntryRedacted {
					ref.entry.BodyInvalid = ref.held.BodyInvalid
					replacements[ref] = &RecordReadEntry{Body: bytes.Clone(ref.held.Body), BodyBlob: ref.held.BodyBlob}
				}
			}
		}
		if run := reader.logs[self.logId].sessionRunWithLock(self.runId); run != nil {
			for writerId, nodes := range run.writerNodes {
				if writerId == self.writerId {
					page.TotalCount = len(nodes)
					for _, entry := range nodes {
						if entry.Right == RecordEntryRightUnchecked {
							page.UncheckedCount += 1
							page.UncheckedFrom = &self.writerId
						}
						if vouchedBy := entry.VouchedBy; vouchedBy != (Id{}) {
							page.VouchedBy = &vouchedBy
						}
					}
				} else {
					page.OtherWriterCount += len(nodes)
				}
			}
		}
	}()
	for ref, replacement := range replacements {
		if ref.entry.Body = replacement.BodyBytes(); ref.entry.Body == nil {
			// erased as well since
			ref.entry.State = RecordEntryErased
		}
	}
	page.TotalCount = max(page.TotalCount, len(refs))
	page.FetchedCount = self.fetched
	entries := make([]*RecordReadEntry, 0, len(checks))
	for _, ref := range checks {
		entries = append(entries, ref.entry)
	}
	if len(entries) == 0 {
		return nil
	}
	auth := self.reader.record.writer.auth()
	if !auth.Reads(self.logId, self.reader.record.writer.sidecarId) {
		return fmt.Errorf("%w: %s", ErrRecordNotReader, self.logId)
	}
	view, err := self.reader.viewEntries(ctx, self.logId, self.runId, entries, auth, sessionViewOptions{unheld: true, alarm: true})
	if err != nil {
		return err
	}
	nodes := map[Id]*SessionReadNode{}
	for _, node := range view.Nodes {
		nodes[node.EntryId] = node
	}
	for _, ref := range refs {
		if ref.away {
			page.AwayCount += 1
		}
		node := sessionPageNodeOf(view, nodes[ref.EntryId])
		if ref.entry.State == RecordEntryHidden {
			node.HiddenBy = &ref.entry.HiddenBy
		}
		page.Nodes = append(page.Nodes, node)
	}
	if !page.HasOlder && 0 < len(page.Nodes) {
		if first := page.Nodes[0]; first.ParentRunId != nil && first.ParentNodeId != nil {
			page.Parent = &SessionPageParent{RunId: *first.ParentRunId, NodeId: *first.ParentNodeId}
		}
	}
	return nil
}

// Files what the read fetched in this device's copy, where it stays the next time it is paged to.
func (self *sessionPageRead) keepFetched(refs []*sessionPageRef) error {
	nodes := []*sessionCopyNode{}
	for _, ref := range refs {
		if ref.fetched && !ref.entry.BodyInvalid && ref.entry.Body != nil && ref.held != nil {
			nodes = append(nodes, &sessionCopyNode{Seq: ref.Seq, EntryId: ref.EntryId, Signed: ref.entry.SignedBytes, Body: ref.entry.Body})
		}
	}
	return self.reader.localCopy().putNodes(self.logId, self.runId, nodes)
}

// refs and the nodes their same_as name that this device holds within PageSameAsNodeCount.
func (self *sessionPageRead) withSameAs(ctx context.Context, refs []*sessionPageRef) ([]*sessionPageRef, error) {
	held := map[Id]bool{}
	wanted := map[Id]uint64{}
	for _, ref := range refs {
		body := &protocol.SessionEntryBody{}
		if ref.entry.Body == nil || ref.entry.BodyInvalid || proto.Unmarshal(ref.entry.Body, body) != nil {
			continue
		}
		held[recordIdOf(body.GetNodeId())] = true
		if sameAs := body.GetSameAs(); len(sameAs) == len(Id{}) {
			wanted[recordIdOf(sameAs)] = ref.Seq
		}
	}
	local := *self
	local.localOnly = true
	for nodeId, beforeSeq := range wanted {
		if held[nodeId] {
			continue
		}
		named, err := local.find(ctx, sessionNodeNamed(nodeId), beforeSeq, self.reader.record.sessionSettings().PageSameAsNodeCount)
		if err != nil {
			return nil, err
		}
		if named != nil {
			refs = append(refs, named)
		}
	}
	return refs, nil
}

// A checked node as a page carries it.
func sessionPageNodeOf(view *SessionRunView, node *SessionReadNode) *SessionPageNode {
	pageNode := &SessionPageNode{SessionPagePosition: SessionPagePosition{Seq: node.Seq, EntryId: node.EntryId}, TimeMillis: node.TimeMillis,
		State: node.State, Flagged: node.Flagged, Untrusted: node.Untrusted, Unchecked: node.Right == RecordEntryRightUnchecked}
	body := node.Body
	if body != nil {
		pageNode.NodeId, pageNode.Type = recordIdOf(body.GetNodeId()), body.GetType()
		pageNode.Redactions, pageNode.Stubs, pageNode.Marks = body.GetRedactions(), body.GetStubs(), body.GetMarks()
		if parentId := body.GetParentNodeId(); len(parentId) == len(Id{}) {
			id := recordIdOf(parentId)
			pageNode.ParentNodeId = &id
			if parentRunId := body.GetParentRunId(); len(parentRunId) == len(Id{}) {
				runId := recordIdOf(parentRunId)
				pageNode.ParentRunId = &runId
				pageNode.ChainUnread = true
			} else if parent, ok := view.nodeIds[id]; !ok || parent.Invalid != nil {
				pageNode.ChainUnread = true
			}
		}
	}
	if node.Invalid != nil {
		pageNode.Invalid = ErrSessionNodeInvalid.Error()
		return pageNode
	}
	named, ok := view.itemOf(node)
	if !ok {
		pageNode.SameAsUnread = body != nil
		return pageNode
	}
	if !json.Valid(named.Body.GetItem()) {
		pageNode.Invalid = ErrSessionNodeInvalid.Error()
		return pageNode
	}
	pageNode.Item = named.Body.GetItem()
	pageNode.Unchecked = pageNode.Unchecked || named.Right == RecordEntryRightUnchecked
	if untrusted, _ := sessionHarnessItemTrust(pageNode.Item); untrusted {
		pageNode.Untrusted = true
	}
	if named != node {
		pageNode.PartsFrom = &SessionPagePosition{Seq: named.Seq, EntryId: named.EntryId}
	}
	for _, part := range named.Body.GetParts() {
		pageNode.Parts = append(pageNode.Parts, &SessionPagePart{Pointer: part.GetPointer(), Size: part.GetSize(),
			MediaType: part.GetMediaType(), Sha256: part.GetSha256(), Omitted: part.GetOmitted()})
	}
	return pageNode
}

// One session_blob's piece, its content a view of the body it came in.
type sessionPiece struct {
	PartSha256 [sha256.Size]byte
	Index      uint32
	Count      uint32
	Size       int64
	source     BlobSource
	offset     int64
}

// The piece in a blob's body as stored, its content left where it is.
func sessionPieceOf(source BlobSource) (*sessionPiece, error) {
	if source == nil {
		return nil, ErrSessionPartInvalid
	}
	piece := &sessionPiece{source: source}
	meta := []byte{}
	seen := false
	err := recordSourceFields(source, func(number protowire.Number, wireType protowire.Type, offset int64, length int64) error {
		if number == recordSessionBlobContentField && wireType == protowire.BytesType {
			if seen {
				return ErrSessionPartInvalid
			}
			seen, piece.offset, piece.Size = true, offset, length
			return nil
		}
		if sha256.BlockSize < length {
			return ErrSessionPartInvalid
		}
		value := make([]byte, length)
		if n, err := source.ReadAt(value, offset); int64(n) != length {
			return errors.Join(ErrSessionPartInvalid, err)
		}
		meta = protowire.AppendTag(meta, number, wireType)
		if wireType == protowire.BytesType {
			meta = protowire.AppendVarint(meta, uint64(length))
		}
		meta = append(meta, value...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	body := &protocol.SessionBlobBody{}
	if err := proto.Unmarshal(meta, body); err != nil || len(body.GetPartSha256()) != sha256.Size {
		return nil, ErrSessionPartInvalid
	}
	if err := recordSessionBlobValidateSize(body, int(piece.Size)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSessionPartInvalid, err)
	}
	piece.PartSha256, piece.Index, piece.Count = [sha256.Size]byte(body.GetPartSha256()), body.GetIndex(), body.GetCount()
	return piece, nil
}

// The piece's content from its start.
func (self *sessionPiece) content() io.Reader {
	return io.NewSectionReader(self.source, self.offset, self.Size)
}

// count bytes of the content from offset, fewer at its end.
func (self *sessionPiece) read(offset int64, count int) ([]byte, error) {
	count = int(min(int64(count), max(0, self.Size-offset)))
	if count <= 0 {
		return []byte{}, nil
	}
	content := make([]byte, count)
	if n, err := self.source.ReadAt(content, self.offset+offset); n != count {
		return nil, errors.Join(io.ErrUnexpectedEOF, err)
	}
	return content, nil
}

// Reads a range of one part of a node (the file header's parts row).
func (self *SessionReader) Part(ctx context.Context, args *SessionPartArgs) (*SessionPartRange, error) {
	read, err := self.newPageRead(ctx, args.RunId, args.LocalOnly, false)
	if err != nil {
		return nil, err
	}
	refs, err := read.window(&args.SessionPagePosition, true, false, 1)
	if err != nil {
		return nil, err
	}
	if len(refs) == 0 || refs[0].EntryId != args.EntryId {
		return nil, fmt.Errorf("%w: entry %s", ErrSessionPageFrom, args.EntryId)
	}
	if err := read.resolve(ctx, refs[0]); err != nil {
		return nil, err
	}
	page := &SessionPage{}
	if err := read.fill(ctx, page, refs, refs); err != nil {
		return nil, err
	}
	node := page.Nodes[0]
	switch {
	case node.State.TextGone() && node.State != RecordEntryRedacted:
		return nil, ErrSessionPartGone
	case refs[0].away:
		return nil, ErrSessionPartAway
	case node.Invalid != "" || node.Item == nil:
		return nil, ErrSessionNodeInvalid
	}
	body := &protocol.SessionEntryBody{}
	if err := proto.Unmarshal(refs[0].entry.Body, body); err != nil {
		return nil, ErrSessionNodeInvalid
	}
	index := slices.IndexFunc(body.GetParts(), func(part *protocol.SessionPart) bool { return part.GetPointer() == args.Pointer })
	if index < 0 || body.GetParts()[index].GetOmitted() {
		return nil, ErrSessionPartUnknown
	}
	return read.partRange(ctx, body.GetParts()[index], args)
}

// The bytes of part that args asks for, piece by piece.
func (self *sessionPageRead) partRange(ctx context.Context, part *protocol.SessionPart, args *SessionPartArgs) (*SessionPartRange, error) {
	settings := self.reader.record.sessionSettings()
	size := int64(part.GetSize())
	count := args.Count
	if count <= 0 || settings.PagePartByteCount < count {
		count = settings.PagePartByteCount
	}
	offset := args.Offset
	if args.FromEnd {
		offset = max(0, size-int64(count))
	}
	if offset < 0 || size < offset {
		return nil, fmt.Errorf("%w: a range past the part", ErrSessionPartUnknown)
	}
	answer := &SessionPartRange{Offset: offset, Data: []byte{}, Size: size, WholeUnread: true}
	want := min(int64(count), size-offset)
	pieceSize := int64(settings.body().BlobByteCount)
	blobIds := part.GetBlobEntryIds()
	// every piece but the last is a blob's full size as the journal cuts them, which says where the range's piece is
	at, start := int(offset/pieceSize), offset/pieceSize*pieceSize
	if len(blobIds) <= at || size <= int64(len(blobIds)-1)*pieceSize || int64(len(blobIds))*pieceSize < size {
		at, start = 0, 0
	}
	guessed := 0 < at
	anyRewritten := false
	for at < len(blobIds) && int64(len(answer.Data)) < want {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		blob, content, rewritten, err := self.piece(ctx, recordIdOf(blobIds[at]), max(0, offset-start), int(want)-len(answer.Data))
		if err != nil {
			return nil, err
		}
		anyRewritten = anyRewritten || rewritten
		if rewritten && !bytes.Equal(blob.PartSha256[:], part.GetSha256()) {
			if int(blob.Count) != len(blobIds) {
				// rewritten by itself, since another piece never comes: the part is whole for nobody
				return nil, ErrSessionPartGone
			}
			// a redaction rewrote the piece and not its node yet
			return nil, ErrSessionPartAway
		}
		if !bytes.Equal(blob.PartSha256[:], part.GetSha256()) || int(blob.Index) != at || int(blob.Count) != len(blobIds) {
			self.alarmPart()
			return nil, fmt.Errorf("%w: piece %d is not this part's in its place", ErrSessionPartInvalid, at)
		}
		if guessed {
			guessed = false
			last := at == len(blobIds)-1
			if last && start+blob.Size != size || !last && blob.Size != pieceSize {
				// a part cut otherwise is walked from its first piece
				at, start = 0, 0
				continue
			}
		}
		if len(blobIds) == 1 {
			if blob.Size != size || !bytes.Equal(blob.ContentSha256[:], part.GetSha256()) {
				self.alarmPart()
				return nil, fmt.Errorf("%w: a piece that is not the part's bytes", ErrSessionPartInvalid)
			}
			answer.WholeUnread = false
		}
		answer.Data = append(answer.Data, content...)
		start += blob.Size
		at += 1
	}
	if int64(len(answer.Data)) != want {
		return nil, fmt.Errorf("%w: pieces short of the part's size", ErrSessionPartInvalid)
	}
	// the copy holds none of a rewritten part's pieces, or still those of before
	if answer.WholeUnread && !anyRewritten {
		whole, err := self.checkWhole(ctx, part)
		if err != nil {
			return nil, err
		}
		answer.WholeUnread = !whole
	}
	return answer, nil
}

// Raises bad_entry for a part whose pieces are not its bytes, as Open does.
func (self *sessionPageRead) alarmPart() {
	writerId := self.writerId
	self.reader.record.writer.raise(SidecarRecordAlarmBadEntry, self.logId, &writerId)
}

// One piece and a range of its content, from this device's copy, the writer's queue, the reader or evs, kept in the
// copy as it passes. rewritten says that a redaction rewrote it: it is then its replacement, which no copy is kept of.
func (self *sessionPageRead) piece(ctx context.Context, blobEntryId Id, offset int64, count int) (blob *sessionCopyBlob, content []byte, rewritten bool, err error) {
	reader, localCopy := self.reader.record.reader, self.reader.localCopy()
	held, state := func() (*RecordReadEntry, RecordEntryState) {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		if run := reader.logs[self.logId].sessionRunWithLock(self.runId); run != nil {
			if entry := run.blobEntries[blobEntryId]; entry != nil {
				return entry, entry.State
			}
		}
		return nil, ""
	}()
	rewritten = state == RecordEntryRedacted
	if state.TextGone() && !rewritten {
		return nil, nil, false, ErrSessionPartGone
	}
	if !rewritten {
		if blob, content, err := localCopy.blobRange(self.logId, self.runId, blobEntryId, offset, count); blob != nil || err != nil {
			return blob, content, false, err
		}
	}
	opened, err := func() (*RecordReadEntry, error) {
		if held == nil {
			seqs, err := self.reader.record.writer.chain.pendingSeqs(self.logId)
			if err != nil {
				return nil, err
			}
			_, blobSeqs, err := self.reader.pendingOfRun(self.logId, self.runId, seqs)
			if err != nil || blobSeqs[blobEntryId] == 0 {
				return nil, err
			}
			return self.reader.openPending(self.logId, blobSeqs[blobEntryId])
		}
		if body := func() *RecordReadEntry {
			reader.stateLock.Lock()
			defer reader.stateLock.Unlock()
			if held.BodyInvalid || held.BodySource() == nil {
				return nil
			}
			rewritten = held.State == RecordEntryRedacted
			if held.BodyBlob != nil {
				// the reader's own handle, which this read does not close
				return &RecordReadEntry{BodyBlob: held.BodyBlob}
			}
			return &RecordReadEntry{Body: bytes.Clone(held.Body)}
		}(); body != nil {
			return body, nil
		}
		if self.localOnly {
			return nil, ErrSessionPartAway
		}
		return self.fetch(ctx, held)
	}()
	if err != nil {
		return nil, nil, false, err
	}
	if opened == nil {
		return nil, nil, false, ErrSessionPartAway
	}
	defer sessionCloseEntry(opened)
	if opened.State.KeyGone() {
		return nil, nil, false, ErrSessionPartGone
	}
	if opened.BodyInvalid {
		return nil, nil, false, ErrSessionPartInvalid
	}
	piece, err := sessionPieceOf(opened.BodySource())
	if err != nil {
		return nil, nil, false, err
	}
	if !rewritten {
		if err := localCopy.putBlob(self.logId, self.runId, blobEntryId, piece); err != nil {
			self.reader.record.writer.log.Warningf("[session]a part was not kept on this device: %s", err)
		}
	}
	content, err = piece.read(offset, count)
	if err != nil {
		return nil, nil, false, err
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, piece.content()); err != nil {
		return nil, nil, false, err
	}
	return &sessionCopyBlob{PartSha256: piece.PartSha256, Index: piece.Index, Count: piece.Count, Size: piece.Size,
		ContentSha256: [sha256.Size]byte(digest.Sum(nil))}, content, rewritten, nil
}

// Holds a part in several pieces to its own digest where this device holds them all, once for a part: false while one
// is away.
func (self *sessionPageRead) checkWhole(ctx context.Context, part *protocol.SessionPart) (bool, error) {
	pages, localCopy := self.reader.record.pages(), self.reader.localCopy()
	partSha256 := [sha256.Size]byte(part.GetSha256())
	checked := func() bool {
		pages.stateLock.Lock()
		defer pages.stateLock.Unlock()
		return pages.checkedParts[partSha256]
	}()
	if checked {
		return true, nil
	}
	digest := sha256.New()
	size := uint64(0)
	for _, blobId := range part.GetBlobEntryIds() {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		blob, err := localCopy.writeBlob(self.logId, self.runId, recordIdOf(blobId), digest)
		if err != nil || blob == nil {
			return false, err
		}
		size += uint64(blob.Size)
	}
	if size != part.GetSize() || !bytes.Equal(digest.Sum(nil), partSha256[:]) {
		self.alarmPart()
		return false, fmt.Errorf("%w: pieces that are not the part's bytes", ErrSessionPartInvalid)
	}
	pages.stateLock.Lock()
	defer pages.stateLock.Unlock()
	if len(pages.checkedParts) == 0 || sessionCheckedPartCount <= len(pages.checkedParts) {
		pages.checkedParts = map[[sha256.Size]byte]bool{}
	}
	pages.checkedParts[partSha256] = true
	return true, nil
}

// The parts remembered as checked, 1024 of 32 bytes; past them the memory starts again.
const sessionCheckedPartCount = 1024
