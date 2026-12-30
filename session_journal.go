//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §24.4 and §24.5's session journal (CTXH-M11-03; R-CTXH-1, R-CTXH-6, D-CTXH-1, D-CTXH-2, D-CTXH-3,
// D-CTXH-7, D-CTXH-11, D-CTXH-12, IC-19): the journal every model call writes its context through, the Harness's and
// the gateway's. Each node is one session_entry of its run, each large part session_blob entries of it, written
// through the record's writer, whose Append returns once each entry is durable in its fsynced journal or the spool.
//
//	node       one session_entry: a random 16-byte node id, its parent's within the run (or another run's at a
//	           continuation's root), its type, its item after §24.9's exceptions (session_exceptions.go), RFC 8785,
//	           its parts (session_parts.go), item_sha256 and chain_sha256 (session_format.go), the run's marks at
//	           capture, and the header's tainted bit the run's taint at capture; source observed, or hook for an item
//	           the gateway takes from a harness's request, which is that harness's word; on the run's first node
//	           alone, a native root or a continuation's, the run's program (DESIGN-COMPUTE §29.5), never on a hook item
//	dedup      the tree is the deduplication: a message is written once, and later calls name it by their input node
//	           and its path; an item the run already holds is a same_as node, a header and no bytes; a part the run
//	           already holds names its blobs again; bytes never cross runs, only a parent link does (Q-CTXH-5)
//	budget     the run stays under SidecarIngestSettings.RunHourByteCount a run-hour, past which parts go by hash and
//	           size, omitted, with the gap oversize, as a part past SessionPartWholeByteCount does
//	first      Journal returns only once every node it was handed is durable: a context that cannot be journaled is
//	           not sent, so the Harness journals each node before the call that carries it and each response item
//	           before the event that completes it; TurnEnd lets the turn's session entries leave (D-CTXH-12)
//
// Session entries ride (RecordDraft.Rides): they leave in their call's model_call's push, at the turn's end or the
// ride interval after the oldest, which the journal sets from SessionSettings.PushInterval. A node with parts is not
// journaled while the record spools, since its blobs' entry ids are drawn only at sealing; one without is, its draft
// durable in the spool.
//
// The run's journal state, its nodes' keys with their ids and chain hashes and its parts' blobs, is kept in the
// journal's sealed store, one file a node or part under runs/<run_id>/, so a resumed run names its earlier nodes; it
// holds hashes and ids, never an item.
//
// A node's entry, its state and, for a tool's result, its tool_call are one append in the network's log, kept or lost
// together (DESIGN-COMPUTE §53.2). Journal appends its nodes one after another under its lock, lets the lock go, and
// waits for the one sync that makes them durable, which other runs' nodes share. The state in memory names such a node
// before that, for the run's next one to build on; Node names it to anyone else only once it is durable. A sync that
// fails takes the node back, and Journal reads the run's state from its files and journals the node again, once. An
// entry that has to spool, and any store that keeps no log, takes them one after another, each durable, as before.
//
// Safe for concurrent use: one Journal call appends at a time.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The journal state's format values.
const (
	sessionJournalRunsDirectory = "runs"
	sessionJournalNodePrefix    = "node-"
	sessionJournalWorkPrefix    = "work-node-"
	sessionJournalPartPrefix    = "part-"
	sessionJournalStateVersion  = 1
)

// A node with parts while the record spools: its blobs' entry ids are drawn only when they seal, so it waits.
var ErrSessionJournalSpooled = errors.New("session journal cannot name a spooled part's blobs")

// What the journal writes through: the network's record, its writer and its riding pushes.
type SessionRecord interface {
	Writer() RecordWriter
	ReleaseRides()
	SetRideInterval(interval time.Duration)
}

// What confirms a work receipt when its ordinary index did not materialize.
type sessionRecordedWork interface {
	hasRecordedWorkNode(ctx context.Context, runId Id, recorded *sessionRecordedNode) (bool, error)
}

// What a SessionJournal runs on.
type SessionJournalArgs struct {
	Record SessionRecord
	// The journal's sealed directory for its runs' state.
	Store SidecarStore
	// §16.7's redactor of the network's capture.
	Redactor *Redactor
	Settings *SessionSettings
	// The run-hour budget's settings, DESIGN §16.7's; nil takes the defaults.
	Ingest *SidecarIngestSettings
	Clock  Clock
	// crypto/rand's reader when nil: node ids draw from it.
	Random io.Reader
	// Counts a coverage gap against a run (RunStore.AddGap): oversize and redaction; nil drops it.
	Gap func(runId Id, code string)
}

// One node as journaled: its id, its hashes and its entry.
type SessionJournaled struct {
	// The sealed node's links, separate from the item, its hashes and every export.
	links       []*protocol.FileLink
	Key         string
	NodeId      Id
	ItemSha256  [sha256.Size]byte
	ChainSha256 [sha256.Size]byte
	// The node is a same_as node of the earlier node SameAs names.
	SameAs *Id
	// Its session_entry, nil while it waits unsealed in the spool.
	Entry *RecordEntryRef
	// this journal wrote it, and it went to the spool
	isSpooled bool
	// What §24.9's exceptions came to: markers in the item, and the form its tool result is kept in.
	Redactions int
	Stubs      int
	Form       SessionItemForm
	// The node's parts, omitted ones among them.
	Parts []*protocol.SessionPart
	// The item as recorded, RFC 8785 after the exceptions, each part at its pointer by its reference: a same_as node's
	// too, though its entry holds none. What a call's request_sha256 renders from (session_render.go).
	Item []byte
	// the entries of the draft journaled with it, or why it was not recorded, where there was one (JournalWith)
	hasCompanion bool
	companion    []*RecordEntryRef
	companionErr error
	// the coverage gaps it counts once it is durable
	gapCodes []string
	// its state, which holds the append it waits for
	state *sessionJournalNodeState
}

// The journal of one network's record. See the file header.
type SessionJournal struct {
	record   SessionRecord
	store    SidecarStore
	redactor *Redactor
	settings *SessionSettings
	ingest   *SidecarIngestSettings
	clock    Clock
	random   io.Reader
	gap      func(runId Id, code string)
	// whether history stops leaving the device now (§24.10's caps, session_cap.go): a part that would need a blob is
	// kept by hash and size; nil for never
	capped atomic.Pointer[func(proposed uint64) bool]

	journalLock sync.Mutex
	stateLock   sync.Mutex
	runs        map[Id]*sessionJournalRun
}

// One run's state: its nodes by key, its items by hash, its parts' blobs by hash, and its run-hour's bytes. Under
// journalLock.
type sessionJournalRun struct {
	// SidecarStoreEpoch at the load: once it moves, a failed sync may have taken some of this back
	epoch uint64
	// the run's newest append, nil once it is durable: whatever goes another way than the log waits for it first
	last            *sessionJournalAppend
	keyNodes        map[string]*sessionJournalNodeState
	preparedKeys    map[string]bool
	itemNodeIds     map[[sha256.Size]byte]Id
	partBlobs       map[[sha256.Size]byte][][]byte
	hourStartMillis int64
	hourByteCount   int64
}

// One node's state, as the store keeps it.
type sessionJournalNodeState struct {
	Version     int    `json:"version"`
	Key         string `json:"key"`
	NodeId      Id     `json:"node_id"`
	ItemSha256  []byte `json:"item_sha256"`
	ChainSha256 []byte `json:"chain_sha256"`
	SameAs      bool   `json:"same_as,omitempty"`
	// the append it goes in, nil once it is durable, under journalLock
	appended *sessionJournalAppend
}

// One append of the journal's on its way to being durable.
type sessionJournalAppend struct {
	writer    *recordWriter
	appending *recordChainAppend
}

// Returns once the append, and so every one before it, is durable. Nil is durable.
func (self *sessionJournalAppend) wait() error {
	if self == nil {
		return nil
	}
	return self.writer.finishSealed(self.appending)
}

// The identity of a session node received from the verified record reader.
type sessionRecordedNode struct {
	NodeId      Id
	ItemSha256  [sha256.Size]byte
	ChainSha256 [sha256.Size]byte
	// The checked archive form of a work-call entry with session parts.
	workEntry *protocol.SessionEntryBody
}

// One part's blobs, as the store keeps them.
type sessionJournalPartState struct {
	Version      int      `json:"version"`
	Sha256       []byte   `json:"sha256"`
	BlobEntryIds [][]byte `json:"blob_entry_ids"`
}

// A journal over args, which sets the record's ride interval from SessionSettings.PushInterval.
func NewSessionJournal(args *SessionJournalArgs) (*SessionJournal, error) {
	if args == nil || args.Record == nil || args.Store == nil || args.Redactor == nil {
		return nil, fmt.Errorf("%w: a session journal needs its record, store and redactor", ErrSessionNodeRefused)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSessionSettings()
	}
	ingest := args.Ingest
	if ingest == nil {
		ingest = defaultSidecarIngestSettings()
	}
	random := args.Random
	if random == nil {
		random = cryptorand.Reader
	}
	journal := &SessionJournal{
		record:   args.Record,
		store:    args.Store,
		redactor: args.Redactor,
		settings: settings,
		ingest:   ingest,
		clock:    clockOrReal(args.Clock),
		random:   random,
		gap:      args.Gap,
		runs:     map[Id]*sessionJournalRun{},
	}
	args.Record.SetRideInterval(settings.PushInterval)
	return journal, nil
}

// Sets the push interval from the harness config's record.session_push_secs, within its bounds.
func (self *SessionJournal) SetPushSecs(pushSecs int) {
	self.record.SetRideInterval(self.settings.PushIntervalFor(pushSecs))
}

// Sets what says history stops leaving the device (§24.10's caps): while it answers true a part that would need a blob
// is kept by hash and size, omitted, with the run's gap oversize. Nil, the default, never caps.
func (self *SessionJournal) SetCapped(capped func() bool) {
	if capped == nil {
		self.capped.Store(nil)
		return
	}
	self.setPartLimit(func(uint64) bool { return capped() })
}

// Includes earlier cuts of this node. The next node sees these bytes in the durable journal.
func (self *SessionJournal) setPartLimit(capped func(proposed uint64) bool) {
	self.capped.Store(&capped)
}

// Whether proposed additional bytes would reach a cap.
func (self *SessionJournal) isCapped(proposed uint64) bool {
	capped := self.capped.Load()
	return capped != nil && (*capped)(proposed)
}

// Lets the turn's session entries leave, in the run's next push (D-CTXH-12).
func (self *SessionJournal) TurnEnd(ctx context.Context, runId Id) error {
	self.record.ReleaseRides()
	return nil
}

// Counts a gap against the run.
func (self *SessionJournal) countGap(runId Id, code string) {
	if self.gap != nil {
		self.gap(runId, code)
	}
}

// The run's state directory.
func sessionJournalRunDirectory(runId Id) string {
	return sessionJournalRunsDirectory + "/" + hex.EncodeToString(runId[:]) + "/"
}

// The run's state, read from the store at its first use, and again after a failed sync took appends back.
func (self *SessionJournal) runState(runId Id) (*sessionJournalRun, error) {
	// before the files are read
	epoch := SidecarStoreEpoch(self.store)
	held := func() *sessionJournalRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.runs[runId]
	}()
	if held != nil && held.epoch == epoch {
		return held, nil
	}
	run := &sessionJournalRun{
		epoch:        epoch,
		keyNodes:     map[string]*sessionJournalNodeState{},
		preparedKeys: map[string]bool{},
		itemNodeIds:  map[[sha256.Size]byte]Id{},
		partBlobs:    map[[sha256.Size]byte][][]byte{},
	}
	directory := sessionJournalRunDirectory(runId)
	entries, err := self.store.List(directory)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name := strings.TrimPrefix(entry.Name, directory)
		if strings.HasPrefix(name, sessionJournalWorkPrefix) {
			// A preparation alone is neither a parent nor a journaled key.
			if key, err := hex.DecodeString(strings.TrimPrefix(name, sessionJournalWorkPrefix)); err == nil {
				run.preparedKeys[string(key)] = true
			}
			continue
		}
		content, err := self.readState(entry.Name)
		if err != nil {
			return nil, err
		}
		switch {
		case strings.HasPrefix(name, sessionJournalNodePrefix):
			node := &sessionJournalNodeState{}
			if err := recordChainDecode(content, node); err != nil || node.Version != sessionJournalStateVersion ||
				len(node.ItemSha256) != sha256.Size || len(node.ChainSha256) != sha256.Size {
				return nil, fmt.Errorf("%w: a journaled node's state %s", ErrRecordChainCorrupt, entry.Name)
			}
			run.keyNodes[node.Key] = node
			if !node.SameAs {
				run.itemNodeIds[[sha256.Size]byte(node.ItemSha256)] = node.NodeId
			}
		case strings.HasPrefix(name, sessionJournalPartPrefix):
			part := &sessionJournalPartState{}
			if err := recordChainDecode(content, part); err != nil || part.Version != sessionJournalStateVersion || len(part.Sha256) != sha256.Size {
				return nil, fmt.Errorf("%w: a journaled part's state %s", ErrRecordChainCorrupt, entry.Name)
			}
			run.partBlobs[[sha256.Size]byte(part.Sha256)] = part.BlobEntryIds
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.runs[runId]; held != nil && epoch <= held.epoch {
		// read by another caller since, and it may hold nodes appended since too
		return held, nil
	}
	self.runs[runId] = run
	return run, nil
}

// A state file's bytes.
func (self *SessionJournal) readState(name string) ([]byte, error) {
	reader, err := self.store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// Writes a state file durably.
func (self *SessionJournal) writeState(name string, document any) error {
	content, err := json.Marshal(document)
	if err != nil {
		return err
	}
	return CommitSidecarStoreBatch(self.store, func(batch *SidecarStoreBatch) { batch.Put(self.store, name, content) })
}

// One draft of the journal's with the state file it leaves.
type sessionJournalWrite struct {
	draft *RecordDraft
	// the state file, "" for a draft that leaves none, and what it holds given the draft's refs
	name     string
	document func(refs []*RecordEntryRef) (any, error)
	// where the two cannot go together: the file the same state is written to first, "" for none, and whether the
	// entry stands when its state cannot be written after it
	preparedName string
	isReceipt    bool
	// goes with them where it can, nil for none
	companion *RecordDraft
}

// Appends the draft and its state file as one, answering its refs, the companion's where it went too, and the append
// to wait for. Where they cannot go as one each is durable before the next and before this returns, the append then
// nil. ErrSidecarStoreBatchStale says to read the run's state again. The caller holds journalLock.
func (self *SessionJournal) append(state *sessionJournalRun, write *sessionJournalWrite) ([]*RecordEntryRef, []*RecordEntryRef, *sessionJournalAppend, error) {
	writer := self.record.Writer()
	if native, ok := writer.(*recordWriter); ok && sidecarStoresShareLog(native.store, self.store) {
		together := &recordTogether{epoch: state.epoch, companion: write.companion, files: func(batch *SidecarStoreBatch, refs []*RecordEntryRef) error {
			if write.name == "" {
				return nil
			}
			document, err := write.document(refs)
			if err != nil {
				return err
			}
			content, err := json.Marshal(document)
			if err != nil {
				return err
			}
			batch.Put(self.store, write.name, content)
			return nil
		}}
		appending, refs, err := native.appendWithFiles(write.draft, together)
		if err == nil {
			state.last = &sessionJournalAppend{writer: native, appending: appending}
			return refs, together.companionRefs, state.last, nil
		}
		if !errors.Is(err, errRecordNotTogether) {
			return nil, nil, nil, err
		}
	}
	if err := state.last.wait(); err != nil {
		// what this builds on is gone
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrSidecarStoreBatchStale, err)
	}
	if write.preparedName != "" {
		document, err := write.document(nil)
		if err != nil {
			return nil, nil, nil, err
		}
		if err := self.writeState(write.preparedName, document); err != nil {
			return nil, nil, nil, err
		}
	}
	refs, err := writer.Append(write.draft)
	if err != nil || write.name == "" {
		return refs, nil, nil, err
	}
	document, err := write.document(refs)
	if err == nil {
		err = self.writeState(write.name, document)
	}
	if err != nil && !write.isReceipt {
		return nil, nil, nil, err
	}
	return refs, nil, nil, nil
}

// Whether the run's hour may take size more bytes, counting them when it may: a run-hour from the first byte charged
// to it, RunHourByteCount within it.
func (self *SessionJournal) chargeRunHour(run *sessionJournalRun, size int64) bool {
	nowMillis := self.clock.Now().UnixMilli()
	if run.hourStartMillis == 0 || self.ingest.RunHourInterval.Milliseconds() <= nowMillis-run.hourStartMillis {
		run.hourStartMillis = nowMillis
		run.hourByteCount = 0
	}
	if self.ingest.RunHourByteCount < run.hourByteCount+size {
		return false
	}
	run.hourByteCount += size
	return true
}

// Journals nodes of run, in order, each durable when this returns: see the file header. The first refusal stops it,
// the nodes before it journaled and named in what it answers.
func (self *SessionJournal) Journal(ctx context.Context, run *SessionRun, nodes ...*SessionNode) ([]*SessionJournaled, error) {
	return self.JournalWith(ctx, run, nil, nodes...)
}

// Journals nodes as Journal does, and the draft companion builds after the last of them, its content naming that
// node's entry: a tool's result with its tool_call. The two go as one append where they can, and a draft that cannot
// go is written after the node is durable; either way the node's answer holds the draft's refs or its error, which is
// the caller's to count, and no refusal of the node. companion runs once, as the node is appended, once the node's own
// links are made, and calls nothing of the journal's.
func (self *SessionJournal) JournalWith(ctx context.Context, run *SessionRun, companion func() *RecordDraft, nodes ...*SessionNode) ([]*SessionJournaled, error) {
	if run == nil || run.RunId == (Id{}) {
		return nil, fmt.Errorf("%w: no run", ErrSessionNodeRefused)
	}
	if companion != nil {
		// a node journaled again after a failed sync takes the same draft
		companion = sync.OnceValue(companion)
	}
	journaled := []*SessionJournaled{}
	hasFailed := false
	err := retryStaleSidecarStore(ctx, self.store, func() error {
		appended, err := self.appendNodes(ctx, run, companion, nodes[len(journaled):])
		durable, waitErr := self.awaitNodes(run.RunId, appended)
		journaled = append(journaled, durable...)
		if waitErr == nil {
			return err
		}
		if hasFailed {
			return waitErr
		}
		// the sync took the rest back, and with them what they were built on: again from the files, once
		hasFailed = true
		return ErrSidecarStoreBatchStale
	})
	if err == nil && companion != nil && len(journaled) == len(nodes) && 0 < len(nodes) {
		self.appendCompanion(companion(), journaled[len(journaled)-1])
	}
	return journaled, err
}

// Writes a companion its node's append did not take.
func (self *SessionJournal) appendCompanion(companion *RecordDraft, journaled *SessionJournaled) {
	journaled.hasCompanion = companion != nil
	if companion == nil || journaled.companion != nil {
		return
	}
	draft := *companion
	draft.Content = slices.Clone(companion.Content)
	if journaled.Entry != nil {
		draft.Content = append(draft.Content, recordContentRefOf([]*RecordEntryRef{journaled.Entry}))
	}
	journaled.companion, journaled.companionErr = self.record.Writer().Append(&draft)
}

// Waits for each node's append, answering those durable, in order, and why the next is not.
func (self *SessionJournal) awaitNodes(runId Id, appended []*SessionJournaled) ([]*SessionJournaled, error) {
	for i, node := range appended {
		waiting := func() *sessionJournalAppend {
			self.journalLock.Lock()
			defer self.journalLock.Unlock()
			return node.state.appended
		}()
		if err := waiting.wait(); err != nil {
			return appended[:i], err
		}
		func() {
			self.journalLock.Lock()
			defer self.journalLock.Unlock()
			node.state.appended = nil
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if run := self.runs[runId]; run != nil && waiting != nil && run.last == waiting {
				run.last = nil
			}
		}()
		for _, code := range node.gapCodes {
			self.countGap(runId, code)
		}
	}
	return appended, nil
}

// Appends nodes in order, none of them durable yet, stopping at the first refusal.
func (self *SessionJournal) appendNodes(ctx context.Context, run *SessionRun, companion func() *RecordDraft, nodes []*SessionNode) ([]*SessionJournaled, error) {
	state, err := self.runState(run.RunId)
	if err != nil {
		return nil, err
	}
	if native, ok := self.record.Writer().(*recordWriter); ok {
		native.catchUp()
	}
	// Only a missing key with a prepared index needs a record read. Do it
	// before entering the journal's append lock, then check the keys again
	// under that lock when appending.
	verifiedCount := len(nodes)
	var proofErr error
	for i, node := range nodes {
		if node == nil {
			continue
		}
		for _, key := range []string{node.Key, node.ParentKey} {
			if err := self.confirmWorkKey(ctx, run.RunId, state, key); err != nil {
				verifiedCount, proofErr = i, err
				break
			}
		}
		if proofErr != nil {
			break
		}
	}
	self.journalLock.Lock()
	defer self.journalLock.Unlock()
	state = self.stateToJournal(run.RunId, state)
	appended := []*SessionJournaled{}
	for i, node := range nodes[:verifiedCount] {
		if err := ctx.Err(); err != nil {
			return appended, err
		}
		if state.epoch != SidecarStoreEpoch(self.store) {
			return appended, ErrSidecarStoreBatchStale
		}
		with := companion
		if i != len(nodes)-1 {
			with = nil
		}
		written, err := self.journalNode(state, run, node, with)
		if err != nil {
			return appended, err
		}
		appended = append(appended, written)
	}
	return appended, proofErr
}

// The node's item as the journal will take it in runId, with the same exceptions and cap for a preflight and a write.
func (self *SessionJournal) prepareItem(runId Id, node *SessionNode, keepWhole func(uint64) bool) ([]byte, []*sessionPartCut, *sessionExceptionCounts, error) {
	value, err := sessionDecodeJson(node.Item)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, nil, nil, fmt.Errorf("%w: an item that is no JSON object", ErrSessionNodeRefused)
	}
	value, counts, err := sessionApplyExceptions(value, node.Tool, self.redactor, sessionRedactWhere(runId))
	if err != nil {
		return nil, nil, nil, err
	}
	// The caller's own stubs, a gateway's search copies (CTXH-M13-01).
	counts.stubs += node.Stubs
	item, cuts, err := sessionCutParts(value, self.settings.body(), keepWhole, sessionNodeWorkPointers(node, value)...)
	return item, cuts, counts, err
}

// The arguments of our own work tools in a message that our own agent wrote, each of which may be kept as one part. An
// outside harness's calls keep the form it wrote them in.
func sessionNodeWorkPointers(node *SessionNode, value any) []string {
	if node.FromHarness || node.Type != SessionNodeMessage {
		return nil
	}
	return sessionWorkArgumentPointers(value)
}

// Checks that the node can be journaled in runId without retaining any of its cut part bodies.
func (self *SessionJournal) checkItem(runId Id, node *SessionNode) error {
	_, _, _, err := self.prepareItem(runId, node, func(uint64) bool { return false })
	return err
}

// One node: its parent, its exceptions and parts, its blobs, then its entry with its state and its companion.
func (self *SessionJournal) journalNode(state *sessionJournalRun, run *SessionRun, node *SessionNode, companion func() *RecordDraft) (*SessionJournaled, error) {
	if node == nil {
		return nil, fmt.Errorf("%w: no node", ErrSessionNodeRefused)
	}
	if err := node.check(); err != nil {
		return nil, err
	}
	if _, held := state.keyNodes[node.Key]; held {
		return nil, fmt.Errorf("%w: key %q journaled already", ErrSessionNodeRefused, node.Key)
	}
	if node.ProgramId != nil && (len(state.keyNodes) != 0 || len(state.preparedKeys) != 0) {
		// the program rides the run's first node alone (§24.4, §29.5)
		return nil, fmt.Errorf("%w: a program on a node after the run's root", ErrSessionNodeRefused)
	}
	body := &protocol.SessionEntryBody{Type: uint32(node.Type), Marks: run.Marks & recordSessionMarkBits}
	if node.ProgramId != nil {
		body.ProgramId = node.ProgramId.Bytes()
		if node.scheduleId != nil {
			body.ScheduleId = node.scheduleId.Bytes()
		}
	}
	var parentChain []byte
	switch {
	case node.ParentKey != "":
		parent, ok := state.keyNodes[node.ParentKey]
		if !ok {
			return nil, fmt.Errorf("%w: a parent the run has not journaled", ErrSessionNodeRefused)
		}
		body.ParentNodeId = parent.NodeId.Bytes()
		parentChain = parent.ChainSha256
	case node.ParentNodeId != nil:
		// a continuation's root: another run's node, a parent link and no bytes (§24.7)
		body.ParentNodeId = node.ParentNodeId.Bytes()
		body.ParentRunId = node.ParentRunId.Bytes()
		parentChain = node.ParentChainSha256
	}
	value, err := sessionDecodeJson(node.Item)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSessionNodeRefused, err)
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, fmt.Errorf("%w: an item that is no JSON object", ErrSessionNodeRefused)
	}
	workReceipt := sessionNativeWorkReceipt(node, value)
	where := sessionRedactWhere(run.RunId)
	value, counts, err := sessionApplyExceptions(value, node.Tool, self.redactor, where)
	if err != nil {
		return nil, err
	}
	// the caller's own stubs, a gateway's search copies (CTXH-M13-01)
	counts.stubs += node.Stubs
	recordBody := self.settings.body()
	var proposed uint64
	keepWhole := func(size uint64) bool {
		// at a cap a part that would need a blob is kept by hash and size, the run's gap oversize (§24.10)
		if proposed+size < proposed || self.isCapped(proposed+size) || !self.chargeRunHour(state, int64(size)) {
			return false
		}
		proposed += size
		return true
	}
	item, cuts, err := sessionCutParts(value, recordBody, keepWhole, sessionNodeWorkPointers(node, value)...)
	if err != nil {
		return nil, err
	}
	oversize := 0
	itemSha256 := sessionItemSha256(item)
	chainSha256 := sessionChainSha256(parentChain, itemSha256[:])
	nodeId, err := self.drawNodeId()
	if err != nil {
		return nil, err
	}
	body.NodeId = nodeId.Bytes()
	body.ItemSha256 = itemSha256[:]
	body.ChainSha256 = chainSha256[:]
	body.Redactions = uint32(counts.redactions)
	body.Stubs = uint32(counts.stubs)
	var words []fileWords
	if node.names != nil {
		if record, ok := self.record.(*SidecarRecord); ok && record.writer != nil {
			node.names.setDevice(record.writer.sidecarId)
		}
		words = fileVisibleWords(item)
		body.Links = node.names.linkIndex().links(words, run.AgentId, recordBody.FileLinkCount)
		if self.redactor != nil {
			body.Links = slices.DeleteFunc(body.Links, func(link *protocol.FileLink) bool {
				_, matches := self.redactor.RedactAt(where, []byte(link.Path))
				return len(matches) > 0
			})
		}
	}
	if node.fileEdit != nil && node.Type == SessionNodeFileEdit && !node.FromHarness && counts.redactions == 0 {
		body.Links = []*protocol.FileLink{proto.CloneOf(node.fileEdit.link)}
	}
	written := &SessionJournaled{
		links: sessionFileLinks(body),
		Key:   node.Key, NodeId: nodeId, ItemSha256: itemSha256, ChainSha256: chainSha256,
		Redactions: counts.redactions, Stubs: counts.stubs, Form: counts.form, Item: item,
	}
	if earlier, ok := state.itemNodeIds[itemSha256]; ok {
		// an item the run holds already: a header, not its bytes
		body.SameAs = earlier.Bytes()
		written.SameAs = &earlier
	} else {
		// the item's own bytes count against the run-hour
		self.chargeRunHour(state, int64(len(item)))
		body.Item = item
		for _, cut := range cuts {
			if cut.part.GetOmitted() {
				oversize += 1
				body.Parts = append(body.Parts, cut.part)
				continue
			}
			blobIds, err := self.writeBlobs(state, run, node, cut)
			if err != nil {
				return nil, err
			}
			cut.part.BlobEntryIds = blobIds
			body.Parts = append(body.Parts, cut.part)
		}
	}
	written.Parts = body.Parts
	nodeState := &sessionJournalNodeState{
		Version: sessionJournalStateVersion, Key: node.Key, NodeId: nodeId,
		ItemSha256: bytes.Clone(itemSha256[:]), ChainSha256: bytes.Clone(chainSha256[:]), SameAs: written.SameAs != nil,
	}
	keyText := hex.EncodeToString([]byte(node.Key))
	stateDirectory := sessionJournalRunDirectory(run.RunId)
	source := RecordSourceObserved
	if node.FromHarness {
		source = RecordSourceHook
	}
	write := &sessionJournalWrite{
		draft: &RecordDraft{
			Kind: RecordKindSessionEntry, Source: source, RunId: &run.RunId, AgentId: run.AgentId, Body: body, Rides: true,
		},
		name:     stateDirectory + sessionJournalNodePrefix + keyText,
		document: func(refs []*RecordEntryRef) (any, error) { return nodeState, nil },
	}
	if workReceipt {
		// Where the entry and its state are not one append, the entry is the work report's durable commit. Restart only
		// promotes this separate preparation after a matching verified record read, and a failed write of the state,
		// then a cache of a durable receipt, cannot turn the committed report into a refusal.
		write.preparedName, write.isReceipt = stateDirectory+sessionJournalWorkPrefix+keyText, true
		state.preparedKeys[node.Key] = true
	}
	if node.names != nil && len(words) > 0 {
		// before the companion, whose own links it may answer
		node.names.remember(node.session, words, body.Links, self.clock.Now(), run.Tainted, body.Marks != 0)
	}
	if companion != nil {
		write.companion = companion()
	}
	refs, companionRefs, appended, err := self.append(state, write)
	if err != nil {
		return nil, err
	}
	written.companion = companionRefs
	written.state, nodeState.appended = nodeState, appended
	if len(refs) == 1 {
		if written.isSpooled = refs[0].Spooled; !written.isSpooled {
			written.Entry = refs[0]
		}
	}
	state.keyNodes[node.Key] = nodeState
	delete(state.preparedKeys, node.Key)
	if !nodeState.SameAs {
		state.itemNodeIds[itemSha256] = nodeId
	}
	for range oversize {
		written.gapCodes = append(written.gapCodes, RecordCoverageGapOversize)
	}
	if 0 < counts.redactions {
		written.gapCodes = append(written.gapCodes, RecordCoverageGapRedaction)
	}
	return written, nil
}

// The success result of a native work tool makes its report durable.
func sessionNativeWorkReceipt(node *SessionNode, value any) bool {
	if node.FromHarness || node.Tool == nil || !node.Tool.BuiltIn || !harnessWorkToolName(node.Tool.Name) {
		return false
	}
	result := sessionToolResultObject(value)
	failed, ok := result["isError"].(bool)
	return ok && !failed && result["toolName"] == node.Tool.Name
}

// A part's blobs: the run's own where it holds the part already, else its pieces written as session_blob entries,
// each riding, their entry ids in order. A blob that spools cannot be named, and the node waits.
func (self *SessionJournal) writeBlobs(state *sessionJournalRun, run *SessionRun, node *SessionNode, cut *sessionPartCut) ([][]byte, error) {
	partSha256 := [sha256.Size]byte(cut.part.GetSha256())
	if held, ok := state.partBlobs[partSha256]; ok {
		// the run holds this part already: its blobs again, no bytes
		return held, nil
	}
	settings := self.settings.body()
	pieces := sessionPartPieces(cut.content, settings.BlobByteCount)
	if settings.SessionBlobPieceCount < len(pieces) {
		return nil, fmt.Errorf("%w: a part in %d pieces", ErrSessionNodeRefused, len(pieces))
	}
	source := RecordSourceObserved
	if node.FromHarness {
		source = RecordSourceHook
	}
	blobIds := [][]byte{}
	partName := sessionJournalRunDirectory(run.RunId) + sessionJournalPartPrefix + hex.EncodeToString(partSha256[:])
	for index, piece := range pieces {
		// the piece beside its body, a view of the part, itself a view of the item's string, so the writer builds,
		// signs, seals and pushes one past 1 MiB a chunk at a time and nothing here copies it (owner decision 815)
		write := &sessionJournalWrite{draft: &RecordDraft{
			Kind: RecordKindSessionBlob, Source: source, RunId: &run.RunId, AgentId: run.AgentId, Rides: true,
			Body:        &protocol.SessionBlobBody{PartSha256: partSha256[:], Index: uint32(index), Count: uint32(len(pieces))},
			BodyContent: piece,
		}}
		if index == len(pieces)-1 {
			// the part's state goes with its last blob, after the others
			write.name = partName
			write.document = func(refs []*RecordEntryRef) (any, error) {
				if len(refs) != 1 || refs[0].Spooled {
					return nil, fmt.Errorf("%w: %s", ErrSessionJournalSpooled, cut.part.GetPointer())
				}
				return &sessionJournalPartState{Version: sessionJournalStateVersion, Sha256: partSha256[:],
					BlobEntryIds: append(slices.Clone(blobIds), refs[0].EntryId.Bytes())}, nil
			}
		}
		refs, _, _, err := self.append(state, write)
		if errors.Is(err, ErrRecordDraftUnspoolable) || errors.Is(err, ErrSessionJournalSpooled) {
			// a piece that could not seal now goes as a spooled one does: it cannot be named, and the node waits
			return nil, self.partSpooled(cut)
		}
		if err != nil {
			return nil, err
		}
		if len(refs) != 1 || refs[0].Spooled {
			return nil, self.partSpooled(cut)
		}
		blobIds = append(blobIds, refs[0].EntryId.Bytes())
	}
	state.partBlobs[partSha256] = blobIds
	return blobIds, nil
}

// That the blobs of cut's part wait in the spool, and why where the person's vault is only not ready yet: a chat's first
// message has such parts, so this is what the person reads who begins one while their storage is still being set up.
// Called outside the writer's locks.
func (self *SessionJournal) partSpooled(cut *sessionPartCut) error {
	err := fmt.Errorf("%w: %s", ErrSessionJournalSpooled, cut.part.GetPointer())
	if record, ok := self.record.(interface{ VaultReady() error }); ok {
		if waits := record.VaultReady(); RecordVaultWaitingReason(waits) != "" {
			return fmt.Errorf("%w: %w", waits, err)
		}
	}
	return err
}

// Counts a response lost before it was journaled, a kill between the response and its journal: the run's coverage
// names the gap downtime, since the call's context stands and its answer does not (§24.16's completeness row). The
// Harness calls it as it resumes a run whose last call has no response node.
func (self *SessionJournal) MarkLostResponse(runId Id) {
	self.countGap(runId, RecordCoverageGapDowntime)
}

// 16 random bytes: a node id, never derived from content.
func (self *SessionJournal) drawNodeId() (Id, error) {
	var nodeId Id
	if _, err := io.ReadFull(self.random, nodeId[:]); err != nil {
		return Id{}, fmt.Errorf("session journal: draw: %w", err)
	}
	return nodeId, nil
}

// The node a key of a run names, false for one the run has not journaled: what a caller builds a call's context from.
func (self *SessionJournal) Node(runId Id, key string) (Id, [sha256.Size]byte, bool) {
	var found *sessionJournalNodeState
	err := retryStaleSidecarStore(context.Background(), self.store, func() error {
		state, err := self.runState(runId)
		if err != nil {
			return err
		}
		if err := self.confirmWorkKey(context.Background(), runId, state, key); err != nil {
			return err
		}
		node, appended := func() (*sessionJournalNodeState, *sessionJournalAppend) {
			self.journalLock.Lock()
			defer self.journalLock.Unlock()
			node, ok := state.keyNodes[key]
			if !ok {
				return nil, nil
			}
			return node, node.appended
		}()
		if appended.wait() != nil {
			// a failed sync took the node back: what the files hold says whether the run has it now
			return ErrSidecarStoreBatchStale
		}
		found = node
		return nil
	})
	if err != nil || found == nil {
		return Id{}, [sha256.Size]byte{}, false
	}
	return found.NodeId, [sha256.Size]byte(found.ChainSha256), true
}

// Consults the record only for a prepared key missing from the normal index.
func (self *SessionJournal) confirmWorkKey(ctx context.Context, runId Id, state *sessionJournalRun, key string) error {
	if key == "" {
		return nil
	}
	self.journalLock.Lock()
	_, known := state.keyNodes[key]
	prepared := state.preparedKeys[key]
	self.journalLock.Unlock()
	if known || !prepared {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	node, err := self.preparedWorkNode(runId, key)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	record, ok := self.record.(sessionRecordedWork)
	if !ok {
		return ErrHarnessWorkHistory
	}
	found, err := record.hasRecordedWorkNode(ctx, runId, &sessionRecordedNode{
		NodeId: node.NodeId, ItemSha256: [sha256.Size]byte(node.ItemSha256), ChainSha256: [sha256.Size]byte(node.ChainSha256),
	})
	if err != nil || !found {
		return err
	}
	self.journalLock.Lock()
	defer self.journalLock.Unlock()
	if _, known := state.keyNodes[key]; !known {
		state.keyNodes[key] = node
		delete(state.preparedKeys, key)
	}
	return nil
}

// Loads a preparation without giving it the authority of a journaled key.
func (self *SessionJournal) preparedWorkNode(runId Id, key string) (*sessionJournalNodeState, error) {
	path := sessionJournalRunDirectory(runId) + sessionJournalWorkPrefix + hex.EncodeToString([]byte(key))
	content, err := self.readState(path)
	if err != nil {
		return nil, err
	}
	node := &sessionJournalNodeState{}
	if err := recordChainDecode(content, node); err != nil || node.Version != sessionJournalStateVersion ||
		node.Key != key || node.NodeId == (Id{}) || len(node.ItemSha256) != sha256.Size || len(node.ChainSha256) != sha256.Size {
		return nil, ErrRecordChainCorrupt
	}
	return node, nil
}

// Restores a prepared work key only when the verified record holds the same
// node, item and chain. An abandoned preparation remains invisible to Node.
func (self *SessionJournal) restoreRecordedWorkNode(runId Id, key string, recorded *sessionRecordedNode) error {
	self.journalLock.Lock()
	defer self.journalLock.Unlock()
	state, err := self.runState(runId)
	if err != nil {
		return err
	}
	node, err := self.preparedWorkNode(runId, key)
	if err != nil {
		return err
	}
	if node.NodeId != recorded.NodeId ||
		!bytes.Equal(node.ItemSha256, recorded.ItemSha256[:]) || !bytes.Equal(node.ChainSha256, recorded.ChainSha256[:]) {
		return ErrRecordChainCorrupt
	}
	state.keyNodes[key] = node
	delete(state.preparedKeys, key)
	return nil
}

// Checks the writer's durable local queue before reading the verified vault.
// A missing or pruned body cannot prove a prepared work node was committed.
func (self *SidecarRecord) hasRecordedWorkNode(ctx context.Context, runId Id, recorded *sessionRecordedNode) (bool, error) {
	return self.findRecordedSessionNode(ctx, runId,
		func(_ *protocol.RecordHeader, node *protocol.SessionEntryBody) (bool, error) {
			if !bytes.Equal(node.GetNodeId(), recorded.NodeId[:]) {
				return false, nil
			}
			if !recorded.matches(node) {
				return false, ErrRecordChainCorrupt
			}
			return true, nil
		}, recorded.checkVaultNode, func() { testHookBarrier("session_journal.work_check.after_pending", runId.String()) })
}

// Checks the writer's authenticated pending entries and one complete verified
// vault view, or, of a run that the store was told nothing of, all that this
// device has of it (session_untold.go). A negative result requires an unchanged writer and vault snapshot.
// afterPending, where given, runs between the two reads; it holds the caller's
// barrier, whose name stays a literal the barrier inventory reads.
func (self *SidecarRecord) findRecordedSessionNode(ctx context.Context, runId Id,
	pendingMatch func(*protocol.RecordHeader, *protocol.SessionEntryBody) (bool, error),
	vaultMatch func(*SessionRunView, Id) (bool, error), afterPending func()) (bool, error) {
	reader := self.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return false, err
	}
	before, err := self.writer.workProofState(vaultId)
	if err != nil {
		return false, err
	}
	pending, err := self.writer.chain.Pending(vaultId)
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	if err != nil {
		return false, err
	}
	for _, entry := range pending {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		header, signed, err := recordSignedHeader(entry.Signed)
		if err != nil {
			return false, err
		}
		if RecordKind(header.Header.GetKind()) != RecordKindSessionEntry ||
			RecordSource(header.Header.GetSource()) != RecordSourceObserved ||
			!bytes.Equal(header.Header.GetRunId(), runId[:]) {
			continue
		}
		if !bytes.Equal(signed.GetSignerId(), self.writer.sidecarId[:]) ||
			bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
				bridge.SignedKeyAlgSigning, self.writer.identityPublicKey) != nil {
			return false, ErrRecordEntryRefused
		}
		node, err := self.pendingSessionWorkNode(header, entry)
		if err != nil {
			return false, err
		}
		if found, err := pendingMatch(header.Header, node); found || err != nil {
			return found, err
		}
	}
	if afterPending != nil {
		afterPending()
	}
	if view, isUntold, err := reader.untoldView(ctx, runId); isUntold {
		// the vault has nothing of the run, and this is all of it
		if err != nil && !errors.Is(err, ErrSessionRunUnknown) {
			return false, err
		}
		found, err := vaultMatch(view, self.writer.sidecarId)
		if found || err != nil {
			return found, err
		}
		if after, err := self.writer.workProofState(vaultId); err != nil || after != before {
			return false, cmp.Or(err, ErrHarnessWorkHistory)
		}
		return false, nil
	} else if err != nil {
		return false, err
	}
	view, err := reader.Open(ctx, vaultId, runId)
	if err != nil && !errors.Is(err, ErrSessionRunUnknown) {
		return false, err
	}
	if found, err := vaultMatch(view, self.writer.sidecarId); found || err != nil {
		return found, err
	}
	// Sync can succeed with a head it has not verified yet. Confirm absence
	// against one complete, stable snapshot of the local verified view.
	revision, complete := reader.record.reader.workProofRevision(vaultId)
	if !complete {
		return false, ErrHarnessWorkHistory
	}
	view, err = reader.view(vaultId, runId, 0)
	if err != nil && !errors.Is(err, ErrSessionRunUnknown) {
		return false, err
	}
	if found, err := vaultMatch(view, self.writer.sidecarId); found || err != nil {
		return found, err
	}
	endRevision, complete := reader.record.reader.workProofRevision(vaultId)
	after, err := self.writer.workProofState(vaultId)
	if err != nil {
		return false, err
	}
	if !complete || revision != endRevision || before.incomplete || after != before {
		return false, ErrHarnessWorkHistory
	}
	return false, nil
}

// An unchanged writer snapshot rules out a receipt moving between capture,
// spool, local pending journal and the vault during a negative lookup.
type sessionWorkProofState struct {
	head            RecordChainHead
	spoolGeneration uint64
	incomplete      bool
}

// Reads the writer under the same lock order as its landed check.
func (self *recordWriter) workProofState(logId Id) (sessionWorkProofState, error) {
	self.sealLock.RLock()
	defer self.sealLock.RUnlock()
	head, err := self.chain.Head(logId)
	if err != nil {
		return sessionWorkProofState{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return sessionWorkProofState{head: head, spoolGeneration: self.spoolGeneration,
		incomplete: self.capturePending || self.spool != nil && self.spoolBacklog}, nil
}

// The verified vault view's revision and completeness without copying its streams.
func (self *RecordReader) workProofRevision(logId Id) (uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if log := self.logs[logId]; log != nil {
		return log.searchRevision, log.complete
	}
	return 0, false
}

// Accepts only the exact receipt in this writer's verified vault history.
func (self *sessionRecordedNode) checkVaultNode(view *SessionRunView, writerId Id) (bool, error) {
	if view == nil {
		return false, nil
	}
	if node, ok := view.Node(self.NodeId); ok {
		if node.Invalid != nil {
			return false, node.Invalid
		}
		if node.Source != RecordSourceObserved || node.WriterSidecarId != writerId || !self.matches(node.Body) {
			return false, ErrRecordChainCorrupt
		}
		return true, nil
	}
	if view.unheld {
		return false, ErrHarnessWorkHistory
	}
	return false, nil
}

// Opens one of this writer's sealed session entries still in the record queue.
func (self *SidecarRecord) pendingSessionWorkNode(header *StoredRecordHeader, entry *RecordSealedEntry) (*protocol.SessionEntryBody, error) {
	if entry.bodyFile != nil {
		// Work receipts are small. This may be an unrelated entry whose body
		// can be judged by the vault once its push lands.
		return nil, nil
	}
	body, err := self.pendingBody(header, entry)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	node := &protocol.SessionEntryBody{}
	if err := proto.Unmarshal(body, node); err != nil {
		return nil, err
	}
	return node, nil
}

// A receipt's own record node and its two chain commitments match its preparation.
func (self *sessionRecordedNode) matches(node *protocol.SessionEntryBody) bool {
	return bytes.Equal(node.GetNodeId(), self.NodeId[:]) &&
		bytes.Equal(node.GetItemSha256(), self.ItemSha256[:]) && bytes.Equal(node.GetChainSha256(), self.ChainSha256[:])
}

// Keep a node's own links. A same_as points at another node for the
// bytes of the item alone, even when the two nodes named different files.
func sessionFileLinks(body *protocol.SessionEntryBody) []*protocol.FileLink {
	var links []*protocol.FileLink
	for _, link := range body.GetLinks() {
		links = append(links, proto.CloneOf(link))
	}
	return links
}
