// RECORD.md section 5.5's reader, on every leg: RecordReader.Sync reads a log's streams through RecordStreams, in
// stream order, and verifies each entry before anything shows it; Entries answers what it holds, each with its state.
//
//	1 push    the binding returns only pushes whose statements verify by §11.8's replay (RECORD-M3-12)
//	2 header  record_verify.go: the Signed verifies over its received bytes under the writer's identity key
//	3 right   record_verify.go: where the entry came in; then a known kind from a writer section 6.3 does not
//	          admit is ignored: a receipt-only depositor's anything but read, and a membership or key entry in a
//	          vault from another than its member's devices
//	4 chain   record_pins.go: copies, forks and gaps, kept and alarmed, never dropped
//	5 body    with its slot row: opened and its commitment recomputed; one that does not open or commit, or breaks
//	          its kind's caps, shows as invalid with its header standing; without its row, erased
//	6 kind    a known kind's body keeps its stored bytes, which the caller parses as its one message; an unknown kind
//	          is kept, verified and shown generically, never refused
//
// DESIGN-COMPUTE §24.5's session entries (CTXH-M11-02, D-CTXH-10): an entry whose RecordEntry sets body_apart holds
// its header at e/<n> and its sealed body alone at s/<n> of the same stream, in the same push or a later one. Steps 1
// to 4 take its header as any, so its writer's chain verifies seq by seq whatever its bodies; at step 5 its body is
//
//	deferred  its s/<n> file is in the stream and this reader has not fetched it
//	withheld  no s/<n> file stands yet: its writer still holds it, as at a cap (§24.10)
//	dropped   its writer's coverage names its seq in bodies_dropped, or its writer is revoked or removed
//
// none of which alarms or moves a chain, while a missing header is still a gap and a second at one seq a fork. A body
// file at s/<n> with no header at e/<n> in its push or an earlier one is ignored and raises bad_entry. FetchBodies
// fetches bodies on demand, for a run opened, continued, forked or exported (CTXH-M11-04, -05), holding each to its
// header's body_commitment as step 5 holds any: a match completes the entry, which reads live, and a mismatch shows it
// invalid and raises bad_entry. A reader whose FetchEveryBody says so, a log's mirror, fetches every body at each sync.
// The kind plays no part: a reader that knows neither kind still verifies the chains whole and shows such entries
// generically, their bodies deferred (RECORD.md section 5.7's format 1 row).
//
// A failure at steps 1 to 3 ignores the entry and raises bad_entry; a pin this state has not reached stops that
// stream's read at the push, to read again once it has. An ERASE read from the log's erasure ref, by a key it names or
// by its note's entries (record_erase.go), or an erasure entry naming an entry, erases every copy of it: its body goes
// from memory and its header and chain still verify. Bodies are held in memory only, so restarting reads the log
// again, and the pins (record_pins.go) say whether a stream wound back meanwhile. The states expired, archived and lost wait on BASE, retention (M6) and the checkpoint log (M6);
// nothing here sets them yet.
//
// A search view of a log (search_member_scan.go) opens on the log as its last sync left it, waiting out a sync or a
// body fetch that is reading it (viewSynced), and reads on while the log's search revision stands. The revision rises
// with each change to what such a view reads, and with each erasure or expiry noted. A sync that reads nothing new
// leaves it, and so ends no view (D-MCP-25, QD-1718).
//
// Safe for concurrent use: one Sync a log at a time, and Entries any time. Barriers, keyed by the log:
// record.sync.before once a sync has marked the log incomplete and before it reads, record.read.before and .after
// around a stream's read, and record.view.wait where a search view finds the log being read and waits.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What an entry is now (RECORD.md section 5.5's states row).
type RecordEntryState string

const (
	RecordEntryLive RecordEntryState = "live"
	// An ERASE named a key of a copy, or an erasure entry named it: the header is kept.
	RecordEntryErased RecordEntryState = "erased"
	// Past keep_days and erased; after BASE and GC only its push statement and any checkpoint leaf remain.
	RecordEntryExpired RecordEntryState = "expired"
	// Past keep_days with archive set (section 8).
	RecordEntryArchived RecordEntryState = "archived"
	// A later branch of a writer's fork.
	RecordEntryForked RecordEntryState = "forked"
	// A checkpoint leaf with no entry, after a site loss.
	RecordEntryLost RecordEntryState = "lost"
	// DESIGN-COMPUTE §24.5's body-apart entry, its header verified: its body's s/<n> file is in the stream, not fetched.
	RecordEntryDeferred RecordEntryState = "deferred"
	// No s/<n> file stands for its body yet: its writer holds it.
	RecordEntryWithheld RecordEntryState = "withheld"
	// Its writer's coverage names its seq in bodies_dropped, or its writer is revoked or removed: the body never comes.
	RecordEntryDropped RecordEntryState = "dropped"
)

// ErasureBody.reason's value for expiry under a retention policy, RecordErasureReasonRetention of record_erase.go,
// which no ios_extension leg links: a format value.
const recordErasureReasonExpiry uint32 = 2

// Whether the entry's key is gone for good, by a person's erasure or by expiry: the header is all that is left.
func (self RecordEntryState) KeyGone() bool {
	return self == RecordEntryErased || self == RecordEntryExpired
}

// Whether a body-apart entry's body is not held here (deferred, withheld or dropped): its header stands, verified, and
// none of these alarms.
func (self RecordEntryState) BodyAway() bool {
	return self == RecordEntryDeferred || self == RecordEntryWithheld || self == RecordEntryDropped
}

var (
	// This sidecar does not read the log (§8.6).
	ErrRecordNotReader = errors.New("record log not read by this sidecar")
)

// One place an entry sits.
type RecordEntryCopy struct {
	StreamSidecarId Id
	Version         uint64
	Path            string
	SlotId          Id
	KeyIndex        uint32
	// The pin the push holding this copy declared, and evs's time_ms for that push: where §16.11's card and repo file
	// rules judge an announce entry (the M6 carrier row's "the entry's push's auth pin standing for at").
	AuthPin    *bridge.AuthPin
	TimeMillis int64
	// A body-apart copy's body file, s/<n> of its stream, and the version that created it; 0 while none stands.
	BodyPath    string
	BodyVersion uint64
	// That body file's padded size as the listing states it, fetched or not (DESIGN-COMPUTE §24.10's storage view).
	BodyByteCount uint64
}

// One verified entry, as a reader holds it.
type RecordReadEntry struct {
	LogId   Id
	EntryId Id
	Header  *StoredRecordHeader
	// The header's Signed as stored, which header_sha256 covers.
	SignedBytes []byte
	Leaf        [sha256.Size]byte
	State       RecordEntryState
	// The body as stored, opened and committed to; nil without its key, while invalid, once erased, and while it
	// stays in BodyBlob.
	Body []byte
	// The body as stored where what its commitment covers passes SidecarRecordSettings.ReadBodyByteCount: a view of
	// CommittedBlob, streamed through its open, its commitment, its kind's caps and an agent signature's hash and
	// never held whole (owner decision 815's follow-up 17; D-RECORD-17). Nil where Body holds it.
	BodyBlob BlobSource
	// What the commitment covers, past ReadBodyByteCount: the opened plaintext in a Blob, in the record's store's
	// scratch past its budget, which the reader owns and closes at the entry's erasure; a clone shares it. Nil where
	// Body and Sealed hold it.
	CommittedBlob *Blob
	// The salt body_commitment opens with, held with Body and gone with it: what a disclosure packet or an export
	// with bodies carries beside the body (RECORD.md sections 9 and 11). Never a key.
	Salt []byte
	// The body did not open, did not commit, or broke its kind's caps: shown as invalid, its header standing.
	BodyInvalid bool
	// RecordEntry.version as stored, an absent one reading 1.
	Version uint32
	// What body_commitment opens with where that is not Body: an agent-signed entry's AgentSignedBody as stored, at
	// version 2 or 3, and the sealed plaintext of an entry whose version this reader does not know. Nil for version 1,
	// and gone with Body.
	Sealed []byte
	// A version this reader does not know: the entry is kept, its header verified and its body shown generically, so
	// Body is nil and nothing parses Sealed (RECORD.md section 5.3's agent key row, for the versions after it).
	BodyGeneric bool
	// What an agent-signed entry's agent signature came to, at version 2 or 3 (RECORD-M6-04, D-RECORD-17); empty for
	// version 1, whose agent is the writer's word alone.
	AgentProvenance RecordAgentProvenance
	// The header's tainted: reading its text taints the reader's run first (§16.6, I-9).
	Flagged bool
	// The entry's RecordEntry set body_apart (DESIGN-COMPUTE §24.5): its body sits at s/<n>, fetched on demand.
	BodyApart bool
	// time_ms of the earliest push holding a copy, which evs bounds where time_millis is the writer's word.
	PushTimeMillis int64
	// time_millis more than TimeSkewTimeout past the push time.
	Skewed bool
	// Every copy, first read first.
	Copies []*RecordEntryCopy
}

// A copy, sharing nothing with the reader's.
func (self *RecordReadEntry) clone() *RecordReadEntry {
	clone := *self
	clone.SignedBytes = bytes.Clone(self.SignedBytes)
	clone.Body = bytes.Clone(self.Body)
	clone.Salt = bytes.Clone(self.Salt)
	clone.Sealed = bytes.Clone(self.Sealed)
	clone.Copies = nil
	for _, entryCopy := range self.Copies {
		copied := *entryCopy
		if entryCopy.AuthPin != nil {
			copied.AuthPin = &bridge.AuthPin{Version: entryCopy.AuthPin.GetVersion(), Chain: bytes.Clone(entryCopy.AuthPin.GetChain())}
		}
		clone.Copies = append(clone.Copies, &copied)
	}
	return &clone
}

// The kind, as the header carries it.
func (self *RecordReadEntry) Kind() RecordKind {
	return self.Header.Kind()
}

// CommittedBody's bytes as a source, whole or in CommittedBlob: what an opening, a packet or an export streams past
// ReadBodyByteCount. Nil without the key and once erased.
func (self *RecordReadEntry) CommittedSource() BlobSource {
	if self.CommittedBlob != nil {
		return self.CommittedBlob
	}
	if committed := self.CommittedBody(); committed != nil {
		return BlobOf(committed)
	}
	return nil
}

// The body as stored as a source, whole or in BodyBlob. Nil where neither holds it.
func (self *RecordReadEntry) BodySource() BlobSource {
	if self.BodyBlob != nil {
		return self.BodyBlob
	}
	if self.Body != nil {
		return BlobOf(self.Body)
	}
	return nil
}

// The body as stored, whole: Body, or BodyBlob read whole for a caller that parses it as a message anyway, such as
// session_reader.go's pieces. Nil where neither holds it or the blob's read fails.
func (self *RecordReadEntry) BodyBytes() []byte {
	if self.BodyBlob == nil {
		return self.Body
	}
	body, err := RecordStreamBytes(self.BodyBlob)
	if err != nil {
		return nil
	}
	return body
}

// The bytes body_commitment opens with beside Salt (§16.8's disclosure row): the body as stored, and for an
// agent-signed entry, version 2 or 3, the AgentSignedBody holding it. What an Opening, a packet or an export with bodies carries; nil without the
// key and once erased. The reader's own bytes: a caller copies before it keeps them.
func (self *RecordReadEntry) CommittedBody() []byte {
	if self.Sealed != nil {
		return self.Sealed
	}
	return self.Body
}

// What a reader makes of the agent signature inside an agent-signed entry, version 2 or 3 (RECORD.md section 5.3's
// agent key row, QD-159, D-RECORD-17).
type RecordAgentProvenance string

const (
	// No certificate rode in the body, so nothing can be checked: the agent is the writer's word, never verified.
	RecordAgentProvenanceAsserted RecordAgentProvenance = "agent_asserted"
	// The certificate verified under the writer's identity key and named the entry's agent, the entry fell inside its
	// life, and the subkey's signature over log_id, entry_id and the body, or the body's SHA-256 at version 3, verified
	// under its version's tag.
	RecordAgentProvenanceVerified RecordAgentProvenance = "verified"
	// A certificate or signature that does not verify, or a body naming another agent than its header: never
	// attributed, and alarmed bad_entry. The body stands on the writer's own signature.
	RecordAgentProvenanceInvalid RecordAgentProvenance = "invalid"
)

// What opening an agent-signed entry's sealed plaintext takes.
type recordAgentBodyOpenArgs struct {
	header *StoredRecordHeader
	// the sealed plaintext, opened and committed to
	sealed []byte
	// the same as a source, for the streamed hook, and the bounds it reads with
	committed BlobSource
	read      *SidecarRecordSettings
	// RecordEntry.version, 2 or 3, which says what the subkey signed and under which tag (D-RECORD-17)
	version uint32
	// the header is verified before it comes here: its double signature is what vouches for the AgentCert in the
	// body (owner decision 821), so no key is needed
	settings *SidecarAgentSubkeySettings
}

// Opens an agent-signed entry's AgentSignedBody, at version 2 or 3: the kind's body as stored and what its agent
// signature came to, or an error for bytes that are no AgentSignedBody (record_agent_body.go sets it). Nil on a leg
// that links no agent provenance, the ios_extension legs, where such an entry shows generically, as a version the
// reader does not know.
var recordAgentBodyOpener func(args *recordAgentBodyOpenArgs) ([]byte, RecordAgentProvenance, error)

// recordAgentBodyOpener of args.committed as a source: the kind's body a view of it, its version-3 hash streamed
// (RecordAgentBodyOpenSource). Nil where recordAgentBodyOpener is.
var recordAgentBodyStreamOpener func(args *recordAgentBodyOpenArgs) (*RecordAgentBodySource, error)

// What a RecordReader reads with.
type RecordReaderArgs struct {
	SidecarId Id
	// The record component's sealed directory, for the pins.
	Store    SidecarStore
	Streams  func() RecordStreams
	Auth     func() RecordAuthView
	Alarm    func(alarm *RecordAlarm)
	Clock    Clock
	Settings *SidecarRecordSettings
	Log      Logger
	// A push pin before what the state retains is judged at the state itself, its chain value taken as §11.9's first
	// pin, as §16.11's repo file row judges a position older than the reader's retention point; false refuses such an
	// entry. The team directory's reader sets it (RecordEntryArrival.UnretainedAtHead), so a device that starts past
	// a repo item's push still reads it, and the directory's fold holds each kind to its own rule after.
	UnretainedAtHead bool
	// The bound an agent subkey's certificate is held to in an agent-signed entry (§5.5); nil is the format's default.
	AgentSubkeys *SidecarAgentSubkeySettings
	// Whether this reader fetches every body-apart entry's body of logId at each sync (DESIGN-COMPUTE §24.5): a log's
	// mirror's, which holds them all. Nil fetches only what FetchBodies asks.
	FetchEveryBody func(logId Id) bool
}

// The logs this sidecar reads, as verified so far.
type RecordReader struct {
	sidecarId Id
	chain     *RecordChainStore
	// RecordReaderArgs.Store, whose scratch a body past ReadBodyByteCount opens into
	store    SidecarStore
	streams  func() RecordStreams
	auth     func() RecordAuthView
	alarm    func(alarm *RecordAlarm)
	clock    Clock
	settings *SidecarRecordSettings
	log      Logger
	// RecordReaderArgs.UnretainedAtHead
	unretainedAtHead bool
	agentSubkeys     *SidecarAgentSubkeySettings
	// RecordReaderArgs.FetchEveryBody, which SetFetchEveryBody may set later; read under stateLock
	fetchEveryBody func(logId Id) bool

	stateLock sync.Mutex
	logs      map[Id]*recordReadLog
	// run after each sync that pinned, with the log's sync lock held and no state lock: the verifiable log's monitor
	// (RECORD.md section 10.2's monitor row)
	syncHooks []func(ctx context.Context, logId Id)
}

// One leaf a push holds, in its place in the push.
type RecordReadPushLeaf struct {
	Leaf [sha256.Size]byte
	Kind RecordKind
}

// One committed push of a stream as this reader verified it: the leaves of the entries it kept, in §16.8's order
// within the push, copies of entries another stream holds among them.
type RecordReadPush struct {
	Version    uint64
	TimeMillis int64
	// C_v, as the binding stated it; empty when it stated none.
	Chain  []byte
	Leaves []RecordReadPushLeaf
}

// One stream of a log as read: what RECORD.md section 10.1's batches are cut from and judged against.
type RecordReadStream struct {
	StreamSidecarId Id
	// The ref's id, zero when the binding stated none.
	RefId  Id
	Pushes []*RecordReadPush
}

// One log as read.
type recordReadLog struct {
	// Rises with each change to what a search view of the log reads (searchChangedWithLock), under the reader's state
	// lock and with the change: an entry or a copy read, a state, body or erasure change, a stream's ref or pushes, a
	// stream found wound back. A sync that changes none of them leaves it.
	searchRevision uint64
	logId          Id
	// one Sync at a time
	syncLock sync.Mutex

	// the reader's stateLock guards the rest
	pins           *recordPins
	streamVersions map[Id]uint64
	leafEntries    map[[sha256.Size]byte]*RecordReadEntry
	ordered        []*RecordReadEntry
	writerChains   map[Id]*recordReadChain
	erasureVersion uint64
	erasedKeys     map[RecordSlotKey]bool
	erasedEntryIds map[Id]bool
	// the erased entries an erasure of reason 2 named: they read expired (record_retention.go)
	expiredEntryIds map[Id]bool
	// each stream's ref id and verified pushes, in version order
	streamRefIds map[Id]Id
	streamPushes map[Id][]*RecordReadPush
	// the last sync read every stream to its head
	complete bool
	// each stream's body-apart entries by their e/<n> counter, which a body file at s/<n> completes
	streamCounterEntries map[Id]map[uint64]*RecordReadEntry
	// each writer's seqs whose bodies its coverage says its spool dropped (DESIGN-COMPUTE §24.10)
	writerDroppedRanges map[Id][]*protocol.SeqRange
}

// A reader over args, reading nothing until its first Sync. Store is required; nil settings are the defaults.
func NewRecordReader(args *RecordReaderArgs) *RecordReader {
	settings := args.Settings
	if settings == nil {
		settings = defaultSidecarRecordSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	streams := args.Streams
	if streams == nil {
		streams = func() RecordStreams { return RecordStreamsUnavailable{} }
	}
	auth := args.Auth
	if auth == nil {
		auth = func() RecordAuthView { return RecordAuthUnavailable{} }
	}
	agentSubkeys := args.AgentSubkeys
	if agentSubkeys == nil {
		agentSubkeys = DefaultSidecarAgentSubkeySettings()
	}
	return &RecordReader{
		sidecarId: args.SidecarId,
		chain:     NewRecordChainStore(args.Store, args.SidecarId),
		store:     args.Store,
		streams:   streams,
		auth:      auth,
		alarm:     args.Alarm,
		clock:     clockOrReal(args.Clock),
		settings:  settings,
		log:       log,
		logs:      map[Id]*recordReadLog{},

		unretainedAtHead: args.UnretainedAtHead,
		agentSubkeys:     agentSubkeys,
		fetchEveryBody:   args.FetchEveryBody,
	}
}

// Sets which logs this reader fetches every body of at each sync, as a mirror holds them (RecordReaderArgs.FetchEveryBody).
func (self *RecordReader) SetFetchEveryBody(fetchEveryBody func(logId Id) bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fetchEveryBody = fetchEveryBody
}

// The authorization state now, failing closed.
func (self *RecordReader) authNow() RecordAuthView {
	if auth := self.auth(); auth != nil {
		return auth
	}
	return RecordAuthUnavailable{}
}

// One alarm through the record's sink.
func (self *RecordReader) raise(reason SidecarRecordAlarm, logId Id, sidecarId *Id) {
	if self.alarm != nil {
		self.alarm(&RecordAlarm{Reason: reason, LogId: logId, SidecarId: sidecarId})
	}
}

// The log's state, made on first use.
func (self *RecordReader) readLog(logId Id) *recordReadLog {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		log = &recordReadLog{
			logId:           logId,
			streamVersions:  map[Id]uint64{},
			leafEntries:     map[[sha256.Size]byte]*RecordReadEntry{},
			writerChains:    map[Id]*recordReadChain{},
			erasedKeys:      map[RecordSlotKey]bool{},
			erasedEntryIds:  map[Id]bool{},
			expiredEntryIds: map[Id]bool{},
			streamRefIds:    map[Id]Id{},
			streamPushes:    map[Id][]*RecordReadPush{},

			streamCounterEntries: map[Id]map[uint64]*RecordReadEntry{},
			writerDroppedRanges:  map[Id][]*protocol.SeqRange{},
		}
		self.logs[logId] = log
	}
	return log
}

// Reads what logId holds past what this reader has read: every stream, then the erasures, then the chains' timeouts
// and the pins. The first failure to read a stream stops this sync, keeping what it verified.
func (self *RecordReader) Sync(ctx context.Context, logId Id) error {
	log := self.readLog(logId)
	log.syncLock.Lock()
	defer log.syncLock.Unlock()
	auth := self.authNow()
	if !auth.Reads(logId, self.sidecarId) {
		return fmt.Errorf("%w: %s", ErrRecordNotReader, logId)
	}
	if log.pins == nil {
		pins, err := readRecordPins(self.chain, logId)
		if err != nil {
			return err
		}
		log.pins = pins
	}
	streams := self.streams()
	heads, err := streams.Streams(ctx, logId)
	if err != nil {
		return err
	}
	slices.SortFunc(heads, func(a *RecordStreamHead, b *RecordStreamHead) int { return a.SidecarId.Cmp(b.SidecarId) })
	hookKey := recordChainIdText(logId)
	complete := true
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// what a view reads changes only where this sync changes it (the file header's search row)
		log.complete = false
	}()
	testHookBarrier("record.sync.before", hookKey)
	for _, head := range heads {
		readVersion := func() uint64 {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if head.RefId != (Id{}) && log.streamRefIds[head.SidecarId] != head.RefId {
				log.streamRefIds[head.SidecarId] = head.RefId
				log.searchChangedWithLock()
			}
			return log.streamVersions[head.SidecarId]
		}()
		if head.Version < max(readVersion, log.pins.streamVersions[head.SidecarId]) {
			// evs holds less of this stream than this device already read: a lost read, which ends every search view
			// of the log (D-MCP-25)
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				log.searchChangedWithLock()
			}()
			streamId := head.SidecarId
			self.raise(SidecarRecordAlarmChainFork, logId, &streamId)
			complete = false
			continue
		}
		if head.Version == readVersion {
			continue
		}
		testHookBarrier("record.read.before", hookKey)
		versions, err := streams.ReadStream(ctx, logId, head.SidecarId, readVersion)
		testHookBarrier("record.read.after", hookKey)
		if err != nil {
			return err
		}
		ahead, err := func() (bool, error) {
			// each entry a blob the read gave, closed once read (record_seam.go's file header)
			defer CloseRecordStreamVersions(versions)
			for _, version := range versions {
				if version.Version <= readVersion {
					continue
				}
				ahead, err := self.readVersion(ctx, streams, auth, log, head.SidecarId, version)
				if err != nil || ahead {
					return ahead, err
				}
				readVersion = version.Version
				func() {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					log.streamVersions[head.SidecarId] = readVersion
				}()
			}
			return false, nil
		}()
		if err != nil {
			return err
		}
		if ahead {
			complete = false
		}
	}
	if err := self.readErasures(ctx, streams, log); err != nil {
		return err
	}
	self.checkChains(auth, log)
	self.checkBodies(auth, log)
	if err := self.pin(log); err != nil {
		return err
	}
	fetchEveryBody := func() func(logId Id) bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.fetchEveryBody
	}()
	if fetchEveryBody != nil && fetchEveryBody(logId) {
		if _, err := self.fetchBodiesWithLock(ctx, streams, log, nil); err != nil {
			return err
		}
	}
	hooks := func() []func(ctx context.Context, logId Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		log.complete = complete
		return slices.Clone(self.syncHooks)
	}()
	for _, hook := range hooks {
		hook(ctx, logId)
	}
	return nil
}

// Runs hook after each sync of a log that pinned, on the syncing goroutine, with that log's sync lock held: a hook
// reads this reader and never syncs it, nor opens a search view of the log (viewSynced), which would wait on that lock.
func (self *RecordReader) addSyncHook(hook func(ctx context.Context, logId Id)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.syncHooks = append(self.syncHooks, hook)
}

// Runs view on logId as its last sync left it, nil for a log this reader has never read, with the log's sync lock and
// the reader's state lock held: once the sync or body fetch now reading the log ends, so a search view never opens on
// a log read halfway and takes it for one unread (the file header's search row; QD-1718). ctx's error, view unrun,
// where ctx ends first. Where there is a wait, bound, unless nil, gives the context that ends it and a release run after
// (search_sync_wait.go). view only reads the log, and never calls this reader.
func (self *RecordReader) viewSynced(ctx context.Context, logId Id, bound func(ctx context.Context) (context.Context, func()), view func(log *recordReadLog)) error {
	log := func() *recordReadLog {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.logs[logId]
	}()
	if log == nil {
		view(nil)
		return nil
	}
	if !log.syncLock.TryLock() {
		testHookBarrier("record.view.wait", recordChainIdText(logId))
		if bound != nil {
			waitCtx, release := bound(ctx)
			defer release()
			ctx = waitCtx
		}
		if err := recordLockContext(ctx, &log.syncLock); err != nil {
			return err
		}
	}
	defer log.syncLock.Unlock()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	view(log)
	return nil
}

// Takes lock once its holder lets it go, or answers ctx's error where ctx ends first; the lock, taken after that, goes
// back at once. The goroutine waiting for it ends as the holder lets go.
func recordLockContext(ctx context.Context, lock *sync.Mutex) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	locked := make(chan struct{})
	go func() {
		lock.Lock()
		close(locked)
	}()
	select {
	case <-locked:
		return nil
	case <-ctx.Done():
		go func() {
			<-locked
			lock.Unlock()
		}()
		return ctx.Err()
	}
}

// The log's streams as read, by stream id, each push a copy, and whether the last sync read every stream to its
// head: false while a push waits on a pin this state has not reached, or a stream wound back.
func (self *RecordReader) Streams(logId Id) ([]*RecordReadStream, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil, false
	}
	streams := []*RecordReadStream{}
	for streamId, pushes := range log.streamPushes {
		stream := &RecordReadStream{StreamSidecarId: streamId, RefId: log.streamRefIds[streamId]}
		for _, push := range pushes {
			stream.Pushes = append(stream.Pushes, &RecordReadPush{
				Version: push.Version, TimeMillis: push.TimeMillis, Chain: bytes.Clone(push.Chain), Leaves: slices.Clone(push.Leaves),
			})
		}
		streams = append(streams, stream)
	}
	slices.SortFunc(streams, func(a *RecordReadStream, b *RecordReadStream) int { return a.StreamSidecarId.Cmp(b.StreamSidecarId) })
	return streams, log.complete
}

// The entries of kinds read at or after index from of the log's read order, each a copy, and the index to ask from
// next: how a follower of a few kinds reads on without copying the log.
func (self *RecordReader) EntriesOfKinds(logId Id, from int, kinds ...RecordKind) ([]*RecordReadEntry, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil, 0
	}
	entries := []*RecordReadEntry{}
	for _, entry := range log.ordered[min(max(from, 0), len(log.ordered)):] {
		if slices.Contains(kinds, entry.Kind()) {
			entries = append(entries, entry.clone())
		}
	}
	return entries, len(log.ordered)
}

// The entry read with leaf, false for none.
func (self *RecordReader) EntryOfLeaf(logId Id, leaf [sha256.Size]byte) (*RecordReadEntry, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil, false
	}
	entry, held := log.leafEntries[leaf]
	if !held {
		return nil, false
	}
	return entry.clone(), true
}

// Verifies one push's entries in §16.8's order and keeps what passes. True when the push's pin is ahead of this
// state, and the stream's read stops before it.
func (self *RecordReader) readVersion(ctx context.Context, streams RecordStreams, auth RecordAuthView, log *recordReadLog, streamId Id, version *RecordStreamVersion) (bool, error) {
	type arrived struct {
		fields   *recordEntryFields
		verified *RecordVerifiedHeader
		path     string
	}
	arrivals := []*arrived{}
	for _, streamEntry := range version.Entries {
		// a small entry, parsed: read whole here, one at a time (record_seam.go's file header)
		entryBytes, err := RecordStreamBytes(streamEntry.Entry)
		if err != nil {
			return false, err
		}
		fields := &recordEntryFields{}
		if err := fields.parse(entryBytes); err != nil {
			self.raise(SidecarRecordAlarmBadEntry, log.logId, &streamId)
			continue
		}
		arrival := &RecordEntryArrival{StreamSidecarId: streamId, PushPin: version.AuthPin, UnretainedAtHead: self.unretainedAtHead}
		verified, err := VerifyRecordEntry(auth, log.logId, fields.signed, arrival)
		if errors.Is(err, ErrRecordAuthAhead) {
			return true, nil
		}
		if err != nil {
			writerId := streamId
			if header, _, parseErr := recordSignedHeader(fields.signed); parseErr == nil {
				writerId = recordIdOf(header.Header.GetWriterSidecarId())
			}
			if self.log.V(1).Enabled() {
				self.log.Infof("[record]an entry in log %s refused: %s", log.logId, err)
			}
			self.raise(SidecarRecordAlarmBadEntry, log.logId, &writerId)
			continue
		}
		arrivals = append(arrivals, &arrived{fields: fields, verified: verified, path: streamEntry.Path})
	}
	slices.SortStableFunc(arrivals, func(a *arrived, b *arrived) int {
		return RecordCompareInPush(a.verified.Header, b.verified.Header)
	})
	slotRows := map[uint32][]byte{}
	slotRead := false
	push := &RecordReadPush{Version: version.Version, TimeMillis: version.TimeMillis, Chain: bytes.Clone(version.Chain)}
	for _, arrival := range arrivals {
		header := arrival.verified.Header
		writerId := recordIdOf(header.Header.GetWriterSidecarId())
		if !self.kindAdmitted(auth, log.logId, writerId, header) {
			self.raise(SidecarRecordAlarmBadEntry, log.logId, &writerId)
			continue
		}
		push.Leaves = append(push.Leaves, RecordReadPushLeaf{Leaf: header.LeafHash(), Kind: header.Kind()})
		entryCopy := &RecordEntryCopy{
			StreamSidecarId: streamId, Version: version.Version, Path: arrival.path, KeyIndex: arrival.fields.keyIndex,
			TimeMillis: version.TimeMillis,
		}
		if version.AuthPin != nil {
			entryCopy.AuthPin = &bridge.AuthPin{Version: version.AuthPin.GetVersion(), Chain: bytes.Clone(version.AuthPin.GetChain())}
		}
		if len(arrival.fields.keySlotId) == len(Id{}) {
			entryCopy.SlotId = Id(arrival.fields.keySlotId)
		}
		leaf := header.LeafHash()
		held := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			entry, ok := log.leafEntries[leaf]
			if ok {
				// a copy: shown once, every copy's place kept, the earlier push time standing
				entry.Copies = append(entry.Copies, entryCopy)
				entry.PushTimeMillis = min(entry.PushTimeMillis, version.TimeMillis)
				if log.erasedKeys[RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}] {
					recordEraseEntryWithLock(entry)
				}
				log.searchChangedWithLock()
			}
			return ok
		}()
		if held {
			if arrival.fields.bodyApart {
				func() {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					if entry, ok := log.leafEntries[leaf]; ok {
						log.noteBodyApartWithLock(streamId, entryCopy, entry)
						log.searchChangedWithLock()
					}
				}()
			}
			continue
		}
		entry := &RecordReadEntry{
			LogId:          log.logId,
			EntryId:        recordIdOf(header.Header.GetEntryId()),
			Header:         header,
			SignedBytes:    arrival.verified.SignedBytes,
			Leaf:           leaf,
			State:          RecordEntryLive,
			Flagged:        header.Header.GetTainted(),
			PushTimeMillis: version.TimeMillis,
			Copies:         []*RecordEntryCopy{entryCopy},
		}
		skew := self.settings.TimeSkewTimeout
		entry.Skewed = time.Duration(header.Header.GetTimeMillis()-version.TimeMillis)*time.Millisecond > skew
		if arrival.fields.bodyApart {
			// DESIGN-COMPUTE §24.5: its body is apart at s/<n>, fetched on demand, so neither its key row nor its body
			// is read now; until a body file stands, its writer holds it
			entry.BodyApart = true
			entry.Version = max(arrival.fields.version, recordEntryVersion)
			entry.State = RecordEntryWithheld
		} else {
			if entryCopy.SlotId != (Id{}) && !slotRead {
				slot, err := streams.ReadSlot(ctx, log.logId, version.SlotId)
				if err == nil {
					for _, row := range slot.Rows {
						slotRows[row.KeyIndex] = row.Row
					}
				} else if code, ok := RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
					return false, err
				}
				slotRead = true
			}
			if err := self.openBody(log.logId, writerId, entry, arrival.fields, BlobOf(arrival.fields.sealedBody), slotRows, entryCopy.SlotId == version.SlotId); err != nil {
				return false, err
			}
		}
		self.chainEntry(auth, log, writerId, entry)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if log.erasedEntryIds[entry.EntryId] || log.erasedKeys[RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}] {
				recordEraseEntryWithLock(entry)
			}
			if entry.State == RecordEntryErased && log.expiredEntryIds[entry.EntryId] {
				entry.State = RecordEntryExpired
			}
			log.leafEntries[leaf] = entry
			log.ordered = append(log.ordered, entry)
			if entry.BodyApart {
				log.noteBodyApartWithLock(streamId, entryCopy, entry)
			}
			log.searchChangedWithLock()
		}()
		if entry.Kind() == RecordKindErasure && entry.Body != nil {
			self.applyErasureEntry(log, entry)
		}
		if entry.Kind() == RecordKindCoverage && entry.Body != nil {
			self.applyCoverageEntry(log, writerId, entry)
		}
	}
	// a body file completes the header at its n in this stream, from this push or an earlier one
	orphans := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		orphans := log.takeBodyFilesWithLock(streamId, version)
		if orphans < len(version.Bodies) {
			log.searchChangedWithLock()
		}
		return orphans
	}()
	for range orphans {
		self.raise(SidecarRecordAlarmBadEntry, log.logId, &streamId)
	}
	// only a push read whole counts: one cut by a failed slot read is read again
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.streamPushes[streamId] = append(log.streamPushes[streamId], push)
	log.searchChangedWithLock()
	return false, nil
}

// Section 6.3's writer column where it narrows what step 3 admits: a receipt-only depositor files read entries of
// source observed alone, and a vault's membership and key entries come only from its own member's devices.
func (self *RecordReader) kindAdmitted(auth RecordAuthView, logId Id, writerId Id, header *StoredRecordHeader) bool {
	kind := header.Kind()
	if recordProgramKind(kind) {
		// VerifyRecordEntry already checked the member and vault at this direct push's authenticated pin.
		return true
	}
	judged, err := auth.AtPosition(max(header.Header.GetPolicyVersion(), 1))
	if err != nil {
		judged = auth
	}
	if judged.ReceiptOnly(logId, writerId) {
		return kind == RecordKindRead && RecordSource(header.Header.GetSource()) == RecordSourceObserved
	}
	if kind == RecordKindMembership || kind == RecordKindKey {
		memberId, ok := judged.Member(writerId)
		if !ok {
			return false
		}
		if vaultId, ok := judged.Vault(memberId); ok && vaultId != logId {
			// a vault's own: another member's device never writes there (owner decision 126)
			return !recordLogIsAVault(judged, logId)
		}
	}
	return true
}

// Whether logId is some member's vault in this state, so its membership and key entries come from that member alone.
func recordLogIsAVault(auth RecordAuthView, logId Id) bool {
	// RecordAuthView answers a member's vault, not a vault's member: a log that is not the team's is read as a vault
	logs := auth.Logs()
	return (logs.TeamRecordId == nil || *logs.TeamRecordId != logId) && (logs.DirectoryId == nil || *logs.DirectoryId != logId) &&
		!slices.Contains(logs.LedgerIds, logId)
}

// Step 5: opens the body with its slot row and holds it to its commitment and its kind's caps. A row this push's slot
// object does not hold is a key gone: the entry shows erased. The body streams through its open into a Blob
// (RecordOpenStream), an agent-signed one through its framing and its hash (RecordAgentBodyOpenSource), and what its
// commitment covers is held in Body and Sealed up to ReadBodyByteCount and in BodyBlob and CommittedBlob past it, so
// no body is whole here past the working set (owner decision 815's follow-up 17). An error is a read or a write of the
// store that failed, which leaves the entry as it came; every refusal of the body is the entry's, BodyInvalid.
func (self *RecordReader) openBody(logId Id, writerId Id, entry *RecordReadEntry, fields *recordEntryFields, sealedBody BlobSource, slotRows map[uint32][]byte, inThisSlot bool) error {
	row, ok := slotRows[fields.keyIndex]
	if !ok || !inThisSlot {
		entry.State = RecordEntryErased
		return nil
	}
	invalid := func(alarm SidecarRecordAlarm) error {
		entry.BodyInvalid = true
		self.raise(alarm, logId, &writerId)
		return nil
	}
	key, salt, err := RecordSlotRowSplit(row)
	if err != nil {
		return invalid(SidecarRecordAlarmBadEntry)
	}
	committed, err := RecordOpenStream(entry.Header, sealedBody, key, salt, self.store, NewBlobBudget(int64(self.settings.ReadBodyByteCount)))
	clear(key)
	if err != nil {
		clear(salt)
		if errors.Is(err, ErrRecordBodyInvalid) {
			return invalid(SidecarRecordAlarmBadEntry)
		}
		return err
	}
	held := false
	defer func() {
		if !held {
			committed.Close()
		}
	}()
	version := max(fields.version, recordEntryVersion)
	var body BlobSource = committed
	var provenance RecordAgentProvenance
	switch {
	case version == recordEntryVersion:
	case recordEntryVersionAgentSigned(version) && recordAgentBodyStreamOpener != nil:
		// the agent's subkey signed inside the body, as its version says: the kind's message is the
		// AgentSignedBody's body
		opened, openErr := recordAgentBodyStreamOpener(&recordAgentBodyOpenArgs{
			header: entry.Header, committed: committed, version: version, settings: self.agentSubkeys, read: self.settings,
		})
		if openErr != nil && !errors.Is(openErr, ErrRecordBodyInvalid) {
			clear(salt)
			return openErr
		}
		if openErr != nil {
			clear(salt)
			entry.Version = version
			return invalid(SidecarRecordAlarmBadEntry)
		}
		if opened.Provenance == RecordAgentProvenanceInvalid {
			// never attributed; the body stands on the writer's own signature over its commitment
			self.raise(SidecarRecordAlarmBadEntry, logId, &writerId)
		}
		body, provenance = opened.Body, opened.Provenance
	default:
		// a version this reader does not know: kept, its header verified, its body shown generically
		entry.Version = version
		entry.Salt = salt
		entry.BodyGeneric = true
		if committed.Size() <= int64(self.settings.ReadBodyByteCount) {
			sealed, err := RecordStreamBytes(committed)
			if err != nil {
				entry.Salt = nil
				entry.BodyGeneric = false
				clear(salt)
				return err
			}
			entry.Sealed = sealed
			return nil
		}
		entry.CommittedBlob = committed
		held = true
		return nil
	}
	entry.Version = version
	if committed.Size() <= int64(self.settings.ReadBodyByteCount) {
		whole, err := RecordStreamBytes(committed)
		if err != nil {
			clear(salt)
			return err
		}
		inner := whole
		var sealed []byte
		if version != recordEntryVersion {
			// the body is a view of the AgentSignedBody's bytes, read again from them
			inner, err = RecordStreamBytes(body)
			if err != nil {
				clear(whole)
				clear(salt)
				return err
			}
			sealed = whole
		}
		if capErr := RecordBodyValidateStored(entry.Kind(), inner); capErr != nil {
			clear(inner)
			clear(sealed)
			clear(salt)
			return invalid(SidecarRecordAlarmOverCap)
		}
		entry.Body = inner
		entry.Sealed = sealed
		entry.Salt = salt
		entry.AgentProvenance = provenance
		return nil
	}
	if capErr := recordBodyValidateSource(entry.Kind(), body, self.settings); capErr != nil {
		clear(salt)
		if !errors.Is(capErr, ErrRecordBodyOverCap) {
			return capErr
		}
		return invalid(SidecarRecordAlarmOverCap)
	}
	entry.BodyBlob = body
	entry.CommittedBlob = committed
	entry.Salt = salt
	entry.AgentProvenance = provenance
	held = true
	return nil
}

// Step 4: the entry's place in its writer's chain, across every stream of the log.
func (self *RecordReader) chainEntry(auth RecordAuthView, log *recordReadLog, writerId Id, entry *RecordReadEntry) {
	verdict := func() *recordChainVerdict {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		chain, ok := log.writerChains[writerId]
		if !ok {
			chain = newRecordReadChain()
			log.writerChains[writerId] = chain
		}
		return chain.add(entry.Header.Header.GetSeq(), [sha256.Size]byte(entry.Header.Header.GetPrevSha256()), entry.Leaf)
	}()
	if verdict.forked {
		entry.State = RecordEntryForked
		self.raise(SidecarRecordAlarmChainFork, log.logId, &writerId)
	}
}

// Notes a body-apart copy at its stream's e/<n>, for the body file at s/<n> that completes it, and reads its body
// dropped where its writer's coverage already names its seq.
func (self *recordReadLog) noteBodyApartWithLock(streamId Id, entryCopy *RecordEntryCopy, entry *RecordReadEntry) {
	n, ok := RecordStreamPathCounter(entryCopy.Path)
	if !ok {
		return
	}
	counterEntries := self.streamCounterEntries[streamId]
	if counterEntries == nil {
		counterEntries = map[uint64]*RecordReadEntry{}
		self.streamCounterEntries[streamId] = counterEntries
	}
	counterEntries[n] = entry
	writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
	if entry.State == RecordEntryWithheld && recordSeqInRanges(self.writerDroppedRanges[writerId], entry.Header.Header.GetSeq()) {
		entry.State = RecordEntryDropped
	}
}

// Takes a version's body files: each s/<n> whose stream holds a body-apart header at e/<n>, from this push or an
// earlier one, completes that copy, its entry deferred where it was withheld or dropped; the count of those with no
// such header, which the caller alarms and which are otherwise ignored.
func (self *recordReadLog) takeBodyFilesWithLock(streamId Id, version *RecordStreamVersion) int {
	orphans := 0
	for _, bodyFile := range version.Bodies {
		n, ok := RecordBodyPathCounter(bodyFile.Path)
		entry := self.streamCounterEntries[streamId][n]
		if !ok || entry == nil {
			orphans += 1
			continue
		}
		for _, entryCopy := range entry.Copies {
			if entryCopy.StreamSidecarId == streamId && entryCopy.Path != "" {
				if copyN, ok := RecordStreamPathCounter(entryCopy.Path); ok && copyN == n && entryCopy.BodyVersion == 0 {
					entryCopy.BodyPath = bodyFile.Path
					entryCopy.BodyVersion = version.Version
					entryCopy.BodyByteCount = bodyFile.PaddedByteCount
				}
			}
		}
		if entry.State == RecordEntryWithheld || entry.State == RecordEntryDropped {
			entry.State = RecordEntryDeferred
		}
	}
	return orphans
}

// Whether seq lies in one of ranges.
func recordSeqInRanges(ranges []*protocol.SeqRange, seq uint64) bool {
	for _, dropped := range ranges {
		if dropped.GetFirst() <= seq && seq <= dropped.GetLast() {
			return true
		}
	}
	return false
}

// A coverage entry's bodies_dropped (DESIGN-COMPUTE §24.10): its writer's withheld bodies at those seqs read dropped,
// and so do any whose headers come later.
func (self *RecordReader) applyCoverageEntry(log *recordReadLog, writerId Id, coverage *RecordReadEntry) {
	body := &protocol.Coverage{}
	if err := proto.Unmarshal(coverage.Body, body); err != nil || len(body.GetBodiesDropped()) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.writerDroppedRanges[writerId] = append(log.writerDroppedRanges[writerId], body.GetBodiesDropped()...)
	for _, entry := range log.ordered {
		if entry.State == RecordEntryWithheld && recordIdOf(entry.Header.Header.GetWriterSidecarId()) == writerId &&
			recordSeqInRanges(body.GetBodiesDropped(), entry.Header.Header.GetSeq()) {
			entry.State = RecordEntryDropped
			log.searchChangedWithLock()
		}
	}
}

// A withheld body whose writer is revoked or removed never comes: it reads dropped (DESIGN-COMPUTE §24.5).
func (self *RecordReader) checkBodies(auth RecordAuthView, log *recordReadLog) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	gone := map[Id]bool{}
	for _, entry := range log.ordered {
		if entry.State != RecordEntryWithheld {
			continue
		}
		writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
		removed, judged := gone[writerId]
		if !judged {
			_, member := auth.Member(writerId)
			_, sponsored := auth.Sponsor(writerId)
			_, compromised := auth.CompromisedSince(writerId)
			removed = (!member && !sponsored) || compromised
			gone[writerId] = removed
		}
		if removed {
			entry.State = RecordEntryDropped
			log.searchChangedWithLock()
		}
	}
}

// Fetches the bodies of logId's deferred entries that match selects, nil for every one (DESIGN-COMPUTE §24.5, §24.7):
// what a device does as it opens, continues, forks or exports a run. Each body is held to its header's commitment as
// step 5 holds any, a match completing its entry, which reads live, and a mismatch showing it invalid and raising
// bad_entry; a key an ERASE took reads erased. Answers how many it completed; the first failure to read stops it,
// keeping what it completed. One sync or fetch of a log at a time.
func (self *RecordReader) FetchBodies(ctx context.Context, logId Id, selects func(entry *RecordReadEntry) bool) (int, error) {
	log := self.readLog(logId)
	log.syncLock.Lock()
	defer log.syncLock.Unlock()
	if !self.authNow().Reads(logId, self.sidecarId) {
		return 0, fmt.Errorf("%w: %s", ErrRecordNotReader, logId)
	}
	return self.fetchBodiesWithLock(ctx, self.streams(), log, selects)
}

// FetchBodies' work, with the log's sync lock held.
func (self *RecordReader) fetchBodiesWithLock(ctx context.Context, streams RecordStreams, log *recordReadLog, selects func(entry *RecordReadEntry) bool) (int, error) {
	type pending struct {
		entry     *RecordReadEntry
		view      *RecordReadEntry
		entryCopy RecordEntryCopy
		writerId  Id
	}
	pendings := func() []*pending {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		pendings := []*pending{}
		for _, entry := range log.ordered {
			if entry.State != RecordEntryDeferred {
				continue
			}
			index := slices.IndexFunc(entry.Copies, func(entryCopy *RecordEntryCopy) bool { return entryCopy.BodyVersion != 0 })
			if index < 0 {
				continue
			}
			pendings = append(pendings, &pending{
				entry: entry, view: entry.clone(), entryCopy: *entry.Copies[index],
				writerId: recordIdOf(entry.Header.Header.GetWriterSidecarId()),
			})
		}
		return pendings
	}()
	fetched := 0
	slotRows := map[Id]map[uint32][]byte{}
	for _, p := range pendings {
		if selects != nil && !selects(p.view) {
			continue
		}
		rows, read := slotRows[p.entryCopy.SlotId]
		if !read {
			rows = map[uint32][]byte{}
			slot, err := streams.ReadSlot(ctx, log.logId, p.entryCopy.SlotId)
			if err == nil {
				for _, row := range slot.Rows {
					rows[row.KeyIndex] = row.Row
				}
			} else if code, ok := RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
				return fetched, err
			}
			slotRows[p.entryCopy.SlotId] = rows
		}
		if _, ok := rows[p.entryCopy.KeyIndex]; !ok {
			// its key gone: nothing opens the body, which reads erased
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				if p.entry.State == RecordEntryDeferred {
					recordEraseEntryWithLock(p.entry)
					log.searchChangedWithLock()
				}
			}()
			continue
		}
		sealedBody, err := streams.ReadBody(ctx, log.logId, p.entryCopy.StreamSidecarId, p.entryCopy.BodyVersion, p.entryCopy.BodyPath)
		if code, ok := RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
			// a BASE took the file: the body stays away, unfetched
			continue
		}
		if err != nil {
			return fetched, err
		}
		opened := p.view
		opened.State = RecordEntryLive
		fields := &recordEntryFields{keyIndex: p.entryCopy.KeyIndex, version: opened.Version}
		// streamed from the fetched Blob through its open, never whole (owner decision 815's follow-up 17)
		err = self.openBody(log.logId, p.writerId, opened, fields, sealedBody, rows, true)
		sealedBody.Close()
		if err != nil {
			return fetched, err
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if p.entry.State != RecordEntryDeferred {
				// erased meanwhile: nothing of the body is kept
				clear(opened.Body)
				clear(opened.Salt)
				clear(opened.Sealed)
				if opened.CommittedBlob != nil {
					opened.CommittedBlob.Close()
				}
				return
			}
			p.entry.State = opened.State
			p.entry.Body = opened.Body
			p.entry.BodyBlob = opened.BodyBlob
			p.entry.CommittedBlob = opened.CommittedBlob
			p.entry.Salt = opened.Salt
			p.entry.Sealed = opened.Sealed
			p.entry.BodyInvalid = opened.BodyInvalid
			p.entry.BodyGeneric = opened.BodyGeneric
			p.entry.AgentProvenance = opened.AgentProvenance
			log.searchChangedWithLock()
		}()
		if !opened.BodyInvalid {
			fetched += 1
		}
	}
	return fetched, nil
}

// Raises each writer's gap: at once for a writer with no deposit right on the log, past ChainGapTimeout for one that
// deposits; once a gap.
func (self *RecordReader) checkChains(auth RecordAuthView, log *recordReadLog) {
	nowMillis := self.clock.Now().UnixMilli()
	alarmed := []Id{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for writerId, chain := range log.writerChains {
			if chain.head == chain.highest() {
				chain.gapMillis = 0
				chain.gapAlarmed = false
				continue
			}
			if chain.gapMillis == 0 {
				chain.gapMillis = nowMillis
			}
			if chain.gapAlarmed {
				continue
			}
			deposits := auth.Deposits(log.logId, writerId)
			if !deposits || self.settings.ChainGapTimeout.Milliseconds() <= nowMillis-chain.gapMillis {
				chain.gapAlarmed = true
				alarmed = append(alarmed, writerId)
			}
		}
	}()
	for _, writerId := range alarmed {
		self.raise(SidecarRecordAlarmChainGap, log.logId, &writerId)
	}
}

// Holds the sync to the pins, then raises them: a writer's head below its pin, or another leaf at the pinned seq,
// alarms (I-16).
func (self *RecordReader) pin(log *recordReadLog) error {
	type finding struct {
		reason   SidecarRecordAlarm
		writerId Id
	}
	findings := []*finding{}
	pins := func() *recordPins {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		pins := &recordPins{streamVersions: map[Id]uint64{}, writerHeads: map[Id]RecordChainHead{}}
		for sidecarId, version := range log.pins.streamVersions {
			pins.streamVersions[sidecarId] = max(version, log.streamVersions[sidecarId])
		}
		for sidecarId, version := range log.streamVersions {
			pins.streamVersions[sidecarId] = max(version, pins.streamVersions[sidecarId])
		}
		for writerId, pinned := range log.pins.writerHeads {
			chain := log.writerChains[writerId]
			if chain == nil || chain.head < pinned.Seq {
				findings = append(findings, &finding{reason: SidecarRecordAlarmChainGap, writerId: writerId})
				pins.writerHeads[writerId] = pinned
				continue
			}
			if chain.seqLeafs[pinned.Seq] != pinned.Leaf {
				findings = append(findings, &finding{reason: SidecarRecordAlarmChainFork, writerId: writerId})
			}
		}
		for writerId, chain := range log.writerChains {
			if pinned, ok := pins.writerHeads[writerId]; ok && chain.head < pinned.Seq {
				continue
			}
			if 0 < chain.head {
				pins.writerHeads[writerId] = RecordChainHead{Seq: chain.head, Leaf: chain.seqLeafs[chain.head]}
			}
		}
		return pins
	}()
	for _, finding := range findings {
		self.raise(finding.reason, log.logId, &finding.writerId)
	}
	if err := writeRecordPins(self.chain, log.logId, pins); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.pins = pins
	return nil
}

// Reads the log's ERASEs past those read, and erases each entry a copy of which a named key opened.
func (self *RecordReader) readErasures(ctx context.Context, streams RecordStreams, log *recordReadLog) error {
	after := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return log.erasureVersion
	}()
	erasures, err := streams.ReadErasures(ctx, log.logId, after)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// with none read, each entry an erasure named was erased as it was named or read, so the passes below change nothing
	if 0 < len(erasures) {
		log.searchChangedWithLock()
	}
	for _, erasure := range erasures {
		for _, key := range erasure.destroyedKeys() {
			log.erasedKeys[*key] = true
		}
		// an erasure's note names its entries (record_erase.go), so the ERASE alone is its record until the erasure
		// entry lands; a note of another kind's names none
		if body, ok := recordErasureNoteBody(erasure); ok {
			for _, entryId := range body.GetEntryIds() {
				if len(entryId) == len(Id{}) {
					log.erasedEntryIds[Id(entryId)] = true
					if body.GetReason() == recordErasureReasonExpiry {
						log.expiredEntryIds[Id(entryId)] = true
					}
				}
			}
		}
		log.erasureVersion = max(log.erasureVersion, erasure.Version)
	}
	for _, entry := range log.ordered {
		if log.erasedEntryIds[entry.EntryId] {
			recordEraseEntryWithLock(entry)
			continue
		}
		for _, entryCopy := range entry.Copies {
			if log.erasedKeys[RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}] {
				recordEraseEntryWithLock(entry)
			}
		}
	}
	log.markExpiredWithLock()
	return nil
}

// Shows as expired each erased entry an erasure of reason 2 named (RECORD.md section 5.5's states row).
func (self *recordReadLog) markExpiredWithLock() {
	for _, entry := range self.ordered {
		if entry.State == RecordEntryErased && self.expiredEntryIds[entry.EntryId] {
			entry.State = RecordEntryExpired
		}
	}
}

// Takes the log's archived entries as its retention policies give them now (record_retention.go): a live entry among
// entryIds reads archived, and an archived one no longer among them reads live again. Its key is untouched.
func (self *RecordReader) setArchived(logId Id, entryIds []Id) {
	archived := map[Id]bool{}
	for _, entryId := range entryIds {
		archived[entryId] = true
	}
	log := self.readLog(logId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range log.ordered {
		switch {
		case entry.State == RecordEntryLive && archived[entry.EntryId]:
			entry.State = RecordEntryArchived
			log.searchChangedWithLock()
		case entry.State == RecordEntryArchived && !archived[entry.EntryId]:
			entry.State = RecordEntryLive
			log.searchChangedWithLock()
		}
	}
}

// Takes an expiry this device runs before evs holds it: entryIds read expired once erased (record_retention.go).
func (self *RecordReader) noteExpired(logId Id, entryIds []Id) {
	log := self.readLog(logId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(entryIds) > 0 {
		log.searchChangedWithLock()
	}
	for _, entryId := range entryIds {
		log.expiredEntryIds[entryId] = true
	}
	log.markExpiredWithLock()
}

// Takes an erasure this device runs before evs holds it: entryIds erased and keys refused here at once, so an ingest
// pass refuses the entries from now and no decrypted copy outlives the ERASE (record_erase.go).
func (self *RecordReader) noteErased(logId Id, entryIds []Id, keys []*RecordSlotKey) {
	log := self.readLog(logId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(entryIds) > 0 || len(keys) > 0 {
		log.searchChangedWithLock()
	}
	for _, entryId := range entryIds {
		log.erasedEntryIds[entryId] = true
	}
	for _, key := range keys {
		log.erasedKeys[*key] = true
	}
	for _, entry := range log.ordered {
		if log.erasedEntryIds[entry.EntryId] {
			recordEraseEntryWithLock(entry)
		}
	}
	log.markExpiredWithLock()
}

// An erasure entry's named entries: erased here, and refused by an ingester (section 5.4's erased step).
func (self *RecordReader) applyErasureEntry(log *recordReadLog, erasure *RecordReadEntry) {
	body := &protocol.ErasureBody{}
	if err := proto.Unmarshal(erasure.Body, body); err != nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.searchChangedWithLock()
	for _, entryId := range body.GetEntryIds() {
		if len(entryId) == len(Id{}) {
			log.erasedEntryIds[Id(entryId)] = true
			if body.GetReason() == recordErasureReasonExpiry {
				log.expiredEntryIds[Id(entryId)] = true
			}
		}
	}
	for _, entry := range log.ordered {
		if log.erasedEntryIds[entry.EntryId] {
			recordEraseEntryWithLock(entry)
		}
	}
	log.markExpiredWithLock()
}

// Ends every search view of the log opened before now (the searchRevision row), with the reader's state lock held.
func (self *recordReadLog) searchChangedWithLock() {
	self.searchRevision++
}

// Drops an entry's body for good: every decrypted copy goes (§16.8's erasure row).
func recordEraseEntryWithLock(entry *RecordReadEntry) {
	clear(entry.Body)
	entry.Body = nil
	clear(entry.Salt)
	entry.Salt = nil
	clear(entry.Sealed)
	entry.Sealed = nil
	entry.BodyBlob = nil
	if entry.CommittedBlob != nil {
		// a clone's view fails its reads from here, ErrBlobClosed
		entry.CommittedBlob.Close()
		entry.CommittedBlob = nil
	}
	entry.BodyGeneric = false
	entry.BodyInvalid = false
	entry.State = RecordEntryErased
}

// The log's entries as read, in read order, each a copy.
func (self *RecordReader) Entries(logId Id) []*RecordReadEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil
	}
	entries := make([]*RecordReadEntry, 0, len(log.ordered))
	for _, entry := range log.ordered {
		entries = append(entries, entry.clone())
	}
	return entries
}

// The first entry read with entryId, false for none.
func (self *RecordReader) Entry(logId Id, entryId Id) (*RecordReadEntry, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil, false
	}
	for _, entry := range log.ordered {
		if entry.EntryId == entryId {
			return entry.clone(), true
		}
	}
	return nil, false
}

// Whether an erasure this reader has read names entryId in logId: an ERASE of any copy's key, or an erasure entry.
func (self *RecordReader) Erased(logId Id, entryId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return false
	}
	if log.erasedEntryIds[entryId] {
		return true
	}
	for _, entry := range log.ordered {
		if entry.EntryId == entryId && entry.State.KeyGone() {
			return true
		}
	}
	return false
}

// Whether a leaf is held in logId, in any stream: an ingester's check before it writes a copy.
func (self *RecordReader) Holds(logId Id, leaf [sha256.Size]byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return false
	}
	_, held := log.leafEntries[leaf]
	return held
}

// Whether a leaf is held in logId in the stream of streamId: an ingester's own copy.
func (self *RecordReader) HoldsIn(logId Id, streamId Id, leaf [sha256.Size]byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return false
	}
	entry, held := log.leafEntries[leaf]
	return held && slices.ContainsFunc(entry.Copies, func(entryCopy *RecordEntryCopy) bool { return entryCopy.StreamSidecarId == streamId })
}

// An ERASE's note as an erasure's (record_erase.go writes it): its ErasureBody, holding the erasure id the ERASE
// carries, or false for a note of another kind's, a mailbox's paths, say.
func recordErasureNoteBody(erasure *RecordStreamErasure) (*protocol.ErasureBody, bool) {
	body := &protocol.ErasureBody{}
	if erasure.Completion || len(erasure.SealedNote) == 0 || proto.Unmarshal(erasure.SealedNote, body) != nil || !bytes.Equal(body.GetErasureId(), erasure.ErasureId[:]) {
		return nil, false
	}
	return body, true
}
