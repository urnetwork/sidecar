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
// A vault merge's streams (RecordMergeStreams; §11.12's vault row, §11.13.1's boundary row, RECORD.md section 4.1,
// D-RECORD-16): a merge stream is read once its EvsMoved closes it, never while it is open, which neither alarms nor
// leaves the log incomplete. The EvsMoved names this log, the stream's ref and migration, and the head the binding
// states, v and C_v, and verifies under its signer's identity key: a repo admin in the state now or the device of the
// log's merge entry (record_merge_vouched.go), or another repo admin that vouches for the same boundary beside it, since
// the first may have gone (record_merge_vouch.go). One at a pin this state hasn't reached waits, with the log incomplete
// and no alarm. A stream this reader took to that head before stays taken whoever goes, but for the merge entry's device
// removed as compromised: its pin, kept across a restart, says so. The binding's verified history must reach that exact
// boundary before any of its entries can be read at no pin (D-EVS-82):
//
//	2 header  verifies under its writer's identity key in the state now, or under the key the merge entry's device
//	          vouches for, signed by its writer, and names this log or the merge's source vault, the first entry naming
//	          another log fixing it for the stream; a writer this state holds a compromise revocation of from at or
//	          before the merge push's pin is refused
//	3 right   no pin judged and no right asked: the writer's right was judged in the source's log, where its pins
//	          lie; nor section 6.3's narrowing, which judges at the entry's policy_version, a position of that log
//	4 chain   each writer's chain in the entry's own log: a writer's merged chain from another log is kept apart from
//	          its chain here, under an id of its own (recordMergedChainId), and alarms a gap at once, as a merge is
//	          whole
//	5 body    as any entry's, with the merge stream's slot rows; a merged entry with no row, as the merge files an
//	          entry the source erased, reads erased; one filed apart is refused, as a merge stream holds no body file
//	erasure   a merged erasure entry erases only the entries merged from its own log, an expiry reading expired: its
//	          right was its source's, so it erases nothing this log's own writers wrote. One of a writer vouched for
//	          erases nothing: what it named came without its key
//	coverage  a merged coverage entry says nothing of its writer's bodies here: its seqs are its own log's
//
// Each merged copy sits under RecordMergeStreamId, never a sidecar's id. RecordReadEntry.SourceLogId tells a merged
// entry.
//
// A search view of a log (search_member_scan.go) opens on the log as its last sync left it, waiting out a sync or a
// body fetch that is reading it (viewSynced), and reads on while the log's view revision stands. The revision rises
// with each change to what such a view reads, and with each erasure or expiry noted. A sync that reads nothing new
// leaves it, and so does one that reads new entries which say nothing of an older one (searchGrewWithLock): a view reads
// on over what it opened on, and ends with neither (D-MCP-25, QD-1718).
//
// Safe for concurrent use: one Sync a log at a time, one answering for each asked for before it began, and Entries any
// time. Barriers, keyed by the log:
// record.sync.before once a sync holds the log for itself and before it reads, record.read.before and .after
// around a stream's read, record.view.before where a view of the log as its last sync left it is about to open, no lock
// held, and record.view.wait where it finds the log being read and waits.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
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
	// A redaction rewrote it: its key is gone or going, and Body is its replacement's, with the markers (DESIGN-COMPUTE
	// §37.9; record_redacted.go).
	RecordEntryRedacted RecordEntryState = "redacted"
	// Past keep_days and erased; after BASE and GC only its push statement and any checkpoint leaf remain.
	RecordEntryExpired RecordEntryState = "expired"
	// Past keep_days with archive set (section 8).
	RecordEntryArchived RecordEntryState = "archived"
	// An ERASE names it that nobody here can vouch for: its key and its files stand, and its body is held back
	// (record_hidden.go).
	RecordEntryHidden RecordEntryState = "hidden"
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

// Whether the entry's own body is gone for good, by a person's erasure, by expiry or by a redaction: the header is all
// that is left of what its writer signed. A redacted entry's Body is its replacement's.
func (self RecordEntryState) KeyGone() bool {
	return self == RecordEntryErased || self == RecordEntryExpired || self == RecordEntryRedacted
}

// Whether Body may hold words to read: a live entry's own, or the replacement of one a redaction rewrote.
func (self RecordEntryState) worded() bool {
	return self == RecordEntryLive || self == RecordEntryRedacted
}

// The body whose words the entry shows now, nil where it shows none: its own, or its replacement's, which for a kind a
// decision is read from stands beside it (record_redacted.go).
func (self *RecordReadEntry) wordedBody() []byte {
	if self.Redacted != nil && self.Redacted.Body != nil {
		return self.Redacted.Body
	}
	return self.Body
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
	// Which replacement a redacted entry is shown by; nil in every other state.
	Redacted *RecordRedactedView
	// what a replacement of kind 63 stands for, once this reader took it (record_redacted.go)
	redacts *recordRedactedRow
	// The header's tainted: reading its text taints the reader's run first (§16.6, I-9).
	Flagged bool
	// The entry's RecordEntry set body_apart (DESIGN-COMPUTE §24.5): its body sits at s/<n>, fetched on demand.
	BodyApart bool
	// time_ms of the earliest push holding a copy, which evs bounds where time_millis is the writer's word.
	PushTimeMillis int64
	// time_millis more than TimeSkewTimeout past the push time.
	Skewed bool
	// What this reader knows of its writer's right at its own pin (record_unchecked.go). Entries and every other reader
	// answer judged ones alone, and EntriesApart the rest.
	Right RecordEntryRight
	// The device whose merge entry vouches for its writer, whom this log never admitted, zero for any other entry: Right
	// is then RecordEntryRightVouched for good (record_merge_vouched.go).
	VouchedBy Id
	// The eraser whose ERASE hides it, zero for any other entry (record_hidden.go).
	HiddenBy Id
	// what a hidden entry read as before
	hiddenState RecordEntryState
	// Every copy, first read first.
	Copies []*RecordEntryCopy
	// This device's own entry, read from its spool before it is sealed: it has no id, and its Header's seq keeps the order alone
	// (session_untold.go).
	unnumbered bool
}

// A copy, sharing nothing with the reader's.
func (self *RecordReadEntry) clone() *RecordReadEntry {
	clone := *self
	clone.SignedBytes = bytes.Clone(self.SignedBytes)
	clone.Body = bytes.Clone(self.Body)
	clone.Salt = bytes.Clone(self.Salt)
	clone.Sealed = bytes.Clone(self.Sealed)
	if self.Redacted != nil {
		redacted := *self.Redacted
		redacted.Body = bytes.Clone(self.Redacted.Body)
		clone.Redacted = &redacted
	}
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

// The log the header's log_id names where it is not the log the entry was read in, a merged entry's source vault
// (the file header's merge row); false for any other entry.
func (self *RecordReadEntry) SourceLogId() (Id, bool) {
	if self.Header == nil {
		return self.LogId, false
	}
	logId := recordIdOf(self.Header.Header.GetLogId())
	return logId, logId != self.LogId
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
	// a repo item's push still reads it, and the directory's fold holds each kind to its own rule after. A sidecar's
	// own record sets it too: a phone's log restarts at its newest base, and its vault is older than that (HOME-10).
	UnretainedAtHead bool
	// The bound an agent subkey's certificate is held to in an agent-signed entry (§5.5); nil is the format's default.
	AgentSubkeys *SidecarAgentSubkeySettings
	// Whether this reader fetches every body-apart entry's body of logId at each sync (DESIGN-COMPUTE §24.5): a log's
	// mirror's, which holds them all. Nil fetches only what FetchBodies asks.
	FetchEveryBody func(logId Id) bool
}

// One update of a private reader with no public aliases, hooks or later
// fetches. No projection overlaps a sync. An admitted archive slot can
// retain a verified prefix for retry without publishing it to projections.
type recordPayloadSink struct {
	log     *recordReadLog
	store   SidecarStore
	budget  *BlobBudget
	capture func(*RecordReadEntry, *Blob, BlobSource) error
	seal    func() error

	// Resolve a verified leaf outside the state lock. Only an exclusive
	// private update can consult the sealed runs.
	lookupLeaf func(context.Context, [sha256.Size]byte) (*RecordReadEntry, error)

	// Only the owner with a fallible final slot supplies these. Body
	// transitions are journaled under stateLock. publish runs outside it.
	bodyStates map[*RecordReadEntry]RecordEntryState
	publish    func(complete bool) error

	// Only an enrolled owner may advance durable pins. preparePin
	// runs after the comparisons and alarms, before either writer.
	pinSession recordPinSession
	preparePin func() error
}

// The logs this sidecar reads, as verified so far.
type RecordReader struct {
	// Set only on the reader shared by a native Sidecar.Record.
	pinSession recordPinSession
	sidecarId  Id
	chain      *RecordChainStore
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
	// Private assembly installs this fixed prefix before any alias. Only
	// ordinary logs admit it. All generic hooks still apply to every log.
	ordinarySync func(ctx context.Context, logId Id)

	// Set only before the sole Sync of a private vault merge reader. No view, mirror or hook shares it.
	// The merge compares the leaf on a fresh read and needs no signed envelope or opened bytes here.
	forVaultMerge bool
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

// Owned run dependencies across liveness callbacks. A reserved log
// also checks that this snapshot is still current before a fresh expiry.
type recordLiveHoldInputs struct {
	agents    map[Id]Id
	continues map[Id][]Id
	current   func() error
}

// Only byte counts leave the reader. A reserved log guards their use
// again at publication, after the external cap sources have returned.
type recordSessionTotals struct {
	history int64
	vault   int64
	publish func(func() error) error
}

// Only an unaliased private owner can retain common facts in place of
// matching note headers. The sequence of each such note stays in read
// order, including withdrawn entries and any unpublished suffix.
type recordNoteFacts struct {
	header *StoredRecordHeader
	seqs   []uint64
}

// What a replay of a log's program check histories stands on: the log as read, the state that judged it and the size
// limit it was read under. The zero value is none.
type programHealthProof struct {
	searchRevision uint64
	authVersion    uint64
	authChain      string
	byteLimit      int
}

// One log as read.
type recordReadLog struct {
	// Rises with each change to what a search view of the log reads (searchChangedWithLock), under the reader's state
	// lock and with the change: an entry or a copy read, a state, body or erasure change, a stream's ref or pushes, a
	// stream found wound back. A sync that changes none of them leaves it.
	searchRevision uint64
	// Rises with the search revision but for what the log only gained (searchGrewWithLock): what a search has shown or may
	// still show stands as it read it until this rises.
	viewRevision uint64
	// A redaction review stopped because a sync was under way (scrub_review.go), under the reader's state lock: the end
	// of a sync that read nothing new wakes it all the same.
	reviewStopped bool
	// where the check histories of every program in the log were last replayed and held, under the reader's state lock
	// (program_template_health_vault.go)
	programHealth programHealthProof
	logId         Id
	// Set only on a fresh private reader before publication. An ordinary
	// log cannot be switched to staged payloads after an alias escapes.
	payloadReserved bool
	// Chosen with the reservation before the reader escapes. A reserved
	// log without this operation cannot supply a policy snapshot.
	readPolicies func(context.Context) ([]*RecordReadEntry, error)
	// A fresh hold needs the vault's session agents and continuation
	// IDs, even when the verified bodies have moved to scratch.
	readLiveHold func(context.Context) (*recordLiveHoldInputs, error)
	// Only display pages can omit signed envelopes, wrappers and
	// reader-owned handles. Read selected bytes after unlocking.
	readDisplay func(context.Context, *RecordReader, *recordReadLog, int, int) ([]*RecordDisplayEntry, int, error)
	// Sample the reserved vault under the reader lock without opening
	// detached headers or bodies. A missing operation refuses the sample.
	sessionTotalsWithLock func(*RecordReader, *recordReadLog) (recordSessionTotals, error)
	// Installed before the first Sync. Header replacement and the cap
	// receipt's sequence lookup both hold the reader lock.
	notes *recordNoteFacts
	// Installed only with the reservation. Invalidate active reads
	// under stateLock, then drain detached sources after unlocking.
	withdrawWithLock func() func()

	// One Sync at a time. Only this log's admitted Sync may install and
	// use a sink, always under syncLock and cleared before unlock.
	syncLock sync.Mutex
	payloads *recordPayloadSink
	// The signatures of the stream being read, checked ahead, under syncLock as payloads is.
	signatures *recordSignatures

	// the reader's stateLock guards the rest
	// With an index, pins holds only the local head used by program views.
	pinIndex *recordPinIndex
	// how many syncs of this log have begun, and which of them last read all its streams
	syncCount      uint64
	readSyncNumber uint64
	pins           *recordPins
	streamVersions map[Id]uint64
	leafEntries    map[[sha256.Size]byte]*RecordReadEntry
	ordered        []*RecordReadEntry
	// the entries read whose writer's right was not judged at their own pin, in read order, what each stream held that
	// failed a check, and what this device keeps of the chains with such entries, nil until read (record_unchecked.go)
	apart []*RecordReadEntry
	// ordered with those among it, nil while none was read
	withApart     []*RecordReadEntry
	refusedCounts map[Id]int
	// one signed header of each writer in this log, for a vault's merge alone, whose entries come without theirs
	writerSigned map[Id][]byte
	judgedChains map[Id]*recordJudgedChain
	// what other devices' entries among ordered say they judged, by writer, how far ordered was read for them, and what
	// was raised of them (record_judged_word.go)
	writerWords    map[Id][]recordJudgedWord
	wordCursor     int
	wordFindings   map[recordWordFinding]bool
	writerChains   map[Id]*recordReadChain
	erasureVersion uint64
	erasedKeys     map[RecordSlotKey]bool
	erasedEntryIds map[Id]bool
	// the replacements read, by the id of the first entry each stands for, and from the first of them every entry by its
	// id (record_redacted.go)
	redactedRows  map[Id][]*recordRedactedRow
	redactedParts map[recordRedactedPartKey]*recordRedactedPart
	entryIds      map[Id]*RecordReadEntry
	// the erased entries an erasure of reason 2 named: they read expired (record_retention.go)
	expiredEntryIds map[Id]bool
	// what the ERASEs that nobody here can vouch for name, nil for none (record_hidden.go)
	hidden *recordHidden
	// the redactions' erasures read, by id; those of any other reason that named entries, each with its first ERASE's time;
	// and every erasure whose newest ERASE says that more of it is to come, the search index's part (erasuresOpen)
	redactionErasureIds map[Id]bool
	otherErasureMillis  map[Id]int64
	openErasures        map[Id]*recordOpenErasure
	// the entries an erasure named that neither a redaction nor an expiry made, each with the log that erasure is of, nil
	// for none: no replacement stands for one (endedWithLock)
	endedEntryIds map[recordMergedErased]bool
	// each stream's ref id and verified pushes, in version order
	streamRefIds map[Id]Id
	streamPushes map[Id][]*RecordReadPush
	// the last sync read every stream to its head
	complete bool
	// a sync reads the log now, so it may hold more than complete's sync found: a search that no longer waits for it says
	// that it left the log out (search_sync_wait.go)
	syncing bool
	// each stream's body-apart entries by their e/<n> counter, which a body file at s/<n> completes
	streamCounterEntries map[Id]map[uint64]*RecordReadEntry
	// each writer's seqs whose bodies its coverage says its spool dropped (DESIGN-COMPUTE §24.10)
	writerDroppedRanges map[Id][]*protocol.SeqRange
	// each merge stream's source vault, the log its first merged entry naming another log named
	mergeSourceLogIds map[Id]Id
	// each closed merge stream's writers its device vouches for, as its boundary was last judged, nil for none
	mergeVouched map[Id]*recordMergeVouched
	// the writer each merged chain is of, by the id it is kept under (recordMergedChainId), for its alarms
	chainWriterIds map[Id]Id
	// the entries a merged erasure entry named, each with the log that erasure's log_id names, and true where its
	// reason is expiry: they erase only the entries merged from that log (applyErasureEntry)
	mergedErasedEntryIds map[recordMergedErased]bool
	// An ordinary push that published a prefix before a slot or borrowed body failed to read, by stream.
	// Keep this across changes of store until the reader finishes the push.
	partialVersions map[Id]uint64
	// each run's session entries, for a page of one (session_page.go, which no ios_extension leg links): held as any
	sessionRuns any
	// the entries forgotten since this process first read the log, which an index into its order counts (EntriesOfKinds)
	orderedBase int
	// the losses this reader went on from, once their file was read, and the ref of each stream whose head states none
	// (record_reader_loss.go)
	losses       []*recordLossRow
	lossesLoaded bool
	lossRefIds   map[Id]Id
}

// An entry a merged erasure entry named, by the log its log_id names.
type recordMergedErased struct {
	logId   Id
	entryId Id
}

// Whether an erasure this log has read names entry by its id, a merged erasure entry only an entry merged from its
// own log, and whether that erasure is an expiry.
func (self *recordReadLog) erasedEntryWithLock(entry *RecordReadEntry) (bool, bool) {
	if self.erasedEntryIds[entry.EntryId] {
		return true, self.expiredEntryIds[entry.EntryId]
	}
	if sourceLogId, merged := entry.SourceLogId(); merged {
		if expiry, ok := self.mergedErasedEntryIds[recordMergedErased{logId: sourceLogId, entryId: entry.EntryId}]; ok {
			return true, expiry
		}
	}
	return false, false
}

// The writer a chain is kept for: its own id, or for a merged chain kept apart, the writer whose it is.
func (self *recordReadLog) chainWriterWithLock(chainId Id) Id {
	if writerId, ok := self.chainWriterIds[chainId]; ok {
		return writerId
	}
	return chainId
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

// The state that judges what a sync of logId has in hand now: auth while the config log stands where it stood, else the
// state it came to while the sync waited for evs. A device judges by what it knows when it reads (RECORD.md section 5.5's
// old pin row), so what comes to one that heard of a removal meanwhile is never judged by the state from before, as if it
// were read before the removal. ErrRecordNotReader where the log is no longer this device's to read.
func (self *RecordReader) authInHand(auth RecordAuthView, logId Id) (RecordAuthView, error) {
	now := self.authNow()
	pin, nowPin := auth.Pin(), now.Pin()
	if pin.GetVersion() == nowPin.GetVersion() && bytes.Equal(pin.GetChain(), nowPin.GetChain()) {
		return auth, nil
	}
	if !now.Reads(logId, self.sidecarId) {
		return nil, recordNotReader(now, logId)
	}
	return now, nil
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
			refusedCounts:   map[Id]int{},
			writerChains:    map[Id]*recordReadChain{},
			erasedKeys:      map[RecordSlotKey]bool{},
			erasedEntryIds:  map[Id]bool{},
			expiredEntryIds: map[Id]bool{},

			redactionErasureIds: map[Id]bool{}, otherErasureMillis: map[Id]int64{}, openErasures: map[Id]*recordOpenErasure{},

			streamRefIds: map[Id]Id{},
			streamPushes: map[Id][]*RecordReadPush{},

			streamCounterEntries: map[Id]map[uint64]*RecordReadEntry{},
			writerDroppedRanges:  map[Id][]*protocol.SeqRange{},
			mergeSourceLogIds:    map[Id]Id{},
			mergeVouched:         map[Id]*recordMergeVouched{},
			chainWriterIds:       map[Id]Id{},
			mergedErasedEntryIds: map[recordMergedErased]bool{},
		}
		self.logs[logId] = log
	}
	return log
}

// A fully checked initial writer stream. The caller owns the transcript. The visit borrows
// each version's entry views only until it returns. An ahead pin ends this stream immediately.
type recordInitialVersions interface {
	walk(ctx context.Context, visit func(*RecordStreamVersion, []BlobSource) (bool, error)) (bool, error)
	close() error
}

// A binding whose streams take long to read gives them in parts, so a sync that is canceled keeps those it took.
type recordStreamsInParts interface {
	readStreamParts(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64, visit func(versions []*RecordStreamVersion) (bool, error)) error
}

// A binding may decline to stage and return nil before doing work. A failed read never falls back.
type recordInitialStreams interface {
	initialVersions(ctx context.Context, direct RecordStreams, logId Id, writer Id) (recordInitialVersions, error)
}

// Reads what logId holds past what this reader has read: every stream, then the erasures, then the chains' timeouts
// and the pins. The first failure to read a stream stops this sync, keeping what it verified.
func (self *RecordReader) Sync(ctx context.Context, logId Id) error {
	return self.syncLog(ctx, logId, nil)
}

var errRecordPayloadMode = errors.New("record: payload storage mode does not match the log")

// Syncs logId, filing payloads into payloads where a private generation passes one, after checking the pin session.
func (self *RecordReader) syncLog(ctx context.Context, logId Id, payloads *recordPayloadSink) error {
	return self.syncLogThen(ctx, logId, payloads, nil)
}

// syncLog, then, once it read the log, then unless nil, before the log's sync lock is let go.
func (self *RecordReader) syncLogThen(ctx context.Context, logId Id, payloads *recordPayloadSink, then func(log *recordReadLog) error) error {
	if self.pinSession != nil {
		if err := self.pinSession.check(); err != nil {
			return err
		}
	}
	log := self.readLog(logId)
	if log.payloadReserved != (payloads != nil) || payloads != nil && (payloads.log != log ||
		(log.notes != nil) != (payloads.lookupLeaf != nil) ||
		payloads.pinSession != self.pinSession || self.pinSession != nil && (payloads.preparePin == nil || payloads.publish == nil)) {
		return errRecordPayloadMode
	}
	asked := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return log.syncCount
	}()
	if err := log.lockSync(ctx); err != nil {
		return err
	}
	defer log.syncLock.Unlock()
	// Before anything of this sync is read: a caller that asks once the rights or the store it reads with changed comes
	// after this number, and so takes no answer read with those from before.
	number := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		log.syncCount += 1
		return log.syncCount
	}()
	if payloads != nil {
		log.payloads = payloads
		defer func() { log.payloads = nil }()
	}
	auth := self.authNow()
	if !auth.Reads(logId, self.sidecarId) {
		return recordNotReader(auth, logId)
	}
	if self.pinSession != nil {
		if err := self.pinSession.load(ctx, self, auth, log); err != nil {
			return err
		}
	}
	if log.pins == nil {
		load := readRecordPins
		if !self.forVaultMerge {
			load = readRecordPinsOrdinary
		}
		pins, err := load(self.chain, logId)
		if err != nil {
			return err
		}
		log.pins = pins
	}
	once := recordSyncOnceOf(ctx)
	// A sync that began after this one was asked for and read the log whole while this one waited has read all that this
	// one would. So what hundreds of callers ask for at once is read about twice, not once for each in turn.
	whole := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return log.complete && (once.has(log) || asked < log.readSyncNumber)
	}
	if payloads == nil && whole() {
		// that answer is newer than the check of ctx, whose later looks go by it too
		once.read(log)
		if then != nil {
			return then(log)
		}
		return nil
	}
	streams := self.streams()
	heads, err := streams.Streams(ctx, logId)
	if err != nil {
		return err
	}
	// What the last sync found stands while this one runs, since every stream still holds all that sync read, and falls
	// where this one fails. A private generation is whole only once it is published. What a view reads changes only
	// where this sync changes it (the file header's search row).
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		log.syncing = true
	}()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		log.syncing = false
	}()
	published := false
	notWhole := func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		log.complete = false
	}
	if payloads != nil {
		notWhole()
	} else {
		defer func() {
			if !published {
				notWhole()
			}
		}()
	}
	testHookBarrier("record.sync.before", recordChainIdText(logId))
	if _, err := self.takeLosses(ctx, streams, log, heads); err != nil {
		return err
	}
	complete, err := self.readStreams(ctx, streams, auth, log, heads)
	if err != nil {
		return err
	}
	if merge, ok := streams.(RecordMergeStreams); ok {
		mergedComplete, err := self.readMerged(ctx, merge, streams, auth, log)
		if errors.Is(err, errRecordLossTaken) {
			// the look at the merge streams' heads had evs take a loss: all is read again, at the heads as they are now
			if heads, err = streams.Streams(ctx, logId); err != nil {
				return err
			}
			if complete, err = self.readStreams(ctx, streams, auth, log, heads); err != nil {
				return err
			}
			mergedComplete, err = self.readMerged(ctx, merge, streams, auth, log)
		}
		if err != nil {
			return err
		}
		complete = complete && mergedComplete
	}
	if err := self.readErasures(ctx, streams, log); errors.Is(err, ErrRecordAuthAhead) {
		// an ERASE this state can't judge yet is taken by the sync after it can
		complete = false
	} else if err != nil {
		return err
	}
	if auth, err = self.authInHand(auth, logId); err != nil {
		return err
	}
	if err := self.settleApart(ctx, auth, log, complete); err != nil {
		return err
	}
	if recordReadShownAgain != nil {
		if err := recordReadShownAgain(self, ctx, streams, log); err != nil {
			return err
		}
	}
	if err := self.checkChains(ctx, streams, auth, log); err != nil {
		return err
	}
	self.checkBodies(auth, log)
	if log.payloads != nil {
		// Finish staging the payloads before the final pin comparisons.
		if err := log.payloads.seal(); err != nil {
			return err
		}
	}
	if log.pinIndex != nil {
		err = self.pinSession.pin(ctx, self, log)
	} else {
		err = self.pin(log)
	}
	if err != nil {
		return err
	}
	// A durable pin can already have committed as the host retired.
	// Skip the mirror if retirement is already visible. After callbacks
	// the row and completion decisions each require fresh admission.
	if err := self.checkFetch(ctx); err != nil {
		return err
	}
	fetchEveryBody := func() func(logId Id) bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.fetchEveryBody
	}()
	// A late mirror cannot publish ordinary bodies after private sealing.
	if log.payloadReserved && fetchEveryBody != nil {
		return errRecordPayloadMode
	}
	if fetchEveryBody != nil && fetchEveryBody(logId) {
		if _, err := self.fetchBodiesWithLock(ctx, streams, log, recordBodySelection{}); err != nil {
			return err
		}
	}
	if payloads != nil && payloads.publish != nil {
		return payloads.publish(complete)
	}
	var ordinary func(ctx context.Context, logId Id)
	var hooks []func(ctx context.Context, logId Id)
	if err := self.publishFetch(ctx, func() {
		if !log.payloadReserved {
			ordinary = self.ordinarySync
		}
		log.complete = complete && (!log.payloadReserved || len(self.syncHooks) == 0)
		log.syncing = false
		published = true
		hooks = slices.Clone(self.syncHooks)
	}); err != nil {
		return err
	}
	// Legacy hooks can take full aliases without an error channel.
	if log.payloadReserved && len(hooks) != 0 {
		return errRecordPayloadMode
	}
	if ordinary != nil {
		ordinary(ctx, logId)
	}
	for _, hook := range hooks {
		hook(ctx, logId)
	}
	once.read(log)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		log.readSyncNumber = number
	}()
	if then != nil {
		return then(log)
	}
	return nil
}

// Reads each of heads' streams past what this reader read, in the order of their sidecars. False where a stream was not
// read to its head: a push waits on a pin this state has not reached, as Ahead says before the read, or the stream was
// wound back, which alarms.
func (self *RecordReader) readStreams(ctx context.Context, streams RecordStreams, auth RecordAuthView, log *recordReadLog, heads []*RecordStreamHead) (bool, error) {
	logId := log.logId
	hookKey := recordChainIdText(logId)
	complete := true
	slices.SortFunc(heads, func(a *RecordStreamHead, b *RecordStreamHead) int { return a.SidecarId.Cmp(b.SidecarId) })
	for _, head := range heads {
		readVersion := func() uint64 {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if head.RefId != (Id{}) && log.streamRefIds[head.SidecarId] != head.RefId {
				isNew := log.streamRefIds[head.SidecarId] == (Id{})
				log.streamRefIds[head.SidecarId] = head.RefId
				if isNew {
					log.searchGrewWithLock()
				} else {
					log.searchChangedWithLock()
				}
			}
			return log.streamVersions[head.SidecarId]
		}()
		if head.Ahead {
			complete = false
		}
		pinned, err := self.pinnedVersion(log, head.SidecarId)
		if err != nil {
			return false, err
		}
		if head.Ahead && head.Version < max(readVersion, pinned) {
			// read when this device's state stood further, on the same history (record_evs_ahead.go): nothing is lost
			continue
		}
		if head.Version < max(readVersion, pinned) {
			// evs holds less of this stream than this device already read: a lost read, which ends every search view
			// of the log (D-MCP-25)
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				log.complete = false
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
		var staged recordInitialVersions
		var versions []*RecordStreamVersion
		if binding, ok := streams.(recordInitialStreams); ok && self.forVaultMerge && readVersion == 0 {
			staged, err = binding.initialVersions(ctx, streams, logId, head.SidecarId)
		}
		inParts, _ := streams.(recordStreamsInParts)
		if staged != nil || err != nil {
			inParts = nil
		} else if inParts == nil {
			versions, err = streams.ReadStream(ctx, logId, head.SidecarId, readVersion)
		}
		if inParts == nil {
			testHookBarrier("record.read.after", hookKey)
		}
		if err != nil {
			return false, err
		}
		visit := func(version *RecordStreamVersion, entries []BlobSource) (bool, error) {
			if version.Version <= readVersion {
				return false, nil
			}
			ahead, err := self.readVersionFrom(ctx, streams, auth, log, head.SidecarId, version, false, entries)
			if err != nil || ahead {
				return ahead, err
			}
			readVersion = version.Version
			return false, nil
		}
		ahead, err := func() (ahead bool, err error) {
			if staged != nil {
				defer func() {
					if closeErr := staged.close(); closeErr != nil {
						err = errors.Join(err, closeErr)
					}
				}()
				if auth, err = self.authInHand(auth, logId); err != nil {
					return false, err
				}
				return staged.walk(ctx, visit)
			}
			take := func(versions []*RecordStreamVersion) (bool, error) {
				defer CloseRecordStreamVersions(versions)
				var err error
				if auth, err = self.authInHand(auth, logId); err != nil {
					return false, err
				}
				log.signatures = newRecordSignatures(auth, self.settings.SignatureCheckCount, versions, readVersion)
				defer func() {
					log.signatures.close()
					log.signatures = nil
				}()
				for _, version := range versions {
					ahead, err := visit(version, nil)
					if err != nil || ahead {
						return ahead, err
					}
				}
				return false, nil
			}
			if inParts == nil {
				return take(versions)
			}
			err = inParts.readStreamParts(ctx, logId, head.SidecarId, readVersion, func(versions []*RecordStreamVersion) (bool, error) {
				var err error
				ahead, err = take(versions)
				return ahead, err
			})
			testHookBarrier("record.read.after", hookKey)
			return ahead, err
		}()
		if err != nil {
			return false, err
		}
		if ahead {
			complete = false
		}
	}
	return complete, nil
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
	log, err := self.lockViewed(ctx, logId, bound)
	if err != nil {
		return err
	}
	if log == nil {
		view(nil)
		return nil
	}
	defer log.syncLock.Unlock()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	view(log)
	return nil
}

// The log of a view, its sync lock taken as viewSynced says, for the caller to let go; nil, and no lock taken, for a
// log this reader has never read.
func (self *RecordReader) lockViewed(ctx context.Context, logId Id, bound func(ctx context.Context) (context.Context, func())) (*recordReadLog, error) {
	testHookBarrier("record.view.before", recordChainIdText(logId))
	log := func() *recordReadLog {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.logs[logId]
	}()
	if log == nil {
		return nil, nil
	}
	if !log.syncLock.TryLock() {
		testHookBarrier("record.view.wait", recordChainIdText(logId))
		if bound != nil {
			waitCtx, release := bound(ctx)
			defer release()
			ctx = waitCtx
		}
		if err := recordLockContext(ctx, &log.syncLock); err != nil {
			return nil, err
		}
	}
	return log, nil
}

// Takes the log's sync lock once the sync or body fetch now holding it ends, or answers ctx's error where ctx ends
// first: that read can take minutes in a vault far behind, and a caller's own bound holds for the wait too.
func (self *recordReadLog) lockSync(ctx context.Context) error {
	if self.syncLock.TryLock() {
		return nil
	}
	return recordLockContext(ctx, &self.syncLock)
}

// Takes lock: at once where nobody holds it, an ended ctx too, which bounds the wait alone. Else once its holder lets it
// go, or answers ctx's error where ctx ends first; the lock, taken after that, goes back at once. The goroutine waiting
// for it ends as the holder lets go. A lock that can't be tried is waited for from the start.
func recordLockContext(ctx context.Context, lock sync.Locker) error {
	if tried, ok := lock.(interface{ TryLock() bool }); ok && tried.TryLock() {
		return nil
	}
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

// The log's streams as read, by stream id, each push a copy, and whether the last sync that ended read every stream to
// its head: false while a push waits on a pin this state has not reached, a stream wound back, or that sync failed.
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

// The time of the newest entry each writer has in the log, by its sidecar id: the writer's word, and no later than evs
// says it came. A writer's entries reach the log in the order it wrote them, up to a batch a push, so what it wrote
// before that time is here where Streams says the log was read to its heads; a push's own time says no such thing.
func (self *RecordReader) NewestEntryTimes(logId Id) map[Id]time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	times := map[Id]time.Time{}
	log, ok := self.logs[logId]
	if !ok {
		return times
	}
	for _, entry := range log.ordered {
		if entry == nil || entry.Header == nil || entry.Header.Header == nil {
			continue
		}
		writerId, err := IdFromBytes(entry.Header.Header.GetWriterSidecarId())
		if err != nil {
			continue
		}
		at := time.UnixMilli(min(entry.Header.Header.GetTimeMillis(), entry.PushTimeMillis)).UTC()
		if times[writerId].Before(at) {
			times[writerId] = at
		}
	}
	return times
}

// A missing header has no kind, even when the caller requests kind zero.
func (self *RecordReadEntry) matchesKind(kinds []RecordKind) bool {
	return self != nil && self.Header != nil && self.Header.Header != nil && slices.Contains(kinds, self.Kind())
}

// The entries of kinds read at or after index from of the log's read order, each a copy, and the index to ask from
// next: how a follower of a few kinds reads on without copying the log. Once a loss had the log read again, it reads on
// from the new read's first entry (record_reader_loss.go's followed row).
func (self *RecordReader) EntriesOfKinds(logId Id, from int, kinds ...RecordKind) ([]*RecordReadEntry, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil, 0
	}
	entries := []*RecordReadEntry{}
	for _, entry := range log.ordered[min(max(from-log.orderedBase, 0), len(log.ordered)):] {
		if entry.matchesKind(kinds) {
			entries = append(entries, entry.clone())
		}
	}
	return entries, log.orderedBase + len(log.ordered)
}

// An ordered projection of the opened Body field. Hold stateLock for the
// cursor's whole lifetime. Only inspect the borrowed values locally, without
// callbacks or I/O. Neither a row nor its bytes may outlive that lock.
type recordInlineCursor struct {
	remaining []*RecordReadEntry
	kinds     []RecordKind
	done      <-chan struct{}
	row       recordInlineRow
}

// An inline row as the cursor yields it: its header, state, whether its body is invalid, and the body.
type recordInlineRow struct {
	header  *StoredRecordHeader
	state   RecordEntryState
	invalid bool
	body    []byte
}

// A cursor over logId's resident rows of kinds, which stops when done closes. The caller holds the reader lock.
func (self *RecordReader) inlineBodiesWithLock(logId Id, done <-chan struct{}, kinds ...RecordKind) recordInlineCursor {
	cursor := recordInlineCursor{done: done, kinds: kinds}
	if log := self.logs[logId]; log != nil {
		cursor.remaining = log.ordered
	}
	return cursor
}

// One row until the next call. Skip a missing Body, including a large BodyBlob,
// as EntriesOfKinds callers checking Body do. A nil row without error ends the
// snapshot. On cancellation the caller obtains ctx.Err after releasing the lock.
func (self *recordInlineCursor) next() (*recordInlineRow, error) {
	for {
		select {
		case <-self.done:
			return nil, context.Canceled
		default:
		}
		if len(self.remaining) == 0 {
			return nil, nil
		}
		entry := self.remaining[0]
		self.remaining = self.remaining[1:]
		if !entry.matchesKind(self.kinds) || entry.Body == nil {
			continue
		}
		self.row = recordInlineRow{header: entry.Header, state: entry.State, invalid: entry.BodyInvalid, body: entry.Body}
		return &self.row, nil
	}
}

// Callers without an error result must never need scratch. The ordered
// slice is already authoritative during a compact update, including a
// publication before capture, and remains so through local erasures.
func (self *recordReadLog) leafWithLock(leaf [sha256.Size]byte) (*RecordReadEntry, bool) {
	if self.notes == nil {
		entry, held := self.leafEntries[leaf]
		return entry, held
	}
	for _, entry := range self.ordered {
		if entry.Leaf == leaf {
			return entry, true
		}
	}
	return nil, false
}

// The entry read with leaf, false for none.
func (self *RecordReader) EntryOfLeaf(logId Id, leaf [sha256.Size]byte) (*RecordReadEntry, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil, false
	}
	entry, held := log.leafWithLock(leaf)
	if !held || entry.Right != RecordEntryRightJudged {
		return nil, false
	}
	return entry.clone(), true
}

// recordReadFull treats a short read as an input failure. Keep that origin through the framing
// walk and body open, even when the underlying error wraps one of the parser's refusal values.
type recordMergeReadInput struct {
	*BlobReader
	failed bool
}

// Reads through, marking the input failed on a short read.
func (self *recordMergeReadInput) ReadAt(p []byte, off int64) (int, error) {
	n, err := self.BlobReader.ReadAt(p, off)
	if n != len(p) {
		self.failed = true
	}
	return n, err
}

// A borrowed inline body can fail a second read after the push has been sorted.
type recordInlineBody struct {
	BlobSource
}

// The private merge reader and the ordinary local vault need only a view of the inline ciphertext.
// The caller owns the stream Blob through the sorted push and closes it with the other versions.
// The initial scan keeps the read-before-parse error order, including a scratch failure inside
// an erased body or a skipped field.
// Reuse its window for the framing walk. Only the signed header still needs a whole read.
// The bool is true only for malformed framing. As in RecordStreamBytes, a cancellation cannot
// displace the result of the local read. An immutable Blob may still fail on a later access.
func (self *recordEntryFields) readMergeEntry(source BlobSource) (BlobSource, bool, error) {
	size := source.Size()
	if size < 0 || int64(math.MaxInt) < size {
		return nil, false, fmt.Errorf("record: %d bytes to read whole", size)
	}
	reader := &recordMergeReadInput{BlobReader: NewBlobReader(source)}
	defer reader.Close()
	window := make([]byte, recordWireWindowByteCount)
	defer clear(window)
	for offset := int64(0); offset < size; {
		part := window[:min(int64(len(window)), size-offset)]
		if err := recordReadFull(reader, part, offset); err != nil {
			return nil, false, err
		}
		offset += int64(len(part))
	}
	wire := &recordWireReader{source: reader, window: window}
	places, err := recordEntryPlacesOf(wire, 0, size)
	if err != nil {
		return nil, !reader.failed && errors.Is(err, ErrRecordDepositInvalid), err
	}
	self.signed, self.version = places.signed, places.version
	self.keyIndex, self.bodyApart = places.keyIndex, places.bodyApart
	// readVersion uses a slot only when it has exactly one id's length.
	if places.keySlotId.byteCount() == int64(len(Id{})) {
		self.keySlotId = make([]byte, len(Id{}))
		if err := recordReadFull(reader, self.keySlotId, places.keySlotId.value); err != nil {
			return nil, false, err
		}
	}
	if body := places.sealedBody; body != nil {
		return BlobSection(source, body.value, body.byteCount()), false, nil
	}
	return BlobSection(source, 0, 0), false, nil
}

// Verifies one push's entries in §16.8's order and keeps what passes. True when the push's pin is ahead of this
// state, and the stream's read stops before it. A merge stream's push, at or below its EvsMoved, takes the file
// header's merged checks, and never waits on a pin.
func (self *RecordReader) readVersion(ctx context.Context, streams RecordStreams, auth RecordAuthView, log *recordReadLog, streamId Id, version *RecordStreamVersion, merged bool) (bool, error) {
	return self.readVersionFrom(ctx, streams, auth, log, streamId, version, merged, nil)
}

// An initial replay supplies borrowed sections. Public callers own each entry's Blob as before.
func (self *RecordReader) readVersionFrom(ctx context.Context, streams RecordStreams, auth RecordAuthView, log *recordReadLog, streamId Id, version *RecordStreamVersion, merged bool, entries []BlobSource) (bool, error) {
	type arrived struct {
		fields     *recordEntryFields
		sealedBody BlobSource
		verified   *RecordVerifiedHeader
		path       string
		// the writer's chain this entry joins (recordMergedChainId), its writer's id but for a merged entry of
		// another log
		chainId Id
	}
	arrivals := []*arrived{}
	refusedCount := 0
	// The native local vault and a private native projection may borrow the body.
	// Other public readers and closed merge streams keep their read boundary.
	local := !merged && (log.pinIndex != nil || log.payloads != nil)
	for i, streamEntry := range version.Entries {
		fields := &recordEntryFields{}
		var sealedBody BlobSource
		var err error
		if self.forVaultMerge || local {
			var malformed bool
			var source BlobSource = streamEntry.Entry
			if entries != nil {
				source = entries[i]
			}
			sealedBody, malformed, err = fields.readMergeEntry(source)
			if err != nil && !malformed {
				return false, err
			}
			if local && err == nil {
				sealedBody = recordInlineBody{BlobSource: sealedBody}
			}
		} else {
			entryBytes, readErr := RecordStreamBytes(streamEntry.Entry)
			if readErr != nil {
				return false, readErr
			}
			if merged {
				err = fields.parse(entryBytes)
			} else {
				// An ordinary read never rewrites the entry. Keep its fields through the sort
				// without a second copy of the sealed body in fields.kept.
				err = fields.parseFields(entryBytes, false)
			}
		}
		if err != nil {
			refusedCount += 1
			self.raise(SidecarRecordAlarmBadEntry, log.logId, &streamId)
			continue
		}
		var verified *RecordVerifiedHeader
		var chainId Id
		if merged {
			verified, chainId, err = self.verifyMerged(auth, log, streamId, fields, version)
		} else {
			arrival := &RecordEntryArrival{
				StreamSidecarId: streamId, PushPin: version.AuthPin, UnretainedAtHead: self.unretainedAtHead,
				// a private payload generation has no place apart for an entry not judged
				RowsPastRetention: !log.payloadReserved,
			}
			verified, err = verifyRecordEntry(auth, log.logId, fields.signed, arrival, log.signatures.of(streamEntry))
			if errors.Is(err, ErrRecordAuthAhead) {
				return true, nil
			}
			if err == nil {
				chainId = recordIdOf(verified.Header.Header.GetWriterSidecarId())
			}
		}
		if err != nil {
			writerId := streamId
			if header, _, parseErr := recordSignedHeader(fields.signed); parseErr == nil {
				writerId = recordIdOf(header.Header.GetWriterSidecarId())
			}
			self.log.Warningf("[record]an entry of %s in log %s refused: %s", writerId, log.logId, err)
			if !errors.Is(err, ErrRecordAuthNotRetained) {
				self.raise(SidecarRecordAlarmBadEntry, log.logId, &writerId)
			}
			refusedCount += 1
			continue
		}
		if self.forVaultMerge || local {
			// Verification owns a copy of the exact envelope. Release the parser's copy
			// and the decoded Signed before sorting. Public entries still need SignedBytes.
			fields.signed = nil
			verified.Signed = nil
			if self.forVaultMerge {
				self.keepWriterSigned(log, verified)
				verified.SignedBytes = nil
			}
		}
		arrivals = append(arrivals, &arrived{fields: fields, sealedBody: sealedBody, verified: verified, path: streamEntry.Path, chainId: chainId})
	}
	slices.SortStableFunc(arrivals, func(a *arrived, b *arrived) int {
		return RecordCompareInPush(a.verified.Header, b.verified.Header)
	})
	slotRows := map[uint32][]byte{}
	slotRead := false
	push := &RecordReadPush{Version: version.Version, TimeMillis: version.TimeMillis, Chain: bytes.Clone(version.Chain)}
	// The current leaf is counted before either read. Any earlier leaf has already
	// published its location, even a header whose body will be fetched separately.
	interrupted := func(err error) (bool, error) {
		if local && 1 < len(push.Leaves) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if log.partialVersions == nil {
				log.partialVersions = map[Id]uint64{}
			}
			log.partialVersions[streamId] = version.Version
		}
		return false, err
	}
	// Only the unaliased payload owner can share an immutable, detached
	// pin. Keep it local to this push, even for the same leaf or pin in
	// another version. Ordinary readers own each copy separately.
	var pushPin *bridge.AuthPin
	for _, arrival := range arrivals {
		header := arrival.verified.Header
		writerId := recordIdOf(header.Header.GetWriterSidecarId())
		// a merged entry's narrowing was judged in its source's log, at positions of that log (the file header)
		if !merged && !self.kindAdmitted(auth, log.logId, writerId, arrival.verified) {
			refusedCount += 1
			self.log.Warningf("[record]an entry of %s in log %s refused: it may not write kind %d there", writerId, log.logId, header.Kind())
			self.raise(SidecarRecordAlarmBadEntry, log.logId, &writerId)
			continue
		}
		push.Leaves = append(push.Leaves, RecordReadPushLeaf{Leaf: header.LeafHash(), Kind: header.Kind()})
		entryCopy := &RecordEntryCopy{
			StreamSidecarId: streamId, Version: version.Version, Path: arrival.path, KeyIndex: arrival.fields.keyIndex,
			TimeMillis: version.TimeMillis,
		}
		if pin := version.AuthPin; pin != nil {
			// Use the same projection at the same point as before. A slot
			// callback can change the binding's pin between arrivals. Keep
			// unknown-bearing pins on the independent-copy path.
			share := !merged && log.payloads != nil && len(pin.ProtoReflect().GetUnknown()) == 0
			chain := pin.GetChain()
			if share && pushPin != nil && pushPin.Version == pin.GetVersion() &&
				(pushPin.Chain == nil) == (chain == nil) && bytes.Equal(pushPin.Chain, chain) {
				entryCopy.AuthPin = pushPin
			} else {
				entryCopy.AuthPin = &bridge.AuthPin{Version: pin.GetVersion(), Chain: bytes.Clone(chain)}
				if share {
					pushPin = entryCopy.AuthPin
				}
			}
		}
		if len(arrival.fields.keySlotId) == len(Id{}) {
			entryCopy.SlotId = Id(arrival.fields.keySlotId)
		}
		leaf := header.LeafHash()
		var indexed *RecordReadEntry
		if log.notes != nil {
			var err error
			indexed, err = log.payloads.lookupLeaf(ctx, leaf)
			if err != nil {
				return false, err
			}
		}
		held := false
		if err := self.publishVersion(ctx, func() *Blob {
			entry, ok := indexed, indexed != nil
			if log.notes == nil {
				entry, ok = log.leafEntries[leaf]
			}
			if !ok {
				return nil
			}
			held = true
			if !arrival.verified.RightUnchecked && arrival.verified.VouchedBy == (Id{}) && entry.VouchedBy == (Id{}) {
				log.judgeEntryWithLock(arrival.chainId, entry)
			}
			repeated := false
			// A retry still contributes every leaf to the push, but its verified prefix
			// already recorded those locations. Distinct paths and slots are new copies.
			if partial, retry := log.partialVersions[streamId]; retry && partial == version.Version {
				repeated = slices.ContainsFunc(entry.Copies, func(previous *RecordEntryCopy) bool {
					return previous.StreamSidecarId == streamId && previous.Version == version.Version &&
						previous.Path == entryCopy.Path && previous.SlotId == entryCopy.SlotId && previous.KeyIndex == entryCopy.KeyIndex &&
						previous.TimeMillis == entryCopy.TimeMillis && proto.Equal(previous.AuthPin, entryCopy.AuthPin)
				})
			}
			// a copy: shown once, every copy's place kept, the earlier push time standing
			if !repeated {
				entry.Copies = append(entry.Copies, entryCopy)
				entry.PushTimeMillis = min(entry.PushTimeMillis, version.TimeMillis)
			}
			gone := log.erasedKeys[RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}]
			if repeated && (!gone || entry.State.KeyGone()) {
				return nil
			}
			var discard *Blob
			if gone {
				discard = recordEraseArrivalWithLock(entry)
			} else {
				log.hideWithLock(entry)
			}
			log.searchChangedWithLock()
			if arrival.fields.bodyApart && !repeated {
				log.noteBodyApartWithLock(streamId, entryCopy, entry)
				log.searchChangedWithLock()
			}
			return discard
		}); err != nil {
			return false, err
		}
		if held {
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
		if arrival.verified.RightUnchecked {
			entry.Right = RecordEntryRightUnchecked
		}
		if vouchedBy := arrival.verified.VouchedBy; vouchedBy != (Id{}) {
			entry.Right, entry.VouchedBy = RecordEntryRightVouched, vouchedBy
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
					return interrupted(err)
				}
				// A binding can detach this enrollment in ReadSlot.
				// Avoid starting a body open after observed retirement.
				if self.pinSession != nil {
					if err := self.pinSession.check(); err != nil {
						if ended := ctx.Err(); ended != nil {
							return false, ended
						}
						return false, err
					}
				}
				slotRead = true
			}
			sealedBody := arrival.sealedBody
			if sealedBody == nil {
				sealedBody = BlobOf(arrival.fields.sealedBody)
			}
			if err := self.openBodyWithSink(log.logId, writerId, entry, arrival.fields, sealedBody, slotRows, entryCopy.SlotId == version.SlotId, log.payloads); err != nil {
				return interrupted(err)
			}
		}
		if log.payloads != nil {
			if err := self.captureArrival(ctx, log, streamId, arrival.chainId, writerId, entry, entryCopy); err != nil {
				return false, err
			}
			arrival.verified.SignedBytes = nil
			continue
		}
		if err := self.publishArrival(ctx, log, streamId, arrival.chainId, writerId, entry, entryCopy); err != nil {
			return false, err
		}
		self.applyReadEntry(log, writerId, entry)
	}
	// a body file completes the header at its n in this stream, from this push or an earlier one
	orphans := 0
	if err := self.publishVersion(ctx, func() *Blob {
		orphans = log.takeBodyFilesWithLock(streamId, version)
		if orphans < len(version.Bodies) {
			// a body that no view showed can be fetched now
			log.searchGrewWithLock()
		}
		return nil
	}); err != nil {
		return false, err
	}
	for range orphans {
		self.raise(SidecarRecordAlarmBadEntry, log.logId, &streamId)
	}
	// Only a push read whole counts. A failed slot or body read leaves the push for a retry.
	return false, self.publishVersion(ctx, func() *Blob {
		delete(log.partialVersions, streamId)
		// A normal or closed merge push and its watermark commit together.
		log.streamPushes[streamId] = append(log.streamPushes[streamId], push)
		log.streamVersions[streamId] = version.Version
		if 0 < refusedCount {
			log.refusedCounts[streamId] += refusedCount
		}
		log.searchGrewWithLock()
		return nil
	})
}

// Detach before erasure can take ownership. Until capture installs
// its reference, retirement or a callback panic must drop the blob here.
func (self *RecordReader) captureArrival(ctx context.Context, log *recordReadLog, streamId, chainId, writerId Id, entry *RecordReadEntry, location *RecordEntryCopy) (err error) {
	committed, inner := entry.CommittedBlob, entry.BodyBlob
	entry.CommittedBlob, entry.BodyBlob = nil, nil
	handed := false
	defer func() {
		if !handed {
			recordClearOpenedBytes(entry)
			if committed != nil {
				if problem := committed.Close(); problem != nil {
					err = errors.Join(err, problem)
				}
			}
		}
	}()
	if err := self.publishArrival(ctx, log, streamId, chainId, writerId, entry, location); err != nil {
		return err
	}
	// Erasure and coverage must consume the opened bytes first.
	self.applyReadEntry(log, writerId, entry)
	handed = true
	return log.payloads.capture(entry, committed, inner)
}

// Preserve the stream's cancellation and partial-retry boundaries.
// Only retirement newly refuses a verified arrival. If the caller also
// canceled, resolve its cause outside the reader and session locks.
func (self *RecordReader) publishVersion(ctx context.Context, apply func() *Blob) error {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		var discard *Blob
		defer func() {
			// An erased blob must be closed before the next reader,
			// but removal must never run under session admission.
			if discard != nil {
				discard.Close()
			}
		}()
		if self.pinSession != nil {
			if err := self.pinSession.enter(); err != nil {
				return err
			}
			defer self.pinSession.leave()
		}
		discard = apply()
		return nil
	}()
	if err != nil {
		if ended := ctx.Err(); ended != nil {
			return ended
		}
	}
	return err
}

// Defer only the physical close until publishVersion leaves admission.
func recordEraseArrivalWithLock(entry *RecordReadEntry) *Blob {
	discard := entry.CommittedBlob
	entry.CommittedBlob = nil
	recordEraseEntryWithLock(entry)
	return discard
}

// A slot read, body open or fork alarm can retire the host before the
// new entry escapes. Only a published entry can keep its plaintext.
func (self *RecordReader) publishArrival(ctx context.Context, log *recordReadLog, streamId, chainId, writerId Id, entry *RecordReadEntry, location *RecordEntryCopy) (err error) {
	kept := false
	if self.pinSession != nil {
		defer func() {
			if !kept {
				recordClearOpenedBytes(entry)
				if entry.CommittedBlob != nil {
					if problem := entry.CommittedBlob.Close(); problem != nil {
						err = errors.Join(err, problem)
					}
				}
			}
		}()
	}
	publish := func() *Blob {
		var discard *Blob
		erased, expired := log.erasedEntryWithLock(entry)
		if erased || log.erasedKeys[RecordSlotKey{SlotId: location.SlotId, KeyIndex: location.KeyIndex}] {
			discard = recordEraseArrivalWithLock(entry)
		}
		if entry.State == RecordEntryErased && expired {
			entry.State = RecordEntryExpired
		}
		log.hideWithLock(entry)
		if log.notes == nil {
			log.leafEntries[entry.Leaf] = entry
		}
		log.addWithLock(entry)
		if entry.BodyApart {
			log.noteBodyApartWithLock(streamId, location, entry)
		}
		log.noteEntryIdWithLock(entry)
		if log.redactedRows[entry.EntryId] != nil {
			// its replacement was read first
			log.showRedactedWithLock(entry.EntryId)
		}
		if recordKindStandsAlone(entry.Kind()) {
			log.searchGrewWithLock()
		} else {
			log.searchChangedWithLock()
		}
		kept = true
		return discard
	}
	if err := self.publishVersion(ctx, func() *Blob {
		if log.chainEntryWithLock(chainId, writerId, entry).forked {
			entry.State = RecordEntryForked
			return nil
		}
		return publish()
	}); err != nil || kept {
		return err
	}
	// Keep the chain verdict visible to the alarm and the row invisible.
	self.raise(SidecarRecordAlarmChainFork, log.logId, &writerId)
	return self.publishVersion(ctx, publish)
}

// Apply each new entry's effects before the private reader releases its opened bytes. Copies, late erasures,
// coverage and body files still use the ids, sequence, state, leaf and locations. Keep a spilled blob until
// the usual erasure or end-of-sync cleanup so its removal and error handling stay in the same order.
func (self *RecordReader) applyReadEntry(log *recordReadLog, writerId Id, entry *RecordReadEntry) {
	if entry.Kind() == RecordKindErasure && entry.Body != nil && entry.Right == RecordEntryRightJudged && self.erasureStands(log.logId, entry) {
		self.applyErasureEntry(log, entry)
	}
	if entry.Kind() == RecordKindShownAgain && recordApplyShownAgain != nil {
		recordApplyShownAgain(self, log, entry)
	}
	if entry.Kind() == RecordKindCoverage && entry.Body != nil {
		self.applyCoverageEntry(log, writerId, entry)
	}
	if entry.Kind() == RecordKindRedacted {
		self.applyRedactedEntry(log, entry)
	}
	if self.forVaultMerge {
		recordClearOpenedBytes(entry)
		// The private reader has already sorted, checked the chain and saved the leaf. Its only later
		// header reads are the source log and the writer's sequence. Drop the raw header, content
		// references and unknown fields. A second read checks the original leaf against entry.Leaf.
		header := entry.Header.Header
		logId, writer, seq, kind := header.GetLogId(), header.GetWriterSidecarId(), header.GetSeq(), header.GetKind()
		header.Reset()
		header.LogId, header.WriterSidecarId, header.Seq, header.Kind = logId, writer, seq, kind
		entry.Header.Bytes = nil
	}
}

// Reads the log's merge streams past what this reader read (the file header's merge row): each closed one's history
// after checking its history reaches its EvsMoved; an open one waits unread. False where the marker or the history
// disagrees with the closed head, with an alarm for each such stream, and where one closed at a pin this state hasn't
// reached waits, with none. errRecordLossTaken, with nothing of the log read, where the look at their heads showed a
// loss this reader had read past.
func (self *RecordReader) readMerged(ctx context.Context, merge RecordMergeStreams, streams RecordStreams, auth RecordAuthView, log *recordReadLog) (bool, error) {
	heads, err := merge.MergedStreams(ctx, log.logId)
	if err != nil {
		return false, err
	}
	if auth, err = self.authInHand(auth, log.logId); err != nil {
		return false, err
	}
	if taken, err := self.takeLosses(ctx, streams, log, nil); err != nil {
		return false, err
	} else if taken {
		return false, errRecordLossTaken
	}
	slices.SortFunc(heads, func(a *RecordMergeHead, b *RecordMergeHead) int {
		if order := a.SidecarId.Cmp(b.SidecarId); order != 0 {
			return order
		}
		return a.MigrationId.Cmp(b.MigrationId)
	})
	hookKey := recordChainIdText(log.logId)
	complete := true
	for _, head := range heads {
		if head.Ahead {
			complete = false
			continue
		}
		if head.Moved == nil {
			// a merge's stream is its merge's only once its EvsMoved closes it
			continue
		}
		ingesterId := head.SidecarId
		boundary, vouched, err := recordMergeBoundary(auth, log.logId, head)
		if errors.Is(err, ErrRecordAuthAhead) {
			complete = false
			continue
		}
		if errors.Is(err, errRecordMergeUnvouched) {
			took, tookErr := self.tookMergedWithLock(log, head)
			if tookErr != nil {
				return false, tookErr
			}
			if took {
				_, boundary, err = recordMergeClosed(log.logId, head)
			}
		}
		if err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[record]a merge stream of log %s refused: %s", log.logId, err)
			}
			self.raise(SidecarRecordAlarmBadEntry, log.logId, &ingesterId)
			complete = false
			continue
		}
		streamId := RecordMergeStreamId(head.SidecarId, head.MigrationId)
		readVersion := func() uint64 {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if log.streamRefIds[streamId] != head.RefId {
				isNew := log.streamRefIds[streamId] == (Id{})
				log.streamRefIds[streamId] = head.RefId
				if isNew {
					log.searchGrewWithLock()
				} else {
					log.searchChangedWithLock()
				}
			}
			log.mergeVouched[streamId] = vouched
			return log.streamVersions[streamId]
		}()
		pinned, err := self.pinnedVersion(log, streamId)
		if err != nil {
			return false, err
		}
		if head.Version < max(readVersion, pinned) {
			// a lost read, as a stream's (Sync)
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				log.searchChangedWithLock()
			}()
			self.raise(SidecarRecordAlarmChainFork, log.logId, &ingesterId)
			complete = false
			continue
		}
		if boundary.Version == readVersion {
			continue
		}
		testHookBarrier("record.read.before", hookKey)
		versions, err := merge.ReadMerged(ctx, log.logId, head.SidecarId, head.MigrationId, readVersion)
		testHookBarrier("record.read.after", hookKey)
		if err != nil {
			return false, err
		}
		valid, err := func() (bool, error) {
			defer CloseRecordStreamVersions(versions)
			// Do not publish any prefix of a read whose verified history does not reach the closed head.
			if !recordMergeHistoryReaches(versions, readVersion, boundary.Version, boundary.Chain[:]) {
				return false, nil
			}
			for _, version := range versions {
				if _, err := self.readVersion(ctx, streams, auth, log, streamId, version, true); err != nil {
					return false, err
				}
			}
			return true, nil
		}()
		if err != nil {
			return false, err
		}
		if !valid {
			self.raise(SidecarRecordAlarmBadEntry, log.logId, &ingesterId)
			complete = false
		}
	}
	return complete, nil
}

// A merge binding verifies each version's chain. Require a contiguous suffix with the exact head before using it.
func recordMergeHistoryReaches(versions []*RecordStreamVersion, afterVersion uint64, headVersion uint64, headChain []byte) bool {
	versionNumber := afterVersion
	for _, version := range versions {
		if version == nil || version.Version <= versionNumber || version.Version-versionNumber != 1 || len(version.Chain) != sha256.Size {
			return false
		}
		versionNumber = version.Version
	}
	return len(versions) != 0 && versionNumber == headVersion && bytes.Equal(versions[len(versions)-1].Chain, headChain)
}

// A merge stream's EvsMoved checked for logId's reader (the file header's merge row): naming the log, the stream's ref
// and migration, and the exact head the binding states, v and C_v, and signed under evs-moved by a device that may close
// it (judgeRecordMergeSigner), its identity key in auth verifying it, or vouched for by another, a repo admin of the log
// in auth (record_merge_vouch.go). The boundary it names and whom its signer vouches for, ErrRecordAuthAhead for one this
// state can't judge yet, or ErrRecordEntryRefused: errRecordMergeUnvouched where a signer who stands is all it lacks.
func recordMergeBoundary(auth RecordAuthView, logId Id, head *RecordMergeHead) (*EvsMovedBoundary, *recordMergeVouched, error) {
	signed, boundary, err := recordMergeClosed(logId, head)
	if err != nil {
		return nil, nil, err
	}
	vouched, err := judgeRecordMergeSigner(auth, logId, boundary, head.WriterKeys)
	if errors.Is(err, ErrRecordAuthAhead) {
		return nil, nil, err
	}
	if err == nil {
		key := auth.IdentityKey(boundary.SignerId)
		if len(key) == 0 {
			err = fmt.Errorf("%w: no identity key for an EvsMoved's signer", ErrRecordEntryRefused)
		} else if verifyErr := bridge.VerifySigned(signed, evsMovedPurpose, bridge.SignedType_SIGNED_EVS_MOVED, bridge.SignedKeyAlgSigning, key); verifyErr != nil {
			err = fmt.Errorf("%w: an EvsMoved's signature: %w", ErrRecordEntryRefused, verifyErr)
		} else {
			return boundary, vouched, nil
		}
	}
	if merge, ok := recordMergeEntryOf(auth, boundary.SourceGenesisSha256); ok && merge.GivesOver(boundary.SignerId) {
		// the log's merge entry judges its device, which it outlives: what refuses that one stays refused
		return nil, nil, err
	}
	// whoever closed it was judged above, at its pin too, so another's word counts here alone
	if slices.ContainsFunc(recordMergeSigners(auth, logId, head), func(signerId Id) bool { return signerId != boundary.SignerId }) {
		return boundary, nil, nil
	}
	return nil, nil, fmt.Errorf("%w: %w", errRecordMergeUnvouched, err)
}

// Whether this reader took the merge stream through head before, in this run or, by its pin, in one before it. The caller
// holds the log's sync lock.
func (self *RecordReader) tookMergedWithLock(log *recordReadLog, head *RecordMergeHead) (bool, error) {
	streamId := RecordMergeStreamId(head.SidecarId, head.MigrationId)
	pinned, err := self.pinnedVersion(log, streamId)
	if err != nil {
		return false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return head.Version != 0 && head.Version == max(log.streamVersions[streamId], pinned), nil
}

// Steps 2 and 3 for one entry of a merge stream (the file header's merge row): its verified header and the chain it
// joins, fixing the stream's source vault at its first entry naming another log.
func (self *RecordReader) verifyMerged(auth RecordAuthView, log *recordReadLog, streamId Id, fields *recordEntryFields, version *RecordStreamVersion) (*RecordVerifiedHeader, Id, error) {
	if fields.bodyApart {
		return nil, Id{}, fmt.Errorf("%w: a merged entry filed apart", ErrRecordEntryRefused)
	}
	sourceLogId, fixed, vouched := func() (Id, bool, *recordMergeVouched) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		sourceLogId, fixed := log.mergeSourceLogIds[streamId]
		return sourceLogId, fixed, log.mergeVouched[streamId]
	}()
	var source *Id
	if fixed {
		source = &sourceLogId
	}
	verified, entryLogId, err := verifyRecordMergedEntry(auth, log.logId, fields.signed, source, version.AuthPin.GetVersion(), vouched)
	if err != nil {
		return nil, Id{}, err
	}
	if verified.VouchedBy != (Id{}) && log.payloadReserved {
		return nil, Id{}, fmt.Errorf("%w: a private payload generation has no place apart for an entry not judged", ErrRecordEntryRefused)
	}
	if entryLogId != log.logId && !fixed {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			log.mergeSourceLogIds[streamId] = entryLogId
		}()
	}
	writerId := recordIdOf(verified.Header.Header.GetWriterSidecarId())
	return verified, recordMergedChainId(log.logId, entryLogId, writerId), nil
}

// The merged checks, steps 2 and 3, of one entry filed in logId's merge stream (the file header's merge row; RECORD.md
// section 4.1): its Signed is a record header signed by its writer, verifying under the writer's identity key in the
// state now; its log_id names logId or sourceLogId, any other log where sourceLogId is nil; and no compromise
// revocation of the writer reaches position, the merge push's pin, 0 for a push with none, which nothing passes. No
// pin is judged and no right asked: the entry's were judged in its source's log (D-EVS-82). An entry of another log
// whose writer vouched names verifies under that key instead, whatever the state says of the id
// (record_merge_vouched.go). Its verified header and the log its log_id names, or ErrRecordEntryRefused.
func verifyRecordMergedEntry(auth RecordAuthView, logId Id, signedBytes []byte, sourceLogId *Id, position uint64, vouched *recordMergeVouched) (*RecordVerifiedHeader, Id, error) {
	header, signed, err := recordSignedHeader(signedBytes)
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: %v", ErrRecordEntryRefused, err)
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_RECORD_HEADER) {
		return nil, Id{}, fmt.Errorf("%w: a Signed of type %#x", ErrRecordEntryRefused, signed.GetType())
	}
	writerId := recordIdOf(header.Header.GetWriterSidecarId())
	if !bytes.Equal(signed.GetSignerId(), writerId[:]) {
		return nil, Id{}, fmt.Errorf("%w: signed by another than its writer", ErrRecordEntryRefused)
	}
	entryLogId := recordIdOf(header.Header.GetLogId())
	if entryLogId != logId && sourceLogId != nil && entryLogId != *sourceLogId {
		return nil, Id{}, fmt.Errorf("%w: a merged entry of a third log", ErrRecordEntryRefused)
	}
	if position == 0 {
		return nil, Id{}, fmt.Errorf("%w: no push pin", ErrRecordEntryRefused)
	}
	verified := &RecordVerifiedHeader{Header: header, Signed: signed, SignedBytes: bytes.Clone(signedBytes)}
	var key []byte
	if entryLogId != logId {
		key = vouched.key(writerId)
	}
	if key != nil {
		verified.VouchedBy = vouched.deviceId
	} else {
		if since, compromised := auth.CompromisedSince(writerId); compromised && since <= position {
			return nil, Id{}, fmt.Errorf("%w: its writer's compromise revocation reaches the merge", ErrRecordEntryRefused)
		}
		key = auth.IdentityKey(writerId)
	}
	if len(key) == 0 {
		return nil, Id{}, fmt.Errorf("%w: no identity key for its writer", ErrRecordEntryRefused)
	}
	if err := verifyRecordSignature(signed, key); err != nil {
		return nil, Id{}, fmt.Errorf("%w: its signature: %v", ErrRecordEntryRefused, err)
	}
	return verified, entryLogId, nil
}

// The label recordMergedChainId digests under, a format value of this device's own.
const recordMergedChainIdLabel = "urnetwork-sidecar-v1/record-merged-chain\x00"

// The id a writer's chain is kept under in logId for an entry of entryLogId (section 5.5's chain step, which is per
// log and writer): the writer's own id for an entry of logId, and for a merged entry of another log, the first 16 bytes
// of a digest of that log and the writer, so its chain there never meets the writer's chain here.
func recordMergedChainId(logId Id, entryLogId Id, writerId Id) Id {
	if entryLogId == logId {
		return writerId
	}
	digest := sha256.New()
	digest.Write([]byte(recordMergedChainIdLabel))
	digest.Write(entryLogId[:])
	digest.Write(writerId[:])
	return Id(digest.Sum(nil)[:16])
}

// Keeps the first signed header of each writer of log, for a vault's merge: another log's state judges by it whether it
// takes that writer's entries. One that came from another log judges nobody, since a merge refuses it by itself.
func (self *RecordReader) keepWriterSigned(log *recordReadLog, verified *RecordVerifiedHeader) {
	writerId := recordIdOf(verified.Header.Header.GetWriterSidecarId())
	if recordIdOf(verified.Header.Header.GetLogId()) != log.logId {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if log.writerSigned[writerId] != nil {
		return
	}
	if log.writerSigned == nil {
		log.writerSigned = map[Id][]byte{}
	}
	log.writerSigned[writerId] = verified.SignedBytes
}

// Section 6.3's writer column where it narrows what step 3 admits: a receipt-only depositor files read entries of
// source observed alone, and a vault's membership and key entries come only from its own member's devices.
func (self *RecordReader) kindAdmitted(auth RecordAuthView, logId Id, writerId Id, verified *RecordVerifiedHeader) bool {
	header := verified.Header
	kind := header.Kind()
	if recordProgramKind(kind) {
		// VerifyRecordEntry already checked the member and vault at this direct push's authenticated pin.
		return true
	}
	observedRead := kind == RecordKindRead && RecordSource(header.Header.GetSource()) == RecordSourceObserved
	if past := verified.past; past != nil {
		// where the rows do not say, the entry is not judged, and nothing takes it for one of that kind
		return (past.right.receipts != recordPastYes || observedRead) &&
			(kind != RecordKindMembership && kind != RecordKindKey || past.ownVault != recordPastNo)
	}
	judged, err := auth.AtPosition(max(header.Header.GetPolicyVersion(), 1))
	if err != nil {
		judged = auth
	}
	if judged.ReceiptOnly(logId, writerId) {
		return observedRead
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
	return self.openBodyWithSink(logId, writerId, entry, fields, sealedBody, slotRows, inThisSlot, nil)
}

// Whether this reader opens the owner's private redaction entries in logId: the log is its own member's vault, and this
// sidecar one of their consented devices or their agents' enclave (RECORD.md section 6.4).
func (self *RecordReader) opensRedactions(logId Id) bool {
	vaultId, ok := recordThreadVault(self.authNow(), self.sidecarId)
	return ok && vaultId == logId
}

// Admission selects the sink. Deferred fetches keep ordinary ownership.
func (self *RecordReader) openBodyWithSink(logId Id, writerId Id, entry *RecordReadEntry, fields *recordEntryFields, sealedBody BlobSource, slotRows map[uint32][]byte, inThisSlot bool, payloads *recordPayloadSink) error {
	row, ok := slotRows[fields.keyIndex]
	if !ok || !inThisSlot {
		entry.State = RecordEntryErased
		return nil
	}
	invalid := func(alarm SidecarRecordAlarm) error {
		entry.BodyInvalid = true
		self.log.Warningf("[record]the body of an entry of %s in log %s, of kind %d, does not read: %s", writerId, logId, entry.Kind(), alarm)
		self.raise(alarm, logId, &writerId)
		return nil
	}
	private := entry.Kind().privateRedaction()
	if private && !self.opensRedactions(logId) {
		// an audit block's reader, or a tagged sidecar: the header stands, and the body is the owner's devices' alone
		entry.BodyGeneric = true
		return nil
	}
	key, salt, err := RecordSlotRowSplit(row)
	if err != nil {
		return invalid(SidecarRecordAlarmBadEntry)
	}
	// The borrowed view can fail a second read even after a successful initial scan.
	// Propagate that failure and leave the entry uncommitted.
	var input *recordMergeReadInput
	view, borrowed := sealedBody.(recordInlineBody)
	if borrowed {
		sealedBody = view.BlobSource
	}
	if self.forVaultMerge || borrowed {
		input = &recordMergeReadInput{BlobReader: NewBlobReader(sealedBody)}
		sealedBody = input
	}
	store := self.store
	var budget *BlobBudget
	if payloads != nil {
		store, budget = payloads.store, payloads.budget
	} else {
		budget = NewBlobBudget(int64(self.settings.ReadBodyByteCount))
	}
	committed, err := RecordOpenStream(entry.Header, sealedBody, key, salt, store, budget)
	clear(key)
	if input != nil {
		input.Close()
	}
	if err != nil {
		clear(salt)
		if input != nil && input.failed {
			return err
		}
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
	case private && version != recordEntryVersion:
		// no agent signs one, and a later version is no word of a build that knows what it holds
		clear(salt)
		entry.Version = version
		return invalid(SidecarRecordAlarmBadEntry)
	case version == recordEntryVersion && !private:
	case !private && recordEntryVersionAgentSigned(version) && recordAgentBodyStreamOpener != nil:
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
		// a version this reader does not know, or a private kind: kept, its header verified, its body shown generically
		if private {
			stored, err := RecordStreamBytes(committed)
			if err != nil {
				clear(salt)
				return err
			}
			capErr := RecordBodyValidateStored(entry.Kind(), stored)
			clear(stored)
			if capErr != nil {
				clear(salt)
				return invalid(SidecarRecordAlarmOverCap)
			}
		}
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
			if payloads != nil {
				entry.CommittedBlob, held = committed, true
			}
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
		if payloads != nil {
			// Keep the same validated committed bytes and inner view. The
			// projection releases the temporary slices after immediate effects.
			entry.CommittedBlob, entry.BodyBlob, held = committed, body, true
		}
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

// Step 4: the entry's place in its writer's chain, across every stream of the log: the chain kept under chainId,
// the writer's own id but for a merged chain of another log (recordMergedChainId), whose alarms name writerId.
func (self *recordReadLog) chainEntryWithLock(chainId, writerId Id, entry *RecordReadEntry) *recordChainVerdict {
	chain, ok := self.writerChains[chainId]
	if !ok {
		chain = newRecordReadChain()
		self.writerChains[chainId] = chain
		if chainId != writerId {
			self.chainWriterIds[chainId] = writerId
		}
	}
	seq := entry.Header.Header.GetSeq()
	verdict := chain.add(seq, [sha256.Size]byte(entry.Header.Header.GetPrevSha256()), entry.Leaf)
	// one a device vouches for is never judged, so nothing here may settle it (record_merge_vouched.go)
	if entry.Right != RecordEntryRightJudged && entry.VouchedBy == (Id{}) && !verdict.forked {
		if chain.unjudged == nil {
			chain.unjudged = map[uint64]*RecordReadEntry{}
		}
		chain.unjudged[seq] = entry
	}
	return verdict
}

// Only body-apart availability can change a previously published
// projection reversibly before the archive slot. Erasure always wins.
func (self *recordReadLog) setBodyStateWithLock(entry *RecordReadEntry, state RecordEntryState) {
	if sink := self.payloads; sink != nil && sink.bodyStates != nil {
		if _, seen := sink.bodyStates[entry]; !seen {
			sink.bodyStates[entry] = entry.State
		}
	}
	entry.State = state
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
		self.setBodyStateWithLock(entry, RecordEntryDropped)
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
			self.setBodyStateWithLock(entry, RecordEntryDeferred)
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
// and so do any whose headers come later. A merged one names seqs of the log it came from, never this log's.
func (self *RecordReader) applyCoverageEntry(log *recordReadLog, writerId Id, coverage *RecordReadEntry) {
	if _, merged := coverage.SourceLogId(); merged {
		return
	}
	body := &protocol.Coverage{}
	if err := proto.Unmarshal(coverage.Body, body); err != nil || len(body.GetBodiesDropped()) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.writerDroppedRanges[writerId] = append(log.writerDroppedRanges[writerId], body.GetBodiesDropped()...)
	for _, entry := range log.shownWithLock() {
		if entry.State == RecordEntryWithheld && recordIdOf(entry.Header.Header.GetWriterSidecarId()) == writerId &&
			recordSeqInRanges(body.GetBodiesDropped(), entry.Header.Header.GetSeq()) {
			log.setBodyStateWithLock(entry, RecordEntryDropped)
			log.searchChangedWithLock()
		}
	}
}

// A withheld body whose writer is revoked or removed never comes: it reads dropped (DESIGN-COMPUTE §24.5).
func (self *RecordReader) checkBodies(auth RecordAuthView, log *recordReadLog) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	gone := map[Id]bool{}
	for _, entry := range log.shownWithLock() {
		if entry.State != RecordEntryWithheld {
			continue
		}
		writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
		removed, judged := gone[writerId]
		if !judged {
			removed = recordWriterGone(auth, writerId)
			gone[writerId] = removed
		}
		if removed {
			log.setBodyStateWithLock(entry, RecordEntryDropped)
			log.searchChangedWithLock()
		}
	}
}

// Whether nothing more of writerId's comes: it is revoked or removed, or its admission lapsed. A view that keeps the
// member and the sponsor of a device it no longer admits says so itself.
func recordWriterGone(auth RecordAuthView, writerId Id) bool {
	if view, ok := auth.(interface{ WriterStands(sidecarId Id) bool }); ok && !view.WriterStands(writerId) {
		return true
	}
	_, member := auth.Member(writerId)
	_, sponsored := auth.Sponsor(writerId)
	_, compromised := auth.CompromisedSince(writerId)
	return !member && !sponsored || compromised
}

// Whether an entry is the run's.
func sessionEntryOfRun(entry *RecordReadEntry, runId Id) bool {
	return bytes.Equal(entry.Header.Header.GetRunId(), runId[:])
}

// Session opens select by verified header before cloning. Public callers
// select on the usual full clones after releasing stateLock.
type recordBodySelection struct {
	sessionRunId *Id
	selects      func(entry *RecordReadEntry) bool
	// Takes each body as it opens, the newest entry's first. The reader keeps none: its entry stays deferred.
	visit func(entry *RecordReadEntry) error
	// With visit, hidden entries' bodies too, which stay hidden (hiddenSessionBlobs).
	hidden bool
	// Fetches the newest entry's body first, so a fetch that runs out of time has kept what the person saw last.
	newest bool
}

// Fetches the bodies of logId's deferred entries that match selects, nil for every one (DESIGN-COMPUTE §24.5, §24.7):
// what a device does as it opens, continues, forks or exports a run. Each body is held to its header's commitment as
// step 5 holds any, a match completing its entry, which reads live, and a mismatch showing it invalid and raising
// bad_entry; a key an ERASE took reads erased. Answers how many it completed; the first failure to read stops it,
// keeping what it completed. One sync or fetch of a log at a time.
func (self *RecordReader) FetchBodies(ctx context.Context, logId Id, selects func(entry *RecordReadEntry) bool) (int, error) {
	return self.fetchBodies(ctx, logId, recordBodySelection{selects: selects})
}

// Shows visit each deferred entry of logId with its body, held to its header as FetchBodies holds it, and keeps none, so
// a scan of a whole log has one body in memory at a time. The newest come first: a scan that runs out of time has read
// what the person saw last. visit must not keep the entry, nor sync or fetch this log.
func (self *RecordReader) visitDeferredBodies(ctx context.Context, logId Id, visit func(entry *RecordReadEntry) error) error {
	_, err := self.fetchBodies(ctx, logId, recordBodySelection{visit: visit})
	return err
}

// Only the enrolled native reader has a host session. Check again after
// callbacks, which can themselves synchronously retire that session.
func (self *RecordReader) checkFetch(ctx context.Context) error {
	if self.pinSession == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return self.pinSession.check()
}

// Admit only a local metadata change. Obtain the reader lock before
// joining, so retirement never waits for a callback holding that lock.
// No stream, selector, alarm, source close or observer runs admitted.
func (self *RecordReader) publishFetch(ctx context.Context, apply func()) error {
	var done <-chan struct{}
	if self.pinSession != nil {
		done = ctx.Done()
	}
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.pinSession != nil {
			if err := self.pinSession.enter(); err != nil {
				return err
			}
			defer self.pinSession.leave()
			select {
			case <-done:
				return context.Canceled
			default:
			}
		}
		apply()
		return nil
	}()
	if err != nil {
		// Resolve the actual cause after releasing both gates.
		if ended := ctx.Err(); ended != nil {
			return ended
		}
	}
	return err
}

// Fetches the selected bodies of logId and answers how many it fetched; refused for a log whose payloads a private
// generation holds.
func (self *RecordReader) fetchBodies(ctx context.Context, logId Id, selection recordBodySelection) (int, error) {
	if err := self.checkFetch(ctx); err != nil {
		return 0, err
	}
	log := self.readLog(logId)
	if log.payloadReserved {
		return 0, errRecordPayloadMode
	}
	if err := log.lockSync(ctx); err != nil {
		return 0, err
	}
	defer log.syncLock.Unlock()
	if err := self.checkFetch(ctx); err != nil {
		return 0, err
	}
	if auth := self.authNow(); !auth.Reads(logId, self.sidecarId) {
		return 0, recordNotReader(auth, logId)
	}
	if err := self.checkFetch(ctx); err != nil {
		return 0, err
	}
	return self.fetchBodiesWithLock(ctx, self.streams(), log, selection)
}

// FetchBodies' work, with the log's sync lock held.
func (self *RecordReader) fetchBodiesWithLock(ctx context.Context, streams RecordStreams, log *recordReadLog, selection recordBodySelection) (int, error) {
	if err := self.checkFetch(ctx); err != nil {
		return 0, err
	}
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
		for _, entry := range log.shownWithLock() {
			if entry.State != RecordEntryDeferred && !(selection.hidden && entry.State == RecordEntryHidden) {
				continue
			}
			index := slices.IndexFunc(entry.Copies, func(entryCopy *RecordEntryCopy) bool { return entryCopy.BodyVersion != 0 })
			if index < 0 {
				continue
			}
			if runId := selection.sessionRunId; runId != nil {
				kind := entry.Kind()
				if (kind != RecordKindSessionEntry && kind != RecordKindSessionBlob) || !sessionEntryOfRun(entry, *runId) {
					continue
				}
			}
			pendings = append(pendings, &pending{
				entry: entry, view: entry.clone(), entryCopy: *entry.Copies[index],
				writerId: recordIdOf(entry.Header.Header.GetWriterSidecarId()),
			})
		}
		return pendings
	}()
	if selection.visit != nil || selection.newest {
		slices.Reverse(pendings)
	}
	if binding, ok := streams.(recordBodyReadStreams); ok && 0 < len(pendings) {
		reads := binding.bodyReads()
		defer reads.close()
		streams = reads
	}
	fetched := 0
	slotRows := map[Id]map[uint32][]byte{}
	for _, p := range pendings {
		if err := self.checkFetch(ctx); err != nil {
			return fetched, err
		}
		if selection.selects != nil {
			selected := selection.selects(p.view)
			if err := self.checkFetch(ctx); err != nil {
				return fetched, err
			}
			if !selected {
				continue
			}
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
			if err := self.checkFetch(ctx); err != nil {
				return fetched, err
			}
			slotRows[p.entryCopy.SlotId] = rows
		}
		if _, ok := rows[p.entryCopy.KeyIndex]; !ok {
			// its key gone: nothing opens the body, which reads erased
			if err := self.publishFetch(ctx, func() {
				if p.entry.State == RecordEntryDeferred {
					recordEraseEntryWithLock(p.entry)
					log.searchChangedWithLock()
				}
			}); err != nil {
				return fetched, err
			}
			continue
		}
		sealedBody, err := streams.ReadBody(ctx, log.logId, p.entryCopy.StreamSidecarId, p.entryCopy.BodyVersion, p.entryCopy.BodyPath)
		if err != nil {
			if sealedBody != nil && self.pinSession != nil {
				if problem := sealedBody.Close(); problem != nil {
					return fetched, errors.Join(err, problem)
				}
			}
			if code, ok := RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
				// a BASE took the file: the body stays away, unfetched
				if err := self.checkFetch(ctx); err != nil {
					return fetched, err
				}
				continue
			}
			return fetched, err
		}
		opened := p.view
		if self.pinSession != nil && selection.selects != nil {
			// An external selector can retain its clone. Keep unpublished
			// bytes private until the enrolled reader accepts this row: a
			// second clone, since a visit tells its entries by their ids.
			opened = p.view.clone()
		}
		opened.State = RecordEntryLive
		fields := &recordEntryFields{keyIndex: p.entryCopy.KeyIndex, version: opened.Version}
		err = func() (err error) {
			kept := false
			defer func() {
				// Erasure and retirement both discard an uncommitted
				// body. Also unwind a panic from the binding's Close.
				if kept || err != nil && self.pinSession == nil {
					return
				}
				clear(opened.Body)
				clear(opened.Salt)
				clear(opened.Sealed)
				if opened.CommittedBlob != nil {
					if problem := opened.CommittedBlob.Close(); problem != nil && self.pinSession != nil {
						err = errors.Join(err, problem)
					}
				}
			}()
			// Reading and closing a fetched Blob may run binding code.
			// A real read failure takes precedence over retirement.
			err = func() (err error) {
				defer func() {
					if problem := sealedBody.Close(); problem != nil && self.pinSession != nil {
						err = errors.Join(err, problem)
					}
				}()
				if err := self.checkFetch(ctx); err != nil {
					return err
				}
				return self.openBody(log.logId, p.writerId, opened, fields, sealedBody, rows, true)
			}()
			if err != nil {
				return err
			}
			if selection.visit != nil {
				if err := self.checkFetch(ctx); err != nil {
					return err
				}
				return selection.visit(opened)
			}
			return self.publishFetch(ctx, func() {
				if p.entry.State != RecordEntryDeferred {
					return
				}
				// no view showed a body that was still to be fetched
				isGain := p.entry.State == RecordEntryDeferred && opened.State == RecordEntryLive && !opened.BodyInvalid && !opened.BodyGeneric &&
					recordKindStandsAlone(p.entry.Kind())
				p.entry.State = opened.State
				p.entry.Body = opened.Body
				p.entry.BodyBlob = opened.BodyBlob
				p.entry.CommittedBlob = opened.CommittedBlob
				p.entry.Salt = opened.Salt
				p.entry.Sealed = opened.Sealed
				p.entry.BodyInvalid = opened.BodyInvalid
				p.entry.BodyGeneric = opened.BodyGeneric
				p.entry.AgentProvenance = opened.AgentProvenance
				if isGain {
					log.searchGrewWithLock()
				} else {
					log.searchChangedWithLock()
				}
				kept = true
			})
		}()
		if err != nil {
			return fetched, err
		}
		if !opened.BodyInvalid {
			fetched += 1
		}
	}
	return fetched, nil
}

// Raises each writer's gap: at once for a writer with no deposit right on the log, and for a merged chain of another
// log, which its merge brought whole; past ChainGapTimeout for one that deposits; once a gap. One that a loss left raises
// nothing (record_reader_loss.go), and before the first alarm for a gap evs is asked whether one did.
func (self *RecordReader) checkChains(ctx context.Context, streams RecordStreams, auth RecordAuthView, log *recordReadLog) error {
	// the chains whose gap is to alarm now
	due := func() []Id {
		nowMillis := self.clock.Now().UnixMilli()
		chainIds := []Id{}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for chainId, chain := range log.writerChains {
			if chain.head == chain.highest() || log.gapsLostWithLock(chain) {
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
			writerId := log.chainWriterWithLock(chainId)
			deposits := chainId == writerId && auth.Deposits(log.logId, writerId)
			if !deposits || self.settings.ChainGapTimeout.Milliseconds() <= nowMillis-chain.gapMillis {
				chainIds = append(chainIds, chainId)
			}
		}
		return chainIds
	}
	chainIds := due()
	if len(chainIds) == 0 {
		return nil
	}
	if err := self.askCuts(ctx, streams, log, chainIds); err != nil {
		if ctx.Err() != nil {
			// the caller left before evs answered: the next sync asks, and alarms where nothing explains the gap
			return err
		}
		self.log.Warningf("[record]log %s has a gap, and whether a loss left it is not known: %s", log.logId, err)
	}
	for _, chainId := range due() {
		writerId := func() Id {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			log.writerChains[chainId].gapAlarmed = true
			return log.chainWriterWithLock(chainId)
		}()
		self.raise(SidecarRecordAlarmChainGap, log.logId, &writerId)
	}
	return nil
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
			if leaf, ok := chain.seqLeafs[pinned.Seq]; !ok || leaf != pinned.Leaf {
				findings = append(findings, &finding{reason: SidecarRecordAlarmChainFork, writerId: writerId})
				pins.writerHeads[writerId] = pinned
			}
		}
		for writerId, chain := range log.writerChains {
			// A gap or fork cannot replace the previously observed head.
			if _, retained := pins.writerHeads[writerId]; retained {
				continue
			}
			if head := chain.judgedHead(); 0 < head.Seq {
				pins.writerHeads[writerId] = head
			}
		}
		return pins
	}()
	for _, finding := range findings {
		writerId := func() Id {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return log.chainWriterWithLock(finding.writerId)
		}()
		self.raise(finding.reason, log.logId, &writerId)
	}
	// Only an unbound projection keeps its pins in memory. The
	// enrolled reader must also commit on a switch to Hosted.
	if log.payloads != nil && self.pinSession == nil {
		self.stateLock.Lock()
		log.pins = pins
		self.stateLock.Unlock()
		return nil
	}
	if log.payloads != nil {
		if err := log.payloads.preparePin(); err != nil {
			return err
		}
	}
	return self.writePins(log, pins)
}

// Writes pins as the log's, durably, then keeps them.
func (self *RecordReader) writePins(log *recordReadLog, pins *recordPins) error {
	// A change of storage mode can leave this same host on the map path.
	if self.pinSession != nil {
		if err := self.pinSession.enter(); err != nil {
			return err
		}
		defer self.pinSession.leave()
	}
	// Only a reusable reader streams its durable pin file. The private merge reader
	// keeps the original writer, including its single store write.
	var streamed bool
	var err error
	if !self.forVaultMerge {
		streamed, err = writeRecordPinsNative(self.chain.store, log.logId, pins)
	}
	if !streamed {
		err = writeRecordPins(self.chain, log.logId, pins)
	}
	if err != nil {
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
		log.erasureVersion = max(log.erasureVersion, erasure.Version)
		// an erasure's note names its entries (record_erase.go), so the ERASE alone is its record until the erasure
		// entry lands; a note of another kind's names none
		body, ok := recordErasureNoteBody(erasure)
		if erasure.Unchecked {
			log.hideNamedWithLock(erasure.EraserSidecarId, erasure.destroyedKeys(), body.GetEntryIds())
			continue
		}
		for _, key := range erasure.destroyedKeys() {
			log.erasedKeys[*key] = true
		}
		log.takeErasureWithLock(erasure, body)
		log.endWithLock(log.logId, body)
		if ok {
			for _, entryId := range body.GetEntryIds() {
				if len(entryId) == len(Id{}) {
					log.erasedEntryIds[Id(entryId)] = true
					if body.GetReason() == recordErasureReasonExpiry {
						log.expiredEntryIds[Id(entryId)] = true
					}
				}
			}
		}
	}
	for _, entry := range log.shownWithLock() {
		if log.erasedEntryIds[entry.EntryId] {
			recordEraseEntryWithLock(entry)
			continue
		}
		for _, entryCopy := range entry.Copies {
			if log.erasedKeys[RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}] {
				recordEraseEntryWithLock(entry)
			}
		}
		log.hideWithLock(entry)
	}
	log.refreshRedactedWithLock()
	log.markExpiredWithLock()
	return nil
}

// A slot may open any copy, including one added by a suffix refresh.
func (self *recordReadLog) erasedCopyWithLock(entry *RecordReadEntry) bool {
	for _, copy := range entry.Copies {
		if self.erasedKeys[RecordSlotKey{SlotId: copy.SlotId, KeyIndex: copy.KeyIndex}] {
			return true
		}
	}
	return false
}

// Shows as expired each erased entry an erasure of reason 2 named (RECORD.md section 5.5's states row).
func (self *recordReadLog) markExpiredWithLock() {
	for _, entry := range self.shownWithLock() {
		if _, expired := self.erasedEntryWithLock(entry); entry.State == RecordEntryErased && expired {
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
	for _, entry := range log.shownWithLock() {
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
	var drain func()
	self.stateLock.Lock()
	defer func() {
		self.stateLock.Unlock()
		if drain != nil {
			drain()
		}
	}()
	if len(entryIds) > 0 {
		log.searchChangedWithLock()
	}
	for _, entryId := range entryIds {
		log.expiredEntryIds[entryId] = true
	}
	if log.withdrawWithLock != nil {
		if len(entryIds) != 0 {
			drain = log.withdrawWithLock()
		}
		return
	}
	log.markExpiredWithLock()
}

// Takes the entries of an erasure this device runs, body's, as ended before evs holds it: noteErased follows, and shows them.
func (self *RecordReader) noteEnded(logId Id, body *protocol.ErasureBody) {
	log := self.readLog(logId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.endWithLock(logId, body)
}

// Takes an erasure this device runs before evs holds it: entryIds erased and keys refused here at once, so an ingest
// pass refuses the entries from now and no decrypted copy outlives the ERASE (record_erase.go).
func (self *RecordReader) noteErased(logId Id, entryIds []Id, keys []*RecordSlotKey) {
	log := self.readLog(logId)
	var drain func()
	self.stateLock.Lock()
	defer func() {
		self.stateLock.Unlock()
		if drain != nil {
			drain()
		}
	}()
	if len(entryIds) > 0 || len(keys) > 0 {
		log.searchChangedWithLock()
	}
	for _, entryId := range entryIds {
		log.erasedEntryIds[entryId] = true
	}
	for _, key := range keys {
		log.erasedKeys[*key] = true
	}
	if log.withdrawWithLock != nil {
		if len(entryIds) != 0 || len(keys) != 0 {
			drain = log.withdrawWithLock()
		}
		return
	}
	for _, entry := range log.shownWithLock() {
		if log.erasedEntryIds[entry.EntryId] {
			recordEraseEntryWithLock(entry)
		}
	}
	log.refreshRedactedWithLock()
	log.markExpiredWithLock()
}

// Whether an erasure entry stands: a copy sits in its writer's own stream, pushed while the writer administered the log
// (RECORD.md section 8's who erases), at auth's own state for a push from before what that retains. An eraser always
// writes its own stream, so one that came by deposit names nothing, whatever position its header states: a depositor
// would else have every reader of the Team record show an entry as gone, and its ingester refuse one, that no admin
// erased. What an admin did erase its ERASE's note names as well (readErasures), which evs takes from an admin alone.
func recordErasureStands(auth RecordAuthView, logId Id, entry *RecordReadEntry) bool {
	writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
	for _, copied := range entry.Copies {
		if copied.StreamSidecarId != writerId || copied.AuthPin == nil {
			continue
		}
		pushed, err := auth.At(copied.AuthPin)
		if errors.Is(err, ErrRecordAuthNotRetained) {
			pushed, err = auth, nil
		}
		if err == nil && pushed.Admins(logId, writerId) {
			return true
		}
	}
	return false
}

// recordErasureStands by the authorization state now. One a vault merge brought was judged in its source.
func (self *RecordReader) erasureStands(logId Id, entry *RecordReadEntry) bool {
	if _, merged := entry.SourceLogId(); merged {
		return true
	}
	return recordErasureStands(self.authNow(), logId, entry)
}

// Whether an erasure entry erases what it names in this log, and is no entry that hides it alone: its writer's right was
// judged, the entry stands, and its writer was not removed as compromised (record_hidden.go).
func (self *RecordReader) erasureErases(logId Id, entry *RecordReadEntry) bool {
	return entry.Right == RecordEntryRightJudged && self.erasureStands(logId, entry) && !self.erasureHides(entry)
}

// An erasure entry's named entries: erased here, and refused by an ingester (section 5.4's erased step). A merged
// erasure entry, whose right its source's log judged (the file header's merge row), erases only the entries merged
// from that log, an expiry among them reading expired, so no writer of the source erases an entry of this log. One of a
// writer removed as compromised hides them alone (record_hidden.go).
func (self *RecordReader) applyErasureEntry(log *recordReadLog, erasure *RecordReadEntry) {
	body := &protocol.ErasureBody{}
	if err := proto.Unmarshal(erasure.Body, body); err != nil {
		return
	}
	sourceLogId, merged := erasure.SourceLogId()
	eraserId := recordIdOf(erasure.Header.Header.GetWriterSidecarId())
	hides := self.erasureHides(erasure)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.searchChangedWithLock()
	if hides {
		log.hideNamedWithLock(eraserId, nil, body.GetEntryIds())
		for _, entry := range log.shownWithLock() {
			log.hideWithLock(entry)
		}
		return
	}
	if merged {
		log.endWithLock(sourceLogId, body)
	} else {
		log.endWithLock(log.logId, body)
	}
	for _, entryId := range body.GetEntryIds() {
		if len(entryId) != len(Id{}) {
			continue
		}
		if merged {
			// one that expired stays so where a redaction, which had not read that, erased it as well
			named := recordMergedErased{logId: sourceLogId, entryId: Id(entryId)}
			log.mergedErasedEntryIds[named] = log.mergedErasedEntryIds[named] || body.GetReason() == recordErasureReasonExpiry
			continue
		}
		log.erasedEntryIds[Id(entryId)] = true
		if body.GetReason() == recordErasureReasonExpiry {
			log.expiredEntryIds[Id(entryId)] = true
		}
	}
	for _, entry := range log.shownWithLock() {
		if erased, _ := log.erasedEntryWithLock(entry); erased {
			recordEraseEntryWithLock(entry)
		}
	}
	log.refreshRedactedWithLock()
	log.markExpiredWithLock()
}

// Ends every search view of the log opened before now (the searchRevision row), with the reader's state lock held.
func (self *recordReadLog) searchChangedWithLock() {
	self.searchRevision++
	self.viewRevision++
}

// The log gained what no search view opened before now shows, and nothing that one shows changed: each reads on without
// it (D-MCP-25), with the reader's state lock held. A person's agents write to their vault all the time, each search's
// own call among it.
func (self *recordReadLog) searchGrewWithLock() {
	self.searchRevision++
}

// Whether an entry of kind says nothing of the entries before it, so that none of them reads otherwise once it is there:
// what agents and people write as they work. An erasure, a redaction, a coverage entry's drops, a retention policy and
// what this build doesn't know may.
func recordKindStandsAlone(kind RecordKind) bool {
	switch kind {
	case RecordKindClaim, RecordKindHandoff, RecordKindAsk, RecordKindAnswer, RecordKindCheck, RecordKindNote, RecordKindAnnounce,
		RecordKindRequest, RecordKindDecision, RecordKindContext, RecordKindChange, RecordKindPermission, RecordKindApproval,
		RecordKindApprovalDecision, RecordKindApprovalCancel, RecordKindApprovalUse, RecordKindRoute, RecordKindPublish, RecordKindReach,
		RecordKindModel, RecordKindCost, RecordKindAttestation, RecordKindTranscript, RecordKindToolCall, RecordKindHookEvent,
		RecordKindFileEvent, RecordKindBlob, RecordKindModelCall, RecordKindSessionEntry, RecordKindSessionBlob, RecordKindAutoVerdict,
		RecordKindRead, RecordKindDisclosure, RecordKindEnclave, RecordKindProgram, RecordKindProgramSchedule, RecordKindProgramShare,
		RecordKindThread, RecordKindRun, RecordKindWorker, RecordKindRepo:
		return true
	}
	return false
}

// Release only the in-memory bytes owned by this entry. A spilled body's lifetime is separate.
func recordClearOpenedBytes(entry *RecordReadEntry) {
	clear(entry.Body)
	entry.Body = nil
	clear(entry.Salt)
	entry.Salt = nil
	clear(entry.Sealed)
	entry.Sealed = nil
}

// Drops an entry's body for good: every decrypted copy goes (§16.8's erasure row). A redacted entry's went as its
// replacement was read, whose body it is shown by until that one is erased (showRedactedWithLock).
func recordEraseEntryWithLock(entry *RecordReadEntry) {
	if entry.State == RecordEntryRedacted {
		return
	}
	recordClearOpenedBytes(entry)
	entry.BodyBlob = nil
	if entry.CommittedBlob != nil {
		// a clone's view fails its reads from here, ErrBlobClosed
		entry.CommittedBlob.Close()
		entry.CommittedBlob = nil
	}
	entry.BodyGeneric = false
	entry.BodyInvalid = false
	entry.State = RecordEntryErased
	entry.HiddenBy, entry.hiddenState = Id{}, ""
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

// At most limit entries starting at the zero-based
// index from, and the full log count from the same snapshot. It does no
// sync or body fetch. Order, visibility and ownership are as in Entries,
// including reader-owned blob handles. An index past the log or a zero
// limit gives an empty page. An error returns no entries and no count.
func (self *RecordReader) EntriesPage(ctx context.Context, logId Id, from int, limit int) ([]*RecordReadEntry, int, error) {
	// A private generation cannot lend a body handle beyond its lease.
	return recordReaderPage(ctx, self, logId, from, limit, func(log *recordReadLog) []*RecordReadEntry { return log.ordered }, (*RecordReadEntry).clone, nil)
}

// Use one lock for the resident rows and count. Projectors only copy
// fields under that lock. A reserved reader takes its own snapshot after
// unlock so no storage, decoding or caller callback holds the reader.
// entriesOf picks the log's judged entries or all it shows.
func recordReaderPage[T any](ctx context.Context, reader *RecordReader, logId Id, from int, limit int,
	entriesOf func(log *recordReadLog) []*RecordReadEntry, project func(*RecordReadEntry) *T, reserved func(*recordReadLog) ([]*T, int, error)) ([]*T, int, error) {
	if from < 0 || limit < 0 {
		return nil, 0, errors.New("record: negative page index or limit")
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	done := ctx.Done()
	var ownerLog *recordReadLog
	entries, total := func() ([]*T, int) {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		log := reader.logs[logId]
		if log == nil {
			return nil, 0
		}
		if log.payloadReserved {
			ownerLog = log
			return nil, 0
		}
		entries := entriesOf(log)
		total := len(entries)
		start := min(from, total)
		count := min(limit, total-start)
		page := make([]*T, 0, count)
		for _, entry := range entries[start : start+count] {
			select {
			case <-done:
				return nil, 0
			default:
			}
			page = append(page, project(entry))
		}
		return page, total
	}()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if ownerLog != nil {
		if reserved == nil {
			return nil, 0, errRecordPayloadMode
		}
		return reserved(ownerLog)
	}
	return entries, total, nil
}

// The first entry read with entryId, false for none.
func (self *RecordReader) Entry(logId Id, entryId Id) (*RecordReadEntry, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok {
		return nil, false
	}
	return recordEntryAmong(log.ordered, entryId)
}

// A copy of the entry with this ID, and whether there is one.
func recordEntryAmong(entries []*RecordReadEntry, entryId Id) (*RecordReadEntry, bool) {
	for _, entry := range entries {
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
	for _, entry := range log.shownWithLock() {
		if entry.EntryId != entryId {
			continue
		}
		if entry.State.KeyGone() {
			return true
		}
		// A local key withdrawal may already have invalidated the lease
		// that still protects this entry's metadata from mutation.
		if log.withdrawWithLock != nil && log.erasedCopyWithLock(entry) {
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
	_, held := log.leafWithLock(leaf)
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
	entry, held := log.leafWithLock(leaf)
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
