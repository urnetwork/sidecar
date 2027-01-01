// RECORD.md section 18's RecordWriter, on every leg: Append seals each draft as the next entry of its author's vault
// (record_route.go), in section 5.3's order, and returns once the entry is durable in the chain's journal or in §16.7's
// spool, never waiting on evs. The push loop (record_batch.go) carries journaled entries to evs in batches, and
// record_component.go runs it on each client generation.
//
// What Append does with a draft:
//
//	direct startup     spool until the writer reconciles existing journals and its verified stream head
//	routed, ready      seal (record_seal.go), journal (record_chain.go), queue for the log's next push or deposit
//	locked             spool the draft unsealed, to the spool's public key; it is sealed at unlock, in capture order
//	unrouted           spool it: no author, no vault yet, or no right there (section 4.2's no author row); the run's
//	                   coverage names no_vault, and it is sealed once a log takes it
//	team mode          record_team.go's routes: the vault's entry sealed first, then T's, a projection or the same
//	                   bytes, then its copy in the vault when T takes it by deposit; or the directory's (RECORD-M6-01)
//	refused            a kind no log of this network takes, a claim or handoff that is state of a run's announcement,
//	                   and read receipts, which are deposited before their reads (RECORD-M3-05)
//	holder away        on Community, while the store's holder is another device and offline (D-RECORD-16; §11.11's
//	                   EVS_HOLDER_OFFLINE): sealed and journaled as when routed; the push loop's plan stays journaled
//	                   under its push id and slot and goes again, unchanged, once the holder answers, so a queued push
//	                   is neither delivered nor failed, no seq is burned and no alarm is raised (record_batch.go's
//	                   refused, which backs off on an answer that refuses nothing; record_evs.go's away row)
//
// A spooled draft holds its body as marshaled once at capture and its capture time, so sealing later changes neither,
// and the run's taint at capture, which sealing ORs with the run's bit then: taint never clears, so a later seal can
// only read more tainted (D-MCP-16). While the spool holds drafts, Append spools too, after trying to drain it, so
// entries are sealed in capture order: seq order never runs against capture order on one writer. A draft of several
// entries first journals the whole set of signed destinations in one capture file (record_capture.go). Recovery
// finishes each destination with those bytes before signing another capture.
//
// DESIGN-COMPUTE §24.5's session entries ride (CTXH-M11-02, D-CTXH-12): a draft of kind 54 or 55, or one that sets
// Rides, starts no push of its own. It leaves in the next push its writer makes to the log, its call's model_call's
// above all, at a turn's end (ReleaseRides, the journal's signal), or the ride interval after the oldest of them was
// journaled (SetRideInterval, SessionSettings.PushInterval), whichever comes first; with no interval set it goes as
// any. Its header leaves in seq order and never waits; its body, filed apart at s/<n>, rides with it, or, while
// SetBodyHold holds the log's bodies (a cap, §24.10), waits in the writer's body store for a later push, and only a
// body ever waits.
//
// A session_blob's content past 1 MiB comes as a source beside its body (RecordDraft.BodyContent) and is never whole
// here (owner decision 815): sealed from it a chunk at a time into its journal-body file (record_seal.go,
// record_chain.go), held, where held, in its own file under bodies-sealed/, and pushed as a blob read back from its
// file (record_batch.go). Such a draft goes to the vault alone, and one that cannot seal now is refused
// (ErrRecordDraftUnspoolable), since the spool holds bodies whole; its caller writes it again. An agent's body streams
// through its SHA-256, which its subkey signs at version 3 (record_agent_body.go), and a depositor's batch carries
// such a body as a blob read back from its file, a view inside the batch, which the keeper's spool keeps a chunk at
// a time (record_deposit.go, record_spool.go), so neither holds it whole either (owner decision 815).
//
// The spool's drain (MCP-M3-18) hands over taint records first and delivers at least once. This writer owns the drain:
// a taint record goes to the handler SetSpoolHandlers installs (the run binder's, by Sidecar.SetSpoolTaintHandler, which
// applies it to the run file before any capture is sealed), and so does a capture record that is no record draft. With
// no handler installed either stops the drain, failing closed: nothing is sealed until a taint applies. A record draft
// drained again after a kill is recognized by the cursor in its committed capture file or the installed spool mark.
// Older complete journals can still supply their capture ids when rebuilding the mark.
//
// Incomplete on Community (D-RECORD-16): a record push goes from this writer's own journal, not through evs's write
// queue (evs_write_queue.go's record kind delivers nothing yet), so ur status counts it nowhere while the holder is
// away; and a direct writer that starts while the holder is away spools until its startup reconcile reads the
// stream's head (the direct startup row), which needs the holder.
//
// Safe for concurrent use. Locks are taken in this order: runLock, pumpLock, the untold runs' lock (record_untold.go), drainLock,
// sealLock, stateLock; the chain store's own locks sit inside sealLock. stateLock is never held across I/O, a barrier or a call out.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The spooled draft's tag and the writer's local files, which are format values of its own state.
const (
	recordSpoolDraftPrefix  = "urnetwork-sidecar-v1/record-draft\x00"
	recordSpoolDraftVersion = 1
	recordSpoolMarkName     = "spool-mark"
	recordSpoolMarkVersion  = 1
	recordComponentName     = "record"
)

var (
	// A draft breaks a rule its header or body holds: nothing was sealed or spooled.
	ErrRecordDraftInvalid = errors.New("record draft invalid")
	// A draft whose body comes from a source past 1 MiB (RecordDraft.BodyContent) could not seal now: the spool holds
	// a body whole, so nothing was spooled, and its caller tries again (owner decision 815).
	ErrRecordDraftUnspoolable = errors.New("record draft too large to spool")
	// A program version could not reach its direct journal and has no predecessor entry id to return.
	ErrProgramJournalUnavailable = errors.New("program versions require a direct journal")
	// Another entry took the head this one was to follow, so nothing was signed: a fresh read names the new head.
	errRecordHeadChanged = fmt.Errorf("%w: the writer's head changed before signing", ErrProgramJournalUnavailable)
	// An open thread's version could not reach the person's own vault stream now (DESIGN-COMPUTE §36.5): nothing was
	// written, and the thread is not filed.
	ErrThreadVaultUnavailable = errors.New("open threads require the person's own vault stream")
	// A redaction entry the owner's vault cannot take now: never spooled, since the next one names it by its entry id,
	// and the pass that shares the list writes it again (scrub_share.go).
	ErrRedactionVaultUnavailable = errors.New("redactions require the person's own vault stream")
	// An entry a write-ahead act waits on did not commit in evs now: the act is refused.
	ErrRecordNotLanded = errors.New("record entry not landed")
	// The drain met a record no handler takes, or a draft no log takes yet: it stopped there, leaving that record and
	// every later one spooled, in order.
	errRecordSpoolUnhandled = errors.New("record spool record unhandled")
)

// The log's direct writer has yet to reconcile its stream in this binding.
var errRecordHeadPending = errors.New("record writer awaits verified stream head")

// Seals and appends entries to one network's logs, section 5.3's order. Safe for concurrent use. Append routes by
// section 4.2 and returns once each entry is durable in the journal or spool, never waiting on evs. A kind bound for V
// and T takes both messages.
type RecordWriter interface {
	Append(draft *RecordDraft) ([]*RecordEntryRef, error)
}

// One entry to write. Its zero value seals tainted, section 5.3's closed reading.
type RecordDraft struct {
	Kind   RecordKind
	Source RecordSource
	// nil where no run binds the entry
	RunId *Id
	// No session or harness ancestor filed it; a nil RunId without this seals tainted.
	NoSession bool
	AgentId   *Id
	// Who vouches for AgentId (§5.5): none exactly when AgentId is nil, and agent_asserted when it is set and this is
	// left none.
	AgentSource RecordAgentSource
	// 32 bytes: §16.6's action_id, or a tool's (section 4.4); empty for an entry about no action.
	ActionId []byte
	// The grant the action ran under: ACL's AclGrantId, 32 bytes, or empty. RECORD.md section 18 writes *Id, which
	// the header's 32 bytes cannot hold.
	GrantId []byte
	// The capture time on this writer's clock, Unix milliseconds; 0 takes the clock's time at Append.
	TimeMillis int64
	// The vault's body, or the only one. Exactly one of Body and StoredBody.
	Body proto.Message
	// The body as stored, never re-encoded: the approval family's (RECORD-M3-07).
	StoredBody []byte
	// session_blob's content as a source rather than in Body, whose own content stays empty: the writer builds the
	// stored body around it, and past 1 MiB seals, journals and pushes it a chunk at a time, never whole (owner
	// decision 815). Read during Append alone. Such a body goes to the vault alone, and is never spooled.
	BodyContent BlobSource
	// T's projection, nil to take RecordProjectForTeam's of the body (record_team.go), which leaves the project empty
	// for a run in an evs repo. Held to its kind, and refused holding any field record.proto marks V:.
	Projection proto.Message
	// The approval family's entry whose approver reads only the team record, an admin's (§16.8): T alone, refused in a
	// network with none.
	TeamOnly bool
	// The approval family's entry that is in the team record as its approver filed it: the vault alone, its requester's
	// copy of an answer delivered to it (record_approval_delivered.go).
	VaultOnly bool
	// The one log the entry goes to, for a kind whose row in RECORD.md section 6.3 is the log it is about: a
	// disclosure, written to the log disclosed or exported. Nil routes by kind. One entry, no projection and no copy.
	LogId *Id
	// Entries the header's content names beside T's ref to its vault entry: a reach receipt's manifest in force
	// (RECORD.md section 12). On the draft's vault and team entries, never on a copy.
	Content []*RecordContentRef
	// The entry starts no push of its own: it leaves in the next push its writer makes to the log, at ReleaseRides, or
	// the ride interval after the oldest riding entry (DESIGN-COMPUTE §24.5, D-CTXH-12). Kinds 54 and 55 ride whatever
	// this says.
	Rides bool
}

// An entry a header's content names: its log, its id and its body_commitment, whose salt stays in the entry's slot row.
type RecordContentRef struct {
	LogId      Id                `json:"log_id"`
	EntryId    Id                `json:"entry_id"`
	Commitment [sha256.Size]byte `json:"commitment"`
}

// Where one entry of a draft went.
type RecordEntryRef struct {
	LogId   Id
	EntryId Id
	// The writer's chain position in LogId, from 1.
	Seq  uint64
	Leaf [sha256.Size]byte
	// body_commitment, which a ContentRef to this entry names.
	Commitment [sha256.Size]byte
	// The draft waits unsealed in the spool: the daemon is locked, or no log takes it yet. Nothing else is set.
	Spooled bool
}

// What the writer needs of §16.7's spool: *Spool, or a test's. Append and Drain as Spool documents them.
type RecordSpool interface {
	Append(record *SpoolRecord) error
	Drain(ctx context.Context, consume func(id SpoolRecordId, record *SpoolRecord) error) error
}

// A spool that can also be read, with every record left in it (Spool.Read).
type recordReadSpool interface {
	Read(visit func(id SpoolRecordId, record *SpoolRecord) error) error
}

// A Sidecar's provenance signer for its record's writer (record_agent_body.go sets it); nil on a leg that links no
// agent subkeys, where every entry seals version 1.
var recordSidecarAgentSigner func(sidecar *Sidecar) RecordAgentEntrySignFunction

// What a SidecarRecord needs of its sidecar, which Sidecar.Record fills and a test fakes.
type SidecarRecordArgs struct {
	// The local support ring. Nil records no events.
	SupportLog SupportLogWriter
	SidecarId  Id
	// This sidecar's identity key, which every entry it adopts from its own stream must verify under.
	IdentityPublicKey []byte
	// The record component's sealed directory, <state>/net/<network_id>/record/ (§5.9).
	Store SidecarStore
	// Sidecar.Sign.
	Sign func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error)
	// §16.7's spool; nil refuses every draft that would spool.
	Spool RecordSpool
	// Sidecar.RunTainted; nil reads every run tainted.
	Runs RecordRunView
	// Counts a coverage gap against a run (RunStore.AddGap); nil drops it.
	Gap func(runId Id, code string)
	// RecordStreamsUnavailable until RECORD-M3-12 binds evs; nil is that.
	Streams RecordStreams
	// The authorization state now; nil, and a nil answer, read as RecordAuthUnavailable.
	Auth func() RecordAuthView
	// record_alarm's one sink (RecordAlarm); nil drops alarms.
	Alarm    func(alarm *RecordAlarm)
	Clock    Clock
	Settings *SidecarRecordSettings
	// crypto/rand's reader when nil. Push, slot and deposit ids draw from it too.
	Random io.Reader
	Log    Logger
	// Reaches the verifiable log's witnesses (record_log_witness.go); the HTTPS client when nil.
	Witness RecordLogWitness
	// The Sidecar's provenance signer: with it, an entry an agent filed seals as version 3, the agent's subkey signing
	// its body's SHA-256 inside its body (record_agent_body.go; D-RECORD-17). Nil, on a leg that links no agent
	// subkeys, seals every entry version 1.
	SignProvenance RecordAgentEntrySignFunction
	// The bound a reader holds an agent subkey's certificate to in an agent-signed entry (§5.5); nil is the format's
	// default.
	AgentSubkeys *SidecarAgentSubkeySettings
	// Where the writer notes what keeps its entries back, for the Sidecar's status; nil keeps them to itself.
	holds *recordHolds
}

// One network's record on this sidecar: its writer, its reader, its ingester, its read receipts, the approval family's
// log and the accounting mirror, sharing one binding of evs and of the authorization state, and the loop that carries
// what the writer holds, ingests deposits and mirrors queued events. Safe for concurrent use.
type SidecarRecord struct {
	writer     *recordWriter
	reader     *RecordReader
	ingester   *RecordIngester
	receipts   *RecordReceipts
	approvals  *RecordApprovals
	accounting *RecordAccounting
	log        *RecordLog
	export     *RecordExport
	// One run owns the ingest subscriptions until it releases them.
	runLock sync.Mutex

	// Serializes the predecessor check and append of one program definition across this record's program views.
	programWriteLock sync.Mutex
	stateLock        sync.Mutex
	// A standalone record without a spool redactor shares one in-memory epoch
	// between its thread views. The key is never serialized or persisted.
	threadRedactor *Redactor
	// the mirrors and kept deposits (record_mirror.go, which no ios_extension leg links), made at the first Mirrors:
	// held as any, as reach is
	mirrors any
	// §16.7's spool, where a depositor keeps its deposits until consumed (D-MCP-10), as Sidecar.Record found it: the
	// mirrors take it when made
	kept any
	// what the loop tends beside its own work, added as a part is made
	tendHooks []func(ctx context.Context)
	// the model manifests, the inventory and the other ledgers (record_model.go, record_inventory.go,
	// record_other_ledger.go), each made at its first use and held as any, as the mirrors are
	models    any
	inventory any
	ledgers   any
	// the retention policies and their expiry (record_retention.go, which no ios_extension leg links)
	retention any
	// the pass that shares the person's redactions with their other devices (scrub_share.go, which no ios_extension leg
	// links), set before the record is published: held as any, as retention is
	sharing any
	// one erasure at a time (record_erase.go, which no ios_extension leg links)
	eraseLock sync.Mutex
	// the erasures' format-2 index side and the logs a sync found that may hold a late copy (record_erase.go), made
	// at the first use: held as any, as retention is
	erasing any
	// a deposit may wait in this device's vault: set at each loop's start, at a commit there and at a hint
	ingestDue bool
	// the reach receipts (record_reach.go, which no ios_extension leg links), made at the first Reach: held as any, so
	// this file, which the forwarding leg links, names none of their types
	reach any
	// session text's pages and this device's copy of it (session_page.go, which no ios_extension leg links), made at the
	// first use: held as any, as reach is
	sessionPages any
	// what pushes this device's streams' index files (record_index.go, which no ios_extension leg links), bound with
	// the member replica: held as any, as reach is
	indexing any
	// what files the activations this device's approvals left (acl_grant_deliver.go, which no ios_extension leg links),
	// made as a loop's component attaches: held as any, as reach is
	activating any
	// what files the deliveries this device's answers left (record_approval_deliver.go), made and held as activating is
	delivering any
}

// The verifiable log (RECORD-M6-05): its monitor runs at each of the reader's syncs.
func (self *SidecarRecord) Log() *RecordLog {
	return self.log
}

// The record's writer.
func (self *SidecarRecord) Writer() RecordWriter {
	return self.writer
}

// Nil once a capture goes into its author's vault at once, and else why it waits in the spool first: no vault takes it
// yet, which RecordVaultWaitingReason names where it passes by itself, or older captures wait there and couldn't seal
// just now.
func (self *SidecarRecord) VaultReady() error {
	writer := self.writer
	auth := writer.auth()
	vault, err := recordVaultRoute(auth, writer.sidecarId)
	if err != nil {
		return err
	}
	if !vault.deposit {
		if err := writer.vaultFinished(auth, vault); err != nil {
			return err
		}
	}
	if writer.backlogged() && !writer.drainDue() {
		return fmt.Errorf("%w: older captures wait in the spool", ErrRecordVaultNotReady)
	}
	return nil
}

// A RecordWriter whose device asks for what is held in memory before it stops (recordWriter.addHeld).
type recordHeldWriter interface {
	addHeld(write func()) func()
}

// Has write called before the record sends what waits as its device stops or its app leaves the foreground
// (record_index_flush.go): it appends what its caller holds in memory and else writes at its own time, as a front its
// visitors' receipts. The answer ends it.
func (self *recordWriter) addHeld(write func()) func() {
	callbackId := self.heldCallbacks.Add(write)
	return func() { self.heldCallbacks.Remove(callbackId) }
}

// The record's reader (RECORD-M3-03).
func (self *SidecarRecord) Reader() *RecordReader {
	return self.reader
}

// The record's ingester (RECORD-M3-04).
func (self *SidecarRecord) Ingester() *RecordIngester {
	return self.ingester
}

// The record's read receipts (RECORD-M3-05), which a reader deposits before it decrypts.
func (self *SidecarRecord) Receipts() *RecordReceipts {
	return self.receipts
}

// The approval family's log (RECORD-M3-07).
func (self *SidecarRecord) Approvals() *RecordApprovals {
	return self.approvals
}

// The membership and key mirror (RECORD-M3-08).
func (self *SidecarRecord) Accounting() *RecordAccounting {
	return self.accounting
}

// Notes that a deposit may wait, and wakes the loop.
func (self *SidecarRecord) markIngestDue() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ingestDue = true
	}()
	self.writer.signal()
}

// Takes the ingest flag.
func (self *SidecarRecord) takeIngestDue() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	due := self.ingestDue || self.writer.ingestRetryDue()
	self.ingestDue = false
	return due
}

// The logs this device ingests now: its vault where it writes there as a consented device, and the team record where
// it writes its stream, as a log admin's device or a designated indexer (RECORD.md section 5.4's ingester row).
func (self *SidecarRecord) ingestedLogs(auth RecordAuthView) []Id {
	logIds := []Id{}
	if route, err := recordVaultRoute(auth, self.writer.sidecarId); err == nil && recordIngests(auth, self.writer.sidecarId, route.logId) {
		logIds = append(logIds, route.logId)
	}
	if teamRecordId, _ := recordTeamLogs(auth); teamRecordId != nil && recordIngests(auth, self.writer.sidecarId, *teamRecordId) {
		logIds = append(logIds, *teamRecordId)
	}
	return logIds
}

// One pass of the loop's own work before the writer pumps: queued events mirrored, and each log this device ingests
// ingested when a deposit may wait, or when one could not be taken in and is due again.
func (self *SidecarRecord) tend(ctx context.Context) {
	self.writer.atStep("reading the streams it writes")
	if err := self.PrepareDirectWrites(ctx); err != nil && self.writer.log.V(1).Enabled() {
		self.writer.log.Infof("[record]a direct writer awaits its stream: %s", err)
	}
	self.writer.atStep("filing the author's vault")
	self.writer.fileWantedVault(ctx)
	self.writer.atStep("mirroring accounting events")
	self.accounting.mirrorQueued(ctx)
	if err := self.accounting.giveWords(ctx); err != nil && self.writer.log.V(1).Enabled() {
		self.writer.log.Infof("[record]%s", err)
	}
	self.writer.atStep("the record's checkpoints")
	self.log.Tick(ctx)
	self.writer.atStep("an export")
	self.export.Tick(ctx)
	hooks := func() []func(ctx context.Context) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.tendHooks)
	}()
	for i, hook := range hooks {
		self.writer.atStep(fmt.Sprintf("the record's own work, part %d of %d", i+1, len(hooks)))
		hook(ctx)
	}
	logIds := self.ingestedLogs(self.writer.auth())
	self.writer.holds.keepLogs(RecordHoldIngest, logIds)
	if len(logIds) == 0 {
		self.writer.setIngestRetry(false)
		return
	}
	if !self.takeIngestDue() {
		return
	}
	failed := false
	for _, logId := range logIds {
		self.writer.atStep("taking in log " + logId.String() + "'s deposits")
		err := self.ingester.Ingest(ctx, logId)
		self.writer.noteStep(ctx, RecordHoldIngest, logId, err)
		if err != nil {
			failed = true
			if self.writer.log.V(1).Enabled() {
				self.writer.log.Infof("[record]an ingest pass of %s stopped: %s", logId, err)
			}
		}
	}
	self.writer.setIngestRetry(failed)
}

// Carries journaled entries to evs, ingests this device's vault's deposits and mirrors queued events until ctx ends:
// one client generation's loop. A second Run waits for the first to return.
func (self *SidecarRecord) Run(ctx context.Context) {
	self.runLock.Lock()
	defer self.runLock.Unlock()
	self.markIngestDue()
	logIdUnsubscribes := map[Id]func(){}
	var streamsVersion uint64
	release := func() {
		for _, unsubscribe := range logIdUnsubscribes {
			unsubscribe()
		}
		clear(logIdUnsubscribes)
	}
	defer release()
	self.writer.run(ctx, func(ctx context.Context) {
		// Reconcile only the logs this device currently ingests. The
		// verified configuration can add or withdraw one between passes.
		streams, version, auth := self.writer.binding()
		if version != streamsVersion {
			release()
			streamsVersion = version
		}
		logIds := self.ingestedLogs(resolveRecordAuth(auth))
		for logId, unsubscribe := range logIdUnsubscribes {
			if !slices.Contains(logIds, logId) {
				unsubscribe()
				delete(logIdUnsubscribes, logId)
			}
		}
		for _, logId := range logIds {
			if _, subscribed := logIdUnsubscribes[logId]; !subscribed {
				logIdUnsubscribes[logId] = streams.Subscribe(logId, func(Id) { self.markIngestDue() })
				self.markIngestDue()
			}
		}
		self.tend(ctx)
	})
}

// How many bodies kept apart from their headers, a chat's words among them, are on this device alone: held back at a
// cap or until the holder's room is known, or not pushed yet (DESIGN-COMPUTE §24.10). They stay in its store until
// they are out.
func (self *SidecarRecord) UnsentBodyCount() (int, error) {
	if err := self.writer.load(); err != nil {
		return 0, err
	}
	return self.writer.unsentBodyCount()
}

// Pushes and deposits everything queued now, retrying nothing that fails, and answers the first failure: what sleep
// and exit call, and what a test steps the loop with.
func (self *SidecarRecord) Flush(ctx context.Context) error {
	if self.writer.backlogged() {
		if err := self.DrainSpool(ctx); err != nil {
			return errors.Join(err, self.writer.Flush(ctx))
		}
	}
	return self.writer.Flush(ctx)
}

// Files draft and answers nil only once its entries committed in evs (Land), for an act whose record stands before its
// effect. Where what waits can't be sealed now, Append and Land say so.
func (self *SidecarRecord) appendLanded(ctx context.Context, draft *RecordDraft) error {
	self.sealBacklog(ctx)
	refs, err := self.writer.Append(draft)
	if err != nil {
		return err
	}
	return self.Land(ctx, refs)
}

// Seals what waits in the spool, for a caller whose own entry must follow it with a number at once. A capture never
// waits for the network, so in the first moments of a start, before the writer read its own stream, one waits in the
// spool. A person's act waits for evs in any case. With nothing in the spool the stream may be unread too, as after a start
// without a network, and the caller's own entry would be the first to wait there. What stops this meets that entry again.
func (self *SidecarRecord) sealBacklog(ctx context.Context) {
	if self.writer.backlogged() || !self.writer.directLogsReady() {
		_ = self.DrainSpool(ctx)
	}
}

// Sends what refs' logs hold now and answers nil only once every ref's entry committed in evs: a stream push, or a
// deposit holding evs's 200. What a write-ahead act waits on before its effect, a disclosure's file or an export's
// first line (RECORD.md sections 9 and 11's record rows). A push refused for its paths alone goes again at once in a new
// plan (LandReplanCount). A ref that spooled, or that evs did not take now, is an error, and the entry still goes later,
// since a journaled entry is never withdrawn.
func (self *SidecarRecord) Land(ctx context.Context, refs []*RecordEntryRef) error {
	logIds := []Id{}
	for _, ref := range refs {
		if ref == nil || ref.Spooled {
			return fmt.Errorf("%w: an entry waits unsealed in the spool", ErrRecordNotLanded)
		}
		logIds = append(logIds, ref.LogId)
	}
	landed := func() bool {
		return !slices.ContainsFunc(refs, func(ref *RecordEntryRef) bool { return !self.writer.landed(ref.LogId, ref.Seq) })
	}
	// another log's failure is not this act's: only these refs are judged
	flushErr := self.writer.flushReplanned(ctx, logIds, landed, func() error { return self.writer.Flush(ctx) })
	for _, ref := range refs {
		if !self.writer.landed(ref.LogId, ref.Seq) {
			if flushErr != nil {
				return fmt.Errorf("%w: %v", ErrRecordNotLanded, flushErr)
			}
			return fmt.Errorf("%w: entry %s of log %s", ErrRecordNotLanded, ref.EntryId, ref.LogId)
		}
	}
	return nil
}

// Whether this writer's entry at seq of logId committed: sealed here, and neither waiting nor in a plan.
func (self *recordWriter) landed(logId Id, seq uint64) bool {
	self.sealLock.RLock()
	defer self.sealLock.RUnlock()
	if self.capturePending {
		return false
	}
	head, err := self.chain.Head(logId)
	if err != nil || head.Seq < seq {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.loaded {
		return false
	}
	queue, ok := self.logQueues[logId]
	if !ok {
		// The completed load found no waiting entry in this log.
		return true
	}
	_, waiting := queue.waitingSeqEntries[seq]
	_, planned := queue.planSeqEntries[seq]
	return !waiting && !planned
}

// Binds evs and the authorization state as they land: RECORD-M3-12's streams, TEAM's and ACL's states. A nil
// argument keeps the current binding.
func (self *SidecarRecord) Bind(streams RecordStreams, auth func() RecordAuthView) {
	self.writer.bind(streams, auth)
}

// Installs the drain's handlers for what is not a record draft: taint records, and capture records of another
// producer (MCP-M3-15). Until one is installed a record it would take stops the drain.
func (self *SidecarRecord) SetSpoolHandlers(taint func(id SpoolRecordId, record *SpoolRecord) error, other func(id SpoolRecordId, record *SpoolRecord) error) {
	self.writer.setSpoolHandlers(taint, other)
}

// Seals what the spool holds now, in capture order, as far as it can: what an unlock calls.
func (self *SidecarRecord) DrainSpool(ctx context.Context) error {
	// One unavailable log must not hold up a capture whose destinations are ready.
	warmErr := self.PrepareDirectWrites(ctx)
	err := self.writer.drainSpool(ctx)
	if errors.Is(err, errRecordHeadPending) {
		return errors.Join(err, warmErr)
	}
	return err
}

// Sets how long a riding entry, a session entry's above all, waits for a push to carry it before it leaves in one of its
// own (DESIGN-COMPUTE §24.5's pushes row): SessionSettings.PushInterval, within record.session_push_secs' bounds.
// Non-positive sends riding entries as any.
func (self *SidecarRecord) SetRideInterval(interval time.Duration) {
	func() {
		self.writer.stateLock.Lock()
		defer self.writer.stateLock.Unlock()
		self.writer.rideInterval = interval
	}()
	self.writer.signal()
}

// Lets every riding entry leave now, in its log's next push: a turn's end, the journal's signal (D-CTXH-12).
func (self *SidecarRecord) ReleaseRides() {
	self.writer.releaseRides()
}

// SidecarRecord.ReleaseRides'.
func (self *recordWriter) releaseRides() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, queue := range self.logQueues {
			queue.pruneRidingWithLock()
			for seq := range queue.ridingSeqs {
				queue.flushThroughSeq = max(queue.flushThroughSeq, seq)
			}
		}
	}()
	self.signal()
}

// Sets which logs' session bodies are held back now (DESIGN-COMPUTE §24.10's caps): a held body's header still
// leaves in order, and the body waits in the writer's body store until a push the hold no longer stops carries it.
// Nil holds none. CTXH-M11-06's caps set it.
func (self *SidecarRecord) SetBodyHold(holdBodies func(logId Id) bool) {
	func() {
		self.writer.stateLock.Lock()
		defer self.writer.stateLock.Unlock()
		self.writer.holdBodies = holdBodies
	}()
	self.writer.signal()
}

// The seqs of logId whose session bodies this writer holds, their headers gone ahead, ascending.
func (self *SidecarRecord) HeldBodies(logId Id) ([]uint64, error) {
	held, err := self.writer.heldBodies(logId)
	if err != nil {
		return nil, err
	}
	seqs := []uint64{}
	for _, body := range held {
		seqs = append(seqs, body.Seq)
	}
	return seqs, nil
}

// Drops the held bodies of logId at seqs for good, as a spool past its cap drops its oldest (DESIGN-COMPUTE §24.10),
// answering the seqs it dropped. The caller files the run's coverage naming them in bodies_dropped, which readers take
// as the bodies' end.
func (self *SidecarRecord) DropHeldBodies(logId Id, seqs []uint64) ([]uint64, error) {
	return self.writer.dropHeldBodies(logId, seqs)
}

// Sets which logs the reader fetches every body of at each sync, as a mirror holds them (RecordReader.SetFetchEveryBody).
func (self *SidecarRecord) SetFetchEveryBody(fetchEveryBody func(logId Id) bool) {
	self.reader.SetFetchEveryBody(fetchEveryBody)
}

// A destination already installed when capture removal failed. Only the sealed journal keeps its opening.
type recordCapturePosition struct {
	logId, entryId                 Id
	seq                            uint64
	leaf, signedHash, bodyHash     [sha256.Size]byte
	keyHash, saltHash, captureHash [sha256.Size]byte
	version                        uint32
}

// The writer: routing, sealing, spooling, and the queues the push loop empties.
type recordWriter struct {
	support vaultSupport
	// what addHeld's callers hold, asked for before a stop
	heldCallbacks     CallbackList[func()]
	sidecarId         Id
	identityPublicKey []byte
	store             SidecarStore
	chain             *RecordChainStore
	sign              func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error)
	signProvenance    RecordAgentEntrySignFunction
	spool             RecordSpool
	untold            *recordUntoldRuns
	runs              RecordRunView
	gap               func(runId Id, code string)
	alarm             func(alarm *RecordAlarm)
	clock             Clock
	settings          *SidecarRecordSettings
	random            io.Reader
	log               Logger
	holds             *recordHolds
	wake              chan struct{}

	// Set once before the first binding of an unpublished writer.
	// A retired private writer can never become an ordinary registrant.
	privateQueue recordQueueAdmission

	pumpLock  sync.Mutex
	drainLock sync.Mutex
	// Serializes capture installation, fresh signatures and plan construction, so a plan never takes sequence n+1
	// while n is between its journal and its queue. An append lets it go before its sync, its entries queued. A landed
	// check takes it shared.
	sealLock sync.RWMutex
	// A committed capture may still need installation, including on first open. Guarded by sealLock.
	capturePending bool
	// Installed destinations awaiting durable removal of the capture before queue handoff. Guarded by sealLock.
	captureInstalled []recordCapturePosition
	loadLock         sync.Mutex
	// Under loadLock, the remainder of local acknowledgements interrupted during restart.
	recovering []*recordPushPlan

	stateLock      sync.Mutex
	streams        RecordStreams
	streamsVersion uint64
	authFunc       func() RecordAuthView
	loaded         bool
	logQueues      map[Id]*recordLogQueue
	// whether the spool may hold drafts: true until a drain finds none without a concurrent capture
	spoolBacklog bool
	// incremented after each durable spool append, so an overlapping drain cannot clear its wakeup
	spoolGeneration uint64
	// no drain is tried before this, Unix milliseconds: a drain that failed waits PushCoalesce, so a run of Appends
	// does not read the whole spool once each
	drainRetryMillis int64
	// whether an approval request or a run's entry waits in the spool for its author's first vault, and what makes that
	// vault, nil for none (fileWantedVault)
	vaultWanted bool
	// when a filing of it that failed is tried again, 0 for none: the loop wakes for it with nothing else to write
	vaultRetryMillis int64
	vaultRetryDelay  time.Duration
	vaultFiler       func(ctx context.Context) error
	// when deposits that could not be taken in are tried again, 0 for none: no hint comes for them in a quiet log
	ingestRetryMillis int64
	ingestRetryDelay  time.Duration
	// the newest spooled capture sealed, nil before any
	captureMark *SpoolRecordId
	spoolTaint  func(id SpoolRecordId, record *SpoolRecord) error
	spoolOther  func(id SpoolRecordId, record *SpoolRecord) error
	commitHooks []func(logId Id)
	// takes the entries a push carried, still sealed, as it commits and before the journal lets them go: this device's
	// copy of session text (session_page.go). Nil for none.
	committedEntries func(logId Id, entries []*RecordSealedEntry)
	// called after each push into this writer's own stream of a log, with its entries' headers (record_index.go)
	pushed      func(logId Id, headers []*StoredRecordHeader)
	adoptedLogs map[Id]bool
	// keeps each committed deposit until it is consumed (record_mirror.go), the batch a source it reads during the
	// call alone (owner decision 815); nil keeps none
	depositKeeper func(logId Id, commit *RecordStreamCommit, batch BlobSource) error
	// whether logId is this device's member's vault under auth and may still be put away unfinished
	// (record_vault_unfinished.go); nil takes every vault as finished
	vaultUnfinished func(auth RecordAuthView, logId Id) bool
	// closed as that vault is next known to be finished, nil where nothing is waited for (record_vault_unfinished.go);
	// nil waits for none
	vaultFinishing func(auth RecordAuthView) <-chan struct{}
	// what is owed for a draft the drain sealed at ref, which its caller could not know (record_approval_log.go); nil
	// owes nothing
	drained func(draft *recordSpoolDraft, ref *RecordEntryRef)
	// takes each context entry once it is kept, with no lock of the writer's held: the run it starts or resumes counts
	// in the day's inventory (record_inventory.go). Set before the record is shared; nil counts none
	contextWritten func(draft *RecordDraft)
	// the other ledgers a draft's team entry is copied to (record_other_ledger.go); nil copies to none
	ledgerCopies func(kind RecordKind, runId *Id, body []byte) []Id
	// how long a riding entry waits for a push to carry it (DESIGN-COMPUTE §24.5); non-positive sends it as any
	rideInterval time.Duration
	// whether a log's session bodies are held back now, at a cap (§24.10); nil holds none
	holdBodies func(logId Id) bool
	// Community bytes remaining before the stop threshold, -1 for the ordinary hosted rules.
	// Consulted outside stateLock, including for a plan read after a restart.
	historyRoom   func(logId Id) int64
	historyCommit func(count int64)
}

// A writer over args, reading nothing until its first Append or pump.
func newRecordWriter(args *SidecarRecordArgs) *recordWriter {
	streams := args.Streams
	if streams == nil {
		streams = RecordStreamsUnavailable{}
	}
	runs := args.Runs
	if runs == nil {
		runs = RecordRunViewMissing{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	holds := args.holds
	if holds == nil {
		holds = &recordHolds{}
	}
	chain := NewRecordChainStore(args.Store, args.SidecarId)
	return &recordWriter{
		support:           vaultSupport{log: args.SupportLog},
		sidecarId:         args.SidecarId,
		identityPublicKey: bytes.Clone(args.IdentityPublicKey),
		store:             args.Store,
		chain:             chain,
		untold:            &recordUntoldRuns{chain: chain},
		sign:              args.Sign,
		signProvenance:    args.SignProvenance,
		spool:             args.Spool,
		runs:              runs,
		gap:               args.Gap,
		alarm:             args.Alarm,
		clock:             clockOrReal(args.Clock),
		settings:          args.Settings,
		random:            args.Random,
		log:               log,
		holds:             holds,
		wake:              make(chan struct{}, 1),
		streams:           streams,
		authFunc:          args.Auth,
		logQueues:         map[Id]*recordLogQueue{},
		spoolBacklog:      true,
		capturePending:    true,
		adoptedLogs:       map[Id]bool{},
	}
}

// The authorization state now, failing closed to RecordAuthUnavailable.
func (self *recordWriter) auth() RecordAuthView {
	_, _, auth := self.binding()
	return resolveRecordAuth(auth)
}

// Whether this device has signed an entry of logId since its chain ended at head. An unreadable chain shows none.
func (self *recordWriter) wrotePast(logId Id, head RecordChainHead) bool {
	self.sealLock.RLock()
	defer self.sealLock.RUnlock()
	current, err := self.chain.Head(logId)
	return err == nil && current != head
}

// Resolves a captured binding's authorization outside the writer lock.
func resolveRecordAuth(auth func() RecordAuthView) RecordAuthView {
	if auth != nil {
		if view := auth(); view != nil {
			return view
		}
	}
	return RecordAuthUnavailable{}
}

// The streams bound now.
func (self *recordWriter) boundStreams() RecordStreams {
	streams, _, _ := self.binding()
	return streams
}

// Captures transport and authorization together so an ingester grant can only
// open a subscription on the streams bound with it.
func (self *recordWriter) binding() (RecordStreams, uint64, func() RecordAuthView) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.streams, self.streamsVersion, self.authFunc
}

// SidecarRecord.Bind's: a new binding lets every log adopt again, and wakes the loop.
func (self *recordWriter) bind(streams RecordStreams, auth func() RecordAuthView) {
	self.pumpLock.Lock()
	defer self.pumpLock.Unlock()
	self.sealLock.Lock()
	defer self.sealLock.Unlock()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if owner := self.privateQueue; owner != nil {
			owner.observeBinding(streams)
		}
		if streams != nil {
			self.streams = streams
			self.streamsVersion += 1
		}
		if auth != nil {
			self.authFunc = auth
		}
		// a new binding may let a log take what waited
		self.adoptedLogs = map[Id]bool{}
	}()
	if self.privateQueue != nil {
		return
	}
	if binding, ok := streams.(recordQueueBinding); ok {
		binding.bindRecordQueue(self)
	}
	self.signal()
}

// SidecarRecord.SetSpoolHandlers'.
func (self *recordWriter) setSpoolHandlers(taint func(id SpoolRecordId, record *SpoolRecord) error, other func(id SpoolRecordId, record *SpoolRecord) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.spoolTaint = taint
	self.spoolOther = other
}

// Installs the keeper each committed deposit goes to before its plan is acknowledged (record_mirror.go).
func (self *recordWriter) setDepositKeeper(keeper func(logId Id, commit *RecordStreamCommit, batch BlobSource) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.depositKeeper = keeper
}

// Installs what names the other ledgers a draft's team entry is copied to (record_other_ledger.go).
func (self *recordWriter) setLedgerCopies(ledgerCopies func(kind RecordKind, runId *Id, body []byte) []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ledgerCopies = ledgerCopies
}

// Called after each commit of a push or deposit to logId, with no lock held: the ingester's cue (RECORD-M3-04).
func (self *recordWriter) addCommitHook(hook func(logId Id)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.commitHooks = append(self.commitHooks, hook)
}

// Installs what is told of each draft the drain sealed, with no lock of the writer's state held.
func (self *recordWriter) setDrained(drained func(draft *recordSpoolDraft, ref *RecordEntryRef)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.drained = drained
}

// Asks unfinished of a vault before anything is sealed for it, and finishing for who waits for it
// (record_vault_unfinished.go).
func (self *recordWriter) setVaultUnfinished(unfinished func(auth RecordAuthView, logId Id) bool, finishing func(auth RecordAuthView) <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.vaultUnfinished, self.vaultFinishing = unfinished, finishing
}

// Closed as the author's vault is next known to be finished, nil where nothing is waited for.
func (self *recordWriter) vaultFinish() <-chan struct{} {
	finishing := func() func(auth RecordAuthView) <-chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.vaultFinishing
	}()
	if finishing == nil {
		return nil
	}
	return finishing(self.auth())
}

// What makes the author's vault here (SetVaultFiler), nil for none.
func (self *recordWriter) filesVault() func(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.vaultFiler
}

// Has the push loop drain the spool now, whatever the last drain waits for: what stopped it is over.
func (self *recordWriter) releaseSpool() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.drainRetryMillis = 0
	}()
	self.signal()
}

// Sets what hears of each push into this writer's own streams, with no lock held; nil hears none.
func (self *recordWriter) setPushedHook(pushed func(logId Id, headers []*StoredRecordHeader)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pushed = pushed
}

// What hears of each push into this writer's own streams, nil for nobody.
func (self *recordWriter) pushedHook() func(logId Id, headers []*StoredRecordHeader) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pushed
}

// Wakes the push loop without waiting.
func (self *recordWriter) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Raises one alarm through the record's one sink.
func (self *recordWriter) raise(reason SidecarRecordAlarm, logId Id, sidecarId *Id) {
	if self.alarm != nil {
		self.alarm(&RecordAlarm{Reason: reason, LogId: logId, SidecarId: sidecarId})
	}
}

// The draft's own rules, before anything is routed or drawn.
func (self *RecordDraft) check() error {
	if !self.Kind.Writable() {
		return fmt.Errorf("%w: kind %d is not one a v1 writer writes", ErrRecordDraftInvalid, uint32(self.Kind))
	}
	if !self.Source.Known() || self.Source == RecordSourceUnknown {
		return fmt.Errorf("%w: source %d", ErrRecordDraftInvalid, uint32(self.Source))
	}
	if !self.AgentSource.Known() || (self.AgentId == nil && self.AgentSource != RecordAgentSourceNone) {
		return fmt.Errorf("%w: agent source %s", ErrRecordDraftInvalid, self.AgentSource)
	}
	if len(self.ActionId) != 0 && len(self.ActionId) != recordHashByteCount {
		return fmt.Errorf("%w: action_id of %d bytes", ErrRecordDraftInvalid, len(self.ActionId))
	}
	if len(self.GrantId) != 0 && len(self.GrantId) != recordHashByteCount {
		return fmt.Errorf("%w: grant_id of %d bytes", ErrRecordDraftInvalid, len(self.GrantId))
	}
	if self.TimeMillis < 0 {
		return fmt.Errorf("%w: a capture time before 1970", ErrRecordDraftInvalid)
	}
	if (self.Body == nil) == (self.StoredBody == nil) {
		return fmt.Errorf("%w: a body, either as a message or as stored", ErrRecordDraftInvalid)
	}
	if self.BodyContent != nil {
		blob, ok := self.Body.(*protocol.SessionBlobBody)
		if self.Kind != RecordKindSessionBlob || !ok || len(blob.GetContent()) != 0 || self.Projection != nil || self.TeamOnly || self.LogId != nil {
			return fmt.Errorf("%w: a content source is a session_blob's alone, beside its body with no content", ErrRecordDraftInvalid)
		}
	}
	if self.Projection != nil {
		if err := RecordBodyValidate(self.Kind, self.Projection); err != nil {
			return fmt.Errorf("%w: projection: %v", ErrRecordDraftInvalid, err)
		}
	}
	if self.TeamOnly && !recordKindApprovalFamily(self.Kind) {
		return fmt.Errorf("%w: only the approval family goes to the team record alone", ErrRecordDraftInvalid)
	}
	if self.VaultOnly && (self.TeamOnly || self.LogId != nil || !recordKindApprovalFamily(self.Kind)) {
		return fmt.Errorf("%w: only the approval family goes to its vault alone", ErrRecordDraftInvalid)
	}
	if self.LogId != nil && (!recordKindNamesItsLog(self.Kind) || self.TeamOnly || self.Projection != nil) {
		return fmt.Errorf("%w: %s names no log of its own", ErrRecordDraftInvalid, self.Kind)
	}
	if self.Rides && recordKindSendsAtOnce(self.Kind) {
		return fmt.Errorf("%w: %s sends at once and cannot ride", ErrRecordDraftInvalid, self.Kind)
	}
	return nil
}

// The body as it will be sealed: the stored bytes, or the message marshaled once, deterministically. Held to section
// 6.4's caps either way, a directory kind's to §16.11's redaction row, so no field it covers is sealed holding a
// secret, and a blob's hash to its content as sealed (RECORD.md section 5's file hashes).
func (self *RecordDraft) bodyBytes() ([]byte, error) {
	if self.StoredBody != nil {
		if err := RecordBodyValidateStored(self.Kind, self.StoredBody); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
		}
		if err := directoryRefuseUnredacted(self.Kind, nil, self.StoredBody); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
		}
		if err := recordBlobRefuseUnsealedHash(self.Kind, nil, self.StoredBody); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
		}
		return bytes.Clone(self.StoredBody), nil
	}
	if err := RecordBodyValidate(self.Kind, self.Body); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
	}
	if manifest, ok := self.Body.(*protocol.ModelManifest); ok {
		// a v1 writer's own: attested evidence is reserved (RECORD.md section 12)
		if err := recordModelManifestValidate(manifest, true); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
		}
	}
	if err := directoryRefuseUnredacted(self.Kind, self.Body, nil); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
	}
	if err := recordBlobRefuseUnsealedHash(self.Kind, self.Body, nil); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(self.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: body: %v", ErrRecordDraftInvalid, err)
	}
	return body, nil
}

// A body's bytes a writer holds whole, R-EVS-14's 1 MiB: a session_blob's stored body past it is sealed, journaled and
// pushed from files, never whole (owner decision 815).
const recordBodyWholeByteCount = 1024 * 1024

// SessionBlobBody.content's field number (record.proto), the last by number.
const recordSessionBlobContentField = 4

// A session_blob's stored body around BodyContent, past 1 MiB a source, never whole: the body's other fields as
// proto.Marshal writes them deterministically, then its content field, the last by number, as the same marshal would
// write it. Within 1 MiB the bytes, read whole, as bodyBytes gives every other body (owner decision 815).
func (self *RecordDraft) bodySource() ([]byte, BlobSource, error) {
	blob := self.Body.(*protocol.SessionBlobBody)
	settings := DefaultRecordBodySettings()
	contentByteCount := self.BodyContent.Size()
	if err := recordBodyRule(0 <= contentByteCount && contentByteCount <= int64(settings.BlobByteCount), "a session blob of %d bytes", contentByteCount); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
	}
	if err := RecordBodyValidate(self.Kind, self.Body); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrRecordDraftInvalid, err)
	}
	prefix, err := proto.MarshalOptions{Deterministic: true}.Marshal(blob)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: body: %v", ErrRecordDraftInvalid, err)
	}
	if contentByteCount == 0 {
		return prefix, nil, nil
	}
	prefix = protowire.AppendTag(prefix, recordSessionBlobContentField, protowire.BytesType)
	prefix = protowire.AppendVarint(prefix, uint64(contentByteCount))
	if int64(len(prefix))+contentByteCount <= recordBodyWholeByteCount {
		content, err := RecordStreamBytes(self.BodyContent)
		if err != nil {
			return nil, nil, err
		}
		return append(prefix, content...), nil, nil
	}
	return nil, BlobConcat(BlobOf(prefix), self.BodyContent), nil
}

// A draft as the spool keeps it until it can be sealed: its body as marshaled at capture, its capture time and the
// run's taint then.
type recordSpoolDraft struct {
	Version     int    `json:"version"`
	Kind        uint32 `json:"kind"`
	Source      uint32 `json:"source"`
	RunId       *Id    `json:"run_id,omitempty"`
	NoSession   bool   `json:"no_session"`
	AgentId     *Id    `json:"agent_id,omitempty"`
	AgentSource uint32 `json:"agent_source"`
	ActionId    []byte `json:"action_id,omitempty"`
	GrantId     []byte `json:"grant_id,omitempty"`
	TimeMillis  int64  `json:"time_millis"`
	Tainted     bool   `json:"tainted"`
	Body        []byte `json:"body"`
	// T's projection as the caller gave it, marshaled once; empty to project the body at sealing.
	Projection []byte `json:"projection,omitempty"`
	TeamOnly   bool   `json:"team_only,omitempty"`
	VaultOnly  bool   `json:"vault_only,omitempty"`
	// RecordDraft.LogId
	LogId *Id `json:"log_id,omitempty"`
	// RecordDraft.Content
	Content []*RecordContentRef `json:"content,omitempty"`
	// RecordDraft.Rides
	Rides bool `json:"rides,omitempty"`
	// a session_blob's body past 1 MiB from its source in place of Body, which is then nil: never spooled
	// (RecordDraft.BodyContent)
	bodySource BlobSource
	// Neither a schedule result nor an observed check may be spooled.
	templateHealth bool
	programRunner  bool
	// A ProgramStore write must extend this exact audited head. The check is never spooled.
	expectedHead *RecordChainHead
	// A native model_call can only seal beside its verified assistant. This restriction is never spooled.
	requiredVault *Id
	// This attempt's capture may have been renamed despite a commit error. Never spool it again.
	captureUncertain bool
}

// Reports whether the ordinary route seals just one entry in the assistant's vault.
func (self *recordSpoolDraft) matchesRequiredVault(routes *recordRoutes) bool {
	return routes != nil && routes.vault != nil && routes.vaultEntry && routes.vault.logId == *self.requiredVault &&
		routes.team == nil && routes.directory == nil && !routes.copy && len(routes.ledgers) == 0
}

// The draft's own content refs as a header carries them.
func (self *recordSpoolDraft) contentRefs() []*protocol.ContentRef {
	refs := []*protocol.ContentRef{}
	for _, ref := range self.Content {
		refs = append(refs, &protocol.ContentRef{RepoId: ref.LogId.Bytes(), ObjectId: ref.EntryId.Bytes(), Commitment: bytes.Clone(ref.Commitment[:])})
	}
	return refs
}

// The routes of a spooled draft now, errRecordUnrouted while they lead to a vault that may still be put away for one
// nobody finished (record_vault_unfinished.go): an entry sealed for it could go to no other.
func (self *recordWriter) routesOf(draft *recordSpoolDraft) (*recordRoutes, error) {
	auth := self.auth()
	routes, err := self.routesUnder(auth, draft)
	if err != nil || routes.vault == nil || routes.vault.deposit {
		return routes, err
	}
	if err := self.vaultFinished(auth, routes.vault); err != nil {
		return nil, err
	}
	return routes, nil
}

// Nil unless vault, its author's under auth, may still be put away for one nobody finished (record_vault_unfinished.go).
func (self *recordWriter) vaultFinished(auth RecordAuthView, vault *recordRoute) error {
	unfinished := func() func(auth RecordAuthView, logId Id) bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.vaultUnfinished
	}()
	if unfinished != nil && unfinished(auth, vault.logId) {
		return fmt.Errorf("%w: %w: the author's vault is not finished", ErrRecordVaultNotReady, errRecordUnrouted)
	}
	return nil
}

// The routes of a spooled draft under auth: its named log's, or its kind's (record_team.go).
func (self *recordWriter) routesUnder(auth RecordAuthView, draft *recordSpoolDraft) (*recordRoutes, error) {
	if draft.programRunner {
		_, vault, ok := recordProgramRunnerVault(auth, self.sidecarId)
		if !ok || draft.LogId == nil || *draft.LogId != vault || draft.requiredVault == nil || *draft.requiredVault != vault ||
			draft.expectedHead == nil || !draft.runnerBody(vault) || !draft.NoSession ||
			draft.Source != uint32(RecordSourceObserved) || len(draft.ActionId) != 0 || len(draft.GrantId) != 0 || draft.AgentId != nil || draft.RunId != nil {
			return nil, ErrRecordRouteNoLog
		}
		return &recordRoutes{vault: &recordRoute{logId: vault}, vaultEntry: true}, nil
	}
	// An act-4 receipt contains a vault-only link. Recheck the named
	// destination on every attempt, including after spool recovery.
	if RecordKind(draft.Kind) == RecordKindDisclosure {
		var body protocol.DisclosureBody
		if proto.Unmarshal(draft.Body, &body) != nil {
			return nil, ErrRecordDraftInvalid
		}
		if body.Act == RecordDisclosureActFile || body.File != nil {
			if recordDisclosureValidate(&body) != nil || draft.LogId == nil || draft.TeamOnly {
				return nil, ErrRecordDraftInvalid
			}
			vault, ok := recordDisclosureVault(auth, self.sidecarId)
			if !ok || vault.logId != *draft.LogId {
				return nil, ErrRecordRouteNoLog
			}
			return &recordRoutes{vault: vault, vaultEntry: true}, nil
		}
	}
	if draft.LogId != nil {
		return recordRoutesToLog(auth, self.sidecarId, RecordKind(draft.Kind), *draft.LogId)
	}
	routes, err := recordRoutesFor(auth, self.sidecarId, RecordKind(draft.Kind), draft.TeamOnly)
	if err != nil {
		return nil, err
	}
	if draft.VaultOnly {
		routes.team = nil
	}
	ledgerCopies := func() func(kind RecordKind, runId *Id, body []byte) []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.ledgerCopies
	}()
	if routes.team != nil && ledgerCopies != nil {
		// each other ledger whose scope covers the run takes T's entry too, from a sidecar writing its own stream there
		for _, logId := range ledgerCopies(RecordKind(draft.Kind), draft.RunId, draft.Body) {
			if recordIsLedger(auth, logId) && auth.Writes(logId, self.sidecarId) {
				routes.ledgers = append(routes.ledgers, &recordRoute{logId: logId})
			}
		}
	}
	return routes, nil
}

// The draft's spooled form, tagged so the drain tells it from another producer's capture.
func encodeRecordSpoolDraft(draft *recordSpoolDraft) ([]byte, error) {
	encoded, err := json.Marshal(draft)
	if err != nil {
		return nil, err
	}
	return append([]byte(recordSpoolDraftPrefix), encoded...), nil
}

// A spooled draft, and false for a record that is none.
func decodeRecordSpoolDraft(encoded []byte) (*recordSpoolDraft, bool) {
	rest, ok := bytes.CutPrefix(encoded, []byte(recordSpoolDraftPrefix))
	if !ok {
		return nil, false
	}
	draft := &recordSpoolDraft{}
	if err := recordChainDecode(rest, draft); err != nil || draft.Version != recordSpoolDraftVersion {
		return nil, false
	}
	return draft, true
}

// Builds one entry's seal arguments with current taint and checks a native model call's vault under sealLock.
func (self *recordWriter) sealArgs(draft *recordSpoolDraft, route *recordRoute, kind RecordKind, body []byte, content []*protocol.ContentRef, captureId []byte) (*RecordSealArgs, error) {
	tainted := draft.Tainted
	switch {
	case draft.RunId != nil:
		tainted = tainted || self.runs.RunTainted(*draft.RunId)
	case !draft.NoSession:
		// an entry a session filed while no run binds it (section 5.3's unbound row)
		tainted = true
	}
	auth := self.auth()
	if draft.requiredVault != nil {
		var routes *recordRoutes
		var err error
		if draft.programRunner {
			// an enclave has no public route to its sponsor's vault, so its own grant is what must still stand
			routes, err = self.routesOf(draft)
		} else {
			routes, err = recordRoutesFor(auth, self.sidecarId, kind, false)
		}
		if err != nil {
			return nil, err
		}
		if !draft.matchesRequiredVault(routes) || routes.vault.deposit != route.deposit {
			return nil, fmt.Errorf("%w: the model call's vault route changed before signing", ErrRecordRouteNoLog)
		}
	}
	args := &RecordSealArgs{
		LogId:         route.logId,
		Kind:          kind,
		Source:        RecordSource(draft.Source),
		AgentSource:   RecordAgentSource(draft.AgentSource),
		AgentId:       draft.AgentId,
		RunId:         draft.RunId,
		ActionId:      bytes.Clone(draft.ActionId),
		TimeMillis:    draft.TimeMillis,
		Tainted:       tainted,
		PolicyVersion: auth.Pin().GetVersion(),
		GrantId:       bytes.Clone(draft.GrantId),
		Content:       content,
		StoredBody:    body,
		CaptureId:     captureId,
	}
	if body == nil {
		// a session_blob's body past 1 MiB, sealed from its source (owner decision 815)
		args.BodySource = draft.bodySource
	}
	if draft.AgentId != nil && self.signProvenance != nil {
		// the agent's subkey signs inside the body (RecordEntry.version 3); an agent this daemon cannot sign for now
		// still gets its entry, version 1, since the capture matters more than the stronger attribution
		sign := self.signProvenance
		args.AgentSign = func(agentId Id, purpose string, message []byte) (*AgentProvenanceSignature, error) {
			signature, err := sign(agentId, purpose, message, draft.TimeMillis)
			if err != nil && !errors.Is(err, ErrSidecarStoreLocked) {
				self.log.Warningf("[record]an agent's entry seals with no subkey signature: %s", err)
				return nil, fmt.Errorf("%w: %w", ErrRecordAgentUnsigned, err)
			}
			return signature, err
		}
	}
	return args, nil
}

// Appends draft: section 4.2's route, then section 5.3's seal and journal, or the spool. See the file's header.
func (self *recordWriter) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	refs, err := self.appendAtHead(draft, nil)
	if err == nil && draft.Kind == RecordKindContext {
		self.noteRun(draft)
	}
	return refs, err
}

// Has the run a context draft is about counted in the day's inventory, whether or not the draft is written.
func (self *recordWriter) noteRun(draft *RecordDraft) {
	if self.contextWritten != nil {
		self.contextWritten(draft)
	}
}

// Appends through the usual routing and spool ordering. A supplied head is checked at signing time.
func (self *recordWriter) appendAtHead(draft *RecordDraft, expectedHead *RecordChainHead) ([]*RecordEntryRef, error) {
	return self.appendDraft(draft, expectedHead, nil)
}

// Appends a native model call once, through its ordinary route, only in the vault of its signed assistant.
func (self *recordWriter) appendModelCallInVault(draft *RecordDraft, vault Id) ([]*RecordEntryRef, error) {
	if draft == nil || draft.Kind != RecordKindModelCall || draft.LogId != nil || draft.TeamOnly || vault == (Id{}) {
		return nil, fmt.Errorf("%w: the model call requires its assistant's vault", ErrRecordDraftInvalid)
	}
	return self.appendDraft(draft, nil, &vault)
}

// Appends through the ordinary draft path with an optional in-memory head or vault restriction.
func (self *recordWriter) appendDraft(draft *RecordDraft, expectedHead *RecordChainHead, requiredVault *Id) ([]*RecordEntryRef, error) {
	return self.appendScopedDraft(draft, expectedHead, requiredVault, false)
}

// Only the scheduler's checked result can select the runner route.
// Public drafts, ordinary program changes and spool replay never do.
func (self *recordWriter) appendScopedDraft(draft *RecordDraft, expectedHead *RecordChainHead, requiredVault *Id, programRunner bool) ([]*RecordEntryRef, error) {
	return self.appendBoundDraft(draft, expectedHead, requiredVault, programRunner, false)
}

// An in-memory check edit uses the same head comparison as the scheduled
// result, with a narrower body gate before selecting the runner's vault.
func (self *recordWriter) appendBoundDraft(draft *RecordDraft, expectedHead *RecordChainHead, requiredVault *Id, programRunner, templateHealth bool) ([]*RecordEntryRef, error) {
	spoolDraft, err := self.prepareDraft(draft)
	if err != nil {
		return nil, err
	}
	spoolDraft.programRunner = programRunner
	spoolDraft.templateHealth = templateHealth
	spoolDraft.expectedHead = expectedHead
	spoolDraft.requiredVault = requiredVault
	return self.appendPrepared(spoolDraft)
}

// Checks a draft and marshals it once, as it seals or spools: its capture time and its run's taint are now's.
func (self *recordWriter) prepareDraft(draft *RecordDraft) (*recordSpoolDraft, error) {
	if draft == nil {
		return nil, fmt.Errorf("%w: no draft", ErrRecordDraftInvalid)
	}
	if err := draft.check(); err != nil {
		return nil, err
	}
	var body []byte
	var bodySource BlobSource
	var err error
	if draft.BodyContent != nil {
		body, bodySource, err = draft.bodySource()
	} else {
		body, err = draft.bodyBytes()
	}
	if err != nil {
		return nil, err
	}
	agentSource := draft.AgentSource
	if draft.AgentId != nil && agentSource == RecordAgentSourceNone {
		agentSource = RecordAgentSourceAsserted
	}
	timeMillis := draft.TimeMillis
	if timeMillis == 0 {
		timeMillis = self.clock.Now().UnixMilli()
	}
	spoolDraft := &recordSpoolDraft{
		Version:     recordSpoolDraftVersion,
		Kind:        uint32(draft.Kind),
		Source:      uint32(draft.Source),
		RunId:       draft.RunId,
		NoSession:   draft.NoSession,
		AgentId:     draft.AgentId,
		AgentSource: uint32(agentSource),
		ActionId:    bytes.Clone(draft.ActionId),
		GrantId:     bytes.Clone(draft.GrantId),
		TimeMillis:  timeMillis,
		Body:        body,
		bodySource:  bodySource,
	}
	if draft.RunId != nil {
		spoolDraft.Tainted = self.runs.RunTainted(*draft.RunId)
	}
	projection, err := recordCheckedProjection(draft.Kind, draft.Projection)
	if err != nil {
		return nil, err
	}
	spoolDraft.Projection = projection
	spoolDraft.TeamOnly = draft.TeamOnly
	spoolDraft.VaultOnly = draft.VaultOnly
	spoolDraft.LogId = draft.LogId
	for _, ref := range draft.Content {
		if ref == nil {
			return nil, fmt.Errorf("%w: a nil content ref", ErrRecordDraftInvalid)
		}
		copied := *ref
		spoolDraft.Content = append(spoolDraft.Content, &copied)
	}
	spoolDraft.Rides = draft.Rides || draft.Kind.BodyApart()
	return spoolDraft, nil
}

// Seals a prepared draft by its routes, or spools it.
func (self *recordWriter) appendPrepared(spoolDraft *recordSpoolDraft) ([]*RecordEntryRef, error) {
	requiredVault := spoolDraft.requiredVault
	routes, err := self.routesOf(spoolDraft)
	if errors.Is(err, errRecordUnrouted) {
		self.wantVault(spoolDraft, err)
		refs, spoolErr := self.spoolDraft(spoolDraft, RecordCoverageGapNoVault)
		if spoolErr != nil && errors.Is(err, ErrRecordVaultNotReady) {
			// what can't wait in the spool says that its vault is on its way
			spoolErr = fmt.Errorf("%w: %w", ErrRecordVaultNotReady, spoolErr)
		}
		return refs, spoolErr
	}
	if err != nil {
		return nil, err
	}
	if requiredVault != nil && !spoolDraft.matchesRequiredVault(routes) {
		return nil, fmt.Errorf("%w: the model call's current vault differs from its assistant's vault", ErrRecordRouteNoLog)
	}
	if err := self.load(); err != nil {
		// locked, or state this process cannot read: the capture keeps in the spool either way
		if !errors.Is(err, ErrSidecarStoreLocked) {
			self.log.Warningf("[record]the writer's state did not load: %s", err)
		}
		return self.spoolDraft(spoolDraft, "")
	}
	if self.backlogged() {
		// anything still spooled is older, so it seals first, or this draft waits behind it
		if !self.drainDue() {
			return self.spoolDraft(spoolDraft, "")
		}
		if err := self.drainSpool(context.Background()); err != nil {
			return self.spoolDraft(spoolDraft, "")
		}
	}
	refs, err := self.sealRoutes(spoolDraft, routes, nil)
	if requiredVault != nil || spoolDraft.captureUncertain {
		return refs, err
	}
	if err != nil && (recordDraftNeverSeals(err) || errors.Is(err, ErrProgramJournalUnavailable)) {
		return nil, err
	}
	if err != nil {
		// No destination committed: the spool keeps the draft.
		return self.spoolDraft(spoolDraft, "")
	}
	return refs, nil
}

// Whether a seal's failure is the draft's own, which no later attempt mends.
func recordDraftNeverSeals(err error) bool {
	return errors.Is(err, ErrRecordSealInvalid) || errors.Is(err, ErrRecordDraftInvalid) ||
		errors.Is(err, ErrRecordRouteTeamOnly) || errors.Is(err, ErrRecordRouteReceipt) ||
		errors.Is(err, ErrRecordRouteAnnouncement) || errors.Is(err, ErrRecordRouteNoTeamRecord) || errors.Is(err, ErrRecordRouteNoLog) ||
		errors.Is(err, ErrRecordProjectionNone) || errors.Is(err, ErrRecordBodyOverCap) || errors.Is(err, ErrRecordBodyInvalid)
}

// One entry sealed and queued, with what a copy of it opens it by, taken before the pump may clear its salt.
type recordSealedOpening struct {
	ref    *RecordEntryRef
	signed []byte
	salt   []byte
	// an agent-signed entry's sealed plaintext, which its commitment covers in place of the kind's body; nil for
	// version 1
	committed []byte
	// RecordEntry.version as sealed, which a copy's Opening states
	version uint32
}

// Seals one entry of draft into route's log, kind and body its own, and hands it to queue for the log's next push or
// deposit. captureId names a spooled capture. The caller holds sealLock.
func (self *recordWriter) sealOne(env *RecordSealEnv, queue func(entry recordQueuedEntry), draft *recordSpoolDraft, route *recordRoute, kind RecordKind, body []byte, content []*protocol.ContentRef, captureId []byte) (*recordSealedOpening, error) {
	if draft.expectedHead != nil {
		head, err := self.chain.Head(route.logId)
		if err != nil {
			return nil, errors.Join(ErrProgramJournalUnavailable, err)
		}
		if head != *draft.expectedHead {
			return nil, errRecordHeadChanged
		}
	}
	args, err := self.sealArgs(draft, route, kind, body, content, captureId)
	if err != nil {
		return nil, err
	}
	sealed, err := RecordSeal(env, args)
	if err != nil {
		return nil, err
	}
	header, err := sealed.Header()
	if err != nil {
		return nil, err
	}
	opening := &recordSealedOpening{
		ref: &RecordEntryRef{
			LogId:      sealed.LogId,
			EntryId:    sealed.EntryId,
			Seq:        sealed.Seq,
			Leaf:       sealed.Leaf,
			Commitment: [sha256.Size]byte(header.Header.GetBodyCommitment()),
		},
		signed:    bytes.Clone(sealed.Signed),
		salt:      bytes.Clone(sealed.Salt),
		committed: sealed.agentBody,
		version:   max(sealed.Version, recordEntryVersion),
	}
	sealed.agentBody = nil
	queue(recordQueuedEntry{route: route, sealed: sealed, kind: kind, rides: draft.Rides || kind.BodyApart()})
	return opening, nil
}

// Whether a drain may be tried now: none failed within PushCoalesce.
func (self *recordWriter) drainDue() bool {
	nowMillis := self.clock.Now().UnixMilli()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.drainRetryMillis <= nowMillis
}

// Whether the spool may hold drafts that must seal before a new one.
func (self *recordWriter) backlogged() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.spoolBacklog
}

// Spools draft unsealed, durable when this returns nil, counting gapCode against its run when one is given. A spool
// that refuses it, full or with no key, drops it, and the run's coverage names spool_drop.
func (self *recordWriter) spoolDraft(draft *recordSpoolDraft, gapCode string) ([]*RecordEntryRef, error) {
	if draft.requiredVault != nil {
		return nil, fmt.Errorf("%w: the model call cannot seal in its assistant's vault now", ErrRecordRouteNoLog)
	}
	if RecordKind(draft.Kind) == RecordKindProgram {
		// A definition needs a signed entry id for its successors. Its writer retries when it can journal directly.
		return nil, ErrProgramJournalUnavailable
	}
	if RecordKind(draft.Kind) == RecordKindThread {
		// a thread's next version names this one by its entry id, which a spooled draft has not got (thread_store.go)
		return nil, ErrThreadVaultUnavailable
	}
	if RecordKind(draft.Kind).privateRedaction() {
		return nil, ErrRedactionVaultUnavailable
	}
	if draft.bodySource != nil {
		// the spool holds a body whole, which this one never is: its caller writes it again later (owner decision 815)
		return nil, fmt.Errorf("%w: a %s of %d bytes", ErrRecordDraftUnspoolable, RecordKind(draft.Kind), draft.bodySource.Size())
	}
	if self.spool == nil {
		self.countGap(draft.RunId, RecordCoverageGapSpoolDrop)
		return nil, fmt.Errorf("record: no spool takes a draft that cannot seal now")
	}
	encoded, err := encodeRecordSpoolDraft(draft)
	if err != nil {
		return nil, err
	}
	record := &SpoolRecord{Kind: SpoolRecordCapture, Bytes: encoded}
	if draft.RunId != nil {
		record.RunId = *draft.RunId
	}
	if err := self.spool.Append(record); err != nil {
		self.countGap(draft.RunId, RecordCoverageGapSpoolDrop)
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.spoolBacklog = true
		self.spoolGeneration++
	}()
	self.signal()
	if gapCode != "" {
		self.countGap(draft.RunId, gapCode)
	}
	return []*RecordEntryRef{{Spooled: true}}, nil
}

// Installs what makes this device's member's vault (RecordVault.Ensure), which the push loop calls while an approval
// request or a run's entry waits for one, and a session that starts with none (Sidecar.makeSessionVault). Nil makes none.
func (self *SidecarRecord) SetVaultFiler(file func(ctx context.Context) error) {
	self.writer.stateLock.Lock()
	defer self.writer.stateLock.Unlock()
	self.writer.vaultFiler = file
}

// Notes a draft that found no route for want of its author's first vault. An approval request asks for the vault, since
// a person waits on it and their devices list it from its log alone, and so does an entry of a run, which that person
// reads on their other devices while it goes on. Any other draft, such as a device's own disclosure, keeps in the spool,
// as it can, until the member has a vault.
func (self *recordWriter) wantVault(draft *recordSpoolDraft, err error) {
	if (RecordKind(draft.Kind) != RecordKindApproval && draft.RunId == nil) || !errors.Is(err, errRecordNoVault) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.vaultWanted = true
}

// Asks for this device's member's vault as a draft that waits for one does, for an approver's app, whose member's other
// devices may have requests waiting for it and no way to file it themselves (RecordApprovals.AskVault). False where the
// vault stands, or this device has no member.
func (self *recordWriter) askVault() bool {
	auth := self.auth()
	memberId, ok := auth.Member(self.sidecarId)
	if !ok {
		return false
	}
	if _, ok := auth.Vault(memberId); ok {
		return false
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// an ask is worth a try now, whatever the last one met
		self.vaultWanted, self.vaultRetryMillis = true, 0
	}()
	self.signal()
	return true
}

// Makes the author's vault while a request or a run waits for one: section 11.12's first device with an entry to write.
// A filing that fails goes on from its journal at a later try: PushCoalesce on, and each wait after it twice the last up
// to DepositInterval. The loop wakes for one, since an approver's app that asked has no draft to wake it.
func (self *recordWriter) fileWantedVault(ctx context.Context) {
	if !self.drainDue() {
		return
	}
	nowMillis := self.clock.Now().UnixMilli()
	file := func() func(ctx context.Context) error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.vaultWanted || nowMillis < self.vaultRetryMillis {
			return nil
		}
		return self.vaultFiler
	}()
	if file == nil {
		return
	}
	if err := file(ctx); err != nil {
		self.noteHold(ctx, RecordHoldVault, Id{}, err)
		if self.log.V(1).Enabled() {
			self.log.Infof("[record]an approval request or a run waits for its author's vault: %s", err)
		}
		// a device that files nothing by itself waits for another's vault, which the config tells it of
		if ctx.Err() == nil && !errors.Is(err, ErrEvsNoStatementPoster) {
			self.retryVault()
		}
		return
	}
	self.clearHold(RecordHoldVault, Id{})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.vaultWanted, self.vaultRetryMillis, self.vaultRetryDelay = false, 0, 0
}

// Sets when a vault's filing that just failed is tried again: see fileWantedVault.
func (self *recordWriter) retryVault() {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.vaultRetryDelay = max(self.settings.PushCoalesce, min(2*self.vaultRetryDelay, self.settings.DepositInterval))
	self.vaultRetryMillis = now.Add(self.vaultRetryDelay).UnixMilli()
}

// Sets when deposits are taken in again after a pass that failed, each wait twice the last as a vault's filing's are,
// or that no pass is owed.
func (self *recordWriter) setIngestRetry(failed bool) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !failed {
		self.ingestRetryMillis, self.ingestRetryDelay = 0, 0
		return
	}
	self.ingestRetryDelay = max(self.settings.PushCoalesce, min(2*self.ingestRetryDelay, self.settings.DepositInterval))
	self.ingestRetryMillis = now.Add(self.ingestRetryDelay).UnixMilli()
}

// Whether a pass that failed to take deposits in is due again.
func (self *recordWriter) ingestRetryDue() bool {
	nowMillis := self.clock.Now().UnixMilli()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < self.ingestRetryMillis && self.ingestRetryMillis <= nowMillis
}

// Counts one gap against a run, when the entry has one.
func (self *recordWriter) countGap(runId *Id, code string) {
	self.support.recordGap(code)
	if runId != nil && self.gap != nil {
		self.gap(*runId, code)
	}
}

// Seals what the spool holds, in capture order, until it is empty or a record cannot be taken now. Taint records and
// other producers' captures go to their handlers. See the file's header for the capture ids and the mark.
func (self *recordWriter) drainSpool(ctx context.Context) error {
	if self.spool == nil {
		return nil
	}
	// Resolve the previous drain's capture before sampling its cursor, even if this drain waited
	// while that one was committing. load takes sealLock for capture recovery.
	self.drainLock.Lock()
	defer self.drainLock.Unlock()
	if err := self.load(); err != nil {
		return err
	}
	drained := func() func(draft *recordSpoolDraft, ref *RecordEntryRef) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.drained
	}()
	taint, other, mark, generation := func() (func(SpoolRecordId, *SpoolRecord) error, func(SpoolRecordId, *SpoolRecord) error, *SpoolRecordId, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.spoolTaint, self.spoolOther, self.captureMark, self.spoolGeneration
	}()
	err := self.spool.Drain(ctx, func(id SpoolRecordId, record *SpoolRecord) error {
		if record.Kind == SpoolRecordTaint {
			if taint == nil {
				return fmt.Errorf("%w: a taint record with no handler", errRecordSpoolUnhandled)
			}
			return taint(id, record)
		}
		draft, ok := decodeRecordSpoolDraft(record.Bytes)
		if !ok {
			if other == nil {
				return fmt.Errorf("%w: a capture record with no handler", errRecordSpoolUnhandled)
			}
			return other(id, record)
		}
		if mark != nil && id.Compare(*mark) <= 0 {
			// sealed before a kill cut the drain short
			return nil
		}
		var routes *recordRoutes
		var err error
		if RecordKind(draft.Kind) == RecordKindProgram {
			err = fmt.Errorf("%w: %w", ErrRecordDraftInvalid, ErrProgramJournalUnavailable)
		} else if RecordKind(draft.Kind) == RecordKindThread {
			err = fmt.Errorf("%w: %w", ErrRecordDraftInvalid, ErrThreadVaultUnavailable)
		} else if RecordKind(draft.Kind).privateRedaction() {
			err = fmt.Errorf("%w: %w", ErrRecordDraftInvalid, ErrRedactionVaultUnavailable)
		} else {
			routes, err = self.routesOf(draft)
		}
		if errors.Is(err, errRecordUnrouted) {
			self.wantVault(draft, err)
			return fmt.Errorf("%w: %v", errRecordSpoolUnhandled, err)
		}
		if err == nil {
			var refs []*RecordEntryRef
			refs, err = self.sealRoutes(draft, routes, encodeSpoolRecordId(id))
			if drained != nil && err == nil && len(refs) != 0 {
				drained(draft, refs[0])
			}
		}
		if err != nil && (draft.captureUncertain || !recordDraftNeverSeals(err)) {
			// locked again, or a write that failed: the drain stops here and takes this record again later
			return err
		}
		if err != nil {
			// a draft that can never seal: say so, and go on past it
			self.log.Warningf("[record]a spooled draft of kind %d did not seal: %s", draft.Kind, err)
			self.countGap(draft.RunId, RecordCoverageGapSpoolDrop)
		}
		// an append of its entries kept the mark with them
		if kept := self.keptMark(); kept == nil || *kept != id {
			if err := self.writeMark(id); err != nil {
				return err
			}
		}
		mark = &id
		return nil
	})
	if err != nil {
		self.noteHold(ctx, RecordHoldSeal, Id{}, err)
		retryMillis := self.clock.Now().Add(self.settings.PushCoalesce).UnixMilli()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.drainRetryMillis = retryMillis
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.spoolBacklog = self.spoolGeneration != generation
		self.drainRetryMillis = 0
	}()
	self.clearHold(RecordHoldSeal, Id{})
	self.signal()
	return nil
}

// A spool record id as a capture id: its segment id, then its index, big-endian.
func encodeSpoolRecordId(id SpoolRecordId) []byte {
	encoded := make([]byte, 0, len(id.SegmentId)+8)
	encoded = append(encoded, id.SegmentId[:]...)
	for shift := 56; 0 <= shift; shift -= 8 {
		encoded = append(encoded, byte(id.Index>>shift))
	}
	return encoded
}

// The spool record id a capture id holds, false for bytes encodeSpoolRecordId did not make.
func decodeSpoolRecordId(encoded []byte) (SpoolRecordId, bool) {
	if len(encoded) != len(Id{})+8 {
		return SpoolRecordId{}, false
	}
	id := SpoolRecordId{SegmentId: Id(encoded[:len(Id{})])}
	for _, b := range encoded[len(Id{}):] {
		id.Index = id.Index<<8 | uint64(b)
	}
	return id, true
}

// The mark file's document.
type recordSpoolMarkDocument struct {
	Version   int    `json:"version"`
	SegmentId Id     `json:"segment_id"`
	Index     uint64 `json:"index"`
}

// The mark file holding id.
func encodeRecordSpoolMark(id SpoolRecordId) ([]byte, error) {
	return json.Marshal(&recordSpoolMarkDocument{Version: recordSpoolMarkVersion, SegmentId: id.SegmentId, Index: id.Index})
}

// Writes the mark durably, and keeps it.
func (self *recordWriter) writeMark(id SpoolRecordId) error {
	content, err := encodeRecordSpoolMark(id)
	if err != nil {
		return err
	}
	if err := self.chain.writeFile(recordSpoolMarkName, content); err != nil {
		return fmt.Errorf("record: spool mark: %w", err)
	}
	self.keepMark(id)
	return nil
}

// Keeps a mark that is durable.
func (self *recordWriter) keepMark(id SpoolRecordId) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.captureMark = &id
}

// The newest durable mark, nil before any.
func (self *recordWriter) keptMark() *SpoolRecordId {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.captureMark
}

// Reads the writer's state once: each log's journaled entries and planned push, and the spool mark, the higher of the
// mark file's and the newest capture id a journal record keeps. ErrSidecarStoreLocked while locked, read again later.
func (self *recordWriter) load() error {
	self.loadLock.Lock()
	defer self.loadLock.Unlock()
	if err := func() error {
		self.sealLock.Lock()
		defer self.sealLock.Unlock()
		return self.finishCaptureWithLock()
	}(); err != nil {
		return err
	}
	if func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.loaded
	}() {
		return nil
	}
	if len(self.recovering) != 0 {
		return self.finishRecovery()
	}
	var mark *SpoolRecordId
	content, err := self.chain.readFile(recordSpoolMarkName)
	if err != nil {
		return err
	}
	if content != nil {
		document := &recordSpoolMarkDocument{}
		if err := recordChainDecode(content, document); err != nil || document.Version != recordSpoolMarkVersion {
			return fmt.Errorf("%w: the spool mark", ErrRecordChainCorrupt)
		}
		mark = &SpoolRecordId{SegmentId: document.SegmentId, Index: document.Index}
	}
	plans, err := self.readPlans()
	if err != nil {
		return err
	}
	// an ingested entry's file no plan names is a kill's leftover (record_slot.go)
	named := map[string]bool{}
	for _, plan := range plans {
		for _, planEntry := range plan.Entries {
			if planEntry.Ingested != nil && planEntry.Ingested.EntryFile != "" {
				named[planEntry.Ingested.EntryFile] = true
			}
		}
	}
	if err := self.removeIngestedEntries(recordIngestedDirectory+"/", named); err != nil {
		self.log.Warningf("[record]kept a leftover ingested entry's file: %s", err)
	}
	// so is a held body's file whose document is gone (record_batch.go)
	if err := self.removeUnheldBodyFiles(); err != nil {
		self.log.Warningf("[record]kept a leftover held body's file: %s", err)
	}
	logIds, err := self.chain.PendingLogIds()
	if err != nil {
		return err
	}
	// a log may hold bodies with no entry left to push
	heldLogIds, err := self.chain.logIdsUnder(recordHeldBodyDirectory)
	if err != nil {
		return err
	}
	// a push of bodies alone names no journaled entry: that it committed shows by a document it no longer has
	bodiesTaken := map[Id]bool{}
	for _, plan := range plans {
		if 0 < len(plan.Entries) {
			continue
		}
		if bodiesTaken[plan.LogId], err = self.bodiesTaken(plan); err != nil {
			return err
		}
	}
	pendingLogEntries := map[Id][]*RecordSealedEntry{}
	for _, logId := range logIds {
		pending, err := self.chain.Pending(logId)
		if err != nil {
			return err
		}
		// a read receipt goes out through its own path, which awaits evs before its read (record_receipt.go); the audit
		// reader's second read, in the team record, is this writer's to carry
		entries := []*RecordSealedEntry{}
		for _, entry := range pending {
			if recordJournaledReceipt(entry) {
				entry.Clear()
				continue
			}
			entries = append(entries, entry)
		}
		if len(entries) == 0 {
			continue
		}
		pendingLogEntries[logId] = entries
		for _, entry := range entries {
			if id, ok := decodeSpoolRecordId(entry.CaptureId); ok && (mark == nil || mark.Compare(id) < 0) {
				mark = &id
			}
		}
	}

	// Only the queue's durable answer can distinguish a partial acknowledgement from a missing journal
	// file on restore. Check before adopting or discarding anything in memory.
	for _, plan := range plans {
		if plan.Order == nil {
			continue
		}
		missing := map[uint64]bool{}
		for _, seq := range plan.ownSeqs() {
			missing[seq] = true
		}
		for _, entry := range pendingLogEntries[plan.LogId] {
			delete(missing, entry.Seq)
		}
		if len(missing) != 0 || bodiesTaken[plan.LogId] {
			binding, ok := self.boundStreams().(recordQueueBinding)
			if !ok {
				return ErrRecordStreamsUnavailable
			}
			if err := binding.confirmRecordAnswer(self, plan); err != nil {
				return err
			}
		}
	}
	committedPlans := []*recordPushPlan{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for logId, entries := range pendingLogEntries {
			queue := self.queueWithLock(logId)
			for _, entry := range entries {
				queue.waitingSeqEntries[entry.Seq] = entry
				header, err := entry.Header()
				if err != nil {
					continue
				}
				queue.markKindWithLock(header.Kind(), entry.Seq)
				// the journal keeps the entry's bytes; its kind says its body goes apart, and rides
				entry.BodyApart = header.Kind().BodyApart()
				if entry.BodyApart {
					queue.ridingSeqs[entry.Seq] = true
				}
			}
			if 0 < len(entries) && queue.firstWaitingMillis == 0 {
				queue.firstWaitingMillis = self.clock.Now().UnixMilli()
			}
			if 0 < len(queue.ridingSeqs) && queue.firstRidingMillis == 0 {
				queue.firstRidingMillis = self.clock.Now().UnixMilli()
			}
		}
		for _, logId := range heldLogIds {
			self.queueWithLock(logId).bodiesHeld = true
		}
		for _, plan := range plans {
			queue := self.queueWithLock(plan.LogId)
			if bodiesTaken[plan.LogId] || !queue.adoptPlanWithLock(plan) {
				// a plan naming a seq no longer journaled, or a held body no longer held, committed before the kill
				committedPlans = append(committedPlans, plan)
			}
		}
		self.captureMark = mark
	}()
	self.recovering = committedPlans
	return self.finishRecovery()
}

// Under loadLock. A missing entry proves the holder committed, but the writer may still have files to remove.
// Keep an unfinished cleanup ahead of all sends and of any queue retirement, even on a same-process retry.
func (self *recordWriter) finishRecovery() error {
	for len(self.recovering) != 0 {
		if err := self.finishCommittedPlan(self.recovering[0]); err != nil {
			return err
		}
		self.recovering = self.recovering[1:]
	}
	self.recovering = nil
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loaded = true
	return nil
}
