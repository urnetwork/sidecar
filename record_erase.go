//go:build !ios_extension

// RecordEraser (proposed; RECORD-M3-06, RECORD-M10-01; §16.8's Erasure, §11.12's closure, cut and reconcile rows,
// RECORD.md section 8, DESIGN-DETAILS 15.2.10 and 15.7's note; R-MCP-8, R-MCP-13, R-EVS-11, D-EVS-26, D-MCP-24, FI-19,
// FS-47, FS-80, FS-111): a log admin's erasure of entries of one log by key destruction, on every leg the record
// writes from, and in a format-2 log the search index's part of it.
//
//	who       only admin on the log erases (§11.12): a repo admin of a team log, and in a vault a consented device of
//	          its owner. A device that is neither the log's maker nor named by its access log files its own
//	          RepoAdmin{add} with the first erasure its person confirms there: in a vault its owner's, and in the Team
//	          record an Owner's or Admin's, which administers it by its role (§8.8); a person's
//	          erasure, reason 1 or 3, runs only once its command was confirmed on /dev/tty or in an app's UI and never
//	          from a caller with a harness process among its ancestors (§5.8), so no MCP tool and no prompt-injected
//	          shell reaches it; a class 7 entry, which lasts as long as the log, is refused
//	journal   one file a erasure, written before the first push and after each step, so a restart goes on from evs's
//	          state: Resume sends a journaled ERASE again under its push id, which evs answers as it answered it, and
//	          takes up the step the journal names. An erasure that waits, or that a failure stopped, is tried again by
//	          the record's loop from its journal's next try (hookErasures), and one that a kill cut off at the loop's
//	          next pass. One that is asked for again before anything of it has gone, as while the log's index side is
//	          away, is the new one's to make: its own journal goes. An expiry of which nothing has gone is left
//	          to its next pass, not taken up from its journal, since what is kept, and for how long, may have changed;
//	          only one whose entries this process shows as expired already goes on, as no pass of it would name them
//	refused   what refuses an erasure, a CUT of too many documents or a journaled one in a log whose index takes part,
//	          is asked before anything else, while its entries still read live, and is not asked again once it passed.
//	          So a refused erasure leaves nothing behind: its journal goes, and this device's reader shows the entries
//	          as before. Were they marked first, each of them would read as erased with its keys standing, which holds
//	          every redaction of the log open (record_redacted.go's erasedStanding). A redaction's erasure alone marks
//	          its entries first, since their replacements stand for them already, and scrub_rewrite.go says which of
//	          them have no room
//	copies    step 1: the log is read to its head, every stream and deposit ref (RECORD.md section 8's every copy): the
//	          named entries are marked erased in this device's reader before anything goes, so an ingest pass refuses
//	          them (section 5.4's erased step); a log this device ingests is ingested first, so a deposit holding a named
//	          entry is consumed and its slot deleted with no other entry lost; a deposit still standing after that, as
//	          at the storage limit, has its slot named in the ERASE and is consumed, its batch's other entries then a gap
//	erase     step 2: the ERASEs name every copy's (key_slot_id, key_index) and those deposit slots, at most
//	          EraseKeyCount a push, the first holding the entries' own keys, so at the storage limit the bodies go at
//	          once, and none that an ERASE took before, as a redaction's of an entry the person then erases, which would
//	          leave that erasure no key to say complete with (evs_erase_completion.go); each carries the erasure id,
//	          whether it completes the erasure, and as its sealed note the erasure's ErasureBody, so a reader that holds
//	          only the ERASE knows which entries it took; NOTHING_TO_ERASE is done.
//	          evs takes them under a preservation hold too (owner decision 133)
//	reread    step 3: the log's streams are read to their heads again and a copy found now is erased as step 2's
//	          were, so every copy's ERASE is on the erasure ref before the CUT (15.2.10's fence)
//	cut       step 4, in a format-2 log whose index takes part (SetEraseIndex binds RecordEraseIndex): IndexEraser.Cut
//	          on the log's ur/index lists each copy RECORD.md 7.1 makes a document, at its path's entry version, and
//	          the card of each stream holding a copy of a run card's source entry, through the epoch the CUT names
//	          (QD-779, QD-781). No ERASE of steps 2 and 3 then says complete: an erasure is complete only after its
//	          CUT. A full erasure set makes the erasure wait RetryInterval, its bodies gone already. One of more than
//	          CutDocumentCount documents takes a CUT for each so many, one ended before the next (evs_index_parts.go),
//	          and one of more than CutPartCount such CUTs is refused before anything is erased. An erasure none of
//	          whose entries is a document or a card's source lists nothing, takes none of steps 4 to 6, and its last
//	          ERASE says complete, as in format 1
//	journaled an erasure whose caller journals steps of its own that follow under the same erasure id and end it
//	          (RecordEraseArgs.Journaled), as the directory's format-2 half does after its announce entries' ERASEs:
//	          no ERASE of this eraser says complete, since its caller's CUT is still to come (DESIGN-DETAILS 15.2.10's
//	          step 2; QD-1158). It is refused in a log whose index takes part, where another device taking the
//	          erasure up (ResumeOthers) would end it as its own
//	again     step 5: each listed card is folded again at its stream's head, which this device's reader holds, without
//	          the erased entries, and entered full in this device's own index head (IndexEraser.Reenter): an erased
//	          entry leaves its run card there, the card above every version the CUT lists. A quota refusal holds back
//	          no file and is tried again from ReentryRetryInterval
//	rewrite   step 6: IndexEraser.Rewrite's CLOSURE and ERASE pairs over every index file holding a listed version,
//	          its last ERASE saying complete with the ErasureBody as its note; a wait on an allowance or the limit, or
//	          a list it could not prove whole, keeps the erasure journaled and tried again. A rewrite that finds no
//	          file to rewrite leaves no ERASE with a key to say complete, so a completion ERASE does (QD-1132;
//	          evs_erase_completion.go): it names a key an ERASE of the erasure named first and no ERASE named since,
//	          and readers read it as destroying nothing new. It goes with the record's ERASEs, journaled under its push
//	          id, so the index's eraser is not asked for one (IndexRewriteArgs.Completion), flagged COMPLETION (QD-1137):
//	          evs refuses one whose key a completion named last, NOTHING_TO_ERASE, and the erasure then counts not
//	          completed, its set entry staying
//	entry     step 7: the erasure entry, RECORD.md's ErasureBody, in this device's own stream of the log, which the
//	          writer retries while §11.13's limit refuses it; until it lands the committed ERASE is the record. Headers
//	          and chains still verify: only keys go, and the entry files stay
//	after     this device's reader drops every decrypted copy of a named entry's body and refuses its keys at once;
//	          another reader does at its next sync, the ERASE's hint (record_reader.go)
//	late      a log admin's daemon that reads, at a later sync, a live copy of an entry an erasure names ERASEs that
//	          copy's key row under the same erasure id, its note the erasure's own, then takes steps 4 to 6 for that
//	          copy, the CUT adding its documents to the erasure's set entry (EraseLateCopies); no second erasure entry
//	          is written, the first naming the entry. So too where the erasure found no copy and made no ERASE, by its
//	          erasure entry, which every reader counts the entry erased by: its body is then the note. Where the
//	          erasure was not complete before, its device may never list the rest, and this copy's part would end it
//	          all the same, so that CUT lists every document of the entries the note names. Its rewrite lists before
//	          it trusts a complete it reads (IndexRewriteArgs.Relisted), so another device's ERASE that ended the
//	          erasure after this copy's reopened it leaves no file holding the copy's documents unrewritten
//	counts    the late pass, ResumeOthers and complete go by the ERASEs that count alone: one that nobody here can vouch
//	          for, a removed device's at an old pin, hides what it names and destroys nothing more (record_hidden.go)
//	complete  in a format-2 log an erasure is complete while its newest ERASE says so (recordEraseNewestStore and the
//	          binding's complete), so a late copy's ERASE opens it again until that copy's rewrite ends it, and no CUT
//	          drops its set entry meanwhile
//	reach     an erasure names entries of one log: a copy or twin in another log is not reached, and the result names
//	          the log it reached
//
// Off the ios_extension legs, which link the record's other files but none of its erasures. Not here: expiry's own
// erasures (RECORD-M6-03, which calls this eraser and so takes the same steps), the directory's announcement
// documents and cards (RECORD-M10-05, whose log's index this eraser leaves alone, and which journals and ends the
// erasures it hands this eraser where its format-2 half follows), and the search and ur://record
// caches' own deletes, which are their components'. Safe for concurrent use: one erasure at a time.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Why an erasure ran (ErasureBody.reason).
type RecordErasureReason uint32

const (
	RecordErasureReasonUnspecified RecordErasureReason = 0
	// A person's act at a device.
	RecordErasureReasonPerson RecordErasureReason = 1
	// Expiry under a retention policy a person signed.
	RecordErasureReasonRetention RecordErasureReason = 2
	// A moderator's act.
	RecordErasureReasonModeration RecordErasureReason = 3
	// A repo owner's revocation, through a DirectoryErasureRequest.
	RecordErasureReasonRevocation RecordErasureReason = 4
	// A redaction's: the bodies its replacements stand for (scrub_rewrite.go).
	RecordErasureReasonRedaction RecordErasureReason = 5
)

// The eraser's journal's format values.
const (
	recordEraseJournalDirectory = "erase/"
	recordEraseJournalVersion   = 1
	// Nothing sent, or step 2's ERASEs drawn.
	recordEraseStepPlanned = "planned"
	// Step 2's ERASEs and CONSUMEs committed.
	recordEraseStepErased = "erased"
	// Step 3's ERASEs committed, and the CUT's documents journaled.
	recordEraseStepReread = "reread"
	// The CUT committed, or none was owed: steps 5 to 7 follow.
	recordEraseStepCut = "cut"
)

var (
	// The erasure cannot run as asked: no entry, too many, a reason or log it does not take. Nothing was erased.
	ErrRecordEraseInvalid = errors.New("record erase invalid")
	// This sidecar is not an admin of the log, or in a vault not a consented device of its owner (§11.12).
	ErrRecordEraseNotAdmin = errors.New("record erase: only an admin of the log erases")
	// A person's erasure that was not confirmed on /dev/tty or in an app's UI, or that a harness process's descendant
	// asked for (§5.8): nothing was erased.
	ErrRecordEraseUnconfirmed = errors.New("record erase: not confirmed by a person")
	// A named entry is of class 7, which lasts as long as the log (RECORD.md section 8): nothing was erased.
	ErrRecordEraseLogClass = errors.New("record erase: a log-class entry lasts as long as the log")
	// An erasure of more search documents than CutPartCount CUTs of CutDocumentCount list. Nothing was erased.
	ErrRecordEraseTooLarge = errors.New("record erase: more search documents than one erasure takes")
	// A format-2 log's erasure whose index side did not open, or a copy whose stream states no ref: the erasure
	// stays journaled and its CUT, re-entry and rewrite wait for it.
	ErrRecordEraseIndexUnavailable = errors.New("record erase: the log's search index is unavailable")
)

// What the eraser runs by.
type RecordEraserSettings struct {
	// The entries one erasure names, within ErasureBody.entry_ids' 1,024 (record.proto): each of its ERASEs carries
	// the erasure's ErasureBody as its note, and an ERASE's note rides its push's sealed metadata (QD-682), the push
	// one part, so 512 keeps a note near 10 KiB. A larger erasure is several.
	EntryCount int
	// The keys one ERASE names, so its push stays within one part beside its note.
	EraseKeyCount int
	// The most documents the erasure set of its log's ur/index holds of one erasure at once, run cards among them: 256,
	// about 6 KiB of the set's 16,208 B, so pending erasures share the set, a reading, as mail's CutDocumentMaxCount. An
	// erasure of more goes out in parts, a CUT each (evs_index_parts.go). Positive.
	CutDocumentCount int
	// The most CUTs one erasure takes: 64, a reading, so 16,384 documents, one a turn of its runs. An erasure of more is
	// refused before anything is erased (ErrRecordEraseTooLarge). Positive.
	CutPartCount int
	// Between tries of an erasure that waits on a full erasure set, or that a failure stopped: 10 min, a reading, as the
	// index's re-entry retry (IndexEraseSettings.ReentryRetryInterval). Positive.
	RetryInterval time.Duration
}

// 512 entries an erasure and 512 keys an ERASE, 256 documents a CUT and 64 CUTs an erasure, and 10 min between tries.
func DefaultRecordEraserSettings() *RecordEraserSettings {
	return &RecordEraserSettings{
		EntryCount:       512,
		EraseKeyCount:    512,
		CutDocumentCount: 256,
		CutPartCount:     64,
		RetryInterval:    10 * time.Minute,
	}
}

// One erasure asked of the eraser.
type RecordEraseArgs struct {
	LogId    Id
	EntryIds []Id
	Reason   RecordErasureReason
	// Reason 4's DirectoryErasureRequest id, which the erasure's id is (plan-RECORD-small-readings #12).
	RequestId []byte
	// Reason 5's erasure id, which the replacements of its entries name already; nil draws one, for entries nothing
	// replaces.
	ErasureId *Id
	// Reason 5's source: approver for a person's own decision, observed for a rule's.
	Source RecordSource
	// A person confirmed the command on /dev/tty or in an app's UI (§5.8).
	Confirmed bool
	// The caller has a harness process among its ancestors: a person's erasure is then refused.
	HarnessAncestor bool
	// Files the admin row of a vault owner's device that is no admin of the vault yet, as part of the person's
	// confirmed act (joinAdmins). Nil takes the EVS client's own poster, which a daemon's client holds none of.
	Statements EvsFileStatementFunction
	// The caller journals steps of its own that follow under the erasure's id and end it, as the directory's format-2
	// half does, whose CUT comes after these ERASEs (directory_erasure.go; DESIGN-DETAILS 15.2.10's step 2; QD-1158):
	// no ERASE of this eraser says complete, so no reader, §5.4's erasure event and EvsRepo.Erasures among them, reads
	// the erasure done before the caller's CUT. Only in a log whose index this eraser leaves alone, the directory's:
	// in one whose index takes part it is refused before anything is erased. False ends it here, as the file
	// header's rows have it.
	Journaled bool
}

// What an erasure did.
type RecordEraseResult struct {
	ErasureId Id
	// The one log it reached: copies and twins in other logs are not.
	LogId Id
	// Named entries this device found in the log, every copy's key now gone.
	Erased []Id
	// Named entries no stream or deposit of the log held.
	Missing []Id
	// The keys its ERASEs named.
	Keys []*RecordSlotKey
	// The erasure entry, in the writer's journal; nil when the erasure resumed it, when it was written at an earlier
	// call, or for a late copy, which writes none.
	Entry *RecordEntryRef
	// Format 2's steps 4 to 6 at this call; nil where the log's index takes no part.
	Index *RecordEraseIndexResult
}

// What format 2's steps 4 to 6 came to at one call (DESIGN-DETAILS 15.2.10).
type RecordEraseIndexResult struct {
	// The documents the CUT lists, and of them the run cards, listed through its epoch.
	DocumentCount int
	CardCount     int
	// The CUT committed: from it no index push built before it commits, and every reader masks what it lists.
	Fenced bool
	// Cards folded again and entered in this device's own index head, and those that entered nothing: an empty fold,
	// one blocked or past the version's bits, or one standing above the list already.
	EnteredCount int
	SkippedCount int
	// The rewrite's state as it stopped: rewriting, waiting or done, with what is left.
	Erasure *SidecarErasure
	// An ERASE of the rewrite said complete.
	Completed bool
	// The rewrite could not prove its list whole: nothing said complete, and the erasure stays journaled.
	Unproven bool
	// The erasure waits, on a full erasure set, an allowance, the limit or a quota, and goes on from NextTry.
	Waiting bool
	NextTry time.Time
}

// What a record erasure asks of its log's search index in a format-2 repo (§16.8's Erasure; DESIGN-DETAILS 15.2.10):
// the index's eraser on the log's ur/index, the log's kind, and the doc_keys its documents are drawn under. Every push
// it makes takes admin. recordEraseIndex is one, over EvsRepo (NewRecordEvsEraseIndex) or the index's fake in tests.
type RecordEraseIndex interface {
	// The log's kind as its repo states it: vault, team record or record, whose documents are the record class's.
	LogKind() protocol.RepoKind
	// The doc_key of the document registered under name in the stream whose ref is refId, chunk 0 (§11.14's key row).
	DocKey(refId Id, name []byte) ([indexIdByteCount]byte, error)
	// IndexEraser.Cut; called again with nothing new it pushes nothing, and for an erasure the set has dropped it
	// adds the entry again.
	Cut(ctx context.Context, args *IndexCutArgs) (*IndexCutResult, error)
	// IndexEraser.CutParts: the CUTs of an erasure of more documents than the set holds of one at once.
	CutParts(ctx context.Context, args *IndexCutPartsArgs) (*IndexCutPartsResult, error)
	// IndexEraser.DocumentsNamed.
	DocumentsNamed(ctx context.Context, refId Id, prefix []byte, fenced bool) ([][indexIdByteCount]byte, error)
	// IndexEraser.Reenter.
	Reenter(ctx context.Context, args *IndexReenterArgs) (*IndexReenterResult, error)
	// IndexEraser.Rewrite, from evs's state.
	Rewrite(ctx context.Context, args *IndexRewriteArgs) (*IndexRewriteResult, error)
	// IndexEraser.Resume: for another device's erasure, the CUT where it is missing, then the rewrite, each only once
	// it is this device's by §11.12's reconcile row.
	Resume(ctx context.Context, args *IndexResumeArgs) (*IndexResumeResult, error)
}

// Opens a log's format-2 index side for its erasures: nil and no error where the log has none, in format 1 or for a
// log whose documents are not the record class's, the directory's among them.
type RecordEraseIndexOpen func(ctx context.Context, logId Id) (RecordEraseIndex, error)

// One erasure in the journal.
type recordEraseJournal struct {
	Version   int    `json:"version"`
	ErasureId Id     `json:"erasure_id"`
	LogId     Id     `json:"log_id"`
	EntryIds  []Id   `json:"entry_ids"`
	Reason    uint32 `json:"reason"`
	RequestId []byte `json:"request_id,omitempty"`
	// a redaction's erasure entry's source, 0 for another reason
	Source uint32 `json:"source,omitempty"`
	Step   string `json:"step"`
	// Nothing refuses it any more (the file header's refused row): its entries may be marked erased.
	Judged bool `json:"judged,omitempty"`
	// This device's reader read the log for it just now; a journal that is taken up again reads it first.
	read bool
	// the ERASEs, each drawn and journaled before it first goes
	Erases []*recordEraseJournalPush `json:"erases,omitempty"`
	// the deposits consumed after their slots were named
	Consumes []*recordEraseJournalConsume `json:"consumes,omitempty"`
	Erased   []Id                         `json:"erased,omitempty"`
	Missing  []Id                         `json:"missing,omitempty"`
	// The caller's own steps end the erasure (RecordEraseArgs.Journaled): no ERASE here says complete.
	Journaled bool `json:"journaled,omitempty"`
	// Format 2's: the log's index takes part, so no ERASE before the rewrite's says complete; the documents the CUT
	// lists and the cards the re-entry folds, journaled before the CUT.
	Listing   bool                          `json:"listing,omitempty"`
	Documents []*recordEraseJournalDocument `json:"documents,omitempty"`
	Cards     []*recordEraseJournalCard     `json:"cards,omitempty"`
	// The turns of the entries' runs in a vault as the entries' bodies told them before they went. Where they did not, the
	// index's rows are read for them (findTurns).
	Turns []*recordEraseJournalCard `json:"turns,omitempty"`
	// Every turn is among the documents: the bodies told them, or every file of the index read after the CUT.
	TurnsNamed bool `json:"turns_named,omitempty"`
	// Step 3's read was taken and its ERASEs drawn, from Erases[RereadFrom:].
	Reread     bool `json:"reread,omitempty"`
	RereadFrom int  `json:"reread_from,omitempty"`
	// An ERASE of steps 2 and 3 (or a late copy's) committed: one whose every ERASE found its keys gone already, as
	// when another admin's pass took them first, committed nothing and never began (§11.12's reconcile row), so it
	// lists nothing, the erasure that took the keys listing their documents.
	Began bool `json:"began,omitempty"`
	// The completion ERASE's push id, drawn and journaled before it first goes (QD-1132).
	CompletionPushId Id `json:"completion_push_id,omitempty"`
	// The erasure entry was appended (step 7).
	Entered bool `json:"entered,omitempty"`
	// A late copy's erasure: its ERASEs' note is Note, the erasure's own as its first ERASE carried it, and no erasure
	// entry follows.
	Late bool   `json:"late,omitempty"`
	Note []byte `json:"note,omitempty"`
	// When the record's loop goes on with an erasure that waits or that a failure stopped, in Unix ms; 0 for none.
	NextTryMillis int64 `json:"next_try_ms,omitempty"`
	// When that was set, 0 in an older build's journal: later than now, the clock was set back since.
	DeferredMillis int64 `json:"deferred_ms,omitempty"`
}

// The keys the documents name.
func (self *recordEraseJournal) listed() map[string]bool {
	keys := map[string]bool{}
	for _, document := range self.Documents {
		keys[string(document.Key)] = true
	}
	return keys
}

// Whether a turn found after the erasure's CUT is still to go through its own.
func (self *recordEraseJournal) owes() bool {
	return slices.ContainsFunc(self.Documents, func(document *recordEraseJournalDocument) bool { return document.Owed })
}

// Adds turns, every version of each, to the documents and cards that do not name them.
func (self *recordEraseJournal) list(turns []*recordEraseJournalCard) {
	listed := self.listed()
	for _, turn := range turns {
		if !listed[string(turn.Key)] {
			listed[string(turn.Key)] = true
			self.Documents = append(self.Documents, &recordEraseJournalDocument{Key: bytes.Clone(turn.Key), ThroughEpoch: true})
			self.Cards = append(self.Cards, turn)
		}
	}
}

// Whether the record's loop goes on with the erasure at nowMillis. One that names no next try was cut off by a kill, and
// Resume did not come to it where an earlier one failed. A wait that a clock ahead of this one set is over: it would last
// as long as that clock was ahead.
func (self *recordEraseJournal) due(nowMillis int64) bool {
	return self.NextTryMillis == 0 || self.NextTryMillis <= nowMillis || nowMillis < self.DeferredMillis
}

// Whether nothing of the erasure has gone and nothing of it is drawn yet.
func (self *recordEraseJournal) undrawn() bool {
	return self.Step == recordEraseStepPlanned && len(self.Erases) == 0
}

// Whether the erasure asks what may refuse it before its entries are marked erased: every one but a redaction's (the file
// header's refused row).
func (self *recordEraseJournal) judges() bool {
	return RecordErasureReason(self.Reason) != RecordErasureReasonRedaction
}

// One ERASE of an erasure.
type recordEraseJournalPush struct {
	PushId   Id               `json:"push_id"`
	Keys     []*RecordSlotKey `json:"keys"`
	Complete bool             `json:"complete"`
	// A completion ERASE (QD-1137), whose statement a retry under its push id builds alike.
	Completion bool `json:"completion,omitempty"`
}

// One CONSUME of a deposit whose slot an ERASE named.
type recordEraseJournalConsume struct {
	PushId      Id   `json:"push_id"`
	DepositorId Id   `json:"depositor_id"`
	DepositIds  []Id `json:"deposit_ids"`
}

// One document a CUT lists.
type recordEraseJournalDocument struct {
	Key []byte `json:"key"`
	// The path's entry version; unread for ThroughEpoch.
	Version uint64 `json:"version,omitempty"`
	// A run card, listed through the epoch the CUT names.
	ThroughEpoch bool `json:"through_epoch,omitempty"`
	// A turn the index held after the erasure's CUT, whose own CUT is still to go through (cutFound).
	Owed bool `json:"owed,omitempty"`
}

// One run card the re-entry folds again: its stream and run.
type recordEraseJournalCard struct {
	Turn            bool   `json:"turn,omitempty"`
	Key             []byte `json:"key"`
	StreamSidecarId Id     `json:"stream_sidecar_id"`
	RefId           Id     `json:"ref_id"`
	RunId           Id     `json:"run_id"`
}

// The erasures' state beside the eraser, which SidecarRecord holds: the format-2 index side SetEraseIndex binds, the
// logs a sync read since the record's loop last looked at them, when it last looked for others' erasures in each, and
// the erasures this process took up to their end, which a look passes over though no ERASE says complete (a rewrite with
// no file to rewrite has no key left to say so), each with the newest ERASE of it there was: a later one opens it again.
type recordErasing struct {
	stateLock        sync.Mutex
	open             RecordEraseIndexOpen
	cardStream       func(*indexRecordReaderStream) recordReenterStream
	privateReads     *recordPrivateEraseReads
	hooked           bool
	lateLogIds       map[Id]bool
	othersLogIdLooks map[Id]time.Time
	settledVersions  map[Id]uint64
	// The bound EVS client's statement poster, nil for a client without one.
	statements func() EvsFileStatementFunction
	// What the record's erasers run by; nil takes DefaultRecordEraserSettings.
	settings *RecordEraserSettings
}

// Whether this process took erasureId, whose newest ERASE is at version, to its end.
func (self *recordErasing) settled(erasureId Id, version uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	settled, ok := self.settledVersions[erasureId]
	return ok && version <= settled
}

// Notes that erasureId ran to its end here, version its newest ERASE as it was taken up.
func (self *recordErasing) settle(erasureId Id, version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.settledVersions[erasureId] = version
}

// The record's erasures' state, made at its first use.
func (self *SidecarRecord) erasingState() *recordErasing {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	erasing, _ := self.erasing.(*recordErasing)
	if erasing == nil {
		erasing = &recordErasing{lateLogIds: map[Id]bool{}, othersLogIdLooks: map[Id]time.Time{}, settledVersions: map[Id]uint64{}}
		self.erasing = erasing
	}
	return erasing
}

// Binds the format-2 index side of the record's erasures (DESIGN-DETAILS 15.2.10): NewRecordEvsEraseIndex over the
// network's evs client. Nil unbinds it, and every erasure is then format 1's, with no CUT.
func (self *SidecarRecord) SetEraseIndex(open RecordEraseIndexOpen) {
	erasing := self.erasingState()
	erasing.stateLock.Lock()
	defer erasing.stateLock.Unlock()
	erasing.open = open
}

// Binds the statement poster of the record's EVS client, which a person's erasure files this device's admin row with.
func (self *SidecarRecord) setEraseStatements(statements func() EvsFileStatementFunction) {
	erasing := self.erasingState()
	erasing.stateLock.Lock()
	defer erasing.stateLock.Unlock()
	erasing.statements = statements
}

// From here each sync of a log marks it for a look, and each pass of the record's loop erases the late copies it finds
// there, takes up others' erasures there at most once a RetryInterval, and goes on with every journaled erasure whose
// next try has come. Once a record; NewRecordComponent calls it.
func (self *SidecarRecord) hookErasures() {
	self.installErasureHooks(func(erasing *recordErasing) {
		self.reader.addSyncHook(func(ctx context.Context, logId Id) {
			erasing.markSynced(logId)
		})
	})
}

// Marks logId for erasing's late pass.
func (self *recordErasing) markSynced(logId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lateLogIds[logId] = true
}

// The reader's publication path determines where to register the
// marker. Both kinds of record retain the same single loop hook.
func (self *SidecarRecord) installErasureHooks(register func(*recordErasing)) {
	erasing := self.erasingState()
	hooked := func() bool {
		erasing.stateLock.Lock()
		defer erasing.stateLock.Unlock()
		hooked := erasing.hooked
		erasing.hooked = true
		return hooked
	}()
	if hooked {
		return
	}
	register(erasing)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tendHooks = append(self.tendHooks, func(ctx context.Context) {
		self.Eraser().tend(ctx)
	})
}

// The eraser of a record. Its erasures run one at a time, under the record's own lock, whichever eraser of the record
// runs them.
type RecordEraser struct {
	record   *SidecarRecord
	store    SidecarStore
	settings *RecordEraserSettings
}

// The record's eraser.
func (self *SidecarRecord) Eraser() *RecordEraser {
	settings := self.erasingState().settings
	if settings == nil {
		settings = DefaultRecordEraserSettings()
	}
	return &RecordEraser{record: self, store: self.writer.store, settings: settings}
}

// The journal's file of erasureId.
func recordEraseJournalName(erasureId Id) string {
	return recordEraseJournalDirectory + hex.EncodeToString(erasureId[:])
}

// Writes journal durably.
func (self *RecordEraser) writeJournal(journal *recordEraseJournal) error {
	journal.Version = recordEraseJournalVersion
	content, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(recordEraseJournalName(journal.ErasureId))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// Every journaled erasure, in id order.
func (self *RecordEraser) readJournals() ([]*recordEraseJournal, error) {
	entries, err := self.store.List(recordEraseJournalDirectory)
	if err != nil {
		return nil, err
	}
	journals := []*recordEraseJournal{}
	for _, entry := range entries {
		reader, err := self.store.Open(entry.Name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		content, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			return nil, err
		}
		journal := &recordEraseJournal{}
		if err := json.Unmarshal(content, journal); err != nil || journal.Version != recordEraseJournalVersion || recordEraseJournalName(journal.ErasureId) != entry.Name {
			return nil, fmt.Errorf("%w: erasure journal %s", ErrRecordChainCorrupt, entry.Name)
		}
		journals = append(journals, journal)
	}
	return journals, nil
}

// The ErasureBody an erasure's entry and its ERASEs' notes carry.
func (self *recordEraseJournal) body() *protocol.ErasureBody {
	body := &protocol.ErasureBody{ErasureId: self.ErasureId.Bytes(), Reason: self.Reason, RequestId: self.RequestId}
	for _, entryId := range self.EntryIds {
		body.EntryIds = append(body.EntryIds, entryId.Bytes())
	}
	return body
}

// The sealed note every ERASE of the erasure carries: its ErasureBody, or for a late copy the note its first ERASE
// carried.
func (self *recordEraseJournal) note() ([]byte, error) {
	if self.Late {
		return self.Note, nil
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(self.body())
}

// Whether the erasure's last ERASE of steps 2 and 3 says it complete: only where no CUT follows, neither this
// eraser's (Listing) nor its caller's (Journaled).
func (self *recordEraseJournal) endsAtErase() bool {
	return !self.Listing && !self.Journaled
}

// Every key the journal's ERASEs name, in order.
func (self *recordEraseJournal) keys() []*RecordSlotKey {
	keys := []*RecordSlotKey{}
	for _, push := range self.Erases {
		keys = append(keys, push.Keys...)
	}
	return keys
}

// The CUT's documents as the index's eraser takes them.
func (self *recordEraseJournal) cutDocuments() ([]*IndexCutDocument, error) {
	documents := make([]*IndexCutDocument, 0, len(self.Documents))
	for _, document := range self.Documents {
		if len(document.Key) != indexIdByteCount {
			return nil, fmt.Errorf("%w: erasure journal %s", ErrRecordChainCorrupt, self.ErasureId)
		}
		documents = append(documents, &IndexCutDocument{
			Key: [indexIdByteCount]byte(document.Key), Version: document.Version, ThroughEpoch: document.ThroughEpoch,
		})
	}
	return documents, nil
}

// The cards among the documents.
func (self *recordEraseJournal) cardCount() int {
	count := 0
	for _, document := range self.Documents {
		if document.ThroughEpoch {
			count += 1
		}
	}
	return count
}

// Erases args' entries of one log: see the file header.
func (self *RecordEraser) Erase(ctx context.Context, args *RecordEraseArgs) (*RecordEraseResult, error) {
	switch {
	case args == nil || len(args.EntryIds) == 0 || self.settings.EntryCount < len(args.EntryIds):
		return nil, fmt.Errorf("%w: an erasure names 1 to %d entries", ErrRecordEraseInvalid, self.settings.EntryCount)
	case args.Reason == RecordErasureReasonUnspecified || RecordErasureReasonRedaction < args.Reason:
		return nil, fmt.Errorf("%w: reason %d", ErrRecordEraseInvalid, args.Reason)
	case args.Reason == RecordErasureReasonRevocation && len(args.RequestId) != len(Id{}):
		return nil, fmt.Errorf("%w: a revocation's erasure names its request", ErrRecordEraseInvalid)
	case args.Reason != RecordErasureReasonRedaction && args.ErasureId != nil:
		return nil, fmt.Errorf("%w: a redaction's erasure alone is named before it runs", ErrRecordEraseInvalid)
	case args.Reason == RecordErasureReasonRedaction && args.Source != RecordSourceApprover && args.Source != RecordSourceObserved:
		return nil, fmt.Errorf("%w: a redaction's erasure is a person's or a rule's", ErrRecordEraseInvalid)
	}
	if (args.Reason == RecordErasureReasonPerson || args.Reason == RecordErasureReasonModeration) && (!args.Confirmed || args.HarnessAncestor) {
		return nil, ErrRecordEraseUnconfirmed
	}
	self.record.eraseLock.Lock()
	defer self.record.eraseLock.Unlock()
	writer := self.record.writer
	reader := self.record.reader
	if err := self.joinAdmins(ctx, args); err != nil {
		return nil, err
	}
	if err := reader.Sync(ctx, args.LogId); err != nil {
		return nil, err
	}
	entryIds := slices.Clone(args.EntryIds)
	slices.SortFunc(entryIds, Id.Cmp)
	entryIds = slices.Compact(entryIds)
	if args.Reason != RecordErasureReasonRedaction {
		entryIds = reader.withReplacements(args.LogId, entryIds)
	}
	for _, entryId := range entryIds {
		if entry, ok := reader.shownEntry(args.LogId, entryId); ok && entry.Header.Kind().Class() == RecordClassLog {
			return nil, fmt.Errorf("%w: entry %s", ErrRecordEraseLogClass, entryId)
		}
	}
	erasureId, err := writer.drawId()
	if err != nil {
		return nil, err
	}
	if args.Reason == RecordErasureReasonRevocation {
		erasureId = recordIdOf(args.RequestId)
	}
	if args.ErasureId != nil {
		erasureId = *args.ErasureId
		journals, err := self.readJournals()
		if err != nil {
			return nil, err
		}
		for _, held := range journals {
			if held.ErasureId == erasureId && held.LogId == args.LogId {
				// begun before: it goes on from where it stopped
				return self.run(ctx, held)
			}
		}
	}
	journal := &recordEraseJournal{
		ErasureId: erasureId, LogId: args.LogId, EntryIds: entryIds, Reason: uint32(args.Reason), RequestId: args.RequestId,
		Journaled: args.Journaled, Step: recordEraseStepPlanned, Source: uint32(args.Source), read: true,
	}
	if !journal.judges() {
		// run marks its entries before anything reads their bodies
		self.nameTurns(ctx, journal)
	}
	if err := self.writeJournal(journal); err != nil {
		return nil, err
	}
	if err := self.replaceUnbegun(journal); err != nil {
		return nil, err
	}
	return self.run(ctx, journal)
}

// Drops the journals of erasures that journal's makes now: those of the same reason that name no other entry, and that
// stopped before they were judged, as where the log's index side was away, so that nothing of them shows anywhere. A person
// who asks again, and each pass of expiry, would else leave one more for the record's loop to make. One that a request of its
// own names is that request's, and stays.
func (self *RecordEraser) replaceUnbegun(journal *recordEraseJournal) error {
	if !journal.judges() || journal.Journaled || len(journal.RequestId) != 0 {
		return nil
	}
	journals, err := self.readJournals()
	if err != nil {
		return err
	}
	for _, held := range journals {
		if held.ErasureId == journal.ErasureId || held.LogId != journal.LogId || held.Reason != journal.Reason || held.Journaled ||
			!held.undrawn() || held.Judged || slices.ContainsFunc(held.EntryIds, func(entryId Id) bool {
			_, named := slices.BinarySearchFunc(journal.EntryIds, entryId, Id.Cmp)
			return !named
		}) {
			continue
		}
		if err := self.store.Remove(recordEraseJournalName(held.ErasureId)); err != nil {
			return err
		}
	}
	return nil
}

// Whether sidecarId erases in logId: an admin of the log that keeps a stream there, so a deposit holding an entry it
// erases is taken in first and the deposit's other entries are kept, and of a vault a consented device of its owner.
func recordEraseAdmin(auth RecordAuthView, sidecarId Id, logId Id) error {
	erases := auth.Admins(logId, sidecarId)
	if recordIsTeamLog(auth, logId) {
		erases = erases && recordKeepsStream(auth, sidecarId, logId)
	} else {
		erases = erases && auth.Consented(logId, sidecarId)
	}
	if !erases {
		return fmt.Errorf("%w: %s", ErrRecordEraseNotAdmin, logId)
	}
	return nil
}

// Whether this device can take up erasing in args' log with a RepoAdmin{add} of its own, which the log takes of it
// (§8.8): V's owner erases there from any consented device, each of which writes it (RECORD.md section 8), and an
// Owner's or Admin's device administers T by its role. In T the row is what says, in the network's own log and before
// anything goes, which device erases there, and it has the device keep T from then on (recordKeepsStream).
func (self *RecordEraser) joinsAdmins(auth RecordAuthView, args *RecordEraseArgs) bool {
	sidecarId := self.record.writer.sidecarId
	if self.statements(args) == nil {
		return false
	}
	if teamRecordId, _ := recordTeamLogs(auth); teamRecordId != nil && *teamRecordId == args.LogId {
		return (args.Reason == RecordErasureReasonPerson || args.Reason == RecordErasureReasonModeration) && auth.Admins(args.LogId, sidecarId)
	}
	return args.Reason == RecordErasureReasonPerson && !recordIsTeamLog(auth, args.LogId) &&
		auth.Consented(args.LogId, sidecarId) && auth.Writes(args.LogId, sidecarId)
}

// What files this device's admin row: args' own poster, else the bound client's, nil for neither.
func (self *RecordEraser) statements(args *RecordEraseArgs) EvsFileStatementFunction {
	if args.Statements != nil {
		return args.Statements
	}
	erasing := self.record.erasingState()
	erasing.stateLock.Lock()
	bound := erasing.statements
	erasing.stateLock.Unlock()
	if bound == nil {
		return nil
	}
	return bound()
}

// Has this device erase in args' log. Only the device that made a vault or the Team record has its admin row from the
// start: another of the vault's owner's devices, and another Owner's or Admin's for the record, files its own as part of
// the first erasure its person confirms there.
func (self *RecordEraser) joinAdmins(ctx context.Context, args *RecordEraseArgs) error {
	writer := self.record.writer
	auth := writer.auth()
	err := recordEraseAdmin(auth, writer.sidecarId, args.LogId)
	teamRecordId, _ := recordTeamLogs(auth)
	if err == nil && teamRecordId != nil && *teamRecordId == args.LogId && !recordAdminsByRow(auth, writer.sidecarId, args.LogId) &&
		(args.Reason == RecordErasureReasonPerson || args.Reason == RecordErasureReasonModeration) {
		// a device that keeps the Team record by its role, once no device a row names stands: it erases already, and a
		// person's erasure is still announced in the network's log first
		err = fmt.Errorf("%w: %s, in whose access log this device has no row", ErrRecordEraseNotAdmin, args.LogId)
	}
	if err == nil || !args.Confirmed || !self.joinsAdmins(auth, args) {
		return err
	}
	admin := &protocol.RepoAdmin{RepoId: args.LogId.Bytes(), SidecarId: writer.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
	if err := self.statements(args)(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, admin); err != nil {
		return fmt.Errorf("record erase: make this device an admin of the log: %w", err)
	}
	return recordEraseAdmin(writer.auth(), writer.sidecarId, args.LogId)
}

// Goes on with every journaled erasure from where it stopped: what a restart runs. The first failure stops it, the
// rest left for the next.
func (self *RecordEraser) Resume(ctx context.Context) error {
	self.record.eraseLock.Lock()
	defer self.record.eraseLock.Unlock()
	journals, err := self.readJournals()
	if err != nil {
		return err
	}
	for _, journal := range journals {
		if _, err := self.run(ctx, journal); err != nil {
			return err
		}
	}
	return nil
}

// The record loop's erasure work, one pass: late copies in each log a sync read since the last pass, then each
// journaled erasure whose next try has come. Failures wait for the next pass, or for a journal's next try.
func (self *RecordEraser) tend(ctx context.Context) {
	erasing := self.record.erasingState()
	logIds := func() []Id {
		erasing.stateLock.Lock()
		defer erasing.stateLock.Unlock()
		logIds := []Id{}
		for logId := range erasing.lateLogIds {
			logIds = append(logIds, logId)
		}
		clear(erasing.lateLogIds)
		return logIds
	}()
	slices.SortFunc(logIds, Id.Cmp)
	log := self.record.writer.log
	for _, logId := range logIds {
		// the sync that marked the log is the one this look reads: another would mark it again
		if _, err := self.eraseLateCopies(ctx, logId, false); err != nil && log.V(1).Enabled() {
			log.Infof("[record]a look for late copies in %s stopped: %s", logId, err)
		}
		// others' erasures, which become this device's 25 h on at the soonest, at most once a RetryInterval
		now := self.record.writer.clock.Now()
		looked := func() bool {
			erasing.stateLock.Lock()
			defer erasing.stateLock.Unlock()
			if lookedAt, ok := erasing.othersLogIdLooks[logId]; ok && now.Before(lookedAt.Add(self.settings.RetryInterval)) && !now.Before(lookedAt) {
				return true
			}
			erasing.othersLogIdLooks[logId] = now
			return false
		}()
		if looked {
			continue
		}
		if _, err := self.ResumeOthers(ctx, logId); err != nil && log.V(1).Enabled() {
			log.Infof("[record]a look for erasures to take up in %s stopped: %s", logId, err)
		}
	}
	if err := self.resumeDue(ctx); err != nil && log.V(1).Enabled() {
		log.Infof("[record]an erasure did not go on: %s", err)
	}
}

// The redactions' erasures of logId this device began and did not finish, by their journals, so whatever process or pass
// began them: those whose ERASEs are not all made, as Erase goes on with them, and whether another waits for the index's
// part alone. This device's reader counts the entries of both as erased.
func (self *RecordEraser) redactionsBegun(logId Id) ([]*RecordEraseArgs, bool, error) {
	self.record.eraseLock.Lock()
	defer self.record.eraseLock.Unlock()
	journals, err := self.readJournals()
	if err != nil {
		return nil, false, err
	}
	unmade, waits := []*RecordEraseArgs{}, false
	for _, journal := range journals {
		if journal.LogId != logId || RecordErasureReason(journal.Reason) != RecordErasureReasonRedaction {
			continue
		}
		if journal.Step != recordEraseStepPlanned {
			waits = true
			continue
		}
		unmade = append(unmade, &RecordEraseArgs{
			LogId: logId, EntryIds: journal.EntryIds, Reason: RecordErasureReasonRedaction, ErasureId: &journal.ErasureId, Source: RecordSource(journal.Source),
		})
	}
	return unmade, waits, nil
}

// Goes on with each journaled erasure whose next try has come.
func (self *RecordEraser) resumeDue(ctx context.Context) error {
	self.record.eraseLock.Lock()
	defer self.record.eraseLock.Unlock()
	journals, err := self.readJournals()
	if err != nil {
		return err
	}
	now := self.record.writer.clock.Now().UnixMilli()
	for _, journal := range journals {
		if !journal.due(now) {
			continue
		}
		if _, err := self.run(ctx, journal); err != nil {
			return err
		}
	}
	return nil
}

// The log's format-2 index side, nil where none is bound or the log has none.
func (self *RecordEraser) indexOf(ctx context.Context, logId Id) (RecordEraseIndex, error) {
	erasing := self.record.erasingState()
	open := func() RecordEraseIndexOpen {
		erasing.stateLock.Lock()
		defer erasing.stateLock.Unlock()
		return erasing.open
	}()
	if open == nil {
		return nil, nil
	}
	index, err := open(ctx, logId)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRecordEraseIndexUnavailable, err)
	}
	return index, nil
}

// Take the stream map once, then a separate first-match snapshot at
// each point in caller order. Neither the selector nor DocKey runs under
// a reader lock or a payload lease.
type recordEraseDocumentReads struct {
	refs    map[Id]Id
	point   func(Id) (*recordEraseDocumentPoint, error)
	current func() error
}

// What erasure's document pass reads of one entry: its kind, its run where it has one, and its copies.
type recordEraseDocumentPoint struct {
	kind   RecordKind
	runId  Id
	hasRun bool
	copies func(func(*RecordEntryCopy) bool)
}

// The document pass's reads of logId, count entries at most: through the private reads where a private generation holds
// the log, otherwise through the resident reader's streams.
func (self *RecordEraser) documentReads(ctx context.Context, logId Id, count int) (*recordEraseDocumentReads, error) {
	if reads := self.privateReads(logId); reads != nil {
		return reads.documents(ctx, self, logId, count)
	}
	reader := self.record.reader
	streams, _ := reader.Streams(logId)
	refs := map[Id]Id{}
	for _, stream := range streams {
		refs[stream.StreamSidecarId] = stream.RefId
	}
	return &recordEraseDocumentReads{refs: refs, point: func(entryId Id) (*recordEraseDocumentPoint, error) {
		entry, ok := reader.shownEntry(logId, entryId)
		if !ok || entry.Header == nil || entry.Header.Header == nil {
			return nil, nil
		}
		point := &recordEraseDocumentPoint{kind: entry.Kind(), copies: slices.Values(entry.Copies)}
		if id := entry.Header.Header.GetRunId(); len(id) == len(Id{}) {
			point.runId, point.hasRun = Id(id), true
		}
		return point, nil
	}}, nil
}

// A reentrant callback may retire the selected binding or change its
// published prefix. Still preserve the callback's own failure.
func (self *recordEraseDocumentReads) checked(err error) error {
	if self.current != nil {
		if current := self.current(); err == nil {
			return current
		}
	}
	return err
}

// The documents a CUT lists for copies of entryIds (DESIGN-DETAILS 15.2.10's step 4; 15.7's note): each copy that
// RECORD.md 7.1 makes a document of its own, at its path's entry version, and the card of each stream holding a copy of
// a run card's source entry, through the CUT's epoch, with that card's stream and run for the re-entry; documents by
// doc_key. include picks the copies, nil taking every one.
func (self *RecordEraser) documentsOf(ctx context.Context, index RecordEraseIndex, logId Id, entryIds []Id, include func(entryCopy *RecordEntryCopy) bool) ([]*recordEraseJournalDocument, []*recordEraseJournalCard, error) {
	logKind := index.LogKind()
	read, err := self.documentReads(ctx, logId, len(entryIds))
	if err != nil {
		return nil, nil, err
	}
	streamRefIds := read.refs
	sources := indexRunCardSources(logKind)
	keyDocuments := map[[indexIdByteCount]byte]*recordEraseJournalDocument{}
	var turnEntries []*RecordReadEntry
	if logKind == protocol.RepoKind_REPO_KIND_VAULT && read.current == nil && self.record.reader != nil {
		turnEntries = self.record.reader.shownEntriesOfKinds(logId, RecordKindSessionEntry, RecordKindTranscript, RecordKindToolCall)
	}
	cards := []*recordEraseJournalCard{}
	for _, entryId := range entryIds {
		point, err := read.point(entryId)
		if err != nil {
			return nil, nil, err
		}
		if point == nil {
			continue
		}
		indexed := indexRecordIndexesEntry(logKind, point.kind)
		runId := point.runId
		source := point.hasRun && slices.Contains(sources, point.kind)
		if !indexed && !source {
			continue
		}
		for entryCopy := range point.copies {
			if entryCopy.Path == "" {
				continue
			}
			if include != nil {
				keep := include(entryCopy)
				if err := read.checked(nil); err != nil {
					return nil, nil, err
				}
				if !keep {
					continue
				}
			}
			refId := streamRefIds[entryCopy.StreamSidecarId]
			if refId == (Id{}) {
				// a document this erasure cannot name would stay unlisted: nothing is listed until it can be
				return nil, nil, fmt.Errorf("%w: the stream of a copy states no ref", ErrRecordEraseIndexUnavailable)
			}
			if indexed {
				key, err := index.DocKey(refId, []byte(entryCopy.Path))
				if err := read.checked(err); err != nil {
					return nil, nil, err
				}
				if held := keyDocuments[key]; held == nil || held.Version < entryCopy.Version {
					keyDocuments[key] = &recordEraseJournalDocument{Key: bytes.Clone(key[:]), Version: entryCopy.Version}
				}
			}
			if source {
				key, err := index.DocKey(refId, indexRunCardName(runId))
				if err := read.checked(err); err != nil {
					return nil, nil, err
				}
				if keyDocuments[key] == nil {
					for _, name := range indexRecordTurnNames(turnEntries, entryCopy.StreamSidecarId, runId) {
						turnKey, err := index.DocKey(refId, name)
						if err := read.checked(err); err != nil {
							return nil, nil, err
						}
						if keyDocuments[turnKey] == nil {
							keyDocuments[turnKey] = &recordEraseJournalDocument{Key: bytes.Clone(turnKey[:]), ThroughEpoch: true}
							cards = append(cards, &recordEraseJournalCard{Key: bytes.Clone(turnKey[:]), StreamSidecarId: entryCopy.StreamSidecarId, RefId: refId, RunId: runId, Turn: true})
						}
					}
					keyDocuments[key] = &recordEraseJournalDocument{Key: bytes.Clone(key[:]), ThroughEpoch: true}
					cards = append(cards, &recordEraseJournalCard{
						Key: bytes.Clone(key[:]), StreamSidecarId: entryCopy.StreamSidecarId, RefId: refId, RunId: runId,
					})
				}
			}
		}
	}
	documents := make([]*recordEraseJournalDocument, 0, len(keyDocuments))
	for _, document := range keyDocuments {
		documents = append(documents, document)
	}
	slices.SortFunc(documents, func(a *recordEraseJournalDocument, b *recordEraseJournalDocument) int {
		return bytes.Compare(a.Key, b.Key)
	})
	slices.SortFunc(cards, func(a *recordEraseJournalCard, b *recordEraseJournalCard) int {
		return bytes.Compare(a.Key, b.Key)
	})
	if err := read.checked(nil); err != nil {
		return nil, nil, err
	}
	return documents, cards, nil
}

// Keeps in journal the turns of its entries' runs as their bodies tell them, before this device's reader drops the
// bodies: once an entry is erased nothing here names the turns that began in it. Where a body does not read, or the
// index's side does not answer, the index's own rows tell them later (findTurns).
func (self *RecordEraser) nameTurns(ctx context.Context, journal *recordEraseJournal) {
	index, err := self.indexOf(ctx, journal.LogId)
	if err != nil || index == nil || !self.tellsTurns(index, journal) {
		return
	}
	_, cards, err := self.documentsOf(ctx, index, journal.LogId, journal.EntryIds, nil)
	if err != nil {
		return
	}
	journal.nameTurns(cards)
}

// Whether the bodies of journal's entries, all of them here, tell this device the turns of their runs.
func (self *RecordEraser) tellsTurns(index RecordEraseIndex, journal *recordEraseJournal) bool {
	if !self.namesTurns(index, journal.LogId) {
		return false
	}
	return !slices.ContainsFunc(journal.EntryIds, func(entryId Id) bool {
		entry, ok := self.record.reader.Entry(journal.LogId, entryId)
		return !ok || !entry.State.worded()
	})
}

// Takes the turns among cards as those of the journal's entries.
func (self *recordEraseJournal) nameTurns(cards []*recordEraseJournalCard) {
	self.Turns = nil
	for _, card := range cards {
		if card.Turn {
			self.Turns = append(self.Turns, card)
		}
	}
	self.TurnsNamed = true
}

// Asks what may refuse journal's erasure while its entries still read live (the file header's refused row), and keeps the
// turns their bodies tell: ErrRecordEraseTooLarge or ErrRecordEraseInvalid for one that is refused, any other error for one
// that cannot be judged yet.
func (self *RecordEraser) judge(ctx context.Context, journal *recordEraseJournal, index RecordEraseIndex) error {
	if index != nil && journal.Journaled {
		return fmt.Errorf("%w: a journaled erasure in a log whose index takes part", ErrRecordEraseInvalid)
	}
	if index != nil {
		tells := !journal.TurnsNamed && self.tellsTurns(index, journal)
		documents, cards, err := self.documentsOf(ctx, index, journal.LogId, journal.EntryIds, nil)
		if err != nil {
			return err
		}
		if tells {
			journal.nameTurns(cards)
		}
		if _, err := self.listing(journal, documents, cards); err != nil {
			return err
		}
	}
	journal.Judged = true
	return nil
}

// What journal's CUT would list of documents and cards, its entries' own as the log stands: those and its turns.
// ErrRecordEraseTooLarge beside it for more than one erasure takes of the index.
func (self *RecordEraser) listing(journal *recordEraseJournal, documents []*recordEraseJournalDocument, cards []*recordEraseJournalCard) (*recordEraseJournal, error) {
	listing := &recordEraseJournal{Documents: documents, Cards: cards}
	if 0 < len(documents) {
		listing.list(journal.Turns)
	}
	if most := self.settings.CutDocumentCount * max(self.settings.CutPartCount, 1); most < len(listing.Documents) {
		return listing, fmt.Errorf("%w: %d documents, at most %d", ErrRecordEraseTooLarge, len(listing.Documents), most)
	}
	return listing, nil
}

// Whether the documents of index's log tell turns this device can name: a vault's, but not where it reads one page of
// the log at a time, whose turns its cards alone stand for.
func (self *RecordEraser) namesTurns(index RecordEraseIndex, logId Id) bool {
	return index.LogKind() == protocol.RepoKind_REPO_KIND_VAULT && self.privateReads(logId) == nil
}

// The turns the index holds of the listed cards' runs that journal's documents do not name, or name as owed a CUT: those
// of erased entries whose bodies told nobody here. fenced looks only for what was written before the newest CUT. False
// where a file did not read, or is in a newer build's format: it may hold more of them, and only a later look tells.
func (self *RecordEraser) findTurns(ctx context.Context, index RecordEraseIndex, journal *recordEraseJournal, fenced bool) ([]*recordEraseJournalCard, bool, error) {
	if journal.TurnsNamed || !self.namesTurns(index, journal.LogId) {
		return nil, true, nil
	}
	listed := journal.listed()
	for _, document := range journal.Documents {
		if document.Owed {
			delete(listed, string(document.Key))
		}
	}
	found, whole := []*recordEraseJournalCard{}, true
	for _, card := range journal.Cards {
		if card.Turn {
			continue
		}
		keys, err := index.DocumentsNamed(ctx, card.RefId, indexTurnPrefix(card.RunId), fenced)
		if errors.Is(err, errIndexDocumentsUnread) || errors.Is(err, errIndexMergeNewerFormat) {
			whole, err = false, nil
		}
		if err != nil {
			return nil, false, err
		}
		for _, key := range keys {
			if !listed[string(key[:])] {
				found = append(found, &recordEraseJournalCard{Key: bytes.Clone(key[:]), StreamSidecarId: card.StreamSidecarId, RefId: card.RefId, RunId: card.RunId, Turn: true})
			}
		}
	}
	return found, whole, nil
}

// Lists turns the index held after the erasure's own CUT, as where a file did not read when that was built, with those an
// earlier try still owes: in parts where they are more than the set holds of an erasure at once. Journaled before they go,
// owed until they went through. An owed one that found lacks goes too: its part took it, or its stream's writer folded it
// again while a part waited, for an entry that stands, and versions of its file from before still hold it.
func (self *RecordEraser) cutFound(ctx context.Context, index RecordEraseIndex, journal *recordEraseJournal, found []*recordEraseJournalCard) (*IndexCutPartsResult, error) {
	held := map[string]bool{}
	for _, turn := range found {
		held[string(turn.Key)] = true
	}
	journal.list(found)
	late := &recordEraseJournal{ErasureId: journal.ErasureId}
	for _, document := range journal.Documents {
		if document.Owed = document.Owed || held[string(document.Key)]; document.Owed {
			late.Documents = append(late.Documents, document)
		}
	}
	documents, err := late.cutDocuments()
	if err != nil {
		return nil, err
	}
	for _, document := range documents {
		document.Held = held[string(document.Key[:])]
	}
	if err := self.writeJournal(journal); err != nil {
		return nil, err
	}
	parts, err := index.CutParts(ctx, &IndexCutPartsArgs{
		ErasureId: journal.ErasureId, Documents: documents, DocumentCount: self.settings.CutDocumentCount, Relisted: true,
	})
	if err != nil || !parts.Through {
		return parts, err
	}
	for _, document := range journal.Documents {
		document.Owed = false
	}
	return parts, self.writeJournal(journal)
}

// Draws ERASE pushes for keys, at most EraseKeyCount keys a push, the last saying complete where complete.
func (self *RecordEraser) drawErases(keys []*RecordSlotKey, complete bool) ([]*recordEraseJournalPush, error) {
	pushes := []*recordEraseJournalPush{}
	for start := 0; start < len(keys); start += self.settings.EraseKeyCount {
		pushId, err := self.record.writer.drawId()
		if err != nil {
			return nil, err
		}
		end := min(len(keys), start+self.settings.EraseKeyCount)
		pushes = append(pushes, &recordEraseJournalPush{PushId: pushId, Keys: keys[start:end], Complete: complete && end == len(keys)})
	}
	return pushes, nil
}

// Step 1: what the erasure takes, journaled before anything goes: the copies' keys and the deposits standing, the
// ERASEs and CONSUMEs drawn, and in a format-2 log whether its index takes part. ErrRecordEraseTooLarge before
// anything is drawn where its CUT would list too many documents, unless the erasure was judged before: what came since then
// goes with the rest, a few documents more, as what comes before the CUT does. ErrRecordEraseInvalid for a journaled erasure
// in a log whose index takes part, which another device taking it up (ResumeOthers) would end as its own.
func (self *RecordEraser) plan(ctx context.Context, journal *recordEraseJournal, index RecordEraseIndex) error {
	if journal.Journaled && index != nil {
		return fmt.Errorf("%w: a journaled erasure in a log whose index takes part", ErrRecordEraseInvalid)
	}
	writer := self.record.writer
	reader := self.record.reader
	streams := writer.boundStreams()
	logId := journal.LogId
	// a plan that drew no ERASE, every key gone before, is made again where the erasure stopped after it
	journal.Erased, journal.Missing, journal.Consumes = nil, nil, nil
	named := map[Id]bool{}
	for _, entryId := range journal.EntryIds {
		named[entryId] = true
	}
	found := map[Id]bool{}
	// the deposits standing that hold a named entry, by depositor: once before the ingest, for what was found, and
	// once after, for the slots the ERASE names
	standing := func() (map[Id][]*RecordStreamDepositVersion, error) {
		refs, err := streams.DepositRefs(ctx, logId)
		if err != nil {
			return nil, err
		}
		holding := map[Id][]*RecordStreamDepositVersion{}
		for _, ref := range refs {
			// one deposit's batch at a time, a holding deposit kept without it (owner decision 815)
			err := streams.ReadDeposits(ctx, logId, ref.SidecarId, nil, func(deposit *RecordStreamDepositVersion) error {
				entries, err := RecordDepositBatchParse(deposit.Batch, writer.settings.DepositByteCount)
				if err != nil && !errors.Is(err, ErrRecordDepositInvalid) {
					// the batch did not read: the scan is no answer
					return err
				}
				if err != nil {
					return nil
				}
				holds := false
				for _, entry := range entries {
					header, _, err := recordSignedHeader(entry.Signed)
					if err != nil || !named[recordIdOf(header.Header.GetEntryId())] {
						continue
					}
					found[recordIdOf(header.Header.GetEntryId())] = true
					holds = true
				}
				if holds {
					kept := *deposit
					kept.Batch = nil
					holding[ref.SidecarId] = append(holding[ref.SidecarId], &kept)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
		return holding, nil
	}
	if _, err := standing(); err != nil {
		return err
	}
	if recordIngests(writer.auth(), writer.sidecarId, logId) {
		// a deposit holding a named entry is consumed with its slot, and its other entries written first
		if err := self.record.ingester.Ingest(ctx, logId); err != nil && writer.log.V(1).Enabled() {
			writer.log.Infof("[record]an erasure's ingest of %s stopped: %s", logId, err)
		}
	}
	holding, err := standing()
	if err != nil {
		return err
	}
	// Use the same first-match snapshot as the later reread, at
	// this step's own refresh point after both deposit scans.
	points, err := self.rereadPoints(ctx, journal)
	if err != nil {
		return err
	}
	keys := []*RecordSlotKey{}
	for i, entryId := range journal.EntryIds {
		if points != nil {
			keys = points[i].planningKeys(entryId, found, keys)
			continue
		}
		entry, ok := reader.shownEntry(logId, entryId)
		if !ok {
			continue
		}
		found[entryId] = true
		for _, entryCopy := range entry.Copies {
			key := &RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}
			if !slices.ContainsFunc(keys, func(held *RecordSlotKey) bool { return *held == *key }) {
				keys = append(keys, key)
			}
		}
	}
	keys = reader.keysStanding(logId, keys)
	if index != nil {
		// format 2: the documents its CUT would list now, a late read adding at most a few
		documents, cards, err := self.documentsOf(ctx, index, logId, journal.EntryIds, nil)
		if err != nil {
			return err
		}
		if _, err := self.listing(journal, documents, cards); err != nil && !journal.Judged {
			return err
		}
		journal.Listing = 0 < len(documents)
	}
	// a deposit the ingest could not take: its slot goes, then the deposit, its other entries a gap
	depositorIds := []Id{}
	for depositorId := range holding {
		depositorIds = append(depositorIds, depositorId)
	}
	slices.SortFunc(depositorIds, Id.Cmp)
	for _, depositorId := range depositorIds {
		consume := &recordEraseJournalConsume{DepositorId: depositorId}
		for _, deposit := range holding[depositorId] {
			if deposit.SlotId != (Id{}) {
				keys = append(keys, &RecordSlotKey{SlotId: deposit.SlotId, KeyIndex: 0})
			}
			consume.DepositIds = append(consume.DepositIds, deposit.DepositId)
		}
		pushId, err := writer.drawId()
		if err != nil {
			return err
		}
		consume.PushId = pushId
		journal.Consumes = append(journal.Consumes, consume)
	}
	for _, entryId := range journal.EntryIds {
		if found[entryId] {
			journal.Erased = append(journal.Erased, entryId)
		} else {
			journal.Missing = append(journal.Missing, entryId)
		}
	}
	// at most EraseKeyCount keys a push, the entries' own first; complete only where no CUT follows, this eraser's or
	// its caller's
	erases, err := self.drawErases(keys, journal.endsAtErase())
	if err != nil {
		return err
	}
	journal.Erases = erases
	return self.writeJournal(journal)
}

// Sends pushes, each again under its push id where it went before; NOTHING_TO_ERASE is done. True where one committed,
// a retry evs answers with its commit included.
func (self *RecordEraser) sendErases(ctx context.Context, logId Id, erasureId Id, note []byte, pushes []*recordEraseJournalPush) (bool, error) {
	streams := self.record.writer.boundStreams()
	committed := false
	for _, push := range pushes {
		testHookBarrier("record.erase.before", recordChainIdText(logId))
		_, err := streams.Erase(ctx, logId, &RecordStreamErase{
			PushId: push.PushId, ErasureId: erasureId, Complete: push.Complete, Completion: push.Completion, Keys: push.Keys, SealedNote: note,
		})
		testHookBarrier("record.erase.after", recordChainIdText(logId))
		if code, ok := RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE {
			// every key it names is gone already: done
			continue
		}
		if err != nil {
			return committed, err
		}
		committed = true
	}
	return committed, nil
}

// One first-match result. The private reader stages scalar keys only.
// A resident lookup keeps one clone for the current iteration.
type recordEraseRereadPoint struct {
	found    bool
	keys     []RecordSlotKey
	resident []*RecordEntryCopy
}

// Planning keeps the first occurrence of every key, including a zero
// slot. A copyless match still counts, and a miss leaves any earlier
// deposit finding intact. The later reread applies its own exclusions.
func (point recordEraseRereadPoint) planningKeys(entryId Id, found map[Id]bool, keys []*RecordSlotKey) []*RecordSlotKey {
	if point.found {
		found[entryId] = true
		for _, key := range point.keys {
			if !slices.ContainsFunc(keys, func(held *RecordSlotKey) bool { return *held == key }) {
				keys = append(keys, &key)
			}
		}
	}
	return keys
}

// Appends the point's slot keys that held does not hold yet to keys, marks each held, and returns keys.
func (point recordEraseRereadPoint) appendKeys(keys []*RecordSlotKey, held map[RecordSlotKey]bool) []*RecordSlotKey {
	add := func(key RecordSlotKey) {
		if key.SlotId == (Id{}) || held[key] {
			return
		}
		held[key] = true
		keys = append(keys, &key)
	}
	for _, entryCopy := range point.resident {
		add(RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex})
	}
	for _, key := range point.keys {
		add(key)
	}
	return keys
}

// The selected reader must finish every fallible point read before
// the first missing entry can be promoted. The ordinary path continues
// to take its individual snapshots in the loop below.
func (self *RecordEraser) rereadPoints(ctx context.Context, journal *recordEraseJournal) ([]recordEraseRereadPoint, error) {
	if reads := self.privateReads(journal.LogId); reads != nil {
		return reads.reread(ctx, self, journal)
	}
	return nil, self.record.reader.Sync(ctx, journal.LogId)
}

// The journal belongs to the caller. A failed private listing must
// leave its prior classifications intact for the existing retry path.
// Resident, late and unindexed rereads retain their in-loop updates.
func (self *RecordEraser) rereadMetadata(ctx context.Context, reader *RecordReader, journal *recordEraseJournal, index RecordEraseIndex, points []recordEraseRereadPoint) ([]*RecordSlotKey, error) {
	logId := journal.LogId
	held := map[RecordSlotKey]bool{}
	for _, key := range journal.keys() {
		held[*key] = true
	}
	promote := func(entryId Id) {
		if slices.Contains(journal.Missing, entryId) {
			// missing at the first read and found now: erased with the rest
			journal.Missing = slices.DeleteFunc(journal.Missing, func(missing Id) bool { return missing == entryId })
			journal.Erased = append(journal.Erased, entryId)
		}
	}
	stage := points != nil && index != nil && !journal.Late
	keys := []*RecordSlotKey{}
	for i, entryId := range journal.EntryIds {
		var point recordEraseRereadPoint
		if points != nil {
			point = points[i]
		} else if entry, ok := reader.shownEntry(logId, entryId); ok {
			point.found, point.resident = true, entry.Copies
		}
		if !point.found {
			continue
		}
		if !stage {
			promote(entryId)
		}
		keys = point.appendKeys(keys, held)
	}
	if index != nil && !journal.Late {
		documents, cards, err := self.documentsOf(ctx, index, logId, journal.EntryIds, nil)
		if err != nil {
			return nil, err
		}
		// Selected points are the bounded staging list. The lookup
		// consults only EntryIds, not Missing or Erased. Replay the
		// same promotions in order once every document is available.
		for i, point := range points {
			if point.found {
				promote(journal.EntryIds[i])
			}
		}
		journal.Listing = journal.Listing || 0 < len(documents)
		if journal.Listing {
			journal.Documents, journal.Cards = documents, cards
			journal.list(journal.Turns)
			// what a file that does not read holds of them is looked for again after the CUT (indexParts)
			found, _, err := self.findTurns(ctx, index, journal, false)
			if err != nil {
				return nil, err
			}
			journal.list(found)
		}
	}
	return keys, nil
}

// Step 3: reads the log's streams again and draws an ERASE for each copy of a named entry found now, journaled before
// it goes, with the CUT's documents in a format-2 log.
func (self *RecordEraser) reread(ctx context.Context, journal *recordEraseJournal, index RecordEraseIndex) error {
	reader := self.record.reader
	points, err := self.rereadPoints(ctx, journal)
	if err != nil {
		return err
	}
	keys, err := self.rereadMetadata(ctx, reader, journal, index, points)
	if err != nil {
		return err
	}
	if journal.Listing && index == nil {
		return ErrRecordEraseIndexUnavailable
	}
	erases, err := self.drawErases(reader.keysStanding(journal.LogId, keys), journal.endsAtErase())
	if err != nil {
		return err
	}
	journal.RereadFrom = len(journal.Erases)
	journal.Erases = append(journal.Erases, erases...)
	journal.Reread = true
	return self.writeJournal(journal)
}

// A wait or a failure of an erasure: the record's loop goes on with it from RetryInterval, or from nextTry where that is
// later.
func (self *RecordEraser) deferJournal(journal *recordEraseJournal, nextTry time.Time) {
	now := self.record.writer.clock.Now()
	if nextTry.Before(now.Add(self.settings.RetryInterval)) {
		nextTry = now.Add(self.settings.RetryInterval)
	}
	journal.NextTryMillis, journal.DeferredMillis = nextTry.UnixMilli(), now.UnixMilli()
	if err := self.writeJournal(journal); err != nil {
		self.record.writer.log.Warningf("[record]an erasure's next try was not journaled: %s", err)
	}
}

// One erasure from its journal's step to its end: see the file header's rows.
func (self *RecordEraser) run(ctx context.Context, journal *recordEraseJournal) (*RecordEraseResult, error) {
	result, err := self.runSteps(ctx, journal)
	if err != nil && !(journal.undrawn() && recordEraseRefuses(err)) {
		// an erasure that was not refused is never left for a restart alone
		self.deferJournal(journal, time.Time{})
	}
	return result, err
}

// Whether err says that an erasure of which nothing has gone may not run at all.
func recordEraseRefuses(err error) bool {
	return errors.Is(err, ErrRecordEraseTooLarge) || errors.Is(err, ErrRecordEraseInvalid)
}

// err, which stopped journal's erasure before anything of it was drawn: one that refuses it takes its journal along, so that
// nothing takes it up again.
func (self *RecordEraser) stopped(journal *recordEraseJournal, err error) error {
	if recordEraseRefuses(err) {
		if removeErr := self.store.Remove(recordEraseJournalName(journal.ErasureId)); removeErr != nil {
			return removeErr
		}
	}
	return err
}

// run's steps.
func (self *RecordEraser) runSteps(ctx context.Context, journal *recordEraseJournal) (*RecordEraseResult, error) {
	writer := self.record.writer
	reader := self.record.reader
	logId := journal.LogId
	// from here no ingest of this device takes a named entry
	mark := func() {
		reader.noteErased(logId, journal.EntryIds, nil)
		if RecordErasureReason(journal.Reason) == RecordErasureReasonRetention {
			// expiry's erasure: its entries read expired (record_retention.go)
			reader.noteExpired(logId, journal.EntryIds)
		}
	}
	unjudged := journal.undrawn() && journal.judges() && !journal.Judged
	if journal.undrawn() && !journal.read && RecordErasureReason(journal.Reason) == RecordErasureReasonRetention {
		if unjudged || slices.ContainsFunc(journal.EntryIds, func(entryId Id) bool { return !reader.Erased(logId, entryId) }) {
			// a pass that failed runs again (record_retention.go), by the policies and the holds of then
			return nil, self.store.Remove(recordEraseJournalName(journal.ErasureId))
		}
		// this process shows its entries expired already, and no later pass would name them: it goes on
	}
	if !unjudged {
		mark()
	}
	index, indexErr := self.indexOf(ctx, logId)
	if journal.undrawn() && indexErr != nil {
		// nothing has gone: the erasure waits for its index side as it would for evs
		return nil, indexErr
	}
	if journal.undrawn() && journal.judges() && !journal.read {
		if err := reader.Sync(ctx, logId); err != nil {
			return nil, err
		}
		journal.read = true
		// a redaction may have rewritten an entry of it while it waited, as no erasure had taken the entry
		if entryIds := reader.withReplacements(logId, journal.EntryIds); len(entryIds) != len(journal.EntryIds) {
			journal.EntryIds, journal.TurnsNamed = entryIds, false
			if !unjudged {
				mark()
			}
		}
	}
	if unjudged {
		if err := self.judge(ctx, journal, index); err != nil {
			return nil, self.stopped(journal, err)
		}
		mark()
	}
	if journal.undrawn() {
		if err := self.plan(ctx, journal, index); err != nil {
			return nil, self.stopped(journal, err)
		}
	}
	result := &RecordEraseResult{ErasureId: journal.ErasureId, LogId: logId, Erased: journal.Erased, Missing: journal.Missing}
	note, err := journal.note()
	if err != nil {
		return nil, err
	}
	if journal.Step == recordEraseStepPlanned {
		// step 2
		began, err := self.sendErases(ctx, logId, journal.ErasureId, note, journal.Erases)
		journal.Began = journal.Began || began
		if err != nil {
			return nil, err
		}
		streams := writer.boundStreams()
		for _, consume := range journal.Consumes {
			_, err := streams.Consume(ctx, logId, &RecordStreamConsume{PushId: consume.PushId, DepositorSidecarId: consume.DepositorId, DepositIds: consume.DepositIds})
			if code, ok := RecordStreamRefusalCode(err); ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT {
				// consumed already
				err = nil
			}
			if err != nil {
				return nil, err
			}
		}
		journal.Step = recordEraseStepErased
		if err := self.writeJournal(journal); err != nil {
			return nil, err
		}
	}
	if journal.Step == recordEraseStepErased {
		// step 3, its ERASEs committed before any CUT is built
		if !journal.Reread {
			if indexErr != nil {
				// whether a copy found now is a document is the index side's to say: the read waits for it
				return result, indexErr
			}
			if err := self.reread(ctx, journal, index); err != nil {
				return nil, err
			}
		}
		began, err := self.sendErases(ctx, logId, journal.ErasureId, note, journal.Erases[journal.RereadFrom:])
		journal.Began = journal.Began || began
		if err != nil {
			return nil, err
		}
		if journal.Listing && !journal.Began {
			// every ERASE found its keys gone: evs's erasure ref says whether one of this erasure committed all the same,
			// as a retry past evs's memory of its push id answers
			erasures, err := writer.boundStreams().ReadErasures(ctx, logId, 0)
			if err != nil {
				return nil, err
			}
			journal.Began = slices.ContainsFunc(erasures, func(erasure *RecordStreamErasure) bool { return erasure.ErasureId == journal.ErasureId })
			if !journal.Began {
				// another erasure took every key, and its CUT lists the documents: this one never began
				journal.Listing = false
			}
		}
		journal.Step = recordEraseStepReread
		if err := self.writeJournal(journal); err != nil {
			return nil, err
		}
	}
	result.Erased, result.Missing = journal.Erased, journal.Missing
	result.Keys = journal.keys()
	reader.noteErased(logId, journal.EntryIds, result.Keys)
	if journal.Listing {
		if index == nil {
			if indexErr != nil {
				return result, indexErr
			}
			return result, ErrRecordEraseIndexUnavailable
		}
		result.Index = &RecordEraseIndexResult{DocumentCount: len(journal.Documents), CardCount: journal.cardCount()}
	}
	if journal.Step == recordEraseStepReread {
		// step 4
		if journal.Listing {
			documents, err := journal.cutDocuments()
			if err != nil {
				return result, err
			}
			testHookBarrier("record.erase.cut.before", recordChainIdText(logId))
			var parts *IndexCutPartsResult
			if len(documents) <= self.settings.CutDocumentCount {
				_, err = index.Cut(ctx, &IndexCutArgs{ErasureId: journal.ErasureId, Documents: documents})
			} else {
				parts, err = index.CutParts(ctx, &IndexCutPartsArgs{
					ErasureId: journal.ErasureId, Documents: documents, DocumentCount: self.settings.CutDocumentCount, Relisted: journal.Late,
				})
			}
			testHookBarrier("record.erase.cut.after", recordChainIdText(logId))
			if errors.Is(err, ErrIndexErasureSetFull) {
				// the CUT waits while pending erasures finish, and steps 5 to 7 with it: the bodies are gone already
				self.deferJournal(journal, time.Time{})
				result.Index.Waiting, result.Index.NextTry = true, time.UnixMilli(journal.NextTryMillis)
				return result, nil
			}
			if err != nil {
				return result, err
			}
			if parts != nil && !parts.Through {
				// a part's files wait for an allowance, or did not read: the CUTs after it, and steps 5 to 7, follow it
				nextTry := time.Time{}
				if rewritten := parts.Rewrite; rewritten != nil {
					result.Index.Erasure, result.Index.Unproven = rewritten.Erasure, rewritten.Unproven
					if rewritten.Erasure != nil {
						nextTry = rewritten.Erasure.NextTry
					}
				}
				self.deferJournal(journal, nextTry)
				result.Index.Waiting, result.Index.NextTry = !result.Index.Unproven, time.UnixMilli(journal.NextTryMillis)
				return result, nil
			}
		}
		journal.Step = recordEraseStepCut
		journal.NextTryMillis = 0
		if err := self.writeJournal(journal); err != nil {
			return result, err
		}
	}
	owed := time.Time{}
	if journal.Listing {
		result.Index.Fenced = true
		var err error
		if owed, err = self.indexParts(ctx, journal, index, note, result.Index); err != nil {
			return result, err
		}
	}
	// step 7
	if !journal.Late && !journal.Entered {
		source := RecordSourceObserved
		if journal.Reason == uint32(RecordErasureReasonPerson) || journal.Reason == uint32(RecordErasureReasonModeration) {
			source = RecordSourceApprover
		}
		if journal.Reason == uint32(RecordErasureReasonRedaction) && journal.Source != 0 {
			source = RecordSource(journal.Source)
		}
		refs, err := writer.Append(&RecordDraft{Kind: RecordKindErasure, Source: source, NoSession: true, Body: journal.body(), LogId: &logId})
		if err != nil {
			return result, err
		}
		if 0 < len(refs) {
			result.Entry = refs[0]
		}
		journal.Entered = true
		if err := self.writeJournal(journal); err != nil {
			return result, err
		}
	}
	if !owed.IsZero() {
		// the index's part is owed still: the record's loop goes on with it from then
		self.deferJournal(journal, owed)
		result.Index.NextTry = time.UnixMilli(journal.NextTryMillis)
		return result, nil
	}
	// the entry is in the writer's journal, which carries it to evs: the erasure's own journal is done
	if err := self.store.Remove(recordEraseJournalName(journal.ErasureId)); err != nil {
		return result, err
	}
	return result, nil
}

// A key an ERASE of erasureId destroyed, as the log's erasure ref holds it: what a completion ERASE names. Nil where
// no ERASE of it names one.
func (self *RecordEraser) erasedKeyOf(ctx context.Context, logId Id, erasureId Id) (*RecordSlotKey, error) {
	erasures, err := self.record.writer.boundStreams().ReadErasures(ctx, logId, 0)
	if err != nil {
		return nil, err
	}
	return recordEraseCompletionKey(erasures, erasureId), nil
}

// The key a completion ERASE of erasureId names among erasures, every ERASE of the log's erasure ref oldest first: one
// an ERASE of the erasure named first and no ERASE named since (evs_erase_completion.go), so after a late copy reopened
// an erasure a completion took a key of, the next names another. Nil where there is none.
func recordEraseCompletionKey(erasures []*RecordStreamErasure, erasureId Id) *RecordSlotKey {
	key, _ := evsCompletionKeyOf(erasures, erasureId, func(erasure *RecordStreamErasure) (Id, []*RecordSlotKey) {
		return erasure.ErasureId, erasure.Keys
	})
	return key
}

// A reserved vault cannot offer the bulk Entries operation. Its Head
// still runs after the index view opens, once per attempted fold.
type recordReenterStream interface {
	indexRecordStream
	head(context.Context) (uint64, error)
	readCard(context.Context, uint64, *indexRunCardArgs) (*IndexDocument, uint64, error)
}

// Step 5: each of cards folded at its stream's head as this device's reader reads it, without what the log's ERASEs
// and the set at the push's base say is erased at its epoch, and entered in this device's own index head.
func (self *RecordEraser) reenter(ctx context.Context, logId Id, index RecordEraseIndex, erasureId Id, cards []*recordEraseJournalCard) (*IndexReenterResult, error) {
	reader := self.record.reader
	erasures, err := self.record.writer.boundStreams().ReadErasures(ctx, logId, 0)
	if err != nil {
		return nil, err
	}
	erasures = recordErasuresJudged(erasures)
	erasing := self.record.erasingState()
	erasing.stateLock.Lock()
	cardStream := erasing.cardStream
	erasing.stateLock.Unlock()
	args := &IndexReenterArgs{ErasureId: erasureId, Erasures: erasures}
	for _, card := range cards {
		if len(card.Key) != indexIdByteCount {
			return nil, fmt.Errorf("%w: erasure journal %s", ErrRecordChainCorrupt, erasureId)
		}
		streamSidecarId := card.StreamSidecarId
		stream := newIndexRecordReaderStream(reader, logId, index.LogKind(), streamSidecarId, card.RefId)
		input := &IndexReenterCard{Turn: card.Turn,
			Key:    [indexIdByteCount]byte(card.Key),
			Stream: stream,
			RunId:  card.RunId,
			Head: func(ctx context.Context) (uint64, error) {
				// the stream's head from evs, read after the index's
				if err := reader.Sync(ctx, logId); err != nil {
					return 0, err
				}
				streams, _ := reader.Streams(logId)
				for _, stream := range streams {
					if stream.StreamSidecarId == streamSidecarId && 0 < len(stream.Pushes) {
						return stream.Pushes[len(stream.Pushes)-1].Version, nil
					}
				}
				return 0, nil
			},
		}
		if cardStream != nil {
			if reserved := cardStream(stream); reserved != nil {
				input.Stream, input.Head = reserved, reserved.head
			}
		}
		args.Cards = append(args.Cards, input)
	}
	testHookBarrier("record.erase.reenter.before", recordChainIdText(logId))
	reentered, err := index.Reenter(ctx, args)
	testHookBarrier("record.erase.reenter.after", recordChainIdText(logId))
	return reentered, err
}

// Steps 5 and 6 on the log's index: the listed cards folded again, then the rewrite. Answers when the erasure's index
// part is owed again, zero where nothing is: a re-entry or rewrite that waits, or a list the rewrite could not prove
// whole.
func (self *RecordEraser) indexParts(ctx context.Context, journal *recordEraseJournal, index RecordEraseIndex, note []byte, indexResult *RecordEraseIndexResult) (time.Time, error) {
	writer := self.record.writer
	logId := journal.LogId
	owed := time.Time{}
	owe := func(at time.Time) {
		if at.IsZero() {
			at = writer.clock.Now()
		}
		if owed.IsZero() || at.Before(owed) {
			owed = at
		}
	}
	found, whole, err := self.findTurns(ctx, index, journal, true)
	if err != nil {
		return owed, err
	}
	if 0 < len(found) || journal.owes() {
		// a push built before the ERASE landed between the read of the index and the CUT, a file reads only now, or a part
		// waited at an earlier try
		parts, err := self.cutFound(ctx, index, journal, found)
		if errors.Is(err, ErrIndexErasureSetFull) {
			indexResult.Waiting = true
			return writer.clock.Now().Add(self.settings.RetryInterval), nil
		}
		if err != nil {
			return owed, err
		}
		if !parts.Through {
			// a part's files wait for an allowance, or did not read: the rest of them, and steps 5 and 6, follow it
			nextTry := time.Time{}
			if rewritten := parts.Rewrite; rewritten != nil {
				indexResult.Erasure, indexResult.Unproven = rewritten.Erasure, rewritten.Unproven
				if rewritten.Erasure != nil {
					nextTry = rewritten.Erasure.NextTry
				}
			}
			owe(nextTry)
			indexResult.Waiting = !indexResult.Unproven
			return owed, nil
		}
	}
	if whole && !journal.TurnsNamed {
		// no push built before the CUT lands after it
		journal.TurnsNamed = true
		if err := self.writeJournal(journal); err != nil {
			return owed, err
		}
	}
	if 0 < len(journal.Cards) {
		// step 5
		reentered, err := self.reenter(ctx, logId, index, journal.ErasureId, journal.Cards)
		switch {
		case errors.Is(err, ErrIndexEraseNotCut):
			// complete, and its set entry dropped since: a card left out is folded by its stream's again unit
		case err != nil:
			return owed, err
		default:
			indexResult.EnteredCount, indexResult.SkippedCount = reentered.EnteredCount, reentered.SkippedCount
			if reentered.Waiting {
				// a quota refused it: no file of the erasure waits for it (15.2.5)
				owe(reentered.NextTry)
			}
		}
	}
	// step 6: a late copy's CUT listed documents again, so its rewrite lists before it trusts a complete it reads; a
	// journaled erasure's caller ends it, so nothing here says complete
	testHookBarrier("record.erase.rewrite.before", recordChainIdText(logId))
	rewritten, err := index.Rewrite(ctx, &IndexRewriteArgs{
		ErasureId: journal.ErasureId, Complete: !journal.Journaled && whole, Note: note, Relisted: journal.Late,
	})
	testHookBarrier("record.erase.rewrite.after", recordChainIdText(logId))
	if err != nil {
		return owed, err
	}
	if !whole {
		// a file that may hold more of its turns did not read: the next try looks again before anything says complete
		rewritten.leaveUnproven()
	}
	indexResult.Erasure, indexResult.Completed, indexResult.Unproven = rewritten.Erasure, rewritten.Completed, rewritten.Unproven
	if rewritten.Erasure != nil && rewritten.Erasure.State == SidecarErasureWaiting {
		owe(rewritten.Erasure.NextTry)
	}
	if !journal.Journaled && recordEraseRewriteEndedUnsaid(rewritten) {
		// no file held a listed version, so no ERASE with a key was left to say complete (QD-1132): a completion ERASE
		// names a key an ERASE of this erasure destroyed, as evs's erasure ref holds it
		key, err := self.erasedKeyOf(ctx, logId, journal.ErasureId)
		if err != nil || key == nil {
			return owed, err
		}
		if journal.CompletionPushId == (Id{}) {
			pushId, err := writer.drawId()
			if err != nil {
				return owed, err
			}
			journal.CompletionPushId = pushId
			if err := self.writeJournal(journal); err != nil {
				return owed, err
			}
		}
		completed, err := self.sendErases(ctx, logId, journal.ErasureId, note, []*recordEraseJournalPush{{
			PushId: journal.CompletionPushId, Keys: []*RecordSlotKey{key}, Complete: true, Completion: true,
		}})
		if err != nil {
			return owed, err
		}
		indexResult.Completed = completed
	}
	if rewritten.Unproven {
		owe(time.Time{})
	}
	indexResult.Waiting = !owed.IsZero() && !rewritten.Unproven
	indexResult.NextTry = owed
	return owed, nil
}

// The read starts at the usual optional refresh. Take the ordered
// snapshot only after the caller has read the erasure notes and journals.
type recordEraseLateRead func(named map[Id]Id, journaled map[Id]bool, held map[RecordSlotKey]bool) (*recordEraseLateGroups, error)

// The late pass's slot keys and entries, by group.
type recordEraseLateGroups struct {
	keys    map[Id][]*RecordSlotKey
	entries map[Id][]Id
}

// Empty groups.
func newRecordEraseLateGroups() *recordEraseLateGroups {
	return &recordEraseLateGroups{keys: map[Id][]*RecordSlotKey{}, entries: map[Id][]Id{}}
}

// Each admitted slot belongs to its first occurrence across all groups.
// Preserve key order and include each contributing entry once per group.
func (self *recordEraseLateGroups) add(group, entry Id, key RecordSlotKey) {
	self.keys[group] = append(self.keys[group], &key)
	if !slices.Contains(self.entries[group], entry) {
		self.entries[group] = append(self.entries[group], entry)
	}
}

// The late pass's read of logId, after a Sync where sync asks for one: through the private reads where a private
// generation holds the log, otherwise through the resident reader.
func (self *RecordEraser) lateRead(ctx context.Context, logId Id, sync bool) (recordEraseLateRead, error) {
	if reads := self.privateReads(logId); reads != nil {
		return reads.late(ctx, self, logId, sync)
	}
	reader := self.record.reader
	if sync {
		if err := reader.Sync(ctx, logId); err != nil {
			return nil, err
		}
	}
	return func(entryErasureIds map[Id]Id, journaled map[Id]bool, erasedKeys map[RecordSlotKey]bool) (*recordEraseLateGroups, error) {
		out := newRecordEraseLateGroups()
		for _, entry := range reader.Entries(logId) {
			erasureId, named := entryErasureIds[entry.EntryId]
			if !named || journaled[erasureId] || entry.Header == nil || entry.Kind().Class() == RecordClassLog {
				continue
			}
			for _, entryCopy := range entry.Copies {
				key := RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}
				if entryCopy.SlotId == (Id{}) || erasedKeys[key] {
					continue
				}
				erasedKeys[key] = true
				out.add(erasureId, entry.EntryId, key)
			}
		}
		return out, nil
	}, nil
}

// Erases each live copy of an erased entry this device reads in logId now (the file header's late row): one whose
// key row no ERASE names, of an entry an erasure's note names, or the erasure entry of one that made no ERASE, erased
// under that erasure, the first naming it, with steps 4 to 6 for its copies in a format-2 log. Nothing where this sidecar
// does not erase in the log, and an erasure this device still journals is left to its own steps. A result an erasure taken
// up.
func (self *RecordEraser) EraseLateCopies(ctx context.Context, logId Id) ([]*RecordEraseResult, error) {
	return self.eraseLateCopies(ctx, logId, true)
}

// EraseLateCopies, the log read to its head first where sync says.
func (self *RecordEraser) eraseLateCopies(ctx context.Context, logId Id, sync bool) ([]*RecordEraseResult, error) {
	self.record.eraseLock.Lock()
	defer self.record.eraseLock.Unlock()
	writer := self.record.writer
	if recordEraseAdmin(writer.auth(), writer.sidecarId, logId) != nil {
		return nil, nil
	}
	read, err := self.lateRead(ctx, logId, sync)
	if err != nil {
		return nil, err
	}
	erasures, err := writer.boundStreams().ReadErasures(ctx, logId, 0)
	if err != nil {
		return nil, err
	}
	// one that nobody here can vouch for is no reason to destroy anything (record_hidden.go)
	erasures = recordErasuresJudged(erasures)
	journals, err := self.readJournals()
	if err != nil {
		return nil, err
	}
	journaled := map[Id]bool{}
	for _, journal := range journals {
		journaled[journal.ErasureId] = true
	}
	erasedKeys := map[RecordSlotKey]bool{}
	entryErasureIds := map[Id]Id{}
	erasureNotes := map[Id][]byte{}
	erasureBodies := map[Id]*protocol.ErasureBody{}
	for _, erasure := range erasures {
		for _, key := range erasure.destroyedKeys() {
			erasedKeys[*key] = true
		}
		body, ok := recordErasureNoteBody(erasure)
		if !ok {
			continue
		}
		if _, held := erasureNotes[erasure.ErasureId]; !held {
			erasureNotes[erasure.ErasureId] = bytes.Clone(erasure.SealedNote)
			erasureBodies[erasure.ErasureId] = body
		}
		for _, entryId := range body.GetEntryIds() {
			if len(entryId) != len(Id{}) {
				continue
			}
			if _, named := entryErasureIds[Id(entryId)]; !named {
				entryErasureIds[Id(entryId)] = erasure.ErasureId
			}
		}
	}
	if self.privateReads(logId) == nil {
		// an erasure that found no key of its entries, a copy of which was still on its way, made no ERASE: its entry alone
		// names them, and every reader counts them erased by it
		entries, _ := self.record.reader.EntriesOfKinds(logId, 0, RecordKindErasure)
		for _, entry := range entries {
			body := &protocol.ErasureBody{}
			if _, merged := entry.SourceLogId(); merged || !self.record.reader.erasureStands(logId, entry) || proto.Unmarshal(entry.Body, body) != nil {
				continue
			}
			erasureId := recordIdOf(body.GetErasureId())
			if _, held := erasureNotes[erasureId]; held || erasureId == (Id{}) {
				continue
			}
			note, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
			if err != nil {
				return nil, err
			}
			erasureNotes[erasureId], erasureBodies[erasureId] = note, body
			for _, entryId := range recordErasureEntryIds(body) {
				if _, named := entryErasureIds[entryId]; !named {
					entryErasureIds[entryId] = erasureId
				}
			}
		}
	}
	complete := recordEraseCompleteByNewest(erasures, (*RecordStreamErasure).completionState)
	groups, err := read(entryErasureIds, journaled, erasedKeys)
	if err != nil {
		return nil, err
	}
	erasureKeys, erasureEntryIds := groups.keys, groups.entries
	if len(erasureKeys) == 0 {
		return nil, nil
	}
	index, err := self.indexOf(ctx, logId)
	if err != nil {
		return nil, err
	}
	erasureIds := []Id{}
	for erasureId := range erasureKeys {
		erasureIds = append(erasureIds, erasureId)
	}
	slices.SortFunc(erasureIds, Id.Cmp)
	results := []*RecordEraseResult{}
	for _, erasureId := range erasureIds {
		keys := erasureKeys[erasureId]
		entryIds := erasureEntryIds[erasureId]
		slices.SortFunc(entryIds, Id.Cmp)
		body := erasureBodies[erasureId]
		journal := &recordEraseJournal{
			ErasureId: erasureId, LogId: logId, EntryIds: entryIds, Reason: body.GetReason(), RequestId: body.GetRequestId(),
			Step: recordEraseStepPlanned, Erased: entryIds, Late: true, Note: erasureNotes[erasureId],
			// a late copy takes no step 3: the next sync's look finds a later one
			Reread: true,
		}
		if index != nil {
			lateKeys := map[RecordSlotKey]bool{}
			for _, key := range keys {
				lateKeys[*key] = true
			}
			listed, include := entryIds, func(entryCopy *RecordEntryCopy) bool {
				return lateKeys[RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}]
			}
			if !complete[erasureId] {
				// the device that began it has not ended it, and may never: the end of this copy's part is the erasure's, so
				// it lists all that the erasure took
				listed, include = recordErasureEntryIds(body), nil
			}
			documents, cards, err := self.documentsOf(ctx, index, logId, listed, include)
			if err != nil {
				return results, err
			}
			journal.Listing = 0 < len(documents)
			journal.Documents, journal.Cards = documents, cards
			found, _, err := self.findTurns(ctx, index, journal, false)
			if err != nil {
				return results, err
			}
			journal.list(found)
		}
		if journal.Erases, err = self.drawErases(keys, journal.endsAtErase()); err != nil {
			return results, err
		}
		journal.RereadFrom = len(journal.Erases)
		if err := self.writeJournal(journal); err != nil {
			return results, err
		}
		result, err := self.run(ctx, journal)
		if result != nil {
			results = append(results, result)
		}
		if err != nil {
			return results, err
		}
	}
	return results, nil
}

// Takes up, in a format-2 log, each erasure another device began and did not end (§11.12's reconcile row; §16.8's
// Erasure: should the eraser die between its ERASE and its CUT, another device resumes with the CUT): one a record
// ERASE's note names, not journaled here, whose newest ERASE does not say complete. The eraser's own device takes it up
// at once, its journal lost; another device of the eraser's member ResumeAfter (25 h) past its CUT or its last ERASE;
// any device that erases in the log once the eraser no longer does; a device of another member never while the eraser
// erases. One of its own that another device's ERASE of a late copy opened again is that device's first, as any other's.
// The CUT is committed where it is missing or lacks a document, as that late copy's where its eraser stopped before its
// CUT, listing the documents of the note's entries as this device reads their copies now, the index files are rewritten,
// and the listed cards are folded again. No erasure entry is written: the committed ERASE stands as the record until the
// eraser's own lands. A result an erasure taken up or not yet this device's, the latter waiting until its NextTry.
func (self *RecordEraser) ResumeOthers(ctx context.Context, logId Id) ([]*RecordEraseResult, error) {
	self.record.eraseLock.Lock()
	defer self.record.eraseLock.Unlock()
	writer := self.record.writer
	reader := self.record.reader
	auth := writer.auth()
	if recordEraseAdmin(auth, writer.sidecarId, logId) != nil {
		return nil, nil
	}
	index, err := self.indexOf(ctx, logId)
	if err != nil || index == nil {
		// in format 1 an erasure ends with its own ERASEs
		return nil, err
	}
	if err := reader.Sync(ctx, logId); err != nil {
		return nil, err
	}
	erasures, err := writer.boundStreams().ReadErasures(ctx, logId, 0)
	if err != nil {
		return nil, err
	}
	// one that nobody here can vouch for is no reason to destroy anything (record_hidden.go)
	erasures = recordErasuresJudged(erasures)
	journals, err := self.readJournals()
	if err != nil {
		return nil, err
	}
	journaled := map[Id]bool{}
	for _, journal := range journals {
		journaled[journal.ErasureId] = true
	}
	complete := recordEraseCompleteByNewest(erasures, (*RecordStreamErasure).completionState)
	// each record erasure's first ERASE: its eraser and its note; and its newest
	erasureIds := []Id{}
	firstErasures, newestErasures := map[Id]*RecordStreamErasure{}, map[Id]*RecordStreamErasure{}
	for _, erasure := range erasures {
		newestErasures[erasure.ErasureId] = erasure
		if _, held := firstErasures[erasure.ErasureId]; held {
			continue
		}
		if _, ok := recordErasureNoteBody(erasure); !ok {
			continue
		}
		firstErasures[erasure.ErasureId] = erasure
		erasureIds = append(erasureIds, erasure.ErasureId)
	}
	erasing := self.record.erasingState()
	results := []*RecordEraseResult{}
	for _, erasureId := range erasureIds {
		first, newest := firstErasures[erasureId], newestErasures[erasureId]
		if journaled[erasureId] || complete[erasureId] || erasing.settled(erasureId, newest.Version) {
			continue
		}
		role, ok := self.resumeRole(auth, logId, first.EraserSidecarId)
		if !ok {
			continue
		}
		if role == IndexResumeEraser && newest.EraserSidecarId != writer.sidecarId {
			// a late copy's ERASE, or another device's that went on with it, came last: that device ends it, and this one
			// once it had its time or erases here no more
			if role, ok = self.resumeRole(auth, logId, newest.EraserSidecarId); !ok {
				role = IndexResumeMember
			}
		}
		body, _ := recordErasureNoteBody(first)
		entryIds := recordErasureEntryIds(body)
		documents, cards, err := self.documentsOf(ctx, index, logId, entryIds, nil)
		if err != nil {
			return results, err
		}
		if len(documents) == 0 {
			// nothing to list: its own ERASEs end it
			continue
		}
		journal := &recordEraseJournal{ErasureId: erasureId, LogId: logId, Documents: documents, Cards: cards}
		cutDocuments, err := journal.cutDocuments()
		if err != nil {
			return results, err
		}
		result := &RecordEraseResult{
			ErasureId: erasureId, LogId: logId, Erased: entryIds,
			Index: &RecordEraseIndexResult{},
		}
		index := &recordEraseTakenIndex{RecordEraseIndex: index, documentCount: self.settings.CutDocumentCount, find: func(ctx context.Context, fenced bool) ([]*IndexCutDocument, error) {
			found, whole, err := self.findTurns(ctx, index, journal, fenced)
			if err != nil {
				return nil, err
			}
			listed := journal.listed()
			journal.list(found)
			documents, err := journal.cutDocuments()
			for _, document := range documents {
				document.Held = !listed[string(document.Key[:])]
			}
			if err == nil && !whole {
				err = errIndexDocumentsUnread
			}
			return documents, err
		}}
		testHookBarrier("record.erase.resume.before", recordChainIdText(logId))
		resumed, err := index.Resume(ctx, &IndexResumeArgs{
			ErasureId: erasureId, Role: role, Documents: cutDocuments, Relist: true, Complete: true, Note: bytes.Clone(first.SealedNote),
		})
		testHookBarrier("record.erase.resume.after", recordChainIdText(logId))
		result.Index.DocumentCount, result.Index.CardCount = len(journal.Documents), journal.cardCount()
		switch {
		case errors.Is(err, ErrIndexErasureSetFull):
			// the CUT waits while pending erasures finish
			result.Index.Waiting, result.Index.NextTry = true, writer.clock.Now().Add(self.settings.RetryInterval)
			results = append(results, result)
			continue
		case err != nil:
			return results, err
		case !resumed.NotBefore.IsZero():
			// not this device's yet
			result.Index.Waiting, result.Index.NextTry = true, resumed.NotBefore
			results = append(results, result)
			continue
		}
		result.Index.Fenced = resumed.Listed
		if rewritten := resumed.Rewrite; rewritten != nil {
			result.Index.Erasure, result.Index.Completed, result.Index.Unproven = rewritten.Erasure, rewritten.Completed, rewritten.Unproven
			if rewritten.Erasure != nil && rewritten.Erasure.State == SidecarErasureWaiting {
				result.Index.Waiting, result.Index.NextTry = true, rewritten.Erasure.NextTry
			}
		}
		key := recordEraseCompletionKey(erasures, erasureId)
		if resumed.Rewrite != nil && recordEraseRewriteEndedUnsaid(resumed.Rewrite) && key != nil {
			// no file held a listed version: a completion ERASE ends it, naming a key an ERASE of it destroyed (QD-1132)
			pushId, err := writer.drawId()
			if err != nil {
				return results, err
			}
			completed, err := self.sendErases(ctx, logId, erasureId, first.SealedNote, []*recordEraseJournalPush{{
				PushId: pushId, Keys: []*RecordSlotKey{key}, Complete: true, Completion: true,
			}})
			if err != nil {
				return results, err
			}
			result.Index.Completed = completed
		}
		if !result.Index.Waiting && !result.Index.Unproven {
			// its pairs ran to their end here
			erasing.settle(erasureId, newest.Version)
		}
		// a listed card's files never wait for its re-entry, which follows here
		if 0 < len(journal.Cards) && resumed.Listed {
			reentered, err := self.reenter(ctx, logId, index, erasureId, journal.Cards)
			switch {
			case errors.Is(err, ErrIndexEraseNotCut):
				// complete, and its set entry dropped since
			case err != nil:
				return results, err
			default:
				result.Index.EnteredCount, result.Index.SkippedCount = reentered.EnteredCount, reentered.SkippedCount
			}
		}
		results = append(results, result)
	}
	return results, nil
}

// Who this device is to an erasure eraserId began, by §11.12's reconcile row: the eraser itself; another device of its
// member while it erases in the log; any device that erases there once it does not. False for a device of another
// member while the eraser erases.
func (self *RecordEraser) resumeRole(auth RecordAuthView, logId Id, eraserId Id) (IndexResumeRole, bool) {
	sidecarId := self.record.writer.sidecarId
	switch {
	case eraserId == sidecarId:
		return IndexResumeEraser, true
	case eraserId == (Id{}) || recordEraseAdmin(auth, eraserId, logId) != nil:
		return IndexResumeAny, true
	}
	memberId, ok := auth.Member(sidecarId)
	eraserMemberId, eraserOk := auth.Member(eraserId)
	if ok && eraserOk && memberId == eraserMemberId {
		return IndexResumeMember, true
	}
	return 0, false
}

// Installed on a private record before publication, for its selected
// vault only. Other logs keep their ordinary reader.
type recordPrivateEraseReads struct {
	logId     Id
	plan      func(context.Context, *RecordEraser, []Id) (*RecordErasePlan, error)
	reread    func(context.Context, *RecordEraser, *recordEraseJournal) ([]recordEraseRereadPoint, error)
	documents func(context.Context, *RecordEraser, Id, int) (*recordEraseDocumentReads, error)
	late      func(context.Context, *RecordEraser, Id, bool) (recordEraseLateRead, error)
}

// The private reads erasing has bound to logId, or nil.
func (self *RecordEraser) privateReads(logId Id) *recordPrivateEraseReads {
	self.record.stateLock.Lock()
	state, _ := self.record.erasing.(*recordErasing)
	self.record.stateLock.Unlock()
	if state != nil {
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		if reads := state.privateReads; reads != nil && reads.logId == logId {
			return reads
		}
	}
	return nil
}

// A dry run of args: what an erasure would take, nothing written. The same refusals as Erase but a person's
// confirmation, which comes after the person has seen this.
func (self *RecordEraser) Plan(ctx context.Context, args *RecordEraseArgs) (*RecordErasePlan, error) {
	if args == nil || len(args.EntryIds) == 0 || self.settings.EntryCount < len(args.EntryIds) {
		return nil, fmt.Errorf("%w: an erasure names 1 to %d entries", ErrRecordEraseInvalid, self.settings.EntryCount)
	}
	if args.HarnessAncestor && (args.Reason == RecordErasureReasonPerson || args.Reason == RecordErasureReasonModeration) {
		return nil, ErrRecordEraseUnconfirmed
	}
	writer := self.record.writer
	reader := self.record.reader
	auth := writer.auth()
	if err := recordEraseAdmin(auth, writer.sidecarId, args.LogId); err != nil && !self.joinsAdmins(auth, args) {
		return nil, err
	}
	if preview := self.privateReads(args.LogId); preview != nil {
		return preview.plan(ctx, self, args.EntryIds)
	}
	if err := reader.Sync(ctx, args.LogId); err != nil {
		return nil, err
	}
	index, err := self.indexOf(ctx, args.LogId)
	if err != nil {
		return nil, err
	}
	entries := reader.Entries(args.LogId)
	plan := &RecordErasePlan{LogId: args.LogId}
	for _, entryId := range args.EntryIds {
		entry, ok := reader.shownEntry(args.LogId, entryId)
		if !ok {
			plan.Missing = append(plan.Missing, entryId)
			continue
		}
		if entry.Header.Kind().Class() == RecordClassLog {
			return nil, fmt.Errorf("%w: entry %s", ErrRecordEraseLogClass, entryId)
		}
		item := &RecordErasePlanItem{
			EntryId: entryId, Kind: entry.Header.Kind(), TimeMillis: entry.Header.Header.GetTimeMillis(), CopyCount: len(entry.Copies),
			Erased: entry.State.KeyGone(),
		}
		if index != nil && entry.Kind() == RecordKindContext {
			item.KeptContextCount = recordEraseKeptContextCount(index.LogKind(), entries, entry, args.EntryIds)
		}
		plan.Items = append(plan.Items, item)
	}
	return plan, nil
}

// For a context entry, how many documents of its run's other entries keep the agent label and session ids it gave
// them (fields 9 and 11; DESIGN-DETAILS 15.2.8; QD-782): each copy a log of logKind indexes as an entry of its own, of
// the run's live entries the erasure does not name, in each stream where this entry is the run's first context entry in
// the fold's order. They keep them after the erasure, so a person who wants them gone erases those entries too.
func recordEraseKeptContextCount(logKind protocol.RepoKind, entries []*RecordReadEntry, context *RecordReadEntry, erasingEntryIds []Id) int {
	runId := context.Header.Header.GetRunId()
	if len(runId) != len(Id{}) {
		return 0
	}
	foldBefore := func(a *RecordReadEntry, b *RecordReadEntry) bool {
		if a.Header.Header.GetSeq() != b.Header.Header.GetSeq() {
			return a.Header.Header.GetSeq() < b.Header.Header.GetSeq()
		}
		return bytes.Compare(a.EntryId[:], b.EntryId[:]) < 0
	}
	inStream := func(entry *RecordReadEntry, streamSidecarId Id) int {
		count := 0
		for _, entryCopy := range entry.Copies {
			if entryCopy.StreamSidecarId == streamSidecarId {
				count += 1
			}
		}
		return count
	}
	count := 0
	streamIds := []Id{}
	for _, entryCopy := range context.Copies {
		if !slices.Contains(streamIds, entryCopy.StreamSidecarId) {
			streamIds = append(streamIds, entryCopy.StreamSidecarId)
		}
	}
	for _, streamSidecarId := range streamIds {
		first := true
		for _, entry := range entries {
			if entry.Header == nil || !bytes.Equal(entry.Header.Header.GetRunId(), runId) || entry.Kind() != RecordKindContext ||
				entry.EntryId == context.EntryId || entry.State.KeyGone() || inStream(entry, streamSidecarId) == 0 {
				continue
			}
			if foldBefore(entry, context) {
				first = false
			}
		}
		if !first {
			continue
		}
		for _, entry := range entries {
			if entry.Header == nil || !bytes.Equal(entry.Header.Header.GetRunId(), runId) || entry.EntryId == context.EntryId ||
				entry.State.KeyGone() || slices.Contains(erasingEntryIds, entry.EntryId) || !indexRecordIndexesEntry(logKind, entry.Kind()) {
				continue
			}
			count += inStream(entry, streamSidecarId)
		}
	}
	return count
}

// What an erasure would take: one item a named entry this device's reader holds.
type RecordErasePlan struct {
	LogId   Id
	Items   []*RecordErasePlanItem
	Missing []Id
}

// One entry an erasure would take, by its header alone.
type RecordErasePlanItem struct {
	EntryId    Id
	Kind       RecordKind
	TimeMillis int64
	// The copies whose keys the ERASE names, and whether an erasure took them already.
	CopyCount int
	Erased    bool
	// For a context entry in a format-2 log: the documents of its run's other entries that keep its agent label and
	// session ids (recordEraseKeptContextCount), which `ur record erase` names before it asks.
	KeptContextCount int
}

// What the format-2 index side of a network's record logs runs on.
type RecordEvsEraseIndexArgs struct {
	Client *EvsClient
	// The record's authorization state now (SidecarRecordArgs.Auth): the erasure set and index settings versions an
	// eraser counts are those a log's admin signed. Nil counts none, and every eraser's view reads its set as
	// unreadable, so no erasure lists anything (fail closed).
	Auth func() RecordAuthView
	// The index's format and its erasers' settings; nil for the defaults.
	IndexFormat *IndexFormatSettings
	IndexErase  *IndexEraseSettings
	// §5.4's erasure event as the index's part moves (Sidecar.raiseErasure); nil raises none.
	Events func(erasure *SidecarErasure)
}

// The format-2 index side of a network's record logs over its EvsClient (RecordEraseIndexOpen): in the format2 gate,
// for a vault, a team record or a `record` repo, the index's eraser on the log's ur/index, built as each erasure opens
// it, signing as this device, its K_ref and pad key from the repo's current key, and an erasure complete while its
// newest ERASE on the erasure ref says so. An explicitly closed gate allows format 1 erasure only on a format 1 repo
// without a companion index. A migrated repo waits for the gate to reopen before erasure can proceed.
func NewRecordEvsEraseIndex(args *RecordEvsEraseIndexArgs) (RecordEraseIndexOpen, error) {
	if args == nil || args.Client == nil {
		return nil, fmt.Errorf("%w: a record's erase index needs an evs client", ErrRecordEraseIndexUnavailable)
	}
	format := args.IndexFormat
	if format == nil {
		format = DefaultIndexFormatSettings()
	}
	settings := args.IndexErase
	if settings == nil {
		settings = DefaultIndexEraseSettings()
	}
	client := args.Client
	return func(ctx context.Context, logId Id) (RecordEraseIndex, error) {
		repo := client.Repo(logId)
		kind, err := repo.repoKind()
		if err != nil {
			return nil, err
		}
		if !recordEraseIndexedKind(kind) {
			return nil, nil
		}
		admitted, known := client.Format2Gate()
		if !known {
			return nil, ErrRecordEraseIndexUnavailable
		}
		if admitted && client.format2Reader() == nil {
			return nil, ErrEvsFormatUnsupported
		}
		store := newIndexEvsStore(repo, nil, true)
		refId, err := store.refId(ctx)
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		if !admitted {
			// A rollback closes admission without reverting a migrated repo or its existing index.
			listing, err := repo.ListRefs(ctx, nil)
			if err != nil {
				return nil, err
			}
			if listing.Format != EvsRepoFormat1 {
				return nil, ErrRecordEraseIndexUnavailable
			}
			head, err := repo.readHeadAlone(ctx, refId, true)
			if err != nil {
				return nil, err
			}
			if head.Version != 0 {
				return nil, ErrRecordEraseIndexUnavailable
			}
			return nil, nil
		}
		repoKey, err := client.args.Gkm.CurrentRepoKey(ctx, logId)
		if err != nil {
			return nil, err
		}
		refKey, err := indexRefKey(repoKey)
		if err != nil {
			return nil, err
		}
		padKey, err := indexNewPadKey(repoKey)
		if err != nil {
			return nil, err
		}
		identity := client.args.Identity()
		if identity == nil {
			return nil, ErrEvsNoConfig
		}
		auth := args.Auth
		return recordNewEraseIndex(&recordEraseIndexArgs{
			store: store, eraseStore: store, repoId: logId, refId: refId, logKind: kind,
			isAdmin: func(file *indexFileVersion) bool {
				if auth == nil {
					return false
				}
				view := auth()
				return view != nil && view.Admins(logId, file.signerSidecarId)
			},
			format: format, settings: settings, eraser: identity.SidecarId,
			complete: func(ctx context.Context, erasureIds []Id) (map[Id]bool, error) {
				erasures, err := repo.ReadErasures(ctx, 0)
				if err != nil {
					return nil, err
				}
				return recordEraseCompleteByNewest(evsErasuresJudged(erasures), (*EvsErasure).completionState), nil
			},
			refKey: refKey, padKey: padKey, events: args.Events, clock: client.clock, log: client.log,
		})
	}, nil
}

// Whether a rewrite ran to its end with nothing left to rewrite and no ERASE of it saying complete: not waiting, its
// list proven whole, and the erasure not complete already.
func recordEraseRewriteEndedUnsaid(rewritten *IndexRewriteResult) bool {
	if rewritten == nil || rewritten.Completed || rewritten.Unproven {
		return false
	}
	return rewritten.Erasure == nil || (rewritten.Erasure.State != SidecarErasureWaiting && rewritten.Erasure.State != SidecarErasureDone)
}

// Whether a log of kind holds the record class's documents, which a record erasure's CUT lists.
func recordEraseIndexedKind(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_TEAM_RECORD, protocol.RepoKind_REPO_KIND_RECORD:
		return true
	}
	return false
}

// The erasures whose newest ERASE says complete (the file header's complete row), from erases, every ERASE of the
// erasure ref oldest first. A stray completion has no effect on an earlier state.
func recordEraseCompleteByNewest[T any](erases []T, state func(T) (id Id, complete bool, applies bool)) map[Id]bool {
	complete := map[Id]bool{}
	for _, erase := range erases {
		id, done, applies := state(erase)
		if !applies {
			continue
		}
		if done {
			complete[id] = true
		} else {
			delete(complete, id)
		}
	}
	return complete
}

// What one log's index side is built on: the index's stores and judges, and the erasure ref's newest word on each
// erasure.
type recordEraseIndexArgs struct {
	store      indexRefStore
	eraseStore indexEraseStore
	repoId     Id
	// ur/index's own id.
	refId   Id
	logKind protocol.RepoKind
	isAdmin func(file *indexFileVersion) bool
	format  *IndexFormatSettings
	// Nil takes DefaultIndexEraseSettings.
	settings *IndexEraseSettings
	eraser   Id
	// Which erasures are complete by their newest ERASE.
	complete func(ctx context.Context, erasureIds []Id) (map[Id]bool, error)
	refKey   []byte
	// Nil refuses a re-entry that would merge inside its push.
	padKey *indexPadKey
	events func(erasure *SidecarErasure)
	clock  Clock
	log    Logger
}

// One log's index side: the index's eraser on the log's ur/index with the log's K_ref and kind.
type recordEraseIndex struct {
	*IndexEraser
	refKey  []byte
	logKind protocol.RepoKind
}

var _ RecordEraseIndex = (*recordEraseIndex)(nil)

// The index side of args, its eraser reading an erasure's progress through recordEraseNewestStore.
func recordNewEraseIndex(args *recordEraseIndexArgs) (*recordEraseIndex, error) {
	if args == nil || args.store == nil || args.eraseStore == nil || len(args.refKey) == 0 || !recordEraseIndexedKind(args.logKind) {
		return nil, ErrRecordEraseIndexUnavailable
	}
	var padKey func(ctx context.Context) (*indexPadKey, error)
	if args.padKey != nil {
		padKey = func(ctx context.Context) (*indexPadKey, error) { return args.padKey, nil }
	}
	eraser, err := indexNewEraser(&indexEraserArgs{
		store: args.store, eraseStore: &recordEraseNewestStore{indexEraseStore: args.eraseStore},
		repoId: args.repoId, refId: args.refId, repoKind: args.logKind, companion: true, isAdmin: args.isAdmin,
		format: args.format, settings: args.settings, eraser: args.eraser, complete: args.complete,
		refKey: args.refKey, tables: indexLinkedTables(), mayMerge: func() bool { return true }, padKey: padKey,
		events: args.events, clock: args.clock, log: args.log,
	})
	if err != nil {
		return nil, err
	}
	return &recordEraseIndex{IndexEraser: eraser, refKey: bytes.Clone(args.refKey), logKind: args.logKind}, nil
}

// See RecordEraseIndex.
func (self *recordEraseIndex) LogKind() protocol.RepoKind {
	return self.logKind
}

// See RecordEraseIndex.
func (self *recordEraseIndex) DocKey(refId Id, name []byte) ([indexIdByteCount]byte, error) {
	return indexDocKey(self.refKey, refId, name, 0)
}

// The index's eraser store with an erasure read complete only while its newest ERASE says so (the file header's
// complete row): a late copy's ERASE, which does not, opens an erasure an earlier ERASE completed, so its rewrite
// runs and no resume reads it done.
type recordEraseNewestStore struct {
	indexEraseStore
}

// See indexEraseStore: the erasure's progress, every ERASE's complete taken back where its newest does not say so.
func (self *recordEraseNewestStore) Progress(ctx context.Context, erasureId Id) (*indexEraseProgress, error) {
	progress, err := self.indexEraseStore.Progress(ctx, erasureId)
	if err != nil || len(progress.erases) == 0 || progress.erases[len(progress.erases)-1].complete {
		return progress, err
	}
	reopened := &indexEraseProgress{closures: progress.closures, completionKey: progress.completionKey}
	for _, erased := range progress.erases {
		copied := *erased
		copied.complete = false
		reopened.erases = append(reopened.erases, &copied)
	}
	return reopened, nil
}

// An index an erasure another device began is taken up on (ResumeOthers): in parts, and asking find for the erasure's
// documents only once the erasure is this device's to go on with, since what tells them reads the whole index.
type recordEraseTakenIndex struct {
	RecordEraseIndex
	documentCount int
	find          func(ctx context.Context, fenced bool) ([]*IndexCutDocument, error)
}

// See RecordEraseIndex.
func (self *recordEraseTakenIndex) Resume(ctx context.Context, args *IndexResumeArgs) (*IndexResumeResult, error) {
	taken := *args
	taken.DocumentCount, taken.Find = self.documentCount, self.find
	return self.RecordEraseIndex.Resume(ctx, &taken)
}
