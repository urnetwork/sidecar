//go:build !ios_extension

// RecordStreams over a network's EvsClient (RECORD-M3-12; D-EVS-10, D-EVS-11, R-EVS-11, D-MCP-6): the record's narrow
// surface of evs (record_seam.go) bound to real streams, deposit refs and the erasure ref, so the record's writer,
// reader, ingester, receipts and eraser reach evs with nothing of evs in their own code.
//
//	stream    a writer's stream is its owned ref ur/<sidecar_id>/record, <sidecar_id> as Id.String() as in every ur/
//	          name (RecordStreamRefName, through EvsOwnedRefName; QD-926, QD-485), whose id is that name under K_ref,
//	          so a reader derives any writer's, and a requester a decider's from decider_sidecar_id; a push is
//	          EvsRepo.BuildStreamPush and PostStreamPush (evs_stream_append.go), its entry files at the paths the caller
//	          names, each entry and body read from the push's blob as BuildStreamPush takes it, never whole (owner
//	          decision 815), and its slot object the caller's rows; a push for another writer's stream is REF_MODE
//	          here, as evs answers another's owned ref, so no binding squats on a stream's id before its writer's
//	          first push
//	rows      a slot row is plaintext key || salt, 64 B (RECORD.md section 5.2), which the binding wraps under fek_g
//	          of the push's generation as EVS-FORMAT.md's 104 B record slot row block (QD-739), one slot key a row
//	          at its key_index, and a slot read opens again under fek of each key's generation; so an ERASE of
//	          (slot, key_index) destroys the entry's key and salt together, and neither rides in the entry file.
//	          Rows of another width, or past 64, or whose indexes do not ascend, are refused before anything is
//	          journaled or sent, and a slot key that is not such a block, or does not open, refuses the slot read
//	journal   a built push, deposit or ERASE is kept in the store under its push id before its first post, so a retry
//	          of that push id, after a kill or an answer that never came, sends the same bytes and evs answers it as
//	          that statement (I-EVS-3); a remote Community attempt names its verified holder and Genesis, and
//	          sending waits for pending revocations. The same push id with other content is PUSH_ID_REUSED, as evs
//	          would answer it. A record is kept JournalKeep, past what evs remembers of a push id, then dropped at the
//	          next journal write of its repo. One made at this device's own store or the hosted one, which that store
//	          refused as moving or this device could not reach or left before it was sent, is dropped at once: nothing
//	          took it, and the store's next holder gets the push built anew under the same push id (record_queue.go)
//	pin       each push declares its evs client's newest verified pin, which must be at or above the caller's, or the
//	          build is refused with ErrEvsStreamPinBehind and nothing is sent: see RecordStreamPush.AuthPin
//	deposits  a deposit seals once under the caller's push id and deposit id, as EvsRepo.Deposit seals each attempt
//	          (evs_deposit.go), its batch one file; the head a 200 or a BASE_STALE carries is kept, so the caller's
//	          rebuilt deposit seals on it; every refusal goes back, since a rebuilt deposit takes new ids, and so does
//	          a drop key that waits for a rotation (ErrGkmWait), which no other log's push may wait for. A read lends
//	          each standing deposit's batch to its visit as evs's read holds it, one at a time (owner decision 815)
//	consume   EvsRepo.Consume, whose own journal sends a CONSUME again after a kill: its push id is the client's, not
//	          the caller's, it consumes the deposits that stand, and one naming none that stands is PATH_CONFLICT
//	erase     an ERASE under the caller's push id through POST .../slots/delete (evs_erase.go's buildErase), its note
//	          the erasure id, whether it completes the erasure, and the caller's bytes, sealed with the push's
//	          metadata (QD-682), the ERASE creating nothing on the erasure ref; NOTHING_TO_ERASE is evs's recorded
//	          answer
//	read      a stream's statements walked and verified from its first; each push's payload read for its changes and
//	          new slots, each entry file rebuilt and checked against its sealed fields, and its path found from its
//	          tokens (below); the push's slot object is the one new slot that no entry's chain names. A version that
//	          creates no entry file, a BASE's, is left out, and so is an entry file a later BASE removed, where that
//	          BASE counts by an ERASE's rule (evs_erase_judged.go): a removed device's key signs one at an old pin
//	          still, so an entry that one removed is read like any other while its key stands. Each entry
//	          is the blob its rebuild made, the read's files sharing one budget, handed on unread for its reader to
//	          close (record_seam.go's file header; owner decision 815)
//	writer    on cold direct recovery, walk the same signed history a page at a time and spill statements and checked
//	          changes for both passes (record_evs_writer_history.go). The writer opens one surviving entry at a time.
//	          Counter recovery alone never opens a file. Neither operation returns a stream version list.
//	erased    an entry file whose key a committed ERASE destroyed before any BASE removed it reads as erased
//	          (ErrEvsErased, no alarm), judged on the ERASEs read after its slot by the one judge every key gone in the
//	          read shares (evs_read_erased.go): nothing of it is left to give, so it is left out as a removed one is,
//	          and the version with it once nothing else stands, and the record reads past it, as it reads past an
//	          entry the fake's RemoveStreamEntries took; a key gone that no ERASE names is one evs withheld, which
//	          alarms tamper and refuses the read. No record eraser destroys an entry file's own key (they name body
//	          rows), so its header goes with it only by an ERASE outside the record, and the reader reads the hole as
//	          a gap (QD-1157, question erased-version-readers-record-entry-header-erased, option 1)
//	replay    every push's changes held again, with their entry versions, to the creates-only rule as
//	          EvsVerifier.VerifyPayloadRefRules judges a payload (QD-722), against the stream's directories as a
//	          replay of its pushes from the first holds them: each by its plaintext path, so a path epoch's new tokens
//	          change nothing, at its newest version. So a directory's delta adds rows only, on that version, to a path
//	          standing as a directory; no directory is created twice; and no file lands where the stream keeps a
//	          directory. A read continues the replay its stream's last read left, on the same history, kept for
//	          StreamReplayCount streams; else it replays from the first push, reading each push's payload once. Its
//	          signed history is read on from there too, not from its start (record_evs_walk.go)
//	found     Streams walks a stream it has not read at its head, every statement verified, and the read of it that
//	          follows takes that walk at the same head rather than asking for and checking each statement again,
//	          within StreamWalkByteCount of statements; past it, at another head, or once the config log has moved,
//	          whose revocations every statement is judged by, the read walks for itself, on from its own last walk where
//	          it can (record_evs_walk.go)
//	quiet     a stream that the listing gives at the head Streams verified last costs no request of its own, so a look at
//	          a repo nobody pushed to is one listing, however many devices write there (listedUnchanged)
//	ahead     a stream with a push pinned past this device's config state is answered up to that push, and says so
//	          (record_evs_ahead.go)
//	parts     a reader's sync takes a stream StreamPartPushCount pushes at a time (readStreamParts): the signed history
//	          through the head is verified first, each part's pushes are replayed and rebuilt before it is given, and the
//	          replay is kept as far as the last part, so a sync that is canceled loses the part it was in and no more
//	counter   a token path's names are section 5.2's e/<n div 4,194,304>/<(n div 2,048) mod 2,048>/<n>: the level and
//	          leaf directories are found once each by trying their names under the push epoch's K_path, at most
//	          StreamLevelCount and 2,048 tries, and n by trying the leaf's 2,048 names, each once and kept while the
//	          read is at the leaf: a push gives its files in their tokens' order, which tells nothing of their
//	          counters', so a search begun anew for each would try half a leaf for it. DESIGN-COMPUTE §24.5's s/<n> body
//	          files are found the same way under s/, and any other path is refused as before; ReadBody, given the path,
//	          makes its tokens and tries none
//	together  a push's entry files are rebuilt StreamTogetherCount at a time, the ranges of their segments and their
//	          slots asked for in one round: they lie in one segment and share the push's slot, and a round for each
//	          read a run of 500 helpers in minutes
//	bodies    a body file at s/<n> is listed by its path, never read during a sync (CTXH-M11-02): ReadBody fetches one,
//	          walking and verifying the stream as a read does and rebuilding only that file from its version's payload,
//	          into the blob it hands on; a fetch of many walks a stream once (record_evs_bodies.go)
//	hints     Subscribe leases the whole repo (EvsRepo.Subscribe) and listens to the client's verified changes. A new
//	          vault waits for its GKM view and reader key. This binding's own commits call the callbacks too, each with
//	          no lock held
//	away      on Community a store's holder may be another device (D-RECORD-16): a post that finds it offline
//	          (ErrEvsHolderOffline, §11.11) goes back at once, as EvsClient's retries take it, rather than after
//	          PushRetryCount tries a second apart; its journal stands, so the writer's plan, kept and sent again under
//	          its push id once the holder answers, burns no seq and raises no alarm (record_writer.go's away row)
//	merge     a vault merge's stream (RecordMergeStreams) is one more owned ref of its ingester's, pushed, replayed and
//	          read as a writer's own is, and its waiting deposits are files of this device's (record_evs_merge.go)
//
// Every refusal of evs comes back as *RecordStreamRefusal with evs's code and whether evs recorded it; rows refused
// before sending, a pin behind, an unreachable evs or a gkm failure come back as they are. On desktop and mobile
// legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The journal's own format values.
const (
	recordEvsJournalDirectory = "evs-journal/"
	// Sorts after timestamped journals and stays until an upgraded writer plan settles.
	recordEvsJournalQueued  = "queued"
	recordEvsJournalVersion = 1
	recordEvsJournalPush    = "push"
	recordEvsJournalDeposit = "deposit"
	recordEvsJournalErase   = "erase"
	// a stream's ref name after its writer's ur/<Id.String()>/, the dashed id every ur/ name spells (QD-926, QD-485)
	recordStreamRefNameRest = "record"
	// the newest repo/ format whose streams this binding reads (§11.6's format row): format 2's, where a log's
	// streams stay creates-only pushes with their slot, as format 1's are, beside the versionless files the team
	// directory's cards ref gains (§16.11's ref cards row); repo/'s own constant lives off the sidecar_http leg
	evsRecordStreamsFormat = 2
	// the digests' labels
	recordEvsPushDigestLabel    = "urnetwork-sidecar-v1/record-stream-push\x00"
	recordEvsDepositDigestLabel = "urnetwork-sidecar-v1/record-stream-deposit\x00"
	recordEvsEraseDigestLabel   = "urnetwork-sidecar-v1/record-stream-erase\x00"
)

// Holds a push's rows to the file header's rows row before anything is read or sent: 1 to SlotMaxKeyCount rows of
// RECORD.md section 5.2's 64 B, their key indexes ascending below SlotMaxKeyCount.
func checkRecordSlotRows(rows []*RecordSlotRow) error {
	format := DefaultEvsFormatSettings()
	if len(rows) == 0 || format.SlotMaxKeyCount < len(rows) {
		return fmt.Errorf("%w: a slot of %d rows", ErrRecordDraftInvalid, len(rows))
	}
	for i, row := range rows {
		if len(row.Row) != RecordSlotRowByteCount {
			return fmt.Errorf("%w: a slot row of %d bytes", ErrRecordDraftInvalid, len(row.Row))
		}
		if uint64(format.SlotMaxKeyCount) <= uint64(row.KeyIndex) || (0 < i && row.KeyIndex <= rows[i-1].KeyIndex) {
			return fmt.Errorf("%w: slot rows whose key indexes do not ascend below %d", ErrRecordDraftInvalid, format.SlotMaxKeyCount)
		}
	}
	return nil
}

// The slot keys rows become under fek: each row's 104 B record slot row block at its key_index, of fek's generation.
func wrapRecordSlotRows(fek *EvsFekKey, rows []*RecordSlotRow) ([]*protocol.EvsSlotKey, error) {
	if err := checkRecordSlotRows(rows); err != nil {
		return nil, err
	}
	slotKeys := make([]*protocol.EvsSlotKey, 0, len(rows))
	for _, row := range rows {
		wrapped, err := EvsWrapRecordSlotRow(fek, row.Row)
		if err != nil {
			return nil, err
		}
		slotKeys = append(slotKeys, &protocol.EvsSlotKey{KeyIndex: row.KeyIndex, Generation: fek.Generation(), Wrapped: wrapped})
	}
	return slotKeys, nil
}

// The rows a slot object's live keys hold, each opened under fek of its own generation, which fekOf gives. A key
// that is no record slot row block, or does not open, refuses the whole slot as ErrEvsSealInvalid: no honest writer
// stores one, and a reader that took the rest would read a slot evs changed.
func openRecordSlotRows(slot *protocol.EvsSlotObject, fekOf func(generation uint64) (*EvsFekKey, error)) ([]*RecordSlotRow, error) {
	rows := make([]*RecordSlotRow, 0, len(slot.GetKeys()))
	for _, slotKey := range slot.GetKeys() {
		fek, err := fekOf(slotKey.GetGeneration())
		if err != nil {
			return nil, err
		}
		row, err := EvsOpenRecordSlotRow(fek, slotKey)
		if err != nil {
			return nil, err
		}
		rows = append(rows, &RecordSlotRow{KeyIndex: slotKey.GetKeyIndex(), Row: row})
	}
	return rows, nil
}

// What the binding runs by.
type RecordEvsStreamsSettings struct {
	// How long a built push, deposit or ERASE stays journaled, so a retry of its push id sends the same statement:
	// past evs's batch records, which hold a push id's outcome 25 to 26 h (§11.8's pb/ row), so a retry within
	// evs's memory always finds its bytes. Non-positive keeps none past its own call.
	JournalKeep time.Duration
	// The most level directories a stream's e/ holds, which a counter's search tries: §11.7's bound under e/ that
	// RECORD.md section 5.2 keeps a stream within, 3,584. A format value.
	StreamLevelCount int
	// How many streams' replays of their directories the binding keeps between reads, so a later read continues one
	// from the version it reached rather than reading every push of the stream again; past it the stream read least
	// recently goes. A replay holds a few directories per 2,048 entries, and with it goes the walk of the signed
	// history, some KiB, of which the newest is kept as well (record_evs_walk.go). Non-positive keeps none, so every
	// read walks and replays its stream from the first push.
	StreamReplayCount int
	// About how many pushes a reader's sync takes from a stream at a time (readStreamParts). Each push costs requests of
	// its own, so a sync canceled in a long stream keeps every part it took, and the next goes on from there.
	// Non-positive reads a stream whole.
	StreamPartPushCount int
	// The most entry files of one push a read of a stream asks for at once, their chains held meanwhile. Below 2 each
	// is asked for by itself.
	StreamTogetherCount int
	// The most bytes of signed statements that discovery's walks wait in for the reads that follow it: a stream past
	// it is walked again by its read. Non-positive keeps none, so every read walks for itself.
	StreamWalkByteCount int64
	// How long the repo's listing a read of its streams made serves the merge streams' read after it, once, so a
	// reader's sync lists the refs once. Non-positive lists them for each.
	MergeListingKeep time.Duration
}

// 48 h of journal, past evs's 26 h, section 5.2's 3,584 level directories, 1,024 streams' replays, some MiB of
// directories at most, 16 MiB of walked statements, some 4,000 pushes, waiting between a discovery and its reads, and
// 10 s of a listing.
func DefaultRecordEvsStreamsSettings() *RecordEvsStreamsSettings {
	return &RecordEvsStreamsSettings{
		JournalKeep:       48 * time.Hour,
		StreamLevelCount:  3584,
		StreamReplayCount: 1024,
		// at 2 requests a push and 50 ms each, under 2 s of reading
		StreamPartPushCount: 16,
		// a request names 64 ranges
		StreamTogetherCount: 64,
		StreamWalkByteCount: 16 * 1024 * 1024,
		MergeListingKeep:    10 * time.Second,
	}
}

// What the binding runs on.
type RecordEvsStreamsArgs struct {
	Client *EvsClient
	// Where built pushes are journaled: the record component's sealed directory, or a directory under it.
	Store    SidecarStore
	Settings *RecordEvsStreamsSettings
}

// RecordStreams over an EvsClient. See the file header.
type RecordEvsStreams struct {
	client   *EvsClient
	store    SidecarStore
	settings *RecordEvsStreamsSettings

	stateLock sync.Mutex
	// each repo's callbacks, by subscription
	repoIdSubscribers map[Id]map[uint64]func(repoId Id)
	subscriberCount   uint64
	// the leases and listeners each repo's first subscriber started, ended with its last
	repoIdHints map[Id]func()
	// each stream's replay as its newest read left it, the newest walk of its signed history (record_evs_walk.go), and
	// the count of reads that orders both for eviction
	streamKeyReplays map[recordStreamKey]*recordStreamReplay
	streamKeyWalks   map[recordStreamKey]*recordStreamWalk
	replayReadCount  uint64
	// each stream's walk that a discovery made and no read has taken yet
	streamKeyFoundWalks map[recordStreamKey]*recordStreamFoundWalk
	// each vault's listing that Streams made, until its merge streams' read takes it (record_evs_merge.go)
	repoIdListings map[Id]*recordEvsListing
	// what the last look for each merge stream's close found, the merge streams of this sidecar's that this binding saw
	// open and may push to, and the stream each ref was found to be
	mergeKeyCloses  map[recordStreamKey]*recordEvsMergeLook
	mergeRefIdOpen  map[Id]bool
	refMergeStreams map[recordEvsRef]recordEvsMergeName

	// one merge deposit, CONSUME, push, close or vouch at a time, held while it posts, so nothing lands between a merge
	// stream's head and its close
	mergeLock sync.Mutex
}

// A binding on args.
func NewRecordEvsStreams(args *RecordEvsStreamsArgs) (*RecordEvsStreams, error) {
	if args == nil || args.Client == nil || args.Store == nil {
		return nil, fmt.Errorf("%w: record streams need an evs client and a store", ErrRecordDraftInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultRecordEvsStreamsSettings()
	}
	return &RecordEvsStreams{
		client:              args.Client,
		store:               args.Store,
		settings:            settings,
		repoIdSubscribers:   map[Id]map[uint64]func(repoId Id){},
		repoIdHints:         map[Id]func(){},
		streamKeyReplays:    map[recordStreamKey]*recordStreamReplay{},
		streamKeyWalks:      map[recordStreamKey]*recordStreamWalk{},
		streamKeyFoundWalks: map[recordStreamKey]*recordStreamFoundWalk{},
		repoIdListings:      map[Id]*recordEvsListing{},
		mergeKeyCloses:      map[recordStreamKey]*recordEvsMergeLook{},
		mergeRefIdOpen:      map[Id]bool{},
		refMergeStreams:     map[recordEvsRef]recordEvsMergeName{},
	}, nil
}

// A writer's stream's ref name: ur/<sidecar_id>/record in ASCII, <sidecar_id> as Id.String(), 36 characters in the
// 8-4-4-4-12 form, as in every ur/ name (QD-926, QD-485; ids in paths inside a repo stay 32 lowercase hex, QD-298).
// It is the owned ref name EvsOwnedRefName gives, so the writer naming its own stream, a requester deriving a
// decider's from decider_sidecar_id, and the planner and EvsOwnedRefOwner reading the owner from it all take one
// text, and the ref's id under K_ref is one for all.
func RecordStreamRefName(sidecarId Id) []byte {
	return EvsOwnedRefName(sidecarId, recordStreamRefNameRest)
}

// This sidecar, or ErrSidecarNoIdentity once its keychain holds none, as after a lock, a sign-out or the app's end, which
// a push still under way can meet. What it carries is not written and not refused: its journal keeps it.
func (self *RecordEvsStreams) sidecarId() (Id, error) {
	identity := self.client.args.Identity()
	if identity == nil {
		return Id{}, fmt.Errorf("record streams: %w: %w", ErrEvsNoConfig, ErrSidecarNoIdentity)
	}
	return identity.SidecarId, nil
}

// evs's refusal as the seam's, any other error as it is. Recorded is evs's own word on a retry, and a code a record
// holds on a first answer, since evs records such a refusal before it answers and says so only to a retry (§11.8's
// refuse row).
func recordEvsRefusal(err error) error {
	if errors.Is(err, errEvsQueueFirst) || errors.Is(err, errEvsQueueStoreChanged) {
		return err
	}
	if evsError, ok := EvsErrorOf(err); ok && evsError.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
		return &RecordStreamRefusal{
			Code: evsError.Code, Recorded: evsError.Recorded || EvsRefusalRecordable(evsError.Code), holderFull: evsError.storeFull(),
		}
	}
	return err
}

// Only the writer pump hands its exact request to the shared queue. A receipt made during a read, even one
// using the same context, still has its own journal and must receive an immediate answer.
type recordEvsDispatchKey struct{}

// A push the queue dispatches for one repo and push id, carried in the context: whether it must be replayed, and how to
// post it.
type recordEvsDispatch struct {
	repoId     Id
	pushId     Id
	mustReplay bool
	post       func(context.Context, *recordEvsJournal, *protocol.EvsPushRequest) (*protocol.EvsPushReply, error)
}

// The dispatch ctx carries for repoId's push pushId, or nil.
func recordDispatchOf(ctx context.Context, repoId, pushId Id) *recordEvsDispatch {
	dispatch, _ := ctx.Value(recordEvsDispatchKey{}).(*recordEvsDispatch)
	if dispatch == nil || dispatch.repoId != repoId || dispatch.pushId != pushId {
		return nil
	}
	return dispatch
}

// One built push, deposit or ERASE, journaled under its push id.
type recordEvsJournal struct {
	Version   int      `json:"version"`
	Kind      string   `json:"kind"`
	PushId    Id       `json:"push_id"`
	Digest    []byte   `json:"digest"`
	RefId     Id       `json:"ref_id"`
	Statement []byte   `json:"statement"`
	Payload   []byte   `json:"payload"`
	Receipts  [][]byte `json:"receipts,omitempty"`
	TimeMs    int64    `json:"time_ms"`
	// The verified holder and Genesis that received this attempt, for a remote Community store.
	Source *evsCacheStoreRef `json:"source,omitempty"`
	// Process-local: whether evs may have taken a post of it, true of every one read back, which an earlier call may have sent.
	mayHaveLanded bool
}

// Keeps network calls on one endpoint and returns the durable source for a remote Community mutation.
func (self *RecordEvsStreams) bindJournalSource(ctx context.Context) (context.Context, *evsCacheStoreRef, error) {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	endpoint, err := self.client.http.endpointFor(ctx)
	if err != nil {
		return ctx, nil, err
	}
	if _, remote := self.client.cacheHolderOf(endpoint); !remote {
		return ctx, nil, nil
	}
	source, err := self.client.queueSource(endpoint)
	if err != nil {
		return ctx, nil, err
	}
	return ctx, &source, nil
}

// Makes the verified source available to the receipt's local journal and deduplication.
func (self *RecordEvsStreams) bindReceiptStore(ctx context.Context) (context.Context, recordReceiptStore, error) {
	ctx, source, err := self.bindJournalSource(ctx)
	if err != nil || source == nil {
		return ctx, recordReceiptStore{}, err
	}
	return ctx, recordReceiptStore{HolderId: source.HolderId, GenesisSha256: source.GenesisSha256}, nil
}

// Refuses to replay an attempt whose original remote store cannot be proved.
func (self *recordEvsJournal) checkSource(source *evsCacheStoreRef) error {
	if (self.Source == nil) != (source == nil) || (source != nil && !self.Source.sameStore(*source)) {
		return errEvsQueueStoreChanged
	}
	return nil
}

// checkSource at the endpoint ctx is bound to, whose source is source: an attempt made while another device held the store
// that this device holds itself now goes on here, a store that moved whole having kept its Genesis.
func (self *RecordEvsStreams) checkJournal(ctx context.Context, journal *recordEvsJournal, source *evsCacheStoreRef) error {
	err := journal.checkSource(source)
	if err != nil && source == nil && journal.Source != nil && self.heldHere(ctx, *journal.Source) {
		return nil
	}
	return err
}

// Whether the store ctx is bound to is this device's own and the one source names, which another device held then.
func (self *RecordEvsStreams) heldHere(ctx context.Context, source evsCacheStoreRef) bool {
	_, endpoint := self.client.http.withQueueEndpoint(ctx)
	if _, own := self.client.ownHolderOf(endpoint); !own {
		return false
	}
	held, err := self.client.queueSource(endpoint)
	return err == nil && held.sameStore(source)
}

// A repo's journal directory, and a push id's prefix in it: <repo>/<push>.<saved ms>, so a listing finds a push id's
// record and the records past JournalKeep.
func recordEvsJournalPrefix(repoId Id, pushId *Id) string {
	prefix := recordEvsJournalDirectory + hex.EncodeToString(repoId[:]) + "/"
	if pushId != nil {
		prefix += hex.EncodeToString(pushId[:]) + "."
	}
	return prefix
}

// The journaled record of pushId, nil for none.
func (self *RecordEvsStreams) readJournal(repoId Id, pushId Id) (*recordEvsJournal, error) {
	entries, err := self.store.List(recordEvsJournalPrefix(repoId, &pushId))
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	reader, err := self.store.Open(entries[len(entries)-1].Name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	journal := &recordEvsJournal{}
	if err := json.Unmarshal(content, journal); err != nil || journal.Version != recordEvsJournalVersion || journal.PushId != pushId {
		return nil, fmt.Errorf("%w: a record evs journal of push %s", ErrSidecarStoreFailed, pushId)
	}
	journal.mayHaveLanded = true
	return journal, nil
}

// Drops journal where err shows that no store took it: see the file header's journal row. One that stays is no harm, its
// push then waiting until the verified history shows whether it landed.
func (self *RecordEvsStreams) dropUntaken(repoId Id, journal *recordEvsJournal, err error) {
	unsent := errors.Is(err, errEvsQueueStoreChanged) || errors.Is(err, ErrEvsHolderOffline)
	if journal.mayHaveLanded || journal.Source != nil || !unsent && !evsQueueStoreCutover(err) {
		return
	}
	entries, listErr := self.store.List(recordEvsJournalPrefix(repoId, &journal.PushId))
	for _, entry := range entries {
		listErr = errors.Join(listErr, self.store.Remove(entry.Name))
	}
	if listErr != nil {
		self.client.log.Warningf("[record]a push that no store took stays journaled for log %s: %v", repoId, listErr)
	}
}

// Journals journal durably, then drops the repo's records past JournalKeep.
func (self *RecordEvsStreams) writeJournal(repoId Id, journal *recordEvsJournal) error {
	journal.Version = recordEvsJournalVersion
	content, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	nowMs := self.client.clock.Now().UnixMilli()
	directory := recordEvsJournalPrefix(repoId, nil)
	writer, err := self.store.Create(recordEvsJournalPrefix(repoId, &journal.PushId) + strconv.FormatInt(nowMs, 10))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	entries, err := self.store.List(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name, "."+recordEvsJournalQueued) {
			continue
		}
		dot := strings.LastIndexByte(entry.Name, '.')
		savedMs, parseErr := strconv.ParseInt(entry.Name[dot+1:], 10, 64)
		if dot < 0 || parseErr != nil || self.settings.JournalKeep <= time.Duration(nowMs-savedMs)*time.Millisecond {
			if err := self.store.Remove(entry.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// The journal's receipts as evs's messages.
func (self *recordEvsJournal) receipts() ([]*protocol.EvsUploadReceipt, error) {
	receipts := []*protocol.EvsUploadReceipt{}
	for _, receiptBytes := range self.Receipts {
		receipt := &protocol.EvsUploadReceipt{}
		if err := proto.Unmarshal(receiptBytes, receipt); err != nil {
			return nil, fmt.Errorf("%w: a journaled receipt", ErrSidecarStoreFailed)
		}
		receipts = append(receipts, receipt)
	}
	return receipts, nil
}

// Receipts as the journal keeps them.
func recordEvsJournalReceipts(receipts []*protocol.EvsUploadReceipt) ([][]byte, error) {
	receiptBytes := [][]byte{}
	for _, receipt := range receipts {
		encoded, err := proto.Marshal(receipt)
		if err != nil {
			return nil, err
		}
		receiptBytes = append(receiptBytes, encoded)
	}
	return receiptBytes, nil
}

// Each argument's length and bytes into a digest: a value's place stays fixed whatever its bytes.
func recordEvsDigestWrite(digest io.Writer, values ...[]byte) {
	for _, value := range values {
		digest.Write(binary.BigEndian.AppendUint32(nil, uint32(len(value))))
		digest.Write(value)
	}
}

// What a push names, so a retry of its push id is told from another statement under it: each entry and body hashed
// as it is read, a chunk at a time.
func recordEvsPushDigest(repoId Id, push *RecordStreamPush) ([]byte, error) {
	digest := sha256.New()
	digest.Write([]byte(recordEvsPushDigestLabel))
	recordEvsDigestWrite(digest, repoId[:], push.WriterSidecarId[:], push.SlotId[:])
	for _, row := range push.SlotRows {
		rowSha256 := sha256.Sum256(row.Row)
		recordEvsDigestWrite(digest, binary.BigEndian.AppendUint32(nil, row.KeyIndex), rowSha256[:])
	}
	for _, entry := range push.Entries {
		entryDigest := sha256.New()
		reader := entry.Entry.Reader()
		_, err := io.Copy(entryDigest, reader)
		reader.Close()
		if err != nil {
			return nil, err
		}
		recordEvsDigestWrite(digest, []byte(entry.Path), entryDigest.Sum(nil))
	}
	recordEvsDigestWrite(digest, binary.BigEndian.AppendUint64(nil, push.AuthPin.GetVersion()), push.AuthPin.GetChain())
	if 0 < len(push.Bodies) {
		// DESIGN-COMPUTE §24.5's body files; a push of none keeps the digest a journal of before them holds
		recordEvsDigestWrite(digest, []byte("bodies"))
		for _, body := range push.Bodies {
			bodyDigest := sha256.New()
			reader := NewBlobReader(body.Body)
			_, err := io.Copy(bodyDigest, reader)
			reader.Close()
			if err != nil {
				return nil, err
			}
			recordEvsDigestWrite(digest, []byte(body.Path), bodyDigest.Sum(nil))
		}
	}
	return digest.Sum(nil), nil
}

// Calls repoId's callbacks, with no lock held: a commit of this binding's is a hint (§11.10).
func (self *RecordEvsStreams) notify(repoId Id) {
	callbacks := func() []func(repoId Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		callbacks := []func(repoId Id){}
		for _, callback := range self.repoIdSubscribers[repoId] {
			callbacks = append(callbacks, callback)
		}
		return callbacks
	}()
	for _, callback := range callbacks {
		callback(repoId)
	}
}

// The routes a journaled push posts to, and the scope each takes.
const (
	recordEvsPushRoute           = "POST /evs/v1/repos/{repo_id}/push"
	recordEvsSlotsDeleteRoute    = "POST /evs/v1/repos/{repo_id}/slots/delete"
	recordEvsPushPathRest        = "/push"
	recordEvsSlotsDeletePathRest = "/slots/delete"
)

// Posts journal's bytes to route under scope until evs answers anything but a 503, a 429 WAIT or nothing at all,
// each such answer's retry_after waited, the read wait when it names none, at most PushRetryCount times and each at
// most PushRetryMaxWait: §11.8's retry row, but for a quota's 429, RESOURCE_EXHAUSTED, which goes back at once,
// since a receipt that cannot land refuses its read now (§16.8) and a stream push's wait is its writer's backoff.
func (self *RecordEvsStreams) post(ctx context.Context, repoId Id, route string, pathRest string, scope string, journal *recordEvsJournal) (*protocol.EvsPushReply, error) {
	ctx, source, err := self.bindJournalSource(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.checkJournal(ctx, journal, source); err != nil {
		return nil, err
	}
	receipts, err := journal.receipts()
	if err != nil {
		return nil, err
	}
	request := &protocol.EvsPushRequest{Statement: journal.Statement, Payload: journal.Payload, Receipts: receipts}
	if dispatch := recordDispatchOf(ctx, repoId, journal.PushId); dispatch != nil {
		return dispatch.post(ctx, journal, request)
	}
	call := &evsCall{
		route:  route,
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(repoId) + pathRest,
		repoId: repoId,
		role:   scope,
		body:   request,
	}
	settings := self.client.settings
	for attempt := 0; ; attempt += 1 {
		if err := self.client.checkQueuedSend(ctx); err != nil {
			return nil, err
		}
		reply := &protocol.EvsPushReply{}
		err := self.client.http.callMessage(ctx, call, reply)
		if err == nil {
			return reply, nil
		}
		journal.mayHaveLanded = journal.mayHaveLanded || evsPushMayHaveCommitted(err)
		if ctx.Err() != nil || errors.Is(err, ErrEvsUnauthorized) || errors.Is(err, ErrEvsReplyInvalid) ||
			errors.Is(err, ErrEvsHolderOffline) || errors.Is(err, errEvsQueueStoreChanged) || errors.Is(err, errEvsQueueFirst) ||
			settings.PushRetryCount <= attempt {
			// the holder away: the caller's plan waits for it (the file header's away row)
			return nil, err
		}
		wait := settings.ReadRetryWait
		if evsError, ok := EvsErrorOf(err); ok {
			if (!evsError.RefusesNothing() && !evsError.OutcomeUnknown) || evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED {
				return nil, err
			}
			if 0 < evsError.RetryAfter {
				wait = evsError.RetryAfter
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.client.clock.After(min(wait, settings.PushRetryMaxWait)):
		}
	}
}

// Commits push to this sidecar's own stream of repoId: see the file header's stream, rows, journal and pin rows.
func (self *RecordEvsStreams) Append(ctx context.Context, repoId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	if push == nil || push.AuthPin == nil || !push.Carries() {
		return nil, fmt.Errorf("%w: a stream push of no entry, body or pin", ErrRecordDraftInvalid)
	}
	sidecarId, err := self.sidecarId()
	if err != nil {
		return nil, err
	}
	if push.WriterSidecarId != sidecarId {
		// another's owned ref, as evs answers it (§11.8's refs table)
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE}
	}
	return self.appendTo(ctx, repoId, RecordStreamRefName(push.WriterSidecarId), nil, push)
}

// Commits push to refName, an owned ref of this sidecar's, under its push id. mergeId, nil for a record stream, tells a
// merge stream's push from another of the same content.
func (self *RecordEvsStreams) appendTo(ctx context.Context, repoId Id, refName []byte, mergeId *Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	// held bodies going alone bring no key row, each opened with the row its entry's push made, so no slot; nor does a
	// merge's push of headers alone, which nothing opens
	slotless := len(push.Entries) == 0 || (mergeId != nil && len(push.SlotRows) == 0)
	if len(push.Entries) == 0 {
		if len(push.SlotRows) != 0 || push.SlotId != (Id{}) {
			return nil, fmt.Errorf("%w: a slot for a push of no entry", ErrRecordDraftInvalid)
		}
	} else if !slotless {
		if err := checkRecordSlotRows(push.SlotRows); err != nil {
			return nil, err
		}
	}
	for _, entry := range push.Entries {
		if entry == nil || entry.Entry == nil {
			return nil, fmt.Errorf("%w: a stream entry with no content", ErrRecordDraftInvalid)
		}
	}
	for _, body := range push.Bodies {
		if body == nil || body.Body == nil {
			return nil, fmt.Errorf("%w: a body file with no content", ErrRecordDraftInvalid)
		}
	}
	ctx, source, err := self.bindJournalSource(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.client.checkQueuedSend(ctx); err != nil {
		return nil, err
	}
	repo := self.client.Repo(repoId)
	digest, err := recordEvsPushDigest(repoId, push)
	if err != nil {
		return nil, err
	}
	if mergeId != nil {
		merged := sha256.Sum256(append(digest, mergeId[:]...))
		digest = merged[:]
	}
	journal, err := self.readJournal(repoId, push.PushId)
	if err != nil {
		return nil, err
	}
	dispatch := recordDispatchOf(ctx, repoId, push.PushId)
	if journal == nil {
		if dispatch != nil && dispatch.mustReplay {
			return nil, ErrEvsQueueContent
		}
		files := make([]*EvsStreamFile, 0, len(push.Entries)+len(push.Bodies))
		for _, entry := range push.Entries {
			files = append(files, &EvsStreamFile{Path: entry.Path, Content: entry.Entry.Reader(), Size: entry.Entry.Size()})
		}
		for _, body := range push.Bodies {
			if _, ok := RecordBodyPathCounter(body.Path); !ok {
				return nil, fmt.Errorf("%w: a body file at no body path", ErrRecordDraftInvalid)
			}
			files = append(files, &EvsStreamFile{Path: body.Path, Content: NewBlobReader(body.Body), Size: body.Body.Size()})
		}
		args := &EvsStreamPushArgs{
			RefName: refName,
			PushId:  push.PushId,
			Files:   files,
			AuthPin: push.AuthPin,
		}
		if !slotless {
			args.SlotId = push.SlotId
			args.SlotKeys = func(fek *EvsFekKey) ([]*protocol.EvsSlotKey, error) { return wrapRecordSlotRows(fek, push.SlotRows) }
		}
		built, err := repo.BuildStreamPush(ctx, args)
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		receipts, err := recordEvsJournalReceipts(built.Receipts)
		if err != nil {
			return nil, err
		}
		journal = &recordEvsJournal{
			Kind: recordEvsJournalPush, PushId: push.PushId, Digest: digest, RefId: built.RefId,
			Statement: built.Statement, Payload: built.Payload, Receipts: receipts, TimeMs: built.TimeMs, Source: source,
		}
		if dispatch == nil {
			if err := self.writeJournal(repoId, journal); err != nil {
				return nil, err
			}
		}
	} else if journal.Kind != recordEvsJournalPush || !bytes.Equal(journal.Digest, digest) {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED, Recorded: true}
	}
	reply, err := self.post(ctx, repoId, recordEvsPushRoute, recordEvsPushPathRest, evsScopeWrite, journal)
	if err != nil {
		self.dropUntaken(repoId, journal, err)
		return nil, recordEvsRefusal(err)
	}
	self.client.epochs.noteCommitted(repoId, journal.RefId, reply.GetVersion())
	self.notify(repoId)
	return &RecordStreamCommit{Version: reply.GetVersion(), TimeMillis: journal.TimeMs}, nil
}

// Every ref evs lists for the repo (GET .../refs), its word on each head: a caller that acts on one reads it verified.
func (self *RecordEvsStreams) listHeads(ctx context.Context, repoId Id) ([]*protocol.EvsHeadSummary, error) {
	reply := &protocol.EvsRefsReply{}
	err := self.client.http.callMessage(ctx, &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}/refs",
		method: http.MethodGet,
		path:   "/evs/v1/repos/" + evsUrlId(repoId) + "/refs",
		repoId: repoId,
		role:   evsScopeRead,
		retry:  true,
	}, reply)
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	if evsRecordStreamsFormat < reply.GetFormat() {
		return nil, fmt.Errorf("%w: a format-%d log's streams are past this build", ErrEvsFormatUnsupported, reply.GetFormat())
	}
	if !reply.GetAll() {
		return nil, fmt.Errorf("%w: incomplete record ref listing", ErrEvsReplyInvalid)
	}
	return reply.GetRefs(), nil
}

// The listed writer ids discover streams. Their versions come from the canonical, freshly verified refs, each as far as
// this device can judge it (record_evs_ahead.go), but for one that the listing gives as this device verified and pinned
// it last: its head read would answer that row again.
func (self *RecordEvsStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	heads, err := self.listHeads(ctx, repoId)
	if err != nil {
		return nil, err
	}
	self.keepListing(repoId, heads)
	// what the last discovery walked and no read took is older than what this one finds
	self.dropFoundWalks(repoId)
	repo := self.client.Repo(repoId)
	streams := []*RecordStreamHead{}
	for _, head := range heads {
		if head.GetRefKind() != protocol.EvsRefKind_EVS_REF_OWNED {
			continue
		}
		ownerId, err := IdFromBytes(head.GetOwnerSidecarId())
		if err != nil {
			return nil, fmt.Errorf("%w: a listed owned ref has no owner", ErrEvsReplyInvalid)
		}
		refId, err := repo.resolveRefId(ctx, RecordStreamRefName(ownerId), nil)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(head.GetRefId(), refId[:]) {
			// another ref of the owner's, which no stream is
			continue
		}
		// a look at the head needs its version alone, so it reads on from the newest walk: an unchanged ref costs no log
		streamKey := recordStreamKey{repoId: repoId, writerSidecarId: ownerId}
		start := self.savedWalk(streamKey)
		if self.listedUnchanged(repoId, refId, ownerId, start, head) {
			streams = append(streams, &RecordStreamHead{SidecarId: ownerId, Version: start.version, RefId: refId})
			continue
		}
		verified, _, err := self.streamHead(ctx, repo, refId, streamKey, start, true, nil)
		if err != nil {
			return nil, err
		}
		if verified.page {
			// waited for in vain: the streams after it are judged by the state as it stands
			ctx = withEvsPinWaitDeferral(ctx, &evsPinWaitDeferral{})
		}
		if verified.Version != 0 || verified.page {
			streams = append(streams, &RecordStreamHead{SidecarId: ownerId, Version: verified.Version, RefId: refId, Ahead: verified.page})
		}
	}
	slices.SortFunc(streams, func(a *RecordStreamHead, b *RecordStreamHead) int { return a.SidecarId.Cmp(b.SidecarId) })
	return streams, nil
}

// Whether listed, a stream's row in a listing made for this look, is the head that start, the newest walk of the stream,
// ends at, which the pin still names. evs makes the row and a head read's answer of the same head (§11.9), and both are
// its word, so where the row says that nothing was pushed since, the read would say so too. Any other row, a head below
// or beside the pin among them, is for the head read to judge and to alarm.
func (self *RecordEvsStreams) listedUnchanged(repoId Id, refId Id, writerSidecarId Id, start *recordStreamWalk, listed *protocol.EvsHeadSummary) bool {
	if start == nil || start.version == 0 || listed.GetVersion() != start.version {
		return false
	}
	chain, err := EvsChainFromBytes(listed.GetChain())
	if err != nil {
		return false
	}
	ask, err := self.client.pins.ask(repoId, refId)
	if err != nil || ask.pin == nil || ask.pin.Version != start.version || ask.pin.Chain != chain {
		return false
	}
	head := &EvsVerifiedHead{RepoId: repoId, RefId: refId, Head: listed, Version: start.version, Chain: chain, ask: ask}
	return start.leadsTo(head, self.client.MovedBoundary(repoId, refId)) &&
		recordCheckStreamHead(head, writerSidecarId, start.before.push, start.chain()) == nil
}

// One push epoch's search of section 5.2's names under e/, and DESIGN-COMPUTE §24.5's under s/: see the file header's
// counter row.
type recordStreamCounters struct {
	pathKey *EvsPathKey
	// e/'s tree, then s/'s
	trees []*recordStreamCounters
	// a tree's prefix, e/ or s/
	prefix string
	// the tree's root token, then each level and leaf directory found, by token: a level's a, a leaf's n div 2,048
	root          EvsToken
	levelIndexes  map[EvsToken]uint64
	leafIndexes   map[EvsToken]uint64
	levelsTried   uint64
	leafLevelsHit map[EvsToken]bool
	// the last leaf directories searched for a file, at most two, since a push's files lie in no more
	leafFiles []*recordStreamLeafFiles
}

// The files' names found of one leaf directory: each counter by its name's token, the first tried of the leaf's names.
type recordStreamLeafFiles struct {
	leafToken EvsToken
	counters  map[EvsToken]uint64
	tried     uint64
}

// A search under pathKey, over e/ and s/.
func newRecordStreamCounters(pathKey *EvsPathKey) (*recordStreamCounters, error) {
	counters := &recordStreamCounters{pathKey: pathKey}
	for _, prefix := range []string{recordStreamPathPrefix, recordBodyPathPrefix} {
		root, err := EvsPathToken(pathKey, EvsToken{}, []byte(strings.TrimSuffix(prefix, "/")))
		if err != nil {
			return nil, err
		}
		counters.trees = append(counters.trees, &recordStreamCounters{
			pathKey:       pathKey,
			prefix:        prefix,
			root:          root,
			levelIndexes:  map[EvsToken]uint64{},
			leafIndexes:   map[EvsToken]uint64{},
			leafLevelsHit: map[EvsToken]bool{},
		})
	}
	return counters, nil
}

// The tree a token path's first token roots, nil for none.
func (self *recordStreamCounters) tree(tokenPath EvsTokenPath) *recordStreamCounters {
	if len(tokenPath) == 0 {
		return nil
	}
	for _, tree := range self.trees {
		if tree.root == tokenPath[0] {
			return tree
		}
	}
	return nil
}

// A name's bytes: its decimal number.
func recordStreamName(n uint64) []byte {
	return []byte(strconv.FormatUint(n, 10))
}

// The level directory a under e/ whose token is levelToken, false for none within levelCount level directories.
func (self *recordStreamCounters) level(levelToken EvsToken, levelCount int) (uint64, bool, error) {
	level, ok := self.levelIndexes[levelToken]
	for !ok && self.levelsTried < uint64(levelCount) {
		token, err := EvsPathToken(self.pathKey, self.root, recordStreamName(self.levelsTried))
		if err != nil {
			return 0, false, err
		}
		self.levelIndexes[token] = self.levelsTried
		self.levelsTried += 1
		level, ok = self.levelIndexes[levelToken]
	}
	return level, ok, nil
}

// The leaf n div 2,048 whose directory's token is leafToken under level a's levelToken, false for none.
func (self *recordStreamCounters) leaf(levelToken EvsToken, level uint64, leafToken EvsToken) (uint64, bool, error) {
	leaf, ok := self.leafIndexes[leafToken]
	if !ok && !self.leafLevelsHit[levelToken] {
		self.leafLevelsHit[levelToken] = true
		for b := uint64(0); b < recordStreamLeafEntryCount; b += 1 {
			token, err := EvsPathToken(self.pathKey, levelToken, recordStreamName(b))
			if err != nil {
				return 0, false, err
			}
			self.leafIndexes[token] = level*recordStreamLeafEntryCount + b
		}
		leaf, ok = self.leafIndexes[leafToken]
	}
	return leaf, ok, nil
}

// The plaintext path of the stream directory whose token path is tokenPath: "" the root, e, e/<a> or e/<a>/<b>, the
// names section 5.2's paths hold, and s's alike; false for a token path no stream directory has within levelCount
// level directories.
func (self *recordStreamCounters) directory(tokenPath EvsTokenPath, levelCount int) (string, bool, error) {
	if len(tokenPath) == 0 {
		return "", true, nil
	}
	tree := self.tree(tokenPath)
	if tree == nil {
		return "", false, nil
	}
	return tree.treeDirectory(tokenPath, levelCount)
}

// directory within this tree.
func (self *recordStreamCounters) treeDirectory(tokenPath EvsTokenPath, levelCount int) (string, bool, error) {
	prefix := strings.TrimSuffix(self.prefix, "/")
	switch {
	case 3 < len(tokenPath) || tokenPath[0] != self.root:
		return "", false, nil
	case len(tokenPath) == 1:
		return prefix, true, nil
	}
	level, ok, err := self.level(tokenPath[1], levelCount)
	if err != nil || !ok {
		return "", false, err
	}
	if len(tokenPath) == 2 {
		return fmt.Sprintf("%s/%d", prefix, level), true, nil
	}
	leaf, ok, err := self.leaf(tokenPath[1], level, tokenPath[2])
	if err != nil || !ok {
		return "", false, err
	}
	return fmt.Sprintf("%s/%d/%d", prefix, level, leaf%recordStreamLeafEntryCount), true, nil
}

// The counter n whose stream path, e/<n>, is tokenPath; false for a token path no stream path names within
// levelCount level directories, a body path among them.
func (self *recordStreamCounters) counter(tokenPath EvsTokenPath, levelCount int) (uint64, bool, error) {
	n, prefix, ok, err := self.fileCounter(tokenPath, levelCount)
	return n, ok && prefix == recordStreamPathPrefix, err
}

// The counter n whose stream path, e/<n>, or body path, s/<n>, is tokenPath, with that path's prefix; false for a
// token path neither names within levelCount level directories.
func (self *recordStreamCounters) fileCounter(tokenPath EvsTokenPath, levelCount int) (uint64, string, bool, error) {
	tree := self.tree(tokenPath)
	if tree == nil {
		return 0, "", false, nil
	}
	n, ok, err := tree.treeCounter(tokenPath, levelCount)
	return n, tree.prefix, ok, err
}

// counter within this tree.
func (self *recordStreamCounters) treeCounter(tokenPath EvsTokenPath, levelCount int) (uint64, bool, error) {
	if len(tokenPath) != 4 || tokenPath[0] != self.root {
		return 0, false, nil
	}
	level, ok, err := self.level(tokenPath[1], levelCount)
	if err != nil || !ok {
		return 0, false, err
	}
	leaf, ok, err := self.leaf(tokenPath[1], level, tokenPath[2])
	if err != nil || !ok {
		return 0, false, err
	}
	index := slices.IndexFunc(self.leafFiles, func(files *recordStreamLeafFiles) bool { return files.leafToken == tokenPath[2] })
	if index < 0 {
		if 1 < len(self.leafFiles) {
			self.leafFiles = slices.Delete(self.leafFiles, 0, 1)
		}
		self.leafFiles = append(self.leafFiles, &recordStreamLeafFiles{leafToken: tokenPath[2], counters: map[EvsToken]uint64{}})
		index = len(self.leafFiles) - 1
	}
	files := self.leafFiles[index]
	n, ok := files.counters[tokenPath[3]]
	for !ok && files.tried < recordStreamLeafEntryCount {
		tried := leaf*recordStreamLeafEntryCount + files.tried
		files.tried += 1
		if tried == 0 {
			continue
		}
		token, err := EvsPathToken(self.pathKey, tokenPath[2], recordStreamName(tried))
		if err != nil {
			return 0, false, err
		}
		files.counters[token] = tried
		n, ok = files.counters[tokenPath[3]]
	}
	return n, ok, nil
}

// One stream of one repo: a writer's, or one of its merge refs (record_evs_merge.go).
type recordStreamKey struct {
	repoId          Id
	writerSidecarId Id
	// a merge stream's or a vouch's ref, zero for the writer's record stream
	mergeRefId Id
}

// A stream's directories as a replay of its pushes from the first holds them, through a version whose C it keeps, so
// a read continues it only on the history it replayed: see the file header's replay row. Not safe for concurrent use.
type recordStreamReplay struct {
	through uint64
	chain   [sha256.Size]byte
	// by plaintext path, "" the root
	pathDirectories map[string]*recordStreamDirectory
	// what each BASE removed, oldest first, which a later read of those files finds gone where the BASE counts then
	bases []*recordStreamBase
	// the walk of the signed history through through, which a later read goes on from, nil for a replay no read kept
	walk *recordStreamWalk
	// the binding's read count when a read last kept it, which orders the kept replays for eviction
	readCount uint64
}

// One directory of a stream as its replay holds it: its newest version, and whether it was removed since.
type recordStreamDirectory struct {
	version uint64
	removed bool
}

// A replay of no push.
func newRecordStreamReplay(repoId Id, refId Id) *recordStreamReplay {
	return &recordStreamReplay{chain: EvsChainStart(repoId, refId), pathDirectories: map[string]*recordStreamDirectory{}}
}

// A copy a read can carry on without changing what the binding keeps.
func (self *recordStreamReplay) clone() *recordStreamReplay {
	pathDirectories := make(map[string]*recordStreamDirectory, len(self.pathDirectories))
	for path, directory := range self.pathDirectories {
		pathDirectories[path] = &recordStreamDirectory{version: directory.version, removed: directory.removed}
	}
	return &recordStreamReplay{
		through: self.through, chain: self.chain, pathDirectories: pathDirectories,
		bases: slices.Clip(self.bases), walk: self.walk,
	}
}

// One BASE of a stream: its statement, by which each read judges whether it counts, and the token paths it removed.
type recordStreamBase struct {
	statement *EvsVerifiedStatement
	paths     []string
}

// Notes the token paths that the checked changes of statement, a BASE, removed.
func (self *recordStreamReplay) removePaths(statement *EvsVerifiedStatement, changes []*EvsCheckedChange) {
	base := &recordStreamBase{statement: statement}
	for _, change := range changes {
		if !change.WritesEntry() {
			base.paths = append(base.paths, string(change.TokenPath.Bytes()))
		}
	}
	self.bases = append(self.bases, base)
}

// The token paths that the BASEs which count removed. Judged anew by each read, since a BASE that counted may no longer:
// its signer's standing is that of now (EvsRepo.baseJudged).
func (self *recordStreamReplay) removed(counts func(statement *EvsVerifiedStatement) (bool, error)) (map[string]bool, error) {
	removed := map[string]bool{}
	for _, base := range self.bases {
		ok, err := counts(base.statement)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		for _, path := range base.paths {
			removed[path] = true
		}
	}
	return removed, nil
}

// Holds one committed push to the creates-only rule with its payload's entry versions, against the directories the
// replay holds before it (verifier.VerifyPayloadRefRules), then applies its changes: a directory written takes its
// entry's version, and a directory removed goes with every directory below it. A file where the stream keeps a
// directory, and a creation of a directory that stands, are refused here. Every refusal is ErrEvsStatementRefused or
// ErrEvsVersionRule, and leaves the replay unusable.
func (self *recordStreamReplay) apply(verifier *EvsVerifier, repoId Id, refId Id, statement *EvsVerifiedStatement, payload *EvsCheckedPayload, counters *recordStreamCounters, levelCount int) error {
	// each change's directory path, for those at one
	changePaths := map[*EvsCheckedChange]string{}
	for _, change := range payload.Changes {
		path, ok, err := counters.directory(change.TokenPath, levelCount)
		if err != nil {
			return err
		}
		if ok {
			changePaths[change] = path
		}
	}
	pathOf := func(change *EvsCheckedChange) *EvsCreatesOnlyPath {
		path, ok := changePaths[change]
		if !ok {
			// no stream directory: none stands there for the replay
			return &EvsCreatesOnlyPath{}
		}
		directory := self.pathDirectories[path]
		if directory == nil || directory.removed {
			return &EvsCreatesOnlyPath{}
		}
		return &EvsCreatesOnlyPath{Exists: true, Directory: true, Version: directory.version}
	}
	if err := verifier.VerifyPayloadRefRules(statement.Statement, repoId, refId, payload.Changes, pathOf); err != nil {
		return err
	}
	for _, change := range payload.Changes {
		path, ok := changePaths[change]
		if !ok {
			continue
		}
		if !change.WritesEntry() {
			for held, directory := range self.pathDirectories {
				if held == path || path == "" || strings.HasPrefix(held, path+"/") {
					directory.removed = true
				}
			}
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return fmt.Errorf("%w: a stream entry that does not parse", ErrEvsEntryRefused)
		}
		if entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			return fmt.Errorf("%w: a file where a stream keeps its directory %q", ErrEvsStatementRefused, path)
		}
		held := self.pathDirectories[path]
		if change.Change.GetBaseEntryVersion() == 0 && held != nil && !held.removed {
			return fmt.Errorf("%w: a creation of the stream directory %q, which stands", ErrEvsVersionRule, path)
		}
		self.pathDirectories[path] = &recordStreamDirectory{version: entry.GetVersion()}
	}
	if statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) != 0 {
		self.removePaths(statement, payload.Changes)
	}
	self.through = statement.Version
	self.chain = statement.Chain
	return nil
}

// Each reader carries its own copy of the directory replay and checks its version and chain against
// the verified history before continuing it.
func (self *RecordEvsStreams) savedReplay(key recordStreamKey) *recordStreamReplay {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if replay := self.streamKeyReplays[key]; replay != nil {
		return replay.clone()
	}
	return nil
}

// The replay a read that walked to head continues: saved, the one its walk was asked with, where the walk starts at or
// passes through its version with its chain, else one of no push. A walk that starts past the first statement starts at
// saved's, so the replay of no push always has the walk from C_0 it needs.
func streamReplayOf(saved *recordStreamReplay, key recordStreamKey, head *EvsVerifiedHead) *recordStreamReplay {
	if saved != nil {
		if chain, ok := head.chainAt(saved.through); ok && chain == saved.chain {
			return saved
		}
	}
	return newRecordStreamReplay(key.repoId, head.RefId)
}

// Keeps replay as the stream key's, the newest read's on the history walk reached, dropping the stream read least
// recently past StreamReplayCount. Of two reads at once the later to finish is kept, which a third read continues
// from wherever it stands, its own history checked.
func (self *RecordEvsStreams) keepStreamReplay(key recordStreamKey, replay *recordStreamReplay, walk *recordStreamWalk) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.StreamReplayCount <= 0 {
		return
	}
	replay.walk = walk
	self.replayReadCount += 1
	replay.readCount = self.replayReadCount
	self.streamKeyReplays[key] = replay
	for self.settings.StreamReplayCount < len(self.streamKeyReplays) {
		var oldestKey recordStreamKey
		var oldest *recordStreamReplay
		for heldKey, held := range self.streamKeyReplays {
			if oldest == nil || held.readCount < oldest.readCount {
				oldestKey, oldest = heldKey, held
			}
		}
		delete(self.streamKeyReplays, oldestKey)
	}
}

// What a walk's statements are judged by: the config log as it stood, the ref's merge, nil for one not merged, and the
// ref's count of reseeds as its pin was asked.
type recordStreamWalkState struct {
	configVersion uint64
	configChain   string
	moved         *EvsMovedBoundary
	reseeds       uint64
}

// What a walk to head begun now is judged by, moved the ref's boundary.
func (self *RecordEvsStreams) walkState(head *EvsVerifiedHead, moved *EvsMovedBoundary) recordStreamWalkState {
	state := recordStreamWalkState{moved: moved, reseeds: head.ask.reseeds}
	if config, err := self.client.verifier.config(); err == nil {
		pin := config.Pin()
		state.configVersion, state.configChain = pin.GetVersion(), string(pin.GetChain())
	}
	return state
}

// Whether two walks are judged by the same.
func (self recordStreamWalkState) same(other recordStreamWalkState) bool {
	return self.configVersion == other.configVersion && self.configChain == other.configChain && self.reseeds == other.reseeds &&
		recordSameBoundary(self.moved, other.moved)
}

// A stream's history as a discovery verified it, after a version whose chain it keeps, 0 for the whole, through a head
// whose chain it keeps.
type recordStreamFoundWalk struct {
	fromVersion uint64
	fromChain   [sha256.Size]byte
	version     uint64
	chain       [sha256.Size]byte
	state       recordStreamWalkState
	statements  []*EvsVerifiedStatement
	byteCount   int64
	// for a history this device can't judge to that head: the part it can and the walk that reached it, statements the
	// part's (record_evs_ahead.go). Nil otherwise
	part     *EvsVerifiedHead
	partWalk *recordStreamWalk
}

// Keeps a discovery's verified walk of the stream key names for the read that follows it, unless the walks that wait
// would pass StreamWalkByteCount with it.
func (self *RecordEvsStreams) keepFoundWalk(key recordStreamKey, walk *recordStreamFoundWalk) {
	for _, statement := range walk.statements {
		walk.byteCount += int64(len(statement.Statement.Bytes))
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.streamKeyFoundWalks, key)
	byteCount := walk.byteCount
	for _, held := range self.streamKeyFoundWalks {
		byteCount += held.byteCount
	}
	if byteCount <= self.settings.StreamWalkByteCount {
		self.streamKeyFoundWalks[key] = walk
	}
}

// Takes the statements after start, nil for those from the first, of the walk that waits for the stream key names, where
// that walk reaches head, version and chain, was judged by state and passes through start; false otherwise. It is one
// read's alone, and gone either way.
func (self *RecordEvsStreams) takeFoundWalk(key recordStreamKey, head *EvsVerifiedHead, start *recordStreamWalk, state recordStreamWalkState) ([]*EvsVerifiedStatement, bool) {
	walk := func() *recordStreamFoundWalk {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		walk := self.streamKeyFoundWalks[key]
		delete(self.streamKeyFoundWalks, key)
		return walk
	}()
	if walk == nil || walk.part != nil || walk.version != head.Version || walk.chain != head.Chain || !walk.state.same(state) {
		return nil, false
	}
	if start == nil {
		return walk.statements, walk.fromVersion == 0
	}
	if start.version < walk.fromVersion || walk.version <= start.version {
		return nil, false
	}
	passed := start.version - walk.fromVersion
	chain := walk.fromChain
	if 0 < passed {
		chain = walk.statements[passed-1].Chain
	}
	if start.version != 0 && chain != start.chain() {
		return nil, false
	}
	return walk.statements[passed:], true
}

// Drops every walk of repoId's streams that still waits.
func (self *RecordEvsStreams) dropFoundWalks(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key := range self.streamKeyFoundWalks {
		if key.repoId == repoId {
			delete(self.streamKeyFoundWalks, key)
		}
	}
}

// Verifies the canonical ref's signed history through its fresh head before pinning it, and answers the head with the
// walk that reached it. The walk holds kind, mode and owner constant. Check the last statement for those values,
// including when the head was already pinned. The head is held to the pin its read asked at and pinned with the walk, the
// read in flight until then, so a head another call of the client raised the pin past meanwhile stands where that
// raise's walk places it (evs_pin_walk.go).
//
// The history is walked on from start, a walk this binding made, where the head stands on it, and else from its first
// statement (record_evs_walk.go): the head's Statements are those after its FromVersion. headOnly is a discovery's, whose
// walk waits for the read that follows it (the file header's found row). A history that goes on past what this device can
// judge is answered as far as it can, a page, but for a writer's own (record_evs_ahead.go).
func (self *RecordEvsStreams) streamHead(
	ctx context.Context, repo *EvsRepo, refId Id, key recordStreamKey, start *recordStreamWalk, headOnly bool, history *recordWriterHistory,
) (*EvsVerifiedHead, *recordStreamWalk, error) {
	done := self.client.pins.beginRead(repo.repoId, refId)
	defer done()
	head, err := repo.pinnedHead(ctx, refId)
	if err != nil {
		return nil, nil, recordEvsRefusal(err)
	}
	if !bytes.Equal(head.Head.GetRefId(), refId[:]) {
		return nil, nil, fmt.Errorf("%w: a record stream head of another ref", ErrEvsReplyInvalid)
	}
	if history != nil {
		walk, err := history.verify(ctx, self, head, key.writerSidecarId)
		if err != nil {
			return nil, nil, err
		}
		self.client.noteVerifiedHead(repo.repoId, refId, head.Head)
		self.keepStreamWalk(key, walk)
		return head, walk, nil
	}
	boundary := self.client.MovedBoundary(repo.repoId, refId)
	if start.leadsTo(head, boundary) && start.version == head.Version && start.chain() == head.Chain {
		// an unchanged ref, walked whole and pinned already: its fresh head alone is held to the walk's last push
		if err := recordCheckStreamHead(head, key.writerSidecarId, start.before.push, start.chain()); err != nil {
			return nil, nil, err
		}
		head.FromVersion, head.fromChain = start.version, start.chain()
		return head, start, nil
	}
	// before the walk, so one that a revocation overtakes is not carried past it
	walkState := self.walkState(head, boundary)
	if !headOnly {
		if part, walk := self.foundPart(key, head, walkState); part != nil {
			return part, walk, nil
		}
	}
	var walked []*EvsVerifiedStatement
	on := false
	if !headOnly && (start == nil || start.leadsTo(head, boundary)) {
		// the discovery before this read verified the same history, statement by statement, through the same head
		walked, on = self.takeFoundWalk(key, head, start, walkState)
	}
	if !on && start.leadsTo(head, boundary) {
		walked, on, err = self.walkOn(ctx, head, start)
		if errors.Is(err, ErrGkmAuthAhead) {
			return self.judgedStreamHead(ctx, key, head, walkState)
		} else if err != nil {
			return nil, nil, recordEvsRefusal(err)
		}
	}
	if !on {
		start = nil
		walked, err = self.client.verifier.Walk(ctx, repo.repoId, refId, 0, EvsChainStart(repo.repoId, refId), head.Version)
		if errors.Is(err, ErrGkmAuthAhead) {
			return self.judgedStreamHead(ctx, key, head, walkState)
		} else if err != nil {
			return nil, nil, recordEvsRefusal(err)
		}
	}
	// the walk from C_0 or from this binding's own, which Pin holds to the pin as it stands and the chains other raises
	// kept: a version of it on another chain than the store holds is a fork, alarmed
	head.Statements = walked
	if start != nil {
		head.FromVersion, head.fromChain = start.version, start.chain()
	}
	walk := newRecordStreamWalk(head, start, boundary)
	if err := recordCheckStreamHead(head, key.writerSidecarId, walk.before.push, walk.chain()); err != nil {
		return nil, nil, err
	}
	if err := self.client.verifier.Pin(head); err != nil {
		return nil, nil, err
	}
	self.client.noteVerifiedHead(repo.repoId, refId, head.Head)
	self.keepStreamWalk(key, walk)
	if headOnly {
		self.keepFoundWalk(key, &recordStreamFoundWalk{
			fromVersion: head.FromVersion, fromChain: head.fromChain, version: head.Version, chain: head.Chain, state: walkState, statements: head.Statements,
		})
	}
	return head, walk, nil
}

// A stream's committed pushes after afterVersion, oldest first: see the file header's read and counter rows.
func (self *RecordEvsStreams) ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	return self.readStream(ctx, repoId, writerSidecarId, afterVersion, nil, nil)
}

// As ReadStream, with the versions given to visit a part at a time, oldest first, each part the caller's to close. The
// signed history through the head is verified before the first part, and each part's pushes are held to the stream's
// rules before it is given, so a part stands by itself when the read ends before the next: visit answers true to end it.
func (self *RecordEvsStreams) readStreamParts(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64, visit func(versions []*RecordStreamVersion) (bool, error)) error {
	parts := &recordStreamParts{pushCount: self.settings.StreamPartPushCount, visit: visit}
	_, err := self.readStreamTo(ctx, recordStreamKey{repoId: repoId, writerSidecarId: writerSidecarId}, afterVersion, nil, nil, nil, parts)
	return err
}

// The parts a read of a stream is given in.
type recordStreamParts struct {
	pushCount int
	visit     func(versions []*RecordStreamVersion) (bool, error)
}

// The version the part after after ends with. A BASE removes files of the pushes before it, which evs may no longer
// serve, so a part never ends before one: the pushes through the newest BASE are one part, with what follows it.
func (self *recordStreamParts) through(head *EvsVerifiedHead, after uint64) uint64 {
	if self.pushCount <= 0 {
		return head.Version
	}
	newestBase := uint64(0)
	for _, statement := range head.Statements {
		if statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) != 0 {
			newestBase = statement.Version
		}
	}
	through, count := after, 0
	for _, statement := range head.Statements {
		if statement.Version <= after {
			continue
		}
		if newestBase < statement.Version {
			if self.pushCount <= count {
				return through
			}
			count += 1
		}
		through = statement.Version
	}
	return head.Version
}

// Writer recovery visits one entry at a time. Counter recovery needs only its authenticated creation path.
func (self *RecordEvsStreams) readWriterStream(ctx context.Context, writer *recordWriterStreamRead) error {
	_, err := self.readStream(ctx, writer.logId, writer.writerSidecarId, 0, writer, nil)
	return err
}

// One body file a ReadBody fetches: its version and path, and what the read found there.
type recordStreamBodyRead struct {
	version uint64
	path    string
	content *Blob
	found   bool
	// the stream as an earlier body of the same fetch verified it, nil to walk it, and what this read leaves to the
	// next (record_evs_bodies.go)
	held *recordBodyWalk
	walk *recordBodyWalk
	// the segments the earlier body was rebuilt from, nil for none, and after the read this one's: the caller's to close
	segments *evsReadObjects
}

// The body's token path under the path key of epoch, its push's. The files of a push are listed by a search for the
// number each token stands for, which tries every number up to the file's own (recordStreamCounters); a body's path is
// given, so its read searches for none.
func (self *recordStreamBodyRead) tokenPath(ctx context.Context, keys *evsReadKeys, epoch uint64) (EvsTokenPath, error) {
	pathKey, err := keys.path(ctx, epoch)
	if err != nil {
		return nil, err
	}
	names, err := evsPathNames(self.path)
	if err != nil {
		return nil, err
	}
	return EvsPathTokens(pathKey, names)
}

// The sealed body at path that version of the writer's stream created, a blob its caller closes: see the file header's
// bodies row. NOT_FOUND for a version that created no such file, and for one a BASE that counts removed since.
func (self *RecordEvsStreams) ReadBody(ctx context.Context, repoId Id, writerSidecarId Id, version uint64, path string) (*Blob, error) {
	body := &recordStreamBodyRead{version: version, path: path}
	defer func() { body.segments.close() }()
	if err := self.readBody(ctx, recordStreamKey{repoId: repoId, writerSidecarId: writerSidecarId}, body); err != nil {
		return nil, err
	}
	return body.content, nil
}

// One entry file of a push that waits to be rebuilt with others of it.
type recordStreamFile struct {
	counter  uint64
	path     string
	verified *EvsVerifiedPath
}

// Reads body, on the walk it holds, which reaches its version, or on a walk of its own.
func (self *RecordEvsStreams) readBody(ctx context.Context, key recordStreamKey, body *recordStreamBodyRead) error {
	if _, ok := RecordBodyPathCounter(body.path); !ok || body.version == 0 {
		return &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}
	}
	if _, err := self.readStreamTo(ctx, key, body.version-1, nil, body, nil, nil); err != nil {
		return err
	}
	if !body.found {
		return &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}
	}
	return nil
}

// Replays the verified stream, collecting surviving entries by version, visiting files individually for writer
// recovery, or rebuilding one body file for ReadBody.
func (self *RecordEvsStreams) readStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64, writer *recordWriterStreamRead, body *recordStreamBodyRead) ([]*RecordStreamVersion, error) {
	return self.readStreamTo(ctx, recordStreamKey{repoId: repoId, writerSidecarId: writerSidecarId}, afterVersion, writer, body, nil, nil)
}

// The search of the names under pathEpoch's key.
func recordStreamCountersAt(ctx context.Context, keys *evsReadKeys, pathEpoch uint64) (*recordStreamCounters, error) {
	pathKey, err := keys.path(ctx, pathEpoch)
	if err != nil {
		return nil, err
	}
	return newRecordStreamCounters(pathKey)
}

// Carries replay on by one verified push, its counters those of the push's epoch, with an alarm for one that breaks
// the stream's rules.
func (self *RecordEvsStreams) replayPush(replay *recordStreamReplay, repoId Id, refId Id, statement *EvsVerifiedStatement, payload *EvsCheckedPayload, countersOf func(pathEpoch uint64) (*recordStreamCounters, error)) error {
	var counters *recordStreamCounters
	if 0 < len(payload.Changes) {
		// a push of no change, a PATH_EPOCH's, names no path under its epoch's key
		var err error
		if counters, err = countersOf(statement.Statement.Push.GetPathEpoch()); err != nil {
			return err
		}
	}
	err := replay.apply(self.client.verifier, repoId, refId, statement, payload, counters, self.settings.StreamLevelCount)
	// a config or pin this device cannot judge at proves nothing against the signer, as a walk holds it
	quiet := errors.Is(err, ErrEvsNoConfig) || errors.Is(err, ErrGkmAuthAhead) || errors.Is(err, ErrGkmAuthNotRetained)
	if err != nil && !quiet {
		alarm := SidecarEvsAlarmTamper
		if errors.Is(err, ErrEvsVersionRule) {
			alarm = SidecarEvsAlarmVersionRule
		}
		self.client.alarm(repoId, refId, alarm, "", evsSignerOf(statement.Statement.Bytes))
	}
	return err
}

// Only a private initial sync stages the result. Discovery and the signed walk use the usual verifier. A merge stream's
// read answers every version, one with no file left too, since its reader needs the whole chain to its boundary.
func (self *RecordEvsStreams) readStreamTo(ctx context.Context, streamKey recordStreamKey, afterVersion uint64, writer *recordWriterStreamRead, body *recordStreamBodyRead, stage *recordInitialReplay, parts *recordStreamParts) ([]*RecordStreamVersion, error) {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	repoId, refId := streamKey.repoId, streamKey.mergeRefId
	merged := refId != (Id{})
	repo := self.client.Repo(repoId)
	var err error
	if !merged {
		if refId, err = repo.resolveRefId(ctx, RecordStreamRefName(streamKey.writerSidecarId), nil); err != nil {
			return nil, err
		}
	}
	var history *recordWriterHistory
	if writer != nil {
		history = &recordWriterHistory{replay: self.savedReplay(streamKey)}
		defer history.close()
	}
	// a body's read on a stream its fetch verified already: the walk is not made again, nor its pushes replayed
	var held *recordBodyWalk
	if body != nil {
		held = body.held
	}
	var head *EvsVerifiedHead
	var walk *recordStreamWalk
	var saved *recordStreamReplay
	if held != nil {
		head = held.head
	} else {
		var start *recordStreamWalk
		if history == nil {
			// the statements past the replay kept serve a read of what comes after it, and one from before it needs them all
			if saved = self.savedReplay(streamKey); saved != nil && saved.through <= afterVersion {
				start = saved.walk
			}
		}
		if head, walk, err = self.streamHead(ctx, repo, refId, streamKey, start, false, history); err != nil {
			return nil, err
		}
		if head.page && parts == nil && (body == nil || head.Version < body.version) {
			// nothing tells this read's caller that the stream goes on
			return nil, recordStreamPartRefused(head)
		}
	}
	if head.Version <= afterVersion {
		if stage != nil {
			stage.sealed, err = stage.output.Blob()
			if err != nil {
				return nil, err
			}
		}
		return []*RecordStreamVersion{}, nil
	}
	keys := newEvsReadKeys(repo)
	epochCounters := map[uint64]*recordStreamCounters{}
	countersOf := func(pathEpoch uint64) (*recordStreamCounters, error) {
		if counters := epochCounters[pathEpoch]; counters != nil {
			return counters, nil
		}
		counters, err := recordStreamCountersAt(ctx, keys, pathEpoch)
		if err != nil {
			return nil, err
		}
		if history != nil {
			// Signed path epochs can only rise. Discard the previous epoch's token tables.
			clear(epochCounters)
		}
		epochCounters[pathEpoch] = counters
		return counters, nil
	}
	var replay *recordStreamReplay
	if history != nil {
		replay = history.replay
	} else if held == nil {
		replay = streamReplayOf(saved, streamKey, head)
	}
	// The pushes past after, through through, replayed and then rebuilt.
	read := func(after uint64, through uint64) ([]*RecordStreamVersion, error) {
		// the payloads of the versions this read answers
		payloads := map[uint64]*EvsCheckedPayload{}
		for statement, err := range history.walk(ctx, head) {
			if err != nil {
				return nil, err
			}
			if through < statement.Version {
				break
			}
			base := statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) != 0
			answered := after < statement.Version && !base && (body == nil || statement.Version == body.version)
			replayed := held == nil && replay.through < statement.Version
			if !answered && !replayed {
				continue
			}
			var payload *EvsCheckedPayload
			if held != nil && held.version == statement.Version {
				payload = held.payload
			} else if payload, err = repo.pushPayload(ctx, head, statement); err != nil {
				return nil, recordEvsRefusal(err)
			}
			if replayed {
				if err := self.replayPush(replay, repoId, refId, statement, payload, countersOf); err != nil {
					return nil, err
				}
			}
			if answered {
				if history != nil {
					if err := history.keepChanges(payload); err != nil {
						return nil, err
					}
				} else if stage != nil {
					if err := stage.keep(ctx, statement.Version, payload); err != nil {
						return nil, err
					}
				} else {
					payloads[statement.Version] = payload
				}
			}
		}
		if history != nil {
			if err := history.openChanges(); err != nil {
				return nil, err
			}
			clear(epochCounters)
		}
		if stage != nil {
			if err := stage.rewind(); err != nil {
				return nil, err
			}
		}
		// the token paths a BASE that counts removed, which a read of their files finds gone
		var removed map[string]bool
		if held != nil {
			removed = held.removed
		} else {
			if removed, err = replay.removed(func(statement *EvsVerifiedStatement) (bool, error) { return repo.baseJudged(refId, statement) }); err != nil {
				return nil, recordEvsRefusal(err)
			}
			if through == head.Version {
				self.keepStreamReplay(streamKey, replay, walk)
			} else if replay.through == through {
				// the parts after this one carry the read's own replay on, so what is kept is a copy, with the walk that
				// reaches just as far: a later read continues both from there. One that stands further is kept already.
				kept := replay.clone()
				self.keepStreamReplay(streamKey, kept, recordStreamWalkThrough(head, saved, walk, through))
			}
		}
		if body != nil {
			body.walk = &recordBodyWalk{streamKey: streamKey, head: head, removed: removed, version: body.version, payload: payloads[body.version]}
		}
		// every file the read rebuilds in one budget (blob.go), and the blobs it gives, entries and a body, closed where
		// the read fails (record_seam.go's file header)
		budget := self.client.newBlobBudget()
		// the segments the last entry file was rebuilt from: a push's files lie in one, which evs sends whole for any of them
		// while it is small (record_evs_bodies.go's segments row)
		segments := newEvsReadObjectsWithin(self.client, budget)
		defer segments.close()
		given := []*Blob{}
		answered := false
		defer func() {
			if !answered {
				for _, blob := range given {
					blob.Close()
				}
			}
		}()
		versions := []*RecordStreamVersion{}
		for statement, err := range history.walk(ctx, head) {
			if err != nil {
				return nil, err
			}
			if through < statement.Version {
				break
			}
			push := statement.Statement.Push
			payload := payloads[statement.Version]
			if history != nil && push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) == 0 {
				payload, err = history.nextChanges()
				if err != nil {
					return nil, err
				}
			}
			if stage != nil && after < statement.Version && push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) == 0 {
				payload, err = stage.next(ctx, statement.Version)
				if err != nil {
					return nil, err
				}
			}
			if payload == nil && (!merged || body != nil || statement.Version <= after) {
				continue
			}
			pushId, _ := IdFromBytes(push.GetPushId())
			version := &RecordStreamVersion{
				Version: statement.Version, PushId: pushId, TimeMillis: push.GetTimeMs(), Chain: bytes.Clone(statement.Chain[:]),
			}
			if push.GetAuth() != nil {
				version.AuthPin = &bridge.AuthPin{Version: push.GetAuth().GetVersion(), Chain: bytes.Clone(push.GetAuth().GetChain())}
			}
			if payload == nil {
				// a BASE on a merge stream: its place in the chain alone
				versions = append(versions, version)
				continue
			}
			var counters *recordStreamCounters
			var bodyPath EvsTokenPath
			if body != nil {
				bodyPath, err = body.tokenPath(ctx, keys, push.GetPathEpoch())
			} else {
				counters, err = countersOf(push.GetPathEpoch())
			}
			if err != nil {
				return nil, err
			}
			// a file of the push, from the objects read for it, those of its segments an earlier file's among them
			rebuild := func(objects *evsReadObjects, verified *EvsVerifiedPath) (*Blob, error) {
				content, _, _, err := repo.reconstructContent(ctx, &evsReadResult{refId: refId, head: head, keys: keys, objects: objects}, verified, nil)
				return content, err
			}
			// Rebuilds the entry files that wait and gives each, asking for what they lie in together (the file header's
			// together row).
			waiting := []*recordStreamFile{}
			give := func() error {
				files := waiting
				waiting = nil
				if len(files) == 0 {
					return nil
				}
				missing := &evsReadMissing{}
				for _, file := range files {
					if err := missing.add(segments, file.verified.Entry); err != nil {
						return recordEvsRefusal(err)
					}
				}
				missing.join(self.client.settings.ReadJoinGapByteCount)
				result := &evsReadResult{refId: refId, head: head, keys: keys, objects: segments}
				if err := repo.fetchObjects(ctx, result, missing, nil, nil, nil); err != nil {
					return recordEvsRefusal(err)
				}
				defer segments.keepSegments(files[len(files)-1].verified.Entry.GetChain())
				for _, file := range files {
					content, err := rebuild(segments, file.verified)
					if errors.Is(err, ErrEvsErased) {
						// its key a committed ERASE destroyed, no BASE having removed it yet: nothing to give (the file
						// header's erased row)
						if writer != nil {
							writer.missingCounter = max(writer.missingCounter, file.counter)
						}
						continue
					}
					if err != nil {
						return recordEvsRefusal(err)
					}
					if writer != nil {
						// writer recovery parses the entry: read whole here, one at a time
						entryBytes, err := RecordStreamBytes(content)
						content.Close()
						if err != nil {
							return err
						}
						if err := writer.file(file.counter, entryBytes); err != nil {
							return err
						}
						continue
					}
					if stage != nil {
						if err := stage.entry(ctx, file.counter, content); err != nil {
							return err
						}
						continue
					}
					// the entry's blob, handed on unread (record_seam.go's file header)
					given = append(given, content)
					version.Entries = append(version.Entries, &RecordStreamEntry{Path: file.path, Entry: content})
				}
				return nil
			}
			named := map[Id]bool{}
			for change, err := range stage.writes(ctx, payload) {
				if err != nil {
					return nil, err
				}
				if body != nil && !change.TokenPath.Equal(bodyPath) {
					continue
				}
				entry := &protocol.EvsEntryVersion{}
				if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
					return nil, fmt.Errorf("%w: a stream entry that does not parse", ErrEvsEntryRefused)
				}
				if entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
					continue
				}
				verified := &EvsVerifiedPath{TokenPath: change.TokenPath, EntryBytes: change.EntryVersion, Entry: entry, Statement: statement.Statement, CommitVersion: statement.Version}
				if body != nil {
					if removed[string(change.TokenPath.Bytes())] {
						continue
					}
					if body.segments == nil {
						body.segments = newEvsReadObjectsWithin(self.client, budget)
					}
					content, err := rebuild(body.segments, verified)
					body.segments.keepSegments(entry.GetChain())
					if errors.Is(err, ErrEvsErased) {
						continue
					}
					if err != nil {
						return nil, recordEvsRefusal(err)
					}
					// ReadBody hands the body's blob on, unread (record_seam.go's file header)
					given = append(given, content)
					body.content = content
					body.found = true
					continue
				}
				for _, slotId := range entry.GetSlotIds() {
					named[recordIdOf(slotId)] = true
				}
				n, prefix, ok, err := counters.fileCounter(change.TokenPath, self.settings.StreamLevelCount)
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, fmt.Errorf("%w: a stream file at no stream path", ErrEvsEntryRefused)
				}
				if prefix == recordBodyPathPrefix {
					// DESIGN-COMPUTE §24.5's body file: listed by path and never read here, but by ReadBody alone; writer
					// recovery counts and reads entries alone
					if writer != nil || removed[string(change.TokenPath.Bytes())] {
						continue
					}
					path, err := RecordBodyPath(n)
					if err != nil {
						return nil, err
					}
					if stage != nil {
						if err := stage.body(n, entry.GetPaddedSize()); err != nil {
							return nil, err
						}
						continue
					}
					version.Bodies = append(version.Bodies, &RecordStreamBodyFile{Path: path, PaddedByteCount: entry.GetPaddedSize()})
					continue
				}
				if writer != nil {
					writer.counter = max(writer.counter, n)
					if writer.identityKey == nil {
						continue
					}
				}
				if removed[string(change.TokenPath.Bytes())] {
					if writer != nil {
						writer.missingCounter = max(writer.missingCounter, n)
					}
					continue
				}
				path, err := RecordStreamPath(n)
				if err != nil {
					return nil, err
				}
				waiting = append(waiting, &recordStreamFile{counter: n, path: path, verified: verified})
				if self.settings.StreamTogetherCount <= len(waiting) {
					if err := give(); err != nil {
						return nil, err
					}
				}
			}
			if err := give(); err != nil {
				return nil, err
			}
			for _, object := range payload.NewObjects {
				if object.Kind != protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT || named[recordIdOf(object.Id)] {
					continue
				}
				version.SlotId = recordIdOf(object.Id)
			}
			if stage != nil {
				if err := stage.end(version); err != nil {
					return nil, err
				}
				continue
			}
			// the push's order is its counters', which the statement's token order is not
			slices.SortFunc(version.Entries, func(a *RecordStreamEntry, b *RecordStreamEntry) int {
				n, _ := RecordStreamPathCounter(a.Path)
				m, _ := RecordStreamPathCounter(b.Path)
				return cmp.Compare(n, m)
			})
			if merged || 0 < len(version.Entries) || 0 < len(version.Bodies) {
				versions = append(versions, version)
			}
		}
		if history != nil && history.reader.left != 0 {
			return nil, ErrSidecarStoreFailed
		}
		if stage != nil {
			if err := stage.seal(ctx); err != nil {
				return nil, err
			}
		}
		if _, err := self.client.http.endpointFor(ctx); err != nil {
			return nil, err
		}
		answered = true
		return versions, nil
	}
	if parts == nil {
		return read(afterVersion, head.Version)
	}
	for after := afterVersion; after < head.Version; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		through := parts.through(head, after)
		versions, err := read(after, through)
		if err != nil {
			return nil, err
		}
		if stop, err := parts.visit(versions); err != nil || stop {
			return nil, err
		}
		after = through
	}
	return []*RecordStreamVersion{}, nil
}

// A slot object's live rows, each opened from its record slot row block: see the file header's rows row. NOT_FOUND for
// a slot evs does not hold.
func (self *RecordEvsStreams) ReadSlot(ctx context.Context, repoId Id, slotId Id) (*RecordSlot, error) {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	repo := self.client.Repo(repoId)
	refId := EvsErasureRefId(repoId)
	_, objects, err := self.client.postRead(ctx, repoId, &protocol.EvsReadRequest{RefId: refId.Bytes(), SlotIds: [][]byte{slotId.Bytes()}})
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	defer objects.close()
	slotBytes, ok := objects.slot(slotId.Bytes())
	if !ok || len(slotBytes) == 0 {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}
	}
	slot, err := EvsDecodeSlotObject(slotBytes)
	if err != nil {
		self.client.alarm(repoId, refId, SidecarEvsAlarmTamper, "", nil)
		return nil, err
	}
	// a row is a key: an owner-bound repo's reader that does not write it deposits its receipt first (§16.8)
	if err := self.client.preDecrypt(ctx, repoId, refId, [][]byte{slotId.Bytes()}); err != nil {
		return nil, err
	}
	if _, err := self.client.http.endpointFor(ctx); err != nil {
		return nil, err
	}
	keys := newEvsReadKeys(repo)
	rows, err := openRecordSlotRows(slot, func(generation uint64) (*EvsFekKey, error) { return keys.fek(ctx, generation) })
	if err != nil {
		return nil, err
	}
	if _, err := self.client.http.endpointFor(ctx); err != nil {
		for _, row := range rows {
			clear(row.Row)
		}
		return nil, err
	}
	return &RecordSlot{SlotId: slotId, Rows: rows}, nil
}

// What a deposit names, as recordEvsPushDigest a push: its batch hashed a chunk at a time, never whole (owner
// decision 815).
func recordEvsDepositDigest(repoId Id, deposit *RecordStreamDeposit) ([]byte, error) {
	batchSha256, err := recordSourceSha256(deposit.Batch)
	if err != nil {
		return nil, err
	}
	digest := sha256.New()
	digest.Write([]byte(recordEvsDepositDigestLabel))
	recordEvsDigestWrite(digest, repoId[:], deposit.DepositorSidecarId[:], deposit.DepositId[:], batchSha256,
		binary.BigEndian.AppendUint64(nil, deposit.AuthPin.GetVersion()), deposit.AuthPin.GetChain())
	return digest.Sum(nil), nil
}

// Commits deposit to this sidecar's own deposit ref of repoId: see the file header's deposits row.
func (self *RecordEvsStreams) Deposit(ctx context.Context, repoId Id, deposit *RecordStreamDeposit) (*RecordStreamCommit, error) {
	if deposit == nil || deposit.AuthPin == nil || deposit.DepositId == (Id{}) || deposit.Batch == nil {
		return nil, fmt.Errorf("%w: a deposit of no id, pin or batch", ErrRecordDraftInvalid)
	}
	sidecarId, err := self.sidecarId()
	if err != nil {
		return nil, err
	}
	if deposit.DepositorSidecarId != sidecarId {
		// another's deposit ref, as evs answers it (§11.8's refs table)
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE}
	}
	ctx, source, err := self.bindJournalSource(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.client.checkQueuedSend(ctx); err != nil {
		return nil, err
	}
	repo := self.client.Repo(repoId)
	refId := EvsDepositRefId(repoId, deposit.DepositorSidecarId)
	digest, err := recordEvsDepositDigest(repoId, deposit)
	if err != nil {
		return nil, err
	}
	journal, err := self.readJournal(repoId, deposit.PushId)
	if err != nil {
		return nil, err
	}
	dispatch := recordDispatchOf(ctx, repoId, deposit.PushId)
	if journal == nil {
		if dispatch != nil && dispatch.mustReplay {
			return nil, ErrEvsQueueContent
		}
		state, err := self.client.verifier.config()
		if err != nil {
			return nil, err
		}
		if state.Pin().GetVersion() < deposit.AuthPin.GetVersion() || !state.OnChain(deposit.AuthPin) {
			return nil, ErrEvsStreamPinBehind
		}
		built, err := func() (*evsDepositPush, error) {
			// the batch as the caller lends it, read a chunk at a time and never whole (owner decision 815)
			body := deposit.Batch
			reader := NewBlobReader(body)
			oid, err := EvsGitBlobOid(reader, body.Size())
			reader.Close()
			if err != nil {
				return nil, err
			}
			// one pump carries every log, so a deposit that waited here for a rotation, or for this device's own log,
			// would hold up the vault's push too: the writer asks again at the log's own next attempt
			dropKey, err := repo.newestDropKey(withoutGkmPinWait(ctx))
			if err != nil {
				return nil, err
			}
			head, err := repo.depositHeadAt(source, refId)
			if err != nil {
				return nil, err
			}
			built, err := repo.sealDeposit(ctx, dropKey, refId, EvsToken(deposit.DepositId), body, oid, head, deposit.PushId)
			if err != nil {
				return nil, err
			}
			built.sealed.Close()
			return built, nil
		}()
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		receipts, err := recordEvsJournalReceipts(built.receipts)
		if err != nil {
			return nil, err
		}
		journal = &recordEvsJournal{
			Kind: recordEvsJournalDeposit, PushId: deposit.PushId, Digest: digest, RefId: refId,
			Statement: built.built.Statement.Bytes, Payload: built.built.Payload, Receipts: receipts,
			TimeMs: built.built.Statement.Push.GetTimeMs(), Source: source,
		}
		if dispatch == nil {
			if err := self.writeJournal(repoId, journal); err != nil {
				return nil, err
			}
		}
	} else if journal.Kind != recordEvsJournalDeposit || !bytes.Equal(journal.Digest, digest) {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED, Recorded: true}
	}
	reply, err := self.post(ctx, repoId, recordEvsPushRoute, recordEvsPushPathRest, evsScopeDeposit, journal)
	if err != nil {
		self.dropUntaken(repoId, journal, err)
		if evsError, ok := EvsErrorOf(err); dispatch == nil && ok && evsError.DepositHead != nil {
			// the ref's head, which the caller's rebuilt deposit seals on
			if keepErr := repo.takeDepositHeadAt(source, refId, evsError.DepositHead); keepErr != nil {
				return nil, keepErr
			}
		}
		return nil, recordEvsRefusal(err)
	}
	if err := repo.keepDepositHeadAt(source, refId, reply.GetDepositHead()); err != nil {
		return nil, err
	}
	self.notify(repoId)
	return &RecordStreamCommit{Version: reply.GetVersion(), TimeMillis: journal.TimeMs, ConsumedThrough: reply.GetDepositHead().GetConsumedThrough()}, nil
}

// The repo's deposit refs, one a depositor, as evs lists them.
func (self *RecordEvsStreams) DepositRefs(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	heads, err := self.listHeads(ctx, repoId)
	if err != nil {
		return nil, err
	}
	refs := []*RecordStreamHead{}
	for _, head := range heads {
		if head.GetRefKind() != protocol.EvsRefKind_EVS_REF_DEPOSIT {
			continue
		}
		depositorId, err := IdFromBytes(head.GetOwnerSidecarId())
		if err != nil || !bytes.Equal(head.GetRefId(), EvsDepositRefId(repoId, depositorId).Bytes()) {
			continue
		}
		refs = append(refs, &RecordStreamHead{SidecarId: depositorId, Version: head.GetVersion(), RefId: EvsDepositRefId(repoId, depositorId)})
	}
	slices.SortFunc(refs, func(a *RecordStreamHead, b *RecordStreamHead) int { return a.SidecarId.Cmp(b.SidecarId) })
	return refs, nil
}

// What evs's read states of a deposit, its batch apart: the slot too once it opened.
func recordStreamDepositOf(deposit *EvsDeposit) *RecordStreamDepositVersion {
	version := &RecordStreamDepositVersion{
		Version: deposit.Version, PushId: deposit.PushId, TimeMillis: deposit.Time.UnixMilli(), DepositId: Id(deposit.EntryId),
		SlotId: deposit.SlotId,
	}
	if deposit.AuthPin != nil {
		version.AuthPin = &bridge.AuthPin{Version: deposit.AuthPin.GetVersion(), Chain: bytes.Clone(deposit.AuthPin.GetChain())}
	}
	return version
}

// A deposit ref's standing deposits, each opened and given to visit in version order (EvsRepo.ReadDeposits): each
// batch lent as evs's read holds it, a blob read for its visit alone, so no batch is read here and none outlives its
// visit (owner decision 815).
func (self *RecordEvsStreams) ReadDeposits(ctx context.Context, repoId Id, depositorSidecarId Id, opens func(deposit *RecordStreamDepositVersion) bool, visit func(deposit *RecordStreamDepositVersion) error) error {
	opensDeposit := func(deposit *EvsDeposit) bool { return opens == nil || opens(recordStreamDepositOf(deposit)) }
	err := self.client.Repo(repoId).readDeposits(ctx, depositorSidecarId, 0, opensDeposit, func(deposit *EvsDeposit, body io.Reader) error {
		batch, ok := body.(BlobSource)
		if !ok || batch.Size() != int64(min(deposit.Size, math.MaxInt64)) {
			// a body that is no source of its size: copied to a blob of its own for the visit
			copied, err := CopyToBlob(self.client.args.Store, nil, body, int64(min(deposit.Size, math.MaxInt64)))
			if err != nil {
				return err
			}
			defer copied.Close()
			batch = copied
		}
		version := recordStreamDepositOf(deposit)
		version.Batch = batch
		return visit(version)
	})
	if err != nil {
		return recordEvsRefusal(err)
	}
	return nil
}

// A CONSUME of the deposits that stand: see the file header's consume row.
func (self *RecordEvsStreams) Consume(ctx context.Context, repoId Id, consume *RecordStreamConsume) (*RecordStreamCommit, error) {
	if consume == nil || len(consume.DepositIds) == 0 {
		return nil, fmt.Errorf("%w: a CONSUME of nothing", ErrRecordDraftInvalid)
	}
	ctx, _, err := self.bindJournalSource(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.client.checkQueuedSend(ctx); err != nil {
		return nil, err
	}
	entryIds := make([]EvsToken, 0, len(consume.DepositIds))
	for _, depositId := range consume.DepositIds {
		entryIds = append(entryIds, EvsToken(depositId))
	}
	result, err := self.client.Repo(repoId).Consume(ctx, &EvsConsumeArgs{
		DepositRefId: EvsDepositRefId(repoId, consume.DepositorSidecarId), EntryIds: entryIds, ConsumedThrough: consume.ConsumedThrough,
	})
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	if result.PushId == (Id{}) {
		// nothing stood: another ingester consumed them first
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT}
	}
	self.notify(repoId)
	return &RecordStreamCommit{Version: result.Version, TimeMillis: self.client.clock.Now().UnixMilli()}, nil
}

// What an ERASE names, as recordEvsPushDigest a push.
func recordEvsEraseDigest(repoId Id, erase *RecordStreamErase) []byte {
	digest := sha256.New()
	digest.Write([]byte(recordEvsEraseDigestLabel))
	complete := []byte{0}
	if erase.Complete {
		complete[0] = 1
	}
	recordEvsDigestWrite(digest, repoId[:], erase.ErasureId[:], complete, erase.SealedNote)
	for _, key := range erase.Keys {
		recordEvsDigestWrite(digest, key.SlotId[:], binary.BigEndian.AppendUint32(nil, key.KeyIndex))
	}
	if erase.Completion {
		// a completion's statement is another (QD-1137); every other ERASE's digest stays as journals hold it
		recordEvsDigestWrite(digest, []byte("completion"))
	}
	return digest.Sum(nil)
}

// Commits erase on the repo's erasure ref: see the file header's erase row.
func (self *RecordEvsStreams) Erase(ctx context.Context, repoId Id, erase *RecordStreamErase) (*RecordStreamCommit, error) {
	if erase == nil || len(erase.Keys) == 0 {
		return nil, fmt.Errorf("%w: an ERASE of no key", ErrRecordDraftInvalid)
	}
	ctx, source, err := self.bindJournalSource(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.client.checkQueuedSend(ctx); err != nil {
		return nil, err
	}
	repo := self.client.Repo(repoId)
	digest := recordEvsEraseDigest(repoId, erase)
	journal, err := self.readJournal(repoId, erase.PushId)
	if err != nil {
		return nil, err
	}
	if journal == nil {
		args := &EvsEraseArgs{ErasureId: erase.ErasureId, Complete: erase.Complete, Note: erase.SealedNote, Completion: erase.Completion}
		slotMaxKeyCount := DefaultEvsFormatSettings().SlotMaxKeyCount
		for _, key := range erase.Keys {
			if uint64(slotMaxKeyCount) <= uint64(key.KeyIndex) {
				return nil, fmt.Errorf("%w: key index %d", ErrRecordDraftInvalid, key.KeyIndex)
			}
			args.Keys = append(args.Keys, &EvsErasedKey{SlotId: key.SlotId, KeyIndex: uint16(key.KeyIndex)})
		}
		attempt, err := repo.buildErase(ctx, args, erase.PushId, true)
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		attempt.close()
		if 0 < len(attempt.built.Parts) || 0 < len(attempt.receipts) {
			return nil, fmt.Errorf("%w: an ERASE whose note is past one part", ErrRecordDraftInvalid)
		}
		journal = &recordEvsJournal{
			Kind: recordEvsJournalErase, PushId: erase.PushId, Digest: digest, RefId: EvsErasureRefId(repoId),
			Statement: attempt.built.Statement.Bytes, Payload: attempt.built.Payload, TimeMs: attempt.built.Statement.Push.GetTimeMs(), Source: source,
		}
		if err := self.writeJournal(repoId, journal); err != nil {
			return nil, err
		}
	} else if journal.Kind != recordEvsJournalErase || !bytes.Equal(journal.Digest, digest) {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED, Recorded: true}
	}
	reply, err := self.post(ctx, repoId, recordEvsSlotsDeleteRoute, recordEvsSlotsDeletePathRest, evsScopeAdmin, journal)
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	// this device's push on the erasure ref, which its reads of the ref are held to (evs_read.go's own pushes row)
	self.client.epochs.noteCommitted(repoId, journal.RefId, reply.GetVersion())
	held := &EvsErasure{Version: reply.GetVersion(), ErasureId: erase.ErasureId, Complete: erase.Complete, Completion: erase.Completion, Note: erase.SealedNote}
	for _, key := range erase.Keys {
		held.Keys = append(held.Keys, &EvsErasedKey{SlotId: key.SlotId, KeyIndex: uint16(key.KeyIndex)})
	}
	repo.holdErasures(held)
	self.notify(repoId)
	return &RecordStreamCommit{Version: reply.GetVersion(), TimeMillis: journal.TimeMs}, nil
}

// The repo's committed ERASEs after afterVersion, their notes opened (EvsRepo.ReadErasures).
func (self *RecordEvsStreams) ReadErasures(ctx context.Context, repoId Id, afterVersion uint64) ([]*RecordStreamErasure, error) {
	erasures, err := self.client.Repo(repoId).ReadErasures(ctx, afterVersion)
	if errors.Is(err, ErrGkmAuthAhead) {
		return nil, fmt.Errorf("%w: %w", ErrRecordAuthAhead, err)
	} else if err != nil {
		return nil, recordEvsRefusal(err)
	}
	read := []*RecordStreamErasure{}
	for _, erasure := range erasures {
		recordErasure := &RecordStreamErasure{
			Version: erasure.Version, PushId: erasure.PushId, TimeMillis: erasure.Time.UnixMilli(), EraserSidecarId: erasure.EraserSidecarId,
			ErasureId: erasure.ErasureId, Complete: erasure.Complete, Completion: erasure.Completion, Unchecked: erasure.Unchecked, SealedNote: bytes.Clone(erasure.Note),
		}
		for _, key := range erasure.Keys {
			recordErasure.Keys = append(recordErasure.Keys, &RecordSlotKey{SlotId: key.SlotId, KeyIndex: uint32(key.KeyIndex)})
		}
		read = append(read, recordErasure)
	}
	return read, nil
}

// See recordKeyWaits.
func (self *RecordEvsStreams) keyTaken(repoId Id) <-chan struct{} {
	keys, ok := self.client.args.Gkm.(gkmRepoKeyHolder)
	if !ok {
		return nil
	}
	_, taken := keys.RepoKeyHeld(repoId)
	return taken
}

// Hints without a lock held when a ref moves and when its first subscription
// is ready. The last unsubscribe ends the repo's lease and listener.
func (self *RecordEvsStreams) Subscribe(repoId Id, callback func(repoId Id)) func() {
	subscriberId, first := func() (uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.subscriberCount += 1
		subscribers := self.repoIdSubscribers[repoId]
		if subscribers == nil {
			subscribers = map[uint64]func(repoId Id){}
			self.repoIdSubscribers[repoId] = subscribers
		}
		subscribers[self.subscriberCount] = callback
		return self.subscriberCount, len(subscribers) == 1
	}()
	if first {
		ctx, cancel := context.WithCancel(context.Background())
		removeListener := self.client.AddRepoChangeListener(&repoId, func(change *EvsRepoChange) {
			// on the subscriber's goroutine, which must not block: the callbacks run on their own
			go self.notify(repoId)
		})
		var subscription *EvsSubscription
		var subscriptionLock sync.Mutex
		go func() {
			leased, err := self.leaseRepo(ctx, repoId)
			if err != nil {
				if ctx.Err() == nil && self.client.log.V(1).Enabled() {
					self.client.log.Infof("[record]the lease of repo %s did not land: %v", repoId, err)
				}
				return
			}
			kept := func() bool {
				subscriptionLock.Lock()
				defer subscriptionLock.Unlock()
				if ctx.Err() != nil {
					leased.Close()
					return false
				}
				subscription = leased
				return true
			}()
			if kept && ctx.Err() == nil {
				// The key can arrive after the initial read and before lease
				// preparation. EVS starts from the pins already held.
				self.notify(repoId)
			}
		}()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.repoIdHints[repoId] = func() {
				cancel()
				removeListener()
				subscriptionLock.Lock()
				defer subscriptionLock.Unlock()
				subscription.Close()
			}
		}()
	}
	return func() {
		end := func() func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			subscribers := self.repoIdSubscribers[repoId]
			if _, ok := subscribers[subscriberId]; !ok {
				return nil
			}
			delete(subscribers, subscriberId)
			if 0 < len(subscribers) {
				return nil
			}
			delete(self.repoIdSubscribers, repoId)
			end := self.repoIdHints[repoId]
			delete(self.repoIdHints, repoId)
			return end
		}()
		if end != nil {
			end()
		}
	}
}

// Leases every ref of the repo, once its reader holds a key.
func (self *RecordEvsStreams) leaseRepo(ctx context.Context, repoId Id) (*EvsSubscription, error) {
	return self.client.subscribeOnceKeyed(ctx, repoId, &EvsSubscribeArgs{})
}
