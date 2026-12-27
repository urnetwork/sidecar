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
//	          next journal write of its repo
//	pin       each push declares its evs client's newest verified pin, which must be at or above the caller's, or the
//	          build is refused with ErrEvsStreamPinBehind and nothing is sent: see RecordStreamPush.AuthPin
//	deposits  a deposit seals once under the caller's push id and deposit id, as EvsRepo.Deposit seals each attempt
//	          (evs_deposit.go), its batch one file; the head a 200 or a BASE_STALE carries is kept, so the caller's
//	          rebuilt deposit seals on it; every refusal goes back, since a rebuilt deposit takes new ids. A read lends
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
//	          StreamReplayCount streams; else it replays from the first push, reading each push's payload once
//	walk      Streams walks a stream it has not read at its head from C_0, every statement verified, and the read of it
//	          that follows takes that walk at the same head rather than asking for and checking each statement again,
//	          within StreamWalkByteCount of statements; past it, at another head, or once the config log has moved,
//	          whose revocations every statement is judged by, the read walks for itself
//	counter   a token path's names are section 5.2's e/<n div 4,194,304>/<(n div 2,048) mod 2,048>/<n>: the level and
//	          leaf directories are found once each by trying their names under the push epoch's K_path, at most
//	          StreamLevelCount and 2,048 tries, and n by trying the leaf's 2,048 names from the one after the last
//	          found, so a push's consecutive counters cost one try each; DESIGN-COMPUTE §24.5's s/<n> body files are
//	          found the same way under s/, and any other path is refused as before
//	bodies    a body file at s/<n> is listed by its path, never read during a sync (CTXH-M11-02): ReadBody fetches one,
//	          walking and verifying the stream as a read does and rebuilding only that file from its version's payload,
//	          into the blob it hands on
//	hints     Subscribe leases the whole repo (EvsRepo.Subscribe) and listens to the client's verified changes. A new
//	          vault waits for its GKM view and reader key. This binding's own commits call the callbacks too, each with
//	          no lock held
//	away      on Community a store's holder may be another device (D-RECORD-16): a post that finds it offline
//	          (ErrEvsHolderOffline, §11.11) goes back at once, as EvsClient's retries take it, rather than after
//	          PushRetryCount tries a second apart; its journal stands, so the writer's plan, kept and sent again under
//	          its push id once the holder answers, burns no seq and raises no alarm (record_writer.go's away row)
//	merge     a vault merge's stream is one more owned ref of its ingester's, written and read as a record stream is,
//	          and its waiting deposits are files of this device's (record_evs_merge.go)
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
	// recently goes. A replay holds a few directories per 2,048 entries. Non-positive keeps none, so every read
	// replays its stream from the first push.
	StreamReplayCount int
	// The most bytes of signed statements that discovery's walks wait in for the reads that follow it: a stream past
	// it is walked again by its read. Non-positive keeps none, so every read walks for itself.
	StreamWalkByteCount int64
}

// 48 h of journal, past evs's 26 h, section 5.2's 3,584 level directories, 1,024 streams' replays, some MiB of
// directories at most, and 16 MiB of walked statements, some 4,000 pushes, waiting between a discovery and its reads.
func DefaultRecordEvsStreamsSettings() *RecordEvsStreamsSettings {
	return &RecordEvsStreamsSettings{
		JournalKeep:         48 * time.Hour,
		StreamLevelCount:    3584,
		StreamReplayCount:   1024,
		StreamWalkByteCount: 16 * 1024 * 1024,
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
	// each stream's replay as its newest read left it, and the count of reads that orders them for eviction
	streamKeyReplays map[recordStreamKey]*recordStreamReplay
	replayReadCount  uint64
	// each stream's walk that a discovery made and no read has taken yet
	streamKeyWalks map[recordStreamKey]*recordStreamWalk
	// each vault's listing that Streams made and MergedStreams has not taken yet (record_evs_merge.go)
	repoIdHeads map[Id][]*protocol.EvsHeadSummary
	// what the last look for each merge stream's close found, and the merge streams of this sidecar's that this
	// binding saw open and may push to
	mergeKeyCloses map[recordStreamKey]*recordEvsMergeLook
	mergeRefIdOpen map[Id]bool

	// one merge deposit, CONSUME, push or close at a time, held while it posts, so nothing lands between a merge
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
		client:            args.Client,
		store:             args.Store,
		settings:          settings,
		repoIdSubscribers: map[Id]map[uint64]func(repoId Id){},
		repoIdHints:       map[Id]func(){},
		streamKeyReplays:  map[recordStreamKey]*recordStreamReplay{},
		streamKeyWalks:    map[recordStreamKey]*recordStreamWalk{},
		repoIdHeads:       map[Id][]*protocol.EvsHeadSummary{},
		mergeKeyCloses:    map[recordStreamKey]*recordEvsMergeLook{},
		mergeRefIdOpen:    map[Id]bool{},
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

// This sidecar. ErrSidecarNoIdentity once its keychain holds none, as after a lock, a sign-out or the app's end, which a
// push still under way can meet: what it carries stays journaled.
func (self *RecordEvsStreams) sidecarId() (Id, error) {
	identity := self.client.args.Identity()
	if identity == nil {
		return Id{}, ErrSidecarNoIdentity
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
			Code: evsError.Code, Recorded: evsError.Recorded || EvsRefusalRecordable(evsError.Code), holderFull: evsError.holderFull(),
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
	if (self.Source == nil) != (source == nil) || (source != nil && *self.Source != *source) {
		return errEvsQueueStoreChanged
	}
	return nil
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
	return journal, nil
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
	if err := journal.checkSource(source); err != nil {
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
		return nil, fmt.Errorf("%w: a stream push of no entry or pin", ErrRecordDraftInvalid)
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
	if 0 < len(push.Entries) {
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
		args := &EvsStreamPushArgs{RefName: refName, PushId: push.PushId, Files: files, AuthPin: push.AuthPin}
		if 0 < len(push.Entries) {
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

// The listed writer ids discover streams. Their versions come from the canonical, freshly verified refs.
func (self *RecordEvsStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	heads, err := self.listHeads(ctx, repoId)
	if err != nil {
		return nil, err
	}
	repo := self.client.Repo(repoId)
	// what the last discovery walked and no read took is older than what this one finds
	self.dropStreamWalks(repoId)
	self.keepMergeHeads(repoId, heads)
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
		verified, err := self.streamHead(ctx, repo, refId, recordStreamKey{repoId: repoId, writerSidecarId: ownerId}, true, nil)
		if err != nil {
			return nil, err
		}
		if verified.Version != 0 {
			streams = append(streams, &RecordStreamHead{SidecarId: ownerId, Version: verified.Version, RefId: refId})
		}
	}
	slices.SortFunc(streams, func(a *RecordStreamHead, b *RecordStreamHead) int { return a.SidecarId.Cmp(b.SidecarId) })
	return streams, nil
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
	next          uint64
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
	tries := []uint64{}
	if self.next/recordStreamLeafEntryCount == leaf {
		tries = append(tries, self.next)
	}
	for i := uint64(0); i < recordStreamLeafEntryCount; i += 1 {
		tries = append(tries, leaf*recordStreamLeafEntryCount+i)
	}
	for _, n := range tries {
		if n == 0 {
			continue
		}
		token, err := EvsPathToken(self.pathKey, tokenPath[2], recordStreamName(n))
		if err != nil {
			return 0, false, err
		}
		if token == tokenPath[3] {
			self.next = n + 1
			return n, true, nil
		}
	}
	return 0, false, nil
}

// One stream of one repo: a writer's.
type recordStreamKey struct {
	repoId          Id
	writerSidecarId Id
	// a merge stream's ref (record_evs_merge.go), zero for the writer's record stream
	mergeRefId Id
}

// A stream's directories as a replay of its pushes from the first holds them, through a version whose C it keeps, so
// a read continues it only on the history it replayed: see the file header's replay row. Not safe for concurrent use.
type recordStreamReplay struct {
	through uint64
	chain   [sha256.Size]byte
	// by plaintext path, "" the root
	pathDirectories map[string]*recordStreamDirectory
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
	return &recordStreamReplay{through: self.through, chain: self.chain, pathDirectories: pathDirectories}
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

// The replay a read of the stream key names continues: the one the binding keeps when walked, the stream's statements
// from its first, passes through its version with its chain, else one of no push.
func (self *RecordEvsStreams) streamReplayOf(key recordStreamKey, refId Id, walked []*EvsVerifiedStatement) *recordStreamReplay {
	kept := self.savedReplay(key)
	if kept == nil || uint64(len(walked)) < kept.through || (0 < kept.through && walked[kept.through-1].Chain != kept.chain) {
		return newRecordStreamReplay(key.repoId, refId)
	}
	return kept
}

// Keeps replay as the stream key's, the newest read's on the history that read walked, dropping the stream read least
// recently past StreamReplayCount. Of two reads at once the later to finish is kept, which a third read continues
// from wherever it stands, its own history checked.
func (self *RecordEvsStreams) keepStreamReplay(key recordStreamKey, replay *recordStreamReplay) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.StreamReplayCount <= 0 {
		return
	}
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

// What a walk's statements are judged by: the config log as it stood, and the ref's merge, nil for one not merged.
type recordStreamWalkState struct {
	configVersion uint64
	configChain   string
	moved         *EvsMovedBoundary
}

// What a walk of the ref begun now is judged by.
func (self *RecordEvsStreams) walkState(repoId Id, refId Id) recordStreamWalkState {
	state := recordStreamWalkState{moved: self.client.MovedBoundary(repoId, refId)}
	if config, err := self.client.verifier.config(); err == nil {
		pin := config.Pin()
		state.configVersion, state.configChain = pin.GetVersion(), string(pin.GetChain())
	}
	return state
}

// A stream's whole history as a discovery verified it, from C_0 through a head whose chain it keeps.
type recordStreamWalk struct {
	version    uint64
	chain      [sha256.Size]byte
	state      recordStreamWalkState
	statements []*EvsVerifiedStatement
	byteCount  int64
}

// Keeps a discovery's verified walk of the stream key names, begun at state, for the read that follows it, unless the
// walks that wait would pass StreamWalkByteCount with it.
func (self *RecordEvsStreams) keepStreamWalk(key recordStreamKey, head *EvsVerifiedHead, state recordStreamWalkState) {
	walk := &recordStreamWalk{version: head.Version, chain: head.Chain, state: state, statements: head.Statements}
	for _, statement := range head.Statements {
		walk.byteCount += int64(len(statement.Statement.Bytes))
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.streamKeyWalks, key)
	byteCount := walk.byteCount
	for _, held := range self.streamKeyWalks {
		byteCount += held.byteCount
	}
	if byteCount <= self.settings.StreamWalkByteCount {
		self.streamKeyWalks[key] = walk
	}
}

// Takes the walk that waits for the stream key names where it reaches head, version and chain, and was judged by
// state, nil otherwise. It is one read's alone, and gone either way.
func (self *RecordEvsStreams) takeStreamWalk(key recordStreamKey, head *EvsVerifiedHead, state recordStreamWalkState) *recordStreamWalk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	walk := self.streamKeyWalks[key]
	delete(self.streamKeyWalks, key)
	if walk == nil || walk.version != head.Version || walk.chain != head.Chain || walk.state != state {
		return nil
	}
	return walk
}

// Drops every walk of repoId's streams that still waits.
func (self *RecordEvsStreams) dropStreamWalks(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key := range self.streamKeyWalks {
		if key.repoId == repoId {
			delete(self.streamKeyWalks, key)
		}
	}
}

// Verifies the canonical ref's complete signed history through its fresh head before pinning it. The walk holds
// kind, mode and owner constant. Check the last statement for those values, including when the head was already pinned.
// The head is held to the pin its read asked at and pinned with the walk, the read in flight until then, so a head
// another call of the client raised the pin past meanwhile stands where that raise's walk places it (evs_pin_walk.go).
func (self *RecordEvsStreams) streamHead(
	ctx context.Context, repo *EvsRepo, refId Id, key recordStreamKey, headOnly bool, history *recordWriterHistory,
) (*EvsVerifiedHead, error) {
	done := self.client.pins.beginRead(repo.repoId, refId)
	defer done()
	head, err := repo.pinnedHead(ctx, refId)
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	if !bytes.Equal(head.Head.GetRefId(), refId[:]) {
		return nil, fmt.Errorf("%w: a record stream head of another ref", ErrEvsReplyInvalid)
	}
	if headOnly {
		// An unchanged ref was already fully authenticated by the last replay. Discovery needs only its
		// version, so a fresh read at that same chain saves re-reading the entire log on each sync.
		known := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			replay := self.streamKeyReplays[key]
			return replay != nil && replay.through == head.Version && replay.chain == head.Chain
		}()
		if known {
			return head, nil
		}
	}
	if history != nil {
		if err := history.verify(ctx, self, head, key.writerSidecarId); err != nil {
			return nil, err
		}
		self.client.noteVerifiedHead(repo.repoId, refId, head.Head)
		return head, nil
	}
	chain := EvsChainStart(repo.repoId, refId)
	// before the walk, so one that a revocation overtakes is not carried past it
	walkState := self.walkState(repo.repoId, refId)
	var walked []*EvsVerifiedStatement
	if walk := self.takeStreamWalk(key, head, walkState); walk != nil {
		// the discovery before this read verified the same history, statement by statement, through the same head
		walked = walk.statements
	} else {
		walked, err = self.client.verifier.Walk(ctx, repo.repoId, refId, 0, chain, head.Version)
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
	}
	var push *protocol.EvsPush
	if len(walked) != 0 {
		last := walked[len(walked)-1]
		push, chain = last.Statement.Push, last.Chain
	}
	if err := recordCheckStreamHead(head, key.writerSidecarId, push, chain); err != nil {
		return nil, err
	}
	// the walk from C_0, which Pin holds to the pin as it stands and the chains other raises kept: a version of it on
	// another chain than the store holds is a fork, alarmed
	head.Statements = walked
	if err := self.client.verifier.Pin(head); err != nil {
		return nil, err
	}
	self.client.noteVerifiedHead(repo.repoId, refId, head.Head)
	if headOnly {
		self.keepStreamWalk(key, head, walkState)
	}
	return head, nil
}

// A stream's committed pushes after afterVersion, oldest first: see the file header's read and counter rows.
func (self *RecordEvsStreams) ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	return self.readStream(ctx, repoId, writerSidecarId, afterVersion, nil, nil)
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
}

// The sealed body at path that version of the writer's stream created, a blob its caller closes: see the file header's
// bodies row. NOT_FOUND for a version that created no such file, and for one a BASE that counts removed since.
func (self *RecordEvsStreams) ReadBody(ctx context.Context, repoId Id, writerSidecarId Id, version uint64, path string) (*Blob, error) {
	if _, ok := RecordBodyPathCounter(path); !ok || version == 0 {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}
	}
	body := &recordStreamBodyRead{version: version, path: path}
	if _, err := self.readStream(ctx, repoId, writerSidecarId, version-1, nil, body); err != nil {
		return nil, err
	}
	if !body.found {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}
	}
	return body.content, nil
}

// Replays the verified stream, collecting surviving entries by version, visiting files individually for writer
// recovery, or rebuilding one body file for ReadBody.
func (self *RecordEvsStreams) readStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64, writer *recordWriterStreamRead, body *recordStreamBodyRead) ([]*RecordStreamVersion, error) {
	return self.readStreamTo(ctx, recordStreamKey{repoId: repoId, writerSidecarId: writerSidecarId}, afterVersion, writer, body, nil)
}

// Only a private initial sync stages the result. Discovery and the signed walk use the usual verifier. A merge stream's
// read answers every version, one with no file left too, since its reader needs the whole chain to its boundary.
func (self *RecordEvsStreams) readStreamTo(ctx context.Context, streamKey recordStreamKey, afterVersion uint64, writer *recordWriterStreamRead, body *recordStreamBodyRead, stage *recordInitialReplay) ([]*RecordStreamVersion, error) {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	repoId, writerSidecarId, refId := streamKey.repoId, streamKey.writerSidecarId, streamKey.mergeRefId
	merged := refId != (Id{})
	repo := self.client.Repo(repoId)
	if !merged {
		var err error
		if refId, err = repo.resolveRefId(ctx, RecordStreamRefName(writerSidecarId), nil); err != nil {
			return nil, err
		}
	}
	var history *recordWriterHistory
	if writer != nil {
		history = &recordWriterHistory{replay: self.savedReplay(streamKey)}
		defer history.close()
	}
	head, err := self.streamHead(ctx, repo, refId, streamKey, false, history)
	if err != nil {
		return nil, err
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
		pathKey, err := keys.path(ctx, pathEpoch)
		if err != nil {
			return nil, err
		}
		counters, err := newRecordStreamCounters(pathKey)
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
	} else {
		replay = self.streamReplayOf(streamKey, refId, head.Statements)
	}
	// the token paths a BASE that counts removed, which a later read of their files finds gone
	removed := map[string]bool{}
	// the payloads of the versions this read answers
	payloads := map[uint64]*EvsCheckedPayload{}
	for statement, err := range history.walk(ctx, head) {
		if err != nil {
			return nil, err
		}
		base := statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) != 0
		answered := afterVersion < statement.Version && !base && (body == nil || statement.Version == body.version)
		replayed := replay.through < statement.Version
		if !answered && !replayed && !base {
			continue
		}
		payload, err := repo.pushPayload(ctx, head, statement)
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		counts := false
		if base {
			if counts, err = repo.baseJudged(refId, statement); err != nil {
				return nil, recordEvsRefusal(err)
			}
		}
		if counts {
			for _, change := range payload.Changes {
				if !change.WritesEntry() {
					removed[string(change.TokenPath.Bytes())] = true
				}
			}
		}
		if replayed {
			var counters *recordStreamCounters
			if 0 < len(payload.Changes) {
				// a push of no change, a PATH_EPOCH's, names no path under its epoch's key
				if counters, err = countersOf(statement.Statement.Push.GetPathEpoch()); err != nil {
					return nil, err
				}
			}
			if err := replay.apply(self.client.verifier, repoId, refId, statement, payload, counters, self.settings.StreamLevelCount); err != nil {
				// a config or pin this device cannot judge at proves nothing against the signer, as a walk holds it
				quiet := errors.Is(err, ErrEvsNoConfig) || errors.Is(err, ErrGkmAuthAhead) || errors.Is(err, ErrGkmAuthNotRetained)
				if !quiet {
					alarm := SidecarEvsAlarmTamper
					if errors.Is(err, ErrEvsVersionRule) {
						alarm = SidecarEvsAlarmVersionRule
					}
					self.client.alarm(repoId, refId, alarm, "", evsSignerOf(statement.Statement.Bytes))
				}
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
	self.keepStreamReplay(streamKey, replay)
	// every file the read rebuilds in one budget (blob.go), and the blobs it gives, entries and a body, closed where
	// the read fails (record_seam.go's file header)
	budget := self.client.newBlobBudget()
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
		push := statement.Statement.Push
		payload := payloads[statement.Version]
		if history != nil && push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) == 0 {
			payload, err = history.nextChanges()
			if err != nil {
				return nil, err
			}
		}
		if stage != nil && afterVersion < statement.Version && push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) == 0 {
			payload, err = stage.next(ctx, statement.Version)
			if err != nil {
				return nil, err
			}
		}
		if payload == nil && (!merged || statement.Version <= afterVersion) {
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
		counters, err := countersOf(push.GetPathEpoch())
		if err != nil {
			return nil, err
		}
		named := map[Id]bool{}
		for change, err := range stage.writes(ctx, payload) {
			if err != nil {
				return nil, err
			}
			entry := &protocol.EvsEntryVersion{}
			if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
				return nil, fmt.Errorf("%w: a stream entry that does not parse", ErrEvsEntryRefused)
			}
			if entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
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
				if body == nil {
					version.Bodies = append(version.Bodies, &RecordStreamBodyFile{Path: path, PaddedByteCount: entry.GetPaddedSize()})
					continue
				}
				if path != body.path {
					continue
				}
				content, err := self.streamFile(ctx, keys, budget, head, statement, change, entry)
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
			if body != nil {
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
			content, err := func() (*Blob, error) {
				blob, err := self.streamFile(ctx, keys, budget, head, statement, change, entry)
				if writer != nil && errors.Is(err, ErrEvsErased) {
					writer.missingCounter = max(writer.missingCounter, n)
					return nil, nil
				}
				return blob, err
			}()
			if errors.Is(err, ErrEvsErased) {
				// its key a committed ERASE destroyed, no BASE having removed it yet: nothing to give (the file
				// header's erased row)
				continue
			}
			if err != nil {
				return nil, recordEvsRefusal(err)
			}
			if writer != nil {
				if content == nil {
					continue
				}
				// writer recovery parses the entry: read whole here, one at a time
				entryBytes, err := RecordStreamBytes(content)
				content.Close()
				if err != nil {
					return nil, err
				}
				if err := writer.file(n, entryBytes); err != nil {
					return nil, err
				}
				continue
			}
			if stage != nil {
				if err := stage.entry(ctx, n, content); err != nil {
					return nil, err
				}
				continue
			}
			// the entry's blob, handed on unread (record_seam.go's file header)
			given = append(given, content)
			version.Entries = append(version.Entries, &RecordStreamEntry{Path: path, Entry: content})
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

// The content of the file change creates in statement's push, rebuilt into a blob within budget; keys are the repo's.
func (self *RecordEvsStreams) streamFile(
	ctx context.Context, keys *evsReadKeys, budget *BlobBudget, head *EvsVerifiedHead, statement *EvsVerifiedStatement,
	change *EvsCheckedChange, entry *protocol.EvsEntryVersion,
) (*Blob, error) {
	result := &evsReadResult{refId: head.RefId, head: head, keys: keys, objects: newEvsReadObjectsWithin(self.client, budget)}
	defer result.objects.close()
	verified := &EvsVerifiedPath{TokenPath: change.TokenPath, EntryBytes: change.EntryVersion, Entry: entry, Statement: statement.Statement, CommitVersion: statement.Version}
	blob, _, _, err := self.client.Repo(head.RepoId).reconstructContent(ctx, result, verified, nil)
	return blob, err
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
			dropKey, err := repo.waitDropKey(ctx)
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
		if evsError, ok := EvsErrorOf(err); dispatch == nil && ok && evsError.DepositHead != nil {
			// the ref's head, which the caller's rebuilt deposit seals on
			if keepErr := repo.keepDepositHeadAt(source, refId, evsError.DepositHead); keepErr != nil {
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
	self.notify(repoId)
	return &RecordStreamCommit{Version: reply.GetVersion(), TimeMillis: journal.TimeMs}, nil
}

// The repo's committed ERASEs after afterVersion, their notes opened (EvsRepo.ReadErasures).
func (self *RecordEvsStreams) ReadErasures(ctx context.Context, repoId Id, afterVersion uint64) ([]*RecordStreamErasure, error) {
	erasures, err := self.client.Repo(repoId).ReadErasures(ctx, afterVersion)
	if err != nil {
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

// A Record subscriber can see a verified vault before GKM has the same state or
// the first reader key, before EVS can maintain the subscription.
func (self *RecordEvsStreams) leaseRepo(ctx context.Context, repoId Id) (*EvsSubscription, error) {
	repo := self.client.Repo(repoId)
	settings := self.client.settings
	maxWait := settings.SubscribeRetryMaxWait
	wait := min(settings.SubscribeRetryMinWait, maxWait)
	for ctx.Err() == nil {
		lease, err := repo.Subscribe(ctx, &EvsSubscribeArgs{})
		if !errors.Is(err, ErrGkmNoRepo) && !errors.Is(err, ErrGkmUnavailable) {
			return lease, err
		}
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.client.clock.After(wait):
		}
		wait += min(wait, maxWait-wait)
	}
	return nil, ctx.Err()
}
