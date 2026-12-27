//go:build !ios_extension

// The write queue (§11.11's queue and settle rows; D-EVS-76, D-SDK-37, D-MCP-36's device half; owner decision 816;
// EVS1-M5-01): on Community a device whose store another device holds accepts each change it makes while that holder
// cannot be reached, keeps it until it is delivered, and delivers each in the order made once the holder answers
// (evs_queue_deliver.go), conflicts settling as evs's version checks settle them online.
//
//	when     only a client whose store another device holds (EvsClient.cacheHolder): a Write or a Deposit queues where
//	         a change already waits that it must come after (the order row), or where its own try met the holder away
//	         (EVS_HOLDER_OFFLINE), the attempt it may have sent kept with it; on Pro's and Team's hosted store, on an
//	         island and on the holder itself nothing queues, and a caller hears every error as before
//	record   queue/r/<seq> in the evs component's sealed store: its queue_id (an Id, which §16.5 shows as
//	         `queued:<id>`), seq, kind, repo and ref, the writes with their bases, the effect key and the provenance its
//	         push seals (agent, tainted, limited_use), the holder it waits for, and its SENT attempts as the git journal
//	         keeps them (push id, ref, statement hash, base version and chain, time, parts); written before its content
//	         and marked filling, so a kill between leaves a record the next load drops with whatever content it kept,
//	         and the caller, who heard nothing, writes again
//	kinds    file (a Write's write or removal) and deposit (a Deposit's body) are built here; record and outbox are the
//	         record and mail tracks' (STORAGE-814 T47, T76), which make them through this queue, and delivery ends one
//	         it cannot deliver refused (EVS_QUEUE_KIND). Desktop Git reservations use the same source order,
//	         with the objects and signed attempt journal held by their original mount (evs_local_queue.go).
//	content  a write's content and a deposit's body go to the cache (evs_mirror_cache.go) as chunks of
//	         QueueChunkByteCount, each kept as a segment named by SHA-256 of its queue_id, index and bytes under the
//	         queued pin, which no eviction passes, so a queue may hold the cache past its cap (§11.11's evict row); the
//	         record names each chunk and the content's SHA-256, which delivery checks as it streams the content back
//	         into the write's one blob budget, so no queued content is held whole in memory (owner decision 815)
//	base     a write naming a queued change (IfQueued, `queued:<id>`) waits behind it, a conflict at once where that is
//	         not the path's newest queued change; one naming a version (IfBaseVersion) is held to it, a conflict at once
//	         where a change of the path waits (D-MCP-36's any other base_version); one naming neither waits behind the
//	         path's newest queued change, else is held to the newest version of the path this device knows, its read
//	         record's or the one it last wrote (IfVersion), so a newer version at the holder answers PATH_CONFLICT at
//	         delivery (D-SDK-37), and a path this device knows nothing of is written as an online Write writes it
//	join     a file write may join a waiting file change instead of waiting behind it, so the holder takes both in one
//	         push (QD-1885: a desktop's or/ records join its away-send's o/ entry; evs_queue_join.go): only a change of
//	         the same store, repo and ref that no delivery round has picked, with no attempt sent, kept whole and not
//	         owned by a foreground caller. A path it writes takes the new write under its own base, the content it
//	         held released; a new path joins with the base the write carries. The joined writes are named in the
//	         record (joining) before their content is kept, and applied after; the replaced contents (released) leave
//	         the cache last; so a kill leaves the change as it was or as joined, and the next load drops the rest
//	order    a repo's changes for one store are a lane, delivered in the order made. One that gets nowhere for a reason of
//	         its repo's holds its lane alone (evs_queue_deliver.go's held row; owner decision 1464): a write to another
//	         repo neither queues behind it nor waits for it, and After names a change of the same lane always
//	index    queue/p/<key>: a path's newest waiting change and the version this device last wrote it at; queue/k/<key>:
//	         an effect key's change; each key an HMAC under the queue's own key (queue/key), so no path or effect key
//	         shows in a name (I-13). A load rebuilds both from the records
//	ended    queue/d/<queue_id>: a change's outcome, committed (push id, version, path versions), conflict (PATH_CONFLICT)
//	         or refused (its code), the last two raising evs_conflict, kept QueueOutcomeKeep for QueueLookup and longer
//	         while a waiting change still depends on it; its content leaves the cache as it ends
//	kept     what a person wrote and the holder didn't take has no other copy, so the record and the content stay, whatever
//	         QueueOutcomeKeep, until the person has decided (evs_queue_conflict.go; owner decisions 1458 and 1466): a file
//	         change in a repo where people keep files, in a conflict or refused for good, a message to send that was
//	         refused, and a deposit (evs_queue_again.go). A file's goes too where the person has deleted the file's old
//	         versions for good on this device and the file itself is deleted, a write that waits going with them
//	         (evs_queue_drop.go; owner decision 1469)
//	room     what waits and what is kept hold at most QueueByteCount: past it a new write is refused where it is made
//	         (ErrEvsQueueFull), never taken and dropped later; a queue that holds nothing takes any one write, and an
//	         online write that turns out to wait keeps the place it was given before
//	status   QueueStatus: the changes waiting and the holder, "N changes waiting for <holder>", the quiet sync status
//	         the storage status's Queued carries and never the migration bar, with why they wait where the holder is
//	         there (QueueWaits), and those kept for the person (UnsettledChanges); QueueLookup: a change by its effect key
//
// On every leg but the ios_extension legs; delivery links where a store another device holds is reached
// (evs_queue_deliver.go). Safe for concurrent use: one change is queued or ended at a time.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol"
)

// The kinds of change the queue keeps (see the file header).
type EvsQueueKind string

const (
	EvsQueueKindFile    EvsQueueKind = "file"
	EvsQueueKindDeposit EvsQueueKind = "deposit"
	EvsQueueKindRecord  EvsQueueKind = "record"
	EvsQueueKindOutbox  EvsQueueKind = "outbox"
	EvsQueueKindGit     EvsQueueKind = "git"
)

// Where a queued change stands.
type EvsQueueState string

const (
	// Waiting for the holder.
	EvsQueueWaiting EvsQueueState = "waiting"
	// Delivered: committed at the holder.
	EvsQueueCommitted EvsQueueState = "committed"
	// A file PATH_CONFLICT or a stale Git TIP with no unique commit to preserve (§11.11).
	EvsQueueConflict EvsQueueState = "conflict"
	// Refused for good, with its code.
	EvsQueueRefused EvsQueueState = "refused"
)

// The codes a change ends with that are the queue's own, beside evs's refusal codes.
const (
	// A kind this build delivers none of.
	EvsQueueCodeKind = "EVS_QUEUE_KIND"
	// Its content in the cache is gone or does not read as it was kept, or a git change's commits went with the mount's
	// git store.
	EvsQueueCodeContent = "EVS_QUEUE_CONTENT"
	// A change based on a queued change that did not land.
	EvsQueueCodeBase = "EVS_QUEUE_BASE"
	// A write this device refused for good on its inputs.
	EvsQueueCodeInvalid = "EVS_QUEUE_INVALID"
	// A change that ends refused past QueueFailureCount failures that gave no final answer.
	EvsQueueCodeFailed = "EVS_QUEUE_FAILED"
	// A deposit whose saved request evs no longer answers: it may have landed, and is never sealed again
	// (evs_deposit.go's queue row).
	EvsQueueCodeUncertain = "EVS_QUEUE_UNCERTAIN"
)

// A write made on a queued change that wasn't saved since and is kept for the person (evs_queue_conflict.go); beside the
// conflict that any write on a change that no longer waits is.
var ErrEvsQueueBaseKept = errors.New("evs: the queued change this write is made on wasn't saved, and is kept for the person")

// EVS_QUEUE_FULL, the code of an *EvsQueueFullError as a tool, the sdk and the cli name it.
const EvsQueueFullCode = "EVS_QUEUE_FULL"

// A new write that the queue has no room for. It wasn't taken, so the caller still has it. Its text names no file and
// no holder (I-13).
type EvsQueueFullError struct {
	// What the queue holds, what it may hold, and the refused write's own bytes.
	HeldByteCount  int64
	LimitByteCount int64
	WriteByteCount int64
	// The changes that wait, and those kept for the person: with none kept, only the holder makes room.
	WaitingCount int
	KeptCount    int
}

// The code, and what a person can do about it.
func (self *EvsQueueFullError) Error() string {
	text := fmt.Sprintf("%s: this device has no room for another change until the store takes some (%d changes wait)", EvsQueueFullCode, self.WaitingCount)
	if 0 < self.KeptCount {
		text += fmt.Sprintf(", or until the %d that couldn't be saved are saved elsewhere or discarded", self.KeptCount)
	}
	return text + "; nothing was saved"
}

// Whether target is ErrEvsQueueFull.
func (self *EvsQueueFullError) Is(target error) bool {
	return target == ErrEvsQueueFull
}

// EvsQueueFullCode.
func (self *EvsQueueFullError) Code() string {
	return EvsQueueFullCode
}

// The prefix §16.5 names a queued change by as a base_version.
const evsQueuedBasePrefix = "queued:"

// A queued change as a base_version names it: `queued:<id>`.
func EvsQueuedBase(queueId Id) string {
	return evsQueuedBasePrefix + queueId.String()
}

// The queue_id a base_version names, false for a base_version that names none.
func ParseEvsQueuedBase(text string) (Id, bool) {
	rest, ok := strings.CutPrefix(text, evsQueuedBasePrefix)
	if !ok {
		return Id{}, false
	}
	queueId, err := ParseId(rest)
	if err != nil {
		return Id{}, false
	}
	return queueId, true
}

var (
	// A queue record or index that does not read as this file writes it.
	ErrEvsQueueInvalid = errors.New("evs: a write queue record that does not read")
	// A queued change's content that is gone from the cache, or reads as other bytes than were kept.
	ErrEvsQueueContent = errors.New("evs: a queued change's content is not as it was kept")
	// The changes that wait and those kept for the person take all the room there is for them here: the write wasn't
	// taken. What errors.Is matches an *EvsQueueFullError by.
	ErrEvsQueueFull = errors.New("evs: no room for another change on this device")
	// A pending revocation stopped delivery, leaving the queued change waiting.
	errEvsQueueFirst = errors.New("evs: the write queue waits for a revocation to land first")
)

// The queue's files in the evs component's store.
const (
	evsQueueDirectory     = "queue"
	evsQueueKeyName       = "key"
	evsQueueWaitingPrefix = "r/"
	evsQueueEndedPrefix   = "d/"
	evsQueuePathPrefix    = "p/"
	evsQueueEffectPrefix  = "k/"
	evsQueueDropPrefix    = "e/"
	evsQueueRecordVersion = 1
	// a record's chunk list and writes are small, a 2 GiB file's 512 chunk ids among them
	evsQueueRecordMaxByteCount = 1024 * 1024
	// queue_id and the chunk's index lead each chunk's bytes, so no two chunks share a segment id
	evsQueueChunkPrefixByteCount = 16 + 4
	evsQueueBarrierSent          = "evs.queue.sent"
)

// A position in the authenticated holder's queue. The mount keeps the objects and signed attempts.
type evsQueueGit struct {
	RefId       Id     `json:"ref_id"`
	LocalSeq    uint64 `json:"local_seq"`
	Old         string `json:"old,omitempty"`
	New         string `json:"new,omitempty"`
	Pin         string `json:"pin,omitempty"`
	Accepted    bool   `json:"accepted,omitempty"`
	Covered     bool   `json:"covered,omitempty"`
	TipConflict bool   `json:"tip_conflict,omitempty"`
	// its commits went with the mount's bare repository before they were sent
	Lost bool `json:"lost,omitempty"`
}

// One change as the queue keeps it: queue/r/<seq> while it waits, queue/d/<queue_id> once it ended.
type evsQueueRecord struct {
	Version int          `json:"version"`
	QueueId Id           `json:"queue_id"`
	Seq     uint64       `json:"seq"`
	Kind    EvsQueueKind `json:"kind"`
	Git     *evsQueueGit `json:"git,omitempty"`
	RepoId  Id           `json:"repo_id"`
	// the ref's name bytes, nil for main
	RefName []byte `json:"ref_name,omitempty"`
	// a file change's writes, in its push's order
	Writes []*evsQueueWrite `json:"writes,omitempty"`
	// a deposit's body, and the request its delivery prepared, which a restart replays until evs answers it
	Body    *evsQueueContent   `json:"body,omitempty"`
	Deposit *evsDepositRequest `json:"deposit,omitempty"`
	// The RECORD writer owns the sealed entries and their slots until it acknowledges this plan.
	Record *evsQueuedRecordPlan `json:"record,omitempty"`
	// the use's effect key, "" for none
	EffectKey string `json:"effect_key,omitempty"`
	// the provenance its push seals
	AgentId    *Id  `json:"agent_id,omitempty"`
	Tainted    bool `json:"tainted,omitempty"`
	LimitedUse bool `json:"limited_use,omitempty"`
	// the holder it was made away from, its name "" where none was heard
	HolderId *Id               `json:"holder_id,omitempty"`
	Holder   string            `json:"holder,omitempty"`
	Source   *evsCacheStoreRef `json:"source,omitempty"`
	MadeMs   int64             `json:"made_ms"`
	// written before its content and cleared after it (the file header's record row)
	Filling bool `json:"filling,omitempty"`
	// a join's writes, named before their content is kept and cleared as they are applied, and the contents the join
	// replaced, named as it is applied and cleared once they leave the cache (the file header's join row)
	Joining  []*evsQueueWrite   `json:"joining,omitempty"`
	Released []*evsQueueContent `json:"released,omitempty"`
	// each attempt sent and not yet resolved, kept before its statement's first POST
	Attempts []*evsQueueAttempt `json:"attempts,omitempty"`
	// deliveries that failed with neither a final answer nor one that says that it passes
	Failures int `json:"failures,omitempty"`
	// an entry of the mail outbox: its content is a message, and MAIL plans a conflict of it again itself
	Outbox bool `json:"outbox,omitempty"`

	State EvsQueueState `json:"state"`
	// committed: the push, the ref version it committed at, and each write's path version, a removal's the one it
	// removed past; a deposit's entry id
	PushId        *Id      `json:"push_id,omitempty"`
	CommitVersion uint64   `json:"commit_version,omitempty"`
	PathVersions  []uint64 `json:"path_versions,omitempty"`
	EntryId       EvsToken `json:"entry_id,omitempty"`
	// conflict and refused: the code
	Code    string `json:"code,omitempty"`
	EndedMs int64  `json:"ended_ms,omitempty"`
	// conflict: the code of the change it was based on, where that one was refused for good
	BaseRefused string `json:"base_refused,omitempty"`
	// written in a repo where people keep files, as its row said then: the row can be gone once a share ended
	PeoplesRepo bool `json:"peoples_repo,omitempty"`
	// conflict and refused: the content is still in the cache, for the person to decide (the file header's kept row), and
	// the person has, which is written before the content goes, so a kill between them is finished at the next load
	Kept    bool `json:"kept,omitempty"`
	Settled bool `json:"settled,omitempty"`
}

// An ordered RECORD batch. The queue id is also on the writer's plan. A definite refusal spends a statement,
// not the writer's entries or their position. Commit stays here until the writer finishes its local acknowledgement.
type evsQueuedRecordPlan struct {
	WriterId Id                  `json:"writer_id"`
	Deposit  bool                `json:"deposit"`
	Request  *evsQueueWireFile   `json:"request,omitempty"`
	Rebuild  *Id                 `json:"rebuild,omitempty"`
	Recount  bool                `json:"recount,omitempty"`
	Commit   *RecordStreamCommit `json:"commit,omitempty"`
}

// One path's write of a file change, and its base.
type evsQueueWrite struct {
	Path            string           `json:"path"`
	Mode            uint32           `json:"mode,omitempty"`
	Remove          bool             `json:"remove,omitempty"`
	Versioning      string           `json:"versioning,omitempty"`
	ForceCheckpoint bool             `json:"force_checkpoint,omitempty"`
	Content         *evsQueueContent `json:"content,omitempty"`
	// at most one: the path version the write is held to (EvsPathWrite.IfVersion), §16.2's base_version
	// (IfBaseVersion), or the queued change it waits behind, held to the version that one lands at
	IfVersion     *uint64 `json:"if_version,omitempty"`
	IfBaseVersion *uint64 `json:"if_base_version,omitempty"`
	After         *Id     `json:"after,omitempty"`
}

// A queued content: its size, SHA-256 and each chunk's segment id in the cache.
type evsQueueContent struct {
	Size   int64    `json:"size"`
	Sha256 []byte   `json:"sha256"`
	Chunks [][]byte `json:"chunks,omitempty"`
}

// One attempt sent for a queued change, as the git journal keeps one (EvsJournalAttempt).
type evsQueueAttempt struct {
	PushId          Id     `json:"push_id"`
	RefId           Id     `json:"ref_id"`
	StatementSha256 []byte `json:"statement_sha256"`
	Statement       []byte `json:"statement,omitempty"`
	BaseVersion     uint64 `json:"base_version"`
	BaseChain       []byte `json:"base_chain"`
	TimeMs          int64  `json:"time_ms"`
	Parts           bool   `json:"parts,omitempty"`
	ReplayUnapplied bool   `json:"replay_unapplied,omitempty"`
	// each write's path version, should the attempt be found in the history
	PathVersions []uint64 `json:"path_versions,omitempty"`
}

// An attempt as the queue keeps it, from its plan and its built push: its path versions are the plan's, a removal's
// the one it removed past, in writes' order.
func evsQueueAttemptOf(plan *EvsWritePlan, attempt *evsPushAttempt, writes []*EvsPathWrite) *evsQueueAttempt {
	pathVersions := map[string]uint64{}
	for _, planned := range plan.Paths {
		version := planned.Version
		if planned.Remove {
			version = planned.BaseEntryVersion + 1
		}
		pathVersions[planned.Path] = version
	}
	queued := &evsQueueAttempt{
		PushId: attempt.pushId, RefId: plan.RefId, BaseVersion: plan.BaseVersion, BaseChain: bytes.Clone(plan.BaseChain[:]),
		Parts: 0 < len(attempt.built.Parts),
	}
	if statement := attempt.built.Statement; statement != nil {
		queued.StatementSha256 = bytes.Clone(statement.Sha256[:])
		queued.Statement = bytes.Clone(statement.Bytes)
		queued.TimeMs = statement.Push.GetTimeMs()
	}
	for _, write := range writes {
		queued.PathVersions = append(queued.PathVersions, pathVersions[write.Path])
	}
	return queued
}

// queue/p/<key>: a path's newest waiting change, and the version this device's own last write of it landed at.
type evsQueuePathNote struct {
	QueueId *Id    `json:"queue_id,omitempty"`
	Seq     uint64 `json:"seq,omitempty"`
	// the path version, and whether that write removed the path
	Written        *uint64 `json:"written,omitempty"`
	WrittenRemoved bool    `json:"written_removed,omitempty"`
}

// queue/k/<key>: an effect key's change.
type evsQueueEffectNote struct {
	QueueId Id     `json:"queue_id"`
	Seq     uint64 `json:"seq"`
}

// queue/key.
type evsQueueKeyRecord struct {
	Key []byte `json:"key"`
}

// What QueueLookup and QueueEntries answer of a change.
type EvsQueueEntry struct {
	QueueId Id
	Kind    EvsQueueKind
	State   EvsQueueState
	RepoId  Id
	RefName []byte
	// a file change's paths, never logged (I-13)
	Paths []string
	// committed: its push, the ref version and each path's version; a deposit's entry id
	PushId        *Id
	CommitVersion uint64
	PathVersions  []uint64
	EntryId       EvsToken
	// conflict and refused: the code, PATH_CONFLICT or TIP for a conflict
	Code string
	// conflict and refused: its content is kept on this device until the person decides (UnsettledChanges)
	Kept bool
	// the queue's count while it waits, 0 once it ended
	Count int
}

// The quiet sync status (§11.11's status row): never the migration bar.
type EvsQueueStatus struct {
	// Changes waiting: this queue's and the local tier's git updates.
	Count int
	// The holder they wait for, and its name, "" where none was heard.
	HolderId *Id
	Holder   string
	// Changes that ended in a conflict or refused, kept QueueOutcomeKeep, and a person's until the person has decided.
	Conflicts int
	Refused   int
	// What the person has to decide on (UnsettledChanges).
	Kept int
	// Why the changes wait although the holder is there.
	Waits EvsQueueWaits
	// "N changes waiting for <holder>", "" with none waiting.
	Text string
}

// One client's queue.
type evsQueue struct {
	client *EvsClient
	// what the status source reads without the lock: the changes waiting, those kept for the person, and why they wait
	waitingCount atomic.Int64
	// the holder whose last answer to a waiting change was that it has no room, else nil (evs_queue_deliver.go's full
	// row), and why the changes wait, both read as waitingCount is
	fullHolderId atomic.Pointer[Id]
	waits        atomic.Pointer[EvsQueueWaits]
	// changes ended since the start: how the delivery loop sees that a round got on
	endedCount atomic.Int64

	lock   sync.Mutex
	loaded bool
	// loaded, for the status source, which takes no lock
	loadedOnce atomic.Bool
	key        []byte
	// Foreground callers own these SENT records until they receive an answer or release them to delivery.
	foreground map[Id]bool
	// A live writer is required to open and acknowledge its durable plans.
	recordWriter atomic.Pointer[recordWriter]
	// Separate from durable queue state. Serializes registration and
	// short admission decisions only. No callbacks or storage work.
	recordLock  sync.Mutex
	recordOwner *evsRecordQueueOwner
	// One position per admitted plan, rebuilt from the waiting records at startup.
	recordSeqs map[Id]uint64
	// Each lane's waiting changes, the oldest first, those a foreground caller owns among them. A change with no source
	// is in none
	lanes map[evsQueueLane][]uint64
	// the lanes whose oldest change got nowhere, in memory alone: a start tries each again
	held map[evsQueueLane]*evsQueueHold
	// the next round tries every held lane, whatever its pause (retryHeld)
	retryAll atomic.Bool
	// the highest seq kept, waiting or ended
	lastSeq uint64
	// the holder the newest change was made away from
	holderId *Id
	holder   string
	// ended changes kept, by state
	conflicts int
	refused   int
	// the kept changes, each with the change it was based on, and how many the person has to decide on: those no later kept
	// one was based on (evs_queue_conflict.go). The count is read without the lock
	unsettled      map[Id]*Id
	unsettledCount atomic.Int64
	// what the change of a choice under way holds in the cache
	settlingByteCount atomic.Int64
	// one choice at a time, across its write
	settleLock sync.Mutex

	// the change a delivery round picked (pick), which no join rewrites until the round lets it go, and closed as it
	// does (release)
	picked     *Id
	pickedDone chan struct{}

	// a change was queued, or the holder's state moved: the delivery loop's wake
	wake chan struct{}
	// one delivery round at a time, across a generation's end and the next one's start
	deliverLock sync.Mutex
	// when the drops this device made are looked at next, in unix ms, 0 at the next round (evs_queue_drop.go)
	dropLookMs atomic.Int64
	// both the file/deposit and git journals run the same pending-statement check
	revocationLock sync.Mutex

	// a test's kill: called at each of delivery's kill points (evs_queue_deliver.go), its error ending the round there
	// as a kill would, nothing after it written. Nil in a build's own use.
	killAt func(point string) error
}

// What one order of delivery holds within (owner decision 1464): a repo's changes for one store. A change is held up by
// those of its own lane made before it, and by no other lane's.
type evsQueueLane struct {
	source evsCacheStoreRef
	repoId Id
}

// A lane whose oldest change a round couldn't deliver, for a reason of its own.
type evsQueueHold struct {
	// the rounds in a row that got nothing on there
	stalls int
	// when it is tried again
	until time.Time
	// the round under way tries it
	due bool
}

// Adds a change to its lane as it starts to wait; the caller holds the queue's lock. A seq is never lower than one that
// was given before, so the lane stays in order.
func (self *evsQueue) enterLaneWithLock(record *evsQueueRecord) {
	if record.Source != nil {
		lane := evsQueueLane{source: *record.Source, repoId: record.RepoId}
		self.lanes[lane] = append(self.lanes[lane], record.Seq)
	}
}

// Takes a change that waits no longer out of its lane, which got on and is held no more; the caller holds the queue's
// lock.
func (self *evsQueue) leaveLaneWithLock(record *evsQueueRecord) {
	if record.Source == nil {
		return
	}
	lane := evsQueueLane{source: *record.Source, repoId: record.RepoId}
	delete(self.held, lane)
	if index, found := slices.BinarySearch(self.lanes[lane], record.Seq); found {
		self.lanes[lane] = slices.Delete(self.lanes[lane], index, index+1)
	}
	if len(self.lanes[lane]) == 0 {
		delete(self.lanes, lane)
	}
}

// Whether a new change of repoId for source has a waiting one to come after: any that waits, but for those of another
// lane that is held. The caller holds the queue's lock.
func (self *evsQueue) behindWithLock(source evsCacheStoreRef, repoId Id) bool {
	for lane := range self.lanes {
		if lane.source == source && (lane.repoId == repoId || self.held[lane] == nil) {
			return true
		}
	}
	return false
}

// The delivery's seams (evs_queue_deliver.go, which sets them where it links): nil on the legs that reach no store
// another device holds, where nothing queues.
var (
	evsQueueRunLoop     func(ctx context.Context, client *EvsClient)
	evsQueueDeliverOnce func(ctx context.Context, client *EvsClient) error
)

// Runs the queue's delivery until ctx ends (EvsComponent.Attach): nothing where delivery does not link.
func (self *EvsClient) runQueue(ctx context.Context) {
	if run := evsQueueRunLoop; run != nil {
		run(ctx, self)
	}
}

// One delivery round now (evs_queue_deliver.go's file header): its revocations first, then each waiting change in the
// order made until one stops it, answering why it stopped. Nil with nothing waiting, and where delivery does not link.
func (self *EvsClient) DeliverQueue(ctx context.Context) error {
	if deliver := evsQueueDeliverOnce; deliver != nil {
		return deliver(ctx, self)
	}
	return nil
}

// The file/deposit and git journals both finish pending revocations before sending a queued change.
func (self *EvsClient) checkQueuedRevocations(ctx context.Context) error {
	first := self.args.QueueFirst
	if first == nil {
		return nil
	}
	queue := self.writeQueue()
	queue.revocationLock.Lock()
	defer queue.revocationLock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := first(ctx); err != nil {
		return fmt.Errorf("%w: %w", errEvsQueueFirst, err)
	}
	return nil
}

// Rechecks the selected route and revocation order before each mutation attempt.
func (self *EvsClient) checkQueuedSend(ctx context.Context) error {
	selected, ok := ctx.Value(evsHttpQueueEndpointKey{}).(*evsHttpQueueEndpoint)
	if !ok {
		return nil
	}
	if selected.owner != self.http || self.http.endpoint.Load() != selected.configured {
		return errEvsQueueStoreChanged
	}
	if _, remote := self.cacheHolderOf(selected.endpoint); remote {
		return self.checkQueuedRevocations(ctx)
	}
	return nil
}

// A test's kill, which ends a round where it stands, nothing written after it.
var errEvsQueueKilled = errors.New("evs: the write queue's round was killed")

// A kill point's error: killAt's, as errEvsQueueKilled; nil in a build's own use.
func (self *evsQueue) killed(point string) error {
	if killAt := self.killAt; killAt != nil {
		if err := killAt(point); err != nil {
			return fmt.Errorf("%w at %s: %w", errEvsQueueKilled, point, err)
		}
	}
	return nil
}

// May stop a test process after SENT is durable and before its first statement POST.
func (self *evsQueue) noteSent(record *evsQueueRecord) error {
	testHookBarrier(evsQueueBarrierSent, record.QueueId.String())
	return self.killed("sent")
}

// Each client's queue, kept beside it for its life: the client's struct is on the ios_extension legs, which link none.
var evsQueues = struct {
	lock   sync.Mutex
	queues map[weak.Pointer[EvsClient]]*evsQueue
}{queues: map[weak.Pointer[EvsClient]]*evsQueue{}}

// This client's queue.
func (self *EvsClient) writeQueue() *evsQueue {
	key := weak.Make(self)
	evsQueues.lock.Lock()
	defer evsQueues.lock.Unlock()
	if queue := evsQueues.queues[key]; queue != nil {
		return queue
	}
	queue := &evsQueue{client: self, wake: make(chan struct{}, 1)}
	evsQueues.queues[key] = queue
	runtime.AddCleanup(self, func(key weak.Pointer[EvsClient]) {
		evsQueues.lock.Lock()
		defer evsQueues.lock.Unlock()
		delete(evsQueues.queues, key)
	}, key)
	return queue
}

// Whether this client queues: its store another device holds (the file header's when row).
func (self *EvsClient) queueApplies() bool {
	_, ok := self.cacheHolder()
	return ok
}

// This client's queue where it queues, nil elsewhere: on Pro's and Team's hosted store, on an island and on the
// holder, nothing is queued and nothing of the queue is read.
func (self *EvsClient) queueWhereHeld() *evsQueue {
	if !self.queueApplies() {
		return nil
	}
	return self.writeQueue()
}

// The queue's directory.
func (self *evsQueue) store() (SidecarStore, error) {
	return self.client.args.Store.Directory(evsQueueDirectory, "")
}

// Wakes the delivery loop. Never blocks.
func (self *evsQueue) wakeDelivery() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Raises the queue's change to the composition, never under a lock.
func (self *evsQueue) changed() {
	if changed := self.client.args.QueueChanged; changed != nil {
		changed()
	}
}

// Loads the queue, completing interrupted writes and rebuilding its indexes before delivery can resume.
func (self *evsQueue) loadWithLock() error {
	if self.loaded {
		return nil
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	// made at the first change or note (keyWithLock): a client that never queues writes nothing here
	keyRecord, err := evsCacheReadJson[evsQueueKeyRecord](store, evsQueueKeyName)
	if err != nil {
		return err
	}
	if keyRecord != nil {
		if len(keyRecord.Key) != 32 {
			return fmt.Errorf("%w: the queue's key", ErrEvsQueueInvalid)
		}
		self.key = keyRecord.Key
	}
	entries, err := store.List(evsQueueWaitingPrefix)
	if err != nil {
		return err
	}
	ended, err := store.List(evsQueueEndedPrefix)
	if err != nil {
		return err
	}
	waiting := int64(0)
	lanes := map[evsQueueLane][]uint64{}
	recordSeqs := map[Id]uint64{}
	lastSeq := uint64(0)
	var holderId *Id
	var holder string
	requiredOutcomes := map[Id]struct{}{}
	reindex := false
	for _, entry := range entries {
		record, err := self.readRecord(store, entry.Name)
		if err != nil {
			return err
		}
		lastSeq = max(lastSeq, record.Seq)
		if record.Filling {
			if err := self.removeWaitingWithLock(store, record); err != nil {
				return err
			}
			continue
		}
		// a join a kill or a failure cut short: the change as it was, or as joined, the rest out of the cache
		if err := self.settleJoinWithLock(store, record); err != nil {
			return err
		}
		if self.key == nil {
			return fmt.Errorf("%w: a change kept with no key", ErrEvsQueueInvalid)
		}
		outcomeName := evsQueueEndedName(record.QueueId)
		_, found := slices.BinarySearchFunc(ended, outcomeName, func(entry SidecarStoreEntry, name string) int {
			return cmp.Compare(entry.Name, name)
		})
		if found {
			// The outcome committed before a kill or error could finish removing the waiting record.
			outcome, err := self.readRecord(store, outcomeName)
			if err != nil {
				return err
			}
			if outcome.Kept && outcome.QueueId == record.QueueId && outcome.Seq < record.Seq {
				// the other way round: the person had it tried again, and the kill fell before its old outcome went
				if err := store.Remove(outcomeName); err != nil {
					return err
				}
				ended = slices.DeleteFunc(ended, func(entry SidecarStoreEntry) bool { return entry.Name == outcomeName })
				found = false
			}
			if found {
				if err := self.finishFoundWithLock(store, record, outcome); err != nil {
					return err
				}
				reindex = true
				continue
			}
		}
		if record.Source != nil {
			lane := evsQueueLane{source: *record.Source, repoId: record.RepoId}
			lanes[lane] = append(lanes[lane], record.Seq)
		}
		if record.Kind == EvsQueueKindRecord {
			if _, exists := recordSeqs[record.QueueId]; exists || record.Record == nil || record.Source == nil {
				return ErrEvsQueueInvalid
			}
			recordSeqs[record.QueueId] = record.Seq
		}
		if !self.foreground[record.QueueId] {
			waiting += 1
		}
		for _, write := range record.Writes {
			if write.After != nil {
				requiredOutcomes[*write.After] = struct{}{}
			}
		}
		if record.HolderId != nil {
			holderId, holder = record.HolderId, record.Holder
		}
		if err := self.indexWithLock(store, record); err != nil {
			return err
		}
	}
	now := self.client.clock.Now()
	conflicts, refused := 0, 0
	unsettled := map[Id]*Id{}
	for _, entry := range ended {
		record, err := self.readRecord(store, entry.Name)
		if err != nil {
			return err
		}
		if record.Kept && record.Settled {
			if err := self.dropSettledWithLock(store, record); err != nil {
				return err
			}
		}
		if record.Kept {
			unsettled[record.QueueId] = record.basedOn()
		}
		if _, required := requiredOutcomes[record.QueueId]; !required && !record.Kept &&
			self.client.settings.QueueOutcomeKeep < now.Sub(time.UnixMilli(record.EndedMs)) {
			if err := self.forgetWithLock(store, record, entry.Name); err != nil {
				return err
			}
			continue
		}
		lastSeq = max(lastSeq, record.Seq)
		switch record.State {
		case EvsQueueConflict:
			if !record.Settled {
				conflicts += 1
			}
		case EvsQueueRefused:
			if !record.Settled {
				refused += 1
			}
		}
	}
	self.unsettled = unsettled
	self.countUnsettledWithLock()
	// a path index naming a change that no longer waits: the kill fell between its end and the index's write
	if self.key == nil {
		// no change was ever queued nor noted
		self.lastSeq = lastSeq
		self.lanes = lanes
		self.recordSeqs = recordSeqs
		self.waitingCount.Store(waiting)
		self.loaded = true
		self.loadedOnce.Store(true)
		return nil
	}
	paths, err := store.List(evsQueuePathPrefix)
	if err != nil {
		return err
	}
	for _, entry := range paths {
		note, err := evsCacheReadJson[evsQueuePathNote](store, entry.Name)
		if err != nil || note == nil {
			return err
		}
		if note.QueueId == nil {
			continue
		}
		record, err := self.readRecord(store, evsQueueWaitingName(note.Seq))
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent), err == nil && record.QueueId != *note.QueueId:
			note.QueueId, note.Seq = nil, 0
			if err := self.writePathNote(store, entry.Name, note); err != nil {
				return err
			}
			reindex = true
		case err != nil:
			return err
		}
	}
	if reindex {
		// An index that named a removed record may have hidden an earlier waiting change.
		for _, entry := range entries {
			record, err := self.readRecord(store, entry.Name)
			if errors.Is(err, ErrSidecarStoreAbsent) {
				continue
			}
			if err != nil {
				return err
			}
			if err := self.indexWithLock(store, record); err != nil {
				return err
			}
		}
	}
	self.lastSeq = lastSeq
	self.holderId, self.holder = holderId, holder
	self.conflicts, self.refused = conflicts, refused
	self.lanes = lanes
	maps.DeleteFunc(self.held, func(lane evsQueueLane, _ *evsQueueHold) bool { return len(lanes[lane]) == 0 })
	self.recordSeqs = recordSeqs
	self.waitingCount.Store(waiting)
	self.loaded = true
	self.loadedOnce.Store(true)
	return nil
}

// Finishes what an outcome found beside its waiting record says.
func (self *evsQueue) finishFoundWithLock(store SidecarStore, record *evsQueueRecord, outcome *evsQueueRecord) error {
	if outcome.Seq != record.Seq || outcome.QueueId != record.QueueId || outcome.State == EvsQueueWaiting {
		return fmt.Errorf("%w: the outcome of change %s", ErrEvsQueueInvalid, record.QueueId)
	}
	return self.finishWithLock(store, outcome)
}

// The queue's key, made and kept where the queue has none yet.
func (self *evsQueue) keyWithLock(store SidecarStore) error {
	if self.key != nil {
		return nil
	}
	keyRecord := &evsQueueKeyRecord{Key: make([]byte, 32)}
	if _, err := cryptorand.Read(keyRecord.Key); err != nil {
		return err
	}
	if err := evsCacheWriteJson(store, evsQueueKeyName, keyRecord); err != nil {
		return err
	}
	self.key = keyRecord.Key
	return nil
}

// Takes an ended change's record and its effect key's index away, once its outcome has been kept long enough.
func (self *evsQueue) forgetWithLock(store SidecarStore, record *evsQueueRecord, name string) error {
	if record.EffectKey != "" && self.key != nil {
		effectName := self.effectName(record.EffectKey)
		note, err := evsCacheReadJson[evsQueueEffectNote](store, effectName)
		if err != nil {
			return err
		}
		if note != nil && note.QueueId == record.QueueId {
			if err := store.Remove(effectName); err != nil {
				return err
			}
		}
	}
	return store.Remove(name)
}

// A waiting change's name: its seq, so the names sort in the order made.
func evsQueueWaitingName(seq uint64) string {
	return fmt.Sprintf("%s%020d", evsQueueWaitingPrefix, seq)
}

// An ended change's name.
func evsQueueEndedName(queueId Id) string {
	return evsQueueEndedPrefix + queueId.String()
}

// A record, ErrSidecarStoreAbsent where there is none.
func (self *evsQueue) readRecord(store SidecarStore, name string) (*evsQueueRecord, error) {
	reader, err := store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, evsQueueRecordMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	record, err := decodeEvsQueueRecord(data)
	if err != nil {
		return nil, err
	}
	return record, nil
}

// A record's bytes as this file writes them.
func decodeEvsQueueRecord(data []byte) (*evsQueueRecord, error) {
	if evsQueueRecordMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: a record past %d bytes", ErrEvsQueueInvalid, evsQueueRecordMaxByteCount)
	}
	record := &evsQueueRecord{}
	if err := json.Unmarshal(data, record); err != nil || record.Version != evsQueueRecordVersion {
		return nil, fmt.Errorf("%w: a record", ErrEvsQueueInvalid)
	}
	return record, nil
}

// Writes record where its state keeps it: queue/r/<seq> while it waits, queue/d/<queue_id> once it ended.
func (self *evsQueue) writeRecord(store SidecarStore, record *evsQueueRecord) error {
	name := evsQueueWaitingName(record.Seq)
	if record.State != EvsQueueWaiting {
		name = evsQueueEndedName(record.QueueId)
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if evsQueueRecordMaxByteCount < len(data) {
		return fmt.Errorf("%w: a record past %d bytes", ErrEvsQueueInvalid, evsQueueRecordMaxByteCount)
	}
	return evsCacheWriteBytes(store, name, data)
}

// The HMAC of parts under the queue's key, hex: a name no path or effect key shows in.
func (self *evsQueue) keyed(label string, parts ...[]byte) string {
	mac := hmac.New(sha256.New, self.key)
	mac.Write([]byte(label))
	for _, part := range parts {
		mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		mac.Write(part)
	}
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// The ref a queued change names, main where it names none.
func evsQueueRefName(refName []byte) []byte {
	if refName == nil {
		return EvsMainRefName
	}
	return refName
}

// The path and its last written or queued version belong to one authenticated store.
func (self *evsQueue) pathName(source *evsCacheStoreRef, repoId Id, refName []byte, path string) string {
	refName = evsQueueRefName(refName)
	if source == nil {
		return evsQueuePathPrefix + self.keyed("evs queue path", repoId[:], refName, []byte(path))
	}
	return evsQueuePathPrefix + self.keyed(
		"evs queue store path", source.HolderId[:], source.GenesisSha256[:], repoId[:], refName, []byte(path),
	)
}

// An effect key's index name.
func (self *evsQueue) effectName(effectKey string) string {
	return evsQueueEffectPrefix + self.keyed("evs queue effect", []byte(effectKey))
}

// A path's note, an empty one where there is none.
func (self *evsQueue) pathNote(store SidecarStore, name string) (*evsQueuePathNote, error) {
	note, err := evsCacheReadJson[evsQueuePathNote](store, name)
	if err != nil {
		return nil, err
	}
	if note == nil {
		note = &evsQueuePathNote{}
	}
	return note, nil
}

// Keeps a path's note, removing one that holds nothing.
func (self *evsQueue) writePathNote(store SidecarStore, name string, note *evsQueuePathNote) error {
	if note.QueueId == nil && note.Written == nil {
		return store.Remove(name)
	}
	return evsCacheWriteJson(store, name, note)
}

// Names a waiting record in its paths' and effect key's indexes, where it is the newest of each.
func (self *evsQueue) indexWithLock(store SidecarStore, record *evsQueueRecord) error {
	for _, write := range record.Writes {
		name := self.pathName(record.Source, record.RepoId, record.RefName, write.Path)
		note, err := self.pathNote(store, name)
		if err != nil {
			return err
		}
		if note.QueueId == nil || note.Seq < record.Seq {
			queueId := record.QueueId
			note.QueueId, note.Seq = &queueId, record.Seq
			if err := self.writePathNote(store, name, note); err != nil {
				return err
			}
		}
	}
	return self.indexEffectWithLock(store, record)
}

// Points record's effect key at record, unless a later record holds it; the caller holds the queue's lock.
func (self *evsQueue) indexEffectWithLock(store SidecarStore, record *evsQueueRecord) error {
	if record.EffectKey != "" {
		name := self.effectName(record.EffectKey)
		note, err := evsCacheReadJson[evsQueueEffectNote](store, name)
		if err != nil {
			return err
		}
		if note == nil || note.Seq < record.Seq {
			if err := evsCacheWriteJson(store, name, &evsQueueEffectNote{QueueId: record.QueueId, Seq: record.Seq}); err != nil {
				return err
			}
		}
	}
	return nil
}

// A new record's next seq and id.
func (self *evsQueue) nextWithLock() (uint64, Id) {
	self.lastSeq += 1
	return self.lastSeq, NewId()
}

// What enqueueWrite takes: Write's args and content, and why it queues.
type evsQueueWriteInput struct {
	args *EvsWriteArgs
	// the content in a blob, nil for a removal
	content *Blob
	// queue only where a change waits or a queued change is named: else nil, nil, and the write goes online
	onlyBehind bool
	// the holder's refusal an online try met, nil for a write queued behind others
	offline *EvsHolderOfflineError
	source  evsCacheStoreRef
	online  *evsQueueOnline
	base    *uint64
}

// Queues a Write (see the file header's base row): its queued answer, or a conflict at once. nil, nil where
// input.onlyBehind and nothing waits.
func (self *evsQueue) enqueueWrite(ctx context.Context, repo *EvsRepo, input *evsQueueWriteInput) (*EvsWriteResult, error) {
	args := input.args
	kind, err := repo.repoKind()
	peoplesRepo := err == nil && kind == protocol.RepoKind_REPO_KIND_GENERAL
	queued, err := func() (*EvsQueued, error) {
		self.lock.Lock()
		defer self.lock.Unlock()
		if err := self.loadWithLock(); err != nil {
			return nil, err
		}
		if err := self.checkNewEffectWithLock(args.EffectKey); err != nil {
			return nil, err
		}
		if input.onlyBehind && args.IfQueued == nil && !self.behindWithLock(input.source, repo.repoId) {
			return nil, nil
		}
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		if err := self.keyWithLock(store); err != nil {
			return nil, err
		}
		refName := evsQueueRefName(args.RefName)
		write := &evsQueueWrite{
			Path: args.Path, Mode: args.Mode, Remove: args.Remove, Versioning: args.Versioning, ForceCheckpoint: args.ForceCheckpoint,
		}
		note, err := self.pathNote(store, self.pathName(&input.source, repo.repoId, refName, args.Path))
		if err != nil {
			return nil, err
		}
		if note.QueueId != nil {
			predecessor, err := self.recordWithLock(store, *note.QueueId, note.Seq)
			if err != nil {
				return nil, err
			}
			if predecessor == nil || predecessor.Source == nil || *predecessor.Source != input.source {
				note.QueueId, note.Seq = nil, 0
			}
		}
		switch {
		case args.IfQueued != nil:
			if note.QueueId == nil || *note.QueueId != *args.IfQueued {
				// not the path's newest queued change: it moved past the change the write was made on
				conflict := newEvsPlannedConflict([]string{args.Path}, nil)
				if ended, err := self.readRecord(store, evsQueueEndedName(*args.IfQueued)); err == nil && ended.Kept {
					return nil, errors.Join(ErrEvsQueueBaseKept, conflict)
				}
				return nil, conflict
			}
			after := *args.IfQueued
			write.After = &after
		case note.QueueId != nil && args.IfBaseVersion != nil:
			// D-MCP-36's any other base_version of a path with a queued change
			return nil, newEvsPlannedConflict([]string{args.Path}, nil)
		case note.QueueId != nil:
			after := *note.QueueId
			write.After = &after
		case args.IfBaseVersion != nil:
			base := *args.IfBaseVersion
			write.IfBaseVersion = &base
		case input.base != nil:
			write.IfVersion = input.base
		default:
			write.IfVersion = self.knownVersion(ctx, repo, refName, args.Path, input.source, note)
		}
		seq, queueId := self.nextWithLock()
		if input.content != nil {
			write.Content, err = self.contentManifest(queueId, input.content)
			if err != nil {
				return nil, err
			}
		}
		record := &evsQueueRecord{
			Version: evsQueueRecordVersion, QueueId: queueId, Seq: seq, Kind: EvsQueueKindFile, RepoId: repo.repoId,
			RefName: args.RefName, Writes: []*evsQueueWrite{write}, EffectKey: args.EffectKey, AgentId: args.AgentId,
			Tainted: args.Tainted, LimitedUse: args.LimitedUse, MadeMs: self.client.clock.Now().UnixMilli(),
			Filling: true, State: EvsQueueWaiting, Source: &input.source, PeoplesRepo: peoplesRepo,
		}
		foreground := input.online
		if self.behindWithLock(input.source, repo.repoId) {
			foreground = nil
		}
		self.noteHolderWithLock(record, input.offline)
		return self.stageWithLock(store, record, foreground, func() error {
			if write.Content == nil {
				return nil
			}
			return self.keepContentChunks(repo.repoId, queueId, input.content, write.Content)
		})
	}()
	if err != nil || queued == nil {
		return nil, err
	}
	if input.online == nil || input.online.record == nil {
		self.wakeDelivery()
		self.changed()
	}
	return &EvsWriteResult{Queued: queued}, nil
}

// What enqueueDeposit takes.
type evsQueueDepositInput struct {
	args   *EvsDepositArgs
	body   *Blob
	source evsCacheStoreRef
	online *evsQueueOnline
}

// Stages a deposit before preparing its exact request and uploading its segments.
func (self *evsQueue) enqueueDeposit(repo *EvsRepo, input *evsQueueDepositInput) (*EvsDepositResult, error) {
	queued, err := func() (*EvsQueued, error) {
		self.lock.Lock()
		defer self.lock.Unlock()
		if err := self.loadWithLock(); err != nil {
			return nil, err
		}
		if err := self.checkNewEffectWithLock(input.args.EffectKey); err != nil {
			return nil, err
		}
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		if err := self.keyWithLock(store); err != nil {
			return nil, err
		}
		seq, queueId := self.nextWithLock()
		body, err := self.contentManifest(queueId, input.body)
		if err != nil {
			return nil, err
		}
		record := &evsQueueRecord{
			Version: evsQueueRecordVersion, QueueId: queueId, Seq: seq, Kind: EvsQueueKindDeposit, RepoId: repo.repoId,
			Body: body, EffectKey: input.args.EffectKey, MadeMs: self.client.clock.Now().UnixMilli(),
			Filling: true, State: EvsQueueWaiting, Source: &input.source,
		}
		foreground := input.online
		if self.behindWithLock(input.source, repo.repoId) {
			foreground = nil
		}
		self.noteHolderWithLock(record, nil)
		return self.stageWithLock(store, record, foreground, func() error {
			return self.keepContentChunks(repo.repoId, queueId, input.body, body)
		})
	}()
	if err != nil || queued == nil {
		return nil, err
	}
	if input.online == nil || input.online.record == nil {
		self.wakeDelivery()
		self.changed()
	}
	return &EvsDepositResult{Queued: queued}, nil
}

// Publishes a waiting record once its content is durable. The filling record names every chunk before any is written.
func (self *evsQueue) stageWithLock(
	store SidecarStore, record *evsQueueRecord, online *evsQueueOnline, keep func() error,
) (*EvsQueued, error) {
	if online == nil {
		if err := self.checkRoomWithLock(evsQueueRecordByteCount(record)); err != nil {
			return nil, err
		}
	}
	err := self.writeRecord(store, record)
	if err == nil && keep != nil {
		err = keep()
	}
	if err != nil {
		self.loaded = false
		self.wakeDelivery()
		return nil, errors.Join(err, self.removeWaitingWithLock(store, record))
	}
	return self.publishWithLock(store, record, online)
}

// What record's own content takes in the cache, the chunks' leading bytes aside.
func evsQueueRecordByteCount(record *evsQueueRecord) int64 {
	byteCount := int64(0)
	if record.Body != nil {
		byteCount += record.Body.Size
	}
	for _, write := range record.Writes {
		if write.Content != nil {
			byteCount += write.Content.Size
		}
	}
	return byteCount
}

// Refuses a write the queue has no room for (the file header's room row): an *EvsQueueFullError, nothing of it kept.
func (self *evsQueue) checkRoomWithLock(byteCount int64) error {
	if byteCount == 0 {
		return nil
	}
	usage, err := self.client.CacheUsage()
	if err != nil {
		return err
	}
	// a choice's write takes the place of what it settles
	held := usage.QueuedByteCount - self.settlingByteCount.Load()
	if limit := self.client.settings.QueueByteCount; 0 < held && limit < held+byteCount {
		return &EvsQueueFullError{
			HeldByteCount: usage.QueuedByteCount, LimitByteCount: limit, WriteByteCount: byteCount,
			WaitingCount: int(self.waitingCount.Load()), KeptCount: int(self.unsettledCount.Load()),
		}
	}
	return nil
}

// Commits a staged change and returns the answer for its caller once its content is durable.
func (self *evsQueue) publishWithLock(store SidecarStore, record *evsQueueRecord, online *evsQueueOnline) (*EvsQueued, error) {
	record.Filling = false
	if err := self.writeRecord(store, record); err != nil {
		self.loaded = false
		self.wakeDelivery()
		return nil, err
	}
	if err := self.indexWithLock(store, record); err != nil {
		// The record has committed. Recover its derived indexes before the next queue operation.
		self.loaded = false
		self.client.log.Warningf("[evs]the write queue's index of change %s: %v", record.QueueId, err)
	}
	self.enterLaneWithLock(record)
	if record.Kind == EvsQueueKindRecord {
		self.recordSeqs[record.QueueId] = record.Seq
	}
	if online != nil {
		if self.foreground == nil {
			self.foreground = map[Id]bool{}
		}
		self.foreground[record.QueueId] = true
		online.record = record
		return &EvsQueued{QueueId: record.QueueId}, nil
	}
	count := self.waitingCount.Add(1)
	return &EvsQueued{QueueId: record.QueueId, Count: int(count)}, nil
}

// The holder a record waits for: the refusal's, else the one the queue last heard, else the store's.
func (self *evsQueue) noteHolderWithLock(record *evsQueueRecord, offline *EvsHolderOfflineError) {
	switch {
	case offline != nil && (record.Source == nil || offline.HolderId == record.Source.HolderId):
		holderId := offline.HolderId
		self.holderId, self.holder = &holderId, offline.Holder
	case record.Source != nil:
		holderId := record.Source.HolderId
		if self.holderId == nil || *self.holderId != holderId {
			self.holderId, self.holder = &holderId, ""
		}
	case self.holderId == nil:
		if holderId, ok := self.client.cacheHolder(); ok {
			self.holderId = &holderId
		}
	}
	if self.holderId != nil {
		holderId := *self.holderId
		record.HolderId, record.Holder = &holderId, self.holder
	}
}

// The latest verified read from this store, or the last write noted for this store where that is newer.
func (self *evsQueue) knownVersion(
	ctx context.Context, repo *EvsRepo, refName []byte, path string, source evsCacheStoreRef, note *evsQueuePathNote,
) *uint64 {
	var known *uint64
	if refId, err := repo.resolveRefId(ctx, refName, nil); err == nil {
		if record, ok, err := self.client.pins.ReadRecord(repo.repoId, refId, path); err == nil && ok && record.EntryVersion != 0 {
			if self.readBaseMatchesStore(repo.repoId, refId, path, record, source) {
				version := record.EntryVersion
				known = &version
			}
		}
	}
	if note.Written != nil && (known == nil || *known < *note.Written) {
		version := *note.Written
		if note.WrittenRemoved {
			version = 0
		}
		return &version
	}
	return known
}

// Whether the mirror cache holds record's version of path from source, the store a queued change was read against.
func (self *evsQueue) readBaseMatchesStore(repoId, refId Id, path string, record *EvsReadRecord, source evsCacheStoreRef) bool {
	cache := self.client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return false
	}
	pathKey := cache.pathKeyOf(repoId, refId, path)
	name := cache.versionName(pathKey, record.EntryVersion)
	cached, err := cache.versionRecordWithLock(repoId, name, cache.pathPage(pathKey))
	return err == nil && cached != nil && cached.RefId == refId.String() && cached.Path == path &&
		cached.Version == record.EntryVersion && cached.CommitVersion == record.CommitVersion && cached.Store == source
}

// The size of a queued content chunk: the setting, at least one byte and within a segment's room after the chunk's
// prefix.
func (self *evsQueue) chunkByteCount() int64 {
	return min(max(self.client.settings.QueueChunkByteCount, 1), EvsSegmentMaxByteCount-evsQueueChunkPrefixByteCount)
}

// Names every chunk and hashes the whole blob before the filling record is written.
func (self *evsQueue) contentManifest(queueId Id, content BlobSource) (*evsQueueContent, error) {
	chunkByteCount := self.chunkByteCount()
	kept := &evsQueueContent{Size: content.Size()}
	whole := sha256.New()
	for offset, index := int64(0), uint32(0); offset < content.Size(); offset, index = offset+chunkByteCount, index+1 {
		byteCount := min(chunkByteCount, content.Size()-offset)
		prefix := evsQueueChunkPrefix(queueId, index)
		digest := sha256.New()
		digest.Write(prefix)
		if _, err := io.Copy(io.MultiWriter(digest, whole), io.NewSectionReader(content, offset, byteCount)); err != nil {
			return nil, err
		}
		kept.Chunks = append(kept.Chunks, digest.Sum(nil))
	}
	kept.Sha256 = whole.Sum(nil)
	return kept, nil
}

// Keeps content for composed writes, returning the manifest so their staged record can retain it.
func (self *evsQueue) keepContent(repoId Id, queueId Id, blob *Blob) (*evsQueueContent, error) {
	content, err := self.contentManifest(queueId, blob)
	if err != nil {
		return nil, err
	}
	return content, self.keepContentChunks(repoId, queueId, blob, content)
}

// Keeps the named chunks in the cache under the queue pin.
func (self *evsQueue) keepContentChunks(repoId Id, queueId Id, blob BlobSource, content *evsQueueContent) error {
	chunkByteCount := self.chunkByteCount()
	for index, segmentId := range content.Chunks {
		offset := int64(index) * chunkByteCount
		byteCount := min(chunkByteCount, blob.Size()-offset)
		prefix := evsQueueChunkPrefix(queueId, uint32(index))
		source := io.MultiReader(bytes.NewReader(prefix), io.NewSectionReader(blob, offset, byteCount))
		if err := self.client.cacheQueuedSegment(repoId, segmentId, source, int64(len(prefix))+byteCount); err != nil {
			return err
		}
	}
	return nil
}

// A chunk's leading bytes: its change's queue_id, then its index.
func evsQueueChunkPrefix(queueId Id, index uint32) []byte {
	return binary.BigEndian.AppendUint32(bytes.Clone(queueId[:]), index)
}

// Removes a record's staged chunks from the cache, a join's included (the file header's join row). A kept change's stay.
func (self *evsQueue) dropContent(record *evsQueueRecord) error {
	if record.Kept {
		return nil
	}
	contents := []*evsQueueContent{record.Body}
	for _, write := range slices.Concat(record.Writes, record.Joining) {
		contents = append(contents, write.Content)
	}
	return self.dropContents(record.RepoId, append(contents, record.Released...), nil)
}

// Removes contents' chunks from repoId's cache, all but those kept names.
func (self *evsQueue) dropContents(repoId Id, contents []*evsQueueContent, kept map[string]bool) error {
	cache := self.client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return err
	}
	for _, content := range contents {
		if content == nil {
			continue
		}
		for _, segmentId := range content.Chunks {
			name := evsCacheSegmentName(segmentId)
			if kept[name] {
				continue
			}
			if err := cache.removeWithLock(repoId, name, cache.objectPage(repoId, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Removes a waiting record after its cache chunks have been removed, so cleanup can be retried after a failure. One
// kept for the person leaves its chunks where they are, a join's rest aside.
func (self *evsQueue) removeWaitingWithLock(store SidecarStore, record *evsQueueRecord) error {
	if record.Kept {
		if err := self.settleJoinWithLock(store, record); err != nil {
			return err
		}
	} else if err := self.dropContent(record); err != nil {
		return err
	}
	if err := self.dropFileRequests(store, record.QueueId); err != nil {
		return err
	}
	return store.Remove(evsQueueWaitingName(record.Seq))
}

// A queued content as a stream: each chunk read from the cache in turn, its leading bytes and its segment id checked
// as it ends, and the whole's SHA-256 at the end; ErrEvsQueueContent for a chunk gone or other bytes than were kept, and the
// disk's own error for a read that failed, which says nothing of the content.
type evsQueueContentReader struct {
	store   SidecarStore
	queueId Id
	content *evsQueueContent
	index   int
	current io.ReadCloser
	chunk   hash.Hash
	whole   hash.Hash
	read    int64
}

// Whether err is a read that failed, rather than the end of a chunk or one that doesn't open as it was sealed.
func evsQueueReadFailed(err error) bool {
	return err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, errSealOpen)
}

// A reader of a record's content kept in repoId's cache. The caller closes it.
func (self *evsQueue) openContent(repoId Id, queueId Id, content *evsQueueContent) (*evsQueueContentReader, error) {
	store, err := self.client.mirrorCache().repoStore(repoId)
	if err != nil {
		return nil, err
	}
	return &evsQueueContentReader{store: store, queueId: queueId, content: content, whole: sha256.New()}, nil
}

// Reads the kept chunks in order, failing where one is gone or the whole is not the content kept.
func (self *evsQueueContentReader) Read(p []byte) (int, error) {
	for {
		if self.current == nil {
			if self.index == len(self.content.Chunks) {
				if self.read != self.content.Size || !bytes.Equal(self.whole.Sum(nil), self.content.Sha256) {
					return 0, fmt.Errorf("%w: %d bytes that are not the content kept", ErrEvsQueueContent, self.read)
				}
				return 0, io.EOF
			}
			reader, err := self.store.Open(evsCacheSegmentName(self.content.Chunks[self.index]))
			if errors.Is(err, ErrSidecarStoreAbsent) {
				return 0, fmt.Errorf("%w: chunk %d is gone", ErrEvsQueueContent, self.index)
			}
			if err != nil {
				return 0, err
			}
			prefix := make([]byte, evsQueueChunkPrefixByteCount)
			if _, err := io.ReadFull(reader, prefix); evsQueueReadFailed(err) {
				reader.Close()
				return 0, err
			} else if err != nil || !bytes.Equal(prefix, evsQueueChunkPrefix(self.queueId, uint32(self.index))) {
				reader.Close()
				return 0, fmt.Errorf("%w: chunk %d is another's", ErrEvsQueueContent, self.index)
			}
			self.current, self.chunk = reader, sha256.New()
			self.chunk.Write(prefix)
		}
		n, err := self.current.Read(p)
		if 0 < n {
			self.chunk.Write(p[:n])
			self.whole.Write(p[:n])
			self.read += int64(n)
		}
		if errors.Is(err, io.EOF) {
			self.current.Close()
			self.current = nil
			if !bytes.Equal(self.chunk.Sum(nil), self.content.Chunks[self.index]) {
				return n, fmt.Errorf("%w: chunk %d is not as it was kept", ErrEvsQueueContent, self.index)
			}
			self.index += 1
			if 0 < n {
				return n, nil
			}
			continue
		}
		if evsQueueReadFailed(err) {
			return n, err
		}
		if err != nil {
			return n, fmt.Errorf("%w: chunk %d: %w", ErrEvsQueueContent, self.index, err)
		}
		return n, nil
	}
}

// Closes the chunk being read, if any.
func (self *evsQueueContentReader) Close() error {
	if self.current != nil {
		err := self.current.Close()
		self.current = nil
		return err
	}
	return nil
}

// A record's content back in a blob under budget, checked as it streams.
func (self *evsQueue) contentBlob(repoId Id, queueId Id, content *evsQueueContent, budget *BlobBudget) (*Blob, error) {
	reader, err := self.openContent(repoId, queueId, content)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	blob, err := CopyToBlob(self.client.args.Store, budget, reader, content.Size)
	if errors.Is(err, ErrBlobTooLarge) {
		return nil, fmt.Errorf("%w: past its %d bytes", ErrEvsQueueContent, content.Size)
	}
	if err != nil {
		return nil, err
	}
	if blob.Size() != content.Size {
		blob.Close()
		return nil, fmt.Errorf("%w: %d bytes, not %d", ErrEvsQueueContent, blob.Size(), content.Size)
	}
	return blob, nil
}

// The oldest waiting record, of source where one is named. Other stores' records remain visible in status.
func (self *evsQueue) oldest(source *evsCacheStoreRef) (*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.oldestWithLock(source, nil)
}

// The oldest waiting record of repoId for source, whatever holds its lane: nothing of the lane goes before it.
func (self *evsQueue) oldestOf(source evsCacheStoreRef, repoId Id) (*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.oldestWithLock(&source, func(lane evsQueueLane) bool { return lane.repoId == repoId })
}

// The oldest waiting record for source that a change of repoId would have to come after, or that is repoId's own: past
// the other lanes that are held. What a pump of repoId's own may dispatch, where the answer is its record.
func (self *evsQueue) oldestBefore(source evsCacheStoreRef, repoId Id) (*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.oldestWithLock(&source, func(lane evsQueueLane) bool { return lane.repoId == repoId || self.held[lane] == nil })
}

// The oldest waiting record for source of a lane that isn't held, or whose turn to be tried again has come, for a
// delivery round: picked until release, so no join rewrites the change while the round delivers it from this copy (the
// file header's join row). Nil where the round has nothing left to try.
func (self *evsQueue) pick(source *evsCacheStoreRef) (*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	record, err := self.oldestWithLock(source, func(lane evsQueueLane) bool {
		hold := self.held[lane]
		return hold == nil || hold.due
	})
	if err == nil && record != nil {
		queueId := record.QueueId
		self.picked, self.pickedDone = &queueId, make(chan struct{})
	}
	return record, err
}

// Lets go of the change pick answered, delivered or not.
func (self *evsQueue) release() {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.pickedDone != nil {
		close(self.pickedDone)
	}
	self.picked, self.pickedDone = nil, nil
}

// Closed once the round that picked change queueId lets it go; nil where no round holds it. The caller holds the
// queue's lock.
func (self *evsQueue) pickedWithLock(queueId Id) <-chan struct{} {
	if self.picked == nil || *self.picked != queueId {
		return nil
	}
	return self.pickedDone
}

// The oldest waiting record, with source of its lanes that takes accepts, all with nil: errEvsQueueStoreChanged where
// nothing waits for source, and errEvsQueueOnline where a foreground caller owns it. The caller holds the queue's lock.
func (self *evsQueue) oldestWithLock(source *evsCacheStoreRef, takes func(lane evsQueueLane) bool) (*evsQueueRecord, error) {
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	if self.waitingCount.Load() == 0 && len(self.foreground) == 0 {
		return nil, nil
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	name := ""
	if source == nil {
		entries, err := store.List(evsQueueWaitingPrefix)
		if err != nil || len(entries) == 0 {
			return nil, err
		}
		name = entries[0].Name
	} else {
		oldest, waits := uint64(0), false
		for lane, seqs := range self.lanes {
			if lane.source != *source {
				continue
			}
			waits = true
			if (takes == nil || takes(lane)) && (oldest == 0 || seqs[0] < oldest) {
				oldest = seqs[0]
			}
		}
		if !waits {
			return nil, errEvsQueueStoreChanged
		}
		if oldest == 0 {
			return nil, nil
		}
		name = evsQueueWaitingName(oldest)
	}
	record, err := self.readRecord(store, name)
	if err != nil {
		if errors.Is(err, ErrSidecarStoreAbsent) {
			// the lanes and the records differ: the next call reads them again
			self.loaded = false
		}
		return nil, err
	}
	if self.foreground[record.QueueId] {
		return nil, errEvsQueueOnline
	}
	return record, nil
}

// Lets the round about to begin for source try the held lanes whose pause is over, every one with all. A lane of another
// store, for which no round comes meanwhile, is held no more.
func (self *evsQueue) beginRound(source evsCacheStoreRef, all bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	all = self.retryAll.Swap(false) || all
	maps.DeleteFunc(self.held, func(lane evsQueueLane, _ *evsQueueHold) bool { return lane.source != source })
	now := self.client.clock.Now()
	for _, hold := range self.held {
		hold.due = all || !now.Before(hold.until)
	}
}

// Holds record's lane after a round that got nothing on there: its next try comes after a pause that grows, and no
// other lane waits for it.
func (self *evsQueue) holdLane(record *evsQueueRecord, pause func(stalls int) time.Duration) {
	self.lock.Lock()
	defer self.lock.Unlock()
	lane := evsQueueLane{repoId: record.RepoId}
	if record.Source != nil {
		lane.source = *record.Source
	}
	hold := self.held[lane]
	if hold == nil {
		hold = &evsQueueHold{}
	}
	if self.held == nil {
		self.held = map[evsQueueLane]*evsQueueHold{}
	}
	hold.stalls, hold.due = hold.stalls+1, false
	hold.until = self.client.clock.Now().Add(pause(hold.stalls))
	self.held[lane] = hold
}

// How long until the first held lane is tried again, false where none is held.
func (self *evsQueue) nextHeld() (time.Duration, bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	var next time.Time
	for _, hold := range self.held {
		if next.IsZero() || hold.until.Before(next) {
			next = hold.until
		}
	}
	return max(0, next.Sub(self.client.clock.Now())), !next.IsZero()
}

// Has the next round try every held lane, as when what one of them waited for is here. Never blocks.
func (self *evsQueue) retryHeld() {
	self.retryAll.Store(true)
	self.wakeDelivery()
}

// Keeps a waiting record as it now stands: what delivery writes before each POST, and its failures.
func (self *evsQueue) keep(record *evsQueueRecord) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	return self.writeRecord(store, record)
}

// Ends a waiting change as outcome says: its outcome kept, its record no longer waiting, its paths' index moved, the
// version each committed write landed at noted, and its content out of the cache, but for one kept for the person.
func (self *evsQueue) end(record *evsQueueRecord) error {
	err := func() error {
		self.lock.Lock()
		defer self.lock.Unlock()
		foreground := self.foreground[record.QueueId]
		delete(self.foreground, record.QueueId)
		store, err := self.store()
		if err != nil {
			self.loaded = false
			return err
		}
		record.Attempts = nil
		record.Deposit = nil
		record.Record = nil
		record.EndedMs = self.client.clock.Now().UnixMilli()
		// a foreground caller hears the refusal itself and still has what it wrote
		record.Kept = !foreground && self.keeps(record)
		if err := self.writeRecord(store, record); err != nil {
			self.loaded = false
			return err
		}
		if err := self.finishWithLock(store, record); err != nil {
			self.loaded = false
			return err
		}
		delete(self.recordSeqs, record.QueueId)
		if !foreground {
			self.waitingCount.Add(-1)
		}
		self.leaveLaneWithLock(record)
		switch record.State {
		case EvsQueueConflict:
			self.conflicts += 1
		case EvsQueueRefused:
			if !record.Settled {
				self.refused += 1
			}
		}
		if record.Kept {
			self.unsettled[record.QueueId] = record.basedOn()
			self.countUnsettledWithLock()
		}
		self.endedCount.Add(1)
		return nil
	}()
	self.wakeDelivery()
	if err != nil {
		return err
	}
	self.changed()
	return nil
}

// Finishes a durable outcome. The waiting record is removed last so restart can repeat unfinished cleanup.
func (self *evsQueue) finishWithLock(store SidecarStore, record *evsQueueRecord) error {
	for i, write := range record.Writes {
		name := self.pathName(record.Source, record.RepoId, record.RefName, write.Path)
		note, err := self.pathNote(store, name)
		if err != nil {
			return err
		}
		if note.QueueId != nil && *note.QueueId == record.QueueId {
			note.QueueId, note.Seq = nil, 0
		}
		if record.State == EvsQueueCommitted && i < len(record.PathVersions) {
			version := record.PathVersions[i]
			if note.Written == nil || *note.Written <= version {
				note.Written, note.WrittenRemoved = &version, write.Remove
			}
		}
		if err := self.writePathNote(store, name, note); err != nil {
			return err
		}
	}
	return self.removeWaitingWithLock(store, record)
}

// An ended change by its queue_id, nil where none is kept.
func (self *evsQueue) endedRecord(queueId Id) (*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	record, err := self.readRecord(store, evsQueueEndedName(queueId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	return record, err
}

// A change by its queue_id, waiting or ended, nil where none is kept.
func (self *evsQueue) recordWithLock(store SidecarStore, queueId Id, seq uint64) (*evsQueueRecord, error) {
	record, err := self.readRecord(store, evsQueueWaitingName(seq))
	if err == nil && record.QueueId == queueId {
		return record, nil
	}
	if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, err
	}
	record, err = self.readRecord(store, evsQueueEndedName(queueId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	return record, err
}

// What a record answers QueueLookup.
func (self *evsQueue) entryOf(record *evsQueueRecord) *EvsQueueEntry {
	entry := &EvsQueueEntry{
		QueueId: record.QueueId, Kind: record.Kind, State: record.State, RepoId: record.RepoId, RefName: bytes.Clone(record.RefName),
		PushId: record.PushId, CommitVersion: record.CommitVersion, PathVersions: append([]uint64(nil), record.PathVersions...),
		EntryId: record.EntryId, Code: record.Code, Kept: record.Kept,
	}
	for _, write := range record.Writes {
		entry.Paths = append(entry.Paths, write.Path)
	}
	if record.State == EvsQueueWaiting {
		entry.Count = int(self.waitingCount.Load())
	}
	return entry
}

// The change queued under effectKey, waiting or ended within QueueOutcomeKeep: what §16.6's Lookup asks of an effect
// whose push queued (D-MCP-36's "uncertain until Lookup finds it delivered"). false where none is kept.
func (self *EvsClient) QueueLookup(effectKey string) (*EvsQueueEntry, bool, error) {
	if effectKey == "" {
		return nil, false, nil
	}
	queue := self.writeQueue()
	queue.lock.Lock()
	defer queue.lock.Unlock()
	if err := queue.loadWithLock(); err != nil {
		return nil, false, err
	}
	if queue.key == nil {
		return nil, false, nil
	}
	store, err := queue.store()
	if err != nil {
		return nil, false, err
	}
	note, err := evsCacheReadJson[evsQueueEffectNote](store, queue.effectName(effectKey))
	if err != nil || note == nil {
		return nil, false, err
	}
	record, err := queue.recordWithLock(store, note.QueueId, note.Seq)
	if err != nil || record == nil {
		return nil, false, err
	}
	return queue.entryOf(record), true, nil
}

// A change by its queue_id, waiting or ended within QueueOutcomeKeep; false where none is kept.
func (self *EvsClient) QueueEntry(queueId Id) (*EvsQueueEntry, bool, error) {
	queue := self.writeQueue()
	queue.lock.Lock()
	defer queue.lock.Unlock()
	if err := queue.loadWithLock(); err != nil {
		return nil, false, err
	}
	store, err := queue.store()
	if err != nil {
		return nil, false, err
	}
	if record, err := queue.readRecord(store, evsQueueEndedName(queueId)); err == nil {
		return queue.entryOf(record), true, nil
	} else if !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, false, err
	}
	entries, err := store.List(evsQueueWaitingPrefix)
	if err != nil {
		return nil, false, err
	}
	for _, entry := range entries {
		record, err := queue.readRecord(store, entry.Name)
		if err != nil {
			return nil, false, err
		}
		if record.QueueId == queueId {
			return queue.entryOf(record), true, nil
		}
	}
	return nil, false, nil
}

// The quiet sync status (§11.11's status row): the changes waiting, this queue's and the local tier's git updates, and
// the holder they wait for.
func (self *EvsClient) QueueStatus() (*EvsQueueStatus, error) {
	queue := self.writeQueue()
	status := &EvsQueueStatus{}
	err := func() error {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		if err := queue.loadWithLock(); err != nil {
			return err
		}
		status.Count = int(queue.waitingCount.Load())
		status.Conflicts, status.Refused = queue.conflicts, queue.refused
		status.Kept, status.Waits = int(queue.unsettledCount.Load()), queue.waitsNow()
		if queue.holderId != nil {
			holderId := *queue.holderId
			status.HolderId, status.Holder = &holderId, queue.holder
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}
	if holderId, ok := self.cacheHolder(); ok {
		status.Count += self.queuedGitUpdates()
		if status.HolderId == nil || *status.HolderId != holderId {
			status.HolderId, status.Holder = &holderId, ""
		}
	}
	if offline, _ := self.OfflineWaits(); offline != nil && status.HolderId != nil && offline.HolderId == *status.HolderId && offline.Holder != "" {
		status.Holder = offline.Holder
	}
	status.Text = evsQueueStatusText(status.Count, status.Holder)
	return status, nil
}

// "N changes waiting for <holder>", "" with none; the holder's id where its name was never heard.
func evsQueueStatusText(count int, holder string) string {
	if count == 0 {
		return ""
	}
	if holder == "" {
		holder = "the store's holder"
	}
	noun := "changes"
	if count == 1 {
		noun = "change"
	}
	return fmt.Sprintf("%d %s waiting for %s", count, noun, holder)
}

// The git updates the local tier keeps for the holder: its mounts' LOCAL updates, 0 with no local tier.
func (self *EvsClient) queuedGitUpdates() int {
	localTier := func() interface{ queuedUpdates() int } {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		localTier, _ := self.localTier.(interface{ queuedUpdates() int })
		return localTier
	}()
	if localTier == nil {
		return 0
	}
	return localTier.queuedUpdates()
}

// The storage status's queue fields (§5.4's SidecarStorageState: Queued, QueueWaits, Conflicts), which this client keeps
// in memory, read with no lock and no I/O once the queue was loaded, as a StorageStatusSource must. Full too, while the
// holder refuses what waits here for want of room: a holder's own status is its store's (storage_component.go).
func (self *EvsClient) fillQueueStatus(state *SidecarStorageState) {
	queue := self.writeQueue()
	if !queue.loadedOnce.Load() {
		// read once, at the first status: a local store's listing
		if _, err := self.QueueStatus(); err != nil {
			self.log.Warningf("[evs]the write queue's status: %v", err)
			return
		}
	}
	waiting := int(queue.waitingCount.Load())
	state.Queued += waiting
	state.Conflicts += int(queue.unsettledCount.Load())
	if waiting == 0 {
		return
	}
	state.QueueWaits = queue.waitsNow()
	if full := queue.fullHolderId.Load(); full != nil && !state.HolderThis && state.HolderId != nil && *state.HolderId == *full {
		state.Full = true
	}
}

// Why the changes wait although the holder is there, as the last round found it.
func (self *evsQueue) waitsNow() EvsQueueWaits {
	if waits := self.waits.Load(); waits != nil {
		return *waits
	}
	return EvsQueueWaitsNone
}

// The changes waiting, for a test and `ur storage status`.
func (self *EvsClient) QueueCount() int {
	queue := self.writeQueue()
	queue.lock.Lock()
	defer queue.lock.Unlock()
	if err := queue.loadWithLock(); err != nil {
		return 0
	}
	return int(queue.waitingCount.Load())
}

// The changes ended in a conflict and kept, oldest first, without those the person has chosen on. What the apps list to
// resolve, the refused ones with them, is UnsettledChanges (evs_queue_conflict.go).
func (self *EvsClient) QueueConflicts() ([]*EvsQueueEntry, error) {
	queue := self.writeQueue()
	queue.lock.Lock()
	defer queue.lock.Unlock()
	if err := queue.loadWithLock(); err != nil {
		return nil, err
	}
	store, err := queue.store()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(evsQueueEndedPrefix)
	if err != nil {
		return nil, err
	}
	records := []*evsQueueRecord{}
	for _, entry := range entries {
		record, err := queue.readRecord(store, entry.Name)
		if err != nil {
			return nil, err
		}
		if record.State == EvsQueueConflict && !record.Settled {
			records = append(records, record)
		}
	}
	// the ended names sort by queue_id: the seq is the order made
	slices.SortFunc(records, func(a *evsQueueRecord, b *evsQueueRecord) int {
		return cmp.Compare(a.Seq, b.Seq)
	})
	conflicts := []*EvsQueueEntry{}
	for _, record := range records {
		conflicts = append(conflicts, queue.entryOf(record))
	}
	return conflicts, nil
}

// The changes waiting, in the order made: what FI-32's oracle and `ur storage status` list. With check, each one's
// content is read back from the cache and checked whole as delivery checks it, ErrEvsQueueContent for one that does
// not read as it was kept (FI-32's never evicted); a change still being kept is not listed.
func (self *EvsClient) QueueWaiting(check bool) ([]*EvsQueueEntry, error) {
	queue := self.writeQueue()
	records, err := func() ([]*evsQueueRecord, error) {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		if err := queue.loadWithLock(); err != nil {
			return nil, err
		}
		store, err := queue.store()
		if err != nil {
			return nil, err
		}
		entries, err := store.List(evsQueueWaitingPrefix)
		if err != nil {
			return nil, err
		}
		records := []*evsQueueRecord{}
		for _, entry := range entries {
			record, err := queue.readRecord(store, entry.Name)
			if err != nil {
				return nil, err
			}
			if !record.Filling && !queue.foreground[record.QueueId] {
				records = append(records, record)
			}
		}
		return records, nil
	}()
	if err != nil {
		return nil, err
	}
	waiting := []*EvsQueueEntry{}
	for _, record := range records {
		if check {
			// a deposit's body, a file change's written contents: what delivery reads back
			contents := []*evsQueueContent{}
			switch record.Kind {
			case EvsQueueKindDeposit:
				contents = append(contents, record.Body)
			case EvsQueueKindFile:
				for _, write := range record.Writes {
					if !write.Remove {
						contents = append(contents, write.Content)
					}
				}
			}
			for _, content := range contents {
				if content == nil {
					return nil, fmt.Errorf("%w: change %s keeps no content", ErrEvsQueueContent, record.QueueId)
				}
				if err := queue.checkContent(record.RepoId, record.QueueId, content); err != nil {
					return nil, fmt.Errorf("change %s: %w", record.QueueId, err)
				}
			}
		}
		waiting = append(waiting, queue.entryOf(record))
	}
	return waiting, nil
}

// Reads a content back from the cache, checked as it streams, keeping none of it.
func (self *evsQueue) checkContent(repoId Id, queueId Id, content *evsQueueContent) error {
	reader, err := self.openContent(repoId, queueId, content)
	if err != nil {
		return err
	}
	defer reader.Close()
	_, err = io.Copy(io.Discard, reader)
	return err
}
