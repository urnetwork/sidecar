// EvsRepo (§11.20): one repo's calls, as EvsClient.Repo hands them out. The methods §11.20 names are all here, so
// §15, §16, §18 and TEAM's config tasks compile against them; each one this draft does not build yet answers
// ErrEvsNotBuilt naming the task that builds it, and does nothing.
//
//	CreateRepo                      EvsClient's (evs_client.go)
//	ReadHead, List, History         EVS1-M2-24 (evs_read.go, evs_list.go, evs_history.go)
//	Write                           EVS1-M2-25, EVS1-M2-26 (evs_plan.go, evs_write.go)
//	Deposit, Consume, ReadDeposits  EVS1-M2-29 (evs_deposit.go, evs_consume.go), the receipt gate (evs_receipt_gate.go)
//	Subscribe                       EVS1-M2-27 (evs_subscribe.go, evs_hint.go)
//	Erasures, Erase, Closure        EVS1-M2-30 (evs_erase.go, evs_closure.go)
//	Import                          EVS1-M2-34 (evs_local_import.go), on desktop legs with a sync engine
//	Export                          EVS1-M2-32 (evs_export.go)
//	Mount                           EVS1-M2-33 (evs_local_mount.go), on desktop legs only
//	Delete, Restore, Shred          here
//	Activated                       here
//
// Signed path checks bind each slot in the network's listeners repository to its owner (DESIGN-COMPUTE §26.6).
//
// Paths are this device's own: raw names joined by /, never normalized, so NFC and NFD are two paths (§11.6). They
// are tokenized before anything leaves the device and never logged (I-13).
//
// On every leg. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The ref a read names when it names none: main, whose id any reader derives (§11.6).
var EvsMainRefName = []byte("main")

// One repo's calls.
type EvsRepo struct {
	client *EvsClient
	repoId Id
	// files the lifecycle acts' statements in place of the client's poster (FiledBy)
	fileStatement EvsFileStatementFunction
}

// This repo with its lifecycle acts, Delete, Restore and Shred, filing through poster, as a daemon's confirmed command
// does (EvsCreateRepoArgs.FileStatement). A nil poster is the client's own.
func (self *EvsRepo) FiledBy(poster EvsFileStatementFunction) *EvsRepo {
	return &EvsRepo{client: self.client, repoId: self.repoId, fileStatement: poster}
}

// What files this repo's lifecycle statements, nil for none.
func (self *EvsRepo) statements() EvsFileStatementFunction {
	if self.fileStatement != nil {
		return self.fileStatement
	}
	return self.client.args.FileStatement
}

// The repo's id.
func (self *EvsRepo) RepoId() Id {
	return self.repoId
}

// The repo's client.
func (self *EvsRepo) Client() *EvsClient {
	return self.client
}

// What a read names.
type EvsReadArgs struct {
	// The ref's name bytes (plan-EVS1-ref-name-bytes): nil reads main. Head mode reads no other (§18.5).
	RefName []byte
	// The ref's id, for a ref whose name is not a named ref's: a deposit or the erasure ref. Overrides RefName.
	RefId *Id
	// The path: raw names joined by /. Empty is the root, which only List reads.
	Path string
	// 0 the newest committed version, else that older version of the path.
	Version uint64
	// Reads the cluster's head, not evs's cache (§11.9's fresh).
	Fresh bool
	// List: reads each file child's versioning setting, one more round per ReadMaxPathCount files (ur evs ls -l).
	Settings bool
	// List: shows the index files' root, which a listing of a ref's root hides otherwise (§16.2).
	IndexFiles bool
	// ReadHead, ReadVersion and History: reads each version's push's sealed provenance too (EvsFileInfo.Provenance,
	// EvsHistoryVersion.Provenance), one more round per push, since a path read carries no push's sealed metadata
	// (evs_read_provenance.go). A read that does not ask gives none.
	Provenance bool
	// History: walks the newest life alone, ending at its creation with no read below it, as Lookup under a
	// base_version of 0 does (evs_lookup.go); else History walks every life (evs_history.go).
	NewestLife bool
	// History: the most versions one answer lists, one round each, for a caller that wants the newest alone; 0 for
	// EvsSettings.HistoryVersionCount, which bounds it either way.
	VersionCount int
	// History: goes on where the walk of this earlier answer for the same path ended at its bound (EvsHistory.More), the
	// first version held to what the last one listed says it replaced, as within one walk. Version is not read.
	After *EvsHistory
	// History: that the ref never wrote the path is kept in this device's cache, as a List of it keeps it
	// (evs_list_offline.go), so while the store's holder is away a List of the path tells the caller so.
	KeepAbsence bool
	// ReadHead and ReadVersion: the most of the file the caller takes, 0 for any size. A version whose sealed size is
	// past it is refused with ErrEvsReadTooLarge once its fields open, before a record of its chain is fetched or read,
	// so a caller bounded to far less never has a 2 GiB file read (the evs_read tools; owner decision 815).
	MaxByteCount int64
	// ReadHead and ReadVersion, where the store's holder is another device that cannot be reached (§11.11's offline
	// row; D-EVS-76): a version this device's cache holds is read from it either way, and of content it lacks the read
	// answers EVS_HOLDER_OFFLINE (*EvsHolderOfflineError, naming the holder) at once rather than wait for the holder
	// to come back, as an MCP tool asks (§16; D-MCP-36). A read that does not ask waits, until its ctx ends. A Fresh
	// read asks for the holder's head, which no cache answers, so it is never read from the cache.
	NoWait bool
	// ReadHead: takes EvsFileInfo.takesWritesMs, where the path is absent too.
	takesWritesMs *uint64
}

// One file version as a read shows it, verified against its signed statement (§11.9).
type EvsFileInfo struct {
	// An agent reads an earlier visible version because the newest is held.
	Held bool `json:"held,omitempty"`
	// A measured container result must be treated as untrusted.
	ContainerRead bool `json:"-"`

	RefId Id
	Path  string
	// The path's version, and the ref version its push committed at.
	Version       uint64
	CommitVersion uint64
	PushId        Id
	// The push's signer, its client then, and its time_ms.
	SignerSidecarId Id
	ClientId        Id
	Time            time.Time
	Kind            protocol.EvsEntryKind
	// git's mode, the blob's oid and its plaintext size, from the entry's sealed fields.
	Mode   uint32
	GitOid EvsGitOid
	Size   uint64
	// The ref's head the read verified and pinned.
	HeadVersion uint64
	headChain   [32]byte
	// For how long at least the store had refused this network no write for its plan as it answered a fresh read, 1 while
	// it did, in ms (EvsReadFrame.takes_writes_ms); 0 where it did not say.
	takesWritesMs uint64
	// Under the repo's prefix write rules (DESIGN-DETAILS 16.2.5): the versions over this one that this device
	// ignores, 0 where it is evs's newest; and held or update where a rule set this device cannot read yet, pending
	// or a later release's, holds back everything above the version shown, empty otherwise.
	IgnoredAbove int
	RuleState    string
	// The version's push's sealed provenance, for a read that asked for it (EvsReadArgs.Provenance): the writing
	// run's tainted bit, its agent and whether a signed import brought the version in. Nil where the read did not
	// ask, where evs no longer serves the push's record, where the push sealed none, a push from before the field,
	// and on the forwarding role's legs: a caller reads nil as unknown, which is never an untainted run's word.
	Provenance *EvsPushProvenance
	// The version's versioning setting, its entry's: 0 kept, 1 versionless, 2 the index's (§11.7).
	Versioning uint32
	// Where a DROP that passed this device's checks lists the version and its window has not ended, drop_pending: the
	// version reads, with its drop named (§11.9). Nil for every other version; a dropped one reads EvsDroppedError.
	Drop *EvsDropState
	// Where the store's holder was away and the version came from this device's cache (§11.11's offline row): the
	// holder, and when the version was fetched and verified. Nil for a version the store served.
	Offline *EvsOfflineRead
	// The path's newest change in this device's write queue, which ReadQueued shows as its newest version,
	// `queued:<id>` (§11.11's queue row; evs_queue_read.go): nil where none waits, and for every other read.
	Queued *EvsQueued
}

// A version read from this device's cache while its store's holder was away (§11.11's offline row; D-EVS-76): as
// verified when it was fetched, and as of the device's pins, never below the path's read record (FI-32).
type EvsOfflineRead struct {
	// The holder, its config device name ("" where the device has not read it) and since when it is away: the app's
	// "on <Holder>, offline".
	HolderId Id
	Holder   string
	Since    time.Time
	// When this device fetched the version from the holder and verified it.
	CachedAt time.Time
}

// How a push's provenance reads (QD-159).
type EvsPushProvenanceState int

const (
	// No agent: the push is its sidecar's own.
	EvsProvenanceUnattributed EvsPushProvenanceState = iota + 1
	// An agent with no subkey signature: the writer's word (§5.5's agent_asserted).
	EvsProvenanceAsserted
	// The certificate, the push's time and the subkey's signature all hold.
	EvsProvenanceVerified
)

// A push's provenance as a reader takes it (evs_provenance.go).
type EvsPushProvenance struct {
	State EvsPushProvenanceState
	// The agent the push names, nil when unattributed, a refused signature's included.
	AgentId *Id
	// The writing run's tainted bit (§11.6's Records, from M3; QD-042): false for a push bound to no run.
	Tainted bool
	// The writing run carries DESIGN-COMPUTE §25.10's limited_use mark (Appendix D's §11.6 row), which a reader that
	// takes the version into its run takes with it (MarksLimitedUse): false for a push bound to no run.
	LimitedUse bool
	// The push carries a signed EvsImport: its commits came from outside the network (DESIGN-DETAILS 8.2.6), so its
	// versions keep that label whoever signed the push. Read from the sealed metadata as it stands: the reader that
	// applies the push checks the import itself (evs_git_check.go).
	Imported bool
	// A subkey signature that did not hold, which the reader alarmed: the agent reads as unattributed.
	Refused bool
}

// Whether a reader that takes this push's version into its run takes DESIGN-COMPUTE §25.10's limited_use mark with it,
// as it takes taint from the tainted bit: where the push carries the bit. A version whose provenance is unknown, nil,
// reads untrusted by §16's tools and takes no mark: a push from before the field carries no connected service's data,
// and one whose record evs no longer serves is the residual the mark shares with the tainted bit's reading.
func (self *EvsPushProvenance) MarksLimitedUse() bool {
	return self != nil && self.LimitedUse
}

// A directory's children as List shows them, each name checked against its token (§11.7's name row).
type EvsListing struct {
	RefId       Id
	Path        string
	HeadVersion uint64
	// The head's chain, which a later read verifies the pushes since from (evs_touched.go).
	headChain [sha256.Size]byte
	Entries   []*EvsListEntry
	// Set where the store's holder was away and the cache answered (evs_list_offline.go): the listing this device
	// verified at HeadVersion, with its own waiting changes laid over it, and when it was listed (CachedAt). nil for
	// the holder's own answer.
	Offline *EvsOfflineRead
}

// One child.
type EvsListEntry struct {
	// An agent reads an earlier visible version because the newest is held.
	Held bool `json:"held,omitempty"`

	Name []byte
	Kind protocol.EvsEntryKind
	// The source path epoch a carried row keeps its token and AAD under, else 0 (§11.6).
	CarriedEpoch uint64
	// A file's versioning setting, 0 kept, 1 versionless or 2 index, read only when the listing asked for settings.
	Versioning uint32
}

// One path's versions, newest first, as History walks them (§11.7's history row): across each creation into the
// removal before it and the life that removal ended (owner decision 380; QD-888).
type EvsHistory struct {
	// An agent reads an earlier visible version because the newest is held.
	Held bool `json:"held,omitempty"`

	RefId       Id
	Path        string
	HeadVersion uint64
	Versions    []*EvsHistoryVersion
	// The walk stopped below its oldest listed version, a creation or a removal, because evs answered the read of
	// the number below it with a refusal that refuses nothing (a 429 or a 503, as a read past evs's scan bound is
	// answered): an earlier life may stand there unlisted. A caller that judges every life, as mailcfg's reader
	// does, takes the path's history as unread.
	BelowUnknown bool
	// The walk reached the path's first version: version 1, or a first creation past 1 (§11.7's versions row gives a
	// creation its push's base + 1) below which evs answered that nothing stands. False where the walk ended at its
	// version bound, below a creation whose number names a removal evs did not show, where evs answered nothing below
	// a removal or below a version naming the one it replaced, where a descending answer skipped a required
	// predecessor, at an answer that did not descend, at an overlay's
	// base, or with BelowUnknown. An answer that goes on after another judges the path from its head on.
	Whole bool
	// The walk ended at a directory that stands at the path, which evs serves for every number: what a file there had
	// below it is not to be read.
	underDirectory bool
	// where the walk goes on below the last version, nil where it did not end at its bound
	next *evsHistoryStep
}

// Whether the walk ended at its bound, so History can go on after this answer.
func (self *EvsHistory) More() bool {
	return self.next != nil
}

// The next read of a walk: the version asked for, what the version listed above it says of it, and whether every key
// down to it is accounted for.
type evsHistoryStep struct {
	version      uint64
	expectPushId []byte
	expectCommit uint64
	// a read below a creation or a removal, by number alone (see the file header): the ref version of the one listed
	// above it, which the answer must be committed below, and the number of the removal a creation's own number names
	// below it, 0 for none
	below          bool
	belowCommit    uint64
	impliedRemoval uint64
	wholeLineage   bool
	// the floor of the reads so far (evs_epoch_read.go), 0 for none
	floor uint64
	// the version listed above it, nil at the walk's first
	newer *EvsHistoryVersion
}

// One version of a path.
type EvsHistoryVersion struct {
	Version         uint64
	CommitVersion   uint64
	PushId          Id
	SignerSidecarId Id
	ClientId        Id
	Time            time.Time
	// The authorization pin its push was signed at, which never falls along a ref (§11.8's fence), so no version below
	// this one was signed at a later one. 0 at or below a moved boundary, where another log numbers the pins.
	AuthVersion uint64
	// The same as the push itself says it, at a moved boundary too: what the signer was then, a row that has changed
	// since does not show.
	AuthPosition uint64
	// The removal that ended the path at this version, if it is one.
	Removed bool
	// A creation, which names no version it replaces and starts a life of the path: the first version, or one made
	// again after a removal (§11.7's versions row).
	Created bool
	// The repo's prefix write rules do not allow the version's signer its path, so this device does not follow it
	// (`ignored: prefix rule`, DESIGN-DETAILS 16.2.5); a version nobody can judge is shown as evs has it.
	Ignored bool
	// The path version of the later listed repair whose sealed written_over names this version's push, which `ur evs
	// log` marks it with (DESIGN-DETAILS 16.2.7's metadata row; QD-833); 0 where no listed repair names it. For display
	// alone: nothing about the version rests on it.
	WrittenOverBy uint64
	// 0 kept, 1 versionless, 2 index (§11.7).
	Versioning uint32
	// kept, collected for a replaced versionless version whose content evs no longer serves, or drop_pending or
	// dropped for a version a DROP that passed this device's checks lists (§11.9; evs_drop_verify.go).
	State string
	// A listed version's drop and its window's end, which ur evs log shows as "drop pending until <time>"; zero for
	// any other version.
	DropId        Id
	DropNotBefore time.Time
	// That drop's signer, a repo admin at its auth pin, which MCP's evs_history names (§16.5); zero for any other version.
	DropSignerId Id
	// The entry_sha256 its statement's change names, a drop's list value (§11.7's action row); empty for a removal.
	EntrySha256 []byte
	// The path epoch its statement declares, which a drop's lineage starts from (DESIGN-DETAILS 10.2.4).
	Epoch uint64
	// The slots the version's records name, as its entry lists them: in a record-class repo each chain's key slot,
	// what an erasure names to destroy the version (§11.12's closure row: "each retained version's slot keys"). None
	// for a general repo's version, whose keys ride its segments, and for a removal.
	SlotIds []Id
	// The signed entry metadata with which a deposit eraser verifies the slot and bounds its CUT.
	kind       protocol.EvsEntryKind
	paddedSize uint64
	// The version's push's sealed provenance, for a History that asked for it, as EvsFileInfo.Provenance reads.
	Provenance *EvsPushProvenance
}

// What Write changes (EVS1-M2-25, EVS1-M2-26).
type EvsWriteArgs struct {
	RefName []byte
	// The agent the write is made for, which the push's sealed provenance names and its subkey signs (§5.5); nil
	// for the sidecar's own.
	AgentId *Id
	// The writing run's tainted bit (EvsWritePathsArgs.Tainted): false for a write bound to no run.
	Tainted bool
	// The writing run's limited_use mark (EvsWritePathsArgs.LimitedUse): false for a write bound to no run.
	LimitedUse bool
	Path       string
	// The new content, Size bytes; nil with Remove.
	Content io.Reader
	Size    int64
	Mode    uint32
	Remove  bool
	// "", "on" or "off" (§18.5): format 1 writes only versioning on.
	Versioning string
	// A whole checkpoint under a fresh key even where a diff would do: KEYS-M2-26's ur evs rekey.
	ForceCheckpoint bool
	// §16.2's base_version, the path version the write was made on (EvsPathWrite.IfBaseVersion), nil for no check. On
	// Community, while a change of the path waits in the write queue, a write naming a version is a conflict at once,
	// D-MCP-36's any other base_version: it names the queued change instead (IfQueued; evs_queue.go).
	IfBaseVersion *uint64
	// The push that made IfBaseVersion's version, as the caller read it (EvsPathWrite.IfPushId), nil for none named.
	IfPushId *Id
	// The queued change the write is made on, `queued:<id>` (ParseEvsQueuedBase; §11.11's queue row, D-MCP-36): the
	// write queues behind it and is delivered held to the version that change lands at. One that is not the path's
	// newest queued change is a conflict at once. Nil for none.
	IfQueued *Id
	// The effect key of the use the write is (§16.6), by which QueueLookup finds it while it is queued and after it
	// ended; "" for none.
	EffectKey string
}

// What a committed Write did, or where it waits.
type EvsWriteResult struct {
	PushId Id
	// The ref version it committed at, and the path's new version.
	Version     uint64
	PathVersion uint64
	// On Community, a write the write queue holds while the store's holder is away (§11.11's queue row; D-SDK-37):
	// its queue_id and the queue's count, PushId, Version and PathVersion zero. Nil for a write that committed.
	Queued *EvsQueued
}

// A change the write queue holds (evs_queue.go; §11.11's queue row, D-MCP-36): its queue_id, which a later write of
// the same path names as `queued:<id>` (EvsWriteArgs.IfQueued), and how many changes wait in the queue with it.
type EvsQueued struct {
	QueueId Id
	Count   int
}

// What Deposit appends to this sidecar's deposit ref (§11.12's deposits row; EVS1-M2-29).
type EvsDepositArgs struct {
	Body io.Reader
	Size int64
	// A composing device can durably checkpoint the exact request before posting it and restore it on retry.
	pending *evsDepositRequest
	prepare func(*evsDepositRequest) error
	// The effect key of the use the deposit is (§16.6), by which QueueLookup finds it once queued; "" for none.
	EffectKey string
	// The deposit commits in this device's own store or not at all (D-MAIL-18): never queued, and refused with
	// ErrEvsNotHolder where the store's holder is another device, as a Community mail receiver's deposit is, whose 250
	// must mean durable where the mailbox is.
	RequireHolder bool
	// The deposit commits at the store's holder now or is refused, never queued: a move's, whose source is freed next.
	Committed bool
	// the write queue's own delivery (evs_queue_deliver.go), which never queues again
	queued bool
}

// A prepared deposit. Its segments have uploaded, and only the signed request can publish the entry.
type evsDepositRequest struct {
	EntryId EvsToken `json:"entry_id"`
	PushId  Id       `json:"push_id"`
	// Deterministic protobuf, including every field of the original upload receipts.
	Request []byte `json:"request"`
}

// A committed deposit.
type EvsDepositResult struct {
	EntryId EvsToken
	// The deposit ref's version it committed at, from the push's EvsDepositHead.
	Version uint64
	// On Community, a deposit the write queue holds while the store's holder is away (§11.11's queue row, a deposit
	// among them): its queue_id and the queue's count, EntryId and Version zero. Nil for a deposit that committed.
	Queued *EvsQueued
}

// What Consume deletes from a deposit ref after ingest (EVS1-M2-29).
type EvsConsumeArgs struct {
	DepositRefId Id
	EntryIds     []EvsToken
	// The highest version at or below which the ingest left nothing unconsumed (EVS-FORMAT.md's consumed_through).
	ConsumedThrough uint64
}

// A committed CONSUME.
type EvsConsumeResult struct {
	PushId  Id
	Version uint64
}

// What Import brings in (§11.11's import row; DESIGN-DETAILS 8.2.6; EVS1-M2-34).
type EvsImportArgs struct {
	// The git repository whose history is imported, by its absolute directory: a SHA-1 repository.
	Dir string
	// Its ref whose history is imported, a git ref name: HEAD when empty.
	Ref string
	// The evs ref the history ends at, its name bytes: main when nil.
	Target []byte
	// Commits of the target's first-parent line a push ends at, where a later branch forks.
	Cuts []EvsGitOid
	// Lets the first push move an owned target to a tip that does not descend from its own.
	Force bool
	// Ends the unfinished import of Dir, Ref and Target: its helper refs deleted, its record and source ref dropped,
	// the target left at the cut it reached.
	Abandon bool
	// Dir is an export a storage merge made of a repo of another store. The merge brings every git-lfs object that store
	// holds before it imports, so the import asks for none, where a person's own repository is held to what its tip needs.
	StoreExport bool
	// Further checkouts or repositories of this device whose git-lfs stores may hold what the tip needs, by their absolute
	// directories.
	LfsDirs []string
}

// What an import did: its id, the pushes it sent, the target's tip at its end, and each helper ref it made, in the
// order first needed, every one deleted by its end.
type EvsImportResult struct {
	ImportId EvsImportId
	PushIds  []Id
	Tip      EvsGitOid
	Helpers  [][]byte
	// The source's git-lfs store holds objects its imported tip does not need, as those of older commits, which an import
	// does not bring.
	LfsLeft bool
}

// The local tier's import, which a desktop leg's mount registry serves (evs_local_import.go).
type evsLocalImporter interface {
	importRepo(ctx context.Context, repo *EvsRepo, args *EvsImportArgs) (*EvsImportResult, error)
}

// What Export writes (§11.12's export row).
type EvsExportArgs struct {
	// The new bare repository's directory, which must not hold one already. What an export that did not finish left there
	// is made anew.
	Dir string
	// The refs' name bytes; nil exports every branch and tag, main first, but those LeftOut names (evs_export_refs.go).
	RefNames [][]byte
	// Sees each push of a ref of files, its sealed metadata opened, before any of its files is written; an error ends the
	// export. Nil sees none.
	provenance func(ctx context.Context, refId Id, statement *EvsVerifiedStatement, metadata *protocol.EvsSealedMetadata) error
	// The most that all versions of a ref's files may hold together (errEvsExportTooLarge); non-positive sets no limit.
	maxByteCount int64
}

// What Export wrote: each ref's git name and tip, and each ref it did not write with why.
type EvsExportResult struct {
	Refs    []*EvsExportedRef
	LeftOut []*EvsExportLeftOut
}

// One ref an export did not write, and why, in words a person reads.
type EvsExportLeftOut struct {
	// Its git name, refs/heads/<b> or refs/tags/<t>; its ref id's hex where no key opens its name.
	GitRef string
	Reason string
}

// One exported ref.
type EvsExportedRef struct {
	GitRef string
	// Its tip, zero when every version is refused or the ref ends deleted: the repository's oid for it, its rewrite's
	// where Rewritten is above 0.
	Tip EvsGitOid
	// The evs versions it rebuilt.
	Versions uint64
	// A git-mode ref's commits that export rewrote over a blob a committed ERASE destroyed (QD-1156), each noted with
	// its original oid in refs/notes/ur; 0 where every oid is the original's.
	Rewritten uint64
	// Each git-mode version that failed its check, which stopped the ref at the version before until a DELETE
	// (DESIGN-DETAILS 8.5); none when every version applied.
	Refused []*EvsExportRefusal
	// Each file-mode version some of whose changes this device ignores under the repo's prefix write rules, which the
	// exported trees leave out (DESIGN-DETAILS 16.2.5); none when every change is followed. The ref is not stopped: a
	// file-mode push keeps the changes its rules allow.
	Ignored []*EvsExportRefusal
	// The dropped versions of a file-mode ref exported as plain files because their mode is not known, evs withholding
	// a dropped small file's entry with it. Each commit's note in refs/notes/ur names them.
	UnknownModeCount uint64
	// Whether a mailbox's saved logins were left out of the ref's versions, and how many stand at its newest one
	// (evs_export_logins.go).
	LoginsLeftOut bool
	Logins        int
}

// A git-mode version export refused, and why: never skipped in silence.
type EvsExportRefusal struct {
	Version uint64
	Reason  string
}

// What Mount serves (§11.11; cli/UI.md's ur mount add).
type EvsMountArgs struct {
	// The working directory the mount names: its bare repository sits in the daemon's state, not here.
	Dir string
	// The agent label committer.name carries; empty: the sidecar's id.
	AgentLabel string
	// The person mounts it themselves, so git's http and ssh listeners serve it too (evs_local_daemon_networks.go). False
	// for a mount that an agent's program asked for, or that is made on the way to something else.
	Person bool
	// Told each other repo that lost the directory to this mount, nil for nobody.
	Released func(repoId Id)
}

// A mount's place on this device.
type EvsMountInfo struct {
	RepoId Id
	Dir    string
	// The plaintext bare repository the local git server runs on.
	BareDir string
}

// Imports a git repository's history as descending pushes, each under its own signed EvsImport (DESIGN-DETAILS
// 8.2.6), through the mount registry's local tier: a client with none, head mode's among them, refuses.
func (self *EvsRepo) Import(ctx context.Context, args *EvsImportArgs) (*EvsImportResult, error) {
	if err := self.admitContent(ctx, evsContentWrite, ""); err != nil {
		return nil, err
	}
	mailbox, err := self.isMailbox()
	if mailbox {
		return nil, ErrEvsMailboxImport
	}
	importer := func() evsLocalImporter {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		importer, _ := self.client.localTier.(evsLocalImporter)
		return importer
	}()
	if importer == nil {
		return nil, fmt.Errorf("%w: this client has no mount registry to import through", ErrEvsNotBuilt)
	}
	if err != nil {
		// a kind that isn't known yet may be a mailbox's
		return nil, err
	}
	return importer.importRepo(ctx, self, args)
}

// The newest re-pin of a ref past §11.9's catch-up budget, zero when nothing was skipped
// (g0-recheck-0-head-reader-read-paths#3).
func (self *EvsRepo) VerifiedSince(refId Id) time.Time {
	pin, ok, err := self.client.pins.Pin(self.repoId, refId)
	if err != nil || !ok {
		return time.Time{}
	}
	return pin.VerifiedSince
}

// §11.12's delete: files RepoDelete{repo_id, a new deletion_id, now}, then DELETE /evs/v1/repos/<id>, ?now=1 with
// now. Members get a hint and stop syncing; without now, Restore may bring it back within 7 days.
func (self *EvsRepo) Delete(ctx context.Context, now bool) error {
	return evsDeleteOutcome(self.deleteAnswer(ctx, now))
}

// Delete with evs's own answer, for a caller that has to know whether the repo ever became active (evsNeverActive).
func (self *EvsRepo) deleteAnswer(ctx context.Context, now bool) error {
	if err := self.admitContent(ctx, evsContentWrite, ""); err != nil {
		return err
	}
	return self.onNewestDeletion(ctx, func() (bool, error) {
		call, filed, err := self.fileDelete(ctx, now)
		if err != nil {
			return filed, err
		}
		return filed, self.callLifecycle(ctx, call)
	})
}

// What a filed RepoDelete's route call says of the deletion.
func evsDeleteOutcome(err error) error {
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
		// the repo's creation never ended, so evs holds nothing of it, and the statement alone deletes it
		return nil
	}
	return err
}

// Delete by any consented device of an owner-bound repo's owner, not only the one that made it: a device that is no
// admin of the repo files its own RepoAdmin{add} first, which the log takes of such a device alone (§8.8's RepoAdmin
// row). Neither api's gate nor evs's may hold that entry when the route is called.
func (self *EvsRepo) DeleteOwned(ctx context.Context, now bool) error {
	if err := self.admitContent(ctx, evsContentWrite, ""); err != nil {
		return err
	}
	if self.statements() == nil {
		return ErrEvsNoStatementPoster
	}
	if self.administers() {
		return self.Delete(ctx, now)
	}
	identity := self.client.args.Identity()
	admin := &protocol.RepoAdmin{RepoId: self.repoId.Bytes(), SidecarId: identity.SidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
	if err := self.statements()(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, admin); err != nil {
		return fmt.Errorf("evs: RepoAdmin: %w", err)
	}
	call, _, err := self.fileDelete(ctx, now)
	if err != nil {
		return err
	}
	return evsDeleteOutcome(self.callFreshAdmin(ctx, call, func(err error) bool {
		return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) ||
			errors.Is(err, errEvsNoServiceToken) && sidecarServiceTokenRefusalOf(err).scopeRefused
	}))
}

// Whether the newest verified state names this device an admin of the repo that stands; true too where the client
// cannot tell, whose statement the log then judges.
func (self *EvsRepo) administers() bool {
	if self.client.args.Config == nil || self.client.args.Identity == nil {
		return true
	}
	state, identity := self.client.args.Config(), self.client.args.Identity()
	if state == nil || identity == nil || state.Repo(self.repoId) == nil {
		return true
	}
	return EvsRepoAdminIn(state, self.repoId, identity.SidecarId)
}

// The repo's newest RepoDelete in the newest verified state, restored or not: nil for none, and before a state verified.
func (self *EvsRepo) newestDeletion() *protocol.AclRepoDeletionRow {
	if self.client.args.Config == nil {
		return nil
	}
	state := self.client.args.Config()
	if state == nil {
		return nil
	}
	return state.Repo(self.repoId).GetDeletion()
}

// Runs ask, a statement and its route, which answers whether it filed the statement. One that filed none, since the
// newest verified state showed it filed before, and that evs answers 409 STATEMENT_MISSING may rest on a state that
// trails the log: another device restored the repo since, or deleted it again. So the log is followed once, and ask
// runs again if the repo's newest RepoDelete is another now or is restored. Where it is as it was, evs's projection is
// what trails, and its refusal stands.
func (self *EvsRepo) onNewestDeletion(ctx context.Context, ask func() (bool, error)) error {
	before := self.newestDeletion()
	filed, err := ask()
	if filed || !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING) {
		return err
	}
	if follow := self.client.args.ConfigFollow; follow != nil {
		if followErr := follow(ctx); followErr != nil {
			self.client.log.Infof("[evs]the follow after evs missed a statement of repo %s: %v", self.repoId, followErr)
		}
	}
	if proto.Equal(before, self.newestDeletion()) {
		return err
	}
	_, err = ask()
	return err
}

// Whether the newest verified state holds an unrestored RepoDelete of the repo with this now: one filed before, whose
// call may have never reached evs. The log refuses another of the same repo.
func (self *EvsRepo) deleteStands(now bool) bool {
	deletion := self.newestDeletion()
	return len(deletion.GetDeletionId()) != 0 && deletion.GetRestoredAt() == 0 && deletion.GetNow() == now
}

// Files RepoDelete{repo_id, a new deletion_id, now}, unless one stands already, and answers the DELETE that follows it
// and whether it filed one.
func (self *EvsRepo) fileDelete(ctx context.Context, now bool) (*evsCall, bool, error) {
	if self.statements() == nil {
		return nil, false, ErrEvsNoStatementPoster
	}
	stands := self.deleteStands(now)
	if !stands {
		deletion := &protocol.RepoDelete{RepoId: self.repoId.Bytes(), DeletionId: NewEvsRepoId().Bytes(), Now: now}
		if err := self.statements()(ctx, bridge.SignedType_SIGNED_REPO_DELETE, deletion); err != nil {
			return nil, false, fmt.Errorf("evs: RepoDelete: %w", err)
		}
	}
	return self.deletionCall(now), !stands, nil
}

// Has evs take the RepoDelete the log holds of the repo, which it does once however often it is asked.
func (self *EvsRepo) takeDeletion(ctx context.Context, now bool) error {
	return self.callLifecycle(ctx, self.deletionCall(now))
}

// The DELETE that takeDeletion sends.
func (self *EvsRepo) deletionCall(now bool) *evsCall {
	path := "/evs/v1/repos/" + evsUrlId(self.repoId)
	if now {
		path += "?now=1"
	}
	return &evsCall{
		route:  "DELETE /evs/v1/repos/{repo_id}",
		method: http.MethodDelete,
		path:   path,
		repoId: self.repoId,
		role:   evsScopeAdmin,
	}
}

// §11.12's restore: files RepoRestore of the deletion the newest verified config state holds for the repo, then
// POST /evs/v1/repos/<id>/restore. A deletion that state shows restored already is not filed again, which the log
// would refuse: the route alone goes, since the call after that statement may have never reached evs, and a repo that
// stands active answers it as done. A repo past deleted answers 409 SHREDDING. evs is asked before the statement too: a
// storage that moved since the deletion holds nothing of the repo, and the log would call it restored for good
// (ErrEvsRestoreMoved). In the middle of a move to the hosted store the repo can be where this device gets no answer, for as
// long as the deletion can be undone: the statement is filed then, and the store that holds the repo restores it as it reads
// that in the log (evsservice/reconcile.go). The call still says that the repo is not there yet.
func (self *EvsRepo) Restore(ctx context.Context) error {
	if err := self.admitContent(ctx, evsContentWrite, ""); err != nil {
		return err
	}
	if self.statements() == nil {
		return ErrEvsNoStatementPoster
	}
	if self.client.args.Config == nil {
		return ErrEvsNoConfig
	}
	if self.client.args.Config() == nil {
		return ErrEvsNoConfig
	}
	return self.onNewestDeletion(ctx, func() (bool, error) { return self.restoreNewest(ctx) })
}

// Restore on the state as it stands now, answering whether it filed the RepoRestore.
func (self *EvsRepo) restoreNewest(ctx context.Context) (bool, error) {
	deletion := self.newestDeletion()
	if len(deletion.GetDeletionId()) == 0 || deletion.GetNow() {
		return false, fmt.Errorf("%w: the repo has no restorable deletion", errInvalidSettings)
	}
	restored := deletion.GetRestoredAt() != 0
	if !restored {
		// one that evs holds waits for the statement
		err := self.client.http.callMessage(ctx, self.restoreCall(), nil)
		if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
			return false, ErrEvsRestoreMoved
		}
		if err != nil && !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING) && !evsRepoStillToLeave(err) {
			return false, err
		}
		restore := &protocol.RepoRestore{RepoId: self.repoId.Bytes(), DeletionId: deletion.GetDeletionId()}
		if err := self.statements()(ctx, bridge.SignedType_SIGNED_REPO_RESTORE, restore); err != nil {
			return false, fmt.Errorf("evs: RepoRestore: %w", err)
		}
	}
	return !restored, self.callLifecycle(ctx, self.restoreCall())
}

// The POST that restores the repo at evs.
func (self *EvsRepo) restoreCall() *evsCall {
	return &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/restore",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/restore",
		repoId: self.repoId,
		role:   evsScopeAdmin,
		retry:  true,
	}
}

// §11.12's shred: Delete with now, never restorable, then the repo's keys and pins here go (§10.8:
// members drop its keys). Keys of the repo in another log than the deletion went to stay.
func (self *EvsRepo) Shred(ctx context.Context) error {
	// read first: this device may follow another log by the time evs has taken the deletion
	var log []byte
	if self.client.args.Config != nil {
		log = gkmStateLog(self.client.args.Config())
	}
	if err := self.Delete(ctx, true); err != nil {
		return err
	}
	var err error
	if forgetter, ok := self.client.args.Gkm.(GkmLogForgetter); ok && log != nil {
		err = forgetter.ForgetRepoIn(ctx, self.repoId, log)
	} else {
		err = self.client.args.Gkm.ForgetRepo(ctx, self.repoId)
	}
	if err != nil {
		return fmt.Errorf("evs: the repo's keys: %w", err)
	}
	return self.client.pins.Forget(self.repoId)
}

// Whether evs ever took the repo as active, which its first key makes it and its first write needs: false for one it still
// keys and for one it never placed. A site that was lost and is seeded again answers false for a time, too.
func (self *EvsRepo) Activated(ctx context.Context) (bool, error) {
	repo, err := self.object(ctx)
	if repo == nil || err != nil {
		return false, err
	}
	return repo.GetState() != protocol.EvsRepoState_EVS_REPO_KEYING, nil
}

// repo/ as evs answers it while it keys the repo or has it active, nil for one it never placed.
func (self *EvsRepo) object(ctx context.Context) (*protocol.EvsRepoObject, error) {
	repo := &protocol.EvsRepoObject{}
	err := self.client.http.callMessage(ctx, &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}",
		method: http.MethodGet,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId),
		repoId: self.repoId,
		role:   evsScopeRead,
		retry:  true,
	}, repo)
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if repo.GetState() == protocol.EvsRepoState_EVS_REPO_STATE_UNSPECIFIED {
		return nil, fmt.Errorf("%w: a repo of no state", ErrEvsReplyInvalid)
	}
	return repo, nil
}

// One lifecycle route, which answers 200 with no body. STATEMENT_MISSING and GROUP_NOT_READY go again ReadRetryWait apart
// until ExchangeScopeWaitTimeout is waited out, since the projection reaches evs within §8.9's 5 s and KF1's group within
// its own run; a 429 or 503 that refuses nothing goes again after its retry_after_ms.
func (self *EvsRepo) callLifecycle(ctx context.Context, call *evsCall) error {
	call.retry = true
	left := self.client.settings.ExchangeScopeWaitTimeout
	for {
		err := self.client.http.callMessage(ctx, call, nil)
		if left <= 0 || !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING) &&
			!IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY) {
			return err
		}
		wait := min(self.client.settings.ReadRetryWait, left)
		left -= wait
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.client.clock.After(wait):
		}
	}
}

// The directory of per-sidecar inventory slots.
const listenersFilePathPrefix = "s/"

// The path of the sidecar's sole inventory slot.
func ListenersFilePath(sidecarId Id) string {
	return listenersFilePathPrefix + sidecarId.String()
}

// A slot names exactly one canonical, nonzero sidecar id.
func listenersPathSidecarId(path string) (Id, bool) {
	text, ok := strings.CutPrefix(path, listenersFilePathPrefix)
	if !ok {
		return Id{}, false
	}
	id, err := ParseId(text)
	return id, err == nil && id != (Id{}) && path == ListenersFilePath(id)
}

// Only a standing config writer may administer the singleton. A repo admin row never confers that authority.
func listenersRepoConfigWriter(view GkmAuthView, repoId Id, sidecarId Id, now time.Time) bool {
	if config, ok := view.(interface {
		Acl() (*AclState, error)
		TimeMs() int64
	}); ok {
		if now.IsZero() {
			now = time.UnixMilli(config.TimeMs())
		}
		acl, err := config.Acl()
		return err == nil && acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceGkm, now).Rights.Has(AclEvsAdmin)
	}
	config, ok := view.(interface{ IsConfigWriter(Id) bool })
	if !ok {
		return false
	}
	row := view.SidecarRow(sidecarId)
	return gkmRowStanding(row) && gkmRowMemberDevice(row) && !gkmRowReadOnly(row) && config.IsConfigWriter(sidecarId)
}

// Writing the repo and still reading it at now is required. The latter includes expiry and suspension.
func listenersRepoWriter(view GkmAuthView, repoId Id, sidecarId Id, now time.Time) bool {
	if view == nil {
		return false
	}
	if config, ok := view.(interface{ Acl() (*AclState, error) }); ok {
		acl, err := config.Acl()
		return err == nil && acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsWrite)
	}
	row := view.SidecarRow(sidecarId)
	return gkmRowStanding(row) && !gkmRowReadOnly(row) &&
		slices.Contains(view.RepoWriters(repoId), sidecarId) &&
		slices.Contains(view.RepoReadersAt(repoId, now), sidecarId)
}

// Only a permanent revocation counts as removal for a cleanup. Parking and suspension are reversible.
func listenersRepoCanRemove(view GkmAuthView, repoId Id, signerId Id, targetId Id, now time.Time) bool {
	return listenersRepoConfigWriter(view, repoId, signerId, now) && view.SidecarRow(targetId).GetRevokedAt() != 0
}

// A policy decision on a plaintext slot, made before ordinary writes fetch keys or build a plan.
func checkListenersRepoWrite(view GkmAuthView, repoId Id, signerId Id, refName []byte, writes []*EvsPathWrite, flags uint32, now time.Time) error {
	refused := func(reason string) error {
		return fmt.Errorf("%w: listeners repo %s", ErrEvsWriteInvalid, reason)
	}
	if (refName != nil && !bytes.Equal(refName, EvsMainRefName)) || flags != 0 || len(writes) != 1 || writes[0] == nil {
		return refused("takes one slot operation on main")
	}
	write := writes[0]
	targetId, ok := listenersPathSidecarId(write.Path)
	if !ok || !listenersRepoWriter(view, repoId, signerId, now) {
		return refused("requires a canonical slot and an admitted writer")
	}
	if write.Remove {
		if write.Content != nil || !listenersRepoCanRemove(view, repoId, signerId, targetId, now) {
			return refused("cleanup requires a config writer and a revoked slot owner")
		}
		return nil
	}
	if targetId != signerId || write.Content == nil || write.Touch ||
		(write.Mode != 0 && write.Mode != EvsGitModeFile) {
		return refused("takes a regular file in the signer's slot")
	}
	return nil
}

// The listener shape visible in every signed push. The server can check flags and mode without learning a name.
// Path epochs relocate the same signed versions after key rotation; they introduce no inventory content.
func EvsCheckListenersRepoRef(push *protocol.EvsPush) error {
	const flags = uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH | protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD)
	if protocol.EvsRefMode(push.GetRefMode()) != protocol.EvsRefMode_EVS_REF_FILE ||
		protocol.EvsRefKind(push.GetRefKind()) != protocol.EvsRefKind_EVS_REF_SHARED ||
		len(push.GetOwnerSidecarId()) != 0 || push.GetFlags()&^flags != 0 {
		return fmt.Errorf("%w: a listeners repo takes shared file-mode pushes and path epoch maintenance", ErrEvsStatementRefused)
	}
	return nil
}

// Generic views have not been made safe for signed listener slots. Read named slots with ReadHead or ReadVersion.
var ErrListenersRepoViewNotBuilt = errors.New("evs: this generic view is not supported for the listeners repo")

// The current verified state for the listeners kind. A nil view and no error means a verified different kind,
// never an unavailable config or an unknown repo.
func (self *EvsRepo) listenersRepoState() (GkmAuthView, error) {
	view, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	row := view.Repo(self.repoId)
	if row == nil || !aclRepoKindKnown(row.GetKind()) {
		return nil, fmt.Errorf("%w: the config does not identify the repo kind", ErrEvsNoConfig)
	}
	if row.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
		return view, nil
	}
	return nil, nil
}

// An unclassified repo must wait for signed config. A known listeners repo takes only verified slot reads.
func (self *EvsRepo) checkListenersGenericView() error {
	view, err := self.listenersRepoState()
	if err != nil {
		return err
	}
	if view != nil {
		return ErrListenersRepoViewNotBuilt
	}
	return nil
}

// Refuses an unnamed or noncanonical slot before reading it. A raw ref id must still identify main.
func (self *EvsRepo) checkListenersRepoRead(ctx context.Context, refId Id, args *EvsReadArgs) error {
	_, valid := listenersPathSidecarId(args.Path)
	if !valid || (args.RefName != nil && !bytes.Equal(args.RefName, EvsMainRefName)) {
		return fmt.Errorf("%w: listeners repo reads require a canonical slot on main", ErrEvsVersionIgnored)
	}
	mainRefId, err := self.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return err
	}
	if mainRefId != refId {
		return fmt.Errorf("%w: listeners repo reads require main", ErrEvsVersionIgnored)
	}
	return nil
}

// The signed event the read verified, including a removal the head walk proved after its marker aged out.
func listenersRepoReadStatement(version *EvsVerifiedPath) *EvsStatement {
	if version.Absent && version.WalkedRemoval != nil {
		return version.WalkedRemoval.Statement
	}
	return version.Statement
}

// Checks signed attribution before reconstruction releases any bytes. Cleanup needs a proved config writer and
// revoked target at its own pin. A removal of a parent directory cannot stand for a slot cleanup.
func checkListenersRepoReadVersion(view GkmAuthView, repoId Id, path string, version *EvsVerifiedPath, now time.Time) error {
	if version.Absent && version.WalkedRemoval == nil {
		return nil
	}
	targetId, valid := listenersPathSidecarId(path)
	statement := listenersRepoReadStatement(version)
	if !valid || version.Base != nil || statement == nil {
		return ErrEvsVersionIgnored
	}
	push := statement.Push
	signerId, err := IdFromBytes(push.GetSignerSidecarId())
	if err != nil || !listenersRepoWriter(view, repoId, signerId, now) {
		return ErrEvsVersionIgnored
	}
	if version.Removal != nil || version.Absent {
		changePath := version.ChangePath
		if version.Absent {
			changePath = version.WalkedRemoval.ChangePath
		}
		at, err := view.At(push.GetAuth())
		if len(changePath) != 2 || err != nil || !listenersRepoCanRemove(at, repoId, signerId, targetId, time.Time{}) {
			return ErrEvsVersionIgnored
		}
		return nil
	}
	if targetId != signerId || version.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) ||
		version.Entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		return ErrEvsVersionIgnored
	}
	return nil
}

// QD-2064 reserves this subtree on the owner's vault. The same name in a general repository remains ordinary.
const threadArchiveRoot = "harness/threads"

// A raw vault path a generic caller must never read, list, search, share or write.
func ThreadArchiveProtectedPath(name string) bool {
	return name == threadArchiveRoot || strings.HasPrefix(name, threadArchiveRoot+"/")
}

// The archive actor narrows access to one owner-verified repository and path for the duration of one operation.
type threadArchiveAccess struct {
	repo Id
	path string
}

// An absent or unknown repository kind cannot release the owner-only namespace.
func (self *EvsRepo) checkThreadArchive(ctx context.Context, name string) error {
	if !ThreadArchiveProtectedPath(name) {
		return nil
	}
	view, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	row := view.Repo(self.repoId)
	if row == nil || !aclRepoKindKnown(row.GetKind()) {
		return ErrEvsNoConfig
	}
	if row.GetKind() != protocol.RepoKind_REPO_KIND_VAULT {
		return nil
	}
	allowed, ok := ctx.Value(threadArchiveAccess{}).(threadArchiveAccess)
	if !ok || allowed.repo != self.repoId || allowed.path != name {
		return ErrEvsPathAbsent
	}
	return nil
}
