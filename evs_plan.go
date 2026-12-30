// The write planner (§11.7, EVS1-M2-25): from what a write asks of each path and what a verified read of the ref
// shows, an EvsWritePlan (proposed name): per path the records a push will seal, the entry version it makes and the
// change it states. The push sender (evs_push.go) seals and sends it, and on a rebuild plans again from a fresh read.
//
//	versions   a write's version is its base_entry_version + 1; a creation's, on base 0, max(b, m) + 1, b the head's
//	           version the push is based on and m the version of the removal the read shows standing, so a path's
//	           versions never restart (I-EVS-8); a removal states the version it removes
//	file       its sealed fields {file_id, mode, git oid, size}: file_id random for a new file, never derived, and kept
//	           from the previous version for life; its chain a checkpoint, diffs after it, or chunks (evs_checkpoint.go,
//	           evs_chunk.go), at most N + 1 locators; a diff is a git pack delta against the previous version, which the
//	           read reconstructs and checks against its oid first
//	inline     a chain whose records pad to at most 16 KiB in all rides inline in its entry version, else in segments;
//	           a chain stays one or the other, so a diff that would take an inline chain past 16 KiB checkpoints
//	directory  each parent below the root takes a delta {names added, child tokens removed} (evs_directory.go)
//	reserved   format 1 writes nothing under .ur-index/ on a file-mode ref, nor on the ur/index and ur/lfs refs,
//	           which are format 2's index and v1's lfs store (§11.7, §11.14), and only versioning 0
//
// The plan is the push's content, not yet its bytes: sealWrite (evs_upload.go) seals its records under the
// generation GkmClient.EnsureWritable returned, which the plan was checked against (rule 4 and an inline chain's
// generation), and each sealed path renders its entry version under one push id (evs_push.go). A large write reads
// in batches of 64 paths, the push based on the first batch's head. Where M10's index writer joins (§11.20) is the
// client's EvsWritePlanHook, run on every plan before it is sealed. The plan's reads of its paths and its diffs, each
// streamed from the encoder, are blobs in the write's one budget (EvsPlanArgs; owner decision 815); a diff it keeps
// it holds until whoever made it closes it (closeContents), one it drops it closes at once.
//
// Own pushes. A plan that is not fresh (EvsPlanArgs.Fresh false, a write's first; EvsGitPlanArgs.Fresh false, a git
// update's) reads through evs's head cache, which evs fills only in step 8, after it answered a push (§11.9's cache
// row), so for a while it serves the head before this device's own last push. A write planned on that head would base
// this device's own paths on the versions its push replaced, which 5g refuses 409 PATH_CONFLICT, or read a path its
// push created as absent (TestE2eChurnLoad's writer, refused 48 ms after its own write was answered); a git update
// built on that push's version would find the head below its base and end ErrEvsGitTipMoved. Every read holds this
// device to its own pushes (evs_read.go's own pushes row): a request served a head below a version this device's own
// push committed at is asked again, fresh, as an epoch state is read again (freshEpochState). The other batches are
// read fresh already, and a fresh request is not sent again: a cluster still behind this device's push, as a site loss
// leaves it until its reseed, is planned on as it stands.
//
// Path epochs (DESIGN-DETAILS 9.2.5). The plan reads every path by 9.2.4's rules and takes each one's floor from that
// read. A creation is planned only where the read found the path absent, looked up in its parent's table when it has
// no floor; no due holds it, every due being batched (QD-1046). A
// change names its path in the current epoch and, as source paths, in each listed source at or above its floor; a
// removal lowers the path's floor to its row's epoch and its parent's delta removes the child's token in the current
// epoch and in each such source, so a fold drops a carried row too. A push refused 412 PATH_EPOCH is made again by
// Retoken. On a ref with no head the read sends no path and every write creates; the plan, made in the epoch an
// absent head reads as, moves whole to the epoch its ref starts in (firstEpoch; DESIGN-DETAILS 9.2.3, QD-632), and its
// push commits only as the one that creates the ref.
//
// Record-class repos (slot-keyed: §11.6's object key row) keep each chain's object key in a deletable slot/ object
// rather than in its segment: a new chain, a checkpoint or chunks, draws a fresh key in a new slot as it is sealed
// (evs_upload.go), and a diff appended to a chain seals under the chain's own slot key, which the plan opens from the
// previous version's slot, so one ERASE of that key ends every record of the chain. Their chains never ride inline:
// format 1's inline record carries its own key block (EVS-FORMAT.md), which a slot-keyed chain must not, so a
// slot-keyed inline record is left to a format change and every chain goes in slot-keyed segments.
//
// A git-mode ref takes a write through PlanWrite only as a rekey (DESIGN-DETAILS 8.2.10; question
// keys-m2-26-rekey-git-mode-refs): every write a forced checkpoint held to the version it read, none a removal, each new
// blob the standing version's with its mode, a gitlink's empty chain re-sealed as it stands; the sender seals the
// REKEY shape. Any other write to a git-mode ref is ErrEvsGitRef: the local tier plans a git ref update through
// PlanGitUpdate (below), sharing the chain rules, with a rename keeping its file's chain.
//
// A write held to the version its caller read (EvsPathWrite.IfVersion; QD-721) is checked against the plan's own read
// of the path: 0 for a path that is absent or removed, else the version that stands. One the read does not bear out
// is answered here with evs's own 409 PATH_CONFLICT, as an *EvsPathConflictError naming every such path of the write,
// before anything is sealed or sent; one it bears out states that version as its base_entry_version, so 5g's CAS spans
// the caller's read to the commit, and a plan made again after a refusal checks it again.
//
// Under the repo's prefix rules (DESIGN-DETAILS 16.2.7) a write over an event of a path this device ignores takes the
// repair form: its versions are held to the effective version's number, its base_entry_version and prev_push_id stay
// evs's newest, its content is one checkpoint, its parent's delta states its row again, and the plan names the push
// ids of the ignored events it writes over, in ref-version order, which the sender seals as
// EvsSealedMetadata.written_over for `ur evs log` (QD-833). A plan that repairs nothing names none.
//
// Not built here, and failing closed: a file-mode rename or copy, which would keep a file's chain under another path
// through the reuse list.
//
// On every leg. Not safe for concurrent use: one plan at a time per write.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The directory format 1 never writes on a file-mode ref, and the refs it never writes: format 2's search index and
// v1's lfs store (§11.7's traps, §11.14).
var (
	evsReservedIndexDirectory = []byte(".ur-index")
	evsReservedRefNames       = [][]byte{[]byte("ur/index"), []byte("ur/lfs")}
)

var (
	// A write to a git-mode ref from head mode, which cannot build a git tree: §18.5's EVS_GIT_REF (§11.7).
	ErrEvsGitRef = errors.New("evs: EVS_GIT_REF: a git-mode ref takes writes only through the local tier")
	// A write to a path or ref format 1 reserves.
	ErrEvsReservedPath = errors.New("evs: a reserved path or ref")
	// A write that names a path twice, a removal with content, or content with none.
	ErrEvsWriteInvalid = errors.New("evs: write invalid")
	// A write of a file where a directory stands, or under a path that stands as a file.
	ErrEvsPathKind = errors.New("evs: a path of another kind")
	// What a format-1 write cannot do yet: named in the error, nothing sent.
	ErrEvsWriteNotBuilt = errors.New("evs: write not built")
	// A write held to a version the path is no longer at: §16.2's base_version (EvsPathWrite.IfBaseVersion), and the
	// planner's PATH_CONFLICT for EvsPathWrite.IfVersion, which is this as well.
	ErrEvsPathMoved = errors.New("evs: the path moved past the version the write was made on")
	// A rekey write to a git-mode ref whose new blob, or mode, is not the standing version's: a rekey changes no tree
	// (DESIGN-DETAILS 8.2.10).
	ErrEvsRekeyChanged = errors.New("evs: a rekey write that changes a git-mode file's oid or mode")
	// A plan whose read batches met two path epochs: the write plans again from a fresh read.
	errEvsPlanEpochMoved = errors.New("evs: the path epoch moved while the plan read")
)

// What one path's write asks.
type EvsPathWrite struct {
	// Raw names joined by /, never normalized (§11.6).
	Path string
	// The new content, read at any offset; nil with Remove.
	Content EvsGitDeltaSource
	// git's mode: 0 keeps the previous version's, or a regular file's for a new one.
	Mode   uint32
	Remove bool
	// A whole checkpoint under a fresh key even where a diff would do: KEYS-M2-26's ur evs rekey.
	ForceCheckpoint bool
	// The path version the write's caller read, nil for no check (QD-721): 0 for a path it read as absent, which a
	// removed path is too, so 0 is the create-only write; else the entry version that stood. A write whose content
	// came from that read, as a mail writer's append and ur evs rekey's do, is refused with an *EvsPathConflictError,
	// evs's 409 PATH_CONFLICT, once another write, creation or removal landed between, rather than putting the older
	// content back; evs then holds the push to the version the plan read (5g), which is the caller's. A write planned
	// again is refused so too where the path stands at that version by another push than its first plan found
	// (EvsPlanArgs.heldPushes).
	IfVersion *uint64
	// §16.2's base_version, the path version the write was made on, nil for no check: the path's newest version, a
	// standing file's or a removal's, 0 for a path evs shows nothing of, must be it, else ErrEvsPathMoved. Unlike
	// IfVersion it tells a removal from a path never written, so a removed path is written again only on the
	// removal's version, as an agent's evs_write over a removal it read may (EVS1-M3-01); evs holds the push to the
	// version the plan read all the same (5g).
	IfBaseVersion *uint64
	// The push that made the version IfVersion or IfBaseVersion names, as the caller read it (EvsFileInfo.PushId,
	// EvsHistoryVersion.PushId): a path at that version by another push is refused as one at another version is. An
	// import, or a site loss, may have taken the version before the write began, and the store in use may hold another
	// device's at the same number. Nil for a caller that names none, which is held by the number alone.
	IfPushId *Id
	// The version's versioning, EvsVersioningFor's answer (evs_versioning.go): 0 keeps every version, 1 and 2 are
	// versionless, format 2's (evs_plan_versionless.go). The planner never picks one of its own.
	Versioning uint32
	// What the write asks of its versioning, an *EvsWriteOptions, nil for a caller that set Versioning itself: each
	// plan then takes the version's setting from EvsVersioningFor over its own read of the path
	// (evs_write_versionless.go; EVS2-M10-16), so a path keeps the setting of the version the push is held to.
	Options evsWriteVersioning
	// A new version citing the standing version's content as it stands, read and uploaded nowhere: its chain's
	// locators and its sealed fields again, under the version's setting. The git-lfs store's touch (§11.11's touch
	// row; evs_lfs_store.go), and only its writer's: the path must stand, its chain hold no staged or inline record,
	// and the repo be general. Content is nil.
	Touch bool
	// The version's content came from outside the network: a received message as ingest writes it (§15.7), or an
	// import's. The in-ref index's rows of its documents carry the outside bit (§11.14's row, bit 1), so a search hit
	// on them reads untrusted (§16.10). Only the index writer reads it; nothing of it reaches evs.
	Outside bool
	// The inbox guard's grant: an agents client's create-only message write (agents_thread.go), the one write that
	// passes the inbox refusal (EvsWriteGuardCheck). Nil for every other write; no other package can make one.
	inboxMessage *evsInboxMessageGrant
}

// The inbox guard's grant (DESIGN-COMPUTE §20.4's inboxes row, D-SKILL-7): what an agents client's message write
// carries, for its one path. An unexported type, so no other package can mint one.
type evsInboxMessageGrant struct {
	path string
}

// A write or a delete under inbox/ in an agent repo, the agents repo or the Team inbox that is not an agents client's
// create-only message write (DESIGN-COMPUTE §20.4, D-SKILL-7): nothing planned, sealed or sent.
var ErrEvsInboxMessagesOnly = errors.New("evs: an agents' inbox takes messages only, through agent_send, agent_broadcast and agent_close")

// The directory an agents' inbox holds its threads in.
const evsAgentsInboxDirectory = "inbox"

// Whether repo's inbox/ takes messages only (DESIGN-COMPUTE §20.4): an agents or agent repo, or the Team inbox.
func EvsRepoInboxMessagesOnly(repo *protocol.AclRepo) bool {
	return repo != nil && (aclRepoKindAgentRepos(repo.GetKind()) || AclRepoIsTeamInbox(repo))
}

// Whether path is inbox itself or under it, raw names joined by /.
func evsInboxPath(path string) bool {
	return path == evsAgentsInboxDirectory || strings.HasPrefix(path, evsAgentsInboxDirectory+"/")
}

// Whether path is a message's, inbox/<32 hex>/<32 hex>.json, its two names lowercase hex.
func evsInboxMessagePath(path string) bool {
	names := strings.Split(path, "/")
	if len(names) != 3 || names[0] != evsAgentsInboxDirectory {
		return false
	}
	id, found := strings.CutSuffix(names[2], ".json")
	for _, name := range []string{names[1], id} {
		if !found || len(name) != 32 {
			return false
		}
		for i := 0; i < len(name); i += 1 {
			if c := name[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// What a write guard judges of one plan, before anything is read for it, sealed or sent: the repo as the verified state
// holds it, the ref, and each path the plan writes or removes. A file-mode write's and a git-mode update's alike.
type EvsWriteGuardCheck struct {
	RepoId  Id
	Repo    *protocol.AclRepo
	RefName []byte
	// A git ref update's net change, else a file-mode write's.
	Git    bool
	Writes []*EvsWriteGuardWrite
}

// One path a plan writes or removes.
type EvsWriteGuardWrite struct {
	Path   string
	Remove bool
	// Held to the path's absence (EvsPathWrite.IfVersion 0).
	CreateOnly bool
	// the agents client's grant, nil for every other write
	inboxMessage *evsInboxMessageGrant
	// The index or LFS writer selected by the file planner. Its reserved-ref and path checks still run.
	reservedSystem bool
}

// A guard every plan passes beside the inbox refusal, which always runs (EvsClient.SetWriteGuard).
type EvsWriteGuard func(ctx context.Context, check *EvsWriteGuardCheck) error

// The inbox refusal protects inbox/ in each agent repo and all ordinary content in the dedicated Team inbox.
func evsInboxGuard(check *EvsWriteGuardCheck) error {
	if !EvsRepoInboxMessagesOnly(check.Repo) {
		return nil
	}
	team := AclRepoIsTeamInbox(check.Repo)
	if team && check.Git {
		return ErrEvsInboxMessagesOnly
	}
	for _, write := range check.Writes {
		if !evsInboxPath(write.Path) && (!team || write.reservedSystem) {
			continue
		}
		granted := !check.Git && write.inboxMessage != nil && write.inboxMessage.path == write.Path && write.CreateOnly &&
			!write.Remove && evsInboxMessagePath(write.Path)
		if !granted {
			return ErrEvsInboxMessagesOnly
		}
	}
	return nil
}

// Sets a guard every plan passes after the inbox refusal; nil removes it. The inbox refusal cannot be removed.
func (self *EvsClient) SetWriteGuard(guard EvsWriteGuard) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.writeGuard = guard
}

// The inbox refusal, then the guard SetWriteGuard set.
func (self *EvsClient) checkWriteGuards(ctx context.Context, check *EvsWriteGuardCheck) error {
	if err := evsInboxGuard(check); err != nil {
		return err
	}
	guard := func() EvsWriteGuard {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.writeGuard
	}()
	if guard == nil {
		return nil
	}
	return guard(ctx, check)
}

// What decides a written version's versioning on a plan's own read of its path: *EvsWriteOptions, on every leg that
// writes (evs_write_versionless.go). The ios_extension leg links the planner and plans no write, so it has none.
type evsWriteVersioning interface {
	writeVersioning(repo *EvsRepo, plan *EvsWritePlan, write *EvsPathWrite, verified *EvsVerifiedPath) (uint32, error)
	// Whether the write is the search index's reserved writer's, the one writer of .ur-index/ and of ur/index
	// (§11.7's choose row).
	reservedIndex() bool
	// Whether the write is the git-lfs store's, the one writer of ur/lfs (§11.11's store row), whose objects never
	// stage (plan-EVS2-small-readings#8).
	reservedLfs() bool
}

// A write evs's path CAS refused, with the written paths it names (QD-721). The planner's own: a write held to a
// version its read did not bear out (EvsPathWrite.IfVersion), answered before anything is sealed or sent, which is
// ErrEvsPathMoved as well. Or evs's 409 to the push (§11.8's 5g), its token paths found among the plan's
// (evs_write.go). Either way errors.As finds the *EvsError, 409 PATH_CONFLICT, whose Paths are the token paths.
type EvsPathConflictError struct {
	Refusal *EvsError
	// The written paths that moved, in the write's order: none where evs named only what the planner changed for
	// the write, a parent directory's delta. Never logged (I-13).
	Paths []string
	// what errors.Is and errors.As see: the refusal, with ErrEvsPathMoved for the planner's own
	causes []error
}

// The refusal's text, which names no path (I-13).
func (self *EvsPathConflictError) Error() string {
	return self.Refusal.Error()
}

// The refusal, and ErrEvsPathMoved for the planner's own.
func (self *EvsPathConflictError) Unwrap() []error {
	return self.causes
}

// The planner's own conflict on the written paths, each with its token path as the plan's read named it.
func newEvsPlannedConflict(paths []string, tokenPaths []EvsTokenPath) *EvsPathConflictError {
	refusal := &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, Paths: tokenPaths}
	return &EvsPathConflictError{Refusal: refusal, Paths: paths, causes: []error{refusal, ErrEvsPathMoved}}
}

// Whether err is the planner's own conflict, nothing sent.
func evsPlannedConflict(err error) (*EvsPathConflictError, bool) {
	var conflict *EvsPathConflictError
	if errors.As(err, &conflict) && errors.Is(err, ErrEvsPathMoved) {
		return conflict, true
	}
	return nil, false
}

var errEvsSecretHeadMoved = errors.New("evs: the verified secret head moved")

// The existing main ref head at which the keeper verified the device-sealed record it used.
type evsSecretWriteHead struct {
	version uint64
	chain   [32]byte
}

// Checks the version and chain against the head used to verify the sealed record.
func (self *evsSecretWriteHead) matches(head *EvsVerifiedHead) bool {
	return head != nil && self.version == head.Version && self.chain == head.Chain
}

// Whether this secret repo names a valid, nonzero owner member.
func evsIsOwnerSecretRepo(repo *protocol.AclRepo) bool {
	owner, err := IdFromBytes(repo.GetOwnerMemberId())
	return repo.GetKind() == protocol.RepoKind_REPO_KIND_SECRET && err == nil && owner != (Id{})
}

// What a plan is made against.
type EvsPlanArgs struct {
	// The ref's name bytes, and its id.
	RefName []byte
	RefId   Id
	Writes  []*EvsPathWrite
	// The generation this push seals to, from GkmClient.EnsureWritable.
	Generation uint64
	// Reads the cluster's head, not evs's cache.
	Fresh bool
	// The writing run's tainted bit (§16.6), which the push's sealed provenance carries, on format 1 too (§11.6's
	// Records, from M3; QD-042): EvsWritePathsArgs.Tainted, false for a write bound to no run.
	Tainted bool
	// The writing run's limited_use mark (DESIGN-COMPUTE §25.10), which the push's sealed provenance carries beside the
	// tainted bit: EvsWritePathsArgs.LimitedUse, false for a write bound to no run.
	LimitedUse bool
	// The agent the push is made for, which its sealed provenance names and its subkey signs, nil for none.
	AgentId *Id
	// The flags the push will carry, which the repo's prefix rules read: one 16.2.4's line 1 leaves outside the rules
	// asks nothing of them.
	Flags uint32
	// Every planning round's head must equal this when writing a device-seal update.
	secretHead *evsSecretWriteHead
	// EvsWritePathsArgs.withoutIndex.
	withoutIndex bool

	// the write's one blob budget (EvsWritePathsArgs), which the plan's reads of its paths and its diffs share; nil for
	// one of the plan's own
	budget *BlobBudget
	// by path, the push that made the version a held write names (IfVersion, IfBaseVersion), as the write's first plan
	// found it: every later plan holds the write to that push too. An import, or a site loss, may take the version as
	// the write is planned, and the store in use may hold another device's at the same number, which the caller never
	// read. nil for the plan's own. The files the index writer's hook adds are held to none: each plan's hook reads them
	// anew.
	heldPushes map[string][]byte
	// by path, what the first plan of a write that starts over (EvsWritePathsArgs.insists) found where the write names no
	// version: a later plan that finds a newer one refuses the write (holdsFound). nil holds none.
	heldVersions map[string]evsFoundVersion
}

// A planned push. See the file header.
type EvsWritePlan struct {
	RepoId  Id
	RefId   Id
	RefKind protocol.EvsRefKind
	RefMode protocol.EvsRefMode
	// An owned ref's owner, this sidecar.
	OwnerSidecarId *Id
	// The live client generation that read and planned the changes.
	writerIdentity *SidecarIdentity
	// The head the plan was made on: v and C_v, the push's base.
	BaseVersion uint64
	BaseChain   [32]byte
	// The head the plan read, whose pins a push must not fall below (§11.8 5d).
	Head *protocol.EvsHeadSummary
	// The head's current path epoch, which every change's token path is in, and the epochs it lists as sources,
	// newest first, in which a change names its path at or above its floor (DESIGN-DETAILS 9.2.5).
	PathEpoch  uint64
	Sources    []uint64
	Generation uint64
	Paths      []*EvsPlannedPath
	// The writing run's tainted bit, which the push's provenance carries (EvsPlanArgs.Tainted).
	Tainted bool
	// The writing run's limited_use mark, which the push's provenance carries (EvsPlanArgs.LimitedUse).
	LimitedUse bool
	// The agent the push is made for (EvsPlanArgs.AgentId), nil for none.
	AgentId *Id
	// The changes' token paths, in the head's current epoch, and manifest_g of the push's generation, which seals a delta's
	// rows: never the epoch's, which a device removed since the epoch began holds.
	pathKey *EvsPathKey
	nameKey *EvsManifestKey
	// every epoch's keys, as the read reached them
	keys *evsReadKeys
	// each path's floor by its plaintext path, 0 for none (DESIGN-DETAILS 9.2.3): what the reads showed, lowered by a
	// refusal that answered the push (E3)
	floors map[string]uint64
	// What the push carries beside its changes: its flags (CLOSURE, ERASE), the keys its erased list names, and the
	// token scope it goes under, rw when empty (evs_erase.go, evs_closure.go).
	Flags  uint32
	Erased []*EvsErasedKey
	scope  string
	// an ERASE's or a CLOSURE's note, which the sender seals as EvsSealedMetadata.erasure_note (QD-682; evs_erase.go)
	erasureNote []byte
	// a git-mode push's update, which the sender seals as EvsSealedMetadata.git: a rekey's REKEY shape, set by setRef
	gitUpdate *protocol.EvsGitUpdate
	// planned on a ref with no head, in the epoch firstEpoch gave: a refusal is answered by planning again, never by a
	// retoken, and lowers no floor (DESIGN-DETAILS 9.2.3)
	firstPush bool
	// under the repo's prefix rules: each written path whose newest event at evs this device ignores, with the
	// effective version its write repairs to (DESIGN-DETAILS 16.2.7)
	prefixBases map[string]*evsPrefixWriteBase
	// the push ids the repair form writes over, which the sender seals as EvsSealedMetadata.written_over (QD-833;
	// evsPrefixWrittenOver); none for a plan that repairs nothing
	writtenOver [][]byte
	// Record-class repos and signed general inboxes keep each file's object key in a deletable slot.
	slotKeyed bool
	// The signed inbox role also selects the mail index's extraction and exclusion rules.
	groupInbox bool
	// the ref's name bytes and the repo's kind, which a write's versioning is decided from (evs_write_versionless.go)
	refName  []byte
	repoKind protocol.RepoKind
	// the blobs the plan holds until it is sealed, a git plan's writes' bytes and every plan's diffs, which its caller
	// closes with it (closeContents), and the budget they share (owner decision 814)
	contents []*Blob
	budget   *BlobBudget
	// the pushes the write's held versions are held to (EvsPlanArgs.heldPushes), nil on a leg that plans none and once
	// the write's own paths are planned
	heldPushes map[string][]byte
	// the versions of the paths the write names none of (EvsPlanArgs.heldVersions), nil from then on too
	heldVersions map[string]evsFoundVersion
	// a git plan's: where its writes' bytes come from, and what the push seals beside its update (evs_push.go's
	// evsGitPushExtras)
	blobs     EvsGitBlobSource
	gitExtras *evsGitPushExtras
	// an overlay's base, the creating push's or the head's, and the entries of other refs the push cites
	overlayBase *protocol.EvsOverlay
	// a git-mode plan's effective base version: its own base plus each version its overlay chain names (DESIGN-DETAILS
	// 8.2.2's versions row), what a creation's version is one past
	effectiveBaseVersion uint64
	reuse                []*EvsReuse
	// Format 2's index (§11.14; SEARCH-M10-13): the head's index_epoch the push names, which the sender puts in its
	// statement, 0 for a push that writes no index file or a head with none; each write by path, whose content the
	// index writer's hook extracts; the writes the hook adds, planned in the same push; and whether it added any, so
	// a 409 on one of them or 409 INDEX_EPOCH plans the whole push again (§11.14's conflict and epoch rows).
	IndexEpoch uint64
	// The push's signed time_ms where an index builder chose it, which its entries and buckets name; 0 lets the
	// sender take its clock's at build time.
	SignedTimeMs int64
	writes       map[string]*EvsPathWrite
	indexWrites  []*EvsPathWrite
	indexHooked  bool
	// the flags the plan was asked for (EvsPlanArgs.Flags), which the hook reads before the sender sets Flags: a
	// CLOSURE, ERASE or CUT carries no in-ref entry
	argsFlags uint32
	// called with the ref version evs committed the push at, by this plan's own sender alone: what a hook that saw the
	// plan does once its push stands (evs_index_writer.go's local layer)
	committed []func(version uint64)
	// a DROP's body and lists, which the sender builds afresh for each statement (evs_drop_push.go's evsDropSpec);
	// nil for any other push
	drop evsPushDrop
}

// A DROP's own part of a push, which the sender adds to each statement it builds and checks once built
// (evs_drop_push.go's evsDropSpec, on the legs that drop).
type evsPushDrop interface {
	fill(push *EvsPushPlan) error
	check(statement *EvsStatement, push *EvsPushPlan) error
	// whether the push's uploads are the drop's own kept heads alone, which go marked as such (evs_upload.go)
	uploadsKeptHeadsAlone() bool
}

// Adds an index writer's writes to the plan the hook was given, which PlanWrite plans in the same push once the hook
// returns: each the index's reserved writer's (EvsWriteOptions.Reserved, EvsReservedIndex), under .ur-index/ on a
// file-mode ref (§11.14's paths row).
func (self *EvsWritePlan) addIndexWrites(writes ...*EvsPathWrite) {
	self.indexWrites = append(self.indexWrites, writes...)
}

// The write that made path's change, nil for a directory's delta or a path the write did not name.
func (self *EvsWritePlan) writeOf(path string) *EvsPathWrite {
	return self.writes[path]
}

// Whether write is the index's reserved writer's, the one writer of .ur-index/ and of ur/index (§11.7's choose row).
func evsIsIndexWrite(write *EvsPathWrite) bool {
	return write.Options != nil && write.Options.reservedIndex()
}

// Whether write is the git-lfs store's, the one writer of ur/lfs (§11.11's store row).
func evsIsLfsWrite(write *EvsPathWrite) bool {
	return write.Options != nil && write.Options.reservedLfs()
}

// The ref the companion index rides (§11.14).
var evsIndexRefName = []byte("ur/index")

// A file the index writer's hook planned against moved before the plan read it: the write plans again from a fresh
// read, which the hook reads too (§11.14's conflict row). Never returned to a caller but past PushRebuildCount.
var errEvsIndexMoved = errors.New("evs: an index file moved under its writer")

// What a git-mode push seals beside its update (DESIGN-DETAILS 8.2.2; 8.2.5's step 5): its carried commits and its
// signed import; and on a push that creates its ref, or is the first after a DELETE, the ref's name and an overlay's
// base, which payload sections 15 and 16 carry beside their sealed copies. Its reuse list is the plan's, and its
// history segments the sealed write's own, introduced and uploaded with the entries' segments.
type evsGitPushExtras struct {
	commits      []*protocol.EvsSealedCommit
	signedImport []byte
	creating     bool
	refName      []byte
	base         *protocol.EvsOverlay
}

// One path's part of a push.
type EvsPlannedPath struct {
	Path      string
	TokenPath EvsTokenPath
	// What the change writes: a file or a directory delta; for a removal, what stood.
	Kind   protocol.EvsEntryKind
	Remove bool
	// The change's base_entry_version, 0 creating the path.
	BaseEntryVersion uint64
	// The version it writes, 0 for a removal.
	Version uint64
	// The version it replaces, for history walks.
	PrevPushId        []byte
	PrevCommitVersion uint64
	// A file's sealed fields, its chain and why it checkpoints, if it does.
	Fields     *protocol.EvsSealedFields
	Checkpoint EvsCheckpointReason
	Chain      []*EvsPlannedLink
	// Whether the chain rides inline.
	Inline bool
	// The version's versioning (format 2: evs_plan_versionless.go), and in a slot-keyed repo whether a versionless
	// version seals its new records under its path's one slot key, chainKey's, rather than a fresh one.
	Versioning   uint32
	ReuseSlotKey bool
	// A directory's delta: the rows it adds, each sealed, and the child tokens it removes.
	Names         []*protocol.EvsName
	RemovedTokens [][]byte
	// The change's source paths while the head lists sources: its token path in each one at or above its floor, as
	// EvsSourcePath bytes (payload section 12; DESIGN-DETAILS 9.2.2's source paths row).
	SourcePaths [][]byte

	// the path's raw names, which give its token path in any epoch
	names [][]byte
	// a creation's standing removal version m, which max(b, m) + 1 counts again on a retoken's base
	removalVersion uint64
	// a directory delta's children, whose rows a retoken seals again in its epoch
	children []*evsChildChange
	// slot-keyed repos: the key a diff appended to the previous chain seals under, its slot's; and the slots the
	// records of the locators this version keeps name, in chain order
	chainKey    *evsChainKey
	keptSlotIds []Id
	// the version the change is held to is versionless: a conflict on it is never rebased (evs_write_versionless.go)
	baseVersionless bool
	// The repair form (DESIGN-DETAILS 16.2.7; §11.7's sixth checkpoint case): a write over an event of the path this
	// device ignores under the repo's prefix rules. Its content is one checkpoint, and its parent's delta states its
	// row again, so a reader that ignored a delta taking the row away, or adding it, follows the row from here.
	Repair bool
}

// A slot-keyed chain's object key and where its slot holds it.
type evsChainKey struct {
	slotId     Id
	keyIndex   uint16
	generation uint64
	objectKey  *EvsObjectKey
}

// Whether the change creates its path, as a creation's version is max(b, m) + 1 on the push's base.
func (self *EvsPlannedPath) creates() bool {
	return !self.Remove && self.BaseEntryVersion == 0
}

// Whether the delta of the path's directory, the root's for a top-level path, states the path's row: a creation's, or a
// repair's stated again (DESIGN-DETAILS 16.2.7).
func (self *EvsPlannedPath) statesRow() bool {
	return !self.Remove && (self.BaseEntryVersion == 0 || self.Repair)
}

// One link of a new chain: a locator the previous version cites, kept as it stands, or a record this push writes.
type EvsPlannedLink struct {
	Kept   *protocol.EvsLocator
	Record *EvsPlannedRecord
	// Format 2 (evs_plan_transition.go): the kind the new version names it as, a kept locator relabeled or a record
	// written, 0 for format 1's own; and whether a written kind-5 record stages in the push instead of uploading.
	Kind   protocol.EvsLocatorKind
	Staged bool
}

// A record this push writes: its kind, its id and a diff's base, the file's oid, and its body's plaintext.
type EvsPlannedRecord struct {
	Kind         protocol.EvsRecordKind
	RecordId     Id
	BaseRecordId Id
	Oid          EvsGitOid
	Body         EvsGitDeltaSource
}

// Where M10's index writer joins a push (§11.20, §11.14): it sees each plan before it is sealed and may add its own
// paths. Nil until M10.
type EvsWritePlanHook func(ctx context.Context, plan *EvsWritePlan) error

// Sets where M10's index writer joins every write's plan; nil removes it.
func (self *EvsClient) SetWritePlanHook(hook EvsWritePlanHook) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.writeHook = hook
}

// The hook SetWritePlanHook set.
func (self *EvsClient) writePlanHook() EvsWritePlanHook {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.writeHook
}

// Takes the live writer, and refuses an in-flight operation when its identity
// went away or the client bound to a different enrollment or generation.
func (self *EvsClient) writeIdentity(ctx context.Context, planned *SidecarIdentity) (*SidecarIdentity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	identity := self.args.Identity()
	if identity == nil {
		return nil, fmt.Errorf("evs write: %w: %w", ErrEvsNoConfig, ErrSidecarNoIdentity)
	}
	if planned != nil && (identity.NetworkId != planned.NetworkId || identity.SidecarId != planned.SidecarId ||
		identity.ClientId != planned.ClientId || identity.Generation != planned.Generation ||
		!bytes.Equal(identity.IdentityPublicKey, planned.IdentityPublicKey) || !bytes.Equal(identity.ClientPublicKey, planned.ClientPublicKey)) {
		return nil, fmt.Errorf("%w: the sidecar's identity changed during the write", ErrEvsWriteInvalid)
	}
	return identity, nil
}

// Plans args' writes on the ref, from one verified read of the head, every written path and each parent directory
// below the root. See the file header. Where the ref's pin fell before the content of a path's previous version was
// read, nothing is sealed or sent yet, and the write is planned again, fresh, at most EvsSettings.ReadStaleRetryCount
// times before this answers ErrEvsReadStale (errEvsRoundStale).
func (self *EvsRepo) PlanWrite(ctx context.Context, args *EvsPlanArgs) (*EvsWritePlan, error) {
	if args.heldPushes == nil {
		held := *args
		held.heldPushes = map[string][]byte{}
		args = &held
	}
	for staleCount := 0; ; staleCount += 1 {
		plan, err := self.planWriteOnce(ctx, args)
		if !errors.Is(err, errEvsRoundStale) || self.client.settings.ReadStaleRetryCount <= staleCount {
			return plan, err
		}
		again := *args
		again.Fresh = true
		args = &again
	}
}

// PlanWrite's one plan.
func (self *EvsRepo) planWriteOnce(ctx context.Context, args *EvsPlanArgs) (*EvsWritePlan, error) {
	for _, write := range args.Writes {
		if write != nil {
			if err := self.checkThreadArchive(ctx, write.Path); err != nil {
				return nil, err
			}
		}
	}
	if len(args.Writes) == 0 {
		return nil, fmt.Errorf("%w: no path", ErrEvsWriteInvalid)
	}
	// the index's own writes alone may go to ur/index (§11.14), and the git-lfs store's alone to ur/lfs, which writes
	// nowhere else (§11.11's store row); a touch is the store's alone
	indexOnly, lfsOnly := true, true
	for _, write := range args.Writes {
		indexOnly = indexOnly && evsIsIndexWrite(write)
		lfsOnly = lfsOnly && evsIsLfsWrite(write)
	}
	onIndexRef := bytes.Equal(args.RefName, evsIndexRefName)
	onLfsRef := bytes.Equal(args.RefName, EvsLfsRefName)
	for _, reserved := range evsReservedRefNames {
		if bytes.Equal(args.RefName, reserved) && !(indexOnly && onIndexRef) && !(lfsOnly && onLfsRef) {
			return nil, fmt.Errorf("%w: a format-2 or v1 ref", ErrEvsReservedPath)
		}
	}
	for _, write := range args.Writes {
		if (evsIsLfsWrite(write) && !onLfsRef) || (write.Touch && !evsIsLfsWrite(write)) {
			return nil, fmt.Errorf("%w: the git-lfs store's write off ur/lfs", ErrEvsReservedPath)
		}
	}
	writerIdentity, err := self.client.writeIdentity(ctx, nil)
	if err != nil {
		return nil, err
	}
	writerIdentity = writerIdentity.clone()
	repo, err := self.repoRow()
	if err != nil {
		return nil, err
	}
	if args.secretHead != nil && !evsIsOwnerSecretRepo(repo) {
		return nil, fmt.Errorf("%w: an exact-head seal update requires an owner-bound secret repo", ErrEvsWriteInvalid)
	}
	if repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
		view, err := self.listenersRepoState()
		if err != nil {
			return nil, err
		}
		if err := checkListenersRepoWrite(view, self.repoId, writerIdentity.SidecarId,
			args.RefName, args.Writes, args.Flags, self.client.clock.Now()); err != nil {
			return nil, err
		}
		main, err := self.resolveRefId(ctx, EvsMainRefName, nil)
		if err != nil {
			return nil, err
		}
		if args.RefId != main {
			return nil, fmt.Errorf("%w: the listeners repo's ref id must identify main", ErrEvsWriteInvalid)
		}
		if !args.Writes[0].Remove && args.Writes[0].Options == nil {
			return nil, fmt.Errorf("%w: a listeners write needs format-aware options", ErrEvsWriteInvalid)
		}
	}
	// the write guards, before anything is read: the inbox refusal and the client's own (DESIGN-COMPUTE §20.4)
	guardCheck := &EvsWriteGuardCheck{RepoId: self.repoId, Repo: repo, RefName: args.RefName}
	for _, write := range args.Writes {
		guardCheck.Writes = append(guardCheck.Writes, &EvsWriteGuardWrite{
			Path: write.Path, Remove: write.Remove, CreateOnly: write.IfVersion != nil && *write.IfVersion == 0,
			inboxMessage:   write.inboxMessage,
			reservedSystem: evsIsIndexWrite(write) || (onLfsRef && evsIsLfsWrite(write)),
		})
	}
	if err := self.client.checkWriteGuards(ctx, guardCheck); err != nil {
		return nil, err
	}
	// every write a rekey write: the one write a git-mode ref takes here (DESIGN-DETAILS 8.2.10)
	rekeyOnly := true
	for _, write := range args.Writes {
		rekeyOnly = rekeyOnly && write.ForceCheckpoint && write.IfVersion != nil && *write.IfVersion != 0 && !write.Remove
	}
	writePaths := map[string]bool{}
	readPaths := []string{}
	for _, write := range args.Writes {
		names, err := evsPathNames(write.Path)
		if err != nil {
			return nil, err
		}
		if writePaths[write.Path] {
			return nil, fmt.Errorf("%w: a path written twice", ErrEvsWriteInvalid)
		}
		if write.Touch && (write.Remove || write.Content != nil) {
			return nil, fmt.Errorf("%w: a touch with content or a removal", ErrEvsWriteInvalid)
		}
		if !write.Touch && write.Remove != (write.Content == nil) {
			return nil, fmt.Errorf("%w: a removal with content, or a write with none", ErrEvsWriteInvalid)
		}
		if write.Content != nil && EvsFileMaxByteCount < write.Content.Size() {
			return nil, fmt.Errorf("%w: %d bytes", ErrEvsFileTooLarge, write.Content.Size())
		}
		if err := evsCheckIndexPlace(names, write, onIndexRef); err != nil {
			return nil, err
		}
		writePaths[write.Path] = true
		readPaths = append(readPaths, write.Path)
	}
	for _, directory := range evsParentDirectories(readPaths) {
		if !writePaths[directory] {
			readPaths = append(readPaths, directory)
		}
	}
	// the repo's prefix rules, asked before the first round trip: nothing is planned, sealed or sent for a path this
	// device may not write (DESIGN-DETAILS 16.2.7). The ref's kind is its name's, as setRef has it for a ref with no
	// head; .ur-index/ was refused above, so the mode decides nothing here
	ruled, err := self.prefixRuled()
	if err != nil {
		return nil, err
	}
	if ruled != nil {
		ask := &evsPrefixWriteAsk{
			refName: args.RefName, refKind: protocol.EvsRefKind_EVS_REF_SHARED, refMode: protocol.EvsRefMode_EVS_REF_FILE,
			flags: args.Flags,
		}
		if _, owned := EvsOwnedRefOwner(args.RefName); owned {
			ask.refKind = protocol.EvsRefKind_EVS_REF_OWNED
		}
		for _, write := range args.Writes {
			ask.paths = append(ask.paths, write.Path)
		}
		if err := ruled.allowWrite(ctx, self, ask); err != nil {
			return nil, err
		}
	}
	writes := map[string]*EvsPathWrite{}
	for _, write := range args.Writes {
		writes[write.Path] = write
	}
	var plan *EvsWritePlan
	// the diffs a plan that fails wrote, which no caller takes
	keep := false
	defer func() {
		if !keep && plan != nil {
			plan.closeContents()
		}
	}()
	planned := map[string]*EvsPlannedPath{}
	directories := map[string]*evsDirectoryRead{}
	// the held writes whose paths the reads did not bear out, each with its token path (IfVersion)
	moved := map[string]EvsTokenPath{}
	// the write's one blob budget, which the reads of the paths' previous versions and the diffs share with the write's
	// content (owner decision 815)
	budget := args.budget
	if budget == nil {
		budget = self.client.newBlobBudget()
	}
	// a read names at most 64 paths (§11.9), so a large write reads in batches, each verified, the push based on the
	// first one's head; every path's own newest is what its batch read, which 5g holds it to at commit
	readBatch := func(batch []string, fresh bool) error {
		return func() error {
			result, err := self.readPathsWithin(ctx, args.RefId, self.alongPaths(args.RefId, batch), fresh, budget)
			if err != nil {
				return err
			}
			defer result.objects.close()
			if _, err := self.client.writeIdentity(ctx, writerIdentity); err != nil {
				return err
			}
			head := result.head.Head
			if args.secretHead != nil && !args.secretHead.matches(result.head) {
				return errEvsSecretHeadMoved
			}
			if plan == nil {
				plan = &EvsWritePlan{
					writerIdentity: writerIdentity,
					argsFlags:      args.Flags,
					RepoId:         self.repoId, RefId: args.RefId, BaseVersion: result.head.Version, BaseChain: result.head.Chain,
					Head: head, PathEpoch: evsCurrentEpoch(head.GetPathEpoch()), Sources: evsSourceEpochs(head.GetPathEpoch()),
					Generation: args.Generation, keys: result.keys, floors: map[string]uint64{},
					slotKeyed: evsRepoSlotKeyed(repo), Tainted: args.Tainted, LimitedUse: args.LimitedUse, AgentId: args.AgentId,
					refName: args.RefName, repoKind: repo.GetKind(), groupInbox: AclRepoIsInbox(repo),
					budget: budget, heldPushes: args.heldPushes, heldVersions: args.heldVersions,
				}
				if err := plan.setRef(head, args.RefName, writerIdentity.SidecarId, rekeyOnly); err != nil {
					return err
				}
				// a ref with no head, which the read sent no path of: the push commits only as the one that creates
				// the ref, in the epoch it starts in (DESIGN-DETAILS 9.2.3's first push), which the plan moves to whole
				// once it is made
				plan.firstPush = result.head.Version == 0
				if plan.pathKey, err = result.keys.path(ctx, plan.PathEpoch); err != nil {
					return err
				}
				if plan.nameKey, err = result.keys.manifest(ctx, plan.Generation); err != nil {
					return err
				}
			} else if !evsSamePathEpoch(head.GetPathEpoch(), plan.Head.GetPathEpoch()) {
				return errEvsPlanEpochMoved
			}
			for i, readPath := range result.paths {
				if readPath.path != "" {
					// the floor the read gathered (DESIGN-DETAILS 9.2.3)
					plan.floors[readPath.path] = evsLowerFloor(plan.floors[readPath.path], readPath.floor)
				}
				write := writes[readPath.path]
				if write == nil {
					directories[readPath.path] = evsDirectoryReadOf(readPath, result.replies[i])
					continue
				}
				if ruled != nil && plan.RefKind == protocol.EvsRefKind_EVS_REF_SHARED && plan.RefMode == protocol.EvsRefMode_EVS_REF_FILE {
					// the path as this device follows it: evs's newest event, or the effective version below it
					base, err := ruled.writeBase(ctx, self, result, i)
					if err != nil {
						return err
					}
					if base != nil {
						if plan.prefixBases == nil {
							plan.prefixBases = map[string]*evsPrefixWriteBase{}
						}
						plan.prefixBases[write.Path] = base
					}
				}
				path, err := self.planPath(ctx, plan, result, readPath, result.replies[i], write)
				if _, ok := evsPlannedConflict(err); ok {
					// gathered, so the answer names every path of the write that moved
					moved[write.Path] = readPath.current
					continue
				}
				if err != nil {
					return err
				}
				planned[write.Path] = path
			}
			return nil
		}()
	}
	for start := 0; start < len(readPaths); start += DefaultEvsFormatSettings().ReadMaxPathCount {
		batch := readPaths[start:min(len(readPaths), start+DefaultEvsFormatSettings().ReadMaxPathCount)]
		if err := readBatch(batch, args.Fresh || 0 < start); err != nil {
			return nil, err
		}
	}
	if 0 < len(moved) {
		paths := []string{}
		tokenPaths := []EvsTokenPath{}
		for _, write := range args.Writes {
			if tokenPath, ok := moved[write.Path]; ok {
				paths = append(paths, write.Path)
				tokenPaths = append(tokenPaths, tokenPath)
			}
		}
		return nil, newEvsPlannedConflict(paths, tokenPaths)
	}
	ordered := slices.Clone(args.Writes)
	if hook := self.client.writePlanHook(); hook != nil && !args.withoutIndex {
		// M10's index writer sees the content planned and adds its own writes to the same push (§11.20, §11.14)
		plan.writes = writes
		plan.Paths = nil
		for _, write := range ordered {
			plan.Paths = append(plan.Paths, planned[write.Path])
		}
		if err := hook(ctx, plan); err != nil {
			return nil, err
		}
		plan.Paths = nil
		// The hook read the versions its files name for this plan alone, and reads them again for the next (§11.14's
		// conflict row). Held to the first plan's push, a file another push replaced would refuse every plan after it.
		plan.heldPushes, plan.heldVersions = nil, nil
		extra := plan.indexWrites
		plan.indexWrites = nil
		if 0 < len(extra) {
			extraPaths := []string{}
			for _, write := range extra {
				names, err := evsPathNames(write.Path)
				if err != nil {
					return nil, err
				}
				if !evsIsIndexWrite(write) || writePaths[write.Path] || write.Remove != (write.Content == nil) {
					return nil, fmt.Errorf("%w: an index write that is not the index's own", ErrEvsWriteInvalid)
				}
				if err := evsCheckIndexPlace(names, write, onIndexRef); err != nil {
					return nil, err
				}
				writes[write.Path] = write
				writePaths[write.Path] = true
				extraPaths = append(extraPaths, write.Path)
			}
			for _, directory := range evsParentDirectories(extraPaths) {
				if !writePaths[directory] && directories[directory] == nil && !slices.Contains(readPaths, directory) {
					extraPaths = append(extraPaths, directory)
				}
			}
			for start := 0; start < len(extraPaths); start += DefaultEvsFormatSettings().ReadMaxPathCount {
				batch := extraPaths[start:min(len(extraPaths), start+DefaultEvsFormatSettings().ReadMaxPathCount)]
				if err := readBatch(batch, true); err != nil {
					return nil, err
				}
			}
			if 0 < len(moved) {
				// the index's own files moved since the hook read them: planned again from a fresh read
				return nil, errEvsIndexMoved
			}
			ordered = append(ordered, extra...)
			plan.indexHooked = true
		} else {
			plan.IndexEpoch = 0
		}
	}
	if evsNeedsRoot(planned, directories) && directories[""] == nil {
		// a top-level creation or removal changes the root's table, read after the rest (DESIGN-DETAILS 9.2.8)
		if err := readBatch([]string{""}, true); err != nil {
			return nil, err
		}
	}
	for _, write := range ordered {
		plan.Paths = append(plan.Paths, planned[write.Path])
	}
	if err := self.planEpochs(ctx, plan); err != nil {
		return nil, err
	}
	directoryPaths, err := evsDirectoryChanges(ctx, plan, planned, directories)
	if err != nil {
		return nil, err
	}
	plan.Paths = append(plan.Paths, directoryPaths...)
	plan.writtenOver = evsPrefixWrittenOver(plan)
	if plan.firstPush {
		epoch, err := self.firstEpoch(ctx, plan.RefKind, nil, args.Generation)
		if err != nil {
			return nil, err
		}
		if err := plan.tokenizeIn(ctx, epoch); err != nil {
			return nil, err
		}
	}
	if _, err := self.client.writeIdentity(ctx, writerIdentity); err != nil {
		return nil, err
	}
	keep = true
	return plan, nil
}

// Where a write may go under the index's reservation (§11.14's paths row): only the index's reserved writer writes
// under .ur-index/ on a file-mode ref, and on ur/index it writes nothing else; format 1 writes neither.
func evsCheckIndexPlace(names [][]byte, write *EvsPathWrite, onIndexRef bool) error {
	underIndex := bytes.Equal(names[0], evsReservedIndexDirectory)
	switch {
	case !evsIsIndexWrite(write) && underIndex:
		return fmt.Errorf("%w: under .ur-index/", ErrEvsReservedPath)
	case evsIsIndexWrite(write) && !onIndexRef && !underIndex:
		return fmt.Errorf("%w: an index write outside .ur-index/", ErrEvsWriteInvalid)
	}
	return nil
}

// The repo at the newest verified config state; its creation binds both kind and inbox role.
func (self *EvsRepo) repoRow() (*protocol.AclRepo, error) {
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	repo := state.Repo(self.repoId)
	if repo == nil {
		return nil, fmt.Errorf("%w: a repo the state does not hold", ErrEvsNoConfig)
	}
	return repo, nil
}

// Reads the kind recorded at repo creation from the verified config.
func (self *EvsRepo) repoKind() (protocol.RepoKind, error) {
	repo, err := self.repoRow()
	return repo.GetKind(), err
}

// The repo's kind, for a caller that says what a repo is before it acts on it.
func (self *EvsRepo) Kind() (protocol.RepoKind, error) {
	return self.repoKind()
}

// Inbox files use deletable slots even though their shared file ref belongs to a general repo.
func evsRepoSlotKeyed(repo *protocol.AclRepo) bool {
	return EvsRepoKindRecordClass(repo.GetKind()) || AclRepoIsInbox(repo)
}

// A test's hook that sends a write over a version this device ignores as a diff on it, in place of the repair form's
// checkpoint, nil outside tests: what DESIGN-DETAILS 16.6's writer twin shows a reader's reconstruction passing through
// the ignored record with.
var evsPrefixRepairDiffHook func() bool

// The push ids a plan's repair form writes over (QD-833; DESIGN-DETAILS 16.2.7's metadata row), which the sender seals
// as EvsSealedMetadata.written_over: for each path the plan repairs, the ignored events between its effective version
// and evs's newest, every path's together in ref-version order, 16 B each. A push two paths' ignored events came from
// is one ref version and is named once. Nil where the plan repairs nothing, so every other push leaves the field
// empty.
func evsPrefixWrittenOver(plan *EvsWritePlan) [][]byte {
	events := []evsPrefixIgnoredPush{}
	for _, planned := range plan.Paths {
		if base := plan.prefixBases[planned.Path]; planned.Repair && base != nil {
			events = append(events, base.writtenOver...)
		}
	}
	slices.SortStableFunc(events, func(a evsPrefixIgnoredPush, b evsPrefixIgnoredPush) int {
		return cmp.Compare(a.commitVersion, b.commitVersion)
	})
	var pushIds [][]byte
	for i, event := range events {
		if 0 < i && events[i-1].commitVersion == event.commitVersion && events[i-1].pushId == event.pushId {
			continue
		}
		pushIds = append(pushIds, event.pushId.Bytes())
	}
	return pushIds
}

// The ref's kind, mode and owner: the head's once a push set them, else a file-mode ref named by refName, owned for
// ur/<this sidecar>/..., shared otherwise. A git-mode ref is ErrEvsGitRef but for a rekey's writes, rekeyOnly, which
// seal the REKEY shape; another sidecar's owned ref, a deposit or the erasure ref take no Write.
func (self *EvsWritePlan) setRef(head *protocol.EvsHeadSummary, refName []byte, sidecarId Id, rekeyOnly bool) error {
	self.RefKind = head.GetRefKind()
	self.RefMode = head.GetRefMode()
	if self.RefKind == protocol.EvsRefKind_EVS_REF_KIND_UNSPECIFIED {
		self.RefKind = protocol.EvsRefKind_EVS_REF_SHARED
		self.RefMode = protocol.EvsRefMode_EVS_REF_FILE
		if ownerId, ok := EvsOwnedRefOwner(refName); ok {
			self.RefKind = protocol.EvsRefKind_EVS_REF_OWNED
			self.OwnerSidecarId = &ownerId
		}
	} else if 0 < len(head.GetOwnerSidecarId()) {
		ownerId, err := IdFromBytes(head.GetOwnerSidecarId())
		if err != nil {
			return fmt.Errorf("%w: the head's owner", ErrEvsReplyInvalid)
		}
		self.OwnerSidecarId = &ownerId
	}
	if self.RefMode == protocol.EvsRefMode_EVS_REF_GIT {
		if !rekeyOnly {
			return ErrEvsGitRef
		}
		self.gitUpdate = &protocol.EvsGitUpdate{Shape: protocol.EvsGitShape_EVS_GIT_REKEY}
	}
	switch self.RefKind {
	case protocol.EvsRefKind_EVS_REF_SHARED:
	case protocol.EvsRefKind_EVS_REF_OWNED:
		if self.OwnerSidecarId == nil || *self.OwnerSidecarId != sidecarId {
			return fmt.Errorf("%w: another sidecar's owned ref", ErrEvsWriteInvalid)
		}
	default:
		return fmt.Errorf("%w: a %s ref takes its own pushes", ErrEvsWriteInvalid, self.RefKind)
	}
	return nil
}

// Whether the plan's writes change the root's table: a top-level path removed, or one whose row the push states, as
// evsDirectoryChanges asks of every directory; or a top-level directory the plan creates, which a written path below it
// needs.
func evsNeedsRoot(planned map[string]*EvsPlannedPath, directories map[string]*evsDirectoryRead) bool {
	for path, change := range planned {
		if !strings.Contains(path, "/") && (change.Remove || change.statesRow()) {
			return true
		}
	}
	for path, read := range directories {
		if path != "" && !strings.Contains(path, "/") && !read.directory && !read.file {
			return true
		}
	}
	return false
}

// Every directory below the root holding one of paths, each once, parents before children.
func evsParentDirectories(paths []string) []string {
	seen := map[string]bool{}
	directories := []string{}
	for _, path := range paths {
		components := strings.Split(path, "/")
		for depth := 1; depth < len(components); depth += 1 {
			directory := strings.Join(components[:depth], "/")
			if !seen[directory] {
				seen[directory] = true
				directories = append(directories, directory)
			}
		}
	}
	return directories
}

// One written path's plan: a removal of what stands, or a file version on its previous one.
func (self *EvsRepo) planPath(ctx context.Context, plan *EvsWritePlan, result *evsReadResult, readPath *evsReadPath, verified *EvsVerifiedPath, write *EvsPathWrite) (*EvsPlannedPath, error) {
	if verified.Base != nil {
		return nil, ErrEvsOverlayBase
	}
	planned := &EvsPlannedPath{Path: write.Path, TokenPath: readPath.current, Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE, names: readPath.names}
	stands := verified.Entry != nil
	// under the repo's prefix rules, where evs's newest event of the path is one this device ignores: the caller's
	// versions are compared with the effective version's number, and the write takes the repair form. Its
	// base_entry_version and prev_push_id stay evs's newest, or 5g refuses it and History's walk breaks (16.2.7)
	repairBase := plan.prefixBases[write.Path]
	planned.Repair = repairBase != nil
	if stands {
		planned.PrevPushId = verified.Statement.Push.GetPushId()
		planned.PrevCommitVersion = verified.CommitVersion
		planned.baseVersionless = verified.Entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
	}
	if write.IfVersion != nil {
		// the version the caller read against what this read shows: 0 for a path absent or removed (QD-721)
		newest := uint64(0)
		if stands {
			newest = evsVerifiedNewestVersion(verified)
		}
		if repairBase != nil {
			newest = repairBase.version
		}
		if newest != *write.IfVersion || !plan.holdsPush(write, newest, verified) {
			return nil, newEvsPlannedConflict([]string{write.Path}, []EvsTokenPath{readPath.current})
		}
	}
	if base := write.IfBaseVersion; base != nil {
		newest := uint64(0)
		switch {
		case stands:
			newest = evsVerifiedNewestVersion(verified)
		case verified.Removal != nil:
			newest = verified.Removal.GetPathVersion()
		}
		if repairBase != nil {
			newest = repairBase.version
		}
		if newest != *base || !plan.holdsPush(write, newest, verified) {
			return nil, ErrEvsPathMoved
		}
	}
	if write.IfVersion == nil && write.IfBaseVersion == nil && (stands || !write.Remove) && !plan.holdsFound(write, verified) {
		return nil, newEvsPlannedConflict([]string{write.Path}, []EvsTokenPath{readPath.current})
	}
	if write.Remove {
		if !stands {
			return nil, ErrEvsPathAbsent
		}
		if plan.repoKind == protocol.RepoKind_REPO_KIND_LISTENERS &&
			verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
			return nil, fmt.Errorf("%w: a listeners cleanup target must stand as a file", ErrEvsWriteInvalid)
		}
		planned.Remove = true
		planned.Kind = protocol.EvsEntryKind(verified.Entry.GetKind())
		planned.BaseEntryVersion = evsVerifiedNewestVersion(verified)
		return planned, nil
	}
	if stands && verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
		return nil, fmt.Errorf("%w: a file where a directory stands", ErrEvsPathKind)
	}
	if stands {
		planned.BaseEntryVersion = verified.Entry.GetVersion()
		planned.Version = planned.BaseEntryVersion + 1
	} else {
		if verified.Removal != nil {
			planned.removalVersion = verified.Removal.GetPathVersion()
		}
		planned.Version = max(plan.BaseVersion, planned.removalVersion) + 1
	}
	if write.Touch {
		// the git-lfs store's touch: the standing content cited, nothing read (evs_plan_versionless.go)
		if !stands {
			return nil, ErrEvsPathAbsent
		}
		if err := self.planTouch(ctx, plan, result, planned, write, verified); err != nil {
			return nil, err
		}
		return planned, nil
	}
	// read through one chunk of a blob at a time
	contentReader := NewBlobReader(write.Content)
	oid, err := EvsGitBlobOid(contentReader, write.Content.Size())
	contentReader.Close()
	if err != nil {
		return nil, err
	}
	planned.Fields = &protocol.EvsSealedFields{
		FileId: NewEvsSlotId().Bytes(), Mode: EvsGitModeFile, GitOid: oid[:], OidKind: protocol.EvsOidKind_EVS_OID_SHA1,
		Size: uint64(write.Content.Size()),
	}
	var previous *EvsChainState
	var previousContent *Blob
	var previousKeys *evsChainKeys
	var previousFields *protocol.EvsSealedFields
	if stands && planned.Repair && (evsPrefixRepairDiffHook == nil || !evsPrefixRepairDiffHook()) {
		// the repair form: one checkpoint of the caller's content, chunks above 8 MiB, never a diff, under a file id
		// of its own. The ignored version's chain is not read, kept or diffed against, so no reader's reconstruction
		// passes through a record this device ignores
		verified = &EvsVerifiedPath{TokenPath: verified.TokenPath}
	} else if stands {
		content, state, keys, fields, err := self.readBaseKeys(ctx, result, verified)
		if errors.Is(err, ErrEvsErased) && plan.RefMode != protocol.EvsRefMode_EVS_REF_GIT {
			// a version a committed ERASE emptied: nothing to diff against, so a checkpoint (evs_plan_erased.go)
			fields, err = self.erasedBaseFields(ctx, result, verified)
		}
		if evsContentLacking(err) && plan.RefMode != protocol.EvsRefMode_EVS_REF_GIT {
			// nor against one a re-seed brought back without its content
			fields, err = self.lackingBaseFields(ctx, result, verified, planned.Fields)
		}
		if err != nil {
			return nil, err
		}
		if content != nil {
			defer content.Close()
		}
		previous, previousContent, previousKeys, previousFields = state, content, keys, fields
		planned.Fields.FileId = fields.GetFileId()
		planned.Fields.Mode = fields.GetMode()
		if plan.RefMode == protocol.EvsRefMode_EVS_REF_GIT {
			// a rekey: the standing blob and mode again under the plan's generation (DESIGN-DETAILS 8.2.10)
			if write.Mode != 0 && write.Mode != fields.GetMode() {
				return nil, fmt.Errorf("%w: mode %o over %o", ErrEvsRekeyChanged, write.Mode, fields.GetMode())
			}
			if fields.GetMode() == EvsGitModeGitlink {
				// a gitlink has no content: its fields are sealed again with its empty chain
				if write.Content.Size() != 0 {
					return nil, fmt.Errorf("%w: content for a gitlink", ErrEvsRekeyChanged)
				}
				planned.Fields = proto.Clone(fields).(*protocol.EvsSealedFields)
				planned.Checkpoint = EvsCheckpointForced
				return planned, nil
			}
			if !bytes.Equal(oid[:], fields.GetGitOid()) {
				return nil, fmt.Errorf("%w: a new blob over the standing one", ErrEvsRekeyChanged)
			}
		}
	}
	if write.Mode != 0 {
		planned.Fields.Mode = write.Mode
	}
	if !evsFileModeValid(planned.Fields.GetMode()) {
		return nil, fmt.Errorf("%w: mode %o is no file's", ErrEvsWriteInvalid, planned.Fields.GetMode())
	}
	if write.Options != nil {
		// the setting the write asks for, decided on this read of the path (EVS2-M10-16)
		versioning, err := write.Options.writeVersioning(self, plan, write, verified)
		if err != nil {
			return nil, err
		}
		resolved := *write
		resolved.Versioning = versioning
		write = &resolved
	}
	if plan.repoKind == protocol.RepoKind_REPO_KIND_LISTENERS &&
		write.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		return nil, fmt.Errorf("%w: the listeners repo keeps only the newest file version", ErrEvsWriteInvalid)
	}
	if evsPlanIsFormat2(write, verified) {
		// a versionless version, or one over versionless content (EVS2-M10-15)
		if err := self.planFormat2Chain(ctx, plan, planned, write, verified, previous, previousContent, previousKeys, previousFields, oid); err != nil {
			return nil, err
		}
		return planned, nil
	}
	if err := self.planChain(ctx, plan, planned, write, verified, previous, previousContent, previousKeys, oid); err != nil {
		return nil, err
	}
	if planned.Repair {
		planned.Checkpoint = EvsCheckpointRepair
	}
	return planned, nil
}

// Whether a held write's version of its path, which verified shows, is the push's that the write names
// (EvsPathWrite.IfPushId), and the push's that the write's first plan found it by, which this notes at that plan
// (EvsPlanArgs.heldPushes). A version of 0 is no push's, a directory's newest is a delta's, which two pushes may number
// alike (§11.7), and one under the repo's prefix rules is the effective version's, whose push verified does not show.
func (self *EvsWritePlan) holdsPush(write *EvsPathWrite, version uint64, verified *EvsVerifiedPath) bool {
	switch {
	case version == 0 || self.prefixBases[write.Path] != nil || verified.Statement == nil:
		return true
	case verified.Entry != nil && verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE):
		return true
	}
	pushId := verified.Statement.Push.GetPushId()
	if write.IfPushId != nil && !bytes.Equal(write.IfPushId[:], pushId) {
		return false
	}
	if self.heldPushes == nil {
		return true
	}
	held, ok := self.heldPushes[write.Path]
	if !ok {
		self.heldPushes[write.Path] = pushId
	}
	return !ok || bytes.Equal(held, pushId)
}

// What a plan found at a path: the version that stands there, or the removal's; 0 for neither.
type evsFoundVersion struct {
	version uint64
	stands  bool
	// the version that a write held to what was found names (EvsPathWrite.IfVersion), 0 for a path absent or removed
	read uint64
}

// Whether no version came to a path since the write's first plan, of a write that names no version of it: this notes at
// that plan what it found (EvsPlanArgs.heldVersions). evs refuses a push over a version that came after its plan, and a
// plan made again would put the write's content over that version all the same, unseen by the caller and, on a
// versionless path, kept nowhere (§11.7's writers row). A path's versions only rise: where the version found is no more,
// an import or a site loss took it, and the write is held to what the store in use has. Absent at both is no version.
func (self *EvsWritePlan) holdsFound(write *EvsPathWrite, verified *EvsVerifiedPath) bool {
	if self.heldVersions == nil {
		return true
	}
	found := evsFoundVersion{stands: verified.Entry != nil}
	switch base := self.prefixBases[write.Path]; {
	case base != nil:
		found.version, found.read = base.version, base.version
	case found.stands:
		found.version = evsVerifiedNewestVersion(verified)
		found.read = found.version
	case verified.Removal != nil:
		found.version = verified.Removal.GetPathVersion()
	}
	held, ok := self.heldVersions[write.Path]
	if ok && held.stands && !found.stands && verified.WalkedRemoval != nil {
		// removed since, by a removal that evs keeps no marker of any more, which so names no version
		return false
	}
	if !ok || found.version < held.version {
		self.heldVersions[write.Path] = found
		delete(self.heldPushes, write.Path)
		held = found
	}
	if held.version < found.version {
		return !held.stands && !found.stands
	}
	return self.holdsPush(write, found.version, verified)
}

// The version that a write held to what this plan goes over at planned's path names (EvsPathWrite.IfVersion): evs's newest,
// or under the repo's prefix rules, where this device ignores that one, the effective version (planPath).
func (self *EvsWritePlan) readVersionOf(planned *EvsPlannedPath) uint64 {
	if base := self.prefixBases[planned.Path]; base != nil {
		return base.version
	}
	return planned.BaseEntryVersion
}

// The push a read's version names (EvsPathWrite.IfPushId), nil where the read showed none.
func evsNamedPush(pushId Id) *Id {
	if pushId == (Id{}) {
		return nil
	}
	return &pushId
}

// A standing path's newest version: a file's, or a directory's newest delta's.
func evsVerifiedNewestVersion(verified *EvsVerifiedPath) uint64 {
	version := verified.Entry.GetVersion()
	for _, delta := range verified.Deltas {
		if delta.Entry != nil {
			version = max(version, delta.Entry.GetVersion())
		}
	}
	return version
}

// A file version's chain: chunks, a checkpoint, or the previous chain and a diff. In a slot-keyed repo a diff goes
// only on a chain whose one slot key the plan opened, and nothing rides inline (see the file header).
func (self *EvsRepo) planChain(ctx context.Context, plan *EvsWritePlan, planned *EvsPlannedPath, write *EvsPathWrite, verified *EvsVerifiedPath, previous *EvsChainState, previousContent *Blob, previousKeys *evsChainKeys, oid EvsGitOid) error {
	content := write.Content
	size := uint64(content.Size())
	removeSince := false
	if previous != nil {
		var err error
		removeSince, err = evsRemoveGenerationSince(ctx, self.client.args.Gkm, self.repoId, previous.KeyGeneration, plan.Generation)
		if err != nil {
			return err
		}
	}
	forced := write.ForceCheckpoint
	if plan.slotKeyed && previous != nil && !previous.Chunked && (previous.Inline || previousKeys == nil || previousKeys.chain == nil) {
		// a chain under no one slot key of its own takes no diff here: it starts again in a slot
		forced = true
	}
	reason := EvsCheckpointBefore(&EvsCheckpointArgs{
		Previous: previous, Size: size, Force: forced, RemoveSince: removeSince, Generation: plan.Generation,
		DiffMaxByteCount: uint64(self.client.settings.DiffMaxByteCount),
	})
	planned.Checkpoint = reason
	if reason == EvsCheckpointChunked && EvsChunked(size) {
		var previousSource EvsGitDeltaSource
		var previousChain []*protocol.EvsLocator
		if previous != nil && previous.Chunked {
			previousSource, previousChain = previousContent, verified.Entry.GetChain()
		}
		chunks, err := EvsPlanChunks(content, previousSource, previousChain, write.ForceCheckpoint || removeSince)
		if err != nil {
			return err
		}
		for _, chunk := range chunks {
			if chunk.Kept != nil {
				planned.Chain = append(planned.Chain, &EvsPlannedLink{Kept: chunk.Kept})
				if plan.slotKeyed {
					slotId, ok := previousKeys.slotOf(chunk.Kept)
					if !ok {
						return fmt.Errorf("%w: a kept chunk under no slot key", ErrEvsWriteInvalid)
					}
					planned.keptSlotIds = append(planned.keptSlotIds, slotId)
				}
				continue
			}
			planned.Chain = append(planned.Chain, &EvsPlannedLink{Record: &EvsPlannedRecord{
				Kind: protocol.EvsRecordKind_EVS_RECORD_CHUNK, RecordId: NewEvsSlotId(), Oid: oid,
				Body: BlobSection(content, chunk.Offset, chunk.Length),
			}})
		}
		return nil
	}
	if reason == EvsCheckpointNone {
		// the delta in a blob of the plan's, held to the file's size, past which it outgrows its file
		// (ErrBlobTooLarge); the base and the file read through one chunk at a time
		base, target := NewBlobReader(previousContent), NewBlobReader(content)
		delta, err := writeBlob(self.client.args.Store, plan.budget, func(writer *BlobWriter) error {
			writer.SetLimit(int64(size))
			return EvsGitDeltaEncode(base, target, writer, DefaultEvsGitDeltaSettings())
		})
		base.Close()
		target.Close()
		switch {
		case errors.Is(err, ErrBlobTooLarge):
			reason = EvsCheckpointDeltaOutgrows
		case err != nil:
			return err
		default:
			reason = EvsCheckpointAfter(previous, uint64(delta.Size()), size)
		}
		if reason == EvsCheckpointNone && previous.Inline &&
			EvsInlineMaxByteCount < previous.InlineByteCount+int(EvsPadme(EvsRecordByteCount(uint64(delta.Size())))) {
			reason = EvsCheckpointInlineFull
		}
		if reason == EvsCheckpointNone {
			// the plan's until it is sealed
			plan.contents = append(plan.contents, delta)
			for _, locator := range verified.Entry.GetChain() {
				planned.Chain = append(planned.Chain, &EvsPlannedLink{Kept: locator})
			}
			if plan.slotKeyed {
				planned.chainKey = previousKeys.chain
				for range verified.Entry.GetChain() {
					planned.keptSlotIds = append(planned.keptSlotIds, previousKeys.chain.slotId)
				}
			}
			planned.Inline = previous.Inline
			planned.Chain = append(planned.Chain, &EvsPlannedLink{Record: &EvsPlannedRecord{
				Kind: protocol.EvsRecordKind_EVS_RECORD_DIFF, RecordId: NewEvsSlotId(), BaseRecordId: previous.LastRecordId,
				Oid: oid, Body: delta,
			}})
			return nil
		}
		if delta != nil {
			// a delta the rules drop: its chunks and its share of the plan's budget back before the checkpoint
			delta.Close()
		}
		planned.Checkpoint = reason
	}
	planned.Inline = !plan.slotKeyed && EvsPadme(EvsWrappedKeyByteCount+EvsRecordByteCount(size)) <= EvsInlineMaxByteCount
	planned.Chain = []*EvsPlannedLink{{Record: &EvsPlannedRecord{
		Kind: protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT, RecordId: NewEvsSlotId(), Oid: oid, Body: content,
	}}}
	return nil
}

// The keys a previous version's chain is under, in a slot-keyed repo: each record's slot by its locator; the chain's one
// slot key, opened, when every record is under it; and the one its kind-5 records are under, which is no versioned
// version's while the chain cites kind-1 ones beside them (evs_plan_versionless.go).
type evsChainKeys struct {
	slots       map[*protocol.EvsLocator]Id
	chain       *evsChainKey
	versionless *evsChainKey
}

// The one slot key the records it saw are under: header names it, none while it saw no record, and mixed says that two
// differ or that one record's key is its container's.
type evsOneSlotKey struct {
	header *EvsRecordHeader
	mixed  bool
}

// One record more.
func (self *evsOneSlotKey) see(header *EvsRecordHeader) {
	switch {
	case header.KeyRefKind != protocol.EvsKeyRefKind_EVS_KEY_REF_SLOT:
		self.mixed = true
	case self.header == nil:
		copied := *header
		self.header = &copied
	case self.header.SlotId != header.SlotId || self.header.KeyIndex != header.KeyIndex || self.header.Generation != header.Generation:
		self.mixed = true
	}
}

// The slot locator's record names, false for none.
func (self *evsChainKeys) slotOf(locator *protocol.EvsLocator) (Id, bool) {
	if self == nil {
		return Id{}, false
	}
	slotId, ok := self.slots[locator]
	return slotId, ok
}

// The previous version's content, reconstructed and checked against its sealed fields' oid and size, its fields,
// and what its chain holds: the facts the checkpoint rules read.
func (self *EvsRepo) readBase(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*Blob, *EvsChainState, *protocol.EvsSealedFields, error) {
	content, state, _, fields, err := self.readBaseKeys(ctx, result, verified)
	return content, state, fields, err
}

// readBase, with the keys the chain is under in a slot-keyed repo.
func (self *EvsRepo) readBaseKeys(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*Blob, *EvsChainState, *evsChainKeys, *protocol.EvsSealedFields, error) {
	state := &EvsChainState{RecordCount: len(verified.Entry.GetChain())}
	pushGeneration := verified.Statement.Push.GetGeneration()
	keys := &evsChainKeys{slots: map[*protocol.EvsLocator]Id{}}
	allRecords, versionlessRecords := &evsOneSlotKey{}, &evsOneSlotKey{}
	onRecord := func(header *EvsRecordHeader, locator *protocol.EvsLocator) {
		if header.KeyRefKind == protocol.EvsKeyRefKind_EVS_KEY_REF_SLOT {
			keys.slots[locator] = header.SlotId
		}
		allRecords.see(header)
		if protocol.EvsLocatorKind(locator.GetKind()) == protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT {
			versionlessRecords.see(header)
		}
		if state.KeyGeneration == 0 || header.Generation < state.KeyGeneration {
			state.KeyGeneration = header.Generation
		}
		switch header.Kind {
		case protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT:
			state.DiffCount, state.DiffByteCount = 0, 0
		case protocol.EvsRecordKind_EVS_RECORD_DIFF:
			state.DiffCount += 1
			state.DiffByteCount += header.BodyLength
		case protocol.EvsRecordKind_EVS_RECORD_CHUNK:
			state.Chunked = true
		}
		if protocol.EvsLocatorKind(locator.GetKind()) == protocol.EvsLocatorKind_EVS_LOCATOR_INLINE {
			state.Inline = true
			state.InlineGeneration = pushGeneration
			state.InlineByteCount += len(locator.GetInline())
		}
		state.LastRecordId = header.RecordId
	}
	content, fields, _, err := self.reconstructContent(withMailVaultReader(ctx, mailVaultReaderRewrite), result, verified, onRecord)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	state.Size = uint64(content.Size())
	for _, one := range []struct {
		records *evsOneSlotKey
		key     **evsChainKey
	}{{records: allRecords, key: &keys.chain}, {records: versionlessRecords, key: &keys.versionless}} {
		header := one.records.header
		if header == nil || one.records.mixed {
			continue
		}
		objectKey, err := self.slotKey(ctx, result, header)
		if err != nil {
			content.Close()
			return nil, nil, nil, nil, err
		}
		*one.key = &evsChainKey{slotId: header.SlotId, keyIndex: header.KeyIndex, generation: header.Generation, objectKey: objectKey}
	}
	return content, state, keys, fields, nil
}

// A path's token path in epoch, from its raw names and K_path of that epoch: the root's is empty in every epoch.
func (self *EvsWritePlan) tokenPathIn(ctx context.Context, names [][]byte, epoch uint64) (EvsTokenPath, error) {
	if len(names) == 0 {
		return EvsTokenPath{}, nil
	}
	if epoch == self.PathEpoch && self.pathKey != nil {
		return EvsPathTokens(self.pathKey, names)
	}
	pathKey, err := self.keys.path(ctx, epoch)
	if err != nil {
		return nil, err
	}
	return EvsPathTokens(pathKey, names)
}

// The listed sources at or above a path's floor, newest first: the epochs a change, a source path or a removed token
// names it in beside the current one (DESIGN-DETAILS 9.2.5). None for a path with no floor, which is a new name, and
// none for the root, which has no token and moves last.
func (self *EvsWritePlan) sourcesOf(path string) []uint64 {
	floor := self.floors[path]
	if path == "" || floor == 0 {
		return nil
	}
	sources := []uint64{}
	for _, source := range self.Sources {
		if floor <= source {
			sources = append(sources, source)
		}
	}
	return sources
}

// The change's source paths: its token path in each source sourcesOf names, as EvsSourcePath bytes.
func (self *EvsWritePlan) sourcePathsOf(ctx context.Context, planned *EvsPlannedPath) ([][]byte, error) {
	sourcePaths := [][]byte{}
	for _, source := range self.sourcesOf(planned.Path) {
		tokenPath, err := self.tokenPathIn(ctx, planned.names, source)
		if err != nil {
			return nil, err
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsSourcePath{Epoch: source, TokenPath: tokenPath.Components()})
		if err != nil {
			return nil, err
		}
		sourcePaths = append(sourcePaths, encoded)
	}
	return sourcePaths, nil
}

// Lowers to epoch the floor of every path the plan's push names: in a change, a source path or a delta's row. What a
// refusal of that push shows, since evs answered a request naming each there (DESIGN-DETAILS 9.2.3's E3).
func (self *EvsWritePlan) lowerFloors(epoch uint64) {
	for _, planned := range self.Paths {
		if planned.Path != "" {
			self.floors[planned.Path] = evsLowerFloor(self.floors[planned.Path], epoch)
		}
		for _, child := range planned.children {
			self.floors[child.path] = evsLowerFloor(self.floors[child.path], epoch)
		}
	}
}

// A retoken whose head's generation is past the plan's: the gate refuses the generation, so the write is sealed again
// as after 412 GATE_CLOSED rather than re-tokenized.
var errEvsRetokenSealsAgain = errors.New("evs: the head's generation is past the sealed one")

// Makes the plan again on head, a verified head whose current epoch is above the plan's, for a push refused 412
// PATH_EPOCH (DESIGN-DETAILS 9.2.5's retoken). Made again: every token path in the new epoch; source paths and
// removed tokens by the floors, which the refusal lowered first (lowerFloors); the rows a delta adds, sealed in the
// new epoch; a creation's version max(b, m) + 1 on the new base; the base itself. Kept: what is sealed, records,
// fields and chains, and each change's base_entry_version, so no path is read again: 5g holds each base, and a path
// that moved since the plan answers 409 as on any push. A head whose generation is past the plan's answers
// errEvsRetokenSealsAgain, since the gate would refuse it.
func (self *EvsWritePlan) Retoken(ctx context.Context, head *EvsVerifiedHead) error {
	current := evsCurrentEpoch(head.Head.GetPathEpoch())
	if current <= self.PathEpoch {
		return fmt.Errorf("%w: a retoken on a head of epoch %d, the plan's %d", ErrEvsWriteInvalid, current, self.PathEpoch)
	}
	if self.Generation < current || self.Generation < head.Head.GetGeneration() {
		return errEvsRetokenSealsAgain
	}
	self.BaseVersion, self.BaseChain, self.Head = head.Version, head.Chain, head.Head
	self.Sources = evsSourceEpochs(head.Head.GetPathEpoch())
	if err := self.tokenizeIn(ctx, current); err != nil {
		return err
	}
	for _, planned := range self.Paths {
		if planned.creates() {
			planned.Version = max(self.BaseVersion, planned.removalVersion) + 1
		}
	}
	return nil
}

// Makes every path's token path and source paths, and every directory's rows, again in epoch, the plan's keys moved
// there: a retoken's work on its new head, and a first push's, made in the epoch an absent head reads as, on the epoch
// its ref starts in (DESIGN-DETAILS 9.2.3). What is sealed stays.
func (self *EvsWritePlan) tokenizeIn(ctx context.Context, epoch uint64) error {
	pathKey, err := self.keys.path(ctx, epoch)
	if err != nil {
		return err
	}
	self.PathEpoch, self.pathKey = epoch, pathKey
	for _, planned := range self.Paths {
		if planned.TokenPath, err = self.tokenPathIn(ctx, planned.names, epoch); err != nil {
			return err
		}
		if planned.SourcePaths, err = self.sourcePathsOf(ctx, planned); err != nil {
			return err
		}
	}
	for _, planned := range self.Paths {
		if planned.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY && !planned.Remove {
			if err := self.directoryRows(ctx, planned); err != nil {
				return err
			}
		}
	}
	return nil
}

// The plan's path-epoch rules over its written paths (DESIGN-DETAILS 9.2.5): while the head lists sources, a removal
// lowers its path's floor to its row's epoch (E2), which its parent's delta then names the child's token in; and each
// written path's source paths by its floor. A directory change takes its own in evsDirectoryChanges. No due holds a
// creation, every due being batched (QD-1046).
func (self *EvsRepo) planEpochs(ctx context.Context, plan *EvsWritePlan) error {
	if 0 < len(plan.Sources) {
		for _, planned := range plan.Paths {
			if !planned.Remove {
				continue
			}
			row, _, err := self.lookup(ctx, plan.RefId, planned.Path)
			if err != nil {
				return err
			}
			if row != nil {
				plan.floors[planned.Path] = evsLowerFloor(plan.floors[planned.Path], row.epoch)
			}
		}
	}
	for _, planned := range plan.Paths {
		sourcePaths, err := plan.sourcePathsOf(ctx, planned)
		if err != nil {
			return err
		}
		planned.SourcePaths = sourcePaths
	}
	return nil
}

// A git update whose net change does not match what evs's entries say the tree the path state stands at is: a path
// the old tree holds that evs does not, or the reverse. The update is refused before any evs write; a replaying reader
// holds every version to its tree (DESIGN-DETAILS 8.2.7's G4), so this is a fault, never a race.
var ErrEvsGitStateDiffers = errors.New("evs: a git update's tree and the ref's entries differ")

// A re-creating git update its ref's tainted token paths refuse before any evs write (DESIGN-DETAILS 8.5): a taint of
// another path epoch than the push's, on which every replaying reader fails closed; one that neither the new tree,
// the net change nor evs's tables name; or one recorded as left standing (EvsTaintedPath.Removed false, a record
// stored before that field included) that evs holds no version of and the new tree lacks, which neither a write nor a
// removal can clear, since evs answers a removal of a path that does not stand 409 PATH_CONFLICT and every reader
// holding that record asks for one. A taint whose last stopped change was a removal refuses nothing: where the new
// tree lacks it, the push states nothing there (QD-826). The text names no path (I-13).
var ErrEvsGitTaintedPath = errors.New("evs: a tainted token path the re-creating push cannot write or remove")

// A token path a stopped version changed, which no reader vouches for (DESIGN-DETAILS 8.5): the path epoch its token
// path is in, its key form (EvsTokenPath.KeyString), the root's empty, and whether the last change a stopped version
// made there removed it. Replay keeps a ref's in EvsGitRef.Tainted until a version applies; the push that re-creates
// the ref after its DELETE writes or removes each, save one last removed that its new tree lacks: evs holds that
// removal and takes no other, so the push states nothing there (QD-826). Local state, never on the wire: a record
// stored before Removed reads it false, as a path the stopped versions left standing.
type EvsTaintedPath struct {
	Epoch   uint64 `json:"epoch"`
	Key     string `json:"key"`
	Removed bool   `json:"removed,omitempty"`
}

// A git update past §11.19's directory bounds on its new tree, or past a push's entry writes: refused before any evs
// write, naming the path (DESIGN-DETAILS 8.2.4's limits row, `ng <ref> DIRECTORY_FULL <path>`).
var ErrEvsDirectoryFull = errors.New("evs: DIRECTORY_FULL")

// The most entries one push writes: 1,024 parts of the format's entry writes a part (§11.8's parts row).
func evsPushMaxEntryWriteCount(format *EvsFormatSettings) int {
	return EvsMaxPartCount * format.PartMaxEntryWriteCount
}

// A git plan's read found the ref's head past the version the update is built on (DESIGN-DETAILS 8.2.5's 409 row):
// the caller judges the versions between, a PATH_EPOCH or a rekey alone leaving the tip where it was, before it
// builds again.
type EvsGitHeadMovedError struct {
	// The head the read verified.
	Head *EvsVerifiedHead
	// The version the update was built on.
	BaseVersion uint64
}

// The head's version and the base's.
func (self *EvsGitHeadMovedError) Error() string {
	return fmt.Sprintf("evs: the ref's head is at %d, past the update's base %d", self.Head.Version, self.BaseVersion)
}

// One path of a git ref update's net change (DESIGN-DETAILS 8.2.4), what PlanGitUpdate plans: a file written or
// removed, a directory created, given a delta or removed, and a path that changes kind created as its new kind. The
// local tier makes these from its trees with the tree reader (evs_local_publish.go). A path's kind, mode and oids are
// the trees', which evs cannot see: the plan holds evs's entries to them and refuses a mismatch.
type EvsGitPathChange struct {
	// Raw names joined by /, never normalized; "" is the root.
	Path string
	// What the tree the path state stands at held there, and what the new tree holds: a file, a directory, or
	// UNSPECIFIED for nothing. A removal holds nothing; a path whose two kinds differ is a creation of the new one
	// over the old (8.2.2's kinds row). The root is read from evs, whose root stands once any push created it.
	Stood protocol.EvsEntryKind
	Kind  protocol.EvsEntryKind
	// A file's canon mode and blob oid in the new tree; for one that stood, its mode there, and its blob, which a rename
	// pairs by.
	Mode      uint32
	Oid       EvsGitOid
	StoodMode uint32
	StoodOid  EvsGitOid
	// A directory in the new tree: every child it has, which its creation lists, and the children its delta adds,
	// new or of another kind, and the names it removes.
	Children []*EvsGitChild
	Added    []*EvsGitChild
	Removed  [][]byte
	// A ref whose standing entry of this path a file write may cite (8.2.4's reuse row), nil for none: an overlay's
	// base ref, whose entry holding StoodOid the write's diff applies to where the overlay holds no version of the
	// path; or, with ReuseWhole, a source ref whose entry holds Oid, its chain cited whole. The plan reads the entry
	// and plans a checkpoint where it holds another blob.
	ReuseRefId *Id
	ReuseWhole bool
	// A tainted token path's change (DESIGN-DETAILS 8.5), which PlanGitUpdate marks and adds: planned on what evs
	// holds at the path, not on what the tree the path state stands at says, citing nothing (see PlanGitUpdate's
	// tainted row).
	Tainted bool
}

// A directory's child in a tree: its raw name and its kind.
type EvsGitChild struct {
	Name []byte
	Kind protocol.EvsEntryKind
}

// Whether the change removes its path.
func (self *EvsGitPathChange) removes() bool {
	return self.Kind == protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED
}

// Where a git plan reads a write's bytes: an object store that checks each blob against its oid as it streams it, the
// mount's bare repository (EvsLocalObjects).
type EvsGitBlobSource interface {
	CopyBlob(ctx context.Context, oid EvsGitOid, out io.Writer) (int64, error)
}

// What PlanGitUpdate plans against.
type EvsGitPlanArgs struct {
	// The ref's name bytes, and its id.
	RefName []byte
	RefId   Id
	// The update the push seals as its sealed metadata's git (8.2.3), and the net change its changes state, every
	// path once. A tag ref's and a DELETE's are empty.
	Update  *protocol.EvsGitUpdate
	Changes []*EvsGitPathChange
	// The version the update is built on, whose tip is the update's old one: a head past it is EvsGitHeadMovedError.
	BaseVersion uint64
	// C there: a head at BaseVersion on another chain, another push's since an import or a site loss took the base, is
	// EvsGitHeadMovedError too. Nil holds the head to the version alone.
	BaseChain *[32]byte
	// An overlay's base: a creating push's, which it names in payload section 16 and whose ref's current epoch it
	// starts in; for a ref with a head, nil or the head's own. Nil for a ref with none.
	Base *protocol.EvsOverlay
	// Each write's new bytes, by its oid.
	Blobs EvsGitBlobSource
	// The generation this push seals to, from GkmClient.EnsureWritable.
	Generation uint64
	// Reads the cluster's head, not evs's cache.
	Fresh bool
	// The ref's tainted token paths (EvsGitRef.Tainted), which the caller read under the apply lock with the update's
	// old tip and base version, on an update that re-creates the ref after its DELETE, each with whether its last
	// stopped change removed it, as the reader that checks the push holds it; and the new tree they are named in. Nil
	// for none (DESIGN-DETAILS 8.5; see the tainted row).
	Tainted  []EvsTaintedPath
	NextTree EvsGitTreeEntries
	// The writing run's tainted bit and the agent the push is made for, which its sealed provenance carries as a
	// file-mode push's does (EvsPlanArgs.Tainted, AgentId): false and nil for an update bound to no run, a person's
	// own git push among them. Another fact than Tainted above, which names token paths a stopped version left.
	RunTainted bool
	AgentId    *Id
}

// A git update's new tree as its plan names a tainted token path in it (DESIGN-DETAILS 8.5): the entries of the
// directory at a path as git reads them, sorted by name, and false for a path that is no directory of the tree; ""
// is the root.
type EvsGitTreeEntries interface {
	EntriesAt(ctx context.Context, path string) ([]EvsGitRawEntry, bool, error)
}

// Plans a git ref update on its ref (DESIGN-DETAILS 8.2.4's planner, beside PlanWrite and sharing its chain rules):
//
//	reads      each changed path's standing entry read from evs, 64 a request, under section 9's floors, every batch
//	           on the one head the first read verified, which must be the update's base; a ref with no head reads
//	           nothing, so every change is a creation at version b + 1
//	content    a write's new bytes from Blobs by its oid, hashed as they are read; its previous version's, which a
//	           diff applies to, reconstructed from evs and checked against its own oid
//	chain      the planner's rules unchanged: a diff on the path's previous version, else a checkpoint by rules (1)
//	           to (4); past 8 MiB in chunks; an inline chain to 16 KiB
//	kinds      a path that changes kind is a creation of the new kind over the standing entry, base_entry_version 0,
//	           and a removed directory takes no delta of its own, its paths removed by their own changes
//	rename     a removed file and a created file with one blob oid, in one push: the created path takes the removed
//	           one's file_id and, where the checkpoint rules let a diff stand, its chain whole, so nothing is
//	           uploaded; several candidates pair in path order
//	gitlink    mode 160000: its sealed fields and an empty chain
//	versions   versioning 0 on every entry: git mode is never versionless
//	limits     32 components a path, 4,096 children and 448 KiB of names a directory of the new tree, 1,048,576
//	           entry writes a push, all before any evs write (ErrEvsDirectoryFull)
//	epochs     while sources stand each change names its source paths by its floor, as PlanWrite's do; a ref's
//	           first push moves whole to the epoch it starts in (firstEpoch: an overlay's is its base ref's current
//	           one, read fresh); no due holds a creation (QD-1046)
//
//	overlay    a path the overlay holds no version of (evs answers its base, or the overlay has no head yet) is
//	           inherited: a removal of it is no change, its parent's table dropping it; a directory whose children
//	           change is created whole, every child of the new tree listed (QD-605); a file written is a creation on
//	           the overlay, its diff on the base's entry where that entry holds the blob that stood
//	reuse      a cited entry (EvsGitPathChange.ReuseRefId) is read on its ref after the ref's own reads: a base's
//	           entry holding the blob that stood takes the write's diff, a source's holding the new blob is cited
//	           whole where the checkpoint rules let it stand, each with a reuse item {ref, entry version, its token
//	           path there}; one holding another blob, or none, plans a checkpoint, and so does one that evs served from
//	           an older epoch's copy: the item names the entry in its ref's current epoch alone, where evs finds none
//	           until it has copied the path over, and refuses the push 409 SEGMENT_GONE
//
//	tainted    a re-creating update's tainted token paths (8.5; 8.2.4's chain row, amendment 16-D), with the head read
//	           first: each must be in the push's epoch, else ErrEvsGitTaintedPath, as every reader fails closed on
//	           it; each is named in the push's epoch by the net change, by the new tree, else by evs's tables, and
//	           written where the new tree holds it and removed where it does not, beside the net change, on what evs
//	           holds there (planGitTainted): a file one checkpoint of the tree's blob from Blobs, chunks past 8 MiB,
//	           under a new file_id, with no diff against the entry that stands there, no rename pairing it and no
//	           reuse item citing a chain for it; a directory given the table the new tree gives it. A taint whose last
//	           stopped change was a removal (EvsTaintedPath.Removed) is written where the new tree holds it and
//	           otherwise left alone, the push stating nothing there: evs holds that removal and takes no other
//	           (§11.8's 5g), and it stands for the net change's own removal of a path the last tree applied held,
//	           which leaves the push (QD-826). A removal of any other tainted path evs holds no version of, and a
//	           taint no tree or table names, refuse before any evs write
//	stale      where a ref's pin fell before the content of a previous version was read, the update is planned again,
//	           fresh, as PlanWrite's is: an EvsGitHeadMovedError where the update's own base went with the history lost
func (self *EvsRepo) PlanGitUpdate(ctx context.Context, args *EvsGitPlanArgs) (*EvsWritePlan, error) {
	for staleCount := 0; ; staleCount += 1 {
		plan, err := self.planGitUpdateOnce(ctx, args)
		if !errors.Is(err, errEvsRoundStale) || self.client.settings.ReadStaleRetryCount <= staleCount {
			return plan, err
		}
		again := *args
		again.Fresh = true
		args = &again
	}
}

// PlanGitUpdate's one plan.
func (self *EvsRepo) planGitUpdateOnce(ctx context.Context, args *EvsGitPlanArgs) (*EvsWritePlan, error) {
	for _, reserved := range evsReservedRefNames {
		if bytes.Equal(args.RefName, reserved) {
			return nil, fmt.Errorf("%w: a format-2 or v1 ref", ErrEvsReservedPath)
		}
	}
	if args.Update == nil || args.Blobs == nil {
		return nil, fmt.Errorf("%w: a git plan with no update or no blobs", ErrEvsWriteInvalid)
	}
	if err := evsGitCheckLimits(args.Changes); err != nil {
		return nil, err
	}
	writerIdentity, err := self.client.writeIdentity(ctx, nil)
	if err != nil {
		return nil, err
	}
	writerIdentity = writerIdentity.clone()
	repo, err := self.repoRow()
	if err != nil {
		return nil, err
	}
	if repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS {
		return nil, fmt.Errorf("%w: the listeners repo has only a file-mode ref", ErrEvsWriteInvalid)
	}
	// the write guards, before anything is read: a git update writes no message, so nothing under an agents' inbox/
	guardCheck := &EvsWriteGuardCheck{RepoId: self.repoId, Repo: repo, RefName: args.RefName, Git: true}
	for _, change := range args.Changes {
		guardCheck.Writes = append(guardCheck.Writes, &EvsWriteGuardWrite{Path: change.Path, Remove: change.removes()})
	}
	if err := self.client.checkWriteGuards(ctx, guardCheck); err != nil {
		return nil, err
	}
	if evsRepoSlotKeyed(repo) {
		return nil, fmt.Errorf("%w: a git-mode ref in a slot-keyed repo", ErrEvsWriteNotBuilt)
	}
	// the net change, and with taints beside it once the head is read (planGitTaints); each path once
	gitChanges := args.Changes
	changes := map[string]*EvsGitPathChange{}
	renames := map[string]string{}
	pendings := []*evsGitPendingReuse{}
	plan := (*EvsWritePlan)(nil)
	planned := map[string]*EvsPlannedPath{}
	// the writes' bytes and diffs a plan that fails held, which no caller takes
	keep := false
	defer func() {
		if !keep && plan != nil {
			plan.closeContents()
		}
	}()
	// the update's one blob budget: its writes' bytes, the reads of their previous versions and its diffs share it, as a
	// write's do (owner decision 815)
	budget := self.client.newBlobBudget()
	readBatch := func(batch []string, fresh bool) error {
		result, err := self.readWithin(ctx, args.RefId, batch, 0, fresh, budget)
		if err != nil {
			return err
		}
		defer result.objects.close()
		if _, err := self.client.writeIdentity(ctx, writerIdentity); err != nil {
			return err
		}
		head := result.head.Head
		if plan == nil {
			if result.head.Version != args.BaseVersion ||
				0 < args.BaseVersion && args.BaseChain != nil && result.head.Chain != *args.BaseChain {
				return &EvsGitHeadMovedError{Head: result.head, BaseVersion: args.BaseVersion}
			}
			plan = &EvsWritePlan{
				writerIdentity: writerIdentity,
				RepoId:         self.repoId, RefId: args.RefId, BaseVersion: result.head.Version, BaseChain: result.head.Chain,
				Head: head, PathEpoch: evsCurrentEpoch(head.GetPathEpoch()), Sources: evsSourceEpochs(head.GetPathEpoch()),
				Generation: args.Generation, keys: result.keys, floors: map[string]uint64{}, gitUpdate: args.Update,
				blobs: args.Blobs, Tainted: args.RunTainted, AgentId: args.AgentId, budget: budget,
			}
			if err := plan.setGitRef(head, args.RefName, writerIdentity.SidecarId); err != nil {
				return err
			}
			plan.firstPush = result.head.Version == 0
			plan.overlayBase = args.Base
			if !plan.firstPush {
				if args.Base != nil && (head.GetBase() == nil || !proto.Equal(args.Base, head.GetBase())) {
					return fmt.Errorf("%w: an overlay base that is not the head's", ErrEvsGitStateDiffers)
				}
				plan.overlayBase = head.GetBase()
			}
			if plan.effectiveBaseVersion, err = self.overlayEffectiveBase(ctx, plan.BaseVersion, plan.overlayBase); err != nil {
				return err
			}
			if plan.pathKey, err = result.keys.path(ctx, plan.PathEpoch); err != nil {
				return err
			}
			if plan.nameKey, err = result.keys.manifest(ctx, plan.Generation); err != nil {
				return err
			}
		} else if result.head.Version != plan.BaseVersion {
			return &EvsGitHeadMovedError{Head: result.head, BaseVersion: plan.BaseVersion}
		} else if !evsSamePathEpoch(head.GetPathEpoch(), plan.Head.GetPathEpoch()) {
			return errEvsPlanEpochMoved
		}
		verifieds := map[string]*EvsVerifiedPath{}
		for i, readPath := range result.paths {
			if readPath.path != "" {
				plan.floors[readPath.path] = evsLowerFloor(plan.floors[readPath.path], readPath.floor)
			}
			verifieds[readPath.path] = result.replies[i]
		}
		for i, readPath := range result.paths {
			change := changes[readPath.path]
			var path *EvsPlannedPath
			var err error
			if change.Tainted {
				path, err = self.planGitTainted(ctx, plan, result, i, change)
			} else {
				var from *evsGitRenameSource
				if source, ok := renames[readPath.path]; ok {
					from = &evsGitRenameSource{path: source, verified: verifieds[source]}
				}
				path, err = self.planGitPath(ctx, plan, result, readPath, result.replies[i], change, from, &pendings)
			}
			if err != nil {
				return err
			}
			if path != nil {
				planned[readPath.path] = path
			}
		}
		return nil
	}
	if 0 < len(args.Tainted) {
		// the head first: its current epoch is the push's, which every taint must be in, and its keys name them
		if err := readBatch(nil, args.Fresh); err != nil {
			return nil, err
		}
		if gitChanges, err = self.planGitTaints(ctx, plan, args); err != nil {
			return nil, err
		}
		if err := evsGitCheckLimits(gitChanges); err != nil {
			return nil, err
		}
	}
	for _, change := range gitChanges {
		if changes[change.Path] != nil {
			return nil, fmt.Errorf("%w: a path changed twice", ErrEvsWriteInvalid)
		}
		changes[change.Path] = change
	}
	renames = evsGitRenames(gitChanges)
	batches := evsGitReadBatches(gitChanges, renames)
	if len(batches) == 0 && plan == nil {
		// an update that changes no path, a tag's, a DELETE's or a branch's at a tree it holds: the head alone
		batches = [][]string{nil}
	}
	for _, batch := range batches {
		// the caller's fresh goes to the first read; every later one reads the cluster's head
		if err := readBatch(batch, args.Fresh || plan != nil); err != nil {
			return nil, err
		}
	}
	if err := self.planGitReuses(ctx, plan, pendings); err != nil {
		return nil, err
	}
	for _, change := range gitChanges {
		if path := planned[change.Path]; path != nil {
			plan.Paths = append(plan.Paths, path)
		}
	}
	if err := self.planEpochs(ctx, plan); err != nil {
		return nil, err
	}
	for _, path := range plan.Paths {
		if path.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY && !path.Remove {
			if err := plan.directoryRows(ctx, path); err != nil {
				return nil, err
			}
		}
	}
	if plan.firstPush {
		epoch, err := self.firstEpoch(ctx, plan.RefKind, plan.overlayBase, args.Generation)
		if err != nil {
			return nil, err
		}
		if err := plan.tokenizeIn(ctx, epoch); err != nil {
			return nil, err
		}
	}
	if _, err := self.client.writeIdentity(ctx, writerIdentity); err != nil {
		return nil, err
	}
	keep = true
	return plan, nil
}

// The ref's kind, mode and owner for a git update: the head's once a push set them, which must be git mode, else a
// git-mode ref named by refName, owned for ur/<this sidecar>/..., shared otherwise. Another sidecar's owned ref, a
// deposit and the erasure ref take no git update.
func (self *EvsWritePlan) setGitRef(head *protocol.EvsHeadSummary, refName []byte, sidecarId Id) error {
	self.RefKind = head.GetRefKind()
	self.RefMode = head.GetRefMode()
	if self.RefKind == protocol.EvsRefKind_EVS_REF_KIND_UNSPECIFIED {
		self.RefKind = protocol.EvsRefKind_EVS_REF_SHARED
		self.RefMode = protocol.EvsRefMode_EVS_REF_GIT
		if ownerId, ok := EvsOwnedRefOwner(refName); ok {
			self.RefKind = protocol.EvsRefKind_EVS_REF_OWNED
			self.OwnerSidecarId = &ownerId
		}
	} else if 0 < len(head.GetOwnerSidecarId()) {
		ownerId, err := IdFromBytes(head.GetOwnerSidecarId())
		if err != nil {
			return fmt.Errorf("%w: the head's owner", ErrEvsReplyInvalid)
		}
		self.OwnerSidecarId = &ownerId
	}
	if self.RefMode != protocol.EvsRefMode_EVS_REF_GIT {
		return fmt.Errorf("%w: a git update of a file-mode ref", ErrEvsWriteInvalid)
	}
	switch self.RefKind {
	case protocol.EvsRefKind_EVS_REF_SHARED:
	case protocol.EvsRefKind_EVS_REF_OWNED:
		if self.OwnerSidecarId == nil || *self.OwnerSidecarId != sidecarId {
			return fmt.Errorf("%w: another sidecar's owned ref", ErrEvsWriteInvalid)
		}
	default:
		return fmt.Errorf("%w: a %s ref takes no git update", ErrEvsWriteInvalid, self.RefKind)
	}
	return nil
}

// Closes the blobs the plan holds, a git plan's writes' bytes and every plan's diffs, once it is sealed and sent: what
// the caller of PlanWrite or PlanGitUpdate does with the plan.
func (self *EvsWritePlan) closeContents() {
	for _, content := range self.contents {
		content.Close()
	}
	self.contents = nil
}

// The removed file a created file takes its file_id and chain from, as its batch read it.
type evsGitRenameSource struct {
	path     string
	verified *EvsVerifiedPath
}

// Each created file whose blob a removed file of the update held, mapped to that removed file: candidates of one oid
// pair in path order (DESIGN-DETAILS 8.2.4's rename row). A gitlink has no content and takes no rename, and a tainted
// path is on neither side: its entry holds what a refused version wrote, whatever the tree says stood (8.2.4's chain
// row).
func evsGitRenames(changes []*EvsGitPathChange) map[string]string {
	oidRemoved := map[EvsGitOid][]string{}
	for _, change := range changes {
		if change.removes() && change.Stood == protocol.EvsEntryKind_EVS_ENTRY_FILE && change.Path != "" && !change.Tainted {
			oidRemoved[change.StoodOid] = append(oidRemoved[change.StoodOid], change.Path)
		}
	}
	renames := map[string]string{}
	if len(oidRemoved) == 0 {
		return renames
	}
	created := []*EvsGitPathChange{}
	for _, change := range changes {
		if change.Kind == protocol.EvsEntryKind_EVS_ENTRY_FILE && change.Stood == protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED &&
			change.Mode != EvsGitModeGitlink && !change.Tainted {
			created = append(created, change)
		}
	}
	slices.SortFunc(created, func(a *EvsGitPathChange, b *EvsGitPathChange) int { return strings.Compare(a.Path, b.Path) })
	for removed := range oidRemoved {
		slices.Sort(oidRemoved[removed])
	}
	for _, change := range created {
		candidates := oidRemoved[change.Oid]
		if len(candidates) == 0 {
			continue
		}
		renames[change.Path] = candidates[0]
		oidRemoved[change.Oid] = candidates[1:]
	}
	return renames
}

// The changes' paths in read batches of at most 64, a rename's removed path in the batch of the path created from it,
// so one read serves both.
func evsGitReadBatches(changes []*EvsGitPathChange, renames map[string]string) [][]string {
	sourceTargets := map[string]string{}
	for target, source := range renames {
		sourceTargets[source] = target
	}
	batches := [][]string{}
	batch := []string{}
	add := func(paths ...string) {
		if DefaultEvsFormatSettings().ReadMaxPathCount < len(batch)+len(paths) {
			batches = append(batches, batch)
			batch = []string{}
		}
		batch = append(batch, paths...)
	}
	for _, change := range changes {
		switch {
		case renames[change.Path] != "":
			add(renames[change.Path], change.Path)
		case sourceTargets[change.Path] != "":
			// read with its target
		default:
			add(change.Path)
		}
	}
	if 0 < len(batch) {
		batches = append(batches, batch)
	}
	return batches
}

// §11.19's bounds on the new tree, checked on every directory the update changes, and the push's entry writes.
func evsGitCheckLimits(changes []*EvsGitPathChange) error {
	if evsPushMaxEntryWriteCount(DefaultEvsFormatSettings()) < len(changes) {
		return fmt.Errorf("%w: %d entry writes in one update", ErrEvsDirectoryFull, len(changes))
	}
	for _, change := range changes {
		if change.Path != "" {
			names, err := evsPathNames(change.Path)
			if err != nil {
				return err
			}
			if EvsTokenPathMaxLength < len(names) {
				return fmt.Errorf("%w: %s holds %d components", ErrEvsDirectoryFull, change.Path, len(names))
			}
		}
		if change.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			continue
		}
		if EvsDirectoryMaxChildCount < len(change.Children) {
			return fmt.Errorf("%w: %q holds %d children", ErrEvsDirectoryFull, change.Path, len(change.Children))
		}
		boundByteCount := 0
		for _, child := range change.Children {
			boundByteCount += evsNameRowBoundByteCount(child.Name, child.Kind)
		}
		if EvsNameTableMaxBoundByteCount < boundByteCount {
			return fmt.Errorf("%w: %q holds %d bytes of names", ErrEvsDirectoryFull, change.Path, boundByteCount)
		}
	}
	return nil
}

// What one child's row counts against a table's 448 KiB, as EvsNameTableBoundByteCount counts it once sealed: its
// token, its kind and its name padded and sealed (EvsNameSeal).
func evsNameRowBoundByteCount(name []byte, kind protocol.EvsEntryKind) int {
	paddedLength := (len(name)/evsNamePadByteCount + 1) * evsNamePadByteCount
	row := &protocol.EvsName{Token: make([]byte, EvsTokenByteCount), Kind: uint32(kind), SealedName: make([]byte, paddedLength+evsSealOverhead)}
	rowByteCount := proto.Size(row)
	return 1 + evsVarintByteCount(uint64(rowByteCount)) + rowByteCount
}

// One changed path's plan from its read on the ref: see PlanGitUpdate. from is a created file's rename source, nil for
// none. A write's bytes go to a blob of the plan's (copyGitBlob), which it closes once it is sealed; a write citing
// another ref's entry joins pendings, its chain planned once that ref is read. nil for a change an overlay drops.
func (self *EvsRepo) planGitPath(ctx context.Context, plan *EvsWritePlan, result *evsReadResult, readPath *evsReadPath, verified *EvsVerifiedPath, change *EvsGitPathChange, from *evsGitRenameSource, pendings *[]*evsGitPendingReuse) (*EvsPlannedPath, error) {
	if verified.Base != nil || (plan.firstPush && plan.overlayBase != nil) {
		return self.planGitInherited(ctx, plan, readPath, change, pendings)
	}
	planned := &EvsPlannedPath{Path: change.Path, TokenPath: readPath.current, Kind: change.Kind, names: readPath.names}
	stood := protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED
	if verified.Entry != nil {
		stood = protocol.EvsEntryKind(verified.Entry.GetKind())
		planned.PrevPushId = verified.Statement.Push.GetPushId()
		planned.PrevCommitVersion = verified.CommitVersion
	}
	if change.Path != "" && stood != change.Stood {
		return nil, fmt.Errorf("%w: %q stands as kind %d where the tree has %d", ErrEvsGitStateDiffers, change.Path, stood, change.Stood)
	}
	// a write on the standing entry of its own kind, else a creation over what stands, or over nothing
	writesOver := stood != protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED && stood == change.Kind
	if change.removes() {
		if stood == protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED {
			return nil, fmt.Errorf("%w: a removal of %q, which does not stand", ErrEvsGitStateDiffers, change.Path)
		}
		planned.Remove = true
		planned.Kind = stood
		planned.BaseEntryVersion = evsVerifiedNewestVersion(verified)
		return planned, nil
	}
	if writesOver {
		planned.BaseEntryVersion = evsVerifiedNewestVersion(verified)
		planned.Version = planned.BaseEntryVersion + 1
	} else {
		if verified.Removal != nil {
			planned.removalVersion = verified.Removal.GetPathVersion()
		}
		// one past the effective base, which TIP makes max(b, m) + 1 (DESIGN-DETAILS 8.2.2's versions row)
		planned.Version = max(plan.effectiveBaseVersion, planned.removalVersion) + 1
	}
	if change.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
		children := change.Children
		removed := [][]byte{}
		if writesOver {
			children, removed = change.Added, change.Removed
		}
		parentPath := change.Path
		for _, child := range children {
			planned.children = append(planned.children, &evsChildChange{path: evsGitJoin(parentPath, child.Name), name: child.Name, kind: child.Kind})
		}
		for _, name := range removed {
			planned.children = append(planned.children, &evsChildChange{path: evsGitJoin(parentPath, name), name: name, removed: true})
		}
		return planned, nil
	}
	if change.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || !evsFileModeValid(change.Mode) {
		return nil, fmt.Errorf("%w: %q of kind %d, mode %o", ErrEvsWriteInvalid, change.Path, change.Kind, change.Mode)
	}
	if change.Mode == EvsGitModeGitlink {
		// a gitlink has no content: its sealed fields and an empty chain (DESIGN-DETAILS 8.2.2's gitlink row)
		planned.Fields = &protocol.EvsSealedFields{
			FileId: NewEvsSlotId().Bytes(), Mode: EvsGitModeGitlink, GitOid: bytes.Clone(change.Oid[:]), OidKind: protocol.EvsOidKind_EVS_OID_SHA1,
		}
		if writesOver {
			fields, err := self.standingFields(ctx, result, verified, planned.Fields)
			if err != nil {
				return nil, err
			}
			planned.Fields.FileId = fields.GetFileId()
		}
		planned.Checkpoint = EvsCheckpointNewFile
		return planned, nil
	}
	content, err := self.copyGitBlob(ctx, plan, change.Oid)
	if err != nil {
		return nil, err
	}
	size := content.Size()
	write := &EvsPathWrite{Path: change.Path, Content: content, Mode: change.Mode}
	planned.Fields = &protocol.EvsSealedFields{
		FileId: NewEvsSlotId().Bytes(), Mode: change.Mode, GitOid: bytes.Clone(change.Oid[:]), OidKind: protocol.EvsOidKind_EVS_OID_SHA1,
		Size: uint64(size),
	}
	if change.ReuseRefId != nil && change.ReuseWhole {
		// a source's standing entry of the new blob, cited whole once that ref is read; the path's own file_id kept
		// for the checkpoint it falls back to
		if writesOver {
			fields, err := self.standingFields(ctx, result, verified, planned.Fields)
			if err != nil {
				return nil, err
			}
			planned.Fields.FileId = fields.GetFileId()
		}
		*pendings = append(*pendings, &evsGitPendingReuse{planned: planned, change: change, write: write, readPath: readPath})
		return planned, nil
	}
	var previous *EvsChainState
	var previousContent *Blob
	var previousVerified *EvsVerifiedPath
	switch {
	case writesOver:
		previousVerified = verified
	case from != nil && from.verified != nil && from.verified.Entry != nil &&
		from.verified.Entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE):
		// a rename: the removed file's file_id, and its chain where the rules let a diff stand on it
		previousVerified = from.verified
	}
	if previousVerified != nil {
		previousBytes, state, _, fields, err := self.readBaseKeys(ctx, result, previousVerified)
		if evsContentLacking(err) {
			// a re-seed brought it back without its content: a checkpoint under its file_id (evs_plan_erased.go)
			fields, err = self.lackingBaseFields(ctx, result, previousVerified, planned.Fields)
		}
		if err != nil {
			return nil, err
		}
		if previousBytes != nil {
			defer previousBytes.Close()
		}
		previous, previousContent = state, previousBytes
		planned.Fields.FileId = fields.GetFileId()
		if !writesOver {
			// a rename: its chain whole where the rules let it stand, else a checkpoint under the kept file_id
			if state != nil {
				kept, err := self.planGitRename(ctx, plan, planned, previousVerified, state, fields)
				if err != nil || kept {
					return planned, err
				}
			}
			previous, previousContent, previousVerified = nil, nil, nil
		}
	}
	if err := self.planChain(ctx, plan, planned, write, previousVerified, previous, previousContent, nil, change.Oid); err != nil {
		return nil, err
	}
	return planned, nil
}

// A renamed file's chain, the removed path's whole, when checkpoint rules (1) to (4) let a diff stand on it: the
// created path keeps its file_id and its own mode, and uploads nothing; kept answers whether it did. An inline chain
// sealed under another generation, which a reader opens under the push's own, and a chain a rule would checkpoint are
// not kept, and the caller plans a checkpoint of the same content under the kept file_id.
func (self *EvsRepo) planGitRename(ctx context.Context, plan *EvsWritePlan, planned *EvsPlannedPath, removed *EvsVerifiedPath, state *EvsChainState, fields *protocol.EvsSealedFields) (bool, error) {
	removeSince, err := evsRemoveGenerationSince(ctx, self.client.args.Gkm, self.repoId, state.KeyGeneration, plan.Generation)
	if err != nil {
		return false, err
	}
	reason := EvsCheckpointBefore(&EvsCheckpointArgs{
		Previous: state, Size: planned.Fields.GetSize(), RemoveSince: removeSince, Generation: plan.Generation,
		DiffMaxByteCount: uint64(self.client.settings.DiffMaxByteCount),
	})
	if state.Inline && state.InlineGeneration != plan.Generation {
		return false, nil
	}
	if reason != EvsCheckpointNone && !(reason == EvsCheckpointChunked && state.Chunked) {
		return false, nil
	}
	for _, locator := range removed.Entry.GetChain() {
		planned.Chain = append(planned.Chain, &EvsPlannedLink{Kept: locator})
	}
	planned.Inline = state.Inline
	planned.Fields.Size = fields.GetSize()
	return true, nil
}

// Streams oid's blob from the plan's source into a blob of the plan's (closeContents), held to v0's file cap, its oid
// checked by the source.
func (self *EvsRepo) copyGitBlob(ctx context.Context, plan *EvsWritePlan, oid EvsGitOid) (*Blob, error) {
	if plan.blobs == nil {
		return nil, fmt.Errorf("%w: a git plan with no blob source", ErrEvsWriteInvalid)
	}
	content, err := writeBlob(self.client.args.Store, plan.budget, func(writer *BlobWriter) error {
		writer.SetLimit(EvsFileMaxByteCount)
		_, err := plan.blobs.CopyBlob(ctx, oid, writer)
		return err
	})
	if errors.Is(err, ErrBlobTooLarge) {
		return nil, fmt.Errorf("%w: past %d bytes", ErrEvsFileTooLarge, int64(EvsFileMaxByteCount))
	}
	if err != nil {
		return nil, err
	}
	plan.contents = append(plan.contents, content)
	return content, nil
}

// A standing file's sealed fields, opened under the manifest key of the generation its push sealed to.
func (self *EvsRepo) openStandingFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*protocol.EvsSealedFields, error) {
	manifest, err := result.keys.manifest(ctx, verified.Statement.Push.GetGeneration())
	if err != nil {
		return nil, err
	}
	return EvsOpenFields(manifest, verified.Entry.GetSealedFields())
}

// openStandingFields, or fresh, a new file's, for a version whose entry version a re-seed brought back as zeros.
func (self *EvsRepo) standingFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, fresh *protocol.EvsSealedFields) (*protocol.EvsSealedFields, error) {
	if verified.Lacking != nil && verified.Lacking.Withheld {
		return fresh, nil
	}
	return self.openStandingFields(ctx, result, verified)
}

// A path's child path: parent "" is the root.
func evsGitJoin(parent string, name []byte) string {
	if parent == "" {
		return string(name)
	}
	return parent + "/" + string(name)
}

// A path an overlay holds no version of (see PlanGitUpdate's overlay row): a removal is no change, a directory whose
// children change is created whole, a file written is a creation, its diff on the base's entry once the base is read.
func (self *EvsRepo) planGitInherited(ctx context.Context, plan *EvsWritePlan, readPath *evsReadPath, change *EvsGitPathChange, pendings *[]*evsGitPendingReuse) (*EvsPlannedPath, error) {
	if change.removes() {
		// its parent's table drops it, written whole where the overlay first holds it
		return nil, nil
	}
	planned := &EvsPlannedPath{
		Path: change.Path, TokenPath: readPath.current, Kind: change.Kind, names: readPath.names,
		Version: plan.effectiveBaseVersion + 1,
	}
	if change.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
		for _, child := range change.Children {
			planned.children = append(planned.children, &evsChildChange{path: evsGitJoin(change.Path, child.Name), name: child.Name, kind: child.Kind})
		}
		return planned, nil
	}
	if change.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || !evsFileModeValid(change.Mode) {
		return nil, fmt.Errorf("%w: %q of kind %d, mode %o", ErrEvsWriteInvalid, change.Path, change.Kind, change.Mode)
	}
	planned.Fields = &protocol.EvsSealedFields{
		FileId: NewEvsSlotId().Bytes(), Mode: change.Mode, GitOid: bytes.Clone(change.Oid[:]), OidKind: protocol.EvsOidKind_EVS_OID_SHA1,
	}
	if change.Mode == EvsGitModeGitlink {
		planned.Checkpoint = EvsCheckpointNewFile
		return planned, nil
	}
	content, err := self.copyGitBlob(ctx, plan, change.Oid)
	if err != nil {
		return nil, err
	}
	planned.Fields.Size = uint64(content.Size())
	write := &EvsPathWrite{Path: change.Path, Content: content, Mode: change.Mode}
	if change.ReuseRefId != nil {
		*pendings = append(*pendings, &evsGitPendingReuse{planned: planned, change: change, write: write, readPath: readPath})
		return planned, nil
	}
	if err := self.planChain(ctx, plan, planned, write, nil, nil, nil, nil, change.Oid); err != nil {
		return nil, err
	}
	return planned, nil
}

// A file write whose chain cites another ref's standing entry, planned once that ref is read.
type evsGitPendingReuse struct {
	planned  *EvsPlannedPath
	change   *EvsGitPathChange
	write    *EvsPathWrite
	readPath *evsReadPath
}

// Reads each cited ref's entries, 64 a request, and plans each pending write on what its entry holds: see
// PlanGitUpdate's reuse row.
func (self *EvsRepo) planGitReuses(ctx context.Context, plan *EvsWritePlan, pendings []*evsGitPendingReuse) error {
	refIdPendings := map[Id][]*evsGitPendingReuse{}
	refIds := []Id{}
	for _, pending := range pendings {
		refId := *pending.change.ReuseRefId
		if refIdPendings[refId] == nil {
			refIds = append(refIds, refId)
		}
		refIdPendings[refId] = append(refIdPendings[refId], pending)
	}
	for _, refId := range refIds {
		group := refIdPendings[refId]
		for start := 0; start < len(group); start += DefaultEvsFormatSettings().ReadMaxPathCount {
			batch := group[start:min(len(group), start+DefaultEvsFormatSettings().ReadMaxPathCount)]
			paths := make([]string, len(batch))
			for i, pending := range batch {
				paths[i] = pending.change.Path
			}
			if err := func() error {
				// a cited entry is a base the update's diff reads, in its one budget (owner decision 815)
				result, err := self.readWithin(ctx, refId, paths, 0, false, plan.budget)
				if err != nil {
					return err
				}
				defer result.objects.close()
				for i, pending := range batch {
					if err := self.planGitReuse(ctx, plan, refId, result, result.paths[i], result.replies[i], pending); err != nil {
						return err
					}
				}
				return nil
			}(); err != nil {
				return err
			}
		}
	}
	return nil
}

// One pending write on the cited ref's read of its path: a diff on a base's entry holding the blob that stood, a
// source's entry holding the new blob cited whole, else a checkpoint; each reuse with its item.
func (self *EvsRepo) planGitReuse(ctx context.Context, plan *EvsWritePlan, refId Id, result *evsReadResult, readPath *evsReadPath, verified *EvsVerifiedPath, pending *evsGitPendingReuse) error {
	planned, change := pending.planned, pending.change
	expected := change.StoodOid
	if change.ReuseWhole {
		expected = change.Oid
	}
	if verified.Entry != nil && verified.EntryEpoch == 0 && verified.Lacking == nil && verified.Entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
		fields, err := self.openStandingFields(ctx, result, verified)
		if err != nil {
			return err
		}
		if bytes.Equal(fields.GetGitOid(), expected[:]) && fields.GetMode() != EvsGitModeGitlink {
			content, state, _, _, err := self.readBaseKeys(ctx, result, verified)
			if err != nil {
				return err
			}
			defer content.Close()
			reuse := &EvsReuse{RefId: refId, EntryVersion: verified.Entry.GetVersion(), TokenPath: readPath.current}
			fileId := planned.Fields.GetFileId()
			planned.Fields.FileId = fields.GetFileId()
			if change.ReuseWhole {
				kept, err := self.planGitRename(ctx, plan, planned, verified, state, fields)
				if err != nil {
					return err
				}
				if kept {
					plan.reuse = append(plan.reuse, reuse)
					return nil
				}
				planned.Fields.FileId = fileId
			} else {
				if err := self.planChain(ctx, plan, planned, pending.write, verified, state, content, nil, change.Oid); err != nil {
					return err
				}
				if planned.Checkpoint == EvsCheckpointNone {
					plan.reuse = append(plan.reuse, reuse)
				}
				return nil
			}
		}
	}
	planned.Chain = nil
	return self.planChain(ctx, plan, planned, pending.write, nil, nil, nil, nil, change.Oid)
}

// A git-mode push's effective base version, as evs takes it (evsservice.EffectiveBaseVersion; DESIGN-DETAILS 8.2.2's
// versions row): its own base version plus the version its overlay base names and each one up that base's own
// chain, read from each base ref's verified head. No overlay leaves the base version as it is.
func (self *EvsRepo) overlayEffectiveBase(ctx context.Context, baseVersion uint64, overlay *protocol.EvsOverlay) (uint64, error) {
	effective := baseVersion
	seen := map[Id]bool{}
	maxDepth := DefaultEvsFormatSettings().OverlayMaxDepth
	for depth := 0; overlay != nil; depth += 1 {
		if maxDepth <= depth {
			return 0, fmt.Errorf("%w: an overlay chain deeper than %d", ErrEvsGitStateDiffers, maxDepth)
		}
		refId, err := IdFromBytes(overlay.GetRefId())
		if err != nil || seen[refId] {
			return 0, fmt.Errorf("%w: an overlay base that is no ref, or loops", ErrEvsGitStateDiffers)
		}
		seen[refId] = true
		effective += overlay.GetVersion()
		head, err := self.readHeadAlone(ctx, refId, false)
		if err != nil {
			return 0, err
		}
		overlay = head.Head.GetBase()
	}
	return effective, nil
}

// Names each tainted token path of a re-creating update and gives it its change beside the net change
// (DESIGN-DETAILS 8.5; PlanGitUpdate's tainted row), on the head the plan read, whose current epoch is the push's.
// A taint of another epoch refuses, as every replaying reader does. A path the net change names keeps its change,
// marked tainted and citing nothing. Any other is named in the new tree, each child's token in the push's epoch made
// from the tree's names, else in the tables evs folds for the path above it, each row opened and held to its token;
// it is written where the new tree holds it, a file or a directory, and removed where it does not. A taint none of
// them names refuses: no request can write or remove a path the plan cannot read by name.
//
// A taint whose last stopped change was a removal (QD-826) takes no removal, which evs would refuse on a path that
// does not stand: the net change's own removal of it leaves the push, the stopped removal standing for it, and one
// the net change does not name is named in the new tree alone, written where the tree holds it and otherwise left
// as the stopped removal left it. Every reader holds the push to the same fact, from the same record.
func (self *EvsRepo) planGitTaints(ctx context.Context, plan *EvsWritePlan, args *EvsGitPlanArgs) ([]*EvsGitPathChange, error) {
	if plan.firstPush {
		return nil, fmt.Errorf("%w: tainted token paths on a ref with no head", ErrEvsGitTaintedPath)
	}
	if args.NextTree == nil {
		return nil, fmt.Errorf("%w: tainted token paths with no new tree to name them in", ErrEvsWriteInvalid)
	}
	// each taint by its key form: whether the last change a stopped version made there removed it
	taintedRemoved := map[string]bool{}
	for _, path := range args.Tainted {
		if path.Epoch != plan.PathEpoch {
			return nil, fmt.Errorf("%w: a taint of path epoch %d, where the push's is %d", ErrEvsGitTaintedPath, path.Epoch, plan.PathEpoch)
		}
		taintedRemoved[path.Key] = path.Removed
	}
	changes := make([]*EvsGitPathChange, 0, len(args.Changes)+len(taintedRemoved))
	for _, change := range args.Changes {
		names, err := evsReadPathNames(change.Path)
		if err != nil {
			return nil, err
		}
		tokenPath, err := plan.tokenPathIn(ctx, names, plan.PathEpoch)
		if err != nil {
			return nil, err
		}
		key := tokenPath.KeyString()
		if removed, ok := taintedRemoved[key]; ok {
			delete(taintedRemoved, key)
			if removed && change.removes() {
				// the stopped removal stands for the net change's: evs holds it and takes no other (QD-826)
				continue
			}
			marked := *change
			marked.Tainted, marked.ReuseRefId, marked.ReuseWhole = true, nil, false
			change = &marked
		}
		changes = append(changes, change)
	}
	keys := make([]string, 0, len(taintedRemoved))
	for key := range taintedRemoved {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	namer := &evsGitTaintNamer{
		repo: self, plan: plan, refId: args.RefId, tree: args.NextTree, nextChildren: map[string]map[string]*evsGitTaintChild{},
		listed: map[string]map[string][]byte{},
	}
	for _, key := range keys {
		named, err := namer.name(ctx, key, taintedRemoved[key])
		if err != nil {
			return nil, err
		}
		if named == nil {
			// last removed by a stopped version and absent from the new tree: the push states nothing (QD-826)
			continue
		}
		change := &EvsGitPathChange{Path: named.path, Tainted: true}
		switch {
		case !named.inNext:
			// a removal of what evs holds there, of either kind
		case named.directory:
			entries, ok, err := args.NextTree.EntriesAt(ctx, named.path)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("%w: a directory the new tree does not hold", ErrEvsWriteInvalid)
			}
			change.Stood, change.Kind = protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY, protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
			for _, entry := range entries {
				kind := protocol.EvsEntryKind_EVS_ENTRY_FILE
				if entry.CanonMode == EvsGitModeDirectory {
					kind = protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
				}
				change.Children = append(change.Children, &EvsGitChild{Name: bytes.Clone(entry.Name), Kind: kind})
			}
		default:
			// a file the net change leaves alone, so the tree the path state stands at holds it as the new one does
			change.Stood, change.Kind = protocol.EvsEntryKind_EVS_ENTRY_FILE, protocol.EvsEntryKind_EVS_ENTRY_FILE
			change.Mode, change.Oid, change.StoodOid = named.entry.CanonMode, named.entry.Oid, named.entry.Oid
		}
		changes = append(changes, change)
	}
	return changes, nil
}

// Names tainted token paths in the push's epoch for planGitTaints: in the new tree, each directory's children's
// tokens made once, else in the tables evs folds, each directory listed once.
type evsGitTaintNamer struct {
	repo  *EvsRepo
	plan  *EvsWritePlan
	refId Id
	tree  EvsGitTreeEntries
	// the new tree's directories read so far by path: each child by its token's key form
	nextChildren map[string]map[string]*evsGitTaintChild
	// evs's directories listed so far by path: each row's raw name by its token's key form
	listed map[string]map[string][]byte
}

// A child of a directory of the new tree, and its token in the push's epoch.
type evsGitTaintChild struct {
	entry EvsGitRawEntry
	token EvsToken
}

// A tainted token path named: its plaintext path, whether the new tree holds it, and if so whether as a directory, or
// as the file entry.
type evsGitNamedTaint struct {
	path      string
	inNext    bool
	directory bool
	entry     EvsGitRawEntry
}

// The path whose token path in the push's epoch has key as its key form: each component found among the new tree's
// children of the path named so far while the tree holds it as a directory, else among the rows evs's table of that
// path holds. The root, whose key is empty, is a directory of every tree. With nextOnly, a path the new tree does not
// hold is nil, and evs's tables are not read: a taint last removed by a stopped version (QD-826).
func (self *evsGitTaintNamer) name(ctx context.Context, key string, nextOnly bool) (*evsGitNamedTaint, error) {
	named := &evsGitNamedTaint{inNext: true, directory: true}
	if key == "" {
		return named, nil
	}
	parent := EvsRootToken
	for _, component := range strings.Split(key, "/") {
		if named.inNext && named.directory {
			children, err := self.nextChildrenOf(ctx, named.path, parent)
			if err != nil {
				return nil, err
			}
			if child := children[component]; child != nil {
				named.path = evsGitJoin(named.path, child.entry.Name)
				named.entry, named.directory = child.entry, child.entry.CanonMode == EvsGitModeDirectory
				parent = child.token
				continue
			}
		}
		if nextOnly {
			return nil, nil
		}
		// a name the new tree does not hold there: the row of evs's table for it
		names, err := self.listedOf(ctx, named.path)
		if err != nil {
			return nil, err
		}
		name := names[component]
		if name == nil {
			return nil, fmt.Errorf("%w: a tainted token path that neither the net change, the new tree nor evs's tables name", ErrEvsGitTaintedPath)
		}
		token, err := ParseEvsToken(component)
		if err != nil {
			return nil, err
		}
		named.path = evsGitJoin(named.path, name)
		named.inNext, named.directory, named.entry = false, false, EvsGitRawEntry{}
		parent = token
	}
	return named, nil
}

// The new tree's children of the directory at path, whose token is parent, by their tokens' key forms; none for a
// path the tree holds no directory at.
func (self *evsGitTaintNamer) nextChildrenOf(ctx context.Context, path string, parent EvsToken) (map[string]*evsGitTaintChild, error) {
	if children, ok := self.nextChildren[path]; ok {
		return children, nil
	}
	entries, ok, err := self.tree.EntriesAt(ctx, path)
	if err != nil {
		return nil, err
	}
	children := map[string]*evsGitTaintChild{}
	if ok {
		for _, entry := range entries {
			token, err := EvsPathToken(self.plan.pathKey, parent, entry.Name)
			if err != nil {
				return nil, err
			}
			children[token.String()] = &evsGitTaintChild{entry: entry, token: token}
		}
	}
	self.nextChildren[path] = children
	return children, nil
}

// The raw names evs's table of the directory at path holds, by their rows' tokens' key forms, as listingAt opens and
// checks them; none for a directory that does not stand. A directory an overlay holds no version of has no table of
// its own to name a taint by, which refuses.
func (self *evsGitTaintNamer) listedOf(ctx context.Context, path string) (map[string][]byte, error) {
	if names, ok := self.listed[path]; ok {
		return names, nil
	}
	listing, err := self.repo.listingAt(ctx, self.refId, path)
	if errors.Is(err, ErrEvsOverlayBase) {
		return nil, fmt.Errorf("%w: a tainted token path below a directory the overlay holds no version of", ErrEvsGitTaintedPath)
	}
	if err != nil {
		return nil, err
	}
	names := map[string][]byte{}
	for name, row := range listing.rows {
		names[row.token.String()] = []byte(name)
	}
	self.listed[path] = names
	return names, nil
}

// A tainted token path's change planned on what evs holds at the path, not on what the tree the path state stands at
// says (DESIGN-DETAILS 8.5; PlanGitUpdate's tainted row):
//
//	file       written over a standing file at its newest version + 1, else created over what stands or over nothing,
//	           at max(b, m) + 1; its chain one checkpoint of the new tree's blob, read from Blobs, or fresh chunks past
//	           8 MiB, under a new file_id: nothing of the entry that stands there is read or kept, its sealed fields
//	           included, so no chain a refused version wrote is diffed on, renamed from or cited (8.2.4's chain row)
//	directory  over a standing directory a delta that makes its table, as evs folds it, list the new tree's children
//	           exactly: each child missing or of another kind added, each other row's name removed; over a file or
//	           nothing a creation listing every child
//	removal    of what stands, a file or a directory, at its newest version; a path that does not stand refuses with
//	           ErrEvsGitTaintedPath, since evs takes no removal of it and the new tree holds nothing to write there.
//	           planGitTaints plans no removal of a taint whose last stopped change was a removal (QD-826), so this is
//	           a record that holds the path left standing where evs does not, one stored before that field among them
//
// A path the overlay holds no version of has no entry of its own a refused version wrote, which refuses as well.
func (self *EvsRepo) planGitTainted(ctx context.Context, plan *EvsWritePlan, result *evsReadResult, index int, change *EvsGitPathChange) (*EvsPlannedPath, error) {
	readPath, verified := result.paths[index], result.replies[index]
	if verified.Base != nil || (plan.firstPush && plan.overlayBase != nil) {
		return nil, fmt.Errorf("%w: a tainted token path the overlay holds no version of", ErrEvsGitTaintedPath)
	}
	planned := &EvsPlannedPath{Path: change.Path, TokenPath: readPath.current, Kind: change.Kind, names: readPath.names}
	stood := protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED
	if verified.Entry != nil {
		stood = protocol.EvsEntryKind(verified.Entry.GetKind())
		planned.PrevPushId = verified.Statement.Push.GetPushId()
		planned.PrevCommitVersion = verified.CommitVersion
	}
	if change.removes() {
		if stood == protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED {
			return nil, fmt.Errorf("%w: a tainted token path recorded as standing that evs holds no version of and the new tree lacks", ErrEvsGitTaintedPath)
		}
		planned.Remove, planned.Kind = true, stood
		planned.BaseEntryVersion = evsVerifiedNewestVersion(verified)
		return planned, nil
	}
	if stood == change.Kind {
		planned.BaseEntryVersion = evsVerifiedNewestVersion(verified)
		planned.Version = planned.BaseEntryVersion + 1
	} else {
		if verified.Removal != nil {
			planned.removalVersion = verified.Removal.GetPathVersion()
		}
		planned.Version = max(plan.BaseVersion, planned.removalVersion) + 1
	}
	if change.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
		listed := map[string]protocol.EvsEntryKind{}
		if stood == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			rows, err := self.openListing(ctx, result, index)
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				listed[string(row.name)] = row.kind
			}
		}
		wanted := map[string]bool{}
		for _, child := range change.Children {
			wanted[string(child.Name)] = true
			if kind, ok := listed[string(child.Name)]; !ok || kind != child.Kind {
				planned.children = append(planned.children, &evsChildChange{path: evsGitJoin(change.Path, child.Name), name: child.Name, kind: child.Kind})
			}
		}
		removedNames := []string{}
		for name := range listed {
			if !wanted[name] {
				removedNames = append(removedNames, name)
			}
		}
		slices.Sort(removedNames)
		for _, name := range removedNames {
			planned.children = append(planned.children, &evsChildChange{path: evsGitJoin(change.Path, []byte(name)), name: []byte(name), removed: true})
		}
		return planned, nil
	}
	if change.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || !evsFileModeValid(change.Mode) {
		return nil, fmt.Errorf("%w: %q of kind %d, mode %o", ErrEvsWriteInvalid, change.Path, change.Kind, change.Mode)
	}
	planned.Fields = &protocol.EvsSealedFields{
		FileId: NewEvsSlotId().Bytes(), Mode: change.Mode, GitOid: bytes.Clone(change.Oid[:]), OidKind: protocol.EvsOidKind_EVS_OID_SHA1,
	}
	if change.Mode == EvsGitModeGitlink {
		// a gitlink has no content: its sealed fields and an empty chain (DESIGN-DETAILS 8.2.2's gitlink row)
		planned.Checkpoint = EvsCheckpointNewFile
		return planned, nil
	}
	content, err := self.copyGitBlob(ctx, plan, change.Oid)
	if err != nil {
		return nil, err
	}
	planned.Fields.Size = uint64(content.Size())
	write := &EvsPathWrite{Path: change.Path, Content: content, Mode: change.Mode, ForceCheckpoint: true}
	if err := self.planChain(ctx, plan, planned, write, nil, nil, nil, nil, change.Oid); err != nil {
		return nil, err
	}
	if planned.Checkpoint != EvsCheckpointChunked {
		planned.Checkpoint = EvsCheckpointForced
	}
	return planned, nil
}
