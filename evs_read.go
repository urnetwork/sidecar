// Head reads (§11.9): ReadHead's and List's round trips to POST /evs/v1/repos/<id>/read, the verifying reader's checks
// over what comes back, the pin and read records it raises, and the receipt gate before anything is decrypted.
//
// A read names its ref by id, which any reader derives from K_ref for a named ref (§11.6), and its path by tokens
// computed here from the plaintext path, which never leaves the device (I-13, X2), in the epochs DESIGN-DETAILS
// 9.2.3's rules let it name: the current epoch, and the listed sources and other epochs at or above the path's floor;
// a path with no floor is a new name, looked up through its parent's table where the rules hold it back. The loop
// that chooses them, verifies each round and starts again on a head of another epoch state is evs_epoch_read.go's;
// a ref this client has not verified a head of takes one round for its head first. A path read before is read from
// its read record's pin, so every statement since that read is checked against it
// (g0-recheck-0-head-reader-read-paths#1), and a version below the record is refused and alarmed as tampering. A
// verified EvsReseed drops the records of entries the incident lost and lowers the rest to the re-seeded head
// (QD-816), so a lost path's surviving version reads as part of the loss. A hint naming a newer version sends the read
// past evs's head cache. Reads of one client overlap: each round's answer is judged against the pin and the records
// its read held when it asked, never against what another read raised since, and a head another read raised the pin
// past stands as read or is read again (evs_pin_store.go's header).
//
// Own pushes. evs caches a commit's head only in step 8, after it answered the push (§11.9's cache row), so for a
// while a request that is not fresh is served the head before this device's own last push, up to 10 min after a lost
// step-8 put: a device would not read what it had just written, and a writer that takes a path's version from its read
// (mail_store.go's IfVersion) would be refused as moved again and again until the cache caught up. So a round, or a
// head-alone read, that was not asked fresh and is served a head below the version this device's own push committed
// at (evsClientEpochs.committedVersion) is asked once more, fresh, before anything judges it
// (postReadSeeingOwnPushes): ReadHead, List and History, a write's and a git update's plan (evs_plan.go), and
// CONSUME's and ERASE's plans all read through it. A fresh request is never sent again. One whose head verifies
// below this device's push, evs's cluster behind it as a site loss leaves it until its reseed, holds this device's
// reads of the ref to what the cluster holds instead (evsClientEpochs.ownFloor), so none goes fresh again for that
// push. Only a head the walk and VerifyHead passed is noted, never one evs's word gives, and the floor falls once, to
// the first such head, never below what a verified head showed, the ref's pin among them (noteOwnPushesShown): a
// reply evs forged below the push is refused and lowers no floor, so it cannot hold this device's reads below its own
// pushes. Another device's reads are held only to its own pushes.
//
// Objects the reply carries (segment ranges, slots) stream into blobs (blob.go; evs_reconstruct.go), never a whole
// reply in memory, each body from the frame buffer it arrived in (EvsReadFrames.borrowBodies), and share one budget,
// EvsSettings.DeltaBaseMemoryByteCount, with a read's later rounds and the results its reconstruction makes (owner
// decision 814). Nothing is decrypted before the head and the path verify and the head is pinned, and nothing at all of
// an owner-bound repo this sidecar does not write until EVS1-M2-29's receipt gate deposits a read receipt: until that
// gate is wired such reads are refused, as §8.19's owner-bound shares stay closed.
//
// Under a repo's prefix write rules (DESIGN-DETAILS 16.2.5) the version a read shows is the effective one: the round
// verifies evs's newest event of the path and raises the pin and the record on it as above, since those say what evs
// was shown, and the prefix reader (evs_prefix.go) then walks back under the versions this device ignores. A repo
// whose rows hold a rule set is read only by a client that holds such a reader: any other answers EVS_PREFIX_RULE.
//
// Away from the holder (§11.11's cache and offline rows; D-EVS-76). Where the store is another device's, each version a
// read verified and reconstructed is kept in the cache with what its chain used (evs_mirror_cache.go), and a read the
// holder cannot answer is read from it, as verified when fetched and as of this device's pins, or waits for the holder,
// or, asked NoWait, answers EVS_HOLDER_OFFLINE at once (evs_read_offline.go).
//
// A read that asks for it (EvsReadArgs.Provenance) gives the version's push's sealed provenance in its EvsFileInfo:
// the writing run's tainted bit, its agent and whether a signed import brought it in (§11.6's Records; QD-042,
// QD-851). A path read carries no push's sealed metadata, so the push's record is one more round, after the receipt
// gate and the content's checks and before any byte reaches the caller's writer (evs_read_provenance.go).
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
	"iter"
	"net/http"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A read of an owner-bound repo by a sidecar that does not write it needs a read receipt deposited first
	// (§16.8, D-MCP-18), and the gate that deposits it (EVS1-M2-29) is not wired: the read is refused.
	ErrEvsReceiptGate = errors.New("evs: read receipt gate not wired")
	// The path is not there at the version read: never created, or removed, its removal's evidence checked.
	ErrEvsPathAbsent = errors.New("evs: path absent")
	// A read of a path where a directory stands (EvsOtherKind).
	errEvsReadFolder = fmt.Errorf("%w: a directory, which List reads", ErrEvsTokenInvalid)
	// An overlay's path the overlay holds no version of: its base ref answers it, which head mode does not read.
	ErrEvsOverlayBase = errors.New("evs: path on the overlay's base")
	// A file past the read's bound (EvsReadArgs.MaxByteCount) by its sealed size, refused before it is read.
	ErrEvsReadTooLarge = errors.New("evs: a file past what the read takes")
)

// A repo's prefix write rules as a client's reads follow them (DESIGN-DETAILS 16.2.5), once its composition enables
// them (EvsClient.EnablePrefixRules, evs_prefix.go): behind a seam, so that the forwarding role's leg, which reads no
// repo under rules, links none of them.
type evsPrefixReader interface {
	// 16.2.5's effective(X) over a head read of one path, result's only one: the read to show in its place, which is
	// result itself where its rules allow the newest event, and what the walk found. It closes every read it
	// replaces, result included, and on an error result too.
	effective(ctx context.Context, repo *EvsRepo, path string, result *evsReadResult) (*evsReadResult, *evsPrefixRead, error)
	// Whether its rules ignore the version or removal a read verified at index, as a version asked for by number or
	// History's walk meets one; a version nobody can judge, under a pending or newer set, is not ignored.
	ignored(ctx context.Context, repo *EvsRepo, result *evsReadResult, index int) (bool, error)
	// Whether its rules ignore one walked delta of the directory a read verified at index, applied to the table that
	// held gives: the kind of the row a child's token of that delta names there, false for none.
	deltaIgnored(ctx context.Context, repo *EvsRepo, result *evsReadResult, index int, delta *EvsVerifiedPath, held func(token EvsToken) (protocol.EvsEntryKind, bool)) (bool, error)
	// Whether a child of a directory listed at a head is one its record holds as effectively absent, its row added
	// at or below addedAt, the ref version of the delta or fold that gave it.
	rowAbsent(repo *EvsRepo, refId Id, path string, addedAt uint64) (bool, error)
	// The token paths a walked statement names that this reader follows, and false where it follows none of an
	// inline list: every change ignored, which raises the alarm and no change event (§11.10).
	followed(ctx context.Context, repo *EvsRepo, refId Id, statement *EvsVerifiedStatement) ([]EvsTokenPath, bool)
	// The writer's local refusal (DESIGN-DETAILS 16.2.7; EVS1-M6-05): nil where this device may write every path of
	// ask under the repo's rules, else EVS_PREFIX_RULE naming the first path refused. Asked before a write's first
	// round trip.
	allowWrite(ctx context.Context, repo *EvsRepo, ask *evsPrefixWriteAsk) error
	// What a write of the path read at index stands on: nil where evs's newest event of it is the effective one, else
	// the effective version, which the write then repairs to. A set this device cannot read is EVS_PREFIX_RULE.
	writeBase(ctx context.Context, repo *EvsRepo, result *evsReadResult, index int) (*evsPrefixWriteBase, error)
}

// One write as the writer's local refusal is asked about it: the ref by its name and what the caller knows of its
// kind and mode before any read, the push's flags, and each path's raw names joined by /: a list, or a sequence the
// engine draws from and stops drawing at the first path it refuses (QD-801), which a git update measured from nothing
// draws a tree's files through.
type evsPrefixWriteAsk struct {
	refName []byte
	refKind protocol.EvsRefKind
	refMode protocol.EvsRefMode
	flags   uint32
	paths   []string
	drawn   iter.Seq[string]
}

// The effective version of a path whose newest event at evs this device ignores: its number, 0 for a path that is
// effectively absent, and how many ignored versions lie over it; and the ignored events between it and evs's newest,
// newest first, whose push ids the repair form's sealed metadata names (QD-833).
type evsPrefixWriteBase struct {
	version      uint64
	ignoredAbove int
	writtenOver  []evsPrefixIgnoredPush
}

// What 16.2.5's walk found over the version a read shows: how many ignored versions lie over it, and whether a set
// this device cannot read holds everything above it back (held: pending; update: a later release's); and the ignored
// events the walk passed, newest first, none where the read record answered with no walk.
type evsPrefixRead struct {
	ignoredAbove int
	state        string
	ignored      []evsPrefixIgnoredPush
}

// One ignored event of a path, a version or a removal: the push that made it and the ref version that push committed
// at, which orders a repair's written_over (QD-833).
type evsPrefixIgnoredPush struct {
	commitVersion uint64
	pushId        Id
}

// The prefix reader of this repo's reads: nil where the repo's rows hold no rule set (16.2.4's line 2); else the client's,
// or EVS_PREFIX_RULE with detail pending for a client that holds none, which cannot read the rules in force and so shows
// nothing under them.
func (self *EvsRepo) prefixRuled() (evsPrefixReader, error) {
	state, err := self.client.verifier.config()
	if err != nil {
		// no state judges anything, and the read's own checks refuse
		return nil, nil
	}
	repo := state.Repo(self.repoId)
	if repo == nil || len(repo.GetPrefixRules()) == 0 {
		return nil, nil
	}
	reader := func() evsPrefixReader {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		return self.client.prefixReads
	}()
	if reader == nil {
		return nil, &EvsPrefixRuleError{Detail: EvsPrefixDetailPending}
	}
	return reader, nil
}

// How a read gives a version's push provenance: the push's record read by its id and version, its sealed metadata
// opened and its agent's subkey signature checked (evs_read_provenance.go). Behind a seam, so that the forwarding
// role's legs, which read no file for an agent, link no agent-subkey check.
type evsProvenanceReadFunction func(ctx context.Context, repo *EvsRepo, result *evsReadResult, verified *EvsVerifiedPath) (*EvsPushProvenance, error)

// The provenance reader of every leg that links one, which evs_read_provenance.go registers from its init: nil on
// the forwarding role's legs, where a read gives no provenance. Written only by init.
var evsProvenanceRead evsProvenanceReadFunction

// What one client's reads do once and share (evs_read_shared.go; DESIGN-THIRD-PASS §53.4). Every method answers a caller
// that has passed its own gates, and holds what it answers to none of them.
type evsReadSharing interface {
	// The reply of a request whose caller did not ask it fresh, joined by an identical one of a caller that knows the
	// same of the ref. The reply is the caller's to change, and what its parts point at is not. Its objects are in
	// budget, nil for one of their own.
	reply(ctx context.Context, repo *EvsRepo, refId Id, request *protocol.EvsReadRequest, known evsReadKnown, budget *BlobBudget) (*evsReadReply, *evsReadObjects, error)
	// The checked content of the version verified answers, whose fields and file id the caller opened, and its oid;
	// false for one that is read alone. The caller closes the content.
	content(ctx context.Context, repo *EvsRepo, result *evsReadResult, verified *EvsVerifiedPath, fields *protocol.EvsSealedFields, fileId Id) (*Blob, EvsGitOid, bool, error)
	// The sealed metadata of a verified statement's push, which read reads from its record and checks. Nobody writes it.
	pushMetadata(ctx context.Context, repo *EvsRepo, refId Id, statement *EvsVerifiedStatement, read func(ctx context.Context) ([]byte, error)) ([]byte, error)
	// Drops what is kept.
	forget()
	// Drops what is kept and keeps nothing more.
	close()
}

// What follows the executed drops of the repos this device holds content of (evs_drop_executed.go), which a host bound to
// the client starts: none on the ios_extension legs, which bind no host.
type evsDropFollow interface {
	// The client read a head from its store. It never waits.
	read()
	// The client closes: what runs is ended and waited for.
	stop()
}

// The client's, nil for none.
func (self *EvsClient) dropFollower() evsDropFollow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dropFollow
}

// What this device knows of a ref as a read of it asks: evs may have answered a request begun when any of it was
// otherwise before what the device has heard of since, so no reader takes the answer of one (evsReadShares.reply).
type evsReadKnown struct {
	// what this device's own pushes hold its reads to (evsClientEpochs)
	ownFloor  uint64
	committed uint64
	// the pin the answer is judged against, 0 for none, and the ref's reseeds, which lower it
	pinVersion uint64
	reseeds    uint64
	// the notices received that the ref may have moved (evsNoticeCounts)
	noticeCount uint64
}

// What the client knows of a ref as a read asks at ask.
func (self *EvsClient) readKnown(repoId Id, refId Id, ask *evsPinAsk) evsReadKnown {
	known := evsReadKnown{
		ownFloor:    self.epochs.ownFloor(repoId, refId),
		committed:   self.epochs.committedVersion(repoId, refId),
		reseeds:     ask.reseeds,
		noticeCount: self.notices.count(repoId, refId),
	}
	if ask.pin != nil {
		known.pinVersion = ask.pin.Version
	}
	return known
}

// Makes a client's sharing, nil on the ios_extension legs, where each read works alone: a deliberate seam
// (check/legs_closure_test.go's iosExtensionLegSeams). Written only by init.
var newEvsReadSharing func(client *EvsClient) evsReadSharing

// Keeps a verified read with the chain it used, under the cache context captured before the read started.
type evsReadCacheFunction func(
	ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, args *EvsReadArgs, info *EvsFileInfo,
)

// Records a DROP from a verified read, including a history read that releases no file bytes.
type evsReadDropFunction func(*EvsRepo, *evsHttpEndpoint, *EvsVerifiedHead, string, *EvsVerifiedPath) error

// A pass of ReadHead or ReadVersion the store's holder did not answer (§11.11's offline row; evs_read_offline.go):
// the version from the cache, as verified when fetched and as of the device's pins, else EVS_HOLDER_OFFLINE at once
// for a caller that will not wait, else the pass again once the holder answers.
type evsReadOfflineFunction func(ctx context.Context, repo *EvsRepo, refId Id, args *EvsReadArgs, fresh bool, out io.Writer, mailSegment bool, offline *EvsHolderOfflineError) (*EvsFileInfo, error)

// The held store's cache and offline reads, registered by init in evs_read_offline.go. The sidecar_http and
// ios_extension builds leave these hooks nil and pass holder errors through unchanged.
var (
	evsReadCache       func(repo *EvsRepo) evsReadCacheFunction
	evsReadOffline     evsReadOfflineFunction
	evsObserveReadDrop evsReadDropFunction
	// what a verified head says was destroyed, before it is pinned (evs_mirror_cache_destroyed.go)
	evsCacheDestroyed func(client *EvsClient, head *EvsVerifiedHead)
)

// Called before any object of a read is decrypted, with the ids of the objects it names (segments and slots): the
// receipt gate EVS1-M2-29 fills, which deposits a read receipt and awaits evs's 200 (§16.8). An error refuses the
// read.
type EvsPreDecryptFunction func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error

// A temporary receipt gate. All fields except the immutable client and
// done channel are protected by client.stateLock.
type evsReceiptOwner struct {
	client   *EvsClient
	previous EvsPreDecryptFunction
	active   int
	stopped  bool
	replaced bool
	done     chan struct{}
}

// Called under client.stateLock. A replacement supersedes this token
// immediately. The last admitted call signals when its writer is idle.
func (self *evsReceiptOwner) stopWithLock(replaced bool) {
	if self.client.receiptOwner != self {
		return
	}
	self.stopped = true
	if replaced {
		self.replaced = true
		self.previous = nil
	}
	self.finishWithLock()
}

// Ends a stopped owner once no call is active: hands the pre-decrypt hook back to the predecessor unless it was
// replaced, clears the client's receipt owner and closes done. The caller holds the client's state lock.
func (self *evsReceiptOwner) finishWithLock() {
	if self.stopped && self.active == 0 {
		// Do not lend the predecessor a still-busy writer's store.
		if !self.replaced {
			self.client.preDecryptHook, self.previous = self.previous, nil
		}
		self.client.receiptOwner = nil
		close(self.done)
	}
}

// Installs the receipt gate. nil leaves the default, which refuses reads of owner-bound repos this sidecar does not
// write.
func (self *EvsClient) SetPreDecrypt(preDecrypt EvsPreDecryptFunction) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.receiptOwner != nil {
		self.receiptOwner.stopWithLock(true)
	}
	self.preDecryptHook = preDecrypt
}

// The receipt gate before decrypting objectIds of a read.
func (self *EvsClient) preDecrypt(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
	hook := func() EvsPreDecryptFunction {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.preDecryptHook
	}()
	if hook != nil {
		return hook(ctx, repoId, refId, objectIds)
	}
	needs, err := self.needsReceipt(repoId)
	if err != nil {
		return err
	}
	if needs {
		return ErrEvsReceiptGate
	}
	return nil
}

// An owner-bound repo needs a receipt from a live sidecar that reads it and does not write it. Each read is judged at
// its own time (acl_share_read.go), whatever is cached or was receipted before: one by a sidecar that no longer reads
// the repo, as at a share's end, is refused with ErrAclShareReadRefused, which the receipt gate's error wraps.
func (self *EvsClient) needsReceipt(repoId Id) (bool, error) {
	state, err := self.verifier.config()
	if err != nil {
		return false, err
	}
	repo := state.Repo(repoId)
	if repo == nil {
		return false, fmt.Errorf("%w: a repo the state does not hold", ErrEvsNoConfig)
	}
	if !aclRepoKindOwnerBound(repo.GetKind()) {
		return false, nil
	}
	identity := self.args.Identity()
	if identity == nil {
		// the gate refuses, and like any read without a config to judge by, a caller waits for one
		return false, fmt.Errorf("%w: %w: %w", ErrEvsReceiptGate, ErrEvsNoConfig, ErrSidecarNoIdentity)
	}
	read, err := self.shareRead(state, repoId, identity.SidecarId)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrEvsReceiptGate, err)
	}
	if !read.Allowed {
		return false, fmt.Errorf("%w: %w: %s", ErrEvsReceiptGate, ErrAclShareReadRefused, read.Reason)
	}
	return read.RequiresReceipt, nil
}

// A path as its raw names, refusing an empty component, and the empty path, which only a read names (the root).
func evsPathNames(path string) ([][]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: the empty path, which names the root only to a read", ErrEvsTokenInvalid)
	}
	names := [][]byte{}
	for _, name := range strings.Split(path, "/") {
		if err := checkEvsPathName([]byte(name)); err != nil {
			return nil, err
		}
		names = append(names, []byte(name))
	}
	return names, nil
}

// A path a read names as its raw names: the empty path is the ref's root, with no names, whose token path is empty in
// every epoch (question evs1-m2-24-root-directory-names, option 1; DESIGN-DETAILS 9.2.8); any other as evsPathNames.
func evsReadPathNames(path string) ([][]byte, error) {
	if path == "" {
		return [][]byte{}, nil
	}
	return evsPathNames(path)
}

// The repo keys one read uses, each generation asked of gkm once.
type evsReadKeys struct {
	repo         *EvsRepo
	generations  map[uint64]*EvsRepoKey
	manifestKeys map[uint64]*EvsManifestKey
	fekKeys      map[uint64]*EvsFekKey
	pathKeys     map[uint64]*EvsPathKey
	// a deposit's slot key and K_dep, set once its slot is opened, which take manifest's and the slot's place for
	// its generation (evs_consume.go)
	deposit *evsDepositKeys
	// the read's judge of keys gone from their slots, made at the first one (evs_reconstruct.go's erasureJudge)
	erasures evsErasureJudge
}

// A deposit's keys for one read: its slot's object key and the K_dep it derives, which take the slot's and
// manifest's place for that slot and generation (EVS-FORMAT.md's deposits; evs_consume.go sets them).
type evsDepositKeys struct {
	slotId     Id
	generation uint64
	objectKey  *EvsObjectKey
	manifest   *EvsManifestKey
}

// A read's keys, none asked yet.
func newEvsReadKeys(repo *EvsRepo) *evsReadKeys {
	return &evsReadKeys{
		repo:         repo,
		generations:  map[uint64]*EvsRepoKey{},
		manifestKeys: map[uint64]*EvsManifestKey{},
		fekKeys:      map[uint64]*EvsFekKey{},
		pathKeys:     map[uint64]*EvsPathKey{},
	}
}

// RK_g, through the ladder from what this sidecar holds (§10.5).
func (self *evsReadKeys) repoKey(ctx context.Context, generation uint64) (*EvsRepoKey, error) {
	if key := self.generations[generation]; key != nil {
		return key, nil
	}
	key, err := self.repo.client.args.Gkm.RepoKey(ctx, self.repo.repoId, generation)
	if err != nil {
		return nil, err
	}
	self.generations[generation] = key
	return key, nil
}

// manifest_g, or a deposit's K_dep in its generation's place.
func (self *evsReadKeys) manifest(ctx context.Context, generation uint64) (*EvsManifestKey, error) {
	if self.deposit != nil && self.deposit.generation == generation {
		return self.deposit.manifest, nil
	}
	if key := self.manifestKeys[generation]; key != nil {
		return key, nil
	}
	repoKey, err := self.repoKey(ctx, generation)
	if err != nil {
		return nil, err
	}
	key, err := NewEvsManifestKey(repoKey)
	if err != nil {
		return nil, err
	}
	self.manifestKeys[generation] = key
	return key, nil
}

// fek_g.
func (self *evsReadKeys) fek(ctx context.Context, generation uint64) (*EvsFekKey, error) {
	if key := self.fekKeys[generation]; key != nil {
		return key, nil
	}
	repoKey, err := self.repoKey(ctx, generation)
	if err != nil {
		return nil, err
	}
	key, err := NewEvsFekKey(repoKey)
	if err != nil {
		return nil, err
	}
	self.fekKeys[generation] = key
	return key, nil
}

// K_path_p.
func (self *evsReadKeys) path(ctx context.Context, epoch uint64) (*EvsPathKey, error) {
	if key := self.pathKeys[epoch]; key != nil {
		return key, nil
	}
	repoKey, err := self.repoKey(ctx, epoch)
	if err != nil {
		return nil, err
	}
	key, err := NewEvsPathKey(repoKey)
	if err != nil {
		return nil, err
	}
	self.pathKeys[epoch] = key
	return key, nil
}

// The ref a read names: its id, from K_ref for a named ref.
func (self *EvsRepo) resolveRefId(ctx context.Context, refName []byte, refId *Id) (Id, error) {
	if refId != nil {
		return *refId, nil
	}
	if refName == nil {
		refName = EvsMainRefName
	}
	repoKey, err := self.client.args.Gkm.CurrentRepoKey(ctx, self.repoId)
	if err != nil {
		return Id{}, err
	}
	refKey, err := NewEvsRefKey(repoKey)
	if err != nil {
		return Id{}, err
	}
	resolved, err := EvsRefId(refKey, refName)
	if err == nil && bytes.Equal(refName, EvsMainRefName) {
		self.client.noteMainRef(self.repoId, resolved)
	}
	return resolved, err
}

// A path's token path in epoch, from its raw names and K_path of that epoch: the root's is empty in every epoch.
func (self *evsReadKeys) tokenPathIn(ctx context.Context, names [][]byte, epoch uint64) (EvsTokenPath, error) {
	if len(names) == 0 {
		return EvsTokenPath{}, nil
	}
	pathKey, err := self.path(ctx, epoch)
	if err != nil {
		return nil, err
	}
	return EvsPathTokens(pathKey, names)
}

// One path a read asks for: its plaintext and names, the version asked, and what the rounds named and learned of it
// (evs_epoch_read.go).
type evsReadPath struct {
	path  string
	names [][]byte
	// A private file read keeps the exact wire statement for proofs but can release its decoded envelope.
	wireOnly bool
	// 0 the newest version, else that older version; the ref version its push committed at when known (history's
	// prev_commit_version), and the push the newer version names as its predecessor, which E4 reads
	version       uint64
	commitVersion uint64
	prevPushId    []byte
	// its token path in the current epoch, and the epochs and token paths the last round named it in
	current    EvsTokenPath
	epochs     []uint64
	epochPaths []*protocol.EvsSourcePath
	named      map[uint64]bool
	record     *EvsReadRecord
	// the floor the call gathered, 0 none
	floor uint64
	// the floor an earlier read of the same walk gathered, 0 none: a removed path has no record to keep it
	walkFloor uint64
	// epochs the verifier needs proofs in, asked once more
	more      []uint64
	moreAsked bool
	// the reads again that a drop's body left out of a reply asked (EvsSettings.DropBodyReadCount)
	dropReads int
	// the head version of the parent listing used for this path, zero when none was needed
	lookupVersion uint64
	// asked for with the path's newest version, nil for nothing (evs_read_along.go)
	along *evsAlong
	// the reply as verified, or the absence a lookup settled with no token of the path sent
	verified *EvsVerifiedPath
	settled  *EvsVerifiedPath
	// a deposit's or the erasure ref's entry, named by its random id in token's place, on a ref that stays at epoch 1
	// (evsEpochExempt): no names, record, floor or lookup
	token EvsTokenPath
}

// What one verified read gives its caller.
type evsReadResult struct {
	refId   Id
	head    *EvsVerifiedHead
	keys    *evsReadKeys
	paths   []*evsReadPath
	replies []*EvsVerifiedPath
	objects *evsReadObjects
	// set only by the config head reader at an anchor (QD-814; evs_config_head.go), for the config repo its trusted
	// genesis names, whose kind no read receipt covers: its content is decrypted without asking the receipt gate,
	// which asks a verified state that a reader starting at a base does not hold yet
	receiptExempt bool
	// For a verified search index file the gate receipts its plaintext SHA-256. Other reads name their locators.
	searchReceipt *[sha256.Size]byte
	mailSegment   bool
	exportPath    string
	// set only by a read of several files together (evs_read_together.go): the repo's erasures as one look read them for
	// all of its files, nil for a look of the file's own, and the segment ranges and slots its cache has kept already
	erasures   evsReadErasures
	keptRanges map[string]bool
	keptSlots  map[string]bool
	// set only by ReadHead and ReadVersion (EvsReadArgs.MaxByteCount): a file past it by its sealed size is refused
	// before its chain is read, 0 for any size
	maxByteCount int64
	// set only by ReadHead and ReadVersion: the content may be another caller's work (evsReadSharing), and keepsObjects
	// says the caller keeps the sealed ranges after, so they come with it
	shares       bool
	keepsObjects bool
	// set only by ReadHead and ReadVersion: keeps the version the read released for this device's searches
	// (evs_search_text.go), nil where none confirms against it
	searchText func(version uint64, content *Blob)
	// evsReadReply.takesWritesMs of the round that answered
	takesWritesMs uint64
	// set only by a read from this device's cache, which keeps a version with its push's provenance
	provenanceRead bool
	provenance     *EvsPushProvenance
}

// One round's reply: its parts as they arrived and their objects, its head verified but not pinned, and the ref pin
// it read from, which a path with no record is walked from (DESIGN-DETAILS 9.2.4's pin(X)).
type evsReadRound struct {
	reply         *evsReadReply
	objects       *evsReadObjects
	head          *EvsVerifiedHead
	keys          *evsReadKeys
	refPinVersion uint64
}

// Reads paths of a ref at version (0 the newest), each by DESIGN-DETAILS 9.2.4's loop (evs_epoch_read.go): verifies
// the head and every path, checks the read records, pins the head and raises the records, all before the caller
// decrypts anything. A path's own failure fails the read: the caller asked for it.
func (self *EvsRepo) read(ctx context.Context, refId Id, paths []string, version uint64, fresh bool) (*evsReadResult, error) {
	// A single private path uses the exact bytes for proofs, provenance and holder caching.
	// Plans that can return an EvsGitHeadMovedError call readWithin directly and keep both forms.
	if len(paths) == 1 {
		path := &evsReadPath{path: paths[0], version: version, wireOnly: true}
		return self.readPaths(ctx, refId, []*evsReadPath{path}, fresh)
	}
	return self.readWithin(ctx, refId, paths, version, fresh, nil)
}

// read, the result's blobs in budget, a write's one (owner decision 815), nil for one of the read's own.
func (self *EvsRepo) readWithin(ctx context.Context, refId Id, paths []string, version uint64, fresh bool, budget *BlobBudget) (*evsReadResult, error) {
	readPaths := make([]*evsReadPath, 0, len(paths))
	for _, path := range paths {
		readPaths = append(readPaths, &evsReadPath{path: path, version: version})
	}
	return self.readPathsWithin(ctx, refId, readPaths, fresh, budget)
}

// One round: the request naming each path in the epochs the loop chose, its framed reply, asked again fresh where
// evs's cache served a head below this device's own last push (postReadSeeingOwnPushes), and the head's check from
// the pin, or from the oldest read record's pin of the paths asked, so every statement since is walked. The paths'
// checks, the pin and the records are the loop's. The reply's blobs are in budget, nil for one of the reply's own.
func (self *EvsRepo) readRound(ctx context.Context, refId Id, keys *evsReadKeys, paths []*evsReadPath, fresh bool, budget *BlobBudget) (*evsReadRound, error) {
	return self.readRoundFromPin(ctx, refId, keys, paths, fresh, true, budget)
}

// readRound, taking a head below the pin under the ref's EvsReseed at most once (reseed): the round after one reads
// from the lowered pin, fresh, and refuses a head below that. The round asks at the pin it holds now, which its answer
// is judged against whatever another read of this client raises meanwhile (VerifyHead; evs_pin_store.go's header).
func (self *EvsRepo) readRoundFromPin(ctx context.Context, refId Id, keys *evsReadKeys, paths []*evsReadPath, fresh bool, reseed bool, budget *BlobBudget) (*evsReadRound, error) {
	fromVersion := uint64(0)
	fromChain := EvsChainStart(self.repoId, refId)
	ask, err := self.client.pins.ask(self.repoId, refId)
	if err != nil {
		return nil, err
	}
	pin, pinned := ask.pin, ask.pin != nil
	refPinVersion := uint64(0)
	if pinned {
		fromVersion, fromChain, refPinVersion = pin.Version, pin.Chain, pin.Version
	}
	for _, path := range paths {
		// a recorded path reads from its last read's pin, so every statement since is checked against it
		if path.record != nil && path.record.PinVersion < fromVersion && path.record.PinChain != nil {
			fromVersion, fromChain = path.record.PinVersion, *path.record.PinChain
		}
	}
	noticed := pinned && pin.Version < self.client.hintedVersion(self.repoId, refId)
	request := &protocol.EvsReadRequest{RefId: refId.Bytes(), PinVersion: fromVersion, Fresh: fresh}
	if reader := self.client.format2Reader(); reader != nil {
		// the DROP bodies this device holds checked, which evs sends none of again (DESIGN-DETAILS 10.2.3)
		request.HeldDrops = reader.heldDrops(self.client, self.repoId, refId)
	}
	for _, path := range paths {
		readPath := &protocol.EvsReadPath{TokenPaths: path.epochPaths, Version: path.version}
		if path.version != 0 {
			readPath.CommitVersion = path.commitVersion
		}
		request.Paths = append(request.Paths, readPath)
		if path.along != nil && len(request.Ranges)+len(path.along.ranges) <= EvsReadMaxRangeCount {
			request.Ranges = append(request.Ranges, path.along.ranges...)
			request.SlotIds = append(request.SlotIds, path.along.slotIds...)
		}
	}
	reply, objects, err := self.postReadSeeingOwnPushes(ctx, refId, ask, request, noticed, budget)
	if err != nil {
		return nil, err
	}
	if reseed && pinned && reply.head.GetVersion() < pin.Version {
		again, err := self.acceptReseedBelowPin(ctx, refId, pin, reply, fromVersion)
		if err != nil {
			objects.close()
			return nil, err
		}
		if again {
			// the pin now stands at the re-seeded head, or the head has passed the pin since: the round again, fresh,
			// since a head below the pin that was no reseed is a cached one, which asking from an older record's pin
			// may meet again
			objects.close()
			return self.readRoundFromPin(ctx, refId, keys, paths, true, false, budget)
		}
	}
	retain := evsKeepEnvelopes
	if len(paths) == 1 && paths[0].wireOnly {
		retain = evsKeepWire
	}
	head, err := self.verifyReplyHead(ctx, refId, reply, fromVersion, fromChain, ask, retain)
	if err != nil {
		objects.close()
		return nil, err
	}
	return &evsReadRound{
		reply: reply, objects: objects, head: head, keys: keys, refPinVersion: refPinVersion,
	}, nil
}

// POST .../read for one request of the ref's head, held to this device's own pushes (the file header's own pushes
// row): a reply to a request that was not fresh whose head is below what this device's reads of the ref are held to
// (evsClientEpochs.ownFloor) was served from evs's head cache before step 8 of this device's own push, and is asked
// for once more, request.Fresh set. A fresh request is never sent again. Nothing here judges a reply or notes what it
// shows: the reply keeps whether it was asked fresh and the version this device's push had committed at when it was
// sent, and the caller verifies it and only then notes its head (noteOwnPushesShown). The reply's blobs are in budget,
// nil for one of the reply's own.
//
// A caller that asks fresh is answered from this moment on, so by a request of its own. One whose request a hint sends
// past evs's head cache (noticed) asks only for what evs holds from the notice on, so the readers a notice wakes share
// one request (evs_read_shared.go's head row). ask is the pin the answer is judged against.
func (self *EvsRepo) postReadSeeingOwnPushes(ctx context.Context, refId Id, ask *evsPinAsk, request *protocol.EvsReadRequest, noticed bool, budget *BlobBudget) (*evsReadReply, *evsReadObjects, error) {
	epochs := self.client.epochs
	known := self.client.readKnown(self.repoId, refId, ask)
	committed, alone := known.committed, request.Fresh
	request.Fresh = request.Fresh || noticed
	reply, objects, err := func() (*evsReadReply, *evsReadObjects, error) {
		if sharing := self.client.sharing; sharing != nil && !alone {
			return sharing.reply(ctx, self, refId, request, known, budget)
		}
		return self.client.postReadKnowing(ctx, self.repoId, request, budget, &known)
	}()
	if err != nil {
		return nil, nil, err
	}
	if !request.Fresh && reply.head.GetVersion() < epochs.ownFloor(self.repoId, refId) {
		objects.close()
		request.Fresh = true
		committed = epochs.committedVersion(self.repoId, refId)
		if reply, objects, err = self.client.postReadKnowing(ctx, self.repoId, request, budget, &known); err != nil {
			return nil, nil, err
		}
	}
	reply.sentFresh, reply.sentCommitted = request.Fresh, committed
	return reply, objects, nil
}

// An ordinary private read uses the exact wire bytes of the version it was served, for alarms,
// provenance and holder caching. Checking every other change against the path needs its parsed
// push and changes alone (verifyUnchangedSince). Zero keeps every envelope's bytes, including on
// DROP replies that can identify a statement by body hash and on listings with multiple deltas.
// This hint never selects what to verify. A bogus commit still has to pass statementAt.
func (self *evsReadReply) singleWireVersion() uint64 {
	if len(self.paths) != 1 {
		return 0
	}
	path := self.paths[0]
	if path.GetState() != protocol.EvsReadPathState_EVS_READ_PATH_STATE_UNSPECIFIED ||
		path.GetRemoval() != nil || path.GetBase() != nil || len(path.GetDeltas()) != 0 ||
		path.GetDropVersion() != 0 || len(path.GetDropId()) != 0 || len(path.GetDropBody()) != 0 || len(path.GetDropStatement()) != 0 {
		return 0
	}
	return path.GetVersion().GetCommitVersion()
}

// VerifyHead over a reply of postReadSeeingOwnPushes, read from fromVersion and C there at the pin ask holds, and,
// the head verified, what it shows of this device's own pushes noted (noteOwnPushesShown).
func (self *EvsRepo) verifyReplyHead(ctx context.Context, refId Id, reply *evsReadReply, fromVersion uint64, fromChain [sha256.Size]byte, ask *evsPinAsk, retain evsWalkRetention) (*EvsVerifiedHead, error) {
	var wireVersion uint64
	if retain == evsKeepWire {
		wireVersion = reply.singleWireVersion()
	}
	head, err := self.client.verifier.verifyHead(ctx, &EvsHeadRead{
		RepoId:      self.repoId,
		RefId:       refId,
		Head:        reply.head,
		FromVersion: fromVersion,
		FromChain:   fromChain,
		Statements:  reply.statements,
		Behind:      reply.behind,
		ask:         ask,
	}, retain, wireVersion)
	if err != nil {
		return nil, err
	}
	if retain != evsKeepEnvelopes {
		// This private reply belongs to the round. Its remaining checks use the verified walk.
		reply.statements = nil
	}
	self.noteOwnPushesShown(refId, reply, head.Version, !head.Gap)
	return head, nil
}

// Notes what a reply of postReadSeeingOwnPushes shows of this device's own pushes once its head verified at version
// (the file header's own pushes row): VerifyHead's walk from the pin, or a reader's own walk to the head, passed it
// (walked), so the head is a writer's statement on the chain and not evs's word. A reply to a fresh request is noted
// against the version this device's push had committed at when it was sent, raised to the ref's pin as it now stands,
// the newest head this device verified (evsClientEpochs.noteFreshHead), so the floor never falls below what a verified
// head showed. Nothing else is noted: a reply that did not verify, which is never passed here, so one evs forged
// lowers no floor; a gap head past the catch-up budget, whose version and chain are evs's word; and a reply to a
// request that was not fresh, which its floor did not send below it.
func (self *EvsRepo) noteOwnPushesShown(refId Id, reply *evsReadReply, version uint64, walked bool) {
	if !reply.sentFresh || !walked {
		return
	}
	pin, pinned, err := self.client.pins.Pin(self.repoId, refId)
	if err != nil {
		// no pin to hold the floor to: nothing noted, which lowers nothing
		return
	}
	if pinned {
		version = max(version, pin.Version)
	}
	self.client.epochs.noteFreshHead(self.repoId, refId, reply.sentCommitted, version)
}

// A head served below this device's pin of the ref (§11.9's reader row; §11.13's re-seed row, §19.10): the shorter
// history a site loss left, which the device takes only under the ref's Signed EvsReseed, a repo admin's, naming
// exactly the head served (EvsVerifier.AcceptReseed). evs serves the statement after a head below the request's
// pin_version (QD-725), so a round that asked from an older path record's pin asks once more from the ref's. True
// when the caller is to read again: the pin stands lowered to the re-seeded head, kept as a loss, the ref's read
// records with it (QD-816), or the head has passed the pin while this asked. False with no statement or one that does
// not verify: nothing changed, and the caller's own check refuses the head and alarms, as it does without this.
func (self *EvsRepo) acceptReseedBelowPin(ctx context.Context, refId Id, pin *EvsPin, reply *evsReadReply, askedVersion uint64) (bool, error) {
	head, statement := reply.head, reply.reseed
	if statement == nil && askedVersion < pin.Version {
		again, objects, err := self.client.postRead(ctx, self.repoId, &protocol.EvsReadRequest{RefId: refId.Bytes(), PinVersion: pin.Version, Fresh: true})
		if err != nil {
			return false, err
		}
		objects.close()
		head, statement = again.head, again.reseed
		if pin.Version <= head.GetVersion() {
			return true, nil
		}
	}
	if statement == nil {
		return false, nil
	}
	if err := self.client.verifier.AcceptReseed(statement, self.repoId, refId, head); err != nil {
		if errors.Is(err, ErrEvsStatementRefused) {
			self.client.log.Warningf("[evs]the reseed served for repo %s ref %s is refused: %v", self.repoId, refId, err)
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// A read reply's parts as they arrived.
type evsReadReply struct {
	head       *protocol.EvsHeadSummary
	statements []*protocol.EvsReadStatement
	behind     uint64
	paths      []*protocol.EvsReadPathReply
	endpoint   *evsHttpEndpoint
	// EvsReadFrame.takes_writes_ms, the store's own unsigned word, 0 where it gave none.
	takesWritesMs uint64
	// The ref's Signed EvsReseed as evs keeps it, served after a head below the request's pin_version (§11.13;
	// QD-725); nil when the reply carried none. Unverified: EvsVerifier.AcceptReseed checks it. A merged ref's
	// EvsMoved, which the same frame carries with every head, is never left here (acceptMovedServed).
	reseed []byte
	// The exact moved witness verified from this reply, if it supplied one.
	moved []byte
	// the Signed EvsMoved as served, whether the reader took it or not (EvsRepo.MovedOwed)
	movedServed []byte
	// Set by postReadSeeingOwnPushes: whether the request this answers was sent fresh, and the version this device's
	// own push on the ref had committed at when it was, which the head is noted against only once it verifies
	// (EvsRepo.noteOwnPushesShown)
	sentFresh     bool
	sentCommitted uint64
}

// POST /evs/v1/repos/<id>/read, its frames read one at a time: the head first, then statements, paths and objects,
// each object's bytes into a blob as they come, the blobs in one budget of the reply's own.
func (self *EvsClient) postRead(ctx context.Context, repoId Id, request *protocol.EvsReadRequest) (*evsReadReply, *evsReadObjects, error) {
	return self.postReadWithin(ctx, repoId, request, nil)
}

// postRead, the reply's blobs in budget, a read's earlier rounds', nil for one of the reply's own. A merged ref's
// EvsMoved in the reply is kept as the ref's boundary here and taken off it (acceptMovedServed).
func (self *EvsClient) postReadWithin(ctx context.Context, repoId Id, request *protocol.EvsReadRequest, budget *BlobBudget) (*evsReadReply, *evsReadObjects, error) {
	return self.postReadKnowing(ctx, repoId, request, budget, nil)
}

// postReadWithin for a caller that judges the head against what it knew of the ref as it asked: known, nil for a caller
// that asked at no pin.
func (self *EvsClient) postReadKnowing(ctx context.Context, repoId Id, request *protocol.EvsReadRequest, budget *BlobBudget, known *evsReadKnown) (*evsReadReply, *evsReadObjects, error) {
	reply, objects, err := self.fetchReadWithin(ctx, repoId, request, budget)
	if err != nil {
		return nil, nil, err
	}
	if err := self.settleImportServed(ctx, repoId, request, reply, known); err != nil {
		objects.close()
		return nil, nil, err
	}
	return reply, objects, nil
}

// postReadWithin's request alone, which callers may share: each of them settles what its reply shows of an import itself
// (settleImportServed), before it takes the reply.
func (self *EvsClient) fetchReadWithin(ctx context.Context, repoId Id, request *protocol.EvsReadRequest, budget *BlobBudget) (*evsReadReply, *evsReadObjects, error) {
	reply, objects, err := self.sendReadResumed(ctx, &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/read",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(repoId) + "/read",
		repoId: repoId,
		role:   evsScopeRead,
		retry:  true,
	}, request, budget)
	if err != nil {
		return nil, nil, err
	}
	// a merged ref's EvsMoved is kept before anything walks the head it came with (acceptMovedServed)
	self.acceptMovedServed(repoId, request, reply)
	return reply, objects, nil
}

// Takes an import's older history where reply shows one, before a pin past it refuses the head (evs_imported.go), and
// sends the ERASEs again that are due. ctx is the caller's own: its deadline bounds the ask for the import, and its end
// says whose silence it was. known is postReadKnowing's. errEvsRoundStale where the reply's pin fell, or the client left
// its store.
func (self *EvsClient) settleImportServed(ctx context.Context, repoId Id, request *protocol.EvsReadRequest, reply *evsReadReply, known *evsReadKnown) error {
	fell, err := self.takeImportServed(ctx, repoId, request, reply, known)
	if err == nil && evsImportedErasuresAgain != nil {
		evsImportedErasuresAgain(ctx, self, repoId)
	}
	if err == nil && fell || errors.Is(err, ErrEvsReadStale) {
		return errEvsRoundStale
	}
	return err
}

// One read reply, whole, or an error with its blobs let go. onCut takes what came of an answer that was cut before that,
// and its error stands for the cut's.
func (self *EvsClient) readReplyWithin(response *evsHttpResponse, budget *BlobBudget, onCut func(objects *evsReadObjects) error) (*evsReadReply, *evsReadObjects, error) {
	objects := newEvsReadObjectsWithin(self, budget)
	reply := &evsReadReply{endpoint: response.endpoint}
	frames := NewEvsReadFrames(response.Body)
	// each object's body is in its blob before the next frame is read, so the frames lend it rather than copy it
	frames.borrowBodies = true
	for {
		frame, err := frames.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, ErrEvsReplyCut) {
				if cutErr := onCut(objects); cutErr != nil {
					err = cutErr
				}
			}
			objects.close()
			return nil, nil, err
		}
		if frame.GetHead() != nil {
			if reply.head != nil {
				objects.close()
				return nil, nil, fmt.Errorf("%w: a second head", ErrEvsReplyInvalid)
			}
			reply.head, reply.takesWritesMs = frame.GetHead(), frame.GetTakesWritesMs()
		}
		if frame.GetStatement() != nil {
			reply.statements = append(reply.statements, frame.GetStatement())
		}
		if frame.GetBehind() != 0 {
			reply.behind = frame.GetBehind()
		}
		if frame.GetPath() != nil {
			reply.paths = append(reply.paths, frame.GetPath())
		}
		if object := frame.GetObject(); object != nil && object.GetKind() == protocol.EvsReadObjectKind_EVS_READ_OBJECT_RESEED {
			// one frame, whole, within the statement's bound: never a blob, and never read as a path's object
			if reply.reseed != nil || object.GetMissing() || object.GetOffset() != 0 || len(object.GetBody()) == 0 ||
				frames.format.ReseedStatementMaxByteCount < len(object.GetBody()) {
				objects.close()
				return nil, nil, fmt.Errorf("%w: a reseed frame", ErrEvsReplyInvalid)
			}
			reply.reseed = bytes.Clone(object.GetBody())
		} else if object != nil {
			if err := objects.add(object); err != nil {
				objects.close()
				return nil, nil, err
			}
		}
	}
	if reply.head == nil {
		objects.close()
		return nil, nil, fmt.Errorf("%w: a read reply with no head", ErrEvsReplyInvalid)
	}
	// the last object's blob, its frames all read
	if err := objects.finish(); err != nil {
		objects.close()
		return nil, nil, err
	}
	return reply, objects, nil
}

// The field numbers a lent body is found at: EvsReadFrame's object and EvsReadObject's body.
// Resolve them on the first borrowed frame so a process that never reads EVS can leave its descriptor lazy.
var evsReadBodyFields = sync.OnceValues(func() (protowire.Number, protowire.Number) {
	object := (&protocol.EvsReadFrame{}).ProtoReflect().Descriptor().Fields().ByName("object").Number()
	body := (&protocol.EvsReadObject{}).ProtoReflect().Descriptor().Fields().ByName("body").Number()
	return object, body
})

// One protobuf field at the start of b: its number, its wire type, its bytes and its value's; false where it does not
// parse.
func evsWireField(b []byte) (protowire.Number, protowire.Type, []byte, []byte, bool) {
	number, wireType, tagLength := protowire.ConsumeTag(b)
	if tagLength < 0 {
		return 0, 0, nil, nil, false
	}
	valueLength := protowire.ConsumeFieldValue(number, wireType, b[tagLength:])
	if valueLength < 0 {
		return 0, 0, nil, nil, false
	}
	return number, wireType, b[:tagLength+valueLength], b[tagLength : tagLength+valueLength], true
}

// proto.Unmarshal of a read frame, but an object's body left in frameBytes rather than copied out
// (EvsReadFrames.borrowBodies): the frame's other fields unmarshal from a copy of them, its object's without the body,
// and the body, the last one as proto takes it, is its bytes in frameBytes. A frame with no body, or that does not
// parse, is proto.Unmarshal's.
func evsUnmarshalReadFrameBorrowing(frameBytes []byte, frame *protocol.EvsReadFrame) error {
	frameObject, objectBody := evsReadBodyFields()
	var rest, body []byte
	lending := false
	for at := 0; at < len(frameBytes); {
		number, wireType, field, value, ok := evsWireField(frameBytes[at:])
		if !ok {
			return proto.Unmarshal(frameBytes, frame)
		}
		object := number == frameObject && wireType == protowire.BytesType
		if object && !lending {
			// the fields before the first object, as they came
			rest, lending = append([]byte{}, frameBytes[:at]...), true
		}
		at += len(field)
		if !lending {
			continue
		}
		if !object {
			rest = append(rest, field...)
			continue
		}
		objectBytes, _ := protowire.ConsumeBytes(value)
		kept := []byte{}
		for 0 < len(objectBytes) {
			objectNumber, objectWireType, objectField, objectValue, ok := evsWireField(objectBytes)
			if !ok {
				return proto.Unmarshal(frameBytes, frame)
			}
			objectBytes = objectBytes[len(objectField):]
			if objectNumber == objectBody && objectWireType == protowire.BytesType {
				body, _ = protowire.ConsumeBytes(objectValue)
			} else {
				kept = append(kept, objectField...)
			}
		}
		rest = protowire.AppendBytes(protowire.AppendTag(rest, frameObject, protowire.BytesType), kept)
	}
	if body == nil {
		return proto.Unmarshal(frameBytes, frame)
	}
	if err := proto.Unmarshal(rest, frame); err != nil {
		return err
	}
	frame.Object.Body = body
	return nil
}

// The ref's path epoch as the last verified head gave it, nil when this client has read none.
func (self *EvsClient) refEpoch(repoId Id, refId Id) *protocol.EvsPathEpoch {
	if state := self.refEpochState(repoId, refId); state != nil {
		return state.epoch
	}
	return nil
}

// Reads the newest committed version of a file, or an older one (args.Version), verified and pinned, then
// reconstructed, its oid checked, and only then written to out (§11.7's reconstruction row); one past
// args.MaxByteCount by its sealed size is refused, ErrEvsReadTooLarge, before it is read. A versionless file
// replaced mid-read is read again from the new head (§18.5), a fresh one, at most
// EvsSettings.ReadReplacedRestartCount times; an older version that was replaced answers ErrEvsCollected.
func (self *EvsRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if args != nil {
		if err := self.checkThreadArchive(ctx, args.Path); err != nil {
			return nil, err
		}
	}
	return self.readHeadContent(ctx, args, out, false)
}

// Internal mailbox readers use the original bytes of an i/ segment for row offsets,
// append and re-checkpoint. All public reads check the segment before releasing it.
func (self *EvsRepo) readHeadContent(ctx context.Context, args *EvsReadArgs, out io.Writer, mailSegment bool) (*EvsFileInfo, error) {
	if _, err := self.listenersRepoState(); err != nil {
		return nil, err
	}
	refId, err := self.resolveRefId(ctx, args.RefName, args.RefId)
	if err != nil {
		return nil, err
	}
	observe := self.searchReadObserver(args)
	out, opened := self.searchOpenedReader(refId, args, out)
	fresh := args.Fresh
	for restartCount := 0; ; restartCount += 1 {
		// nothing reaches out before a version's content is whole and checked, so a failed pass wrote none of it
		info, err := self.readFile(ctx, refId, args, fresh, out, mailSegment)
		if args.Version != 0 || !errors.Is(err, ErrEvsCollected) {
			if err == nil && info != nil {
				self.client.notePushTime(self.repoId, info.Time)
				if observe != nil {
					observe(info)
				}
			}
			if err == nil && info != nil && opened != nil {
				opened(info)
			}
			return info, err
		}
		if self.client.settings.ReadReplacedRestartCount <= restartCount {
			return nil, fmt.Errorf("%w: %d times", ErrEvsReplacedMidRead, restartCount+1)
		}
		fresh = true
	}
}

// One pass of ReadHead: the file at args.Version on a head read fresh or not. Where the store's holder is another
// device it could not reach, the cache answers, or the pass waits for the holder (evsReadOffline).
func (self *EvsRepo) readFile(ctx context.Context, refId Id, args *EvsReadArgs, fresh bool, out io.Writer, mailSegment bool) (*EvsFileInfo, error) {
	info, err := self.readFileOnline(ctx, refId, args, fresh, out, mailSegment)
	if offline, ok := EvsHolderOfflineOf(err); ok && evsReadOffline != nil {
		return evsReadOffline(ctx, self, refId, args, fresh, out, mailSegment, offline)
	}
	return info, err
}

// readFile from the store. A pass whose version's content went stale, the ref's pin having fallen since its head was
// read, wrote nothing to out: the file is read again, fresh, its head judged against the pin as it then stands, at most
// EvsSettings.ReadStaleRetryCount times before this answers ErrEvsReadStale (errEvsRoundStale).
func (self *EvsRepo) readFileOnline(ctx context.Context, refId Id, args *EvsReadArgs, fresh bool, out io.Writer, mailSegment bool) (*EvsFileInfo, error) {
	for staleCount := 0; ; staleCount += 1 {
		info, err := self.readFileOnce(ctx, refId, args, fresh, out, mailSegment)
		if !errors.Is(err, errEvsRoundStale) || self.client.settings.ReadStaleRetryCount <= staleCount {
			return info, err
		}
		fresh = true
	}
}

// readFileOnline's one pass: a version verified and reconstructed, and kept in the cache where the store is another
// device's (evsReadCache).
func (self *EvsRepo) readFileOnce(ctx context.Context, refId Id, args *EvsReadArgs, fresh bool, out io.Writer, mailSegment bool) (*EvsFileInfo, error) {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	initialView, err := self.listenersRepoState()
	if err != nil {
		return nil, err
	}
	listeners := initialView != nil
	if listeners {
		if err := self.checkListenersRepoRead(ctx, refId, args); err != nil {
			return nil, err
		}
	}
	ruled, err := self.prefixRuled()
	if err != nil {
		return nil, err
	}
	var keep evsReadCacheFunction
	if !listeners && ruled == nil && evsReadCache != nil {
		keep = evsReadCache(self)
	}
	keepText := self.searchTextKeeper(refId, args.Path)
	result, err := self.read(ctx, refId, []string{args.Path}, args.Version, fresh)
	if err != nil {
		return nil, err
	}
	takesWritesMs := result.takesWritesMs
	if args.takesWritesMs != nil {
		*args.takesWritesMs = takesWritesMs
	}
	walk := &evsPrefixRead{}
	if ruled != nil && args.Version == 0 {
		// the effective version: evs's newest one this device does not ignore (DESIGN-DETAILS 16.2.5)
		if result, walk, err = ruled.effective(ctx, self, args.Path, result); err != nil {
			return nil, err
		}
	}
	defer result.objects.close()
	if entry := result.replies[0].Entry; args.Version != 0 && entry != nil && entry.GetVersion() != args.Version {
		// evs answers a number the path holds no version at with its newest version below it (§11.9's reply row;
		// owner decision 380): there is none at the number asked
		return nil, ErrEvsPathAbsent
	}
	if ruled != nil && args.Version != 0 {
		// a version asked for by number that this device ignores is not shown
		ignored, err := ruled.ignored(ctx, self, result, 0)
		if err != nil {
			return nil, err
		}
		if ignored {
			return nil, &EvsPrefixRuleError{Detail: EvsPrefixDetailRefused, Path: args.Path}
		}
	}
	verified := result.replies[0]
	view, err := self.listenersRepoState()
	if err != nil {
		return nil, err
	}
	if listeners || view != nil {
		keep = nil
		if view == nil {
			return nil, ErrEvsNoConfig
		}
		if !listeners {
			if err := self.checkListenersRepoRead(ctx, refId, args); err != nil {
				return nil, err
			}
		}
		if err := checkListenersRepoReadVersion(view, self.repoId, args.Path, verified, self.client.clock.Now()); err != nil {
			var signerId *Id
			if statement := listenersRepoReadStatement(verified); statement != nil {
				if id, err := IdFromBytes(statement.Push.GetSignerSidecarId()); err == nil {
					signerId = &id
				}
			}
			self.client.alarm(self.repoId, refId, SidecarEvsAlarmTamper, args.Path, signerId)
			return nil, err
		}
		// An older list may name what its person has hidden since. The keeping of versionless versions drops it a while
		// after the newer one lands (DESIGN-COMPUTE.md §26.6), and a reader that asks for it by number gets nothing before.
		if args.Version != 0 && verified.Entry != nil {
			return nil, fmt.Errorf("%w: a listeners file is read at its newest version alone", ErrEvsCollected)
		}
	}
	switch {
	case verified.Base != nil:
		return nil, ErrEvsOverlayBase
	case verified.Removal != nil, verified.Absent:
		return nil, ErrEvsPathAbsent
	case verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE):
		return nil, errEvsReadFolder
	}
	result.mailSegment = mailSegment
	result.maxByteCount = args.MaxByteCount
	// a version under prefix rules or a listeners repo's is held to more than its entry, and a mail segment's original
	// bytes go to the mailbox's own readers alone
	result.shares = !mailSegment && !listeners && view == nil && ruled == nil
	result.keepsObjects = keep != nil
	if !listeners && view == nil {
		result.searchText = keepText
	}
	if !args.Provenance || evsProvenanceRead == nil {
		info, err := self.reconstruct(ctx, result, verified, out)
		if err != nil {
			return nil, err
		}
		info.Path = args.Path
		info.IgnoredAbove, info.RuleState = walk.ignoredAbove, walk.state
		if keep != nil {
			keep(ctx, result, verified, args, info)
		}
		return info, nil
	}
	// A search sink can require durable marks before body reconstruction.
	// Obtain only the sealed metadata after its own receipt gate. Ordinary
	// reads keep their existing order and size checks.
	info := evsFileInfoOf(result.refId, result.head, verified)
	gate, early := out.(interface {
		admitEvsContent(context.Context, *EvsFileInfo) error
	})
	if early {
		if err := self.client.preDecrypt(ctx, self.repoId, result.refId, nil); err != nil {
			return nil, err
		}
		if info.Provenance, err = evsProvenanceRead(ctx, self, result, verified); err != nil {
			return nil, err
		}
		if err := gate.admitEvsContent(ctx, info); err != nil {
			return nil, err
		}
	}
	content, fields, oid, err := self.reconstructContent(ctx, result, verified, nil)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	if !early {
		if info.Provenance, err = evsProvenanceRead(ctx, self, result, verified); err != nil {
			return nil, err
		}
	}
	if err := self.checkMailRead(ctx, result, verified, content); err != nil {
		return nil, err
	}
	if _, err := self.client.http.endpointFor(ctx); err != nil {
		return nil, err
	}
	if _, err := io.Copy(out, content.Reader()); err != nil {
		return nil, err
	}
	if result.searchText != nil {
		result.searchText(info.Version, content)
	}
	info.Mode, info.GitOid, info.Size = fields.GetMode(), oid, fields.GetSize()
	info.Path = args.Path
	info.IgnoredAbove, info.RuleState = walk.ignoredAbove, walk.state
	if keep != nil {
		keep(ctx, result, verified, args, info)
	}
	return info, nil
}

// A file past what a read takes, with what was learned of it before any of its content was read: its version and its
// size. It is ErrEvsReadTooLarge.
type EvsReadTooLargeError struct {
	Info *EvsFileInfo
	text string
}

// The message as the read that refused it wrote it, with both sizes.
func (self *EvsReadTooLargeError) Error() string { return self.text }

// So that errors.Is finds ErrEvsReadTooLarge.
func (self *EvsReadTooLargeError) Unwrap() error { return ErrEvsReadTooLarge }

// The file info a verified version gives, before its sealed fields are opened.
func evsFileInfoOf(refId Id, head *EvsVerifiedHead, verified *EvsVerifiedPath) *EvsFileInfo {
	push := verified.Statement.Push
	info := &EvsFileInfo{
		RefId:         refId,
		Version:       verified.Entry.GetVersion(),
		CommitVersion: verified.CommitVersion,
		Time:          evsTime(verified.Entry.GetTimeMs()),
		Kind:          protocol.EvsEntryKind(verified.Entry.GetKind()),
		HeadVersion:   head.Version,
		headChain:     head.Chain,
		Versioning:    verified.Entry.GetVersioning(),
	}
	info.PushId, _ = IdFromBytes(push.GetPushId())
	info.SignerSidecarId, _ = IdFromBytes(push.GetSignerSidecarId())
	info.ClientId, _ = IdFromBytes(push.GetClientId())
	if verified.Drop != nil {
		// a dropped version reads no content (evs_reconstruct.go), so only a pending one reaches a caller with it
		drop := *verified.Drop
		info.Drop = &drop
	}
	return info
}

// A merged ref's Signed EvsMoved, which evs keeps at reseed/<repo>/<ref> and serves in the reseed frame with every head
// (§11.13.1's boundary row): checked and kept as the ref's boundary (EvsVerifier.AcceptMoved), then taken off the
// reply, so the reseed row never reads it as an EvsReseed. Every read of a head passes here (fetchReadWithin), a
// path's, a directory's, an epoch map's, an export's and the mirror's, so whichever read meets the ref first after a
// start keeps its boundary before anything walks. The bytes already kept for the ref are not checked again. One that
// does not verify is warned of and dropped: the history below it is then judged as any, and refuses where its pins
// lie in another log.
func (self *EvsClient) acceptMovedServed(repoId Id, request *protocol.EvsReadRequest, reply *evsReadReply) {
	if reply.reseed == nil || !EvsSignedIsMoved(reply.reseed) {
		return
	}
	moved := reply.reseed
	reply.reseed, reply.movedServed = nil, moved
	refId, err := IdFromBytes(request.GetRefId())
	if err != nil || self.verifier == nil {
		return
	}
	if kept := self.MovedBoundary(repoId, refId); kept != nil && bytes.Equal(kept.Signed, moved) {
		reply.moved = moved
		return
	}
	if _, err := self.verifier.AcceptMoved(moved, repoId, refId); err != nil {
		self.log.Warningf("[evs]the EvsMoved served for repo %s ref %s is refused: %v", repoId, refId, err)
	} else {
		reply.moved = moved
	}
}
