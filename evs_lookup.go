//go:build !ios_extension

// §16.6's evs effects (D-MCP-11, AU1-AU4; §11.20; EVS1-M3-01): an O-tier evs_write or evs_delete of an agent-config
// file, and any other outward action whose effect is a write on evs (mail_alias_delete's mailcfg record removal), is
// idempotent through the path's own versions rather than a key evs keeps, since §11.20's per-path version, signer and
// git oid answer Lookup:
//
//	lookup   the path's first version after the action's base_version, read fresh and walked back from its newest
//	         across each creation into the life before it (History; owner decision 380, QD-888): versions only rise
//	         (a write is v + 1, a removal the version past the one it removes, a creation max(its push's base, a
//	         standing removal's) + 1, I-EVS-8), so it is the smallest the walk sees above base_version, in whichever
//	         life, however often the path was removed and made again since. base_version is the path's newest version
//	         as the action read it, a standing file's or a removal's, 0 for a path evs showed nothing of. Found when
//	         this sidecar signed that version and it is the action's (its content, or for a delete a removal); other
//	         when anything else holds it, so the action's push, which evs holds to base_version (5g), can never
//	         commit; none while the path's newest is still base_version
//	nothing  a base_version of 0 places the action's read among none of the path's lives, any of which it may not
//	         have seen (a removal whose marker a collection took reads as nothing, QD-879), so a life older than the
//	         newest cannot be told from one made after the read: the action, a creation, is judged at the newest
//	         life's creation alone, and the walk stops there. A life this sidecar created and that was removed and made
//	         again by another since reads other, never found for an earlier action's equal write
//	unread   a walk that stops below a creation or a removal evs could not read (History's BelowUnknown) before it
//	         reached base_version leaves the first version unknown
//	effect   EvsWriteEffect pushes only while Lookup finds none, and looks again after any refusal: found is done,
//	         other is not_done, and none after a refusal that refused every attempt for good (an evs refusal that is
//	         not a 429 or a 503, or a refusal before anything was sent) is not_done too; anything that leaves an
//	         attempt's outcome open leaves the use uncertain, and a retry of the action completes it
//	modes    a file-mode ref through WritePaths with base_version as its CAS (EvsPathWrite.IfBaseVersion); a git-mode
//	         ref, which Write answers EVS_GIT_REF, through the local tier's WriteAtTip (evs_local_write.go), a client
//	         with no local tier answering EVS_GIT_REF
//	run      the effect's push seals the run's tainted bit and the agent it is made for in its provenance, on either ref
//	         mode (EvsWriteEffect.Tainted, AgentId; §11.6's Records, §16.5's evs_write row; QD-851), as the caller read
//	         them when the action was asked; Lookup compares neither, since a version is the action's by its signer and
//	         content alone
//	restart  NewEvsEffectLookup reads only the stored CanonicalAction (repo_id, path, content_sha256, base_version) and
//	         the write queue's entry under the use's effect key, so a restart reconciles a reserved use with no caller
//	         alive; none is uncertain there, since an attempt the last run sent may still commit
//	queue    on Community, where another device holds the store (§11.11's queue row; D-MCP-36; §16.6's step 5): the
//	         effect writes through Write under its use's effect key (EvsWriteArgs.EffectKey, the key in hex), so a push
//	         made while the holder is away, or behind a change made before it, waits in the write queue held to
//	         base_version, and Run answers *EvsEffectQueuedError, the use uncertain until Lookup finds it delivered. Run
//	         and the restart's Lookup ask QueueLookup first: waiting is uncertain; committed is done at the version
//	         delivery committed; a conflict or a refusal is not_done unless the path's history shows the action's
//	         version after all, an earlier attempt of the use having committed before the queued push met it as a
//	         conflict. A history the holder's absence refuses (EVS_HOLDER_OFFLINE) leaves the push to the queue. A run
//	         with no key, a standing grant's, sends nothing while the holder is away (not_done), and the spend refuses
//	         an effect whose holder is away before its Reserve (HolderAway; record_gate_spend.go's step 3). Elsewhere,
//	         hosted, on an island and on the holder, nothing queues and the effect writes through WritePaths
//
// §16.6 says "with content_sha256", which format 1 seals only for versionless files (format 2's): a format-1 version's
// sealed fields hold its git oid. So a live effect, and WriteAtTip, which hold the content, compare its oid with the
// oid in the version's authenticated sealed fields, fetching none of the version's content (owner decision 815): the
// fields are sealed under keys evs never holds, so evs can no more pass another version off as this one than it could
// serve other bytes for it, and the write is confirmed without a second download. A restart's Lookup, which holds only
// the stored action, reads the version and compares SHA-256 of its bytes. The action names no ref: §16.2's tools write
// main, and an effect may name another.
//
// An effect and WriteAtTip take a file's content as a reader at any offset with its size (BlobSource), never its bytes
// whole, and read it as often as they need: once for its oid, and again for each write or try (owner decision 815).
//
// On every leg but the ios_extension legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A Lookup that names no path, both or neither of a write's content hashes, or content for a removal, or a stored
	// action that is not an evs effect's.
	ErrEvsLookupInvalid = errors.New("evs: lookup invalid")
	// Lookup cannot tell whose the path's first version after base_version is: its removal's marker is gone, the
	// walk passed LookupVersionCount, or evs could not read below a creation or removal it reached. The use it
	// reconciles stays uncertain.
	ErrEvsLookupUnknown = errors.New("evs: the first version after base_version cannot be read")
	// A git-mode write the local tier refused for good: the tip moved on each of WriteAtTipTryCount tries, or the
	// receive path refused the update with no attempt of it left open.
	ErrEvsGitWriteRefused = errors.New("evs: the local tier refused the git-mode write")
	// A git-mode write whose push may yet commit: the receive path answered `remote outcome pending`, which the
	// history resolves.
	ErrEvsGitOutcomePending = errors.New("evs: the git-mode write's outcome is pending")
	// An effect's push waits in the write queue under its use's effect key (the file header's queue row): what an
	// *EvsEffectQueuedError matches. The use stays uncertain until Lookup finds it delivered.
	ErrEvsEffectQueued = errors.New("evs: the effect's push waits in the write queue")
)

// An effect's push the write queue holds (the file header's queue row): its queue_id and the queue's count, which
// §16.5's queued answer carries.
type EvsEffectQueuedError struct {
	Queued EvsQueued
}

// ErrEvsEffectQueued and the queue_id, nothing of the path's (I-13).
func (self *EvsEffectQueuedError) Error() string {
	return fmt.Sprintf("%s: queued:%s", ErrEvsEffectQueued, self.Queued.QueueId)
}

// ErrEvsEffectQueued.
func (self *EvsEffectQueuedError) Unwrap() error {
	return ErrEvsEffectQueued
}

// The *EvsEffectQueuedError err holds, and false for any other error.
func EvsEffectQueuedOf(err error) (*EvsEffectQueuedError, bool) {
	var queued *EvsEffectQueuedError
	if errors.As(err, &queued) {
		return queued, true
	}
	return nil, false
}

// What Lookup looks for: one write or removal of a path made on base_version.
type EvsLookupArgs struct {
	// The ref's name bytes, nil for main.
	RefName []byte
	Path    string
	// The path version the action was made on, §16.2's base_version: 0 for a path read as absent.
	BaseVersion uint64
	// The push that made base_version's version, as the action's caller read it, nil where it named none: a path that
	// stands at base_version by another push was never at the action's base, and reads other.
	BasePushId *Id
	// A removal (evs_delete); else a write, whose content one of the two hashes names: its git blob oid, which the
	// version's sealed fields answer with none of its content read (owner decision 815), or SHA-256 of its bytes, the
	// stored action's content_sha256, which reads the version.
	Remove        bool
	GitOid        *EvsGitOid
	ContentSha256 []byte
}

// What Lookup found.
type EvsLookupState int

const (
	// The path stands at base_version still: nothing after it.
	EvsLookupNone EvsLookupState = iota + 1
	// The first version after base_version is this sidecar's, with the action's content or its removal.
	EvsLookupFound
	// The first version after base_version is not the action's, or the path stands where base_version never was:
	// the action's push can never commit.
	EvsLookupOther
)

// What Lookup found, and the version it found it at.
type EvsLookupResult struct {
	State EvsLookupState
	// The first version after base_version, for found and other.
	Version *EvsHistoryVersion
	// The ref's head the walk read.
	HeadVersion uint64
}

// The effect's reference a found version gives: its push id and the path's version.
func (self *EvsLookupResult) EffectRef() []byte {
	if self.State != EvsLookupFound || self.Version == nil {
		return nil
	}
	return EvsEffectRef(self.Version.PushId, self.Version.Version)
}

// An evs effect's reference, opaque to the gate: the push id, then the path version, big-endian.
func EvsEffectRef(pushId Id, pathVersion uint64) []byte {
	effectRef := make([]byte, 0, len(pushId)+8)
	effectRef = append(effectRef, pushId[:]...)
	return binary.BigEndian.AppendUint64(effectRef, pathVersion)
}

// The push id and path version of an EvsEffectRef.
func ParseEvsEffectRef(effectRef []byte) (Id, uint64, error) {
	if len(effectRef) != len(Id{})+8 {
		return Id{}, 0, fmt.Errorf("%w: an effect reference of %d bytes", ErrEvsLookupInvalid, len(effectRef))
	}
	pushId, err := IdFromBytes(effectRef[:len(Id{})])
	if err != nil {
		return Id{}, 0, err
	}
	return pushId, binary.BigEndian.Uint64(effectRef[len(Id{}):]), nil
}

// Finds the path's first version after args.BaseVersion and whether it is the effect args names: see the file header.
// Where the ref's pin fell before the content of the version found was read, that version may be of a history lost, and
// the path is looked up again from its head, at most EvsSettings.ReadStaleRetryCount times (errEvsRoundStale). A path
// that stands at base_version by another push than args names, or then than the first walk found, was never at the
// action's base: other.
func (self *EvsRepo) Lookup(ctx context.Context, args *EvsLookupArgs) (*EvsLookupResult, error) {
	base := &evsLookupBase{}
	if args != nil {
		base.pushId = args.BasePushId
	}
	for staleCount := 0; ; staleCount += 1 {
		result, err := self.lookupOnce(ctx, args, base)
		if !errors.Is(err, errEvsRoundStale) || self.client.settings.ReadStaleRetryCount <= staleCount {
			return result, err
		}
	}
}

// The push that made the path's version at base_version, as the lookup's caller names it, else as a Lookup's first walk
// that met it found it; nil until then.
type evsLookupBase struct {
	pushId *Id
}

// Lookup's one walk, its head read past evs's head cache.
func (self *EvsRepo) lookupOnce(ctx context.Context, args *EvsLookupArgs, base *evsLookupBase) (*EvsLookupResult, error) {
	if args != nil {
		if err := self.checkThreadArchive(ctx, args.Path); err != nil {
			return nil, err
		}
	}
	if err := self.checkListenersGenericView(); err != nil {
		return nil, err
	}
	switch {
	case args == nil || args.Path == "":
		return nil, fmt.Errorf("%w: no path", ErrEvsLookupInvalid)
	case args.Remove && (args.GitOid != nil || args.ContentSha256 != nil):
		return nil, fmt.Errorf("%w: content for a removal", ErrEvsLookupInvalid)
	case !args.Remove && (args.GitOid == nil) == (args.ContentSha256 == nil):
		return nil, fmt.Errorf("%w: a write names its content by one hash", ErrEvsLookupInvalid)
	case args.ContentSha256 != nil && len(args.ContentSha256) != sha256.Size:
		return nil, fmt.Errorf("%w: a content hash of %d bytes", ErrEvsLookupInvalid, len(args.ContentSha256))
	}
	refName := args.RefName
	if refName == nil {
		refName = EvsMainRefName
	}
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	result := &EvsLookupResult{}
	// the walk from the newest version down, across each creation: versions only rise (I-EVS-8), so the smallest it
	// sees above base_version is the first after it; it stops at or below base_version, below the path's first
	// creation, or at version 1, and under base_version 0 at the newest life's creation (see the file header)
	var first *EvsHistoryVersion
	var last *EvsHistoryVersion
	version := uint64(0)
	walked := 0
	newest := uint64(0)
	reached := false
	unread := false
	otherBase := false
	for {
		history, err := self.History(ctx, &EvsReadArgs{
			RefName: refName, Path: args.Path, Version: version, Fresh: version == 0, NewestLife: args.BaseVersion == 0,
		})
		if evsHistoryBelowUnread(last, err) {
			unread = true
			break
		}
		if errors.Is(err, ErrEvsPathAbsent) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(history.Versions) == 0 {
			break
		}
		if result.HeadVersion == 0 {
			result.HeadVersion = history.HeadVersion
		}
		if newest == 0 {
			newest = history.Versions[0].Version
		}
		for _, read := range history.Versions {
			if args.BaseVersion != 0 && read.Version <= args.BaseVersion {
				if read.Version == args.BaseVersion {
					if base.pushId == nil {
						base.pushId = &read.PushId
					}
					otherBase = *base.pushId != read.PushId
				}
				reached = true
				break
			}
			first = read
			if args.BaseVersion == 0 && read.Created {
				reached = true
				break
			}
		}
		walked += len(history.Versions)
		last = history.Versions[len(history.Versions)-1]
		if history.BelowUnknown {
			unread = !reached
			break
		}
		// History stops short of its count only below the path's first creation, at version 1, or at an alarm
		if reached || len(history.Versions) < self.client.settings.HistoryVersionCount || last.Version <= 1 {
			break
		}
		if self.client.settings.LookupVersionCount <= walked {
			return nil, fmt.Errorf("%w: past %d versions", ErrEvsLookupUnknown, walked)
		}
		version = last.Version - 1
	}
	switch {
	case newest == 0 && args.BaseVersion == 0:
		// evs shows nothing of the path: nothing after a base of none
		result.State = EvsLookupNone
		return result, nil
	case newest == 0:
		// a path that stood at base_version reads absent with no removal: whose its removal was is gone
		return nil, fmt.Errorf("%w: the path's removal is no longer shown", ErrEvsLookupUnknown)
	case unread:
		return nil, fmt.Errorf("%w: evs could not read below version %d", ErrEvsLookupUnknown, last.Version)
	case otherBase:
		// the history the action's base was of went as the path was looked up, and another push made that version since
		result.State, result.Version = EvsLookupOther, first
		return result, nil
	case first == nil && newest == args.BaseVersion:
		result.State = EvsLookupNone
		return result, nil
	case first == nil:
		// versions never go back (I-EVS-8): the action names a version past the path's newest, which it never stood at
		result.State = EvsLookupOther
		return result, nil
	}
	result.Version = first
	result.State = EvsLookupOther
	identity := self.client.args.Identity()
	if identity == nil {
		return nil, fmt.Errorf("%w: the sidecar identity is unavailable", ErrEvsLookupUnknown)
	}
	if first.SignerSidecarId != identity.SidecarId || first.Removed != args.Remove {
		return result, nil
	}
	if !args.Remove {
		matches, err := self.versionMatches(ctx, refId, args, first)
		if err != nil {
			return nil, err
		}
		if !matches {
			return result, nil
		}
	}
	result.State = EvsLookupFound
	return result, nil
}

// Whether a file version holds the content args names: by git oid, the oid in the version's authenticated sealed
// fields, none of its content fetched (owner decision 815; the file header); by SHA-256, its bytes, read in one
// reconstruction of the version.
func (self *EvsRepo) versionMatches(ctx context.Context, refId Id, args *EvsLookupArgs, version *EvsHistoryVersion) (bool, error) {
	path := &evsReadPath{path: args.Path, version: version.Version, commitVersion: version.CommitVersion}
	result, err := self.readPaths(ctx, refId, []*evsReadPath{path}, false)
	if err != nil {
		return false, err
	}
	defer result.objects.close()
	verified := result.replies[0]
	if verified.Entry == nil || verified.Entry.GetVersion() != version.Version {
		return false, fmt.Errorf("%w: version %d did not read back", ErrEvsLookupUnknown, version.Version)
	}
	if verified.Entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
		return false, nil
	}
	if args.GitOid != nil {
		oid, err := self.sealedOid(ctx, result, verified)
		if err != nil {
			return false, err
		}
		return oid == *args.GitOid, nil
	}
	digest := sha256.New()
	if _, err := self.reconstruct(ctx, result, verified, digest); err != nil {
		return false, err
	}
	return bytes.Equal(digest.Sum(nil), args.ContentSha256), nil
}

// The oid a verified file version's authenticated sealed fields give its content, through every check a read makes
// before it fetches the content (versionFields), the receipt gate's among them, with none of it fetched: a chained
// version's held to SHA-1's, which every full read holds its content to, else it is tampering; a gitlink's the linked
// commit's, as a read gives it (owner decision 815).
func (self *EvsRepo) sealedOid(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (EvsGitOid, error) {
	fields, _, err := self.versionFields(ctx, result, verified)
	if err != nil {
		return EvsGitOid{}, err
	}
	if len(verified.Entry.GetChain()) != 0 && (fields.GetOidKind() != protocol.EvsOidKind_EVS_OID_SHA1 || len(fields.GetGitOid()) != len(EvsGitOid{})) {
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		return EvsGitOid{}, fmt.Errorf("%w: a sealed oid that is no SHA-1", ErrEvsSealInvalid)
	}
	return EvsGitOid(fields.GetGitOid()), nil
}

// What WriteAtTip commits (§16.2's git-mode evs_write and evs_delete; evs_local_write.go).
type EvsWriteAtTipArgs struct {
	// The ref's name bytes, nil for main: a shared branch.
	RefName []byte
	Path    string
	// The path version the write was made on: each try commits only while the path's newest version is still it,
	// 0 for a path that does not stand; and the push that made it, nil where the caller named none (EvsPathWrite.IfPushId).
	BaseVersion uint64
	BasePushId  *Id
	// The new content, nil with Remove: read at any offset, once for its oid and again each try, never held whole; a
	// *Blob stays its caller's to close once WriteAtTip returns. git's mode, 0 keeping the path's, or a regular file's
	// for a new one.
	Content BlobSource
	Mode    uint32
	Remove  bool
	// The commit's message, and the agent label its committer name carries, the mount's when empty.
	Message    string
	AgentLabel string
	// The writing run's tainted bit and the agent the push is made for, which its sealed provenance carries as a
	// file-mode write's does (EvsWritePathsArgs.Tainted, AgentId): false and nil for a write bound to no run.
	Tainted bool
	AgentId *Id
}

// What a committed WriteAtTip did, as Lookup found it after the receive path's ok.
type EvsWriteAtTipResult struct {
	PushId Id
	// The ref version its push committed at, and the path's new version.
	Version     uint64
	PathVersion uint64
	// The commit it made.
	Commit EvsGitOid
}

// §16.2's O-tier evs_write or evs_delete as §16.6's effect: see the file header. A Run reads its content from its
// source, never holding it whole.
type EvsWriteEffect struct {
	Repo *EvsRepo
	// The ref's name bytes, nil for main.
	RefName     []byte
	Path        string
	BaseVersion uint64
	// The push that made base_version's version, nil where the caller named none (EvsLookupArgs.BasePushId). The stored
	// action does not carry it, so a restart's Lookup judges the base by its number.
	BasePushId *Id
	// The new content, nil with Remove: read at any offset, once for its oid and again by each write, never held
	// whole; a *Blob stays its caller's to close once the gate's Authorize, which runs Run, returns. git's mode, 0
	// keeping the path's.
	Content BlobSource
	Mode    uint32
	Remove  bool
	// A git-mode ref's commit: its message, and the agent label its committer name carries (owner decision 81).
	Message    string
	AgentLabel string
	// The run's tainted bit as the caller read it when the action was asked, and the agent it is made for, nil for
	// none: what the effect's push seals in its provenance (EvsWritePathsArgs.Tainted, AgentId).
	Tainted bool
	AgentId *Id
	// The run's limited_use mark as the caller read it (DESIGN-COMPUTE §25.10), which the effect's push seals beside
	// the tainted bit (EvsWritePathsArgs.LimitedUse). A git-mode ref's commit does not carry it yet, so a marked
	// effect is refused there before anything is sent.
	LimitedUse bool
	// The setting the write asks for its version (EvsWriteOptions.Versioning): "" the path's own, "on" or "off", which
	// the action's field 37 carries at version 2 (§16.8). A git-mode ref takes "" alone.
	Versioning string
	// Whether the store's holder answers (HolderAway, §16.6's step 3): Sidecar.StoreHolderAway on a Sidecar; nil asks
	// nothing, as for a hosted store.
	Holder func() error
}

var _ SidecarEffectHolder = (*EvsWriteEffect)(nil)

// SidecarEffectHolder's: Holder's answer, nil where none is set.
func (self *EvsWriteEffect) HolderAway() error {
	if self.Holder == nil {
		return nil
	}
	return self.Holder()
}

// What Lookup asks of the effect: its content by git oid, which the live effect can compute.
func (self *EvsWriteEffect) lookupArgs() (*EvsLookupArgs, error) {
	args := &EvsLookupArgs{RefName: self.RefName, Path: self.Path, BaseVersion: self.BaseVersion, BasePushId: self.BasePushId, Remove: self.Remove}
	if self.Remove {
		if self.Content != nil {
			return nil, fmt.Errorf("%w: content for a removal", ErrEvsLookupInvalid)
		}
		return args, nil
	}
	if self.Content == nil {
		return nil, fmt.Errorf("%w: a write with no content", ErrEvsLookupInvalid)
	}
	oid, err := evsGitBlobOidOf(self.Content)
	if err != nil {
		return nil, err
	}
	args.GitOid = &oid
	return args, nil
}

// The git blob oid of content, read through once from its first byte (EvsGitBlobOid).
func evsGitBlobOidOf(content BlobSource) (EvsGitOid, error) {
	reader := NewBlobReader(content)
	defer reader.Close()
	return EvsGitBlobOid(reader, content.Size())
}

// Runs the write under §16.6's rule: see the file header. The path's versions are the effect's own record; on
// Community the write queue keeps a push it holds under effectKey too (the file header's queue row).
func (self *EvsWriteEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if self.Repo == nil {
		return nil, fmt.Errorf("%w: %w: no repo", ErrSidecarEffectNotDone, ErrEvsLookupInvalid)
	}
	args, err := self.lookupArgs()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	queueKey := evsEffectQueueKey(effectKey)
	if queueKey == "" {
		// a standing grant's run keeps no key a queued push could be found by: nothing is sent while the holder is away
		if err := self.HolderAway(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
	} else {
		entry, ok, err := self.Repo.client.QueueLookup(queueKey)
		if err != nil {
			return nil, err
		}
		if ok {
			return self.queuedOutcome(ctx, args, entry)
		}
	}
	found, err := self.Repo.Lookup(ctx, args)
	if _, offline := EvsHolderOfflineOf(err); offline {
		switch {
		case queueKey == "":
			// a standing grant's run, the holder lost since HolderAway answered: nothing of this run was sent
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		case self.Repo.client.queueApplies():
			// the holder lost after the use was reserved: the write below meets it too and leaves the push to the write
			// queue, held to base_version, where an attempt of an earlier run that committed meanwhile makes it a
			// conflict at delivery, which queuedOutcome's Lookup then finds the action's
			found, err = &EvsLookupResult{State: EvsLookupNone}, nil
		}
	}
	if err != nil {
		return nil, err
	}
	switch found.State {
	case EvsLookupFound:
		return found.EffectRef(), nil
	case EvsLookupOther:
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, ErrEvsPathMoved)
	}
	effectRef, writeErr := self.write(ctx, queueKey)
	if writeErr == nil && effectRef != nil {
		return effectRef, nil
	}
	if _, queued := EvsEffectQueuedOf(writeErr); queued {
		// uncertain until delivered (§16.6's step 5)
		return nil, writeErr
	}
	// after a refusal, or a git-mode commit whose version the local tier did not name: look again
	found, err = self.Repo.Lookup(ctx, args)
	if err != nil {
		if writeErr != nil {
			return nil, writeErr
		}
		return nil, err
	}
	switch found.State {
	case EvsLookupFound:
		return found.EffectRef(), nil
	case EvsLookupOther:
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, errors.Join(ErrEvsPathMoved, writeErr))
	}
	if writeErr == nil {
		return nil, fmt.Errorf("%w: a commit the path's versions do not show", ErrEvsLookupUnknown)
	}
	if evsWriteRefusedForGood(writeErr) {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, writeErr)
	}
	return nil, writeErr
}

// The outcome of a push the write queue holds under the use's key: waiting answers *EvsEffectQueuedError, uncertain
// until delivered; committed is done at the version delivery committed; a conflict or a refusal is not_done unless
// Lookup finds the action's version after all (the file header's queue row).
func (self *EvsWriteEffect) queuedOutcome(ctx context.Context, args *EvsLookupArgs, entry *EvsQueueEntry) ([]byte, error) {
	switch entry.State {
	case EvsQueueWaiting:
		return nil, &EvsEffectQueuedError{Queued: EvsQueued{QueueId: entry.QueueId, Count: entry.Count}}
	case EvsQueueCommitted:
		if effectRef := evsQueueEntryEffectRef(entry); effectRef != nil {
			return effectRef, nil
		}
	}
	found, err := self.Repo.Lookup(ctx, args)
	if err != nil {
		return nil, err
	}
	switch {
	case found.State == EvsLookupFound:
		return found.EffectRef(), nil
	case entry.State == EvsQueueConflict:
		return nil, fmt.Errorf("%w: %w%s", ErrSidecarEffectNotDone, ErrEvsPathMoved, evsQueueKeptNote(entry))
	case entry.State == EvsQueueRefused:
		return nil, fmt.Errorf("%w: the queued push was refused: %s%s", ErrSidecarEffectNotDone, entry.Code, evsQueueKeptNote(entry))
	}
	return nil, fmt.Errorf("%w: a delivered push the path's versions do not show", ErrEvsLookupUnknown)
}

// What an agent hears of a change that ended unsaved and is kept: that it no longer waits, and that the person decides.
func evsQueueKeptNote(entry *EvsQueueEntry) string {
	if !entry.Kept {
		return ""
	}
	return "; it no longer waits, and its content is kept on this device for the person to decide"
}

// The key the write queue keeps an effect's push under (EvsWriteArgs.EffectKey): the use's effect key in hex, "" for
// none.
func evsEffectQueueKey(effectKey []byte) string {
	if len(effectKey) == 0 {
		return ""
	}
	return hex.EncodeToString(effectKey)
}

// The effect reference of a file change delivery committed, nil for any other entry.
func evsQueueEntryEffectRef(entry *EvsQueueEntry) []byte {
	if entry.State != EvsQueueCommitted || entry.Kind != EvsQueueKindFile || entry.PushId == nil || len(entry.PathVersions) != 1 {
		return nil
	}
	return EvsEffectRef(*entry.PushId, entry.PathVersions[0])
}

// One write: Write where the write queue applies (the file header's queue row), WritePaths elsewhere, each on a
// file-mode ref, WriteAtTip on a git-mode one. A nil reference with no error is a git-mode commit whose version Lookup
// then finds; a push the queue holds answers *EvsEffectQueuedError.
func (self *EvsWriteEffect) write(ctx context.Context, queueKey string) ([]byte, error) {
	var effectRef []byte
	var err error
	if self.Repo.client.queueApplies() {
		effectRef, err = self.writeQueueing(ctx, queueKey)
	} else {
		effectRef, err = self.writePaths(ctx)
	}
	if !errors.Is(err, ErrEvsGitRef) {
		return effectRef, err
	}
	if self.LimitedUse {
		// a commit through the local tier carries no limited_use bit yet (CONN-M13-07): nothing was sent
		return nil, fmt.Errorf("%w: a limited_use run's write on a git-mode ref", ErrEvsWriteInvalid)
	}
	if self.Versioning == EvsVersioningOff {
		// git-mode refs refuse versioning off (§11.7's refused row): nothing was sent
		return nil, fmt.Errorf("%w: versioning off on a git-mode ref", ErrEvsWriteInvalid)
	}
	written, err := self.Repo.WriteAtTip(ctx, &EvsWriteAtTipArgs{
		RefName: self.RefName, Path: self.Path, BaseVersion: self.BaseVersion, BasePushId: self.BasePushId, Content: self.Content, Mode: self.Mode,
		Remove: self.Remove, Message: self.Message, AgentLabel: self.AgentLabel, Tainted: self.Tainted, AgentId: self.AgentId,
	})
	if err != nil {
		return nil, err
	}
	return EvsEffectRef(written.PushId, written.PathVersion), nil
}

// The write through WritePaths, held to base_version, its content read from its source by each plan.
func (self *EvsWriteEffect) writePaths(ctx context.Context) ([]byte, error) {
	base := self.BaseVersion
	write := &EvsPathWrite{Path: self.Path, Mode: self.Mode, Remove: self.Remove, IfBaseVersion: &base, IfPushId: self.BasePushId}
	if !self.Remove {
		write.Content = self.Content
		// each plan takes the version's setting from the one asked, on its own read of the path
		write.Options = &EvsWriteOptions{Versioning: self.Versioning}
	}
	result, err := self.Repo.WritePaths(ctx, &EvsWritePathsArgs{
		RefName: self.RefName, Writes: []*EvsPathWrite{write}, AgentId: self.AgentId, Tainted: self.Tainted,
		LimitedUse: self.LimitedUse, insists: true,
	})
	if err != nil {
		return nil, err
	}
	return EvsEffectRef(result.PushId, result.PathVersions[0]), nil
}

// The write through Write, held to base_version under the use's queue key, so the push waits in the write queue while
// the holder is away or behind a change made before it: its content read through once into the write's own blob,
// which the queue keeps as it keeps any write's (owner decision 815).
func (self *EvsWriteEffect) writeQueueing(ctx context.Context, queueKey string) ([]byte, error) {
	base := self.BaseVersion
	args := &EvsWriteArgs{
		RefName: self.RefName, AgentId: self.AgentId, Tainted: self.Tainted, LimitedUse: self.LimitedUse, Path: self.Path,
		Mode: self.Mode, Remove: self.Remove, IfBaseVersion: &base, IfPushId: self.BasePushId, EffectKey: queueKey,
	}
	if !self.Remove {
		reader := NewBlobReader(self.Content)
		defer reader.Close()
		args.Content = reader
		args.Size = self.Content.Size()
		args.Versioning = self.Versioning
	}
	result, err := self.Repo.Write(ctx, args)
	if err != nil {
		return nil, err
	}
	if result.Queued != nil {
		return nil, &EvsEffectQueuedError{Queued: *result.Queued}
	}
	return EvsEffectRef(result.PushId, result.PathVersion), nil
}

// Whether a write's error refused every attempt it made for good, so none can still commit: a refusal before
// anything was sent, or evs's answer to the last attempt that was neither a 429, a 503 nor of unknown outcome (each
// earlier attempt was refused too, since a write builds a new push only on a refusal). Anything else, a lost answer or
// a canceled call among them, leaves an attempt open.
func evsWriteRefusedForGood(err error) bool {
	if evsError, ok := EvsErrorOf(err); ok {
		return !evsError.OutcomeUnknown && !evsError.RefusesNothing()
	}
	for _, refused := range []error{
		ErrEvsWriteInvalid, ErrEvsPathMoved, ErrEvsPathAbsent, ErrEvsPathKind, ErrEvsGitRef, ErrEvsWriteNotBuilt,
		ErrEvsFormatUnsupported, ErrEvsPathEpochDue, ErrEvsGitWriteRefused,
	} {
		if errors.Is(err, refused) {
			return true
		}
	}
	return false
}

// The kinds whose effect is an evs write the gate reconciles through Lookup: §16.5's agent-config writes and deletes.
var evsEffectKinds = []SidecarActionKind{SidecarActionAgentConfigWrite, SidecarActionAgentConfigDelete}

// The Lookup the gate reconciles an evs kind's reserved use by at restart (§16.6's restart row): the write queue's
// entry under the effect key, then the stored CanonicalAction's repo_id, path, content_sha256 and base_version, on
// main. A push waiting in the queue is uncertain and one delivery committed done; else done with the effect's
// reference, not_done when another version holds the path or the queue ended the push in a conflict or a refusal,
// uncertain while the path stands at base_version.
func NewEvsEffectLookup(client *EvsClient) SidecarEffectLookup {
	return func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		action := &protocol.CanonicalAction{}
		if err := proto.Unmarshal(canonical, action); err != nil {
			return nil, fmt.Errorf("%w: a stored action that does not parse", ErrEvsLookupInvalid)
		}
		repoId, args, err := evsLookupArgsOfAction(action)
		if err != nil {
			return nil, err
		}
		ended := false
		entry, queued, err := client.QueueLookup(evsEffectQueueKey(effectKey))
		if err != nil {
			return nil, err
		}
		if queued {
			switch entry.State {
			case EvsQueueWaiting:
				// uncertain until delivered (§16.6's step 5)
				return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
			case EvsQueueCommitted:
				if effectRef := evsQueueEntryEffectRef(entry); effectRef != nil {
					return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: effectRef}, nil
				}
			case EvsQueueConflict, EvsQueueRefused:
				ended = true
			}
		}
		found, err := client.Repo(repoId).Lookup(ctx, args)
		if err != nil {
			return nil, err
		}
		switch found.State {
		case EvsLookupFound:
			return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: found.EffectRef()}, nil
		case EvsLookupOther:
			return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
		}
		if ended {
			// the queue's push, the use's last attempt, can never commit
			return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
		}
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
}

// What Lookup asks of a stored agent-config action.
func evsLookupArgsOfAction(action *protocol.CanonicalAction) (Id, *EvsLookupArgs, error) {
	kind := SidecarActionKind(action.GetKind())
	if kind != SidecarActionAgentConfigWrite && kind != SidecarActionAgentConfigDelete {
		return Id{}, nil, fmt.Errorf("%w: an action of kind %d", ErrEvsLookupInvalid, kind)
	}
	repoId, err := IdFromBytes(action.GetRepoId())
	if err != nil {
		return Id{}, nil, fmt.Errorf("%w: the action's repo", ErrEvsLookupInvalid)
	}
	args := &EvsLookupArgs{Path: action.GetPath(), BaseVersion: action.GetBaseVersion()}
	if kind == SidecarActionAgentConfigDelete {
		args.Remove = true
		return repoId, args, nil
	}
	args.ContentSha256 = action.GetContentSha256()
	return repoId, args, nil
}

// Registers NewEvsEffectLookup over client for the agent-config kinds on running's gate; the answer removes them, after
// which those kinds are refused before their Reserve again.
func RegisterEvsEffectLookups(running *Sidecar, client *EvsClient) func() {
	return registerEvsEffectLookups(running, NewEvsEffectLookup(client), false)
}

// Registers lookup for each EVS effect kind on running, returning what removes every registration it made.
func registerEvsEffectLookups(running *Sidecar, lookup SidecarEffectLookup, componentOwned bool) func() {
	unregisters := []func(){}
	for _, kind := range evsEffectKinds {
		if unregister := running.registerEffectLookup(kind, lookup, componentOwned); unregister != nil {
			unregisters = append(unregisters, unregister)
		}
	}
	return func() {
		for _, unregister := range unregisters {
			unregister()
		}
	}
}
