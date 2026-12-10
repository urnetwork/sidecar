// How a reader takes a merged ref's history at or below its EvsMoved (§11.13.1's boundary row, §11.9's judged row,
// D-EVS-82; owner decision 816, storage-plan-merge-unverified-statements' answer):
//
//	at or below  each statement keeps its bytes, chain and signature, its auth pin in the source store's log, which
//	             this store's reader never judges; the refs table's rules no right excuses still refuse it
//	             (evsCheckRefRulesUnjudged), as for a statement pinned before the retained window
//	signer       a signer this reader's newest state gives a key is held to its signature; one the destination does
//	             not admit is vouched for by the EvsMoved's signer, a repo admin here, and by nothing else: such a
//	             statement is taken only once its bytes are proven to lie on the chain that reaches the EvsMoved's C_v
//	vouched      in a walk that passes the boundary's version the walk's own chain is the proof, and a chain that
//	             does not reach C_v there breaks the walk; a walk that ends below it, and a statement checked alone (a
//	             gap's window, a version below the walk), are proven by folding the ref's log to the boundary
//	             (evsMovedVouch), which costs reads and no trust: a store that serves other bytes for a version is
//	             refused, whoever it names as their signer
//	seam         from the last statement at the boundary to the first above it the ref's kind, mode and owner stand
//	             and its generation and path epoch never fall, but the auth pins are not compared: they lie in two
//	             logs (evsCheckWalkRulesMoved)
//	above        every push is judged in this store's log, as any statement is (VerifyStatement)
//	none         a ref with no verified EvsMoved is judged as any ref is, so a merged history no admin vouched for
//	             reads as refused: activation needs the EvsMoved, and readers see none of it before
//
// `ur evs log` marks the boundary from EvsHistoryMovedBelow (evs_history.go).
//
// Incomplete: a statement a reply carries alone, with no version (evs_proof.go's statement-alone row, the mirror's
// coverage and a drop's preview), is judged as any statement is, so one at or below a boundary refuses there until
// those callers name its version.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The default and ceiling for a moved-history log page, with room for the response buffer and decoded statements.
const evsMovedFoldReplyDefaultByteCount int64 = 640 * 1024

// The reply limit for the fold, shared by its request sizing and response reader.
func (self *EvsVerifier) movedFoldReplyByteCount() int64 {
	limit := self.client.settings.MovedFoldReplyByteCount
	if limit <= 0 {
		return evsMovedFoldReplyDefaultByteCount
	}
	return min(limit, evsMovedFoldReplyDefaultByteCount)
}

// The versions asked for in one page, capped so even maximum-size statements can fit within the page budget.
func (self *EvsVerifier) movedFoldPageCount() uint64 {
	// Reserve 32 bytes per statement for protobuf tags, lengths and its version.
	statementWireBytes := int64(DefaultEvsFormatSettings().StatementMaxByteCount) + 32
	maxCount := int(self.movedFoldReplyByteCount() / statementWireBytes)
	return uint64(max(1, min(self.client.settings.MovedFoldPageCount, maxCount)))
}

// The distance between two chains the proof of a history of versionCount versions keeps: a page's, or further apart
// for a history longer than EvsSettings.MovedVouchChainCount pages, so the proof keeps at most that many chains, C_0
// and the boundary's own beside them.
func (self *EvsVerifier) movedVouchStride(versionCount uint64) uint64 {
	chainCount := uint64(max(1, self.client.settings.MovedVouchChainCount))
	return max(self.movedFoldPageCount(), (versionCount+chainCount-1)/chainCount)
}

// What a reader proved of a merged ref's history at or below its boundary: C at every stride-th version, each on the
// chain from C_0 that reaches the EvsMoved's C_v. With them one statement, or the end of a walk, is proven by folding
// at most stride statements of the ref's log.
type evsMovedVouch struct {
	stateLock sync.Mutex
	stride    uint64
	// nil until the fold from C_0 reached C_v; never changed after
	chains map[uint64][sha256.Size]byte
}

// One statement at or below a ref's boundary, as the boundary row takes it. vouchNeeded is true where no key of this
// reader's newest state checked its signature: the caller then proves its bytes lie on the boundary's chain before it
// uses the statement (see the file header's signer and vouched rows).
func (self *EvsVerifier) verifyMovedStatement(statementBytes []byte, repoId Id, refId Id) (statement *EvsStatement, vouchNeeded bool, err error) {
	statement, err = ParseEvsStatement(statementBytes)
	var unsupported error
	if errors.Is(err, ErrEvsFormatUnsupported) {
		unsupported = err
		statement, err = ParseEvsStatementFormat2(statementBytes)
	}
	if err != nil {
		return nil, false, err
	}
	push := statement.Push
	if !bytes.Equal(push.GetRepoId(), repoId.Bytes()) || !bytes.Equal(push.GetRefId(), refId.Bytes()) {
		return nil, false, fmt.Errorf("%w: a statement of another repo or ref", ErrEvsStatementRefused)
	}
	newest, err := self.config()
	if err != nil {
		return nil, false, err
	}
	signerId, err := IdFromBytes(push.GetSignerSidecarId())
	if err != nil {
		return nil, false, fmt.Errorf("%w: its signer", ErrEvsStatementRefused)
	}
	if identityKey := newest.IdentityKey(signerId); 0 < len(identityKey) {
		if err := statement.Verify(identityKey); err != nil {
			return nil, false, fmt.Errorf("%w: its signature: %w", ErrEvsStatementRefused, err)
		}
	} else {
		// a signer this store does not admit: the EvsMoved's signer vouches for the bytes its chain holds
		vouchNeeded = true
	}
	if unsupported != nil && self.client.format2Reader() == nil {
		return nil, false, unsupported
	}
	if err := evsCheckRefRulesUnjudged(newest, statement, evsChangesWalk(statement.Changes), nil, repoId, refId, signerId); err != nil {
		return nil, false, err
	}
	return statement, vouchNeeded, nil
}

// The verification of the statement at version inside a walk: the boundary row's at or below the ref's EvsMoved, where
// vouchNeeded leaves its proof to the walk's chain, and VerifyStatement's above it or with none.
func (self *EvsVerifier) verifyWalked(ctx context.Context, statementBytes []byte, repoId Id, refId Id, version uint64, boundary *EvsMovedBoundary) (statement *EvsStatement, vouchNeeded bool, err error) {
	if boundary != nil && version <= boundary.Version {
		return self.verifyMovedStatement(statementBytes, repoId, refId)
	}
	statement, err = self.VerifyStatement(ctx, statementBytes, repoId, refId)
	return statement, false, err
}

// The verification of the statement evs names at version, checked alone with no chain around it, a gap's window or a
// version below the walk: verifyWalked's, and for one whose signer this store does not admit the proof that its
// bytes are the boundary's history's at that version (vouchMovedStatement).
func (self *EvsVerifier) verifyAlone(ctx context.Context, statementBytes []byte, repoId Id, refId Id, version uint64) (*EvsStatement, error) {
	boundary := self.client.MovedBoundary(repoId, refId)
	statement, vouchNeeded, err := self.verifyWalked(ctx, statementBytes, repoId, refId, version, boundary)
	if err != nil || !vouchNeeded {
		return statement, err
	}
	if err := self.vouchMovedStatement(ctx, boundary, version, statement.Sha256); err != nil {
		return nil, err
	}
	return statement, nil
}

// The chain the walk reached at version against boundary's C_v: ErrEvsChainBroken where the history the reader took
// unjudged is not the history the EvsMoved's signer vouched for.
func evsMovedChainCheck(boundary *EvsMovedBoundary, version uint64, chain [sha256.Size]byte) error {
	if boundary == nil || version != boundary.Version || chain == boundary.Chain {
		return nil
	}
	return fmt.Errorf("%w: the moved history does not reach its EvsMoved's head", ErrEvsChainBroken)
}

// A head read against the ref's boundary: one at the boundary's version is the EvsMoved's own, C_v. A gap's head is
// evs's word, which this still holds to what the admin signed.
func evsMovedHeadCheck(boundary *EvsMovedBoundary, version uint64, chain [sha256.Size]byte) error {
	if boundary == nil || version != boundary.Version || chain == boundary.Chain {
		return nil
	}
	return fmt.Errorf("%w: a head at its EvsMoved's version with another chain", ErrEvsHeadForked)
}

// What one statement adds to its ref's chain: its push id and its SHA-256, read from its bytes with no check of its
// signer or its rules, which the caller that uses the statement makes.
func evsMovedLink(statementBytes []byte) (Id, [sha256.Size]byte, error) {
	statement, err := ParseEvsStatement(statementBytes)
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(statementBytes)
	}
	if err != nil {
		return Id{}, [sha256.Size]byte{}, err
	}
	pushId, err := IdFromBytes(statement.Push.GetPushId())
	if err != nil {
		return Id{}, [sha256.Size]byte{}, fmt.Errorf("%w: a statement's push id", ErrEvsStatementRefused)
	}
	return pushId, statement.Sha256, nil
}

// Folds the ref's statements from version since + 1 through through into chain, as GET .../log serves them,
// EvsSettings.MovedFoldPageCount versions a read, visit seeing each version's statement hash and the chain there. A
// log that skips a version or stops short is ErrEvsChainBroken.
func (self *EvsVerifier) foldMoved(ctx context.Context, repoId Id, refId Id, since uint64, chain [sha256.Size]byte, through uint64, visit func(version uint64, statementSha256 [sha256.Size]byte, chain [sha256.Size]byte)) ([sha256.Size]byte, error) {
	pageCount, replyByteLimit := self.movedFoldPageCount(), self.movedFoldReplyByteCount()
	for since < through {
		pageThrough := since + min(through-since, pageCount)
		statements, err := self.client.readLogWithin(ctx, repoId, refId, since+1, pageThrough, replyByteLimit)
		if err != nil {
			return chain, err
		}
		for _, read := range statements {
			if read.GetVersion() != since+1 {
				return chain, fmt.Errorf("%w: the moved history's log holds version %d where %d was due", ErrEvsChainBroken, read.GetVersion(), since+1)
			}
			pushId, statementSha256, err := evsMovedLink(read.GetStatement())
			if err != nil {
				return chain, err
			}
			chain = EvsChainNext(chain, pushId, statementSha256)
			since += 1
			if visit != nil {
				visit(since, statementSha256, chain)
			}
		}
		if since < pageThrough {
			return chain, fmt.Errorf("%w: the moved history's log stops at version %d, short of its EvsMoved's %d", ErrEvsChainBroken, since, through)
		}
	}
	return chain, nil
}

// The chains boundary's proof keeps, folded once from C_0 to the EvsMoved's C_v and kept for the boundary's life; a
// history that does not reach C_v is ErrEvsChainBroken, alarmed as tampering, and proves nothing. No lock is held
// while the log is read: two first calls may both fold, and the first to finish is kept.
func (self *EvsVerifier) movedChains(ctx context.Context, boundary *EvsMovedBoundary) (uint64, map[uint64][sha256.Size]byte, error) {
	vouch := boundary.vouch
	if vouch == nil {
		return 0, nil, fmt.Errorf("%w: a boundary this reader did not keep", ErrEvsStatementRefused)
	}
	vouch.stateLock.Lock()
	stride, chains := vouch.stride, vouch.chains
	vouch.stateLock.Unlock()
	if chains != nil {
		return stride, chains, nil
	}
	stride = self.movedVouchStride(boundary.Version)
	start := EvsChainStart(boundary.RepoId, boundary.RefId)
	chains = map[uint64][sha256.Size]byte{0: start}
	reached, err := self.foldMoved(ctx, boundary.RepoId, boundary.RefId, 0, start, boundary.Version, func(version uint64, statementSha256 [sha256.Size]byte, chain [sha256.Size]byte) {
		if version%stride == 0 {
			chains[version] = chain
		}
	})
	if err != nil {
		return 0, nil, err
	}
	if reached != boundary.Chain {
		self.client.alarm(boundary.RepoId, boundary.RefId, SidecarEvsAlarmTamper, "", nil)
		return 0, nil, fmt.Errorf("%w: the moved history does not reach its EvsMoved's head", ErrEvsChainBroken)
	}
	chains[boundary.Version] = reached
	vouch.stateLock.Lock()
	defer vouch.stateLock.Unlock()
	if vouch.chains == nil {
		vouch.stride, vouch.chains = stride, chains
	}
	return vouch.stride, vouch.chains, nil
}

// Proves that the statement whose SHA-256 is statementSha256 is the one boundary's history holds at version: the
// log's statements between the two kept chains around it fold from the one to the other, and the one at version has
// that hash. ErrEvsStatementRefused where the history holds another there, ErrEvsChainBroken where the log served
// now is not the history proven before.
func (self *EvsVerifier) vouchMovedStatement(ctx context.Context, boundary *EvsMovedBoundary, version uint64, statementSha256 [sha256.Size]byte) error {
	if boundary == nil || version == 0 || boundary.Version < version {
		return fmt.Errorf("%w: a statement no EvsMoved vouches for", ErrEvsStatementRefused)
	}
	stride, chains, err := self.movedChains(ctx, boundary)
	if err != nil {
		return err
	}
	since := (version - 1) / stride * stride
	through := min(since+stride, boundary.Version)
	held := false
	reached, err := self.foldMoved(ctx, boundary.RepoId, boundary.RefId, since, chains[since], through, func(at uint64, sum [sha256.Size]byte, chain [sha256.Size]byte) {
		if at == version && sum == statementSha256 {
			held = true
		}
	})
	if err != nil {
		return err
	}
	if reached != chains[through] {
		self.client.alarm(boundary.RepoId, boundary.RefId, SidecarEvsAlarmTamper, "", nil)
		return fmt.Errorf("%w: the moved history served now is not the one its EvsMoved vouched for", ErrEvsChainBroken)
	}
	if !held {
		self.client.alarm(boundary.RepoId, boundary.RefId, SidecarEvsAlarmTamper, "", nil)
		return fmt.Errorf("%w: a statement at version %d its EvsMoved's history does not hold, by a signer this store does not admit", ErrEvsStatementRefused, version)
	}
	return nil
}

// Proves that chain is boundary's history's C at version, the end of a walk that stopped below the boundary: the
// kept chain there, or the log folded on from it to the next kept one.
func (self *EvsVerifier) vouchMovedChain(ctx context.Context, boundary *EvsMovedBoundary, version uint64, chain [sha256.Size]byte) error {
	if boundary == nil || boundary.Version < version {
		return fmt.Errorf("%w: a walk no EvsMoved vouches for", ErrEvsStatementRefused)
	}
	stride, chains, err := self.movedChains(ctx, boundary)
	if err != nil {
		return err
	}
	through := version
	if _, kept := chains[version]; !kept {
		through = min((version/stride+1)*stride, boundary.Version)
		if chain, err = self.foldMoved(ctx, boundary.RepoId, boundary.RefId, version, chain, through, nil); err != nil {
			return err
		}
	}
	if chain != chains[through] {
		self.client.alarm(boundary.RepoId, boundary.RefId, SidecarEvsAlarmTamper, "", nil)
		return fmt.Errorf("%w: a walk below the EvsMoved that its history does not hold", ErrEvsChainBroken)
	}
	return nil
}

// evsCheckWalkRules over a walk that may cross boundary (see the file header's seam row): the statements at or below
// it and those above it are each held to the walk's rules among themselves, a push above it based below it still to
// the chain it names, and across the seam everything but the auth pins, which lie in two logs.
func evsCheckWalkRulesMoved(walked []*EvsVerifiedStatement, fromVersion uint64, fromChain [sha256.Size]byte, boundary *EvsMovedBoundary) error {
	if boundary == nil || boundary.Version <= fromVersion || uint64(len(walked)) <= boundary.Version-fromVersion {
		// no boundary, or a walk wholly on one side of it
		return evsCheckWalkRules(walked, fromVersion, fromChain)
	}
	split := int(boundary.Version - fromVersion)
	below, above := walked[:split], walked[split:]
	if err := evsCheckWalkRules(below, fromVersion, fromChain); err != nil {
		return err
	}
	if err := evsCheckWalkRules(above, boundary.Version, below[split-1].Chain); err != nil {
		return err
	}
	last, first := below[split-1].Statement.Push, above[0].Statement.Push
	if first.GetRefMode() != last.GetRefMode() || first.GetRefKind() != last.GetRefKind() ||
		!bytes.Equal(first.GetOwnerSidecarId(), last.GetOwnerSidecarId()) {
		return fmt.Errorf("%w: a ref whose kind, mode or owner changed", ErrEvsChainBroken)
	}
	// the pins of evsCheckPinsRise, with the auth pin taken as the first's own
	seam := &protocol.EvsPush{
		Auth: first.GetAuth(), Generation: last.GetGeneration(), GroupId: last.GetGroupId(),
		GenerationCommitment: last.GetGenerationCommitment(), PathEpoch: last.GetPathEpoch(),
	}
	if err := evsCheckPinsRise(seam, first); err != nil {
		return err
	}
	for _, statement := range above {
		push := statement.Statement.Push
		base := push.GetBaseVersion()
		if base < fromVersion || boundary.Version <= base {
			// below what this walk holds, or held by the walk above the boundary, which checked it
			continue
		}
		baseChain := fromChain
		if fromVersion < base {
			baseChain = walked[base-fromVersion-1].Chain
		}
		if base == 0 && len(push.GetBaseChain()) == 0 && push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD) == 0 {
			continue
		}
		if !bytes.Equal(push.GetBaseChain(), baseChain[:]) {
			return fmt.Errorf("%w: a push based on a chain the ref never held", ErrEvsChainBroken)
		}
	}
	return nil
}

// Whether a verified statement's payload is held to the refs table's rules no right excuses alone, with no state at
// its pin: one of a merged ref based below its boundary whose auth pin this store's log does not place, the source
// store's (pinErr is the log's answer for the pin). Every statement that reaches its payload's rules passed the walk
// or verifyAlone first, which judged one above the boundary at a pin this log places, so only one at or below it is
// left unjudged here.
func (self *EvsVerifier) movedPayloadUnjudged(repoId Id, refId Id, push *protocol.EvsPush, pinErr error) bool {
	if pinErr == nil {
		return false
	}
	boundary := self.client.MovedBoundary(repoId, refId)
	return boundary != nil && push.GetBaseVersion() < boundary.Version
}
