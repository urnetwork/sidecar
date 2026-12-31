// How a reader takes a merged ref's history at or below its EvsMoved (§11.13.1's boundary row, §11.9's judged row,
// D-EVS-82; owner decision 816, storage-plan-merge-unverified-statements' answer):
//
//	at or below  each statement keeps its bytes, chain and signature, its auth pin in the source store's log, which
//	             this store's reader never judges; the refs table's rules no right excuses still refuse it
//	             (evsCheckRefRulesUnjudged), as for a statement pinned before the retained window
//	signer       a signer this reader's newest state gives a key is held to its signature; one the destination does
//	             not admit is vouched for by the EvsMoved's signer, a repo admin here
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
//	asked        the EvsMoved comes with a read of the head, and a walk may come before any since the start: HeadCheck's
//	             catch-up reads the log alone, from a pin of before the start up to the head that a peer named. So a walk
//	             that keeps no boundary asks the store for the ref's, once, before it refuses a statement pinned in
//	             another log, one whose signer this log had not admitted, or the pins' fall that a history of two logs
//	             shows, and goes on by what it is answered (askMoved). With none served the refusal and its alarm stand.
//	             A store that gives no answer leaves the walk undecided: nothing is taken, and nobody is accused
//
// `ur evs log` marks the boundary from EvsHistoryMovedBelow (evs_history.go).
//
// marked       a statement taken so says it (EvsStatement.movedUnjudged), and every later check of its signer at the
//	             statement's own pin reads the mark: a version's repo lock, format 2's rules, a DROP's signer, a git
//	             commit's key and committer, and an import's signer (evsStatementState). A merged DROP proves no deletion
//
// Incomplete: a statement that a path's reply carries alone, with no version (evs_proof.go's statement-alone row), is
// judged as any statement is, so one at or below a boundary refuses there.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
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

// Checks a moved statement's shape, available signature and unconditional rules before its chain is checked.
func (self *EvsVerifier) verifyMovedStatement(statementBytes []byte, repoId Id, refId Id) (*EvsStatement, error) {
	statement, err := ParseEvsStatement(statementBytes)
	var unsupported error
	if errors.Is(err, ErrEvsFormatUnsupported) {
		unsupported = err
		statement, err = ParseEvsStatementFormat2(statementBytes)
	}
	if err != nil {
		return nil, err
	}
	push := statement.Push
	if !bytes.Equal(push.GetRepoId(), repoId.Bytes()) || !bytes.Equal(push.GetRefId(), refId.Bytes()) {
		return nil, fmt.Errorf("%w: a statement of another repo or ref", ErrEvsStatementRefused)
	}
	newest, err := self.config()
	if err != nil {
		return nil, err
	}
	signerId, err := IdFromBytes(push.GetSignerSidecarId())
	if err != nil {
		return nil, fmt.Errorf("%w: its signer", ErrEvsStatementRefused)
	}
	if identityKey := newest.IdentityKey(signerId); 0 < len(identityKey) {
		if err := statement.Verify(identityKey); err != nil {
			return nil, fmt.Errorf("%w: its signature: %w", ErrEvsStatementRefused, err)
		}
	}
	if unsupported != nil && self.client.format2Reader() == nil {
		return nil, unsupported
	}
	if err := evsCheckRefRulesUnjudged(newest, statement, evsChangesWalk(statement.Changes), nil, repoId, refId, signerId); err != nil {
		return nil, err
	}
	statement.movedUnjudged = true
	return statement, nil
}

// Checks a statement inside a walk. An EvsMoved takes authorization from the chain proof at or below its boundary.
func (self *EvsVerifier) verifyWalked(ctx context.Context, statementBytes []byte, repoId Id, refId Id, version uint64, boundary *EvsMovedBoundary) (*EvsStatement, error) {
	if boundary != nil && version <= boundary.Version {
		return self.verifyMovedStatement(statementBytes, repoId, refId)
	}
	return self.VerifyStatement(ctx, statementBytes, repoId, refId)
}

// Whether err refuses a statement only as none of this store's log: pinned off its chain, or by a signer it had not
// admitted at the pin. A merged history's statements fail so for a reader that keeps no boundary of its ref.
func evsMayBeMoved(err error) bool {
	return errors.Is(err, ErrGkmAuthOffChain) || errors.Is(err, ErrConfigSignerNotAdmitted)
}

// The ref's boundary, asked of the store where none is kept: the head read above every version, whose answer is the
// EvsMoved with no statement and no object. Nil where the store serves none, refuses the read, or serves one that does
// not verify, which acceptMovedServed says. An error is a store that gave no answer, or an EvsMoved pinned above what this
// device's log reaches in time (awaitPin): neither says whose the history is.
func (self *EvsVerifier) askMoved(ctx context.Context, repoId Id, refId Id) (*EvsMovedBoundary, error) {
	if boundary := self.client.MovedBoundary(repoId, refId); boundary != nil {
		// another read took it since this walk began
		return boundary, nil
	}
	reply, objects, err := self.client.fetchReadWithin(ctx, repoId, &protocol.EvsReadRequest{
		RefId: refId.Bytes(), PinVersion: math.MaxUint64 - 1, Fresh: true,
	}, nil)
	if err != nil {
		if !evsDeliveryRetries(err, true) {
			return nil, nil
		}
		return nil, fmt.Errorf("evs: whether a ref's history was moved here was not learned: %w", err)
	}
	objects.close()
	if boundary := self.client.MovedBoundary(repoId, refId); boundary != nil || reply.movedServed == nil {
		return boundary, nil
	}
	boundary, err := self.AcceptMoved(reply.movedServed, repoId, refId)
	if errors.Is(err, ErrGkmAuthAhead) {
		_, served, parseErr := parseEvsMoved(reply.movedServed)
		newest, configErr := self.config()
		if err := errors.Join(parseErr, configErr); err != nil {
			return nil, err
		}
		self.awaitPin(ctx, newest, served.Auth.GetVersion())
		if boundary, err = self.AcceptMoved(reply.movedServed, repoId, refId); errors.Is(err, ErrGkmAuthAhead) {
			return nil, err
		}
	}
	if err != nil {
		return nil, nil
	}
	return boundary, nil
}

// askMoved for a walk that took walked with no boundary: each at or below the one answered is held to its C_v and
// marked as any moved statement is. asks is evsWalkInput's.
func (self *EvsVerifier) askMovedWalked(ctx context.Context, repoId Id, refId Id, walked []*EvsVerifiedStatement, asks bool) (*EvsMovedBoundary, error) {
	boundary, err := self.askMoved(ctx, repoId, refId)
	if err != nil || boundary == nil {
		return nil, err
	}
	for _, statement := range walked {
		if boundary.Version < statement.Version {
			break
		}
		if err := evsMovedChainCheck(boundary, statement.Version, statement.Chain); err != nil {
			if !asks {
				self.client.alarm(repoId, refId, SidecarEvsAlarmTamper, "", nil)
			}
			return nil, err
		}
		statement.Statement.movedUnjudged = true
	}
	return boundary, nil
}

// Connects a walk that ended at version, below the boundary, to the EvsMoved's C_v. asks is evsWalkInput's.
func (self *EvsVerifier) connectMoved(ctx context.Context, boundary *EvsMovedBoundary, version uint64, chain [sha256.Size]byte, asks bool) error {
	if !asks {
		return self.vouchMovedChain(ctx, boundary, version, chain)
	}
	holds, err := self.movedChainHolds(ctx, boundary, version, chain)
	if err != nil {
		return err
	}
	if !holds {
		return fmt.Errorf("%w: another history than the moved one", ErrEvsChainBroken)
	}
	return nil
}

// Checks a standalone statement, proving any moved version's membership in the boundary's chain. Version 0, one whose
// place in the ref is not known, is judged at its own pin whatever boundary the ref has.
func (self *EvsVerifier) verifyAlone(ctx context.Context, statementBytes []byte, repoId Id, refId Id, version uint64) (*EvsStatement, error) {
	boundary := self.client.MovedBoundary(repoId, refId)
	if version == 0 {
		boundary = nil
	}
	statement, err := self.verifyWalked(ctx, statementBytes, repoId, refId, version, boundary)
	if err != nil || boundary == nil || boundary.Version < version {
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

// Proves one statement at version as vouchMovedStatements proves a run.
func (self *EvsVerifier) vouchMovedStatement(ctx context.Context, boundary *EvsMovedBoundary, version uint64, statementSha256 [sha256.Size]byte) error {
	return self.vouchMovedStatements(ctx, boundary, map[uint64][sha256.Size]byte{version: statementSha256})
}

// Proves that each statement whose SHA-256 statementSha256s gives by version is the one boundary's history holds there:
// the log's statements between the two kept chains around them fold from the one to the other, and the ones at those
// versions have those hashes. It reads what lies between the first and the last, so a caller gives a run of a log.
// ErrEvsStatementRefused where the history holds another there, ErrEvsChainBroken where the log served now is not the
// history proven before.
func (self *EvsVerifier) vouchMovedStatements(ctx context.Context, boundary *EvsMovedBoundary, statementSha256s map[uint64][sha256.Size]byte) error {
	if len(statementSha256s) == 0 {
		return nil
	}
	versions := slices.Sorted(maps.Keys(statementSha256s))
	first, last := versions[0], versions[len(versions)-1]
	if boundary == nil || first == 0 || boundary.Version < last {
		return fmt.Errorf("%w: a statement no EvsMoved vouches for", ErrEvsStatementRefused)
	}
	stride, chains, err := self.movedChains(ctx, boundary)
	if err != nil {
		return err
	}
	since := (first - 1) / stride * stride
	through := min(((last-1)/stride+1)*stride, boundary.Version)
	heldCount := 0
	reached, err := self.foldMoved(ctx, boundary.RepoId, boundary.RefId, since, chains[since], through, func(at uint64, sum [sha256.Size]byte, chain [sha256.Size]byte) {
		if want, asked := statementSha256s[at]; asked && want == sum {
			heldCount += 1
		}
	})
	if err != nil {
		return err
	}
	if reached != chains[through] {
		self.client.alarm(boundary.RepoId, boundary.RefId, SidecarEvsAlarmTamper, "", nil)
		return fmt.Errorf("%w: the moved history served now is not the one its EvsMoved vouched for", ErrEvsChainBroken)
	}
	if heldCount != len(statementSha256s) {
		self.client.alarm(boundary.RepoId, boundary.RefId, SidecarEvsAlarmTamper, "", nil)
		return fmt.Errorf("%w: a statement between versions %d and %d its EvsMoved's history does not hold", ErrEvsStatementRefused, first, last)
	}
	return nil
}

// Proves that chain is boundary's history's C at version, the end of a walk that stopped below the boundary: the
// kept chain there, or the log folded on from it to the next kept one.
func (self *EvsVerifier) vouchMovedChain(ctx context.Context, boundary *EvsMovedBoundary, version uint64, chain [sha256.Size]byte) error {
	holds, err := self.movedChainHolds(ctx, boundary, version, chain)
	if err != nil || holds {
		return err
	}
	self.client.alarm(boundary.RepoId, boundary.RefId, SidecarEvsAlarmTamper, "", nil)
	return fmt.Errorf("%w: a walk below the EvsMoved that its history does not hold", ErrEvsChainBroken)
}

// Whether chain is boundary's history's C at version, for one who asks and has not taken the walk for that history.
func (self *EvsVerifier) movedChainHolds(ctx context.Context, boundary *EvsMovedBoundary, version uint64, chain [sha256.Size]byte) (bool, error) {
	if boundary == nil || boundary.Version < version {
		return false, fmt.Errorf("%w: a walk no EvsMoved vouches for", ErrEvsStatementRefused)
	}
	stride, chains, err := self.movedChains(ctx, boundary)
	if err != nil {
		return false, err
	}
	through := version
	if _, kept := chains[version]; !kept {
		through = min((version/stride+1)*stride, boundary.Version)
		if chain, err = self.foldMoved(ctx, boundary.RepoId, boundary.RefId, version, chain, through, nil); err != nil {
			return false, err
		}
	}
	return chain == chains[through], nil
}
