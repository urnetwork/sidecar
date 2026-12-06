// How a reader takes a merged ref's history at or below its EvsMoved (§11.13.1's boundary row, §11.9's judged row,
// D-EVS-82; owner decision 816, storage-plan-merge-unverified-statements' answer):
//
//	at or below  each statement keeps its bytes, chain and signature, its auth pin in the source store's log, which
//	             this store's reader never judges: its signature is checked where the reader's newest state admits
//	             its signer, and otherwise the EvsMoved's signer, a repo admin here, vouches for it; the refs table's
//	             rules no right excuses still refuse it (evsCheckRefRulesUnjudged), as for a statement pinned before
//	             the retained window; the chain at the boundary's version must be the EvsMoved's C_v, or the walk is
//	             broken
//	above        every push is judged in this store's log, as any statement is (VerifyStatement)
//	none         a ref with no verified EvsMoved is judged as any ref is, so a merged history no admin vouched for
//	             reads as refused: activation needs the EvsMoved, and readers see none of it before
//
// `ur evs log` marks the boundary from EvsHistoryMovedBelow (evs_history.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
)

// One statement at or below boundary, as the boundary row takes it. See the file header.
func (self *EvsVerifier) verifyMovedStatement(statementBytes []byte, repoId Id, refId Id, boundary *EvsMovedBoundary) (*EvsStatement, error) {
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
	// else a signer this store does not admit, vouched for by the EvsMoved's signer (boundary.SignerId)
	if unsupported != nil && self.client.format2Reader() == nil {
		return nil, unsupported
	}
	if err := evsCheckRefRulesUnjudged(newest, statement, evsChangesWalk(statement.Changes), nil, repoId, refId, signerId); err != nil {
		return nil, err
	}
	return statement, nil
}

// The verification of the statement at version in the walk: the boundary row's at or below the ref's EvsMoved, and
// VerifyStatement's above it or with none.
func (self *EvsVerifier) verifyWalked(ctx context.Context, statementBytes []byte, repoId Id, refId Id, version uint64, boundary *EvsMovedBoundary) (*EvsStatement, error) {
	if boundary != nil && version <= boundary.Version {
		return self.verifyMovedStatement(statementBytes, repoId, refId, boundary)
	}
	return self.VerifyStatement(ctx, statementBytes, repoId, refId)
}

// The chain the walk reached at version against boundary's C_v: ErrEvsChainBroken where the history the reader took
// unjudged is not the history the EvsMoved's signer vouched for.
func evsMovedChainCheck(boundary *EvsMovedBoundary, version uint64, chain [sha256.Size]byte) error {
	if boundary == nil || version != boundary.Version || chain == boundary.Chain {
		return nil
	}
	return fmt.Errorf("%w: the moved history does not reach its EvsMoved's head", ErrEvsChainBroken)
}
