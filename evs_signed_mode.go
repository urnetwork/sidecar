// The mode of a ref, git or file, that the statement at its pinned head signs (§11.11, QD-1758). It is kept with the pin, on the
// disk too, by whichever call of the client reached that statement, and so is whether the ref is its repository's main. evs
// sends a read the statements past its pin alone: while only a read's own statements told the mode, one that found the head
// pinned already, by a clone or before a restart, left the repository's mode unknown until its next push. git was refused in it
// then, and a clone's changes weren't seen under its files.
//
//	pinned   HeldMainRefModes answers by the pin where nothing has read the ref since the start, without the network
//	asked    a pin of before has no mode. MainRefMode reads the head, and asks for the one statement at it once more, past no
//	         pin: it proves itself by its signature and by the chain that it gives on its base, which has to be the pin's
//	unknown  where evs can't be reached that is an error, and nobody takes it for a repository of files

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The mode that a verified statement of a shared ref signs, nil for a deletion and for any other ref.
func evsSignedModeOf(statement *EvsVerifiedStatement) *evsHeldRefMode {
	if statement == nil || statement.Statement == nil {
		return nil
	}
	push := statement.Statement.Push
	if protocol.EvsRefKind(push.GetRefKind()) != protocol.EvsRefKind_EVS_REF_SHARED || push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) != 0 {
		return nil
	}
	switch mode := protocol.EvsRefMode(push.GetRefMode()); mode {
	case protocol.EvsRefMode_EVS_REF_GIT, protocol.EvsRefMode_EVS_REF_FILE:
		return &evsHeldRefMode{chain: statement.Chain, mode: mode}
	}
	return nil
}

// The mode that the head's own statement signs, nil where its walk doesn't have that one.
func (self *EvsVerifiedHead) signedMode() *evsHeldRefMode {
	mode := self.walkMode
	if statement, ok := self.StatementAt(self.Version); ok {
		mode = evsSignedModeOf(statement)
	}
	if self.Gap || mode == nil || mode.chain != self.Chain {
		return nil
	}
	return mode
}

// The mode kept with the pin of a head, nil where the pin is of another one or has none.
func (self *EvsClient) pinnedMode(repoId Id, refId Id, version uint64, chain [sha256.Size]byte) *evsHeldRefMode {
	pin, isPinned, err := self.pins.Pin(repoId, refId)
	if err != nil || !isPinned || pin.Version != version || pin.Chain != chain || pin.RefMode == protocol.EvsRefMode_EVS_REF_MODE_UNSPECIFIED {
		return nil
	}
	return &evsHeldRefMode{chain: chain, mode: pin.RefMode}
}

// Keeps which ref of a repository is its main, once its name was resolved.
func (self *EvsClient) noteMainRef(repoId Id, refId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.mainRefIds == nil {
		self.mainRefIds = map[Id]Id{}
	}
	self.mainRefIds[repoId] = refId
}

// Whether a head is of its repository's main: by what this client knows of the ref, by the name that a call resolved, or by a
// key that the read has opened, nil for none. A listing of the root opens no key, and it alone can be all that is read.
func (self *EvsClient) isMainHead(head *EvsVerifiedHead, keys *evsReadKeys) bool {
	isKnown := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := self.refEpochs[evsRefKey{repoId: head.RepoId, refId: head.RefId}]
		mainRefId, isResolved := self.mainRefIds[head.RepoId]
		return held != nil && held.main || isResolved && mainRefId == head.RefId
	}
	if isKnown() {
		return true
	}
	if keys == nil {
		return false
	}
	for _, key := range keys.generations {
		if key.RepoId() != head.RepoId || !key.HoldsFirst() {
			continue
		}
		refKey, err := NewEvsRefKey(key)
		if err != nil {
			continue
		}
		mainId, err := EvsRefId(refKey, EvsMainRefName)
		if err == nil {
			return mainId == head.RefId
		}
	}
	return false
}

// The mode of a repository's main, asked of evs where this client doesn't hold it: unspecified for a repository without a
// commit, and an error where it can't be known now.
func (self *EvsClient) MainRefMode(ctx context.Context, repoId Id) (protocol.EvsRefMode, error) {
	const unknown = protocol.EvsRefMode_EVS_REF_MODE_UNSPECIFIED
	if mode := self.HeldMainRefModes([]Id{repoId})[repoId]; mode != unknown {
		return mode, nil
	}
	repo := self.Repo(repoId)
	refId, err := repo.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return unknown, err
	}
	if head, err := repo.readHeadAlone(ctx, refId, false); err != nil || head.Version == 0 {
		return unknown, err
	}
	pin, isPinned, err := self.pins.Pin(repoId, refId)
	if err != nil || !isPinned {
		return unknown, err
	}
	if pin.RefMode != unknown && pin.IsMain {
		return pin.RefMode, nil
	}
	if pin.RefMode == unknown {
		statement, err := self.verifier.pinnedStatement(ctx, pin)
		if err != nil {
			return unknown, err
		}
		mode := evsSignedModeOf(statement)
		if mode == nil {
			return unknown, nil
		}
		pin.RefMode = mode.mode
	}
	pin.IsMain = true
	if err := self.pins.Raise(pin); err != nil && !errors.Is(err, ErrEvsPinLower) {
		// lower: a push has moved the pin meanwhile, and a ref keeps its mode
		return unknown, err
	}
	return pin.RefMode, nil
}

// The statement at a pin, asked for by itself: the chain that it gives on the base it signs is the pin's. One that was
// written on an older base is reached by the whole history.
func (self *EvsVerifier) pinnedStatement(ctx context.Context, pin *EvsPin) (*EvsVerifiedStatement, error) {
	statements, err := self.client.readLog(ctx, pin.RepoId, pin.RefId, pin.Version, pin.Version)
	if err != nil {
		return nil, err
	}
	if len(statements) != 1 || statements[0].GetVersion() != pin.Version {
		return nil, fmt.Errorf("%w: no statement at the pinned version", ErrEvsReplyInvalid)
	}
	verified, err := self.verifyWalked(ctx, statements[0].GetStatement(), pin.RepoId, pin.RefId, pin.Version, self.client.MovedBoundary(pin.RepoId, pin.RefId))
	if err != nil {
		return nil, err
	}
	pushId, err := IdFromBytes(verified.Push.GetPushId())
	if err != nil {
		return nil, fmt.Errorf("%w: a push's id", ErrEvsReplyInvalid)
	}
	if base, err := EvsChainFromBytes(verified.Push.GetBaseChain()); err == nil && EvsChainNext(base, pushId, verified.Sha256) == pin.Chain {
		return &EvsVerifiedStatement{Version: pin.Version, Statement: verified, Chain: pin.Chain}, nil
	}
	walked, err := self.walkRange(ctx, pin.RepoId, pin.RefId, 0, EvsChainStart(pin.RepoId, pin.RefId), pin.Version)
	if err != nil {
		return nil, err
	}
	if len(walked) == 0 || walked[len(walked)-1].Chain != pin.Chain {
		return nil, fmt.Errorf("%w: the history does not chain to the pin", ErrEvsChainBroken)
	}
	return walked[len(walked)-1], nil
}
