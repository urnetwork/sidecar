//go:build !ios_extension && !sidecar_http

// A Git history contains earlier commits as well as the visible tip.
// A single released file therefore cannot release its entire commit,
// tree, siblings or parents (QD-2070).
package sidecar

import (
	"context"
	"crypto/sha256"

	"github.com/urnetwork/sidecar/protocol"
)

// Per-command proof. No value here comes from the worker's .git files.
type gitContainerGuard struct {
	repo      *EvsRepo
	hold      *HarnessHold
	view      *HarnessHoldView
	authorize func(ctx context.Context, write bool) error
	refs      map[Id]*gitContainerRef
}

// The exact head and set of verified statements approved for this call.
type gitContainerRef struct {
	version    uint64
	chain      [sha256.Size]byte
	statements map[[sha256.Size]byte]bool
}

// Read every push first. Never let an early accepted object reach the
// worktree before learning that this history also contains a held one.
// The list is a hint. Every accepted ref requires its own verified walk.
func (self *gitContainerGuard) prepare(ctx context.Context) error {
	if self == nil || self.repo == nil || self.authorize == nil || self.hold == nil || self.refs != nil {
		return ErrHarnessHoldUnavailable
	}
	view, err := self.hold.view(ctx)
	if err != nil {
		return ErrHarnessHoldUnavailable
	}
	self.view = view
	if err := self.current(ctx, false); err != nil {
		return err
	}
	listing, err := self.repo.ListRefs(ctx, nil)
	if err != nil || listing == nil || !listing.All {
		return ErrHarnessHoldUnavailable
	}
	self.refs = map[Id]*gitContainerRef{}
	for _, hint := range listing.Refs {
		id, err := IdFromBytes(hint.GetRefId())
		if err != nil || self.refs[id] != nil {
			return ErrHarnessHoldUnavailable
		}
		if err := self.history(ctx, id); err != nil {
			return ErrHarnessHoldUnavailable
		}
	}
	return self.current(ctx, false)
}

// A file-mode or otherwise unprovable history cannot authorize Git.
func (self *gitContainerGuard) history(ctx context.Context, id Id) error {
	repo := self.repo
	done := repo.client.pins.beginRead(repo.repoId, id)
	defer done()
	head, err := repo.pinnedHead(ctx, id)
	if err != nil || head == nil || head.Version == 0 || protocol.EvsRefMode(head.Head.GetRefMode()) != protocol.EvsRefMode_EVS_REF_GIT {
		return ErrHarnessHoldUnavailable
	}
	verified, err := repo.verifiedHistory(ctx, head)
	if err != nil || verified == nil || uint64(len(verified.Statements)) != head.Version {
		return ErrHarnessHoldUnavailable
	}
	ref := &gitContainerRef{version: verified.Version, chain: verified.Chain, statements: map[[sha256.Size]byte]bool{}}
	reads := newEvsProvenanceReads(repo, id, verified, newEvsReadKeys(repo))
	for _, entry := range verified.Statements {
		if entry == nil || entry.Statement == nil || entry.Statement.Push == nil {
			return ErrHarnessHoldUnavailable
		}
		provenance, err := reads.of(ctx, entry)
		if err != nil || !self.permits(provenance) {
			return ErrHarnessHoldUnavailable
		}
		ref.statements[entry.Statement.Sha256] = true
	}
	self.refs[id] = ref
	return nil
}

// A limited-use push cannot be handed to an unmarked process. A
// reachable container also needs affirmative unheld provenance for
// every object, including commits claimed by its own guest.
func (self *gitContainerGuard) permits(provenance *EvsPushProvenance) bool {
	if provenance == nil || provenance.Refused || provenance.LimitedUse {
		return false
	}
	switch provenance.State {
	case EvsProvenanceUnattributed, EvsProvenanceAsserted, EvsProvenanceVerified:
		return !self.view.reaches() || !provenance.Tainted
	}
	return false
}

// A revoked grant or changed reach invalidates the complete call.
func (self *gitContainerGuard) current(ctx context.Context, write bool) error {
	view, err := self.hold.view(ctx)
	if err != nil || !self.view.matches(view) || self.authorize == nil || self.authorize(ctx, write) != nil {
		return ErrHarnessHoldUnavailable
	}
	return ctx.Err()
}

// No second authorization from a stale replay file or a lazy locator.
func (self *gitContainerGuard) statement(ctx context.Context, id Id, statement *EvsStatement) error {
	ref := self.refs[id]
	if statement == nil || ref == nil || !ref.statements[statement.Sha256] {
		return ErrHarnessHoldUnavailable
	}
	return self.current(ctx, false)
}

// Check exactly the verified head at the operation, including a fresh
// absence for a new ref. Ordinary local repositories have no guard.
func (self *gitContainerGuard) checkHead(ctx context.Context, head *EvsVerifiedHead) error {
	if self == nil {
		return nil
	}
	if head == nil || self.repo == nil || head.RepoId != self.repo.repoId {
		return ErrHarnessHoldUnavailable
	}
	ref := self.refs[head.RefId]
	if ref == nil && head.Version != 0 || ref != nil && (head.Version != ref.version || head.Chain != ref.chain) {
		return ErrHarnessHoldUnavailable
	}
	return self.current(ctx, false)
}

// Do not post from stale, invented or mixed replay states. The EVS
// writer still validates the branch, objects, actor and signed base.
func (self *gitContainerGuard) checkPush(ctx context.Context, id Id, states map[Id]*EvsGitReplayState) error {
	if self == nil {
		return nil
	}
	for key, state := range states {
		ref := self.refs[key]
		if ref == nil || state == nil || state.RefId != key || state.Passed != ref.version || state.Chain != ref.chain || state.StoppedAt != 0 {
			return ErrHarnessHoldUnavailable
		}
	}
	if self.refs[id] != nil && states[id] == nil {
		return ErrHarnessHoldUnavailable
	}
	if err := self.current(ctx, true); err != nil {
		return err
	}
	latest, err := self.repo.readHeadAlone(ctx, id, true)
	if err != nil {
		return ErrHarnessHoldUnavailable
	}
	return self.checkHead(ctx, latest)
}
