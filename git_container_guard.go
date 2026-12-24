//go:build !ios_extension && !sidecar_http

// A Git history contains earlier commits as well as the visible tip.
// A single released file therefore cannot release its entire commit,
// tree, siblings or parents (QD-2070).
package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Per-command proof. No value here comes from the worker's .git files.
type gitContainerGuard struct {
	importWrites *ProgramImportWrites
	execution    ProgramImportExecution
	repo         *EvsRepo
	hold         *HarnessHold
	view         *HarnessHoldView
	authorize    func(ctx context.Context, write bool) error
	refs         map[Id]*gitContainerRef
	// The device's own log, nil for none.
	log Logger
}

// The exact head and set of verified statements approved for this call.
type gitContainerRef struct {
	version    uint64
	chain      [sha256.Size]byte
	statements map[[sha256.Size]byte]bool
	// The chain at each version up to it.
	chains map[uint64][sha256.Size]byte
}

// The container hears one answer. What did not hold goes to this device's own log, which names no branch.
func (self *gitContainerGuard) refuse(why string) error {
	if self.log != nil {
		self.log.Infof("[harness]a container's git was refused: %s", why)
	}
	return ErrHarnessHoldUnavailable
}

// Read every push first. Never let an early accepted object reach the
// worktree before learning that this history also contains a held one.
// The list is a hint. Every accepted ref requires its own verified walk.
// The search index and the LFS objects are refs of their own, which devices
// keep in a repository beside its branches: no Git history, and none of it
// passes the pipe, since a ref that is not in refs is refused (statement,
// checkHead).
func (self *gitContainerGuard) prepare(ctx context.Context) error {
	if self == nil || self.repo == nil || self.authorize == nil || self.hold == nil || self.refs != nil {
		return ErrHarnessHoldUnavailable
	}
	view, err := self.hold.view(ctx)
	if err != nil {
		return self.refuse(err.Error())
	}
	self.view = view
	if err := self.current(ctx, false); err != nil {
		return err
	}
	listing, err := self.repo.ListRefs(ctx, nil)
	if err != nil || listing == nil || !listing.All {
		return self.refuse(fmt.Sprintf("its branches could not be listed: %v", err))
	}
	reserved, err := self.repo.reservedRefIds(ctx)
	if err != nil {
		return self.refuse(fmt.Sprintf("its reserved refs are not known: %v", err))
	}
	self.refs = map[Id]*gitContainerRef{}
	for _, hint := range listing.Refs {
		id, err := IdFromBytes(hint.GetRefId())
		if err != nil || self.refs[id] != nil {
			return self.refuse("its list of branches is not whole")
		}
		if id == reserved.indexRefId || id == reserved.lfsRefId {
			continue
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
	if err != nil || head == nil || head.Version == 0 {
		return self.refuse(fmt.Sprintf("a branch's head could not be read: %v", err))
	}
	if protocol.EvsRefMode(head.Head.GetRefMode()) != protocol.EvsRefMode_EVS_REF_GIT {
		return self.refuse("a ref that is no Git branch")
	}
	verified, err := repo.verifiedHistory(ctx, head)
	if err != nil || verified == nil || uint64(len(verified.Statements)) != head.Version {
		return self.refuse(fmt.Sprintf("a branch's history could not be verified: %v", err))
	}
	ref := &gitContainerRef{version: verified.Version, chain: verified.Chain, statements: map[[sha256.Size]byte]bool{}, chains: map[uint64][sha256.Size]byte{}}
	reads := newEvsProvenanceReads(repo, id, verified, newEvsReadKeys(repo))
	for _, entry := range verified.Statements {
		if entry == nil || entry.Statement == nil || entry.Statement.Push == nil {
			return ErrHarnessHoldUnavailable
		}
		provenance, err := reads.of(ctx, entry)
		if err != nil {
			return self.refuse("who made a push could not be read")
		}
		if !self.permits(provenance) && !self.ownImport(ctx, entry.Statement, provenance) {
			return self.refuse(fmt.Sprintf("push %d of a branch is held", entry.Version))
		}
		ref.statements[entry.Statement.Sha256], ref.chains[entry.Version] = true, entry.Chain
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

// Whether the push is this import's own work, which left its container and so was all there already: §7.8's exception, read
// as narrowly as it serves an import (§43.12). Its agent pushed it, or its person's device did, with only the messages
// and the committer changed for their pull request. Anyone else's tainted push stays held, another enclave's of the same
// member included.
func (self *gitContainerGuard) ownImport(ctx context.Context, statement *EvsStatement, provenance *EvsPushProvenance) bool {
	if self.importWrites == nil || self.view == nil || self.view.Settings == nil || self.view.Settings.File == nil ||
		provenance == nil || provenance.LimitedUse {
		return false
	}
	signer, ok := programImportPusher(statement, provenance, self.execution.AgentId)
	return ok && (slices.Contains(enclaveIncarnationDevices(self.view.Settings.File), signer) || self.importWrites.owner != nil && self.importWrites.owner(ctx, signer))
}

// A revoked grant or changed reach invalidates the complete call.
func (self *gitContainerGuard) current(ctx context.Context, write bool) error {
	if self.importWrites != nil {
		current, err := self.importWrites.current(ctx)
		if err != nil || current != self.execution || self.view == nil ||
			current.EnclaveId != self.view.EnclaveId || current.Incarnation != self.view.Incarnation || current.MemberId != self.view.SponsorId {
			self.refuse("the import's run is not confirmed by its person's device")
			return ErrProgramImportHeld
		}
	}
	view, err := self.hold.view(ctx)
	if err != nil || !self.view.matches(view) || self.authorize == nil || self.authorize(ctx, write) != nil {
		return self.refuse("the enclave's settings or its access to the repository changed")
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
		if ref == nil || state == nil || state.RefId != key || state.StoppedAt != 0 || !self.replayed(ref, state, key == id) {
			return self.refuse("a branch moved since the clone fetched it")
		}
	}
	if self.refs[id] != nil && states[id] == nil {
		return self.refuse("the clone never fetched the branch it pushes to")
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

// Whether a clone's state of a branch is the verified one. An import may push past a branch that moved since, its own that
// its person's device cleaned for a pull request, where the clone holds an earlier state of the same history (§43.12):
// never the branch it pushes to.
func (self *gitContainerGuard) replayed(ref *gitContainerRef, state *EvsGitReplayState, pushed bool) bool {
	if state.Passed == ref.version {
		return state.Chain == ref.chain
	}
	chain, ok := ref.chains[state.Passed]
	return ok && chain == state.Chain && !pushed && self.importWrites != nil
}

// Decide before a segment leaves the device. Both the branch and tag
// paths recheck the verified head before recording every attempt.
func (self *gitContainerGuard) publication(ctx context.Context, refId Id, states map[Id]*EvsGitReplayState, args *EvsGitPublishArgs, journal *gitPushJournal) (context.Context, error) {
	publishCtx := ctx
	var review *gitImportReview
	if self != nil && self.importWrites != nil {
		var err error
		review, err = self.reviewImport(ctx, refId, args)
		if err != nil {
			return nil, err
		}
		publishCtx = context.WithValue(ctx, evsExecutionCheckKey{}, review.check)
	}
	args.OnAttempt = func(attempt *EvsGitPublishAttempt) error {
		if err := self.checkPush(ctx, refId, states); err != nil {
			return err
		}
		if review != nil {
			if err := review.attempt(attempt); err != nil {
				return err
			}
		}
		return journal.record(refId, args.RefName, attempt)
	}
	return publishCtx, nil
}

// One reviewed update. Rebuilt statements can have a fresh push id but
// cannot change either tip, the verified predecessor or the acting run.
type gitImportReview struct {
	old     *EvsGitOid
	next    EvsGitOid
	version uint64
	chain   ProgramSha256
	check   func() error
}

// Require the exact execution seen before the worker opened the clone.
// A new branch's first statement starts with its derived chain root.
func (self *gitContainerGuard) reviewImport(ctx context.Context, refId Id, args *EvsGitPublishArgs) (*gitImportReview, error) {
	if args == nil || args.Repo == nil || self.repo == nil || self.repo.repoId != args.Repo.repoId ||
		!args.RunTainted || args.AgentId == nil || *args.AgentId != self.execution.AgentId ||
		args.New == nil || args.Import || refId == (Id{}) {
		return nil, ErrProgramImportHeld
	}
	review := &gitImportReview{next: *args.New, version: args.BaseVersion, chain: args.BaseChain}
	if args.Old != nil {
		old := *args.Old
		review.old = &old
	}
	if review.version == 0 {
		if review.old != nil || args.Deleted {
			return nil, ErrProgramImportHeld
		}
		review.chain = EvsChainStart(args.Repo.repoId, refId)
	}
	check, err := self.importWrites.pushFor(ctx, self.execution, args.Repo.repoId, string(args.RefName), review.old, review.next, review.version, review.chain)
	if err != nil {
		return nil, err
	}
	review.check = func() error {
		if err := self.current(ctx, true); err != nil {
			return err
		}
		return check()
	}
	return review, review.check()
}

// No journal entry and no post on a stale or substituted attempt.
func (self *gitImportReview) attempt(attempt *EvsGitPublishAttempt) error {
	if attempt == nil || attempt.New == nil || *attempt.New != self.next ||
		!gitOidEqual(attempt.Old, self.old) || attempt.BaseVersion != self.version || attempt.BaseChain != self.chain {
		return ErrProgramImportHeld
	}
	return self.check()
}
