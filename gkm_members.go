// The work a repo's keys wait for at a state, and which device does it: KF4's rotation after a reader left, the
// scheduled one, and the forming of a repo that a sidecar which signs no GroupForm of its own created.
//
//	due(S)   the newest generation does not cover the repo's holders_shrunk_at or an expiry at S (REMOVE), or it is
//	         older than ScheduleInterval (SCHEDULE)
//
//	Run      take gkm's newest generations, and rotate if one is due and this device may. The first wrap of a device
//	         that was let in is a late delivery (gkm_deliver.go), which gkm's wrap-pending hint or the granting
//	         device's DeliverFirstWrap brings.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Whether a repo's newest generation, as this device holds it, has to be followed by another at view and now, and for
// what: GkmCauseRemove where a reader that is gone opens it or it failed its checks, GkmCauseSchedule where it is only
// old, at a scheduleInterval above 0. Pure. A pin above this state, or a state that can't answer, rotates nothing on a
// guess.
func GkmRotationDue(view GkmAuthView, repoId Id, generation *GkmGeneration, poisoned bool, scheduleInterval time.Duration, now time.Time) (GkmCause, bool, error) {
	if view == nil || generation == nil || generation.Rotate == nil || now.IsZero() {
		return 0, false, fmt.Errorf("%w: a rotation is due by a state, a generation and a clock", ErrGkmMalformed)
	}
	if view.Repo(repoId) == nil {
		return 0, false, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, repoId)
	}
	madeAt := time.UnixMilli(generation.Rotate.GetTimeMs())
	gate := GkmGateCheck(view, repoId, generation.Rotate.GetAuth(), madeAt, now)
	switch {
	case poisoned || errors.Is(gate, ErrGkmGateClosed):
		return GkmCauseRemove, true, nil
	case gate == nil && 0 < scheduleInterval && madeAt.Add(scheduleInterval).Before(now):
		return GkmCauseSchedule, true, nil
	}
	return 0, false, nil
}

// How long this device's driver waits before it runs the engine for a pending change: nothing for the granting
// device, PendingCommitDelay plus jitter for every other writer.
func (self *GkmGroupClient) PendingCommitWait(granting bool) time.Duration {
	if granting {
		return 0
	}
	return self.settings.PendingCommitDelay + self.jitter(self.settings.PendingCommitJitter)
}

// EnsureWritable's step 2 and the pending hint's work: takes gkm's newest generations and rotates where one is due and
// this device may. Nil where the repo needs nothing of this device, and the wait errors of its flows.
func (self *GkmGroupClient) RunPending(ctx context.Context, repoId Id) error {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	return manager.runPendingInFlow(ctx, false)
}

// RunPending with the group's flow held. taken says that this flow took gkm's generations just before, as every write
// does: one that landed since shows as it does where it lands during a pass, by gkm's refusal of the claim.
func (self *gkmGroupManager) runPendingInFlow(ctx context.Context, taken bool) error {
	state, err := self.client.currentState()
	if err != nil {
		return err
	}
	if !taken {
		if err := self.takeGenerationsInFlow(ctx, state); err != nil {
			return err
		}
	}
	cause, due, err := self.rotationDueInFlow(state)
	if err != nil || !due {
		return err
	}
	_, err = self.rotateInFlow(ctx, cause)
	return err
}

// The pending work of every repo this device holds a group of whose newest generation, as held here, a reader dropped at
// the newest state still opens: what the device that signed a revocation does at once (KF4's "the revoking device
// first"). A repo it may not rotate is left to its writers, and one it holds no key of to its next sync. The error names
// what failed, after every repo had its turn.
func (self *GkmGroupClient) RunRemovals(ctx context.Context) error {
	repoIds, err := self.heldRepoIds()
	if err != nil {
		return err
	}
	errs := []error{}
	for _, repoId := range repoIds {
		if ctx.Err() != nil {
			return errors.Join(append(errs, ctx.Err())...)
		}
		due, err := self.removeDue(ctx, repoId)
		if err == nil && due {
			err = self.RunPending(ctx, repoId)
		}
		switch {
		case err == nil, errors.Is(err, ErrGkmNotWriter), errors.Is(err, ErrGkmNoRepo), errors.Is(err, ErrGkmKeyMissing):
		default:
			errs = append(errs, fmt.Errorf("repo %s: %w", repoId, err))
		}
	}
	return errors.Join(errs...)
}

// Whether the newest generation held here is one a dropped reader holds, by this device's own records alone.
func (self *GkmGroupClient) removeDue(ctx context.Context, repoId Id) (bool, error) {
	manager := self.manager(repoId)
	if err := manager.flowLock.LockWithin(ctx); err != nil {
		return false, err
	}
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return false, err
	}
	cause, due, err := manager.rotationDueInFlow(state)
	return due && cause == GkmCauseRemove, err
}

// What a member device's state says of an agent repo that an agents' enclave of its member created (DESIGN-COMPUTE
// §16.6, §20.5): Form when this device forms its group, KF1's steps 2 to 4 as the group's creator, since an enclave
// signs no GroupForm; a Verdict that refuses when the repo's RepoCreate cannot stand at this state, which leaves it
// keying with an alarm; neither when the repo is another device's to form, or no enclave's.
type GkmAgentRepo struct {
	// The RepoCreate's signer: the repo's first admin, whose row signs itself in (owner decision 8).
	CreatorId Id
	// The creator is an agents' enclave and the repo its sponsor's agent repo.
	Enclave bool
	Form    bool
	Verdict GkmVerdict
}

// QD-638's member side as a pure function of a state: whether sidecarId forms the group of repoId at view and now. A
// standing device of the sponsor forms it, one that administers the repo, since gkm takes a GroupForm from an admin
// alone (GkmFormSignerAllowed), that isn't read_only and holds the repo's key. An incarnation that ended before its
// repo was formed leaves it keying and alarms nobody, as its successor makes a repo of its own; a repo bound to another
// member than its creator's sponsor is refused. A repo deleted, and one no enclave created, is not this device's to
// form here.
func GkmFormsAgentRepo(view GkmAuthView, repoId Id, sidecarId Id, now time.Time) (*GkmAgentRepo, error) {
	if view == nil {
		return nil, fmt.Errorf("%w: no verified state", ErrGkmUnavailable)
	}
	repo := view.Repo(repoId)
	if repo == nil {
		return nil, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, repoId)
	}
	if repo.GetDeletion() != nil {
		return &GkmAgentRepo{}, nil
	}
	enclaveId, ok := aclAgentRepoEnclave(repo, view.SidecarRow)
	if !ok {
		return &GkmAgentRepo{}, nil
	}
	agentRepo := &GkmAgentRepo{CreatorId: enclaveId, Enclave: true}
	creator := view.SidecarRow(enclaveId)
	if len(repo.GetOwnerMemberId()) == 0 || !bytes.Equal(creator.GetMemberId(), repo.GetOwnerMemberId()) {
		agentRepo.Verdict = gkmRefuse(GkmRefusalSigner, "an enclave created an agent repo that is not its sponsor's")
		return agentRepo, nil
	}
	self := view.SidecarRow(sidecarId)
	if !gkmRowStanding(creator) || creator.GetNotAfter() <= now.UnixMilli() ||
		!gkmRowStanding(self) || !gkmRowMemberDevice(self) || gkmRowReadOnly(self) {
		return agentRepo, nil
	}
	if !slices.Contains(aclRepoStandingAdmins(repo), sidecarId) {
		return agentRepo, nil
	}
	if err := GkmFormSignerAllowed(view, repoId, sidecarId); err != nil {
		if errors.Is(err, ErrGkmNotWriter) {
			return agentRepo, nil
		}
		return nil, err
	}
	holders, err := KeyHolders(view, repoId, now)
	if err != nil {
		return nil, err
	}
	agentRepo.Form = holders.Contains(GkmHolderLeaf, sidecarId.Bytes())
	return agentRepo, nil
}

// An agent repo an agents' enclave created, as gkm's reconciler reads one that has no group yet (DESIGN-COMPUTE §16.6).
type GkmEnclaveAgentRepo struct {
	// The devices that may form the group now, the repo's standing admins (see GkmFormsAgentRepo): whom gkm's
	// pending hint about it reaches. Empty while the incarnation is parked, when none of them forms it.
	FormerIds []Id
	// The incarnation was revoked or its admission ran out, so nobody forms the group any more.
	Ended bool
}

// What the state says at now of repoId, an agent repo an agents' enclave created. False for any other repo.
func GkmEnclaveAgentRepoAt(view GkmAuthView, repoId Id, now time.Time) (*GkmEnclaveAgentRepo, bool) {
	repo := view.Repo(repoId)
	if repo == nil {
		return nil, false
	}
	enclaveId, ok := aclAgentRepoEnclave(repo, view.SidecarRow)
	if !ok {
		return nil, false
	}
	creator := view.SidecarRow(enclaveId)
	switch {
	case creator.GetRevokedAt() != 0 || creator.GetNotAfter() <= now.UnixMilli():
		return &GkmEnclaveAgentRepo{Ended: true}, true
	case !gkmRowStanding(creator):
		return &GkmEnclaveAgentRepo{}, true
	}
	return &GkmEnclaveAgentRepo{FormerIds: aclRepoStandingAdmins(repo)}, true
}
