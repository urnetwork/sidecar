// Group sync (KEYS-M2-23; R-KEYS-13, D-KEYS-14, I-16, FI-10; §10.7's KF5 and KF7, DESIGN-DETAILS 6.2.4 and 6.2.6): how
// a device that fell behind comes back to the group's newest generation. A sync takes the generations gkm holds past
// this device's, its first wrap or a late delivery asked for where it holds no key of the newest, walks the ladder, and
// then answers late asks (gkm_deliver.go's answerLateInFlow): a writer, or the device that signed an admission, writes
// the LATE deliveries its lost wrap-pending hints would have asked of it, to the holders the newest generation's own
// state did not hold, so a holder offline at a hint delivers at its next sync, the hourly resync's among them (§6.8).
//
// KF7, gkm unreachable: nothing here runs; cached keys serve reads and deposits (gkm_access.go, gkm_dropkey.go),
// and catch-up and membership changes wait for the next hint or resync.
//
// The commit hint's work is SyncRepo. First it follows a re-formed group, and finishes this device's own re-form left
// at its finishing phase once gkm takes the rotation's writes, a repo re-seeded as deleted's once it is restored
// (gkm_reform.go's resume row; QD-1143).
//
// A re-form names a new group, so the claim of its first generation hints the repo's readers on gkm:<new group>, a
// group no member holds yet. A commit hint naming a group this device holds none of has it read the forms of the repos
// it holds, and sync at once the one whose newest GroupForm names that group and verifies, which follows the form as a
// resync's sync would (followHintedGroups). A group no verified newest form names is passed over, as every hint of a
// group this device did not hold was before: the reads are all a forged one costs.

package sidecar

import (
	"context"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The hint work kind of the look for the repos hinted groups were re-formed from (followHintedGroups), one at a time
// for the whole client.
const gkmHintWorkHintedGroups = "hinted-groups"

// The barrier where a look for the repos of hinted groups has ended (followHintedGroups), every follow it made done.
const gkmBarrierHintedGroupsEnd = "gkm.hinted_groups.end"

// KF5 for one repo, the commit hint's work and each resync's: the generations gkm holds past this device's, and the
// ladder below whatever it newly opened, after a re-formed group is followed and this device's own re-form finished
// where it may be (QD-1143). A device that holds nothing of the repo yet takes its first wrap if one stands. Then it
// answers late asks. See the file header
// for what waits. A flow of the repo under way is waited for until ctx ends, as a sign-out's look at an inbox's key does
// (HandOnRepoKey): gkm may keep that flow for as long as it likes. One that ends at an entry this device has yet to read
// runs again once it was read (followAheadPin).
func (self *GkmGroupClient) SyncRepo(ctx context.Context, repoId Id) error {
	began := self.statePosition.Value()
	err := self.syncRepoAtState(ctx, repoId)
	self.followAheadPin(repoId, began, err)
	return err
}

// SyncRepo at the state this client holds now.
func (self *GkmGroupClient) syncRepoAtState(ctx context.Context, repoId Id) error {
	manager := self.manager(repoId)
	if err := manager.flowLock.LockWithin(ctx); err != nil {
		return err
	}
	defer manager.flowLock.Unlock()
	state, err := self.keyState(repoId)
	if err != nil {
		return err
	}
	// a re-formed group is followed first (gkm_reform.go): one that fails its checks is refused and alarmed, and one
	// whose ladder is still going up, or a gkm that cannot be reached, leaves this device on the group it holds
	if _, err := manager.adoptReformInFlow(ctx, state); err != nil {
		if errors.Is(err, ErrGkmReformRefused) {
			return err
		}
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm]no re-form was followed: %v", err)
		}
	}
	// this device's own re-form left at its finishing phase is finished once gkm takes its rotation, tried at most once
	// a ReformResumeInterval; one gkm refuses, repo/ not active yet, leaves the sync to go on in the group it holds. It
	// signs, so an unconfirmed state waits here for the verified one
	if verified, _ := self.currentState(); verified == state {
		if err := manager.resumeReformInFlow(ctx, state); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[gkm]the re-form did not finish: %v", err)
		}
	}
	if err := manager.takeGenerationsInFlow(ctx, state); err != nil {
		return err
	}
	if pins, err := self.repoPins(repoId); err == nil {
		manager.walkLadderForLater(ctx, state, pins.groupId)
	}
	return manager.answerLateInFlow(ctx)
}

// The commit hint's handler, on the intake's goroutine (AttachHints): a group this device holds has its repo synced,
// one sync at a time per repo; one it holds none of is queued for the look at its held repos' forms
// (followHintedGroups), which runs on a goroutine of its own. Past HintPendingCount groups queued a new one is
// dropped, which the resync covers.
func (self *GkmGroupClient) takeCommitHint(ctx context.Context, wake *GkmHintWake) {
	if wake.GroupId == nil {
		return
	}
	groupId := *wake.GroupId
	if repoId, ok := self.heldRepoOfGroup(groupId); ok {
		self.hintWork(ctx, "sync", repoId, func() { self.logFlowError("sync", self.SyncRepo(ctx, repoId)) })
		return
	}
	queued := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, ok := self.hintedGroupIdLooks[groupId]; ok {
			return true
		}
		if self.settings.HintPendingCount <= len(self.hintedGroupIdLooks) {
			return false
		}
		self.hintedGroupIdLooks[groupId] = 0
		return true
	}()
	if queued {
		self.hintTask(ctx, gkmHintWorkHintedGroups, Id{}, func() { self.followHintedGroups(ctx) })
	}
}

// The look a commit hint naming a group this device holds none of asks for (takeCommitHint), one at a time for the
// client. A re-form of a repo this device holds names a new group, and the claim of its first generation hints the
// repo's readers on gkm:<new group> alone, so a member that passed the hint over followed the re-form only at its next
// sync or resync, the hourly one at worst, holding no key of the new group's generations until then. Each pass takes
// the groups queued and reads the forms of each repo this device holds a group of, once a pass, in the keychain's
// order, until every group it took is followed. A repo whose newest
// GroupForm names one of them, verifies under its signer's admitted key and re-forms another group, its signer allowed
// to form the repo's group at the form's pin, is synced at once, as a resync syncs it: the sync follows the form,
// checking it and the new group's ladder in full (adoptReformInFlow), and takes the new group's generations. A repo a
// sync moved to one of them since its hint came is synced as a commit hint of a held group has it. Each sync runs on
// the pass's goroutine, so a pass that ends, or waits, has finished every follow it made. A group no newest form names
// so is looked for once more HintedGroupRecheckWait later, since a gkm process serves a repo's forms from a cache up
// to its FormCacheTtl old, and then dropped: a hint is a wake and nothing more, so a forged one costs these reads and
// changes nothing, and a form that does not verify, or whose signer the rule refuses, is left to the next sync, which
// alarms it.
func (self *GkmGroupClient) followHintedGroups(ctx context.Context) {
	defer testHookBarrier(gkmBarrierHintedGroupsEnd, "")
	for ctx.Err() == nil {
		var more, recheck bool
		if !self.runHintItem(ctx, func() { more, recheck = self.lookForHintedGroups(ctx) }) || !more {
			return
		}
		if recheck && self.wait(ctx, self.settings.HintedGroupRecheckWait) != nil {
			return
		}
	}
}

// One look at the groups queued by hints, with the reads and syncs in the same admitted item.
func (self *GkmGroupClient) lookForHintedGroups(ctx context.Context) (more bool, recheck bool) {
	groupIdLooks := func() map[Id]int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		taken := self.hintedGroupIdLooks
		self.hintedGroupIdLooks = map[Id]int{}
		return taken
	}()
	if len(groupIdLooks) == 0 {
		return false, false
	}
	repoIds, err := self.heldRepoIds()
	if err != nil {
		self.logFlowError("hinted groups", err)
		return false, false
	}
	followedGroupIds := map[Id]bool{}
	for _, repoId := range repoIds {
		if ctx.Err() != nil {
			return false, false
		}
		pins, err := self.repoPins(repoId)
		if err != nil {
			continue
		}
		groupId := pins.groupId
		if _, hinted := groupIdLooks[groupId]; !hinted {
			var reformed bool
			if groupId, reformed = self.hintedReformOf(ctx, repoId, groupIdLooks); !reformed {
				continue
			}
		}
		followedGroupIds[groupId] = true
		self.logFlowError("hinted re-form", self.SyncRepo(ctx, repoId))
		if len(followedGroupIds) == len(groupIdLooks) {
			// every group taken is followed: no other repo's forms are read
			break
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for groupId, lookCount := range groupIdLooks {
			if followedGroupIds[groupId] || self.settings.HintedGroupRecheckWait <= 0 || 0 < lookCount {
				continue
			}
			if _, queued := self.hintedGroupIdLooks[groupId]; queued || self.settings.HintPendingCount <= len(self.hintedGroupIdLooks) {
				continue
			}
			self.hintedGroupIdLooks[groupId] = lookCount + 1
			recheck = true
		}
	}()
	return true, recheck
}

// The group of groupIdLooks the repo's newest GroupForm at gkm names, where that form verifies under its signer's
// admitted key, re-forms another group, and its signer may form the repo's group at the form's pin, as
// adoptReformInFlow judges a form; false for none, for a form that fails, and for a gkm or a state that does not answer
// now, which the next look or sync meets.
func (self *GkmGroupClient) hintedReformOf(ctx context.Context, repoId Id, groupIdLooks map[Id]int) (Id, bool) {
	state, err := self.keyState(repoId)
	if err != nil {
		return Id{}, false
	}
	newest, err := self.serviceForm(ctx, repoId, Id{})
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm]%s the forms a hinted group was looked for in did not read: %v", repoId, err)
		}
		return Id{}, false
	}
	if newest == nil {
		return Id{}, false
	}
	body := &protocol.GroupForm{}
	if err := proto.Unmarshal(newest.GetBody(), body); err != nil {
		return Id{}, false
	}
	groupId, err := IdFromBytes(body.GetGroupId())
	if err != nil {
		return Id{}, false
	}
	if _, hinted := groupIdLooks[groupId]; !hinted {
		return Id{}, false
	}
	form, err := gkmParseGroupForm(state, repoId, newest)
	if errors.Is(err, ErrGkmMovedFormUnvouched) {
		// following it judges who vouches for it
		err = nil
	}
	if err != nil || form.previousGroupId == (Id{}) {
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm]%s the newest GroupForm names a hinted group and re-forms none that verifies: %v", repoId, err)
		}
		return Id{}, false
	}
	verdict, err := gkmJudgeFormSigner(state, repoId, form)
	if err != nil || verdict.Refused {
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm]%s the newest GroupForm's signer is not judged allowed now: %s %v", repoId, verdict.Detail, err)
		}
		return Id{}, false
	}
	return groupId, true
}
