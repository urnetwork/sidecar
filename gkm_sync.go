// Group sync (KEYS-M2-23; R-KEYS-13, D-KEYS-14, I-16, FI-10; §10.7's KF5 and KF7, DESIGN-DETAILS 6.2.4 and 6.2.6):
// how a device that fell behind comes back to the group's newest epoch and generation.
//
//	behind   at most ResyncReplayMax epochs: each commit gkm holds past this device's is processed in order, judged
//	         at its header's pin and adopted only if it passes (gkm_members.go's Process)
//	resync   further behind, or an epoch was pruned or does not process, or this device held a leaf and holds none
//	         now while its state still seats it (removed as stale, or its MLS state lost): it opens the newest
//	         epoch's sealed GroupInfo, inline at 16 leaves or fewer and group-info above, with K_groupinfo of the
//	         generation it names, and joins by an external commit that removes its own old leaf, carries a path and
//	         GenWrap_{e+1} of the newest generation, and is checked as every member will check it before it is
//	         uploaded (R1 to R4). A device its state no longer seats awaits a re-add, reads by wraps where it is
//	         still a holder, or uses the recovery code
//	R3 wait  an external commit removes only its own old leaf, so while the newest tree holds a leaf that is no key
//	         holder at this device's state the resync waits, ErrGkmDroppedLeafStands, and asks H2
//	H2       a leaf that waits under R3, and a resync that finds no GroupInfo of the newest epoch, asks GET
//	         group-info?want=<epoch> at most once a LateAskInterval, which hints wrap-pending to the group's
//	         writers; a writer so hinted runs the pending engine, which commits the Remove, and above 16 leaves a
//	         leaf that is not read_only writes the newest epoch's GroupInfo, at most once an epoch
//	probe    the newest epoch is found from the group-info pointer, then epochs?after= to the end, uncapped
//	         (D-KEYS-18); gkm serving nothing at or past the epoch this device adopted is a fork
//
// A commit that stands at gkm and fails this device's checks is never resynced over: its refusal stands until a
// later chain shows the group repaired (§10.9), and catch-up answers ErrGkmCommitRefused.
//
// KF7, gkm unreachable: nothing here runs; cached keys serve reads and deposits (gkm_access.go, gkm_dropkey.go),
// and joins, catch-up and membership changes wait for the next hint or resync.
//
// In KeyDelivery mode (v0, owner decision 610) none of the rows above run: a sync takes the generations gkm holds past
// this device's, its first wrap or a late delivery asked for where it holds no key of the newest, walks the ladder,
// and then answers late asks (gkm_deliver.go's answerLateInFlow): a writer, or the device that signed an admission,
// writes the LATE deliveries its lost wrap-pending hints would have asked of it, to the holders the newest
// generation's own state did not hold, so a holder offline at a hint delivers at its next sync, the hourly resync's
// among them (§6.8).
//
// The commit hint's work is SyncRepo. Before the rows above it follows a re-formed group, and finishes this device's
// own re-form left at its finishing phase once gkm takes the rotation's writes, a repo re-seeded as deleted's once
// it is restored (gkm_reform.go's resume row; QD-1143). A join through this device's last-resort KeyPackage is noted
// here: it owes a path-only commit at once (gkm_selfupdate.go), and upkeep replaces the package at its next pass,
// reading LastResortJoinedAt through GkmUpkeepRole.
//
// A re-form names a new group, so the claim of its first generation hints the repo's readers on gkm:<new group>, a
// group no member holds yet. A commit hint naming a group this device holds none of has it read the forms of the repos
// it holds, and sync at once the one whose newest GroupForm names that group and verifies, which follows the form as a
// resync's sync would (followHintedGroups). A group no verified newest form names is passed over, as every hint of a
// group this device did not hold was before: the reads are all a forged one costs.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The keychain name of the time this device last joined through its last-resort KeyPackage.
const gkmLastResortJoinedRecord = "last-resort-joined"

// The hint work kind of the look for the repos hinted groups were re-formed from (followHintedGroups), one at a time
// for the whole client.
const gkmHintWorkHintedGroups = "hinted-groups"

// The barrier where a look for the repos of hinted groups has ended (followHintedGroups), every follow it made done.
const gkmBarrierHintedGroupsEnd = "gkm.hinted_groups.end"

// What an external commit is checked on: the epoch a GroupInfo names, as its tree shows it. It is no group this
// device holds, so nothing commits, processes or exports on it.
type gkmExternalBase struct {
	groupId Id
	epoch   uint64
	roster  []MlsMember
	// this device's old leaf there, or its id alone when it holds none
	self MlsMember
}

var _ MlsGroup = (*gkmExternalBase)(nil)

// The group the GroupInfo names.
func (self *gkmExternalBase) GroupId() Id {
	return self.groupId
}

// The epoch the GroupInfo names.
func (self *gkmExternalBase) Epoch() uint64 {
	return self.epoch
}

// None: this device holds no secret of the epoch.
func (self *gkmExternalBase) EpochAuthenticator() []byte {
	return nil
}

// This device's old leaf.
func (self *gkmExternalBase) Self() MlsMember {
	return self.self
}

// The leaves of the GroupInfo's tree.
func (self *gkmExternalBase) Roster() []MlsMember {
	return self.roster
}

// Refused.
func (self *gkmExternalBase) Exporter(label string, context []byte, length int) ([]byte, error) {
	return nil, ErrMlsNotMember
}

// Refused.
func (self *gkmExternalBase) GroupInfo() ([]byte, error) {
	return nil, ErrMlsNotMember
}

// Refused.
func (self *gkmExternalBase) Commit(args *MlsCommitArgs) (MlsStagedCommit, error) {
	return nil, ErrMlsNotMember
}

// Refused.
func (self *gkmExternalBase) Process(message []byte) (MlsStagedCommit, error) {
	return nil, ErrMlsNotMember
}

// KF5 for one repo, the commit hint's work and each resync's: the generations gkm holds past this device's, the
// epochs past its own by catch-up or resync, and the ladder below whatever it newly opened, after a re-formed group
// is followed and this device's own re-form finished where it may be (QD-1143). A device that holds nothing of the
// repo yet takes its first wrap if one stands. In KeyDelivery mode it then answers late asks. See the file header
// for what waits. A flow of the repo under way is waited for until ctx ends, as a sign-out's look at an inbox's key does
// (HandOnRepoKey): gkm may keep that flow for as long as it likes.
func (self *GkmGroupClient) SyncRepo(ctx context.Context, repoId Id) error {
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
	if self.args.Mls == nil {
		if err := manager.takeGenerationsInFlow(ctx, state); err != nil {
			return err
		}
		if pins, err := self.repoPins(repoId); err == nil {
			manager.walkLadderForLater(ctx, state, pins.groupId)
		}
		return manager.answerLateInFlow(ctx)
	}
	// a repo gkm has no placement of has no epochs to follow either
	if err := manager.takeGenerationsInFlow(ctx, state); err != nil && (!errors.Is(err, ErrGkmKeyMissing) || IsGkmStatus(err, http.StatusNotFound)) {
		return err
	}
	if err := manager.syncEpochsInFlow(ctx, state); err != nil {
		return err
	}
	// a leaf_wrap of the newest generation opens once its epoch is adopted
	if err := manager.openNewestInFlow(ctx, state); err != nil {
		return err
	}
	pins, err := self.repoPins(repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	// an epoch's GenWrap may have brought a generation this device had no delivery of
	manager.walkLadderForLater(ctx, state, pins.groupId)
	return nil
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
		kind := "commit"
		if self.KeyDeliveryOnly() {
			kind = "sync"
		}
		self.hintWork(ctx, kind, repoId, func() { self.logFlowError(kind, self.SyncRepo(ctx, repoId)) })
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

// The behind, resync and probe rows for a device that holds, or held, a leaf of the repo's group. Nothing for one
// that never did: it joins by a Welcome (KF2).
func (self *gkmGroupManager) syncEpochsInFlow(ctx context.Context, state GkmAuthView) error {
	client := self.client
	if client.args.Mls == nil {
		return nil
	}
	pins, err := client.repoPins(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	if pins.epoch == 0 && len(pins.epochAuthenticator) == 0 {
		return nil
	}
	if 0 < pins.epoch && 0 < len(pins.epochAuthenticator) {
		// gkm must still serve the epoch this device adopted, or one past it: retention never deletes the newest
		standing, err := client.args.Api.Epochs(ctx, self.repoId, pins.groupId, pins.epoch-1)
		if err != nil {
			return err
		}
		stands := 0 < len(standing.GetEpochs())
		if !stands {
			// a move's source or destination holds the repo in part, which is no rollback
			stands, err = client.pinnedEpochStands(ctx, self.repoId, pins)
			if err != nil {
				return err
			}
		}
		if !stands {
			return client.pinForked(self.repoId, pins, HeadForkGroup, pins.groupHead(), nil, nil, true, "gkm serves no epoch at or past the one this device adopted")
		}
	}
	_, err = self.catchUpInFlow(ctx, state)
	if err != nil && !errors.Is(err, ErrGkmResyncNeeded) {
		return err
	}
	if err == nil {
		pins, err = client.repoPins(self.repoId)
		if err != nil {
			return err
		}
		_, err = client.loadGroup(pins.groupId)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrMlsGroupUnknown) && !errors.Is(err, ErrMlsNotMember) {
			return err
		}
		// it held a leaf and holds none: removed, or its state was lost
	}
	_, err = self.resyncInFlow(ctx, state)
	return err
}

// The newest epoch gkm holds of the group, from the group-info pointer and then epochs?after= to the end, with the
// group-info object as gkm served it, nil for none.
func (self *gkmGroupManager) newestEpochInFlow(ctx context.Context, pins *gkmRepoPins) (*protocol.GkmEpochEntry, *protocol.GkmGroupInfoObject, error) {
	client := self.client
	after := pins.epoch
	if 0 < after {
		after -= 1
	}
	groupInfoObject, err := client.args.Api.GroupInfo(ctx, self.repoId, pins.groupId, nil)
	if IsGkmStatus(err, http.StatusNotFound) {
		groupInfoObject, err = nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if after+1 < groupInfoObject.GetEpoch() {
		after = groupInfoObject.GetEpoch() - 1
	}
	var newest *protocol.GkmEpochEntry
	for {
		reply, err := client.args.Api.Epochs(ctx, self.repoId, pins.groupId, after)
		if err != nil {
			return nil, nil, err
		}
		entries := reply.GetEpochs()
		if len(entries) == 0 {
			return newest, groupInfoObject, nil
		}
		newest = entries[len(entries)-1]
		if newest.GetEpoch() <= after {
			return nil, nil, fmt.Errorf("%w: epochs out of order", ErrGkmReplyInvalid)
		}
		after = newest.GetEpoch()
	}
}

// An epoch's header as its commit's clear framing shows it, gkm's copy where the object carries no commit or one
// whose framing does not parse.
func gkmEpochObjectHeader(object *protocol.GkmEpochObject) (*protocol.GkmCommitHeader, error) {
	header := &protocol.GkmCommitHeader{}
	if parsed, err := ParseMlsHeader(object.GetCommit()); err == nil {
		if err := proto.Unmarshal(parsed.AuthenticatedData, header); err == nil {
			return header, nil
		}
	}
	if object.GetHeader() == nil {
		return nil, fmt.Errorf("%w: an epoch with no header", ErrGkmReplyInvalid)
	}
	return object.GetHeader(), nil
}

// The resync row. resynced is false, with no error, for a device its state does not seat: it holds no leaf by right,
// and waits for a re-add or reads by wraps.
func (self *gkmGroupManager) resyncInFlow(ctx context.Context, state GkmAuthView) (resynced bool, err error) {
	client := self.client
	reader, ok := client.args.Mls.(MlsGroupInfoReader)
	if !ok {
		return false, fmt.Errorf("%w: this engine reads no GroupInfo to resync from", ErrGkmResyncNeeded)
	}
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return false, err
	}
	repo := state.Repo(self.repoId)
	if repo == nil {
		return false, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, self.repoId)
	}
	now := client.clock.Now()
	sidecarId := client.args.SidecarId
	holders, err := KeyHolders(state, self.repoId, now)
	if err != nil {
		return false, err
	}
	if !holders.Contains(GkmHolderLeaf, sidecarId.Bytes()) || gkmGroupLeafRanked(repo) && !GkmLeafEntitled(state, self.repoId, sidecarId, now) {
		return false, nil
	}

	// the newest epoch and its sealed GroupInfo
	newest, groupInfoObject, err := self.newestEpochInFlow(ctx, pins)
	if err != nil {
		return false, err
	}
	if newest == nil || newest.GetObject() == nil {
		return false, fmt.Errorf("%w: gkm holds no epoch to resync from", ErrGkmWait)
	}
	epoch := newest.GetEpoch()
	object := newest.GetObject()
	sealedGroupInfo, groupInfoGeneration := object.GetSealedGroupInfo(), object.GetGroupInfoGeneration()
	if len(sealedGroupInfo) == 0 {
		// above 16 leaves the GroupInfo rides group-info, written on request
		if groupInfoObject.GetEpoch() != epoch || len(groupInfoObject.GetSealedGroupInfo()) == 0 {
			client.askWant(ctx, self.repoId, pins.groupId, epoch)
			return false, fmt.Errorf("%w: no GroupInfo of epoch %d yet", ErrGkmWait, epoch)
		}
		sealedGroupInfo, groupInfoGeneration = groupInfoObject.GetSealedGroupInfo(), groupInfoObject.GetGeneration()
	}
	groupInfoHeld, err := client.heldGeneration(self.repoId, groupInfoGeneration)
	if err != nil {
		return false, err
	}
	if groupInfoHeld.key == nil {
		return false, fmt.Errorf("%w: generation %d, which seals the GroupInfo", ErrGkmKeyMissing, groupInfoGeneration)
	}
	groupInfo, err := OpenGkmGroupInfo(groupInfoHeld.key, pins.groupId, epoch, sealedGroupInfo)
	if err != nil {
		return false, err
	}
	groupId, groupInfoEpoch, roster, err := reader.GroupInfoRoster(groupInfo)
	if err != nil {
		return false, err
	}
	if groupId != pins.groupId || groupInfoEpoch != epoch {
		return false, fmt.Errorf("%w: a GroupInfo of another group or epoch", ErrGkmAuthentication)
	}

	// R1, R2: the newest generation, opened and judged, at a state at or past the epoch's pin and its own
	previousHeader, err := gkmEpochObjectHeader(object)
	if err != nil {
		return false, err
	}
	top, headerBytes, err := self.commitHeader(state, previousHeader)
	if err != nil {
		return false, err
	}

	// R3, before anything is staged: every leaf but this device's own old one is a key holder at this state
	base := &gkmExternalBase{groupId: groupId, epoch: epoch, roster: roster, self: MlsMember{SidecarId: sidecarId}}
	args := &MlsCommitArgs{Path: true, AuthenticatedData: headerBytes}
	keptLeafCount := 0
	for _, member := range roster {
		if member.SidecarId == sidecarId {
			base.self = member
			args.Removes = []uint32{member.LeafIndex}
			continue
		}
		keptLeafCount += 1
		if !holders.Contains(GkmHolderLeaf, member.SidecarId.Bytes()) {
			client.askWant(ctx, self.repoId, groupId, epoch+1)
			return false, fmt.Errorf("%w: a resync waits: %w", ErrGkmWait, ErrGkmDroppedLeafStands)
		}
	}
	if min(max(client.settings.SeatCount, 0), GkmSeatCount) <= keptLeafCount {
		// no free seat: it waits keyless, or reads by wraps (§8.12)
		return false, nil
	}
	staged, err := client.args.Mls.JoinExternal(groupInfo, args)
	if err != nil {
		return false, err
	}
	outcome, err := self.uploadCommitInFlow(ctx, state, base, staged, previousHeader, top, nil)
	if err != nil {
		if errors.Is(err, ErrGkmDroppedLeafStands) {
			client.askWant(ctx, self.repoId, groupId, epoch+1)
		}
		return false, err
	}
	if outcome != gkmCommitAdopted {
		// another's commit took the epoch: the next pass starts over from the newer one
		return false, fmt.Errorf("%w: the resync lost its epoch", ErrGkmWait)
	}
	// an external join is a fresh path
	return true, client.notePathCommitted(self.repoId)
}

// H2's ask, at most once a LateAskInterval for a repo. A lost ask costs latency alone, so its error is dropped.
func (self *GkmGroupClient) askWant(ctx context.Context, repoId Id, groupId Id, epoch uint64) {
	now := self.clock.Now()
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		askedAt, ok := self.repoIdWantAskedAt[repoId]
		if ok && now.Sub(askedAt) < self.settings.LateAskInterval {
			return false
		}
		self.repoIdWantAskedAt[repoId] = now
		return true
	}()
	if !due {
		return
	}
	if _, err := self.args.Api.GroupInfo(ctx, repoId, groupId, &epoch); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[gkm]a want of epoch %d failed: %v", epoch, err)
	}
}

// H2's answer on a writer or any leaf that is not read_only: the pending engine, which commits what the waiting
// leaf needs, and above 16 leaves the newest epoch's GroupInfo at group-info, which rises at each write, so one that
// already stands for the epoch answers 409 and is left.
func (self *GkmGroupClient) AnswerWant(ctx context.Context, repoId Id) error {
	pendingErr := self.RunPending(ctx, repoId)
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return err
	}
	if row := state.SidecarRow(self.args.SidecarId); !gkmRowStanding(row) || gkmRowReadOnly(row) {
		return pendingErr
	}
	pins, err := self.repoPins(repoId)
	if err != nil {
		return errors.Join(pendingErr, err)
	}
	group, err := self.loadGroup(pins.groupId)
	if errors.Is(err, ErrMlsGroupUnknown) || errors.Is(err, ErrMlsNotMember) {
		return pendingErr
	}
	if err != nil {
		return errors.Join(pendingErr, err)
	}
	if len(group.Roster()) <= self.settings.GroupInfoInlineLeafCount || group.Epoch() != pins.epoch {
		return pendingErr
	}
	top, err := self.newestHeldGeneration(repoId)
	if err != nil || top.key == nil || top.poisoned {
		return errors.Join(pendingErr, err)
	}
	groupInfo, err := group.GroupInfo()
	if err != nil {
		return errors.Join(pendingErr, err)
	}
	sealedGroupInfo, err := SealGkmGroupInfo(top.key, pins.groupId, group.Epoch(), groupInfo)
	if err != nil {
		return errors.Join(pendingErr, err)
	}
	object := &protocol.GkmGroupInfoObject{Epoch: group.Epoch(), Generation: top.generation.Rotate.GetGeneration(), SealedGroupInfo: sealedGroupInfo}
	if err := self.args.Api.UploadGroupInfo(ctx, repoId, pins.groupId, object); err != nil && !IsGkmStatus(err, http.StatusConflict) {
		return errors.Join(pendingErr, err)
	}
	return pendingErr
}

// Notes a join through this device's last-resort KeyPackage: the repo owes a path-only commit at once, and the
// package is due its replacement.
func (self *gkmGroupManager) noteLastResortJoin() error {
	client := self.client
	now := client.clock.Now()
	if err := client.editSyncRecord(self.repoId, func(record *gkmSyncRecord) { record.selfUpdateOwed = true }); err != nil {
		return err
	}
	if err := client.args.Secrets.Put(gkmLastResortJoinedRecord, binary.BigEndian.AppendUint64(nil, uint64(now.UnixMilli()))); err != nil {
		return err
	}
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	client.lastResortJoinedAt = now
	client.lastResortJoinedLoaded = true
	return nil
}

// When this device last joined a group through its last-resort KeyPackage, zero for never: what GkmUpkeepRole
// carries to upkeep, which replaces a package uploaded before it.
func (self *GkmGroupClient) LastResortJoinedAt() time.Time {
	loaded, joinedAt := func() (bool, time.Time) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.lastResortJoinedLoaded, self.lastResortJoinedAt
	}()
	if loaded {
		return joinedAt
	}
	encoded, err := self.args.Secrets.Get(gkmLastResortJoinedRecord)
	if err == nil && len(encoded) == 8 {
		joinedAt = time.UnixMilli(int64(binary.BigEndian.Uint64(encoded)))
	} else if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		// read again at the next ask
		return time.Time{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.lastResortJoinedLoaded {
		self.lastResortJoinedAt = joinedAt
		self.lastResortJoinedLoaded = true
	}
	return self.lastResortJoinedAt
}
