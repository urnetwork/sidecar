// The pending-change engine (KEYS-M2-21; DESIGN-DETAILS 6.2.4): what a group needs changed at a state, which of it
// one device may commit, and the flows that commit it: KF2 and KF3's Adds, KF4's Removes and the rotation after, and
// KF6's loser path. One commit carries every Remove the roster rule needs with every Add (R3), so no honest device
// writes an epoch that others must refuse.
//
//	Pending(S, e) for a leaf of epoch e, H = KeyHolders(S, now):
//	  removes  tree(e) \ H, every dropped leaf; in the config and directory groups a leaf that lost entitlement
//	           (§7.9's move); a stale leaf, a day past §10.9's stale rule; a joiner whose Welcome never appeared
//	           WelcomeTimeout after its epoch, which is added again in the same commit
//	  adds     member devices in H outside the tree: leaf-entitled in the config and directory groups, else seated,
//	           the earliest-admitted first up to SeatCount (§8.12); consented where the repo is owner-bound, an
//	           unconsented device parking and raising approval_pending (§8.5); and only with a KeyPackage gkm
//	           serves, which the claim tells, so a device recovering by its member's code, which uploads none before
//	           its anchor (upkeep's AwaitingAnchor), is added only after it
//	  rotate   the newest generation does not cover the repo's holders_shrunk_at or an expiry at S, or is older than
//	           ScheduleInterval
//
//	may(c)   c commits removes and adds iff c is a leaf that stands, is a member device and is not read_only, and
//	         writes the repo; in the config and directory groups such a leaf that does not write still commits the
//	         Removes and the Adds of devices whose admission it signed (owner decisions 128, 182); a wrapped writer
//	         commits nothing and rotates
//
//	Run(c)   while something is pending that c may commit: take gkm's newest generation, so a rotation that committed
//	         nothing, a wrapped writer's, is what the commit carries (QD-956); process what gkm holds past c's epoch;
//	         commit removes and adds in one commit; write each owed Welcome and its pointers; rotate if due; look
//	         again
//
// Commit is 6.2.4's machine: the commit is staged, its GenWrap sealed under the new epoch's KEK, and the committer
// runs CheckCommit on it before it uploads it; a 200 adopts it and owes its Welcome, a 409 discards it and the
// winner is processed (KF6), and an outcome it cannot learn is read back from epoch/<n>. A 403 is read against gen/
// once (QD-956): gkm's epoch PUT check refuses a header whose generation is not gen/'s newest, so a generation
// standing past the commit's is that check working, not a refusal of this device's statement. It is taken as a sync
// takes it, under the rotation checks and the ladder, and the commit is discarded for the pass to restage under it,
// with no alarm; one that fails its checks raises its own check's alarm and the commit waits; and a 403 that nothing
// newer explains is alarmed refused. Process is the same check on a commit another made, at its header's pin: a
// refusal is alarmed naming the committer and the epoch, the commit is never adopted, and a roster refusal poisons
// the generation its GenWrap carried.
//
// A leaf that may not commit the Remove its tree needs, a read_only one, commits nothing while that leaf stands
// (R3's wait): its own check refuses the commit before any upload, and a writer leaf's Remove releases it.
//
// The WelcomeTimeout re-add (§10.6's Welcomes row, QD-747): a commit's Welcome is its uploader's alone to write, and
// the uploader keeps the one it owes in the keychain, so only an uploader that never returns loses one. A writer leaf
// that adopts an Add another leaf uploaded watches for its Welcome (gkm_group.go's pending record): once, at
// WelcomeTimeout after the epoch, it asks gkm whether welcome/<n> stands; a 200 ends the watch, and on a 404 the
// joiners are Unwelcomed, removed and added again in one commit, each under a fresh KeyPackage. A joiner that
// commits, or that any commit removes, is watched no longer, and a device that reaches an epoch by any route but a
// commit it processed or made forgets what it watched, since it cannot tell what the epochs between changed. gkm's
// answer is a server's: a false 200 leaves the joiner waiting on its uploader, and a false 404 costs one Remove and
// Add, which every member checks as any commit.
//
// The first wrap of an agent or of a wrapped member device is a late delivery (gkm_deliver.go), which gkm's
// wrap-pending hint or the granting device's DeliverFirstWrap brings.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The barriers around the epoch's create, keyed <group_id>:<n>.
const (
	gkmBarrierCommitEpochBefore = "gkm.commit.epoch.before"
	gkmBarrierCommitEpochAfter  = "gkm.commit.epoch.after"
)

var (
	// A member check refused a commit this device made or received: it is never adopted.
	ErrGkmCommitRefused = errors.New("gkm: a commit failed its member checks")
	// This device's own commit would leave a leaf in the tree that is no key holder at its state, and it may not
	// commit that leaf's Remove: it commits nothing until a writer leaf does (R3's wait). It comes wrapped in
	// ErrGkmCommitRefused.
	ErrGkmDroppedLeafStands = errors.New("gkm: a dropped leaf stands in the tree")
	// This device is too far behind, or cannot process what gkm holds: it resyncs (KF5, KEYS-M2-23).
	ErrGkmResyncNeeded = errors.New("gkm: the group needs a resync")
)

// What a group needs changed at a state, as one leaf sees it. A pure function's answer: nothing here says who may
// commit it.
type GkmPending struct {
	// Leaves due a Remove, by leaf index.
	Removes []MlsMember
	// Member devices due an Add, the earliest-admitted first. A device named in Removes too is a re-add.
	Adds []Id
	// Reading member devices of a data repo left without a seat, the earliest-admitted first: each waits keyless,
	// and the writer's preview names the repo (§8.12).
	Waiting []Id
	// An owner-bound repo's owner devices that have not consented: parked, with no Add and no wrap (§8.5).
	Unconsented []Id
	// Whether a rotation is due, and for what: REMOVE when the newest generation does not cover the state,
	// SCHEDULE when it is only old.
	Rotate      bool
	RotateCause GkmCause
}

// Whether nothing is pending.
func (self *GkmPending) Empty() bool {
	return len(self.Removes) == 0 && len(self.Adds) == 0 && !self.Rotate
}

// What GkmPendingChanges reads beside the state.
type GkmPendingArgs struct {
	RepoId Id
	// tree(e): the leaves of the newest epoch this device adopted.
	Roster []MlsMember
	// gen/<g*>, the newest generation this device holds; nil reads no rotation as due.
	Generation *GkmGeneration
	// Whether this device holds that generation as poisoned.
	GenerationPoisoned bool
	// Leaves added at an epoch whose Welcome has not appeared WelcomeTimeout after it, as gkm answered this device
	// (QD-747). Each is removed and added again, both or neither: one that may not join now keeps its leaf.
	Unwelcomed []Id
	// GkmSettings.SeatCount, ScheduleInterval and StaleRemoveMargin.
	SeatCount         int
	ScheduleInterval  time.Duration
	StaleRemoveMargin time.Duration
	Now               time.Time
}

// 6.2.4's Pending(S, e): what the group of args.RepoId needs changed at view and args.Now. Pure, so the tests and
// FS-104's oracle call it as the engine does.
func GkmPendingChanges(view GkmAuthView, args *GkmPendingArgs) (*GkmPending, error) {
	if view == nil || args == nil || args.Now.IsZero() {
		return nil, fmt.Errorf("%w: pending changes need a state and a clock", ErrGkmMalformed)
	}
	repo := view.Repo(args.RepoId)
	if repo == nil {
		return nil, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, args.RepoId)
	}
	holders, err := KeyHolders(view, args.RepoId, args.Now)
	if err != nil {
		return nil, err
	}
	leafRanked := gkmGroupLeafRanked(repo)
	seatCount := min(max(args.SeatCount, 0), GkmSeatCount)
	pending := &GkmPending{}

	// whether a key holder may be added now: a standing member device, consented where the repo is owner-bound, and
	// leaf-entitled where the group seats by rank
	mayJoin := func(sidecarId Id) bool {
		row := view.SidecarRow(sidecarId)
		if !gkmRowMemberDevice(row) || !gkmRowStanding(row) {
			return false
		}
		if ownerMemberId := repo.GetOwnerMemberId(); 0 < len(ownerMemberId) && bytes.Equal(ownerMemberId, row.GetMemberId()) &&
			!slices.ContainsFunc(repo.GetConsentedSidecarIds(), func(consented []byte) bool { return bytes.Equal(consented, sidecarId.Bytes()) }) {
			pending.Unconsented = append(pending.Unconsented, sidecarId)
			return false
		}
		// past the first 1,000 of a ranked group it reads by wraps
		return !leafRanked || GkmLeafEntitled(view, args.RepoId, sidecarId, args.Now)
	}

	inTree := map[Id]bool{}
	readdIds := []Id{}
	for _, member := range args.Roster {
		inTree[member.SidecarId] = true
		switch {
		case !holders.Contains(GkmHolderLeaf, member.SidecarId.Bytes()):
			// dropped: a revocation, park, Suspend, grant end or expiry
		case leafRanked && !GkmLeafEntitled(view, args.RepoId, member.SidecarId, args.Now):
			// §7.9's move: it reads on by wraps
		case GkmLeafStale(view, member, args.Now.Add(-args.StaleRemoveMargin)):
			// quiet past stale_leaf_days: it returns by resync
		case slices.Contains(args.Unwelcomed, member.SidecarId):
			// its Welcome never appeared: removed and added again, or left as it is where it may not join now, since
			// a Remove of a holder is valid only with its re-add (§10.9's Remove row)
			if !mayJoin(member.SidecarId) {
				continue
			}
			readdIds = append(readdIds, member.SidecarId)
		default:
			continue
		}
		pending.Removes = append(pending.Removes, member)
	}
	slices.SortFunc(pending.Removes, func(a MlsMember, b MlsMember) int { return cmp.Compare(a.LeafIndex, b.LeafIndex) })

	// the member devices that read and have no leaf
	candidateIds := []Id{}
	for _, holder := range holders {
		if holder.Kind != GkmHolderLeaf {
			continue
		}
		sidecarId, err := IdFromBytes(holder.Id)
		if err != nil {
			return nil, fmt.Errorf("%w: a holder's id", ErrGkmMalformed)
		}
		if inTree[sidecarId] || !mayJoin(sidecarId) {
			continue
		}
		candidateIds = append(candidateIds, sidecarId)
	}
	// a re-added joiner keeps the seat its leaf holds, and the rest fill what the Removes free
	keptLeafCount := len(args.Roster) - len(pending.Removes) + len(readdIds)
	adds, waiting := gkmFillSeats(view, candidateIds, max(seatCount-keptLeafCount, 0))
	pending.Adds, pending.Waiting = append(readdIds, adds...), waiting

	if args.Generation != nil && args.Generation.Rotate != nil {
		rotate := args.Generation.Rotate
		generationTime := time.UnixMilli(rotate.GetTimeMs())
		gate := GkmGateCheck(view, args.RepoId, rotate.GetAuth(), generationTime, args.Now)
		switch {
		case args.GenerationPoisoned || errors.Is(gate, ErrGkmGateClosed):
			pending.Rotate = true
			pending.RotateCause = GkmCauseRemove
		case gate != nil:
			// the pin is above this state, or the state cannot answer: nothing is rotated on a guess
		case 0 < args.ScheduleInterval && generationTime.Add(args.ScheduleInterval).Before(args.Now):
			pending.Rotate = true
			pending.RotateCause = GkmCauseSchedule
		}
	}
	return pending, nil
}

// 6.2.4's may(c): which of pending this sidecar may commit from its leaf at a state. The Removes are all or none,
// since a commit that carries only some breaks the roster rule; the Adds are those it may make.
func GkmMayCommit(view GkmAuthView, repoId Id, sidecarId Id, roster []MlsMember, pending *GkmPending) (removes []MlsMember, adds []Id) {
	repo := view.Repo(repoId)
	row := view.SidecarRow(sidecarId)
	isLeaf := slices.ContainsFunc(roster, func(member MlsMember) bool { return member.SidecarId == sidecarId })
	if repo == nil || pending == nil || !isLeaf || !gkmRowStanding(row) || !gkmRowMemberDevice(row) || gkmRowReadOnly(row) {
		return nil, nil
	}
	if slices.ContainsFunc(pending.Removes, func(member MlsMember) bool { return member.SidecarId == sidecarId }) {
		// a leaf never removes itself, and one due a Remove commits nothing
		return nil, nil
	}
	if gkmWrites(view, repoId, sidecarId) {
		return pending.Removes, pending.Adds
	}
	if !gkmGroupLeafRanked(repo) {
		return nil, nil
	}
	for _, addId := range pending.Adds {
		addRow := view.SidecarRow(addId)
		if addRow != nil && slices.ContainsFunc(addRow.GetAdmissionSigners(), func(signer []byte) bool { return bytes.Equal(signer, sidecarId.Bytes()) }) {
			adds = append(adds, addId)
		}
	}
	return pending.Removes, adds
}

// Whether this sidecar signed the admission of a device pending changes would add: the granting device, which
// commits at once while other writer leaves wait PendingCommitDelay (KF2, KF3).
func GkmGrantingDevice(view GkmAuthView, sidecarId Id, pending *GkmPending) bool {
	for _, addId := range pending.Adds {
		row := view.SidecarRow(addId)
		if row != nil && slices.ContainsFunc(row.GetAdmissionSigners(), func(signer []byte) bool { return bytes.Equal(signer, sidecarId.Bytes()) }) {
			return true
		}
	}
	return false
}

// What a device sees pending for a repo now, and whether it is the granting device: what its driver reads to decide
// when to run the engine. ErrGkmKeyMissing for a repo this device holds no group of.
func (self *GkmGroupClient) Pending(ctx context.Context, repoId Id) (*GkmPending, bool, error) {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return nil, false, err
	}
	pins, err := self.repoPins(repoId)
	if err != nil {
		return nil, false, err
	}
	pending, _, err := manager.pendingInFlow(state, pins)
	if err != nil {
		return nil, false, err
	}
	return pending, GkmGrantingDevice(state, self.args.SidecarId, pending), nil
}

// How long this device's driver waits before it runs the engine for a pending change: nothing for the granting
// device, PendingCommitDelay plus jitter for every other writer.
func (self *GkmGroupClient) PendingCommitWait(granting bool) time.Duration {
	if granting {
		return 0
	}
	return self.settings.PendingCommitDelay + self.jitter(self.settings.PendingCommitJitter)
}

// Pending at a state for this device: its tree where it is a leaf, an empty one where it holds no leaf.
func (self *gkmGroupManager) pendingInFlow(state GkmAuthView, pins *gkmRepoPins) (*GkmPending, MlsGroup, error) {
	client := self.client
	args := &GkmPendingArgs{
		RepoId:            self.repoId,
		SeatCount:         client.settings.SeatCount,
		ScheduleInterval:  client.settings.ScheduleInterval,
		StaleRemoveMargin: client.settings.StaleRemoveMargin,
		Now:               client.clock.Now(),
	}
	group, err := client.loadGroup(pins.groupId)
	switch {
	case err == nil:
		args.Roster = group.Roster()
		// the joiners gkm answered have no Welcome (askWelcomesInFlow), and only while the group stands at the epoch
		// their watches were noted at: this device's own Welcomes are never lost, since they are in the keychain
		// before their commit is uploaded (writeOwedWelcomes)
		if group.Epoch() == pins.epoch {
			args.Unwelcomed, err = self.unwelcomedInFlow(state, pins)
			if err != nil {
				return nil, nil, err
			}
		}
	case errors.Is(err, ErrMlsGroupUnknown) || errors.Is(err, ErrMlsNotMember):
		group = nil
	default:
		return nil, nil, err
	}
	if top, err := client.newestHeldGeneration(self.repoId); err == nil {
		args.Generation = top.generation
		args.GenerationPoisoned = top.poisoned
	} else if !errors.Is(err, ErrGkmKeyMissing) {
		return nil, nil, err
	}
	pending, err := GkmPendingChanges(state, args)
	if err != nil {
		return nil, nil, err
	}
	if group == nil {
		// a sidecar that holds no leaf sees no tree: it commits nothing, and only its rotation is its own
		pending.Adds, pending.Removes, pending.Waiting = nil, nil, nil
	}
	return pending, group, nil
}

// EnsureWritable's step 2 and the pending hint's work (6.2.4's Run(c)): processes what gkm holds past this device's
// epoch, commits every pending Remove and Add this device may, writes the Welcomes it owes, and rotates when the
// newest generation does not cover its state or is past its schedule, until nothing it may do is left. It returns
// nil when the group needs nothing of this device, ErrGkmCommitRefused when a commit that stands at gkm failed its
// checks, and the wait errors of its flows.
func (self *GkmGroupClient) RunPending(ctx context.Context, repoId Id) error {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	return manager.runPendingInFlow(ctx, false)
}

// RunPending with the group's flow held. Each pass is one of PendingPassCount: one that loses its epoch to another's
// commit (KF6), or whose commit a newer generation outran at gkm (QD-956), leaves the next to commit what remains.
// taken says that this flow took gkm's generations just before, as every write does: the first pass then asks for none,
// and one that landed since shows as it does where it lands during a pass, by gkm's refusal of the commit or the claim.
func (self *gkmGroupManager) runPendingInFlow(ctx context.Context, taken bool) error {
	client := self.client
	if client.args.Mls == nil {
		state, err := client.currentState()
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
	for passCount := 0; passCount < max(1, client.settings.PendingPassCount); passCount += 1 {
		state, err := client.currentState()
		if err != nil {
			return err
		}
		pins, err := client.repoPins(self.repoId)
		if err != nil {
			return err
		}
		// a Welcome owed from before a kill goes first: its joiners wait on it
		if err := self.writeOwedWelcomes(ctx, pins.groupId); err != nil {
			return err
		}
		// gkm's newest generation before any commit (QD-956): a rotation that committed nothing reaches a leaf by no
		// epoch, and gkm refuses a header below gen/'s newest, so it is taken here as a sync takes it
		if !taken || 0 < passCount {
			if err := self.refreshGenerationsInFlow(ctx, state); err != nil && !errors.Is(err, ErrGkmKeyMissing) {
				return err
			}
		}
		if _, err := self.catchUpInFlow(ctx, state); err != nil {
			return err
		}
		// a leaf_wrap of the newest generation opens once its epoch is adopted
		if err := self.openNewestInFlow(ctx, state); err != nil {
			return err
		}
		pins, err = client.repoPins(self.repoId)
		if err != nil {
			return err
		}
		// QD-747: each Add another leaf uploaded whose WelcomeTimeout has passed is asked for, once
		if err := self.askWelcomesInFlow(ctx, state, pins); err != nil {
			return err
		}
		pending, group, err := self.pendingInFlow(state, pins)
		if err != nil {
			return err
		}
		for _, sidecarId := range pending.Unconsented {
			client.alarm(&GkmAlarm{Kind: GkmAlarmApprovalPending, RepoId: self.repoId, GroupId: pins.groupId, SidecarId: sidecarId, Detail: "an owner-bound repo's device waits for consent"})
		}
		lost := false
		if group != nil {
			removes, adds := GkmMayCommit(state, self.repoId, client.args.SidecarId, group.Roster(), pending)
			if client.authForked() {
				// a device to be added again keeps its leaf, as one with no KeyPackage does
				removes = slices.DeleteFunc(slices.Clone(removes), func(member MlsMember) bool { return slices.Contains(adds, member.SidecarId) })
				adds = nil
			}
			if 0 < len(removes) || 0 < len(adds) {
				outcome, err := self.commitMembersInFlow(ctx, state, pins, group, removes, adds)
				if err != nil {
					return err
				}
				switch outcome {
				case gkmCommitLost:
					// KF6: the winner is processed at the next pass, and what remains is committed after
					lost = true
				case gkmCommitStale:
					// QD-956: the generation that outran it is held, and the next pass restages under it
					lost = true
				case gkmCommitNothing:
					// no Remove to make and no KeyPackage to add with: the joiners wait
				}
				if err := self.writeOwedWelcomes(ctx, pins.groupId); err != nil {
					return err
				}
			}
		}
		if lost {
			continue
		}
		if pending.Rotate {
			holders, err := KeyHolders(state, self.repoId, client.clock.Now())
			if err != nil {
				return err
			}
			if self.mayRotate(state, holders, client.clock.Now()) == nil {
				if _, err := self.rotateInFlow(ctx, pending.RotateCause); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return fmt.Errorf("%w: the commit lost its epoch or its generation %d times", ErrGkmWait, max(1, client.settings.PendingPassCount))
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
	if self.args.Mls != nil {
		// a leaf's Remove is the pending engine's to find
		return true, nil
	}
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

// How a commit of this device ended.
type gkmCommitOutcome int

const (
	// gkm answered 200 and the commit is adopted.
	gkmCommitAdopted gkmCommitOutcome = iota + 1
	// gkm answered 409: another's commit holds the epoch, and this one is discarded.
	gkmCommitLost
	// Nothing was committed: no Remove was due and no device to add had a KeyPackage.
	gkmCommitNothing
	// gkm answered 403 to a header a newer generation outran (QD-956): this device now holds that generation, opened
	// and judged, and the commit is discarded to be staged again under it.
	gkmCommitStale
)

// One KeyPackage claimed for an Add.
type gkmClaimedKeyPackage struct {
	sidecarId  Id
	ref        []byte
	keyPackage []byte
}

// KF2 to KF4's commit: claims a KeyPackage for each Add, a device with none waiting, and commits them with every
// Remove in one commit.
func (self *gkmGroupManager) commitMembersInFlow(ctx context.Context, state GkmAuthView, pins *gkmRepoPins, group MlsGroup, removes []MlsMember, adds []Id) (gkmCommitOutcome, error) {
	client := self.client
	claimed := []*gkmClaimedKeyPackage{}
	for _, addId := range adds {
		reply, err := client.args.Api.ClaimKeyPackage(ctx, self.repoId, pins.groupId, addId)
		if IsGkmStatus(err, http.StatusNotFound) {
			// it has uploaded none yet: it waits, and where the group wraps it reads by a first wrap
			continue
		}
		if err != nil {
			return 0, err
		}
		claimed = append(claimed, &gkmClaimedKeyPackage{sidecarId: addId, ref: reply.GetKeyPackageRef(), keyPackage: reply.GetKeyPackage()})
	}
	// a re-add needs its KeyPackage: without one the joiner keeps its leaf and its Welcome is still owed by another
	keptRemoves := []MlsMember{}
	for _, member := range removes {
		readded := slices.Contains(adds, member.SidecarId)
		if readded && !slices.ContainsFunc(claimed, func(keyPackage *gkmClaimedKeyPackage) bool { return keyPackage.sidecarId == member.SidecarId }) {
			continue
		}
		keptRemoves = append(keptRemoves, member)
	}
	if len(keptRemoves) == 0 && len(claimed) == 0 {
		return gkmCommitNothing, nil
	}
	args := &MlsCommitArgs{Path: 0 < len(keptRemoves)}
	for _, member := range keptRemoves {
		args.Removes = append(args.Removes, member.LeafIndex)
	}
	recipients := []*protocol.GkmWelcomeRecipient{}
	for _, keyPackage := range claimed {
		args.Adds = append(args.Adds, keyPackage.keyPackage)
		recipients = append(recipients, &protocol.GkmWelcomeRecipient{SidecarId: keyPackage.sidecarId.Bytes(), KeyPackageRef: keyPackage.ref})
	}
	return self.commitInFlow(ctx, state, pins, group, args, recipients)
}

// A path-only commit of this device's leaf, a self-update (§10.4, D-KEYS-26), under the same rules as any commit: a
// read_only leaf's too, which its own check refuses while its tree holds a dropped leaf (R3's wait).
func (self *GkmGroupClient) SelfUpdate(ctx context.Context, repoId Id) error {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return err
	}
	if _, err := manager.catchUpInFlow(ctx, state); err != nil {
		return err
	}
	pins, err := self.repoPins(repoId)
	if err != nil {
		return err
	}
	group, err := self.loadGroup(pins.groupId)
	if err != nil {
		return err
	}
	outcome, err := manager.commitInFlow(ctx, state, pins, group, &MlsCommitArgs{Path: true}, nil)
	if err != nil {
		return err
	}
	if outcome != gkmCommitAdopted {
		// another's commit took the epoch, or a newer generation outran it (QD-956): the next pass processes the
		// one or carries the other, and the self-update is due again after
		return fmt.Errorf("%w: the self-update lost its epoch or its generation", ErrGkmWait)
	}
	return nil
}

// 6.2.4's Commit: stages args on group, seals GenWrap_{e+1} and, at 16 leaves or fewer, GroupInfo_{e+1}, checks the
// staged commit as every member will, and uploads it.
func (self *gkmGroupManager) commitInFlow(ctx context.Context, state GkmAuthView, pins *gkmRepoPins, group MlsGroup, args *MlsCommitArgs, recipients []*protocol.GkmWelcomeRecipient) (gkmCommitOutcome, error) {
	client := self.client
	// R1: at the newest epoch this device adopted, with a state at or past its pin and the generation's
	if group.Epoch() != pins.epoch {
		return 0, fmt.Errorf("%w: the engine's epoch %d is not the pinned %d", ErrGkmResyncNeeded, group.Epoch(), pins.epoch)
	}
	previousHeader := &protocol.GkmCommitHeader{}
	if err := proto.Unmarshal(pins.epochHeader, previousHeader); err != nil {
		return 0, fmt.Errorf("%w: the pinned epoch's header", ErrGkmMalformed)
	}
	top, headerBytes, err := self.commitHeader(state, previousHeader)
	if err != nil {
		return 0, err
	}
	stagedArgs := *args
	stagedArgs.AuthenticatedData = headerBytes
	staged, err := group.Commit(&stagedArgs)
	if err != nil {
		return 0, err
	}
	outcome, err := self.uploadCommitInFlow(ctx, state, group, staged, previousHeader, top, recipients)
	if err == nil && outcome == gkmCommitAdopted && args.Path {
		// this leaf's path is fresh: the self-update interval starts over, and a last-resort join's is paid
		err = client.notePathCommitted(self.repoId)
	}
	return outcome, err
}

// The generation a commit carries and its header, under R1 and R2: the newest generation this device holds, opened
// and not poisoned, with this state at or past the previous epoch's pin and that generation's.
func (self *gkmGroupManager) commitHeader(state GkmAuthView, previousHeader *protocol.GkmCommitHeader) (*gkmHeldGeneration, []byte, error) {
	if err := self.checkRecordsLog(state); err != nil {
		return nil, nil, err
	}
	top, err := self.client.newestHeldGeneration(self.repoId)
	if err != nil {
		return nil, nil, err
	}
	if top.key == nil || top.poisoned {
		// nothing is sealed to a poisoned generation: the rotation past it comes first
		return nil, nil, fmt.Errorf("%w: generation %d is poisoned or unopened", ErrGkmWait, top.generation.Rotate.GetGeneration())
	}
	if floor := max(previousHeader.GetAuth().GetVersion(), top.generation.Rotate.GetAuth().GetVersion()); state.Pin().GetVersion() < floor {
		return nil, nil, gkmPinAhead(floor, "this state is below the epoch's or the generation's pin")
	}
	header := &protocol.GkmCommitHeader{Generation: top.generation.Rotate.GetGeneration(), Auth: state.Pin()}
	headerBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(header)
	if err != nil {
		return nil, nil, err
	}
	return top, headerBytes, nil
}

// The rest of 6.2.4's Commit for a commit staged on base's epoch, a member's on its own group or a resync's or
// recovery self-join's external commit on the epoch its GroupInfo names: GenWrap_{e+1}, unless the staged header
// says generation 0, the committer's own check, GroupInfo_{e+1}, the upload and its outcome. A staged commit that
// is not adopted is discarded.
func (self *gkmGroupManager) uploadCommitInFlow(ctx context.Context, state GkmAuthView, base MlsGroup, staged MlsStagedCommit, previousHeader *protocol.GkmCommitHeader, top *gkmHeldGeneration, recipients []*protocol.GkmWelcomeRecipient) (gkmCommitOutcome, error) {
	client := self.client
	groupId := base.GroupId()
	generation := top.generation.Rotate.GetGeneration()
	headerBytes := staged.AuthenticatedData()
	adopted := false
	defer func() {
		if !adopted {
			staged.Discard()
		}
	}()
	epoch := staged.Epoch()
	now := client.clock.Now()
	checkArgs := &GkmCommitCheckArgs{RepoId: self.repoId, PreviousHeader: previousHeader, Time: now, Now: now}
	stagedHeader := &protocol.GkmCommitHeader{}
	if err := proto.Unmarshal(headerBytes, stagedHeader); err != nil {
		return 0, fmt.Errorf("%w: the staged commit's header", ErrGkmMalformed)
	}
	var genWrap []byte
	if stagedHeader.GetGeneration() != 0 {
		kek, err := MlsKek(staged, self.repoId)
		if err != nil {
			return 0, err
		}
		genWrap, err = SealGkmGenWrap(top.key, groupId, epoch, kek)
		clear(kek)
		if err != nil {
			return 0, err
		}
		checkArgs.Generation, checkArgs.GenWrap = top.generation, genWrap
	}
	// else §10.8's generation-0 self-join (gkm_recovery.go): no GenWrap, so the epoch hands no generation to the
	// lost devices' leaves, and its GroupInfo seals under the newest generation the joiner holds (QD-165)
	// the committer's own check: a commit others must refuse leaks the moment it stands, so it is never uploaded
	check, err := CheckCommit(state, base, staged, checkArgs)
	if err != nil {
		return 0, err
	}
	if check.Verdict.Refused {
		if check.Verdict.Reason == GkmRefusalRoster {
			// R3's wait: a leaf this commit may not remove stands in the tree, and a writer leaf's Remove releases it
			return 0, fmt.Errorf("%w: %w: %s", ErrGkmCommitRefused, ErrGkmDroppedLeafStands, check.Verdict.Detail)
		}
		return 0, fmt.Errorf("%w: %s: %s", ErrGkmCommitRefused, check.Verdict.Reason, check.Verdict.Detail)
	}
	request := &protocol.GkmEpochRequest{Commit: staged.Message(), GenWrap: genWrap}
	var groupInfoObject *protocol.GkmGroupInfoObject
	groupInfo, err := staged.GroupInfo()
	if err != nil {
		return 0, err
	}
	sealedGroupInfo, err := SealGkmGroupInfo(top.key, groupId, epoch, groupInfo)
	if err != nil {
		return 0, err
	}
	if len(check.Roster) <= client.settings.GroupInfoInlineLeafCount {
		request.SealedGroupInfo = sealedGroupInfo
		request.GroupInfoGeneration = generation
	} else {
		groupInfoObject = &protocol.GkmGroupInfoObject{Epoch: epoch, Generation: generation, SealedGroupInfo: sealedGroupInfo}
	}

	// the Welcome this commit will owe, kept before the upload: a kill after the 200 loses nothing
	owes := 0 < len(recipients) && 0 < len(staged.Welcome())
	if owes {
		if err := self.oweWelcome(epoch, request.GetCommit(), &protocol.GkmWelcomeRequest{Welcome: staged.Welcome(), Recipients: recipients}); err != nil {
			return 0, err
		}
	}
	// a commit that never stands owes nothing
	discard := func(outcome gkmCommitOutcome) (gkmCommitOutcome, error) {
		if owes {
			if err := self.dropOwedWelcome(epoch); err != nil {
				return 0, err
			}
		}
		return outcome, nil
	}
	lose := func() (gkmCommitOutcome, error) {
		return discard(gkmCommitLost)
	}
	barrierKey := gkmPathId(groupId) + ":" + strconv.FormatUint(epoch, 10)
	landed := false
	for sendCount := 0; !landed; sendCount += 1 {
		if max(1, client.settings.CommitSendCount) <= sendCount {
			return 0, gkmUnanswered("the commit of epoch %d", epoch)
		}
		testHookBarrier(gkmBarrierCommitEpochBefore, barrierKey)
		err := client.args.Api.CommitEpoch(ctx, self.repoId, groupId, epoch, request)
		testHookBarrier(gkmBarrierCommitEpochAfter, barrierKey)
		gkmError, refused := GkmErrorOf(err)
		switch {
		case err == nil:
			landed = true
		case refused && gkmError.Status == http.StatusConflict:
			return lose()
		case refused && gkmError.Status == http.StatusForbidden:
			// its rate, pin or header check, where this device's own passed. A generation that outran the header is
			// the header check working (QD-956): taken, it is what the next pass restages under, with no alarm
			taken, err := self.takeNewerGenerationsInFlow(ctx, state, groupId, stagedHeader.GetGeneration())
			if err != nil {
				return 0, err
			}
			if taken {
				return discard(gkmCommitStale)
			}
			client.alarm(&GkmAlarm{Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: groupId, Epoch: epoch, SidecarId: client.args.SidecarId, Detail: "gkm refused a commit this device's checks passed"})
			return 0, fmt.Errorf("%w: gkm refused the commit of epoch %d", ErrGkmWait, epoch)
		case refused:
			return 0, err
		case ctx.Err() != nil:
			return 0, err
		case errors.Is(err, errGkmNoServiceToken):
			// no token could be had, after the call rode out api's gate lag and retried what may change (QD-1230):
			// nothing reached gkm, so the outcome is known, and the same bytes would meet the same refusal; an owed
			// Welcome the commit kept is dropped by the next writeOwedWelcomes, which finds no such epoch standing
			return 0, err
		default:
			// unknown: what stands at epoch/<n> says what happened
			standing, readErr := client.args.Api.Epochs(ctx, self.repoId, groupId, epoch-1)
			if readErr != nil {
				return 0, readErr
			}
			if 0 < len(standing.GetEpochs()) && standing.GetEpochs()[0].GetEpoch() == epoch {
				if !bytes.Equal(standing.GetEpochs()[0].GetObject().GetCommit(), request.GetCommit()) {
					return lose()
				}
				landed = true
			}
			// nothing there: the same bytes go again
		}
	}
	// 200: adopt
	epochAuthenticator := staged.EpochAuthenticator()
	removed := staged.Removed()
	if _, err := staged.Adopt(); err != nil {
		return 0, err
	}
	adopted = true
	err = client.advancePins(self.repoId, func(pins *gkmRepoPins) {
		pins.groupId = groupId
		pins.epoch = epoch
		pins.epochAuthenticator = epochAuthenticator
		pins.epochHeader = headerBytes
	})
	if err != nil {
		return 0, err
	}
	// what the commit removed as stale, for §7.10's view (gkm_stale.go)
	self.noteRosterChange(state, check.Header, removed, check.Roster, epoch, now)
	// a watched joiner this commit removed, a re-add's among them, is watched no longer; its own Adds are owed above
	if err := self.noteWelcomeWatches(state, groupId, epoch, now, client.args.SidecarId, nil, removed); err != nil {
		return 0, err
	}
	if groupInfoObject != nil {
		// above 16 leaves the GroupInfo rides group-info, which rises at each write; a lost one is asked for again
		// by a joiner's or a resyncer's ?want=
		if err := client.args.Api.UploadGroupInfo(ctx, self.repoId, groupId, groupInfoObject); err != nil && client.log.V(1).Enabled() {
			client.log.Infof("[gkm]group-info of epoch %d was not written: %v", epoch, err)
		}
	}
	return gkmCommitAdopted, nil
}

// QD-956's one read on a 403 (DESIGN-DETAILS 6.2.4's Commit row): gkm's epoch PUT check refuses a header whose
// generation is not gen/'s newest, so a rotation claimed since the commit was staged, a wrapped writer's that commits
// nothing above all, explains the refusal. gen/ is read once past generation, the refused header's, and each
// generation standing there is taken as the sync's refresh takes it: judged by the rotation checks on its parent,
// opened by its leaf_wrap or a delivery to this device (or held as this device's own claim, where its draft's
// commitment stands there), with the ladder walked below the newest. taken says the newest is held opened and
// unpoisoned, so the pass restages the commit under it. Not taken, with no error, is a refusal nothing newer
// explains, which the caller alarms: a generation-0 commit, which gkm holds to no newest generation; a commit on a
// group other than the one this device pins, or under a generation other than the newest it holds; no generation
// standing past it; or a read that failed. An error is a commit that waits, alarming nothing of its own: a newer
// generation that fails its checks, whose check raised its own alarm; one this device cannot open or judge yet; or a
// store's failure.
func (self *gkmGroupManager) takeNewerGenerationsInFlow(ctx context.Context, state GkmAuthView, groupId Id, generation uint64) (taken bool, err error) {
	client := self.client
	if generation == 0 {
		return false, nil
	}
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return false, err
	}
	top, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return false, err
	}
	if pins.groupId != groupId || top.generation.Rotate.GetGeneration() != generation {
		return false, nil
	}
	page, err := self.generationsPage(ctx, groupId, generation)
	if err != nil {
		if client.log.V(1).Enabled() {
			client.log.Infof("[gkm]gen/ past %d was not read after a refused commit: %v", generation, err)
		}
		return false, nil
	}
	if len(page) == 0 {
		return false, nil
	}
	now := client.clock.Now()
	yield := client.newYield()
	for _, winner := range page {
		yield.step()
		top, err = client.newestHeldGeneration(self.repoId)
		if err != nil {
			return false, err
		}
		next := top.generation.Rotate.GetGeneration() + 1
		// this device's own claim, landed before a kill took its answer: the draft's commitment stands there
		if draft := self.storedDraft(); draft != nil && draft.generation.Rotate.GetGeneration() == next {
			body := &protocol.GenRotate{}
			if err := proto.Unmarshal(winner.GetBody(), body); err == nil && bytes.Equal(body.GetCommitment(), draft.generation.Rotate.GetCommitment()) {
				if _, err := self.claimed(draft); err != nil {
					return false, err
				}
				continue
			}
		}
		// held whatever its verdict, poisoned and alarmed by its own check where it fails; one held without its key
		// may still open from a newer one's link below
		if _, err := self.takeWinner(ctx, state, pins, top, winner, now); err != nil && !errors.Is(err, ErrGkmKeyMissing) {
			return false, err
		}
		held, err := client.newestHeldGeneration(self.repoId)
		if err != nil {
			return false, err
		}
		if held.generation.Rotate.GetGeneration() != next {
			return false, fmt.Errorf("%w: gen/%d was not held", ErrGkmReplyInvalid, next)
		}
	}
	self.walkLadderForLater(ctx, state, groupId)
	newest, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return false, err
	}
	newestNumber := newest.generation.Rotate.GetGeneration()
	switch {
	case newestNumber <= generation:
		return false, nil
	case newest.poisoned:
		// R1: nothing is sealed to it, and the rotation past it comes first
		return false, fmt.Errorf("%w: gen/%d, past the refused commit's generation %d, failed its checks", ErrGkmWait, newestNumber, generation)
	case newest.key == nil:
		// asked for late as it was taken
		return false, fmt.Errorf("%w: %w: no delivery of gen/%d, past the refused commit's generation %d, reached this device yet", ErrGkmWait, ErrGkmKeyMissing, newestNumber, generation)
	}
	return true, nil
}

// gen/<g> as this device may build on it: its own record where it holds one, else fetched, verified and judged by
// the rotation checks, with gen/<g-1> for the chain. A refused one is recorded as poisoned and alarmed.
func (self *gkmGroupManager) judgedGeneration(ctx context.Context, state GkmAuthView, groupId Id, generation uint64) (*gkmHeldGeneration, error) {
	client := self.client
	held, err := client.heldGeneration(self.repoId, generation)
	if err == nil {
		return held, nil
	}
	if !errors.Is(err, ErrGkmKeyMissing) {
		return nil, err
	}
	fetched, err := client.fetchGeneration(ctx, state, self.repoId, groupId, generation)
	if err != nil {
		return nil, err
	}
	checkArgs := &GkmRotationCheckArgs{RepoId: self.repoId, Generation: fetched, DropKeyLifetime: client.settings.DropKeyLifetime, Now: client.clock.Now()}
	if 1 < generation {
		if parent, err := client.heldGeneration(self.repoId, generation-1); err == nil {
			checkArgs.Parent = parent.generation
			checkArgs.ParentPoisoned = parent.poisoned
		} else if errors.Is(err, ErrGkmKeyMissing) {
			checkArgs.Parent, err = client.fetchGeneration(ctx, state, self.repoId, groupId, generation-1)
			if err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	verdict, err := CheckRotation(state, checkArgs)
	if err != nil {
		return nil, err
	}
	held = &gkmHeldGeneration{generation: fetched, poisoned: verdict.Refused}
	if verdict.Refused {
		client.alarm(&GkmAlarm{Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: groupId, Generation: generation, SidecarId: fetched.SignerId, Reason: verdict.Reason, Detail: verdict.Detail})
		if err := client.putHeldGeneration(self.repoId, held); err != nil {
			return nil, err
		}
	}
	return held, nil
}

// 6.2.4's Process, for every epoch gkm holds past this device's: each commit is staged, judged at its header's pin
// and adopted only if it passes. Returns how many it adopted. A device no longer a leaf, or one that holds no leaf,
// has nothing to process.
func (self *gkmGroupManager) catchUpInFlow(ctx context.Context, state GkmAuthView) (int, error) {
	client := self.client
	adoptedCount := 0
	yield := client.newYield()
	for {
		pins, err := client.repoPins(self.repoId)
		if err != nil {
			return adoptedCount, err
		}
		group, err := client.loadGroup(pins.groupId)
		if errors.Is(err, ErrMlsGroupUnknown) || errors.Is(err, ErrMlsNotMember) {
			return adoptedCount, nil
		}
		if err != nil {
			return adoptedCount, err
		}
		reply, err := client.args.Api.Epochs(ctx, self.repoId, pins.groupId, group.Epoch())
		if err != nil {
			return adoptedCount, err
		}
		entries := reply.GetEpochs()
		if len(entries) == 0 {
			return adoptedCount, nil
		}
		if client.settings.ResyncReplayMax < len(entries) {
			return adoptedCount, fmt.Errorf("%w: %d epochs behind", ErrGkmResyncNeeded, len(entries))
		}
		for _, entry := range entries {
			yield.step()
			left, err := self.processInFlow(ctx, state, group, entry)
			if err != nil {
				return adoptedCount, err
			}
			adoptedCount += 1
			if left {
				return adoptedCount, nil
			}
			group, err = client.loadGroup(pins.groupId)
			if err != nil {
				return adoptedCount, err
			}
		}
	}
}

// Processes one stored commit on group. left says the commit removed this device, which then holds no leaf.
func (self *gkmGroupManager) processInFlow(ctx context.Context, state GkmAuthView, group MlsGroup, entry *protocol.GkmEpochEntry) (left bool, err error) {
	client := self.client
	groupId := group.GroupId()
	object := entry.GetObject()
	if entry.GetEpoch() != group.Epoch()+1 || object == nil {
		return false, fmt.Errorf("%w: epoch %d after epoch %d", ErrGkmResyncNeeded, entry.GetEpoch(), group.Epoch())
	}
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return false, err
	}
	previousHeader := &protocol.GkmCommitHeader{}
	if err := proto.Unmarshal(pins.epochHeader, previousHeader); err != nil {
		return false, fmt.Errorf("%w: the pinned epoch's header", ErrGkmMalformed)
	}
	staged, err := group.Process(object.GetCommit())
	if err != nil {
		// the subset refuses it: nothing of it is adopted, and this device returns by a resync
		return false, fmt.Errorf("%w: epoch %d does not process: %w", ErrGkmResyncNeeded, entry.GetEpoch(), err)
	}
	adopted := false
	defer func() {
		if !adopted {
			staged.Discard()
		}
	}()
	header := &protocol.GkmCommitHeader{}
	if err := proto.Unmarshal(staged.AuthenticatedData(), header); err != nil {
		header = &protocol.GkmCommitHeader{}
	}
	refuse := func(verdict GkmVerdict) (bool, error) {
		client.alarm(&GkmAlarm{
			Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: groupId, Epoch: entry.GetEpoch(), Generation: verdict.Poisoned,
			SidecarId: staged.Committer().SidecarId, Reason: verdict.Reason, Detail: verdict.Detail,
		})
		if verdict.Poisoned != 0 {
			// never seal to the generation its GenWrap carried into that tree, and rotate at once
			if poisoned, err := client.heldGeneration(self.repoId, verdict.Poisoned); err == nil {
				poisoned.poisoned = true
				if err := client.putHeldGeneration(self.repoId, poisoned); err != nil {
					return false, err
				}
			}
		}
		return false, fmt.Errorf("%w: epoch %d: %s", ErrGkmCommitRefused, entry.GetEpoch(), verdict.Reason)
	}
	checkArgs := &GkmCommitCheckArgs{
		RepoId: self.repoId, PreviousHeader: previousHeader, GenWrap: object.GetGenWrap(),
		Time: time.UnixMilli(object.GetTimeMs()), Now: client.clock.Now(),
	}
	if header.GetGeneration() != 0 {
		held, err := self.judgedGeneration(ctx, state, groupId, header.GetGeneration())
		if err != nil {
			return false, err
		}
		if held.poisoned {
			verdict := gkmRefuse(GkmRefusalGenWrap, "a commit carrying a poisoned generation")
			return refuse(verdict)
		}
		checkArgs.Generation = held.generation
	}
	check, err := CheckCommit(state, group, staged, checkArgs)
	if err != nil {
		return false, err
	}
	if check.Verdict.Refused {
		return refuse(check.Verdict)
	}
	if check.Verdict.NotJudged && check.Key == nil && checkArgs.Generation != nil {
		// a pin this reader no longer retains: the rows are not judged, and the key its GenWrap carries is still
		// accepted only against gen/<g>'s C_g
		if kek, err := MlsKek(staged, self.repoId); err == nil {
			if key, err := OpenGkmGenWrap(checkArgs.Generation, groupId, entry.GetEpoch(), kek, object.GetGenWrap()); err == nil {
				check.Key = key
			}
			clear(kek)
		}
	}
	epochAuthenticator := staged.EpochAuthenticator()
	headerBytes := staged.AuthenticatedData()
	removed := staged.Removed()
	added := staged.Added()
	committerId := staged.Committer().SidecarId
	adoptedGroup, adoptErr := staged.Adopt()
	adopted = true
	if adoptErr != nil && !errors.Is(adoptErr, ErrMlsNotMember) {
		return false, adoptErr
	}
	// the generation its GenWrap carried, where this device did not hold it yet
	if check.Key != nil {
		if err := client.putHeldGeneration(self.repoId, &gkmHeldGeneration{generation: checkArgs.Generation, key: check.Key}); err != nil {
			return false, err
		}
	}
	err = client.advancePins(self.repoId, func(pins *gkmRepoPins) {
		pins.epoch = entry.GetEpoch()
		pins.epochAuthenticator = epochAuthenticator
		pins.epochHeader = headerBytes
		if check.Key != nil && pins.generation < check.Key.Generation() {
			pins.generation = check.Key.Generation()
			pins.commitment = check.Key.Commitment()
		}
	})
	if err != nil {
		return false, err
	}
	if adoptErr == nil && adoptedGroup != nil {
		// what the commit removed as stale, for §7.10's view (gkm_stale.go)
		self.noteRosterChange(state, header, removed, adoptedGroup.Roster(), entry.GetEpoch(), gkmCommitRosterTime(checkArgs))
		// its Adds' Welcome is its uploader's to write: watched for, and asked after once WelcomeTimeout has passed
		// (QD-747); an epoch object with no time is taken at this device's clock
		epochTime := client.clock.Now()
		if 0 < object.GetTimeMs() {
			epochTime = time.UnixMilli(object.GetTimeMs())
		}
		if err := self.noteWelcomeWatches(state, groupId, entry.GetEpoch(), epochTime, committerId, added, removed); err != nil {
			return false, err
		}
	} else if err := self.dropWelcomeWatches(); err != nil {
		// removed: it holds no leaf to re-add from
		return false, err
	}
	// removed: it keeps every RK_g it holds and reads on by wraps if it is still a holder
	return errors.Is(adoptErr, ErrMlsNotMember), nil
}

// What a member device's state says of a repo a sidecar with no leaf, a tagged or ephemeral one, created
// (QD-638): Form when this device forms its group, KF1's steps 2 to 4 as the group's creator; a Verdict that refuses
// when the repo's RepoCreate cannot stand at this state, which leaves it keying with an alarm; neither when the repo
// is another device's to form, or no agent's.
type GkmAgentRepo struct {
	// The RepoCreate's signer: the repo's first admin, whose row signs itself in (owner decision 8).
	CreatorId Id
	// The creator is an agents' enclave and the repo its sponsor's agent repo (DESIGN-COMPUTE §16.6), whose group a
	// device of the sponsor forms in every key mode, since an enclave signs no GroupForm.
	Enclave bool
	Form    bool
	Verdict GkmVerdict
}

// QD-638's member side as a pure function of a state: whether sidecarId forms the group of repoId, created by a
// sidecar with no leaf, at view and now. The device judges the RepoCreate first: its signer, the repo's first admin,
// is an admitted sidecar that holds no leaf, standing at this state, and the kind one §8.8 lets it create, a
// general or record repo. Then whether this device may form the group: a member device, standing and not read_only,
// §10.6's GroupForm signer (GkmFormSignerAllowed), and a holder of the repo's key at view and now, since epoch 0's
// tree is its own leaf and every epoch's tree lies within the holders (R3). A repo a member device created, one
// deleted, and one with no first admin are no agent's to form here. An agent repo an agents' enclave created is formed
// by its sponsor's devices that administer it (gkmFormsEnclaveAgentRepo).
func GkmFormsAgentRepo(view GkmAuthView, repoId Id, sidecarId Id, now time.Time) (*GkmAgentRepo, error) {
	if view == nil {
		return nil, fmt.Errorf("%w: no verified state", ErrGkmUnavailable)
	}
	repo := view.Repo(repoId)
	if repo == nil {
		return nil, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, repoId)
	}
	agentRepo := &GkmAgentRepo{}
	if repo.GetDeletion() != nil {
		return agentRepo, nil
	}
	if enclaveId, ok := aclAgentRepoEnclave(repo, view.SidecarRow); ok {
		return gkmFormsEnclaveAgentRepo(view, repo, repoId, enclaveId, sidecarId, now)
	}
	// the RepoCreate's admin row: the earliest standing one its own sidecar signed; a removed creator's row, which the
	// rows keep a while (QD-743), forms nothing, as when a removal took it out
	var creatorRow *protocol.AclRepoAdminRow
	for _, admin := range repo.GetAdmins() {
		if AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), admin.GetSigner()) && (creatorRow == nil || admin.GetAt() < creatorRow.GetAt()) {
			creatorRow = admin
		}
	}
	if creatorRow == nil {
		return agentRepo, nil
	}
	creatorId, err := IdFromBytes(creatorRow.GetSidecarId())
	if err != nil {
		return nil, fmt.Errorf("%w: a repo's admin", ErrGkmMalformed)
	}
	agentRepo.CreatorId = creatorId
	creator := view.SidecarRow(creatorId)
	switch {
	case creator == nil:
		agentRepo.Verdict = gkmRefuse(GkmRefusalSigner, "the RepoCreate's signer has no admission at this state")
		return agentRepo, nil
	case gkmRowMemberDevice(creator):
		// a member device forms its own repo's group (KF1)
		return agentRepo, nil
	case !gkmRowStanding(creator):
		agentRepo.Verdict = gkmRefuse(GkmRefusalSigner, "the RepoCreate's signer is revoked or parked")
		return agentRepo, nil
	}
	switch repo.GetKind() {
	case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD:
	default:
		agentRepo.Verdict = gkmRefuse(GkmRefusalSigner, "a sidecar with no leaf created a repo of kind %s", repo.GetKind())
		return agentRepo, nil
	}
	self := view.SidecarRow(sidecarId)
	if !gkmRowStanding(self) || !gkmRowMemberDevice(self) || gkmRowReadOnly(self) {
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

// GkmFormsAgentRepo for an agent repo an agents' enclave created for its sponsor (DESIGN-COMPUTE §16.6, §20.5): a
// standing device of the sponsor forms the group, one that administers the repo, since gkm takes a GroupForm from an
// admin alone. An incarnation that ended before its repo was formed leaves it keying and alarms nobody, as its
// successor makes a repo of its own; a repo bound to another member than its creator's sponsor is refused.
func gkmFormsEnclaveAgentRepo(view GkmAuthView, repo *protocol.AclRepo, repoId Id, enclaveId Id, sidecarId Id, now time.Time) (*GkmAgentRepo, error) {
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
	// The devices that may form the group now, the repo's standing admins (see gkmFormsEnclaveAgentRepo): whom gkm's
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
