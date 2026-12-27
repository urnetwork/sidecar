// Key access (KEYS-M2-22; R-KEYS-3, R-KEYS-4, R-KEYS-9, D-KEYS-6, D-KEYS-8, I-1, I-15; §10.14, DESIGN-DETAILS
// 6.2.5): what the rest of a sidecar reads of a repo's keys, over the generations the keychain holds (gkm_group.go)
// and the ladder (gkm_ladder.go).
//
//	CurrentRepoKey  the newest generation this device holds a key of, from the keychain alone when it holds one, so
//	                a read never waits on a rotation or on gkm (KF7); a stale newest is still answered, and a
//	                poisoned one too, since reading what others sealed to it adds nothing. A device that holds none
//	                yet takes its first wrap. ErrGkmUnavailable with none, and ErrGkmKeyMissing beside it where gkm
//	                answered that no key has been given to this device yet, so an app tells that from a lost
//	                connection
//	RepoKey         generation g from the keychain, else the generations gkm holds past this device's, else the
//	                ladder walked down from the newest it opened; ErrGkmKeyMissing for one it cannot reach
//	                Both reach gkm at the newest verified state, or, for the config repo alone, at the unconfirmed
//	                one the config follower gives before it stands (QD-817, keyState), so a joining device opens
//	                the config heads; a key of any other repo the keychain does not hold refuses with
//	                ErrGkmUnavailable until a verified state is held
//	EnsureWritable  §8.12's primary control, in order:
//	                1  this device writes the repo at its state, else ErrGkmNotWriter
//	                2  it takes what gkm holds past its own generation and epoch, then commits the pending Removes
//	                   and Adds it may (the pending engine), a wrapped writer committing nothing
//	                3  it rotates when the newest generation does not cover its state's holders_shrunk_at or an
//	                   expiry, cause REMOVE, or is past ScheduleInterval, cause SCHEDULE; a leaf with a clean tree
//	                   by leaf_wrap, a wrapped writer or a dirty tree by ReaderWraps (R5)
//	                4  it refuses, ErrGkmWait, while the newest generation still does not cover at its state, with
//	                   evs's gate off too (R7), or is poisoned; ErrGkmKeyMissing while it holds no key of the newest;
//	                   ErrGkmForked while a pin of the repo is forked; and HeadStopState's stop last
//	                5  the newest generation's key
//	                Steps 2 and 3 never wait on a witness stop or a fork: a Remove, a rotation and a revocation only
//	                shrink exposure (owner decision 129). With gkm unreachable they are skipped and steps 4 and 5
//	                answer from the keychain, so writes go on while every shrink is covered and stop at the first
//	                that is not (KF7). A token refused for good, the exchange's or gkm's 401, is no unreachability:
//	                the write ends at step 2 with that refusal and seals nothing from the keychain
//	                (gkmTokenRefused), so a revoked device's own lagging state never carries its write
//	                The writers that wait while another flow of the group runs take one turn after it: the first of
//	                them runs the steps and the others get its answer, read after each of them asked. Many agents
//	                write one repo at once, and gkm is asked once for them, not once for each in a row
//	                The first three wait for this device's log where a generation was made at an entry it has yet to
//	                read, and go again (gkm_pin_wait.go)
//	EnsureSealable  EnsureWritable for a statement's sealed body in the config repo, whose heads a plain member's
//	                device never writes though it files statements: step 1 asks for no right to write there, and a
//	                member's device goes on with every step, since it may rotate this group. A tagged device, an agents'
//	                enclave or a server, takes what gkm holds and goes on to step 4: it commits and rotates nothing
//	ForgetRepo      §11.12's shred: every record of the repo in the keychain, its RK_g, GenRotates, draft, pins,
//	                pending and sync records, the copies a move's clients keep of them under gkm/migrate/, and its
//	                group's MLS state. Each device runs it by itself for a repo its state shows deleted with now
//	                (forgetShredded), once hints are attached. It takes the records of the log the repo was shredded
//	                in: a merged storage's repos stand under one id in two logs, and the keys of the other log open
//	                what that one's store still holds. Under a standing merge entry older than the shred they are the
//	                same keys, and go too (shreddedLogs)
//
// §11.7's checkpoint signal is EvsRepoKey.Cause: a REMOVE generation's first write to each file is a full
// checkpoint (R-KEYS-3).
//
// EnsureWritable reaps in batches: a hint rotates nothing eagerly here, and whatever shrank since the newest
// generation is covered by one rotation at the next write (D-KEYS-6).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The newest generation of the repo this sidecar holds a key of. See the file header.
func (self *GkmGroupClient) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return gkmThroughPins(ctx, self, func() (*EvsRepoKey, error) { return self.currentRepoKey(ctx, repoId) })
}

// CurrentRepoKey at the state this client holds now.
func (self *GkmGroupClient) currentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	manager := self.manager(repoId)
	if key, err := manager.readHeldRepoKey(0); !errors.Is(err, ErrGkmKeyMissing) {
		return key, err
	}
	if err := manager.flowLock.LockWithin(ctx); err != nil {
		return nil, err
	}
	defer manager.flowLock.Unlock()
	// A flow may have published a key while this call waited.
	if key, err := manager.heldRepoKey(0); !errors.Is(err, ErrGkmKeyMissing) {
		return key, err
	}
	// nothing opened yet: a first wrap, or a delivery that came since this device last looked
	state, err := self.keyState(repoId)
	if err != nil {
		return nil, err
	}
	if err := manager.takeGenerationsInFlow(ctx, state); err != nil {
		if gkmUnreachable(ctx, err) || errors.Is(err, ErrGkmKeyMissing) {
			return nil, self.vaultKeyWaiting(repoId, fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, err))
		}
		return nil, err
	}
	key, err := manager.heldRepoKey(0)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil, self.vaultKeyWaiting(repoId, fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, err))
	}
	return key, err
}

// Whether a device other than this one and without has the repo's keys, as gkm says it. An error where gkm doesn't say:
// one from before it could, or no answer.
func (self *GkmGroupClient) HeldElsewhere(ctx context.Context, repoId Id, without Id) (bool, error) {
	api, ok := self.args.Api.(interface {
		Holder(ctx context.Context, repoId Id, without Id) (*protocol.GkmHolderReply, error)
	})
	if !ok {
		return false, fmt.Errorf("%w: who holds a repo's keys isn't said", ErrGkmUnavailable)
	}
	reply, err := api.Holder(ctx, repoId, without)
	if err != nil {
		return false, err
	}
	switch reply.GetHolder() {
	case protocol.GkmHolder_GKM_HOLDER_FOUND:
		return true, nil
	case protocol.GkmHolder_GKM_HOLDER_NONE:
		return false, nil
	}
	return false, fmt.Errorf("%w: who holds a repo's keys isn't said", ErrGkmReplyInvalid)
}

// err, saying too why a person's vault has no key here, where gkm answered that this device has none yet: whether another
// device of theirs that held it stands. Each of a member's devices files itself as an admin of the vault once it holds
// the key (record_vault_member.go), so the rows name them. Where they name none the key may be lost, and the recovery
// code is what helps (Sidecar.OpenVaultWithCode): a hint alone, since a device that stopped before it filed itself
// isn't named, and given only once a look VaultKeyNoDeviceWait after the first still finds none, since a new vault's
// maker files itself moments after making it. Where gkm wasn't reached err stays as it is. The caller holds the group's
// flow.
func (self *GkmGroupClient) vaultKeyWaiting(repoId Id, err error) error {
	if !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}
	if newest, heldErr := self.newestHeldGeneration(repoId); heldErr == nil && newest.key != nil || heldErr != nil && !errors.Is(heldErr, ErrGkmKeyMissing) {
		return err
	}
	state, stateErr := self.currentState()
	if stateErr != nil {
		return err
	}
	repo := state.Repo(repoId)
	if repo.GetKind() != protocol.RepoKind_REPO_KIND_VAULT {
		return err
	}
	memberId := state.SidecarRow(self.args.SidecarId).GetMemberId()
	if len(memberId) == 0 || !bytes.Equal(memberId, repo.GetOwnerMemberId()) {
		return err
	}
	manager := self.manager(repoId)
	for _, admin := range repo.GetAdmins() {
		adminId, idErr := IdFromBytes(admin.GetSidecarId())
		if idErr != nil || adminId == self.args.SidecarId || !AclRepoAdminStands(admin) {
			continue
		}
		if gkmRowStanding(state.SidecarRow(adminId)) {
			manager.noKeyHolderSince = time.Time{}
			return fmt.Errorf("%w: %w", ErrRecordVaultKeyWaiting, err)
		}
	}
	now := self.clock.Now()
	if manager.noKeyHolderSince.IsZero() {
		manager.noKeyHolderSince = now
	}
	if now.Sub(manager.noKeyHolderSince) < self.settings.VaultKeyNoDeviceWait {
		return fmt.Errorf("%w: %w", ErrRecordVaultKeyWaiting, err)
	}
	return fmt.Errorf("%w: %w", ErrRecordVaultKeyNoDevice, err)
}

// Generation g of the repo. See the file header.
func (self *GkmGroupClient) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	return gkmThroughPins(ctx, self, func() (*EvsRepoKey, error) { return self.repoKey(ctx, repoId, generation) })
}

// RepoKey at the state this client holds now.
func (self *GkmGroupClient) repoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	if generation == 0 {
		return nil, fmt.Errorf("%w: generation 0", ErrGkmKeyMissing)
	}
	manager := self.manager(repoId)
	if key, err := manager.readHeldRepoKey(generation); !errors.Is(err, ErrGkmKeyMissing) {
		return key, err
	}
	if err := manager.flowLock.LockWithin(ctx); err != nil {
		return nil, err
	}
	defer manager.flowLock.Unlock()
	if key, err := manager.heldRepoKey(generation); !errors.Is(err, ErrGkmKeyMissing) {
		return key, err
	}
	key, err := manager.repoKeyInFlow(ctx, generation)
	return key, self.vaultKeyWaiting(repoId, err)
}

// Generation g where the keychain doesn't hold it, past this device's newest or below one it opened, with the group's
// flow held.
func (self *gkmGroupManager) repoKeyInFlow(ctx context.Context, generation uint64) (*EvsRepoKey, error) {
	client := self.client
	state, err := client.keyState(self.repoId)
	if err != nil {
		return nil, err
	}
	newest, err := client.newestOpenedGeneration(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) || err == nil && newest.generation.Rotate.GetGeneration() < generation {
		if err := self.takeGenerationsInFlow(ctx, state); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if pins, err := client.repoPins(self.repoId); err == nil {
		if err := self.walkLadderInFlow(ctx, state, pins.groupId, generation); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, ErrGkmKeyMissing) {
		return nil, err
	}
	return self.heldRepoKey(generation)
}

// Looks up a fully opened key while a group flow may be waiting on GKM. A partial ladder and code recovery still
// go through the flow lock while they reach RK_1 or finish the recovery anchor.
func (self *gkmGroupManager) readHeldRepoKey(generation uint64) (*EvsRepoKey, error) {
	self.keyReadLock.RLock()
	defer self.keyReadLock.RUnlock()
	key, err := self.heldRepoKey(generation)
	awaitingAnchor := self.client.args.AwaitingRecoveryAnchor
	if err == nil && (!key.HoldsFirst() || awaitingAnchor != nil && awaitingAnchor()) {
		return nil, ErrGkmKeyMissing
	}
	return key, err
}

// Reads generation or, for zero, the newest opened one. The caller holds keyReadLock or flowLock.
func (self *gkmGroupManager) heldRepoKey(generation uint64) (*EvsRepoKey, error) {
	client := self.client
	if !client.holdsState() {
		return nil, fmt.Errorf("%w: this process does not hold the network's state", ErrGkmUnavailable)
	}
	var held *gkmHeldGeneration
	var err error
	if generation == 0 {
		held, err = client.newestOpenedGeneration(self.repoId)
	} else {
		held, err = client.heldGeneration(self.repoId, generation)
	}
	if err != nil {
		return nil, err
	}
	if held.key == nil {
		return nil, fmt.Errorf("%w: generation %d is held without its key", ErrGkmKeyMissing, generation)
	}
	return client.withFirst(self.repoId, held.key)
}

// What gkm holds past this device's generations: its first wrap for a repo it holds nothing of, else the refresh. A gkm
// that refuses this device its own group, as a new store's does a repo a merge moved there (§10.5's merge row) before a
// hint or a sync moved this device's pins, is asked for the repo's newest form, which this device follows as a sync
// does, by the same checks; with none to follow the refusal stands.
func (self *gkmGroupManager) takeGenerationsInFlow(ctx context.Context, state GkmAuthView) error {
	_, err := self.client.repoPins(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		err := self.firstWrapInFlow(ctx, state)
		if self.client.repoUnanswered(ctx, state, self.repoId, err) {
			// what asked is over, a joining device's one ask for the config's key among it, and no hint comes for a try
			// that failed
			self.client.followUnplaced(self.repoId)
		}
		return err
	}
	if err != nil {
		return err
	}
	refused := self.refreshGenerationsInFlow(ctx, state)
	if !IsGkmStatus(refused, http.StatusForbidden) {
		return refused
	}
	if adopted, err := self.adoptReformInFlow(ctx, state); err != nil {
		return err
	} else if !adopted {
		return refused
	}
	return self.refreshGenerationsInFlow(ctx, state)
}

// Whether an error of a leaf's work, its catch-up, resync or commit, leaves this device unable to act from its leaf
// for now without refusing its rotation or its write: it waits on another leaf, on a resync or on a key.
func gkmLeafWaits(err error) bool {
	return errors.Is(err, ErrGkmResyncNeeded) || errors.Is(err, ErrGkmWait) || errors.Is(err, ErrGkmCommitRefused) || errors.Is(err, ErrGkmKeyMissing)
}

// The generation new content seals to. See the file header.
func (self *GkmGroupClient) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	// outside the flow, since what the wait ends with may need it
	if self.args.AwaitStartRead != nil {
		if err := self.args.AwaitStartRead(ctx); err != nil {
			return nil, err
		}
	}
	manager := self.manager(repoId)
	// the team directory's unhinted writers wait before a rotation, outside the flow (gkm_directory.go)
	if err := manager.directoryRotateWait(ctx); err != nil {
		return nil, err
	}
	return gkmThroughPins(ctx, self, func() (*EvsRepoKey, error) { return manager.ensureWritable(ctx) })
}

// The writers of a repo that wait for its group's flow lock together. The flow that takes it next answers them all.
type gkmWritableTurn struct {
	// closed once that flow is over, or once the writer that was to run it gave up
	done chan struct{}
	// the generation the flow found writable, set before done closes; nil where it found none. A failure is not kept: it
	// may be of the one writer's context, or of one call to gkm, and says nothing to the others.
	key *EvsRepoKey
}

// EnsureWritable's flow, run by this writer or by another that began to wait before it. A writer whose shared flow
// failed asks again, so every error a writer gets is of a flow of its own.
func (self *gkmGroupManager) ensureWritable(ctx context.Context) (*EvsRepoKey, error) {
	for {
		turn, runs := self.joinWritableTurn()
		if runs {
			return self.runWritableTurn(ctx, turn)
		}
		select {
		case <-turn.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if turn.key != nil {
			return turn.key, nil
		}
	}
}

// The turn whose flow has not begun, and whether the caller is its first writer, which runs that flow.
func (self *gkmGroupManager) joinWritableTurn() (turn *gkmWritableTurn, runs bool) {
	self.turnLock.Lock()
	defer self.turnLock.Unlock()
	if self.writableTurn == nil {
		self.writableTurn = &gkmWritableTurn{done: make(chan struct{})}
		runs = true
	}
	return self.writableTurn, runs
}

// Lets no more writers join the turn that is open.
func (self *gkmGroupManager) closeWritableTurn() {
	self.turnLock.Lock()
	defer self.turnLock.Unlock()
	self.writableTurn = nil
}

// Runs the flow of the turn the caller opened, once the flow before it ends or ctx does.
func (self *gkmGroupManager) runWritableTurn(ctx context.Context, turn *gkmWritableTurn) (*EvsRepoKey, error) {
	defer close(turn.done)
	err := self.flowLock.LockWithin(ctx)
	// Closed before the flow reads this device's state or gkm: a revocation or a rotation that came before a writer
	// asked is then in what that writer is answered.
	self.closeWritableTurn()
	if err != nil {
		return nil, err
	}
	defer self.flowLock.Unlock()
	key, err := self.ensureWritableInFlow(ctx, false)
	if err != nil {
		return nil, err
	}
	turn.key = key
	return key, nil
}

// The generation the sealed body of a statement goes under, in the config repo: EnsureWritable for a device that writes
// none of its heads. Every member's device files statements, as the one that binds a recovery code, and may rotate the
// config's group (§10.9), while only a config writer's writes heads.
func (self *GkmGroupClient) EnsureSealable(ctx context.Context, configRepoId Id) (*EvsRepoKey, error) {
	if self.args.AwaitStartRead != nil {
		if err := self.args.AwaitStartRead(ctx); err != nil {
			return nil, err
		}
	}
	manager := self.manager(configRepoId)
	return gkmThroughPins(ctx, self, func() (*EvsRepoKey, error) {
		if err := manager.flowLock.LockWithin(ctx); err != nil {
			return nil, err
		}
		defer manager.flowLock.Unlock()
		return manager.ensureWritableInFlow(ctx, true)
	})
}

// EnsureWritable with the group's flow held, or EnsureSealable for a statement.
func (self *gkmGroupManager) ensureWritableInFlow(ctx context.Context, statement bool) (*EvsRepoKey, error) {
	client := self.client
	state, err := client.currentState()
	if err != nil {
		return nil, err
	}
	// 1
	repo := state.Repo(self.repoId)
	if repo == nil {
		return nil, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, self.repoId)
	}
	row := state.SidecarRow(client.args.SidecarId)
	if !gkmRowStanding(row) || gkmRowReadOnly(row) {
		return nil, ErrGkmNotWriter
	}
	if !gkmWrites(state, self.repoId, client.args.SidecarId) {
		if _, reads := gkmFindId(state.RepoReaders(self.repoId), client.args.SidecarId); !statement || !reads || repo.GetKind() != protocol.RepoKind_REPO_KIND_CONFIG {
			return nil, ErrGkmNotWriter
		}
		if 0 < len(row.GetTagIds()) || configRowEnclave(row) {
			// a tagged device's own statements seal to the config's generation, an agents' enclave's address among them
			// (owner decision 737), and it leaves the group's commits and rotations to the members' devices
			err := self.takeGenerationsInFlow(ctx, state)
			unreachable := gkmUnreachable(ctx, err)
			if err != nil && !unreachable {
				return nil, err
			}
			return self.sealableInFlow(unreachable)
		}
	}
	if err := GkmDirectoryRepoCheck(repo); err != nil {
		return nil, err
	}
	// a repo a merge moved in rotates at this store's pin before its first write here (§10.5's merge row)
	if err := self.migrationRotateInFlow(ctx); err != nil {
		return nil, err
	}

	// 2 and 3, unless gkm cannot be reached (KF7); a token refused for good ends the write here
	err = self.takeGenerationsInFlow(ctx, state)
	if gkmUnreachable(ctx, err) && self.holdsOffLogInFlow(state) {
		// The keychain holds only what the store that a merge moved the repo from made, which covers nothing here, so there is
		// nothing to write on: the repo's newest form is asked for, as where gkm refuses that store's group (§10.5's merge
		// row). With none to follow, step 4 refuses the write.
		if adopted, adoptErr := self.adoptReformInFlow(ctx, state); adoptErr == nil && adopted {
			err = self.takeGenerationsInFlow(ctx, state)
		}
	}
	unreachable := gkmUnreachable(ctx, err)
	switch {
	case unreachable:
		if client.log.V(1).Enabled() {
			client.log.Infof("[gkm]unreachable, writing on what the keychain holds: %v", err)
		}
	case err != nil:
		return nil, client.vaultKeyWaiting(self.repoId, err)
	case GkmSignerHintedGroup(repo):
		// no commit from a write: the directory group's Removes and Adds are its hinted devices', and the listeners
		// repo's group's likewise (gkm_directory.go)
		if err := self.directoryRotateInFlow(ctx, state); err != nil {
			return nil, err
		}
	default:
		if err := self.commitAndRotateInFlow(ctx, state); err != nil {
			return nil, err
		}
	}
	// A writer can learn the moved form during catch-up, without a local mark from the migration driver.
	if err := self.migrationRotateInFlow(ctx); err != nil {
		return nil, err
	}

	key, sealErr := self.sealableInFlow(unreachable)
	if sealErr != nil && unreachable {
		// what kept gkm's answer away is why no newer generation came; it is said alone, and the refusal stays step 4's
		return nil, fmt.Errorf("%w (gkm was not reached: %v)", sealErr, err)
	}
	return key, sealErr
}

// Whether the newest generation this device holds is pinned off state's log, as one of the store that a merge moved the
// repo from is until this device follows the move.
func (self *gkmGroupManager) holdsOffLogInFlow(state GkmAuthView) bool {
	top, err := self.client.newestHeldGeneration(self.repoId)
	return err == nil && errors.Is(gkmPinStanding(state, top.generation.Rotate.GetAuth()), ErrGkmAuthOffChain)
}

// EnsureWritable's steps 4 and 5, which commit and rotate nothing. unreachable says that gkm did not answer the flow.
func (self *gkmGroupManager) sealableInFlow(unreachable bool) (*EvsRepoKey, error) {
	client := self.client
	// a key that is missing with gkm out of reach may be waiting there
	missing := func(err error) error {
		if unreachable {
			return err
		}
		return client.vaultKeyWaiting(self.repoId, err)
	}
	// 4
	state, err := client.currentState()
	if err != nil {
		return nil, err
	}
	top, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return nil, missing(err)
	}
	rotate := top.generation.Rotate
	if top.key == nil {
		return nil, missing(fmt.Errorf("%w: no delivery of generation %d reached this device yet", ErrGkmKeyMissing, rotate.GetGeneration()))
	}
	if top.poisoned {
		return nil, fmt.Errorf("%w: generation %d is poisoned, and no rotation past it stands yet", ErrGkmWait, rotate.GetGeneration())
	}
	now := client.clock.Now()
	if gate := GkmGateCheck(state, self.repoId, rotate.GetAuth(), time.UnixMilli(rotate.GetTimeMs()), now); gate != nil {
		if errors.Is(gate, ErrGkmAuthAhead) {
			return nil, gate
		}
		// R7, with evs's gate off too: nothing is sealed to a generation a non-reader holds
		return nil, fmt.Errorf("%w: %w", ErrGkmWait, gate)
	}
	if err := client.sealStopped(self.repoId); err != nil {
		return nil, err
	}
	if client.args.SealAllowed != nil {
		if err := client.args.SealAllowed(Id(rotate.GetGroupId())); err != nil {
			return nil, err
		}
	}
	// 5
	return client.withFirst(self.repoId, top.key)
}

// Steps 2 and 3 with gkm reachable, once the caller took gkm's generations: the leaf's catch-up or resync, the pending
// engine's commits and its rotation; and where this device cannot act from its leaf now, the rotation alone, by wraps,
// so no repo stays gated while a leaf waits (R5). A wait of the rotation itself is left to step 4, which refuses if the
// generation still does not cover.
func (self *gkmGroupManager) commitAndRotateInFlow(ctx context.Context, state GkmAuthView) error {
	client := self.client
	before, err := client.repoPins(self.repoId)
	if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}
	err = self.syncEpochsInFlow(ctx, state)
	if err == nil {
		// a leaf_wrap of the newest generation opens once its epoch is adopted
		err = self.openNewestInFlow(ctx, state)
	}
	if err == nil {
		// the pending engine asks for the generations again only where an epoch moved since the caller took them
		after, pinsErr := client.repoPins(self.repoId)
		taken := pinsErr == nil && before != nil && after.groupId == before.groupId && after.epoch == before.epoch
		err = self.runPendingInFlow(ctx, taken)
	}
	if err == nil {
		return nil
	}
	if !gkmLeafWaits(err) && !errors.Is(err, ErrGkmNotWriter) {
		return err
	}
	if client.log.V(1).Enabled() {
		client.log.Infof("[gkm]this device's leaf waits, rotating by wraps if a rotation is due: %v", err)
	}
	cause, due, err := self.rotationDueInFlow(state)
	if err != nil || !due {
		return err
	}
	if _, err := self.rotateInFlow(ctx, cause); err != nil {
		if !gkmLeafWaits(err) && !errors.Is(err, ErrGkmNotWriter) && !errors.Is(err, ErrGkmAuthAhead) {
			return err
		}
		if client.log.V(1).Enabled() {
			client.log.Infof("[gkm]a rotation that is due waits: %v", err)
		}
	}
	return nil
}

// Whether a rotation is due at a state by the pending engine's own rule, and its cause.
func (self *gkmGroupManager) rotationDueInFlow(state GkmAuthView) (GkmCause, bool, error) {
	client := self.client
	top, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return 0, false, err
	}
	pending, err := GkmPendingChanges(state, &GkmPendingArgs{
		RepoId: self.repoId, Generation: top.generation, GenerationPoisoned: top.poisoned,
		SeatCount: client.settings.SeatCount, ScheduleInterval: client.settings.ScheduleInterval, Now: client.clock.Now(),
	})
	if err != nil {
		return 0, false, err
	}
	return pending.RotateCause, pending.Rotate, nil
}

// ForgetRepoIn for a shred in the log this client's newest state is of, every log before its first state.
func (self *GkmGroupClient) ForgetRepo(ctx context.Context, repoId Id) error {
	var log []byte
	if state, err := self.currentState(); err == nil {
		log = gkmStateLog(state)
	}
	return self.ForgetRepoIn(ctx, repoId, log)
}

var _ GkmLogForgetter = (*GkmGroupClient)(nil)

// §11.12's shred in the log genesisSha256 names. See the file header. An engine that cannot drop a group's state leaves
// the shred undone here, with an error, rather than read as done.
func (self *GkmGroupClient) ForgetRepoIn(ctx context.Context, repoId Id, genesisSha256 []byte) error {
	if genesisSha256 != nil && len(genesisSha256) != sha256.Size {
		return fmt.Errorf("%w: a log's A_0 of %d bytes", ErrGkmMalformed, len(genesisSha256))
	}
	if !self.holdsState() {
		return fmt.Errorf("%w: this process does not hold the network's state", ErrGkmUnavailable)
	}
	// before the locks, since it can read a log's file
	logs := self.shreddedLogs(repoId, genesisSha256)
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	manager.keyReadLock.Lock()
	defer manager.keyReadLock.Unlock()
	if goes, err := manager.recordsGoWith(logs); err != nil {
		return err
	} else if !goes {
		return self.records.forgetMoved(repoId, logs)
	}
	pins, err := self.repoPins(repoId)
	if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}
	if err == nil && self.args.Mls != nil {
		forgetter, ok := self.args.Mls.(MlsGroupForgetter)
		if !ok {
			return fmt.Errorf("%w: this engine drops no group's state", ErrGkmUnavailable)
		}
		if err := forgetter.ForgetGroup(pins.groupId); err != nil {
			return err
		}
	}
	// a move's copies first: a shred cut short there still has the pins, and runs again
	if err := self.records.forgetMoved(repoId, logs); err != nil {
		return err
	}
	if err := self.records.forget(repoId, logs); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.repoIdHeads, repoId)
	delete(self.repoIdWantAskedAt, repoId)
	return nil
}

// A state that tells which stores were given over to its log (config_hosted_merge.go). ConfigState does.
type gkmMergeView interface {
	HostedStoreMerges() []ConfigHostedMerge
}

// The logs whose records of the repo go with its shred in log: log itself, and that of each store given over to log's
// under an entry that still stands and is older than the shred, since the repo's keys there are the ones carried into
// log. A device that never took the form that carries them would keep them otherwise. A repo shredded before the entry
// was in log's store no more when the other one was given over, and once the entry's designation ended the repo may not
// have arrived: that store may hold the only whole copy then, so its keys stay. Nil for a nil log, which is every one.
func (self *GkmGroupClient) shreddedLogs(repoId Id, log []byte) [][]byte {
	if log == nil {
		return nil
	}
	logs := [][]byte{log}
	state, err := self.currentState()
	if err != nil || !bytes.Equal(gkmStateLog(state), log) {
		return logs
	}
	repo := state.Repo(repoId)
	if view, ok := state.(gkmMergeView); ok && gkmRepoShredded(repo) {
		for _, merge := range view.HostedStoreMerges() {
			if merge.EndedAt == 0 && merge.At < repo.GetDeletion().GetDeletedAt() && self.givesKeysOver(state, repoId, &merge) {
				logs = append(logs, merge.SourceGenesisSha256[:])
			}
		}
	}
	return logs
}

// Whether the store's keys of the repo are the entry's device's to give over: state's log can't tell whose store an entry
// names, so the device is held to the store's own log as the signer of a carried form is (checkCarrier).
func (self *GkmGroupClient) givesKeysOver(state GkmAuthView, repoId Id, merge *ConfigHostedMerge) bool {
	publicKey, err := GkmIdentityKeys(state)(merge.SidecarId)
	if err != nil {
		return false
	}
	var source GkmAuthView
	if self.args.SourceAuth != nil {
		source = self.args.SourceAuth(merge.SourceGenesisSha256[:])
	}
	if source == nil {
		return merge.SidecarId == self.args.SidecarId && bytes.Equal(publicKey, self.args.IdentityPublicKey)
	}
	sourceKey, err := GkmIdentityKeys(source)(merge.SidecarId)
	return err == nil && bytes.Equal(publicKey, sourceKey) && self.carrierAllowed(source, repoId, merge.SidecarId) == nil
}

// Whether log is among logs, nil for every log.
func gkmLogAmong(logs [][]byte, log []byte) bool {
	return logs == nil || slices.ContainsFunc(logs, func(among []byte) bool { return bytes.Equal(among, log) })
}

// Whether the repo's records go with a shred that takes those of logs (shreddedLogs), the first the one it was made in.
// Records that name none (gkm_log.go) are judged as a flow at a state of that log judges them, and where no state tells,
// by the log this device enrolled in. ErrGkmAuthAhead while its state has yet to reach their pin. The caller holds the
// group's flow.
func (self *gkmGroupManager) recordsGoWith(logs [][]byte) (bool, error) {
	client := self.client
	if logs == nil {
		return true, nil
	}
	named, err := client.recordsLog(self.repoId)
	if err != nil || named != nil {
		return err == nil && gkmLogAmong(logs, named), err
	}
	newest, err := client.newestHeldGeneration(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	standing := ErrGkmAuthNotRetained
	if state, err := client.currentState(); err == nil && bytes.Equal(gkmStateLog(state), logs[0]) {
		floor, err := self.recordsFloor(newest)
		if err != nil {
			return false, err
		}
		standing = gkmPinStanding(state, floor)
	}
	if standing == nil || errors.Is(standing, ErrGkmAuthOffChain) {
		return standing == nil, nil
	}
	if client.args.EnrolledLog != nil {
		enrolled, err := client.args.EnrolledLog()
		if err != nil {
			return false, fmt.Errorf("the log this sidecar enrolled in: %w", err)
		}
		if len(enrolled) != 0 {
			return gkmLogAmong(logs, enrolled), nil
		}
	}
	if errors.Is(standing, ErrGkmAuthAhead) {
		return false, standing
	}
	return true, nil
}

// Whether nothing brings the repo back (§8.8): deleted with now. A restorable deletion's 7 days end by an entry's time,
// which a state doesn't show, and a device whose own clock is wrong would drop the keys of a repo that can still return.
func gkmRepoShredded(repo *protocol.AclRepo) bool {
	return repo.GetDeletion().GetNow() && repo.GetDeletion().GetRestoredAt() == 0
}

// Forgets each repo this device holds a group of that state shows shredded. One that fails goes again at the next state
// and at the next start: its pins, which name it here, go last.
func (self *GkmGroupClient) forgetShredded(ctx context.Context, state GkmAuthView) {
	if !self.holdsState() || self.authForked() {
		return
	}
	repoIds, err := self.keptRepoIds()
	if err != nil {
		self.logFlowError("shredded repos", err)
		return
	}
	log := gkmStateLog(state)
	for _, repoId := range repoIds {
		if ctx.Err() != nil {
			return
		}
		if gkmRepoShredded(state.Repo(repoId)) {
			self.logFlowError("forget a shredded repo", self.ForgetRepoIn(ctx, repoId, log))
		}
	}
}

// heldRepoIds with the repos of which a move's clients alone hold a group (forgetMoved): a copy made for the log this
// device follows outlives its own records, which went with a shred in the log it came from.
func (self *GkmGroupClient) keptRepoIds() ([]Id, error) {
	names, err := self.args.Secrets.List("")
	if err != nil {
		return nil, err
	}
	kept := map[Id]bool{}
	for _, name := range names {
		path, found := strings.CutSuffix(name, "/pins")
		if scoped, moved := strings.CutPrefix(path, gkmMigrationSecretsPrefix); moved {
			_, path, _ = strings.Cut(scoped, "/")
		}
		if !found {
			continue
		}
		idBytes, err := hex.DecodeString(path)
		if err != nil {
			continue
		}
		if repoId, err := IdFromBytes(idBytes); err == nil {
			kept[repoId] = true
		}
	}
	return slices.SortedFunc(maps.Keys(kept), Id.Cmp), nil
}

// Rotates before a write when the adopted moved form or a legacy local mark requires it. A retry keeps its
// obligation until a rotation past the carried generation stands.
func (self *gkmGroupManager) migrationRotateInFlow(ctx context.Context) error {
	client := self.client
	cause, marked, err := client.migrationRotation(self.repoId)
	if err != nil {
		return err
	}
	form, err := client.adoptedForm(self.repoId)
	if err != nil {
		return err
	}
	if !marked && (form == nil || form.moved == nil) {
		return nil
	}
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return err
	}
	if form != nil && form.moved != nil {
		if form.groupId != pins.groupId {
			return nil // this device has yet to adopt the carried group
		}
		cause = form.moved.Cause
	}
	top, err := client.newestHeldGeneration(self.repoId)
	if err != nil {
		return err
	}
	// a generation past the form's already names the new group at this store's pin: the re-form's finishing rotation,
	// or another writer's, was the merge's, and nothing rotates twice
	rotated := form != nil && form.groupId == pins.groupId && form.generation < top.generation.Rotate.GetGeneration()
	if !rotated {
		if _, err := self.rotateInFlow(ctx, cause); err != nil {
			return fmt.Errorf("%w: the moved repo's first rotation: %w", ErrGkmWait, err)
		}
	}
	if marked {
		return client.args.Secrets.Delete(gkmMigrationRotationRecordName(self.repoId))
	}
	return nil
}
