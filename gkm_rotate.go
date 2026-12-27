// §10.5's Rotate (KEYS-M2-20; D-KEYS-6, D-KEYS-9, D-KEYS-15; DESIGN-DETAILS 6.2.4), one code path for every cause
// and every rotator, a leaf, a wrapped member device and an agent alike:
//
//	pre      a writer, or in the config and directory groups any standing holder that is not read_only; a holder or
//	         covered at this state; RK_g* held and this state at or past gen/<g*>'s pin (R1, R2)
//	1 draft  H = KeyHolders at (this state, now); RK' random; cause REMOVE iff the state requires it or the parent
//	         is poisoned, else the cause asked for; a leaf_wrap only on a clean tree (R5); a drop key for a kind that
//	         takes deposits; the delivery set counted into wrap_count; RK' and the Signed GenRotate persisted in the
//	         keychain's draft before anything is staged
//	2 stage  every delivery STAGED before the claim (gkm_deliver.go); gkm takes one only while gen/<g*+1> is absent,
//	         so a 409 or 403 while a claim of it stands is the 412 below met early: the next pass reads gen/ and
//	         takes the winner (§10.7's KF6: rotations race only on gen/<g+1>)
//	3 claim  POST gen/<g*+1>, the linearization point, between barriers gkm.rotate.claim.before and .after
//	         201  the generation is this device's: keychain, pin, the draft deleted
//	         412  the winner is judged by CheckRotation; one that passes is held, and adopted as the answer only if
//	              it covers every shrink and expiry this state shows, else the rotation starts over at g*+2; one
//	              that fails is held as poisoned, alarmed and never sealed to, and the rotation starts over at g*+2
//	              with cause REMOVE
//	         403  gkm's state is ahead of this one: ErrGkmWait, to try again once the log advances. gkm's client asks
//	              again under the repo's rw scope alone first where the exchange left it out of the batch's token,
//	              riding out api's gate lag on a new writer's grant for ExchangeScopeWaitTimeout (QD-1230)
//	         no token  the exchange's refusal, once the call has ridden it out: nothing reached gkm, so the claim ends
//	              with it
//	         unknown  GET gen/<g*+1>: this device's commitment is 201, another's is 412, none repeats the same bytes
//
// MLS commits never raise the generation: a Remove is a commit plus this separate claim (D-KEYS-15). A read_only
// device signs no rotation. A restart resumes from the draft: the same RK' and the same Signed bytes go to the claim,
// and the deliveries are staged again; a draft whose delivery set no longer has the count it signed, a ReaderKey
// having lapsed or appeared since, is dropped and drawn afresh, since nothing of it stands at gen/. So is a draft whose
// time_ms is more than RotateDraftMaxAge off the time a fresh one would carry, since gkm's claim check refuses a time
// past its 10 minutes of skew at every try, and one that names another group than the pinned one, as a re-form leaves
// a rotation of the old group's (QD-1147).
//
// Calls testHookSecret through the ladder's own functions at every key made or opened.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The barriers around the claim, keyed <group_id>:<g> as gkmservice keys its own.
const (
	gkmBarrierRotateClaimBefore = "gkm.rotate.claim.before"
	gkmBarrierRotateClaimAfter  = "gkm.rotate.claim.after"
)

// Whether a kind's GenRotates carry a drop key (D-KEYS-17): §8.5's deposit column, the vault, the mailbox, the
// secret store and the team record, and the agent_repos feature's owner-bound kinds (DESIGN-COMPUTE §20.4): an agent
// repo's inbox deposits, and an agents repo's readers' receipts, as a secret store's. The member's devices form and
// rotate both kinds' groups as for every owner-bound kind, their key holders the repo's readers (RepoReaders).
func GkmRepoKindTakesDeposits(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET, protocol.RepoKind_REPO_KIND_TEAM_RECORD,
		protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_AGENT:
		return true
	}
	return false
}

// The signed RepoCreate also enables deposits in a general repo marked as a mail inbox (QD-102), never the Team inbox,
// whose writers write and which takes no deposit (AclRepoIsInbox).
func gkmRepoTakesDeposits(repo *protocol.AclRepo) bool {
	return repo != nil && (GkmRepoKindTakesDeposits(repo.GetKind()) || AclRepoIsInbox(repo))
}

// A rotation's draft as the keychain holds it: RK' and the Signed GenRotate it will claim with.
type gkmRotateDraft struct {
	generation *GkmGeneration
	key        *EvsRepoKey
}

// version | u32 length | Signed GenRotate | RK'.
func (self *gkmRotateDraft) encode() ([]byte, error) {
	signedBytes, err := gkmSignedBytes(self.generation.Signed)
	if err != nil {
		return nil, err
	}
	encoded := []byte{gkmRecordVersion}
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(signedBytes)))
	encoded = append(encoded, signedBytes...)
	return append(encoded, self.key.repoKey...), nil
}

// A draft record's fields, RK' held to the statement's commitment.
func decodeGkmRotateDraft(encoded []byte) (*gkmRotateDraft, error) {
	malformed := fmt.Errorf("%w: a rotation draft", ErrGkmMalformed)
	if len(encoded) < 5 || encoded[0] != gkmRecordVersion {
		return nil, malformed
	}
	signedByteCount := int(binary.BigEndian.Uint32(encoded[1:5]))
	rest := encoded[5:]
	if len(rest) != signedByteCount+gkmRepoKeyByteCount {
		return nil, malformed
	}
	generation, err := gkmStoredGeneration(rest[:signedByteCount])
	if err != nil {
		return nil, err
	}
	key, err := OpenEvsRepoKey(generation, rest[signedByteCount:])
	if err != nil {
		return nil, err
	}
	return &gkmRotateDraft{generation: generation, key: key}, nil
}

// `ur keys rotate`: a new generation now, REMOVE if one is due, else REQUEST. ErrGkmNotWriter for a device that may
// not rotate, ErrGkmAuthAhead while its state is below the newest generation's pin and the log does not reach it
// (gkm_pin_wait.go), ErrGkmKeyMissing while it holds no key of it, ErrGkmWait while gkm's state is ahead of this one.
func (self *GkmGroupClient) RotateRepo(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return self.Rotate(ctx, repoId, GkmCauseRequest)
}

// A rotation for cause, REQUEST or SCHEDULE; REMOVE is taken whenever the state requires it, whatever is asked.
func (self *GkmGroupClient) Rotate(ctx context.Context, repoId Id, cause GkmCause) (*EvsRepoKey, error) {
	manager := self.manager(repoId)
	return gkmThroughPins(ctx, self, func() (*EvsRepoKey, error) {
		manager.flowLock.Lock()
		defer manager.flowLock.Unlock()
		return manager.rotateInFlow(ctx, cause)
	})
}

// Whether this sidecar may rotate at a state and time (§10.9's Rotation alone row).
func (self *gkmGroupManager) mayRotate(state GkmAuthView, holders GkmHolders, at time.Time) error {
	sidecarId := self.client.args.SidecarId
	row := state.SidecarRow(sidecarId)
	if !gkmRowStanding(row) || gkmRowReadOnly(row) {
		return fmt.Errorf("%w: a revoked, parked or read_only device signs no rotation", ErrGkmNotWriter)
	}
	if configRowEnclave(row) {
		return fmt.Errorf("%w: an agents' enclave cannot sign a rotation", ErrGkmNotWriter)
	}
	if !gkmHolderOrCovered(state, holders, self.repoId, sidecarId, at) {
		return fmt.Errorf("%w: no key holder at this state", ErrGkmNotWriter)
	}
	if !gkmWrites(state, self.repoId, sidecarId) && !gkmGroupLeafRanked(state.Repo(self.repoId)) {
		return ErrGkmNotWriter
	}
	return nil
}

// Rotate with the group's flow held. Each pass rotates from the newest generation held, so a lost claim's winner
// becomes the parent of the next.
func (self *gkmGroupManager) rotateInFlow(ctx context.Context, cause GkmCause) (*EvsRepoKey, error) {
	client := self.client
	if cause != GkmCauseRequest && cause != GkmCauseSchedule && cause != GkmCauseRemove {
		return nil, fmt.Errorf("%w: cause %d", ErrGkmMalformed, cause)
	}
	for passCount := 0; passCount < max(1, client.settings.RotatePassCount); passCount += 1 {
		state, err := client.currentState()
		if err != nil {
			return nil, err
		}
		pins, err := client.repoPins(self.repoId)
		if err != nil {
			return nil, err
		}
		top, err := client.newestHeldGeneration(self.repoId)
		if err != nil {
			return nil, err
		}
		if top.key == nil {
			// a poisoned generation this device could not open: nothing to link a new one to until a late
			// delivery brings its key
			return nil, fmt.Errorf("%w: generation %d is held without its key", ErrGkmKeyMissing, top.generation.Rotate.GetGeneration())
		}
		// the new generation's link opens the one below it to every holder at this state
		if err := self.checkRecordsLog(state); err != nil {
			return nil, err
		}
		parent := top.generation.Rotate
		// R1, R2: this state is at or past the generation it rotates from, or, for a moved repo's ladder generation,
		// whose pin lies in the source store's log, at or past the form's pin (movedFloor)
		floor := parent.GetAuth()
		if formFloor, _, moved, err := self.movedFloor(pins, parent.GetGeneration()); err != nil {
			return nil, err
		} else if moved {
			floor = formFloor
		}
		if state.Pin().GetVersion() < floor.GetVersion() {
			return nil, gkmPinAhead(floor.GetVersion(), "this state is below gen/%d's pin", parent.GetGeneration())
		}
		if standing := gkmPinStanding(state, floor); errors.Is(standing, ErrGkmAuthOffChain) {
			return nil, standing
		}
		now := client.clock.Now()
		at := now
		if parentTime := time.UnixMilli(parent.GetTimeMs()); at.Before(parentTime) {
			// a claim's time is never below its parent's
			at = parentTime
		}

		enclave := configRowEnclave(state.SidecarRow(client.args.SidecarId))
		// a generation gkm already holds past this one is a winner, as a 412's is
		newer, err := client.generationPage(ctx, self.repoId, pins.groupId, parent.GetGeneration())
		if err != nil {
			return nil, err
		}
		if 0 < len(newer.GetGenerations()) {
			// this device's own claim, landed before a kill took the answer: the draft's commitment stands there
			if draft := self.storedDraft(); draft != nil && draft.generation.Rotate.GetGeneration() == parent.GetGeneration()+1 {
				standing := &protocol.GenRotate{}
				if err := proto.Unmarshal(newer.GetGenerations()[0].GetBody(), standing); err == nil && bytes.Equal(standing.GetCommitment(), draft.generation.Rotate.GetCommitment()) {
					if enclave {
						return nil, fmt.Errorf("%w: an agents' enclave cannot adopt its own rotation draft", ErrGkmNotWriter)
					}
					return self.claimed(draft)
				}
			}
			key, err := self.takeWinner(ctx, state, pins, top, newer.GetGenerations()[0], now)
			if err != nil || key != nil {
				return key, err
			}
			continue
		}

		draft, targets, err := self.rotateDraft(ctx, state, pins, top, cause, at)
		if err != nil {
			return nil, err
		}
		if err := self.stageDeliveries(ctx, state, pins.groupId, draft.key, targets); err != nil {
			if !errors.Is(err, errGkmStagedRefused) {
				return nil, err
			}
			// gkm takes a STAGED delivery only while gen/<g*+1> is absent (§10.6): where a claim of it stands now,
			// another rotator claimed while this one staged, and the race was the claim's (§10.7's KF6: rotations race
			// only on gen/<g+1>), so the next pass takes the winner as the 412 branch does; else gkm's state is ahead
			standing, readErr := client.generationPage(ctx, self.repoId, pins.groupId, parent.GetGeneration())
			if readErr != nil || len(standing.GetGenerations()) == 0 {
				return nil, err
			}
			continue
		}
		if enclave {
			return nil, fmt.Errorf("%w: an agents' enclave cannot submit a rotation", ErrGkmNotWriter)
		}
		key, winner, err := self.claim(ctx, pins.groupId, draft)
		if err != nil {
			return nil, err
		}
		if key != nil {
			return key, nil
		}
		key, err = self.takeWinner(ctx, state, pins, top, winner, now)
		if err != nil || key != nil {
			return key, err
		}
	}
	return nil, fmt.Errorf("%w: the claim was lost %d times", ErrGkmWait, max(1, client.settings.RotatePassCount))
}

// The keychain's rotation draft, or nil for none or one that does not decode.
func (self *gkmGroupManager) storedDraft() *gkmRotateDraft {
	encoded, err := self.client.getRecord(gkmRepoRecordName(self.repoId, "draft"))
	if err != nil {
		return nil
	}
	defer clear(encoded)
	draft, err := decodeGkmRotateDraft(encoded)
	if err != nil {
		return nil
	}
	return draft
}

// Step 1, or its resumption: the draft for generation g*+1 on top, and the delivery set it counts. A stored draft
// is reused when it chains on top, is this device's at a pin its state holds, names the pinned group, was made within
// RotateDraftMaxAge of at, has cause REMOVE where top is poisoned, and still counts its delivery set; else a new one
// is drawn and persisted before it returns.
// The caller has read gen/<g*+1> and found nothing there, so nothing of a dropped draft stands.
func (self *gkmGroupManager) rotateDraft(ctx context.Context, state GkmAuthView, pins *gkmRepoPins, top *gkmHeldGeneration, cause GkmCause, at time.Time) (*gkmRotateDraft, []*gkmDeliveryTarget, error) {
	client := self.client
	parent := top.generation.Rotate
	draftName := gkmRepoRecordName(self.repoId, "draft")
	// the rotator's own epoch, when it is a leaf
	var group MlsGroup
	var roster []MlsMember
	if loaded, err := client.loadGroup(pins.groupId); err == nil {
		group = loaded
		roster = loaded.Roster()
	} else if !errors.Is(err, ErrMlsGroupUnknown) && !errors.Is(err, ErrMlsNotMember) {
		return nil, nil, err
	}

	if encoded, err := client.getRecord(draftName); err == nil {
		stored, decodeErr := decodeGkmRotateDraft(encoded)
		clear(encoded)
		if decodeErr == nil {
			rotate := stored.generation.Rotate
			chains := rotate.GetGeneration() == parent.GetGeneration()+1 && bytes.Equal(rotate.GetParentCommitment(), parent.GetCommitment()) &&
				stored.generation.SignerId == client.args.SidecarId
			draftAt := time.UnixMilli(rotate.GetTimeMs())
			// a draft whose time gkm's claim check refuses past its skew never lands, and one of another group than the
			// pinned one would land naming a group its members refuse there (QD-1147); its time is held either way off
			// at, since a clock set back leaves a draft dated ahead of it
			fresh := 0 < client.settings.RotateDraftMaxAge && at.Sub(draftAt).Abs() <= client.settings.RotateDraftMaxAge &&
				bytes.Equal(rotate.GetGroupId(), pins.groupId.Bytes())
			// In v0 a claim must cover the current recovery bindings. If another log entry overtook an
			// unclaimed draft, rebuild it at the new pin before staging another generation.
			current := !client.KeyDeliveryOnly() || rotate.GetAuth().GetVersion() == state.Pin().GetVersion()
			// A LATE delivery refused since the draft poisons the parent, which takes no successor but a REMOVE (§10.9).
			caused := !top.poisoned || GkmCause(rotate.GetCause()) == GkmCauseRemove
			if draftState, stateErr := state.At(rotate.GetAuth()); chains && fresh && current && caused && stateErr == nil {
				holders, err := KeyHolders(draftState, self.repoId, draftAt)
				if err != nil {
					return nil, nil, err
				}
				leafWrapped := rotate.GetLeafWrap() != nil
				if !leafWrapped || group != nil && group.Epoch() == rotate.GetLeafWrap().GetEpoch() {
					targets, err := self.deliverySet(ctx, draftState, holders, draftAt, roster, leafWrapped)
					if err != nil {
						return nil, nil, err
					}
					if uint32(len(targets)) == rotate.GetWrapCount() && bytes.Equal(holders.Sha256(), rotate.GetHoldersSha256()) {
						return stored, targets, nil
					}
				}
			}
		}
		// nothing of this draft stands at gen/: its staged objects are collected after 24 h (§10.6)
		if err := client.args.Secrets.Delete(draftName); err != nil {
			return nil, nil, err
		}
	} else if !errors.Is(err, ErrGkmKeyMissing) {
		return nil, nil, err
	}

	holders, err := KeyHolders(state, self.repoId, at)
	if err != nil {
		return nil, nil, err
	}
	if err := self.mayRotate(state, holders, at); err != nil {
		return nil, nil, err
	}
	floor, movedCause, moved, err := self.movedFloor(pins, parent.GetGeneration())
	if err != nil {
		return nil, nil, err
	}
	if moved {
		// a moved repo's first rotation here: its parent's pin lies in the source store's log, where this state judges
		// no REMOVE, so the cause is the one its merge planned from both stores' holders (§10.5's merge row), and
		// REMOVE where this store's holders shrank past the form's pin or one expired since the parent, as any
		// rotation's is
		removeDue, err := GkmRemoveDue(state, self.repoId, floor, time.UnixMilli(parent.GetTimeMs()), at)
		if err != nil {
			return nil, nil, err
		}
		cause = movedCause
		if removeDue || top.poisoned {
			cause = GkmCauseRemove
		}
	} else {
		removeDue, err := GkmRemoveDue(state, self.repoId, parent.GetAuth(), time.UnixMilli(parent.GetTimeMs()), at)
		if err != nil {
			return nil, nil, err
		}
		if removeDue || top.poisoned {
			cause = GkmCauseRemove
		} else if cause == GkmCauseRemove {
			// REMOVE only when one is due (6.2.5's RotateRepo)
			cause = GkmCauseRequest
		}
	}
	args := &GkmGenerationArgs{Cause: cause, Auth: state.Pin(), Time: at, HoldersSha256: holders.Sha256()}
	if gkmRepoTakesDeposits(state.Repo(self.repoId)) {
		args.DropNotAfter = at.Add(client.settings.DropKeyLifetime)
	}
	// R5: a leaf_wrap only if this device is a leaf of its epoch and that tree holds holders alone
	leafWrapped := group != nil
	for _, member := range roster {
		if !holders.Contains(GkmHolderLeaf, member.SidecarId.Bytes()) {
			leafWrapped = false
		}
	}
	if leafWrapped {
		kek, err := MlsKek(group, self.repoId)
		if err != nil {
			return nil, nil, err
		}
		defer clear(kek)
		args.LeafWrapKek = kek
		args.LeafWrapEpoch = group.Epoch()
	}
	targets, err := self.deliverySet(ctx, state, holders, at, roster, leafWrapped)
	if err != nil {
		return nil, nil, err
	}
	args.WrapCount = uint32(len(targets))
	// in the pinned group, which after a re-form is not the one the parent's statement names (gkm_reform.go)
	key, rotate, err := top.key.NextGenerationIn(pins.groupId, args)
	if err != nil {
		return nil, nil, err
	}
	signed, err := SignGenRotate(rotate, client.args.Sign)
	if err != nil {
		return nil, nil, err
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil || signerId != client.args.SidecarId {
		return nil, nil, fmt.Errorf("%w: the signer returned another sidecar's statement", ErrGkmMalformed)
	}
	draft := &gkmRotateDraft{generation: &GkmGeneration{Signed: signed, SignerId: signerId, Rotate: rotate}, key: key}
	encoded, err := draft.encode()
	if err != nil {
		return nil, nil, err
	}
	defer clear(encoded)
	// persisted before anything is staged, so a kill resumes with the same RK' and the same bytes
	if err := client.args.Secrets.Put(draftName, encoded); err != nil {
		return nil, nil, err
	}
	return draft, targets, nil
}

// Step 3: the claim of the draft's generation. Returns the key on 201, or the winner on 412; an outcome it cannot
// learn is read back from gen/. A claim gkm shed waits and goes again, its deliveries staged and nothing of it written.
func (self *gkmGroupManager) claim(ctx context.Context, groupId Id, draft *gkmRotateDraft) (*EvsRepoKey, *bridge.Signed, error) {
	client := self.client
	rotate := draft.generation.Rotate
	generation := rotate.GetGeneration()
	barrierKey := gkmPathId(groupId) + ":" + strconv.FormatUint(generation, 10)
	for sendCount, shedCount := 0, 0; sendCount < max(1, client.settings.RotateClaimSendCount); {
		testHookBarrier(gkmBarrierRotateClaimBefore, barrierKey)
		err := client.args.Api.ClaimGeneration(ctx, self.repoId, groupId, generation, draft.generation.Signed)
		testHookBarrier(gkmBarrierRotateClaimAfter, barrierKey)
		gkmError, refused := GkmErrorOf(err)
		switch {
		case err == nil:
			key, err := self.claimed(draft)
			return key, nil, err
		case refused && gkmError.Status == http.StatusPreconditionFailed:
			winner := &bridge.Signed{}
			if err := proto.Unmarshal(gkmError.Winner, winner); err != nil {
				return nil, nil, fmt.Errorf("%w: a claim's winner", ErrGkmReplyInvalid)
			}
			return nil, winner, nil
		case refused && (gkmError.Status == http.StatusForbidden || gkmError.Status == http.StatusConflict):
			// its signer, auth or time check: gkm's state is ahead of this one, or this clock is off
			return nil, nil, fmt.Errorf("%w: gkm refused the claim of generation %d", ErrGkmWait, generation)
		case refused && gkmError.Status == http.StatusTooManyRequests && shedCount+1 < client.settings.ShedSendCount:
			shedCount += 1
			if err := client.waitShed(ctx, gkmError); err != nil {
				return nil, nil, err
			}
			continue
		case refused:
			return nil, nil, err
		case ctx.Err() != nil:
			return nil, nil, err
		case errors.Is(err, errGkmNoServiceToken):
			// no token could be had, after the call rode out api's gate lag and retried what may change (QD-1230):
			// nothing reached gkm, so the outcome is known, and the same bytes would meet the same refusal
			return nil, nil, err
		}
		// unknown: what stands at gen/<g+1> says what happened
		standing, readErr := client.generationPage(ctx, self.repoId, groupId, generation-1)
		if readErr != nil {
			return nil, nil, readErr
		}
		if 0 < len(standing.GetGenerations()) {
			winner := standing.GetGenerations()[0]
			body := &protocol.GenRotate{}
			if err := proto.Unmarshal(winner.GetBody(), body); err == nil && bytes.Equal(body.GetCommitment(), rotate.GetCommitment()) {
				key, err := self.claimed(draft)
				return key, nil, err
			}
			return nil, winner, nil
		}
		// nothing there: the same bytes go again
		sendCount += 1
	}
	return nil, nil, gkmUnanswered("the claim of generation %d", generation)
}

// 201: generation g*+1 is this device's. Its key and Signed bytes go to the keychain, the pin moves forward and the
// draft goes.
func (self *gkmGroupManager) claimed(draft *gkmRotateDraft) (*EvsRepoKey, error) {
	client := self.client
	if err := client.putHeldGeneration(self.repoId, &gkmHeldGeneration{generation: draft.generation, key: draft.key}); err != nil {
		return nil, err
	}
	rotate := draft.generation.Rotate
	err := client.advancePins(self.repoId, func(pins *gkmRepoPins) {
		pins.generation = rotate.GetGeneration()
		pins.commitment = bytes.Clone(rotate.GetCommitment())
	})
	if err != nil {
		return nil, err
	}
	if err := client.args.Secrets.Delete(gkmRepoRecordName(self.repoId, "draft")); err != nil {
		return nil, err
	}
	vaultSupport{log: self.client.args.SupportLog}.rekeyed()
	return draft.key, nil
}

// The 412 branch: judges the generation that holds g*+1, holds it, and answers its key only if it passed and covers
// every shrink and expiry this state shows. A nil key with no error means rotate again on top of it: it does not
// cover what this rotation is for, or it is poisoned.
func (self *gkmGroupManager) takeWinner(ctx context.Context, state GkmAuthView, pins *gkmRepoPins, top *gkmHeldGeneration, winner *bridge.Signed, now time.Time) (*EvsRepoKey, error) {
	client := self.client
	generationNumber := top.generation.Rotate.GetGeneration() + 1
	winnerBytes, err := gkmSignedBytes(winner)
	if err != nil {
		return nil, err
	}
	generation, err := client.parseServedGeneration(ctx, state, self.repoId, pins.groupId, generationNumber, winnerBytes)
	if err != nil {
		if errors.Is(err, ErrGkmAuthentication) || errors.Is(err, ErrGkmMalformed) {
			// nothing verifiable stands at gen/<g*+1>, so nothing can be held or linked past it: the admins
			// re-form the group (§10.9)
			verdict := gkmRefuse(GkmRefusalSigner, "gen/%d does not verify", generationNumber)
			client.alarm(&GkmAlarm{
				Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: pins.groupId, Generation: generationNumber,
				Reason: verdict.Reason, Detail: verdict.Detail,
			})
			return nil, fmt.Errorf("%w: gen/%d does not verify", ErrGkmWait, generationNumber)
		}
		return nil, err
	}
	held, err := self.holdGenerationInFlow(ctx, state, pins.groupId, generation, top.generation, top.poisoned, now)
	if err != nil {
		return nil, err
	}
	// whatever this device drafted for g*+1 lost
	if err := client.args.Secrets.Delete(gkmRepoRecordName(self.repoId, "draft")); err != nil {
		return nil, err
	}
	if held.poisoned {
		// §10.9's poisoned row: never seal to it, rotate at once on top of it with cause REMOVE
		if held.key == nil {
			return nil, fmt.Errorf("%w: generation %d is poisoned and this device holds no key of it to rotate past it", ErrGkmKeyMissing, generationNumber)
		}
		return nil, nil
	}
	if held.key == nil {
		// it passed, and nothing this device holds opens it yet: a holder's late delivery brings it
		return nil, fmt.Errorf("%w: generation %d is claimed and no delivery of it reached this device yet", ErrGkmKeyMissing, generationNumber)
	}
	// adopt it only if it covers what this rotation is for
	rotate := generation.Rotate
	if GkmGatePasses(state, self.repoId, rotate.GetAuth(), time.UnixMilli(rotate.GetTimeMs()), now) {
		return held.key, nil
	}
	return nil, nil
}

// Judges gen/<g> as gkm serves it, on parent, gen/<g-1> as this device holds it and nil at generation 1, opens its
// key where this device can, and keeps it (§10.9's rotation checks, R1 and R6): the STAGED deliveries to this device
// are judged with it; its key comes by its leaf_wrap where this device adopted that epoch, else by a delivery to a
// ReaderKey it holds; one that fails its checks is kept as poisoned and alarmed naming its signer; one that passes
// moves the generation pin; and one this device cannot open is asked for late. The error is a wait, ErrGkmAuthAhead
// while its pin is above this state, or a store's failure, never a refusal.
func (self *gkmGroupManager) holdGenerationInFlow(ctx context.Context, state GkmAuthView, groupId Id, generation *GkmGeneration, parent *GkmGeneration, parentPoisoned bool, now time.Time) (*gkmHeldGeneration, error) {
	client := self.client
	rotate := generation.Rotate
	generationNumber := rotate.GetGeneration()

	// what this device can read of it: its own deliveries, and the leaf_wrap's tree where it holds that epoch
	deliveries, err := self.ownDeliveries(ctx, state, groupId, generationNumber)
	if err != nil {
		return nil, err
	}
	staged := []*GkmDelivery{}
	for _, delivery := range deliveries {
		if GkmDeliveryKind(delivery.Body.GetDeliveryKind()) == GkmDeliveryStaged {
			staged = append(staged, delivery)
		}
	}
	var group MlsGroup
	if leafWrap := rotate.GetLeafWrap(); leafWrap != nil {
		if loaded, err := client.loadGroup(groupId); err == nil && loaded.Epoch() == leafWrap.GetEpoch() {
			group = loaded
		}
	}
	checkArgs := &GkmRotationCheckArgs{
		RepoId: self.repoId, Generation: generation, Parent: parent, ParentPoisoned: parentPoisoned,
		StagedDeliveries: staged, DropKeyLifetime: client.settings.DropKeyLifetime, Now: now,
	}
	if parent != nil {
		form, err := client.movedFormFor(self.repoId, groupId, parent.Rotate.GetGeneration())
		if err != nil {
			return nil, err
		}
		if form != nil && parent.Rotate.GetGeneration() == form.generation {
			checkArgs.movedParent = form
		}
	}
	if group != nil {
		checkArgs.LeafWrapRoster = group.Roster()
	}
	moved, err := client.movedFormFor(self.repoId, groupId, generationNumber)
	if err != nil {
		return nil, err
	}
	var verdict GkmVerdict
	if moved == nil {
		verdict, err = CheckRotation(state, checkArgs)
	} else {
		raw, encodeErr := gkmSignedBytes(generation.Signed)
		if encodeErr != nil {
			return nil, encodeErr
		}
		_, err = client.parseMovedGeneration(ctx, self.repoId, moved, generationNumber, raw, generation.Signed)
	}
	if err != nil {
		return nil, err
	}

	key, refusedDeliveries, err := self.openGenerationKey(state, groupId, generation, deliveries, now)
	if err != nil {
		return nil, err
	}

	// §10.9's poisoned row: a rotation its checks refuse, or a LATE delivery to this device its checks refuse
	held := &gkmHeldGeneration{generation: generation, key: key, poisoned: verdict.Refused || 0 < len(refusedDeliveries)}
	if err := client.putHeldGeneration(self.repoId, held); err != nil {
		return nil, err
	}
	self.alarmRefusedDeliveries(groupId, generation, refusedDeliveries)
	if verdict.Refused {
		client.alarm(&GkmAlarm{
			Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: groupId, Generation: generationNumber,
			SidecarId: generation.SignerId, Reason: verdict.Reason, Detail: verdict.Detail,
		})
	} else if len(refusedDeliveries) == 0 {
		err = client.advancePins(self.repoId, func(pins *gkmRepoPins) {
			pins.groupId = groupId
			if pins.generation < generationNumber {
				pins.generation = generationNumber
				pins.commitment = bytes.Clone(rotate.GetCommitment())
			}
		})
		if err != nil {
			return nil, err
		}
	}
	if key == nil {
		self.askLate(ctx, state, groupId, generationNumber, now)
	}
	return held, nil
}

// RK_g of a generation this device parsed, by its leaf_wrap where this device's engine holds that epoch, else as its
// keychain holds it elsewhere (HeldKey), else by a delivery to a ReaderKey it holds or to its covering Delegation's
// reader key, each delivery judged at its own pin before its key is used (GkmUseDelivery). Nil when nothing this device
// holds opens it. Every LATE delivery to this device is judged, opened or not, and those its checks refuse are returned,
// each a poison of the generation (§10.9's poisoned row; FS-104); a STAGED one is the rotation check's. One that waits,
// or whose pin this device no longer retains, is refused nothing.
func (self *gkmGroupManager) openGenerationKey(state GkmAuthView, groupId Id, generation *GkmGeneration, deliveries []*GkmDelivery, now time.Time) (*EvsRepoKey, []*gkmRefusedDelivery, error) {
	client := self.client
	moved, err := client.movedFormFor(self.repoId, groupId, generation.Rotate.GetGeneration())
	if err != nil {
		return nil, nil, err
	}
	refusedDeliveries := []*gkmRefusedDelivery{}
	for _, delivery := range deliveries {
		if GkmDeliveryKind(delivery.Body.GetDeliveryKind()) != GkmDeliveryLate {
			continue
		}
		deliveryArgs := &GkmDeliveryCheckArgs{RepoId: self.repoId, Delivery: delivery, Generation: generation, GroupId: groupId, moved: moved, Now: now}
		if deliveryVerdict, err := CheckDelivery(state, deliveryArgs); err == nil && deliveryVerdict.Refused {
			refusedDeliveries = append(refusedDeliveries, &gkmRefusedDelivery{delivery: delivery, verdict: deliveryVerdict})
		}
	}
	if leafWrap := generation.Rotate.GetLeafWrap(); leafWrap != nil && moved == nil {
		if group, err := client.loadGroup(groupId); err == nil && group.Epoch() == leafWrap.GetEpoch() {
			kek, err := MlsKek(group, self.repoId)
			if err != nil {
				return nil, nil, err
			}
			opened, err := OpenGkmLeafWrap(generation, kek)
			clear(kek)
			if err == nil {
				return opened, refusedDeliveries, nil
			}
		}
	}
	heldKey := client.args.HeldKey
	if heldKey == nil && moved == nil && generation.SignerId == client.args.SidecarId && gkmPinStanding(state, generation.Rotate.GetAuth()) == nil {
		heldKey = client.args.OwnKey
	}
	if heldKey != nil {
		if held := heldKey(self.repoId, generation.Rotate.GetGeneration()); held != nil {
			// another log can state the same C_g, under a pin of its own
			if opened, err := OpenEvsRepoKey(generation, held.repoKey); err == nil && opened.groupId == held.groupId && proto.Equal(opened.auth, held.auth) {
				return opened, refusedDeliveries, nil
			}
		}
	}
	yield := client.newYield()
	for _, delivery := range deliveries {
		yield.step()
		recipient, privateKey, err := self.deliveryKey(delivery)
		if err != nil {
			continue
		}
		// read from groupId's wrap paths, which a re-formed group's deliveries of its ladder's generations name
		deliveryArgs := &GkmDeliveryCheckArgs{RepoId: self.repoId, Delivery: delivery, Generation: generation, GroupId: groupId, moved: moved, Now: now}
		opened, deliveryVerdict, err := GkmUseDelivery(state, deliveryArgs, recipient, privateKey)
		if err == nil && deliveryVerdict.Passed() && opened != nil {
			return opened, refusedDeliveries, nil
		}
	}
	return nil, refusedDeliveries, nil
}

// Whom delivery must name for this device to open it, and the private key it must be sealed to: this client's own
// recipient (wrapRecipient) and its ReaderKey, or for a sidecar's DelegationWrap the Delegation ownDeliveries read it for
// and that Delegation's reader key. ErrGkmKeyMissing for a key this device does not hold.
func (self *gkmGroupManager) deliveryKey(delivery *GkmDelivery) ([]byte, hpke.PrivateKey, error) {
	args := self.client.args
	recipientId, _, wrapType := self.client.wrapRecipient()
	if delivery.Type == GkmWrapTypeDelegation && wrapType != GkmWrapTypeDelegation {
		if args.DelegationPrivateKey == nil {
			return nil, nil, ErrGkmKeyMissing
		}
		privateKey, err := args.DelegationPrivateKey()
		return delivery.Body.GetRecipient(), privateKey, err
	}
	if args.ReaderPrivateKey == nil {
		return nil, nil, ErrGkmKeyMissing
	}
	privateKey, err := args.ReaderPrivateKey(delivery.Body.GetRecipientKeySha256())
	return recipientId, privateKey, err
}

// The Delegation this sidecar reads the repo through (§10.5's covered row), and its reader key: the one that admitted
// it, while it covers the repo and this device holds that key. Nil for every other sidecar, which reads by ReaderWraps,
// as this one does once its Delegation ends or its key drops.
func (self *gkmGroupManager) coveringDelegation(state GkmAuthView) ([]byte, hpke.PrivateKey) {
	args := self.client.args
	if args.DelegationPrivateKey == nil || !GkmCovered(state, args.SidecarId, self.repoId, self.client.clock.Now()) {
		return nil, nil
	}
	privateKey, err := args.DelegationPrivateKey()
	if err != nil {
		return nil, nil
	}
	return state.SidecarRow(args.SidecarId).GetDelegationId(), privateKey
}

// A delivery this device read whose checks refuse it.
type gkmRefusedDelivery struct {
	delivery *GkmDelivery
	verdict  GkmVerdict
}

// The alarms of deliveries this device's checks refuse, each naming its signer, with head_alarm for a pin off the
// chain (§10.9's poisoned and judged rows).
func (self *gkmGroupManager) alarmRefusedDeliveries(groupId Id, generation *GkmGeneration, refusedDeliveries []*gkmRefusedDelivery) {
	client := self.client
	for _, refused := range refusedDeliveries {
		vaultSupport{log: client.args.SupportLog}.deliveryRefused()
		client.alarm(&GkmAlarm{
			Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: groupId, Generation: generation.Rotate.GetGeneration(),
			SidecarId: refused.delivery.SignerId, Reason: refused.verdict.Reason, Detail: refused.verdict.Detail,
		})
		if refused.verdict.Fork {
			client.alarm(&GkmAlarm{
				Kind: GkmAlarmHead, RepoId: self.repoId, GroupId: groupId, Generation: generation.Rotate.GetGeneration(),
				SidecarId: refused.delivery.SignerId, Reason: GkmRefusalFork, Detail: refused.verdict.Detail,
			})
		}
	}
}

// §10.9's poisoned row for deliveries this device read and its checks refuse: the generation is held as poisoned,
// so this device seals nothing more to it and its pending engine rotates past it with cause REMOVE, and each alarm
// names the delivery's signer. Nothing with no refused delivery.
func (self *gkmGroupManager) poisonForDeliveries(groupId Id, generation *GkmGeneration, refusedDeliveries []*gkmRefusedDelivery) error {
	if len(refusedDeliveries) == 0 {
		return nil
	}
	if err := self.client.putHeldGeneration(self.repoId, &gkmHeldGeneration{generation: generation, poisoned: true}); err != nil {
		return err
	}
	self.alarmRefusedDeliveries(groupId, generation, refusedDeliveries)
	return nil
}

// A generation this device holds without its key, tried again: a late delivery, or its leaf_wrap's epoch, may have
// come since. One it still cannot open is asked for late.
func (self *gkmGroupManager) openHeldGenerationInFlow(ctx context.Context, state GkmAuthView, groupId Id, held *gkmHeldGeneration) error {
	client := self.client
	generationNumber := held.generation.Rotate.GetGeneration()
	now := client.clock.Now()
	deliveries, err := self.ownDeliveries(ctx, state, groupId, generationNumber)
	if err != nil {
		return err
	}
	key, refusedDeliveries, err := self.openGenerationKey(state, groupId, held.generation, deliveries, now)
	if err != nil {
		return err
	}
	if !held.poisoned {
		if err := self.poisonForDeliveries(groupId, held.generation, refusedDeliveries); err != nil {
			return err
		}
	}
	if key == nil {
		self.askLate(ctx, state, groupId, generationNumber, now)
		return nil
	}
	_, recipient, _ := client.wrapRecipient()
	client.lateAsks.Done(groupId, generationNumber, recipient)
	if delegationId, _ := self.coveringDelegation(state); delegationId != nil {
		client.lateAsks.Done(groupId, generationNumber, "d:"+hex.EncodeToString(delegationId))
	}
	return client.putHeldGeneration(self.repoId, &gkmHeldGeneration{generation: held.generation, key: key})
}

// Whom the wraps that this client opens are for: this sidecar, or the Delegation that it reads by.
func (self *GkmGroupClient) wrapRecipient() (recipientId []byte, recipient string, wrapType GkmWrapType) {
	if delegationId := self.args.DelegationId; len(delegationId) != 0 {
		return delegationId, "d:" + hex.EncodeToString(delegationId), GkmWrapTypeDelegation
	}
	return self.args.SidecarId.Bytes(), "s:" + hex.EncodeToString(self.args.SidecarId.Bytes()), GkmWrapTypeReader
}

// This client's own deliveries of one generation, as gkm serves them (wrapRecipient), each verified under its signer's
// admitted key, and while a Delegation covers this sidecar that Delegation's too. One that does not verify is passed over.
func (self *gkmGroupManager) ownDeliveries(ctx context.Context, state GkmAuthView, groupId Id, generation uint64) ([]*GkmDelivery, error) {
	client := self.client
	recipientId, recipient, wrapType := client.wrapRecipient()
	reply, err := client.args.Api.Wraps(ctx, self.repoId, groupId, generation, &GkmWrapsQuery{Recipient: recipient})
	if err != nil {
		return nil, err
	}
	deliveries := []*GkmDelivery{}
	for _, signed := range reply.GetWraps() {
		delivery, err := ParseGkmDelivery(signed, wrapType, GkmIdentityKeys(state))
		if err != nil || !bytes.Equal(delivery.Body.GetRecipient(), recipientId) {
			continue
		}
		deliveries = append(deliveries, delivery)
	}
	delegationId, _ := self.coveringDelegation(state)
	if delegationId == nil {
		return deliveries, nil
	}
	reply, err = client.args.Api.Wraps(ctx, self.repoId, groupId, generation, &GkmWrapsQuery{Recipient: "d:" + hex.EncodeToString(delegationId)})
	if err != nil {
		if 0 < len(deliveries) {
			// gkm may stand at a state where the Delegation no longer covers this device, which its own deliveries then serve
			return deliveries, nil
		}
		return nil, err
	}
	for _, signed := range reply.GetWraps() {
		delivery, err := ParseGkmDelivery(signed, GkmWrapTypeDelegation, GkmIdentityKeys(state))
		if err != nil || !bytes.Equal(delivery.Body.GetRecipient(), delegationId) {
			continue
		}
		deliveries = append(deliveries, delivery)
	}
	return deliveries, nil
}

// §10.6's late ask of one generation, to this sidecar's current ReaderKey, or while a Delegation covers this sidecar to
// that Delegation's reader key, which every holder seals to instead (§10.5), at most once a LateAskInterval. A lost
// ask costs latency alone, so its error is dropped, and the repo is synced again each LateAskInterval while the
// generation stays unopened, which asks again (followLateAsk). With no current ReaderKey there is nothing a holder
// could seal to, so the ask waits for one: the upkeep is asked to publish it (askReaderKey), and its upload's resync
// asks.
func (self *gkmGroupManager) askLate(ctx context.Context, state GkmAuthView, groupId Id, generation uint64, now time.Time) {
	client := self.client
	var recipient string
	var keySha256 []byte
	if delegationId, privateKey := self.coveringDelegation(state); delegationId != nil {
		digest := sha256.Sum256(privateKey.PublicKey().Bytes())
		recipient, keySha256 = "d:"+hex.EncodeToString(delegationId), digest[:]
	} else {
		if client.args.ReaderKeySha256 == nil {
			return
		}
		keySha256 = client.args.ReaderKeySha256()
		if len(keySha256) != gkmDigestByteCount {
			client.askReaderKey(now)
			return
		}
		_, recipient, _ = client.wrapRecipient()
	}
	since, ok := client.lateAsks.Ask(groupId, generation, recipient, now)
	if !ok {
		return
	}
	query := &GkmWrapsQuery{Recipient: recipient, Want: keySha256[:gkmDigestPrefixByteCount], Since: since}
	if _, err := client.args.Api.Wraps(ctx, self.repoId, groupId, generation, query); err != nil && client.log.V(1).Enabled() {
		client.log.Infof("[gkm]late ask of generation %d failed: %v", generation, err)
	}
	client.followLateAsk(self.repoId, since, now)
}

// A late ask that found no current ReaderKey (DESIGN-DETAILS 6.2.4's asker row: a device none of whose keys opens
// anything publishes a fresh ReaderKey first): the upkeep is asked for a pass, at most once a LateAskInterval, whose
// upload resyncs the hint intake and so asks again with the key. A network's first device meets this where its
// upkeep's first upload went before gkm could load the network's state, the next pass an hour off.
func (self *GkmGroupClient) askReaderKey(now time.Time) {
	if self.args.PublishReaderKey == nil {
		return
	}
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.readerKeyAskedAt.IsZero() && now.Sub(self.readerKeyAskedAt) < self.settings.LateAskInterval {
			return false
		}
		self.readerKeyAskedAt = now
		return true
	}()
	if !due {
		return
	}
	if self.log.V(1).Enabled() {
		self.log.Infof("[gkm]a late ask found no current ReaderKey: the upkeep publishes one first")
	}
	self.args.PublishReaderKey()
}

// Has the upkeep check gkm's copy of this sidecar's ReaderKey, at most once a LateAskInterval, however many of a lost
// site's groups are followed at once (GkmGroupClientArgs.CheckReaderKey).
func (self *GkmGroupClient) checkReaderKey() {
	if self.args.CheckReaderKey == nil {
		return
	}
	now := self.clock.Now()
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.readerKeyCheckedAt.IsZero() && now.Sub(self.readerKeyCheckedAt) < self.settings.LateAskInterval {
			return false
		}
		self.readerKeyCheckedAt = now
		return true
	}()
	if due {
		self.args.CheckReaderKey()
	}
}

// The keychain record of a moved repo's first-write rotation (§10.5's merge row, D-KEYS-29): one byte, its cause.
func gkmMigrationRotationRecordName(repoId Id) string {
	return gkmRepoRecordName(repoId, "migrate-rotate")
}

// Marks repoId's group for a rotation at this store's pin before its first write here, after a merge moved it in:
// cause REMOVE where a source holder is no holder here, else REQUEST, since a generation whose pin lies off this
// store's chain covers nothing here. EnsureWritable runs it (gkm_access.go) and then drops the mark; the re-form's own
// finishing rotation, where it comes first, is that rotation and takes the mark's cause (rotateDraft).
func (self *GkmGroupClient) MarkMigrationRotation(repoId Id, cause GkmCause) error {
	if cause != GkmCauseRemove && cause != GkmCauseRequest {
		return fmt.Errorf("%w: a migration's rotation is REMOVE or REQUEST", ErrGkmMalformed)
	}
	return self.args.Secrets.Put(gkmMigrationRotationRecordName(repoId), []byte{gkmRecordVersion, byte(cause)})
}

// The signed moved form's destination pin and cause for a generation it carried. Writers and deliverers use that
// floor even on a device that did not drive the move. The local mark still covers a legacy ordinary re-form.
func (self *gkmGroupManager) movedFloor(pins *gkmRepoPins, generation uint64) (floor *bridge.AuthPin, cause GkmCause, moved bool, err error) {
	client := self.client
	if form, err := client.movedFormFor(self.repoId, pins.groupId, generation); err != nil {
		return nil, 0, false, err
	} else if form != nil {
		return form.auth, form.moved.Cause, true, nil
	}
	cause, marked, err := client.migrationRotation(self.repoId)
	if err != nil || !marked {
		return nil, 0, false, err
	}
	form, err := client.adoptedForm(self.repoId)
	if err != nil {
		return nil, 0, false, err
	}
	if form == nil || form.groupId != pins.groupId || form.generation < generation || form.auth.GetVersion() == 0 {
		return nil, 0, false, nil
	}
	return form.auth, cause, true, nil
}

// The cause of a marked first-write rotation, false for none.
func (self *GkmGroupClient) migrationRotation(repoId Id) (GkmCause, bool, error) {
	encoded, err := self.getRecord(gkmMigrationRotationRecordName(repoId))
	if errors.Is(err, ErrGkmKeyMissing) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if len(encoded) != 2 || encoded[0] != gkmRecordVersion || !GkmCause(encoded[1]).valid() {
		return 0, false, fmt.Errorf("%w: a migration rotation record", ErrGkmMalformed)
	}
	return GkmCause(encoded[1]), true, nil
}
