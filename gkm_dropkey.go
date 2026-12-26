// §10.5's depositor rule (KEYS-M2-22; D-KEYS-8, D-KEYS-17, R7; DESIGN-DETAILS 6.2.5): the drop key a depositor
// seals to and cannot read back. A depositor holds no key of the repo, so everything it knows of a generation is
// its Signed GenRotate, and it seals nothing it cannot verify, with evs's gate off too:
//
//	verifies    the newest GenRotate gkm serves for the repo (GET repos/<id>/drop-key?since=), under its signer's
//	            admitted key, chained by parent_commitment from the generation this depositor pinned, and judged by
//	            the rotation checks at its own pin (CheckRotation), so its signer is a holder that writes, its
//	            holders hash is this state's and its drop key's life is in bounds
//	newest      it is the last of what gkm serves, read to the end of its pages
//	covers      it covers the repo's holders_shrunk_at and every expiry up to now at this depositor's state (§7.9's
//	            coverage, GkmGateCheck): an older, unexpired GenRotate after a removal is refused
//	unexpired   now is before drop_not_after_ms
//	pin         its generation is not below this depositor's pin, which then rises; gkm serving nothing at the pin,
//	            or another commitment there, is a fork. After a re-form the route serves the new group, whose
//	            ladder holds the pinned statement as the old group did, and the pin's group follows the chain from
//	            it (KEYS-M2-25; gkm_reform.go)
//
// The route answers the newest page of what stands past the pin. A depositor whose pin lies further back asks for the
// first page past it instead and goes up page by page, so the chain is whole however long it was away; one with no pin
// has nothing to chain from, and takes the newest on the generation served before it.
//
// A generation that a merge carried into this store (§10.5's merge row) is signed by a device of the source's log, which
// no depositor here can judge, and its drop key seals nothing here: a depositor waits for a writer's first rotation at
// this store, which it then judges by all but what the carried parent's pin would say (GkmRotationCheckArgs.ParentCarried).
//
// A pin of the repo this depositor saw fork stops its deposits as it stops a writer's seals (ErrGkmForked), until
// the chain extends the pin.
//
// Anything else waits, ErrGkmWait, for a writer's rotation, which the gate or the renewal below makes writers
// write. With gkm unreachable the newest GenRotate this depositor holds answers if it still passes covers and
// unexpired at its state (KF7).
//
// Renewal (plan-KEYS-drop-key-lifetime's rule 2): a lapse closes no gate, so a writer of a kind that takes deposits
// rotates with cause SCHEDULE, with no write of its own, when the newest drop key has under 7 days left, at its
// hourly resync and at gkm's renewal hint, which arrives as pending. So it does at once where the newest generation is
// one a merge carried in, with the merge's cause: what deposits wait for would else come with the repo's first write,
// and a mailbox may have none until mail reaches it.
//
// A depositor keeps what it verified as gen/<g> records without keys and the same pins a reader keeps, so one
// device that both reads and deposits holds one pin.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The query with which a drop-key read starts at the first GenRotate after since.
const gkmDropKeyFirstQuery = "&first=1"

// The newest generation's drop key, under §10.5's depositor rule. See the file header.
func (self *GkmGroupClient) DropKey(ctx context.Context, repoId Id) (*GkmDropKey, error) {
	return gkmThroughPins(ctx, self, func() (*GkmDropKey, error) { return self.dropKey(ctx, repoId) })
}

// DropKey at the state this client holds now.
func (self *GkmGroupClient) dropKey(ctx context.Context, repoId Id) (*GkmDropKey, error) {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return nil, err
	}
	if state.Repo(repoId) == nil {
		return nil, fmt.Errorf("%w: repo %s", ErrGkmNoRepo, repoId)
	}
	held, err := manager.newestDropGenerationInFlow(ctx, state)
	if gkmUnreachable(ctx, err) {
		// KF7: the newest GenRotate held, if it still covers at this state
		if self.log.V(1).Enabled() {
			self.log.Infof("[gkm]unreachable, depositing on what the keychain holds: %v", err)
		}
		unreachable := err
		held, err = self.newestHeldGeneration(repoId)
		if errors.Is(err, ErrGkmKeyMissing) {
			// with why gkm is out of reach, a store's holder that is away among it, so that a deposit waits for the holder
			return nil, fmt.Errorf("%w: no GenRotate of the repo is held: %w", ErrGkmUnavailable, unreachable)
		}
	}
	if err != nil {
		return nil, err
	}
	rotate := held.generation.Rotate
	if held.poisoned {
		return nil, fmt.Errorf("%w: generation %d failed its checks", ErrGkmWait, rotate.GetGeneration())
	}
	if _, carried, err := manager.carriedByMerge(rotate.GetGeneration()); err != nil {
		return nil, err
	} else if carried {
		return nil, fmt.Errorf("%w: generation %d came with a merge, and nothing has rotated past it here yet", ErrGkmWait, rotate.GetGeneration())
	}
	if len(rotate.GetDropPublicKey()) == 0 {
		return nil, fmt.Errorf("%w: generation %d publishes no drop key", ErrGkmKeyMissing, rotate.GetGeneration())
	}
	now := self.clock.Now()
	generationTime := time.UnixMilli(rotate.GetTimeMs())
	if gate := GkmGateCheck(state, repoId, rotate.GetAuth(), generationTime, now); gate != nil {
		if errors.Is(gate, ErrGkmAuthAhead) {
			return nil, gate
		}
		return nil, fmt.Errorf("%w: %w", ErrGkmWait, gate)
	}
	notAfter := time.UnixMilli(rotate.GetDropNotAfterMs())
	latest := generationTime.Add(self.settings.DropKeyLifetime + GkmClockSkew)
	if !now.Before(notAfter) || latest.Before(notAfter) {
		return nil, fmt.Errorf("%w: generation %d's drop key has lapsed", ErrGkmWait, rotate.GetGeneration())
	}
	// a deposit is a seal: none at a forked pin
	if err := self.sealStopped(repoId); err != nil {
		return nil, err
	}
	return &GkmDropKey{
		RepoId:     repoId,
		GroupId:    Id(rotate.GetGroupId()),
		Generation: rotate.GetGeneration(),
		Commitment: bytes.Clone(rotate.GetCommitment()),
		PublicKey:  bytes.Clone(rotate.GetDropPublicKey()),
		NotAfter:   notAfter,
	}, nil
}

// The verifies, newest and pin rows: reads the repo's GenRotates from this depositor's pin to gkm's newest, holds
// each to its signer's key and to its parent's commitment, judges the newest, keeps it and moves the pin. A device
// that already holds the repo's generations as a reader takes them as a reader does while it still
// is one.
func (self *gkmGroupManager) newestDropGenerationInFlow(ctx context.Context, state GkmAuthView) (*gkmHeldGeneration, error) {
	client := self.client
	pins, err := client.repoPins(self.repoId)
	switch {
	case err == nil && 0 < pins.generation:
		// only while it reads: gkm serves the ladder to readers alone, and a device whose share ended may still deposit,
		// a mail receiver whose member withdrew their mailbox (DESIGN-COMPUTE 11.10), from the pin it kept
		reads := slices.Contains(state.RepoReadersAt(self.repoId, client.clock.Now()), client.args.SidecarId)
		if _, openedErr := client.newestOpenedGeneration(self.repoId); reads && openedErr == nil {
			// a reader's own refresh also opens what it can
			if err := self.refreshGenerationsInFlow(ctx, state); err != nil {
				return nil, err
			}
			return client.newestHeldGeneration(self.repoId)
		}
	case err == nil || errors.Is(err, ErrGkmKeyMissing):
		pins = &gkmRepoPins{}
	default:
		return nil, err
	}
	var parent *GkmGeneration
	parentPoisoned, parentCarried := false, false
	since := uint64(0)
	if 0 < pins.generation {
		pinned, err := client.heldGeneration(self.repoId, pins.generation)
		if err != nil {
			return nil, err
		}
		// from the pinned generation itself, so a store that no longer serves it shows
		since = pins.generation - 1
		parent, parentPoisoned = pinned.generation, pinned.poisoned
		// a device that read the repo may have pinned a generation that a merge carried in
		if _, parentCarried, err = self.carriedByMerge(pins.generation); err != nil {
			return nil, err
		}
	}
	var newest *GkmGeneration
	newestCarried := false
	first := true
	readPage, fromSince := client.args.Api.DropKeys, false
	for pageCount := 0; pageCount < client.settings.GenerationPageMaxCount; pageCount += 1 {
		reply, err := readPage(ctx, self.repoId, since)
		if err != nil {
			return nil, err
		}
		page := reply.GetGenerations()
		if len(page) == 0 {
			break
		}
		lowest := &protocol.GenRotate{}
		if err := proto.Unmarshal(page[0].GetBody(), lowest); err != nil {
			return nil, fmt.Errorf("%w: a GenRotate", ErrGkmReplyInvalid)
		}
		if since+1 < lowest.GetGeneration() {
			// the newest page alone, with more below it than one answer carries
			if pager, ok := client.args.Api.(gkmDropKeyPager); newest == nil && pins.generation == 0 {
				since = lowest.GetGeneration() - 1
			} else if ok && !fromSince {
				readPage, fromSince = pager.DropKeysFrom, true
				continue
			}
		}
		for _, signed := range page {
			generation, carried, err := self.parseDropGeneration(state, signed, since+1)
			if err != nil {
				return nil, err
			}
			if carried && 0 < pins.generation && !first {
				// past a pin of this log every signer is one of this log's, whom this state has yet to show, but for the rest
				// of what the merge carried in. The pinned generation itself is held to the pin alone, whoever signed it.
				if _, byMerge, err := self.carriedByMerge(since + 1); err != nil {
					return nil, err
				} else if !byMerge {
					return nil, fmt.Errorf("%w: generation %d's signer is not admitted at this device's state", ErrGkmWait, since+1)
				}
			}
			groupId := Id(generation.Rotate.GetGroupId())
			since += 1
			if first && 0 < pins.generation {
				// the pinned generation, as gkm serves it now
				first = false
				// a merge or a re-form leaves the statement under its old group, where a reader's pin names the new one
				sameGroup := groupId == pins.groupId || groupId == Id(parent.Rotate.GetGroupId())
				if !sameGroup {
					// an arrival's first forms name an earlier group until its newest lands
					if err := self.checkDropKeyPin(ctx, pins); err != nil {
						return nil, err
					}
				}
				if !sameGroup || !bytes.Equal(generation.Rotate.GetCommitment(), pins.commitment) {
					local, remote := pins.genHead(), &protocol.GenHead{GroupId: groupId.Bytes(), Generation: since, Commitment: generation.Rotate.GetCommitment()}
					return nil, client.pinForked(self.repoId, pins, HeadForkGen, local, remote, nil, true, "gkm serves another commitment at this depositor's pin")
				}
				continue
			}
			first = false
			if newest != nil {
				parent, parentPoisoned, parentCarried = newest, false, newestCarried
			}
			if parent != nil && !bytes.Equal(generation.Rotate.GetParentCommitment(), parent.Rotate.GetCommitment()) {
				return nil, client.pinForked(self.repoId, pins, HeadForkGen, pins.genHead(), nil, nil, true, "gen/ does not chain from this depositor's pin")
			}
			newest, newestCarried = generation, carried
		}
	}
	if first && 0 < pins.generation {
		if err := self.checkDropKeyPin(ctx, pins); err != nil {
			return nil, err
		}
		return nil, client.pinForked(self.repoId, pins, HeadForkGen, pins.genHead(), nil, nil, true, "gkm serves nothing at this depositor's pin")
	}
	if newest == nil {
		if 0 < pins.generation {
			// nothing past the pin
			return client.heldGeneration(self.repoId, pins.generation)
		}
		return nil, fmt.Errorf("%w: gkm holds no generation of the repo", ErrGkmWait)
	}
	if newestCarried {
		return nil, fmt.Errorf("%w: generation %d's signer is not admitted at this device's state, and no rotation past it is", ErrGkmWait, newest.Rotate.GetGeneration())
	}
	if newest.Rotate.GetGeneration() == 1 {
		parent = nil
	}
	verdict, err := CheckRotation(state, &GkmRotationCheckArgs{
		RepoId: self.repoId, Generation: newest, Parent: parent, ParentPoisoned: parentPoisoned, ParentCarried: parentCarried,
		DropKeyLifetime: client.settings.DropKeyLifetime, Now: client.clock.Now(),
	})
	if err != nil {
		return nil, err
	}
	held := &gkmHeldGeneration{generation: newest, poisoned: verdict.Refused}
	if err := client.putHeldGeneration(self.repoId, held); err != nil {
		return nil, err
	}
	if verdict.Refused {
		client.alarm(&GkmAlarm{
			Kind: GkmAlarmRefused, RepoId: self.repoId, GroupId: Id(newest.Rotate.GetGroupId()), Generation: newest.Rotate.GetGeneration(),
			SidecarId: newest.SignerId, Reason: verdict.Reason, Detail: verdict.Detail,
		})
		return held, nil
	}
	if 0 < pins.generation && Id(newest.Rotate.GetGroupId()) != pins.groupId {
		// a re-formed group's, which a depositor follows along the chain just verified from its pin (gkm_reform.go)
		err = client.movePinsAlongChain(self.repoId, newest)
	} else {
		err = client.advancePins(self.repoId, func(pins *gkmRepoPins) {
			pins.groupId = Id(newest.Rotate.GetGroupId())
			pins.generation = newest.Rotate.GetGeneration()
			pins.commitment = bytes.Clone(newest.Rotate.GetCommitment())
		})
	}
	if err != nil {
		return nil, err
	}
	return held, nil
}

// Whether a merge carried a generation this device holds into this store, by the moved form it adopted, and the cause of
// the first rotation past it. false for a device that adopted no form, a depositor among them.
func (self *gkmGroupManager) carriedByMerge(generation uint64) (cause GkmCause, carried bool, err error) {
	pins, err := self.client.repoPins(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	_, cause, carried, err = self.movedFloor(pins, generation)
	return cause, carried, err
}

// A store that answers a drop-key read from the first GenRotate after since on, where DropKeys answers the newest. An
// adapter without it serves a pinned depositor no further back than one answer reaches.
type gkmDropKeyPager interface {
	DropKeysFrom(ctx context.Context, repoId Id, since uint64) (*protocol.GkmGenerationsReply, error)
}

// One GenRotate of a drop-key answer, which must be the repo's of that generation, under its signer's admitted key.
// carried is true, and its signature unread, where the state admits no such signer: a depositor reads no GroupForm, so
// it knows a generation that a merge carried in by that alone, and takes from it only that the next one names its
// commitment.
func (self *gkmGroupManager) parseDropGeneration(state GkmAuthView, signed *bridge.Signed, generation uint64) (parsed *GkmGeneration, carried bool, err error) {
	rotate, err := parseGkmGenRotateBody(signed)
	if err != nil {
		return nil, false, err
	}
	groupId, err := IdFromBytes(rotate.GetGroupId())
	if err != nil || !bytes.Equal(rotate.GetRepoId(), self.repoId.Bytes()) {
		return nil, false, fmt.Errorf("%w: a GenRotate of another repo", ErrGkmReplyInvalid)
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return nil, false, fmt.Errorf("%w: gen/%d names no signer", ErrGkmMalformed, generation)
	}
	if len(state.IdentityKey(signerId)) == 0 {
		if rotate.GetGeneration() != generation {
			return nil, false, fmt.Errorf("%w: gen/%d of another generation", ErrGkmMalformed, generation)
		}
		return &GkmGeneration{Signed: signed, SignerId: signerId, Rotate: rotate}, true, nil
	}
	signedBytes, err := gkmSignedBytes(signed)
	if err != nil {
		return nil, false, err
	}
	parsed, err = ParseGenRotate(signedBytes, groupId, generation, GkmIdentityKeys(state))
	return parsed, false, err
}

// Whether a drop-key answer without this depositor's pin is a fork: nil when it is, the store holding the repo whole
// without the pin; ErrGkmWait when the pin landed since, so the next deposit reads again; the store's own error when
// it cannot say (gkm_pinned_read.go).
func (self *gkmGroupManager) checkDropKeyPin(ctx context.Context, pins *gkmRepoPins) error {
	stands, err := self.client.pinnedDropKeyStands(ctx, self.repoId, pins)
	if err != nil {
		return err
	}
	if stands {
		return fmt.Errorf("%w: gkm serves generation %d again", ErrGkmWait, pins.generation)
	}
	return nil
}

// The renewal: a SCHEDULE rotation when this device writes a repo whose kind takes deposits and the newest
// generation's drop key has under 7 days left, or carries none, and the merge's own rotation where a merge carried that
// generation in. Nothing for any other repo or device.
func (self *GkmGroupClient) RenewDropKey(ctx context.Context, repoId Id) error {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return err
	}
	repo := state.Repo(repoId)
	row := state.SidecarRow(self.args.SidecarId)
	if !gkmRepoTakesDeposits(repo) || !gkmRowStanding(row) || gkmRowReadOnly(row) || !gkmWrites(state, repoId, self.args.SidecarId) {
		return nil
	}
	top, err := self.newestHeldGeneration(repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	rotate := top.generation.Rotate
	if movedCause, carried, err := manager.carriedByMerge(rotate.GetGeneration()); err != nil {
		return err
	} else if carried {
		_, err := manager.rotateInFlow(ctx, movedCause)
		return err
	}
	renewAt := time.UnixMilli(rotate.GetDropNotAfterMs()).Add(-self.settings.DropKeyRenewBefore)
	if 0 < len(rotate.GetDropPublicKey()) && self.clock.Now().Before(renewAt) {
		return nil
	}
	_, err = manager.rotateInFlow(ctx, GkmCauseSchedule)
	return err
}
