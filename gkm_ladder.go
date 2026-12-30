// The generation ladder as one device holds it (KEYS-M2-22; R-KEYS-3, R-KEYS-4, D-KEYS-6; §10.5's ladder,
// DESIGN-DETAILS 6.2.5): how it learns the generations gkm holds past its own, how it first comes to hold a repo it
// reads only by wraps, and how it walks down from a generation it opened to every one below.
//
//	refresh     GET gen?since= from this device's own newest generation, which gkm must still serve with the
//	            commitment this device pinned, else a fork; each generation after it is parsed under its signer's
//	            admitted key, judged by the rotation checks on its parent (CheckRotation), opened by a delivery
//	            to a ReaderKey this device holds, and kept; one that fails is kept as poisoned and alarmed; one this
//	            device cannot open yet is asked for late, at most once a LateAskInterval, and a newer one it can open
//	            reaches it through the links
//	first wrap  a repo this device holds nothing of: the group gkm's newest GroupForm names, with the moved form's
//	            signature and ladder verified when it carries another log's history. The newest gen/ names the repo
//	            and is opened only by a delivery to this device's own ReaderKey. A repo gkm has no placement of yet is
//	            asked for again a few seconds later (followUnplaced)
//	walk        RK_{g-1} from RK_g's GenLink, whose AAD carries g's cause, accepted only against gen/<g-1>'s C,
//	            which gen/<g> names as its parent: each link is authenticated by the newer verified generation, and
//	            each gen/<k> below is held to its signer's key, so its cause, pin and time are its rotator's. A wrong
//	            C_g, GenLink or cause opens nothing, and the walk never skips a generation it cannot open
//
// Every RK_g opened is kept in the keychain with its Signed GenRotate (gkm_group.go's gen/<g> record), so a read
// never asks gkm twice and KF7's reads need no gkm at all. A key that is not there is refused, never defaulted.
//
// Calls testHookSecret through the ladder's own functions (gkm_keys.go) at every key opened.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The verified repo exists but its first group has not formed yet.
var errGkmGroupUnformed = fmt.Errorf("%w: gkm holds no group for the repo", ErrGkmKeyMissing)

// Whether an error says gkm could not be reached or would not answer now, a 429 or 503 among them, rather than
// that it refused: KF7's case, in which cached keys serve reads and deposits and everything else waits. The lb's
// 502 or 504 is such an error (QD-876): ErrGkmNoAnswer is no *GkmError and none of the errors below, so it reads
// as a transport error does, gkm having answered nothing. So does a service token the call could not have for now,
// which sent nothing to gkm: no answer from api, its 429 or 5xx, a keychain still locked or no api yet, once GkmApi
// has asked again what it may. A token refused for good does not (gkmTokenRefused): gkm, or api's exchange for it,
// answered, so the flow ends with that refusal, and a write never seals from the keychain on a token its device may
// no longer present, a revoked device's among them.
func gkmUnreachable(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || gkmTokenRefused(err) {
		return false
	}
	if gkmError, refused := GkmErrorOf(err); refused {
		// gkm's own answer: only one that refuses nothing leaves it unreachable
		return gkmError.RefusesNothing()
	}
	for _, known := range []error{
		ErrGkmUnavailable, ErrGkmNotWriter, ErrGkmWait, ErrGkmKeyMissing, ErrGkmMalformed, ErrGkmAuthentication, ErrGkmAuthAhead,
		ErrGkmAuthNotRetained, ErrGkmAuthOffChain, ErrGkmTimeAhead, ErrGkmNoRepo, ErrGkmGateClosed,
		ErrGkmReplyInvalid, ErrGkmForked,
	} {
		if errors.Is(err, known) {
			return false
		}
	}
	return true
}

// Whether an error holds a refusal of this device's token for gkm that no wait within a flow mends, so every call
// the flow, or a pass over many, would make under the same scopes meets the same answer: a token the call could not
// have, which sidecarServiceTokenRefusalOf calls final (the exchange's invalid_grant, its invalid_scope past whatever
// of QD-1230's window GkmApi rode out for the call, any other refusal of api's but a 429 or 5xx, a request SidecarApi
// would not send as given, a 2xx that was not the exchange's, no enrolled client), or gkm's 401 to the token the call
// presented, one that does not authenticate or whose subject rev/ voids (§10.6's guard). Nothing reached gkm in the
// first case; gkm refused in the second. Neither is KF7's unreachability (gkmUnreachable).
func gkmTokenRefused(err error) bool {
	if errors.Is(err, ErrGkmTokenRefused) {
		return true
	}
	return errors.Is(err, errGkmNoServiceToken) && sidecarServiceTokenRefusalOf(err).final
}

// The newest generation of the repo this device holds a key of, one that it refused among them, or ErrGkmKeyMissing.
func (self *GkmGroupClient) newestOpenedGeneration(repoId Id) (*gkmHeldGeneration, error) {
	return self.newestGenerationOf(repoId, func(held *gkmHeldGeneration) bool { return held.key != nil })
}

// The newest generation of the repo this device holds a key of and didn't refuse, or ErrGkmKeyMissing.
func (self *GkmGroupClient) newestStandingGeneration(repoId Id) (*gkmHeldGeneration, error) {
	return self.newestGenerationOf(repoId, func(held *gkmHeldGeneration) bool { return held.key != nil && !held.poisoned })
}

// The newest held generation of the repo that counts, or ErrGkmKeyMissing.
func (self *GkmGroupClient) newestGenerationOf(repoId Id, counts func(held *gkmHeldGeneration) bool) (*gkmHeldGeneration, error) {
	names, err := self.args.Secrets.List(gkmRepoRecordName(repoId, "gen/"))
	if err != nil {
		return nil, err
	}
	// 20-digit names sort as numbers
	for index := len(names) - 1; 0 <= index; index -= 1 {
		encoded, err := self.getRecord(names[index])
		if err != nil {
			return nil, err
		}
		held, err := decodeGkmHeldGeneration(encoded)
		clear(encoded)
		if err != nil {
			return nil, err
		}
		if counts(held) {
			return held, nil
		}
	}
	return nil, fmt.Errorf("%w: no generation of the repo is opened", ErrGkmKeyMissing)
}

// key with RK_1, so `ref` derives, once this device holds generation 1's key; key as it is until then.
func (self *GkmGroupClient) withFirst(repoId Id, key *EvsRepoKey) (*EvsRepoKey, error) {
	if key.HoldsFirst() {
		return key, nil
	}
	first, err := self.heldGeneration(repoId, 1)
	if errors.Is(err, ErrGkmKeyMissing) || err == nil && first.key == nil {
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	return key.WithFirst(first.key)
}

// One page of gen/ after since, each entry left as gkm served it.
func (self *gkmGroupManager) generationsPage(ctx context.Context, groupId Id, since uint64) ([]*bridge.Signed, error) {
	reply, err := self.client.generationPage(ctx, self.repoId, groupId, since)
	if err != nil {
		return nil, err
	}
	return reply.GetGenerations(), nil
}

// The refresh row: brings what this device holds of the repo's generations up to gkm's newest, then walks the
// ladder down from any it newly opened. ErrGkmAuthOffChain, alarmed as a fork, when gkm no longer serves this
// device's own newest generation as it pinned it, and with no alarm where the records are of another log than state
// (gkm_log.go); ErrGkmAuthAhead while a newer generation's pin is above state.
func (self *gkmGroupManager) refreshGenerationsInFlow(ctx context.Context, state GkmAuthView) error {
	client := self.client
	if err := self.checkRecordsLog(ctx, state); err != nil {
		return err
	}
	pins, err := client.repoPins(self.repoId)
	if err != nil {
		return err
	}
	yield := client.newYield()
	for pageCount := 0; pageCount < client.settings.GenerationPageMaxCount; pageCount += 1 {
		top, err := client.newestHeldGeneration(self.repoId)
		if err != nil {
			return err
		}
		number := top.generation.Rotate.GetGeneration()
		// from this device's own newest generation, so a store that no longer serves it shows
		page, err := self.generationsPage(ctx, pins.groupId, number-1)
		if err != nil {
			return err
		}
		standing := &protocol.GenRotate{}
		if 0 < len(page) {
			if err := proto.Unmarshal(page[0].GetBody(), standing); err != nil {
				return fmt.Errorf("%w: gen/%d", ErrGkmReplyInvalid, number)
			}
		}
		if len(page) == 0 || standing.GetGeneration() != number {
			// a move's source or destination holds the repo in part, which is no rollback
			stands, err := client.pinnedGenerationStands(ctx, self.repoId, pins, number)
			if err != nil {
				return err
			}
			if stands {
				// it landed since the read, which goes again
				continue
			}
		}
		if len(page) == 0 || standing.GetGeneration() != number || !bytes.Equal(standing.GetCommitment(), top.generation.Rotate.GetCommitment()) {
			local := &protocol.GenHead{GroupId: pins.groupId.Bytes(), Generation: number, Commitment: top.generation.Rotate.GetCommitment()}
			var remote *protocol.GenHead
			if 0 < len(page) {
				remote = &protocol.GenHead{GroupId: pins.groupId.Bytes(), Generation: standing.GetGeneration(), Commitment: standing.GetCommitment()}
			}
			return client.pinForked(self.repoId, pins, HeadForkGen, local, remote, nil, true, "gkm does not serve this device's newest generation as it pinned it")
		}
		page = page[1:]
		if len(page) == 0 {
			// A bounded page can end immediately after the standing entry.
			if bounded, err := client.usesBoundedGenerationPage(self.repoId, pins.groupId); err != nil {
				return err
			} else if bounded {
				page, err = self.generationsPage(ctx, pins.groupId, number)
				if err != nil {
					return err
				}
			}
			if len(page) == 0 {
				break
			}
		}
		for _, winner := range page {
			yield.step()
			top, err = client.newestHeldGeneration(self.repoId)
			if err != nil {
				return err
			}
			next := top.generation.Rotate.GetGeneration() + 1
			// this device's own claim, landed before a kill took its answer: the draft's commitment stands there
			if draft := self.storedDraft(); draft != nil && draft.generation.Rotate.GetGeneration() == next {
				body := &protocol.GenRotate{}
				if err := proto.Unmarshal(winner.GetBody(), body); err == nil && bytes.Equal(body.GetCommitment(), draft.generation.Rotate.GetCommitment()) {
					if _, err := self.claimed(draft); err != nil {
						return err
					}
					continue
				}
			}
			if _, err := self.takeWinner(ctx, state, pins, top, winner, client.clock.Now()); err != nil && !errors.Is(err, ErrGkmKeyMissing) {
				return err
			}
			held, err := client.newestHeldGeneration(self.repoId)
			if err != nil {
				return err
			}
			if held.generation.Rotate.GetGeneration() != next {
				return fmt.Errorf("%w: gen/%d was not held", ErrGkmReplyInvalid, next)
			}
		}
	}
	// the newest generation held without its key: a late delivery may have come since
	if top, err := client.newestHeldGeneration(self.repoId); err == nil && top.key == nil {
		if err := self.openHeldGenerationInFlow(ctx, state, pins.groupId, top); err != nil {
			return err
		}
	}
	self.walkLadderForLater(ctx, state, pins.groupId)
	return nil
}

// The first wrap row: what a device that holds nothing of the repo first takes of it. ErrGkmKeyMissing when gkm
// holds no group for the repo yet or no delivery to this device, which is then asked for late.
func (self *gkmGroupManager) firstWrapInFlow(ctx context.Context, state GkmAuthView) error {
	client := self.client
	if state.Repo(self.repoId) == nil {
		return fmt.Errorf("%w: repo %s", ErrGkmNoRepo, self.repoId)
	}
	signedForm, err := client.placedServiceForm(ctx, self.repoId, Id{})
	if IsGkmStatus(err, http.StatusNotFound) {
		// a reader hears of a RepoCreate ahead of its creator's PUT, and gkm keeps the 404 it read then for some seconds
		// (§11.8), so this says that nothing is there yet, or not to this gkm. It is not errGkmGroupUnformed, which says
		// that nothing was ever sealed to the repo
		client.followUnplaced(self.repoId)
		return fmt.Errorf("%w: gkm has no placement of the repo yet: %w", ErrGkmKeyMissing, err)
	}
	if err != nil {
		return err
	}
	if signedForm == nil {
		return errGkmGroupUnformed
	}
	// An ordinary group's gen/<g> names the repo and its signer is held to the log. A carry needs its signed form.
	form := &protocol.GroupForm{}
	if err := proto.Unmarshal(signedForm.GetBody(), form); err != nil {
		return fmt.Errorf("%w: a GroupForm", ErrGkmReplyInvalid)
	}
	groupId, err := IdFromBytes(form.GetGroupId())
	if err != nil || !bytes.Equal(form.GetRepoId(), self.repoId.Bytes()) {
		return fmt.Errorf("%w: a GroupForm of another repo", ErrGkmReplyInvalid)
	}
	if len(form.GetMoved()) != 0 {
		if _, err := client.verifyServedForm(ctx, state, self.repoId, signedForm); err != nil {
			return err
		}
	}
	// A verified carried floor locates the last two original statements. Its
	// digest still checks every earlier statement before one of them can be used.
	start := uint64(0)
	if len(form.GetMoved()) != 0 && form.GetGeneration() > 2 {
		start = form.GetGeneration() - 2
	}
	since, newest, parent, err := self.firstWrapHead(ctx, groupId, signedForm, start)
	if err != nil {
		return err
	}
	if len(form.GetMoved()) != 0 && since < form.GetGeneration() {
		return fmt.Errorf("%w: the carried ladder is incomplete", ErrGkmWait)
	}
	if newest == nil {
		return fmt.Errorf("%w: gkm holds no generation of the repo", ErrGkmKeyMissing)
	}
	parse := func(signed *bridge.Signed, number uint64) (*GkmGeneration, error) {
		signedBytes, err := gkmSignedBytes(signed)
		if err != nil {
			return nil, err
		}
		return client.parseServedGeneration(ctx, state, self.repoId, groupId, number, signedBytes)
	}
	generation, err := parse(newest, since)
	if err != nil {
		return err
	}
	var parentGeneration *GkmGeneration
	if 1 < since {
		parentGeneration, err = parse(parent, since-1)
		if err != nil {
			return err
		}
	}
	if err := self.startRecordsLog(ctx, state); err != nil {
		return err
	}
	held, err := self.holdGenerationInFlow(ctx, state, groupId, generation, parentGeneration, false, client.clock.Now())
	if err != nil {
		return err
	}
	if held.key == nil {
		return fmt.Errorf("%w: no delivery of generation %d reached this device yet", ErrGkmKeyMissing, since)
	}
	if held.poisoned {
		// kept as poisoned, and no pin moved: a later rotation past it is taken at the next refresh
		return client.advancePins(self.repoId, func(pins *gkmRepoPins) { pins.groupId = groupId })
	}
	self.walkLadderForLater(ctx, state, groupId)
	return nil
}

// Locates the newest statement and its parent. A sealed cursor records only a
// listing position, never a pin or a generation. On a later pass the signed form
// and the last entry must still match. The caller authenticates both statements
// and checks the rotation and delivery before holding a key.
func (self *gkmGroupManager) firstWrapHead(ctx context.Context, groupId Id, form *bridge.Signed, start uint64) (uint64, *bridge.Signed, *bridge.Signed, error) {
	client := self.client
	name := gkmRepoRecordName(self.repoId, "first-wrap")
	const cursorSize = 1 + 8 + 2*sha256.Size
	cursor, err := client.records.read(name, cursorSize)
	if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return 0, nil, nil, err
	}
	since := start
	var newest, parent *bridge.Signed
	if err == nil {
		if len(cursor) != cursorSize || cursor[0] != gkmRecordVersion {
			return 0, nil, nil, fmt.Errorf("%w: a first wrap cursor", ErrGkmMalformed)
		}
		raw, err := gkmSignedBytes(form)
		if err != nil {
			return 0, nil, nil, err
		}
		held := binary.BigEndian.Uint64(cursor[1:9])
		if held > start && sha256.Sum256(raw) == [sha256.Size]byte(cursor[9:]) {
			page, err := self.generationsPage(ctx, groupId, held-1)
			if err != nil {
				return 0, nil, nil, err
			}
			// A changed or missing boundary invalidates only this hint. Start
			// discovery again without adopting anything from the stale listing.
			if len(page) > 0 {
				raw, err := gkmSignedBytes(page[0])
				if err != nil {
					return 0, nil, nil, err
				}
				if sha256.Sum256(raw) == [sha256.Size]byte(cursor[9+sha256.Size:]) {
					since, newest = held, page[0]
				}
			}
		}
	}
	for pageCount := 0; ; pageCount++ {
		page, err := self.generationsPage(ctx, groupId, since)
		if err != nil {
			return 0, nil, nil, err
		}
		if len(page) == 0 {
			if newest != nil && parent == nil && since > 1 {
				// The service ended at a restored cursor.
				previous, err := self.generationsPage(ctx, groupId, since-2)
				if err != nil {
					return 0, nil, nil, err
				}
				if len(previous) == 0 {
					return 0, nil, nil, fmt.Errorf("%w: missing parent of gen/%d", ErrGkmWait, since)
				}
				parent = previous[0]
			}
			return since, newest, parent, nil
		}
		if uint64(len(page)) > ^uint64(0)-since {
			return 0, nil, nil, fmt.Errorf("%w: generation overflow", ErrGkmReplyInvalid)
		}
		if pageCount >= max(1, client.settings.GenerationPageMaxCount) {
			if err := self.saveFirstWrapCursor(name, since, form, newest); err != nil {
				return 0, nil, nil, err
			}
			return 0, nil, nil, fmt.Errorf("%w: the generation listing has not reached its head", ErrGkmWait)
		}
		for _, signed := range page {
			parent, newest = newest, signed
		}
		since += uint64(len(page))
	}
}

// A checkpoint binds the next pass to the exact form and last generation this pass saw.
func (self *gkmGroupManager) saveFirstWrapCursor(name string, since uint64, form, newest *bridge.Signed) error {
	cursor := binary.BigEndian.AppendUint64([]byte{gkmRecordVersion}, since)
	for _, signed := range []*bridge.Signed{form, newest} {
		raw, err := gkmSignedBytes(signed)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(raw)
		cursor = append(cursor, digest[:]...)
	}
	defer lockGkmRepoRecords(self.repoId)()
	if err := self.client.records.checkForgotten(self.repoId); err != nil {
		return err
	}
	return self.client.records.write(name, cursor)
}

// The walk row, from the newest generation this device opened down to through, 1 for the whole ladder; with
// through 0 it walks the whole ladder but stops at the first generation it already holds a key of, since an
// earlier walk went on from there. Each gen/<k> it does not hold is fetched and verified under its signer's key.
func (self *gkmGroupManager) walkLadderInFlow(ctx context.Context, state GkmAuthView, groupId Id, through uint64) error {
	client := self.client
	top, err := client.newestOpenedGeneration(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	stopAtHeld := through == 0
	through = max(through, 1)
	key := top.key
	// the statements gkm served for this walk, by generation
	fetched := map[uint64]*GkmGeneration{}
	fetch := func(number uint64) (*GkmGeneration, error) {
		if generation, ok := fetched[number]; ok {
			return generation, nil
		}
		// a page from the lowest generation the walk still needs, so one read serves many steps
		clear(fetched)
		low := number
		for through < low && number-low+1 < uint64(max(1, client.settings.LadderBatchCount)) {
			if _, err := client.heldGeneration(self.repoId, low-1); !errors.Is(err, ErrGkmKeyMissing) {
				break
			}
			low -= 1
		}
		for {
			page, err := self.generationsPage(ctx, groupId, low-1)
			if err != nil {
				return nil, err
			}
			if len(page) == 0 {
				return nil, fmt.Errorf("%w: gkm holds no gen/%d", ErrGkmKeyMissing, number)
			}
			for _, signed := range page {
				signedBytes, err := gkmSignedBytes(signed)
				if err != nil {
					return nil, err
				}
				generation, err := client.parseServedGeneration(ctx, state, self.repoId, groupId, low, signedBytes)
				if err != nil {
					return nil, err
				}
				if low == number {
					return generation, nil
				}
				fetched[low] = generation
				low++
			}
		}
	}
	yield := client.newYield()
	for number := top.generation.Rotate.GetGeneration(); through < number; number -= 1 {
		yield.step()
		parent, err := client.heldGeneration(self.repoId, number-1)
		var statement *GkmGeneration
		switch {
		case err == nil && parent.key != nil:
			if stopAtHeld {
				return nil
			}
			key = parent.key
			continue
		case err == nil:
			statement = parent.generation
		case errors.Is(err, ErrGkmKeyMissing):
			statement, err = fetch(number - 1)
			if err != nil {
				return err
			}
		default:
			return err
		}
		opened, err := key.OpenParent(statement)
		if err != nil {
			return err
		}
		if err := client.putHeldGeneration(self.repoId, &gkmHeldGeneration{generation: statement, key: opened}); err != nil {
			return err
		}
		key = opened
	}
	return nil
}

// The newest generation, where this device holds it without its key, tried again: a late delivery may have come.
func (self *gkmGroupManager) openNewestInFlow(ctx context.Context, state GkmAuthView) error {
	client := self.client
	pins, err := client.repoPins(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	top, err := client.newestHeldGeneration(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) || err == nil && top.key != nil {
		return nil
	}
	if err != nil {
		return err
	}
	return self.openHeldGenerationInFlow(ctx, state, pins.groupId, top)
}

// The walk a refresh, a first wrap, a join and a sync make ahead of any read of an older generation. Its failure
// holds back nothing newer: the generation this device opened stands, and RepoKey walks again, with the error, when
// an older one is asked for.
func (self *gkmGroupManager) walkLadderForLater(ctx context.Context, state GkmAuthView, groupId Id) {
	if err := self.walkLadderInFlow(ctx, state, groupId, 0); err != nil && self.client.log.V(1).Enabled() {
		self.client.log.Infof("[gkm]the ladder walk stopped: %v", err)
	}
}
