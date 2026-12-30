//go:build !ios_extension && !sidecar_http

// What this device tells api of who is let in, where a store of the network's own holds its log (§7.10). api takes a removal
// of somebody else's device or access, and the statement of a member act, only from a device that the network let in, and
// confirmed by its presence key (let_in_verify.go). It can't ask the log, so the devices hand it in:
//
//	itself   each says that it stands, and whether it began the network. api takes that at once from the one that did, before
//	         any other counts, and from another once its person has had no other for some days: one that recovery words
//	         let in, or whose own signer is gone before it said so
//	another  who let a device in, or cosigned it, hands in what they signed, and only once this device's own verified log
//	         shows the other let in by it. A proposal that the network's threshold never reached is never handed in
//	enclave  who let their own agents' enclave in hands that in as well, which api takes for their program pages alone
//	parked   who removed a device as compromised, or cosigned that, hands it in with what the log parked by it. The removal's
//	         own post named them already (cascadeWith), but api takes that only from a device that it counts, and a proposal
//	         names nobody before the network agreed. Who took a device out of a park hands that in too
//	keys     its own presence keys' KeyRegister and KeyRevoke, and again once a park of its own is lifted, since api forgets
//	         the keys of a device that is parked
//
// All of it is read from the log again at every start and at each new entry, as far back as the log keeps its entries, so
// nothing is stored for it: each goes to api until api answers once in a run, a refused one again a while later, and twice
// does nothing. A device's keys wait at api until the one that let it in has said so. Before this device sends a statement
// that api judges by all this, it first sends what api hasn't yet (letInsNow).
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// When one goes again that api refused or didn't answer: doubled at each miss, to at most the second.
	letInMinRetryInterval = 15 * time.Second
	letInMaxRetryInterval = time.Hour
	// How long a statement for api waits for these to go first.
	letInsNowTimeout = 10 * time.Second
	// Before the id of a removal that waits until api counts this device, among the answers.
	letInRemoveIdPrefix = "remove/"
)

// api's refusals of POST /sidecar/let-in, the codes that the device tells apart.
const (
	// The device that sends it isn't let in as far as api knows.
	SidecarLetInCodeNotLetIn = "not_let_in"
	// No device that api counts let it in, and its person had another that counts a few days ago.
	SidecarLetInCodeWait = "wait"
)

// One of these as it goes to api.
type sidecarLetInPost struct {
	id   string
	wire *sidecarLetInWire
}

// What api answered of one in this run.
type sidecarLetInAnswer struct {
	taken       bool
	missedCount int
	againAt     time.Time
}

// In memory alone.
type sidecarLetIns struct {
	// one round at a time
	turnOnce sync.Once
	turn     chan struct{}

	stateLock sync.Mutex
	// whose answers these are, and since which restore of api's rows
	networkId     Id
	restoredSince int64
	answered      map[string]*sidecarLetInAnswer
}

// Whether the row's device began the network: the genesis, which it signed itself, is its admission.
func letInByGenesis(sidecarId Id, row *bridge.SidecarRow) bool {
	signers := row.GetAdmissionSigners()
	return len(signers) == 1 && bytes.Equal(signers[0], sidecarId.Bytes())
}

// What sidecarId has to tell api by the log that this state is of, as it is now, in entry order: nothing unless the device
// stands there as a person's own. It reads the entries that the log keeps for StateAt, and waits for nothing.
func (self *ConfigState) letInsBy(sidecarId Id) []*sidecarLetInPost {
	if self.history == nil {
		return nil
	}
	view := self.history.view.Load()
	if view == nil {
		return nil
	}
	state := view.tip
	row := state.SidecarRow(sidecarId)
	if _, untagged := configRowMember(row); !untagged || row.GetEphemeral() || !gkmRowStanding(row) {
		return nil
	}
	// first, since api takes nothing else of a device that it doesn't count
	letIns := []*sidecarLetInPost{{id: "stands", wire: &sidecarLetInWire{
		Stands: true, Began: letInByGenesis(sidecarId, row), Browser: state.browser(sidecarId),
	}}}
	// a park that was lifted since makes its own word a new one
	lifted := ""
	for _, confirmation := range row.GetConfirmations() {
		if confirmation.GetLiftedPark() {
			lifted = fmt.Sprintf("/%d", confirmation.GetAt())
		}
	}
	letIns[0].id += lifted
	add := func(statement *configStatement, proposal *configStatement, cascade *LetInCascade) {
		wire := &sidecarLetInWire{Cascade: cascade}
		var err error
		if wire.Signed, err = proto.Marshal(statement.signed); err != nil {
			return
		}
		if proposal != nil {
			if wire.Proposal, err = proto.Marshal(proposal.signed); err != nil {
				return
			}
		}
		letIns = append(letIns, &sidecarLetInPost{id: hex.EncodeToString(statement.id[:]), wire: wire})
	}
	addKey := func(statement *configStatement) {
		count := len(letIns)
		add(statement, nil, nil)
		for _, letIn := range letIns[count:] {
			letIn.id += lifted
		}
	}
	// whether the log lets the admission's device in now, by this admission and none before or after it
	took := func(admitBytes []byte) bool {
		admit := &protocol.SidecarAdmit{}
		if proto.Unmarshal(admitBytes, admit) != nil {
			return false
		}
		admission, err := configSidecarAdmission(admit)
		if err != nil || admission.ephemeral || admission.sidecarId == sidecarId {
			return false
		}
		if admission.tagged {
			if enclave := letInAgentsEnclave(admission, admit); enclave == nil || !bytes.Equal(row.GetMemberId(), enclave.MemberId.Bytes()) {
				return false
			}
		}
		id := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admitBytes)
		admitted := state.SidecarRow(admission.sidecarId)
		return gkmRowStanding(admitted) && bytes.Equal(admitted.GetAdmissionSha256(), id[:])
	}
	// whether the confirmation of kind that an entry from n on carried took the device out of a park
	confirmed := func(kind uint32, sidecarBytes []byte, n uint64) bool {
		confirmedId, err := IdFromBytes(sidecarBytes)
		return err == nil && slices.ContainsFunc(state.SidecarRow(confirmedId).GetConfirmations(), func(confirmation *bridge.ConfirmationRow) bool {
			return confirmation.GetKind() == kind && confirmation.GetLiftedPark() && n <= confirmation.GetAt()
		})
	}
	// whether what an entry at n says, or proposes, took effect as one of these does, and what it parked
	effective := func(signedType bridge.SignedType, body proto.Message, bodyBytes []byte, n uint64) (cascade *LetInCascade, ok bool) {
		switch message := body.(type) {
		case *protocol.SidecarAdmit:
			return nil, took(bodyBytes)
		case *protocol.AdmissionConfirm:
			return nil, confirmed(configConfirmAdmission, message.GetSidecarId(), n)
		case *protocol.OwnerConfirm:
			return nil, confirmed(configConfirmOwner, message.GetSidecarId(), n)
		case *bridge.SidecarRevoke:
			if message.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE {
				return nil, false
			}
			cascade := state.carriedCascade(message, n)
			return cascade, cascade != nil
		}
		return nil, false
	}
	type proposed struct {
		statement *configStatement
		cascade   *LetInCascade
	}
	proposals := map[[sha256.Size]byte]*proposed{}
	ownRevokes := map[string]bool{}
	for _, kept := range view.entries {
		if kept == nil || kept.statement == nil || kept.statement.signed == nil {
			continue
		}
		if revoke, ok := kept.statement.body.(*protocol.KeyRevoke); ok && bytes.Equal(kept.statement.signed.GetSignerId(), sidecarId.Bytes()) {
			ownRevokes[string(revoke.GetKeyId())] = true
		}
	}
	for _, kept := range view.entries {
		if kept == nil || kept.statement == nil || kept.statement.signed == nil {
			continue
		}
		statement := kept.statement
		own := bytes.Equal(statement.signed.GetSignerId(), sidecarId.Bytes()) && len(statement.signed.GetKeyId()) == 0
		switch body := statement.body.(type) {
		case *protocol.AuthorityProposal:
			carried, err := configProposedStatement(body, nil, 0, 0)
			if err != nil {
				continue
			}
			cascade, ok := effective(carried.signedType, carried.body, body.GetStatement(), statement.n)
			if !ok {
				continue
			}
			proposals[statement.id] = &proposed{statement: statement, cascade: cascade}
			if own {
				add(statement, nil, cascade)
			}
		case *protocol.AuthorityCosign:
			if len(body.GetProposalId()) != sha256.Size {
				continue
			}
			if proposal := proposals[[sha256.Size]byte(body.GetProposalId())]; own && proposal != nil {
				add(statement, proposal.statement, proposal.cascade)
			}
		case *protocol.KeyRegister:
			// one that was void or that another device took back meanwhile is no key of this device's
			key := state.keys[string(body.GetKeyId())]
			if own && body.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_PRESENCE && !state.CascadeVoids(key.GetSigner(), key.GetAt()) &&
				(key.GetRevokedAt() == 0 || ownRevokes[string(body.GetKeyId())]) {
				addKey(statement)
			}
		case *protocol.KeyRevoke:
			if key := state.keys[string(body.GetKeyId())]; own && key.GetPurpose() == bridge.KeyPurpose_KEY_PURPOSE_PRESENCE {
				addKey(statement)
			}
		default:
			if !own {
				continue
			}
			if cascade, ok := effective(statement.signedType, statement.body, statement.bodyBytes, statement.n); ok {
				add(statement, nil, cascade)
			}
		}
	}
	return letIns
}

// What revoke, a compromise that an entry from n on carried, did to the others by the log that this state is of; nil where
// none did. A device whose park was lifted since stands on.
func (self *ConfigState) carriedCascade(revoke *bridge.SidecarRevoke, n uint64) *LetInCascade {
	targetId, err := IdFromBytes(revoke.GetSidecarId())
	if err != nil {
		return nil
	}
	for _, span := range self.SidecarRow(targetId).GetCascades() {
		until := span.GetUntil()
		if span.GetFrom() != revoke.GetSinceN() || until < n {
			continue
		}
		return self.letInCascade(targetId, func(sidecarId Id, row *bridge.SidecarRow) bool {
			return row.GetParkedAt() != 0 && slices.ContainsFunc(row.GetCascades(), func(span *bridge.CascadeSpanRow) bool { return span.GetUntil() == until })
		})
	}
	return nil
}

// The others that a compromise of targetId parks, as parks says of a standing or a parked one, and those that stand on.
func (self *ConfigState) letInCascade(targetId Id, parks func(sidecarId Id, row *bridge.SidecarRow) bool) *LetInCascade {
	cascade := &LetInCascade{}
	ended := map[Id]bool{targetId: true}
	person := func(row *bridge.SidecarRow) bool {
		_, untagged := configRowMember(row)
		return untagged && !row.GetEphemeral() && row.GetRevokedAt() == 0
	}
	for _, sidecarId := range self.SidecarIds() {
		if row := self.SidecarRow(sidecarId); sidecarId != targetId && person(row) && parks(sidecarId, row) {
			ended[sidecarId] = true
			cascade.Parks = append(cascade.Parks, LetInParked{SidecarId: sidecarId, Browser: self.browser(sidecarId)})
		}
	}
	for _, sidecarId := range self.SidecarIds() {
		row := self.SidecarRow(sidecarId)
		if ended[sidecarId] || !person(row) || !gkmRowStanding(row) {
			continue
		}
		signers := slices.Clone(row.GetAdmissionSigners())
		for _, confirmation := range row.GetConfirmations() {
			signers = append(signers, confirmation.GetSigner())
		}
		if slices.ContainsFunc(signers, func(signer []byte) bool {
			signerId, err := IdFromBytes(signer)
			return err == nil && ended[signerId]
		}) {
			cascade.Stands = append(cascade.Stands, sidecarId)
		}
	}
	return cascade
}

// What remove does to the others where it says that its device is compromised, by the log as this device verified it: nil
// for any other removal, and where no log is at hand. A proposal's says it once the network agreed (letInsBy).
func (self *Sidecar) cascadeWith(remove *sidecarPendingRemove) *LetInCascade {
	signed, revoke := &bridge.Signed{}, &bridge.SidecarRevoke{}
	if proto.Unmarshal(remove.signed, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE ||
		proto.Unmarshal(signed.GetBody(), revoke) != nil || revoke.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE {
		return nil
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return nil
	}
	targetId, err := IdFromBytes(revoke.GetSidecarId())
	if err != nil {
		return nil
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil
	}
	if cascade := state.carriedCascade(revoke, revoke.GetHeader().GetAt().GetVersion()+1); cascade != nil {
		return cascade
	}
	plan, err := state.CascadePlanBy([]Id{signerId}, targetId, revoke.GetSinceN())
	if err != nil {
		self.log.Infof("[identity]what the removal of statement %s parks isn't known here yet: %s", remove.id, err)
		return nil
	}
	return state.letInCascade(targetId, func(sidecarId Id, row *bridge.SidecarRow) bool { return slices.Contains(plan.Parks, sidecarId) })
}

// Waits for the turn to tell api, and answers what gives it back.
func (self *sidecarLetIns) takeTurn(ctx context.Context) (func(), error) {
	self.turnOnce.Do(func() { self.turn = make(chan struct{}, 1) })
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case self.turn <- struct{}{}:
	}
	return func() { <-self.turn }, nil
}

// One round: tells api what it hasn't answered, in order. With now it doesn't wait for the time of one that api refused.
// Answers when the next is due, 0 for none, and the first error.
func (self *Sidecar) tellLetIns(ctx context.Context, now bool) (wait time.Duration, returnErr error) {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if identity == nil || err != nil || self.sidecarApi == nil || !self.removesAtApi() {
		// not enrolled, no log yet, or a log that api holds itself
		return 0, nil
	}
	told := &self.letIns
	done, err := told.takeTurn(ctx)
	if err != nil {
		return 0, err
	}
	defer done()
	for _, letIn := range state.letInsBy(identity.SidecarId) {
		answer, left := told.due(identity.NetworkId, letIn.id, self.clock.Now(), now)
		if answer == nil {
			if 0 < left && (wait == 0 || left < wait) {
				wait = left
			}
			if 0 < left && letIn.wire.Stands {
				// api takes nothing else of this device yet
				break
			}
			continue
		}
		err := self.sidecarApi.letIn(ctx, letIn.wire)
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		left = told.keep(answer, err == nil, self.clock.Now())
		if err == nil {
			continue
		}
		if returnErr == nil {
			returnErr = err
		}
		if wait == 0 || left < wait {
			wait = left
		}
		refusal := &SidecarApiError{}
		if !errors.As(err, &refusal) || refusal.Code == SidecarLetInCodeNotLetIn || refusal.Code == SidecarLetInCodeWait {
			// api is away, or takes nothing else yet
			break
		}
	}
	return wait, returnErr
}

// The answer to fill for the one named id when it is due at now, else nil and how long until it is, 0 for one taken.
func (self *sidecarLetIns) due(networkId Id, id string, at time.Time, now bool) (answer *sidecarLetInAnswer, left time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.answered == nil || self.networkId != networkId {
		self.networkId, self.answered = networkId, map[string]*sidecarLetInAnswer{}
	}
	answer = self.answered[id]
	if answer == nil {
		answer = &sidecarLetInAnswer{}
		self.answered[id] = answer
	}
	switch {
	case answer.taken:
		return nil, 0
	case !now && at.Before(answer.againAt):
		return nil, answer.againAt.Sub(at)
	}
	return answer, 0
}

// Keeps what api said at now, and answers how long until it goes again, 0 for one taken.
func (self *sidecarLetIns) keep(answer *sidecarLetInAnswer, taken bool, now time.Time) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if taken {
		answer.taken = true
		return 0
	}
	left := min(letInMinRetryInterval<<min(answer.missedCount, 16), letInMaxRetryInterval)
	answer.missedCount += 1
	answer.againAt = now.Add(left)
	return left
}

// api's rows are a backup's from sinceMs: everything goes to it again.
func (self *sidecarLetIns) restored(sinceMs int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < sinceMs && self.restoredSince != sinceMs {
		self.restoredSince, self.answered = sinceMs, nil
	}
}

// How long remove, one that was read again, waits until it goes to api, which said that it doesn't count this device as let
// in; 0 for one that goes now.
func (self *Sidecar) removeWaitsLetIn(remove *sidecarPendingRemove) time.Duration {
	identity := self.currentIdentity()
	if identity == nil || remove.name == "" {
		return 0
	}
	_, left := self.letIns.due(identity.NetworkId, letInRemoveIdPrefix+remove.id, self.clock.Now(), false)
	return left
}

// Whether err, api's answer to remove, says that it doesn't count this device as let in: another that is away has to say
// so, or it is a matter of days, so the removal goes again.
func (self *Sidecar) removeNotLetIn(remove *sidecarPendingRemove, err error) bool {
	identity, refusal := self.currentIdentity(), &SidecarApiError{}
	if identity == nil || !errors.As(err, &refusal) || refusal.Code != SidecarLetInCodeNotLetIn {
		return false
	}
	remove.refusal = refusal
	now := self.clock.Now()
	if answer, _ := self.letIns.due(identity.NetworkId, letInRemoveIdPrefix+remove.id, now, true); answer != nil {
		self.letIns.keep(answer, false, now)
	}
	return true
}

// Tells api what it hasn't answered yet, ahead of a statement that it judges by it. What fails goes again by itself, and api
// says of the statement what is missing.
func (self *Sidecar) letInsNow(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, letInsNowTimeout)
	defer cancel()
	if _, err := self.tellLetIns(ctx, true); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[identity]api hasn't taken all of who is let in: %s", err)
	}
}

// Tells api at each move of the log, of the installed authority and of api's limits, until ctx ends.
func (self *Sidecar) followLetIns(ctx context.Context) {
	for {
		client, authorityChanged, standingChanged := self.watchStandingConfig()
		_, limitsAnswered := self.watchStorageTier()
		var positionChanged <-chan struct{}
		if client != nil {
			_, positionChanged = client.position.Get()
		}
		wait, err := self.tellLetIns(ctx, false)
		if err != nil && ctx.Err() == nil {
			self.log.Infof("[identity]who is let in goes to api again in %s: %s", wait, err)
		}
		var again <-chan time.Time
		if 0 < wait {
			again = ClockAfterAt(self.clock, self.clock.Now().Add(wait))
		}
		select {
		case <-ctx.Done():
			return
		case <-authorityChanged:
		case <-standingChanged:
		case <-positionChanged:
		case <-limitsAnswered:
		case <-again:
		}
	}
}

// POST /sidecar/let-in's body: one of a config statement of the caller's, with the proposal where it is a cosign, and the
// word that the caller stands, and whether it began the network. Beside a removal as compromised, what it does to the others.
type sidecarLetInWire struct {
	Signed   []byte        `json:"signed,omitempty"`
	Proposal []byte        `json:"proposal,omitempty"`
	Cascade  *LetInCascade `json:"cascade,omitempty"`
	Stands   bool          `json:"stands,omitempty"`
	Began    bool          `json:"began,omitempty"`
	Browser  bool          `json:"browser,omitempty"`
}

// POST /sidecar/let-in: api keeps whom the caller let in, whom its removal parked, the caller's presence key, or that the
// caller stands.
// A repeat does nothing. A refusal is a *SidecarApiError with its code.
func (self *SidecarApi) letIn(ctx context.Context, wire *sidecarLetInWire) error {
	route := "POST /sidecar/let-in"
	if len(wire.Signed) == 0 == !wire.Stands {
		return fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	return self.sendJson(ctx, &sidecarApiRequest{
		route:     route,
		operation: "let_in",
		method:    http.MethodPost,
		url:       self.settings.ApiUrl + "/sidecar/let-in",
		bearer:    true,
	}, wire, &struct{}{})
}
