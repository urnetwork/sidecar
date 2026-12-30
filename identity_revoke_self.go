// Revocation of this sidecar itself (§5.6, §18.5's State, D-CORE-8, D-SDK-14, I-4, I-15, CORE-M2-07).
//
// Outbound: ur logout signs SidecarRevoke{removed} for its own sidecar_id and posts it before anything else, then
// removes its client and wipes its state (identity_logout.go). The statement is kept in keychain.ur's pending records
// until it lands, so an offline logout keeps state and reports: a wipe first would strand the statement. A read_only
// device may sign it, since it is signing out (§7.9). A sidecar the verified log never admitted, or holds revoked
// already, has nothing to revoke there, and signs nothing.
//
// Inbound: a core hint of kind REVOCATION naming this sidecar, or a bind refused with sidecar_revoked, is a claim, and
// a server originates only denials (I-4). So the claim is never trusted: it fetches the config, and only a
// SidecarRevoke of this sidecar_id that verifies against it, a revoked row of the verified state, moves the sidecar to
// Revoked(signed). Anything else is Unenrolled(refused) with the refused alarm, identity, keys and admission kept, so a
// forged claim costs a client and never the identity. api's refusal of this device's credential is one more such claim
// where it carries the signed entry that removed it (config_removed.go): a device refused before its follower read that
// entry asks for the refusal again, with the refused credential alone (checkRemoval). A revoked sidecar keeps its local
// keys (owner decision 64): only its own ur logout wipes.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What bind's refusal answers for a revoked identity (plan-CORE-binding-wire #6).
const sidecarApiCodeSidecarRevoked = "sidecar_revoked"

var (
	// ur logout signed its SidecarRevoke and api did not answer it: the statement waits in keychain.ur and goes again
	// with the same bytes; nothing was removed or wiped.
	ErrSidecarLogoutPending = errors.New("the sign-out is signed and waits to post: run ur logout again once api answers; nothing was removed or wiped")
	// ur logout cannot sign the sign-out: no verified config state is installed for the network yet.
	ErrSidecarLogoutUnverified = errors.New("the network's config is not verified yet, so the sign-out cannot be signed: try again once the daemon follows it")
)

// An authority that can fetch the newest config before it answers: TEAM-M2-10's adapter, whose ConfigClient follows the
// log. Optional: an authority without it answers on what it holds.
type SidecarAuthorityRefresher interface {
	// Fetches and applies the log to its tip.
	Refresh(ctx context.Context) error
}

// An authority that verifies the signed removal a refusal carries and keeps it: TEAM-M2-10's adapter
// (config_removed.go). Optional beside SidecarAuthority: with an authority that lacks it a device learns its removal
// from the log it read before the refusal alone.
type SidecarRemovalAuthority interface {
	// Whether sidecarId's signed removal verified here, in the log or from a refusal.
	Removed(sidecarId Id) bool
	// Verifies the entry a refusal carried as sidecarId's removal and keeps it, an error leaving everything as it was.
	TakeRemoval(ctx context.Context, sidecarId Id, entryBytes []byte) error
}

// Whether nobody started this device's network, as its store says now (identity_network_start.go), and whether the device waits to
// be let in, by a read of the network's log to its end now (identity_waiting.go). Each nil in a build without that.
var (
	sidecarNetworkAbsent  func(ctx context.Context, sidecar *Sidecar) bool
	sidecarWaitsToBeLetIn func(ctx context.Context, sidecar *Sidecar) bool
)

// Whether authority holds sidecarId's verified removal. A device the network's store left keeps its place in the network
// on an island of its own (storage_leave.go), so it is no removal.
func authorityRemoved(authority SidecarAuthority, sidecarId Id) bool {
	if authority == nil {
		return false
	}
	if admission := authority.Admission(sidecarId); admission != nil && admission.Row.GetRevokedAt() != 0 {
		return !configLeftMemberDevice(admission.Row)
	}
	remover, ok := authority.(SidecarRemovalAuthority)
	return ok && remover.Removed(sidecarId)
}

// Signs and posts this sidecar's SidecarRevoke{removed}, or posts again one an earlier logout kept: what ur logout runs
// before it removes the client (§5.6). Answers whether the log holds this sidecar removed, by this sign-out or another
// device's word, or left by the network's store, which says nothing of its client; false with no error where the verified
// log never admitted it, or its store says that the network has no log, so there is nothing to revoke.
// So it is for a device that nobody let in yet, which can verify no log. ErrSidecarLogoutPending while api does not answer;
// ErrSidecarLogoutUnverified with no verified state otherwise; api's or the act's refusal.
func (self *Sidecar) signOut(ctx context.Context, identity *SidecarIdentity) (removed bool, err error) {
	if self.lifecycleState() == SidecarStateRevoked || authorityRemoved(self.authority(), identity.SidecarId) {
		// nothing is left to say, and no token to say it with: a sign-out an earlier try kept is the one that landed, or
		// says what another device said first
		return true, nil
	}
	// a sign-out an earlier try kept goes again with its same bytes, never signed anew
	pendings, err := self.pendingSignOuts(identity.SidecarId)
	if err != nil {
		return false, err
	}
	for _, pending := range pendings {
		if _, err := self.postPendingStatement(ctx, pending); err != nil {
			if errors.Is(err, ErrSidecarActRefused) {
				// refused or past its not_after: dropped, and the log decides below
				continue
			}
			return false, fmt.Errorf("%w: %w", ErrSidecarLogoutPending, err)
		}
		return true, nil
	}
	authority := self.authority()
	if authority == nil || authority.Pin() == nil {
		if sidecarNetworkAbsent != nil && sidecarNetworkAbsent(ctx, self) {
			// nobody started the network, as its store says: no log admitted this device, so there is nothing to revoke
			return false, nil
		}
		if sidecarWaitsToBeLetIn != nil && sidecarWaitsToBeLetIn(ctx, self) {
			// it holds no key to verify the log with, and the log, read to its end just now, names it nowhere
			return false, nil
		}
		return false, ErrSidecarLogoutUnverified
	}
	if refresher, ok := authority.(SidecarAuthorityRefresher); ok {
		// a sign-out the generation's own repost landed shows here as revoked, and is not signed again
		if err := refresher.Refresh(ctx); err != nil {
			self.log.Infof("[identity]the config did not refresh before a sign-out: %s", err)
		}
	}
	admission := authority.Admission(identity.SidecarId)
	if admission == nil || admission.Row.GetRevokedAt() != 0 {
		// never admitted, or revoked already: the log holds nothing to revoke
		return admission != nil, nil
	}
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return false, err
	}
	err = act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		SidecarId: identity.SidecarId.Bytes(),
		Reason:    bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	if err != nil {
		return false, err
	}
	testHookBarrier("identity.logout.sign_out.before", identity.SidecarId.String())
	_, err = act.Run(ctx, nil)
	testHookBarrier("identity.logout.sign_out.after", identity.SidecarId.String())
	if errors.Is(err, ErrSidecarActPending) {
		return false, fmt.Errorf("%w: %w", ErrSidecarLogoutPending, err)
	}
	return err == nil, err
}

// The pending statements that are this sidecar's own sign-out.
func (self *Sidecar) pendingSignOuts(sidecarId Id) ([]*sidecarPendingStatement, error) {
	pendings, err := self.pendingStatements()
	if err != nil {
		return nil, err
	}
	signOuts := []*sidecarPendingStatement{}
	for _, pending := range pendings {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(pending.signed, signed); err != nil {
			return nil, fmt.Errorf("%w: a pending statement", ErrSidecarStoreFailed)
		}
		if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
			continue
		}
		revoke := &bridge.SidecarRevoke{}
		if err := proto.Unmarshal(signed.GetBody(), revoke); err != nil {
			return nil, fmt.Errorf("%w: a pending statement", ErrSidecarStoreFailed)
		}
		if revokedId, err := IdFromBytes(revoke.GetSidecarId()); err == nil && revokedId == sidecarId {
			signOuts = append(signOuts, pending)
		}
	}
	return signOuts, nil
}

// Verifies a claim that this sidecar is revoked, a REVOCATION core hint or a bind refused with sidecar_revoked,
// against the config and never the claim (§5.6, §18.5, D-CORE-8, D-SDK-14): it fetches the config where the authority
// can, and answers true, moving to Revoked(signed), only when the verified state holds this sidecar revoked by a
// SidecarRevoke. Otherwise the claim does not verify: the current generation ends Unenrolled(refused) and raises the
// refused alarm, keeping identity, keys and admission. ErrSidecarNoIdentity before enrollment.
func (self *Sidecar) VerifyRevocationClaim(ctx context.Context) (bool, error) {
	revoked, _, err := self.judgeRevocationClaim(ctx)
	return revoked, err
}

// VerifyRevocationClaim, which also says whether the claim did not verify; false where it is of the entry by which the
// network's store left this device.
func (self *Sidecar) judgeRevocationClaim(ctx context.Context) (revoked bool, unverified bool, err error) {
	identity := self.currentIdentity()
	if identity == nil {
		return false, false, ErrSidecarNoIdentity
	}
	switch self.lifecycleState() {
	case SidecarStateRevoked:
		return true, false, nil
	case SidecarStateLocked:
		// a lock is no client's to end: the claim waits for the unlock and the claim's next arrival
		return false, false, ErrSidecarStoreLocked
	}
	generation := self.lifecycleGeneration()
	authority := self.authority()
	if refresher, ok := authority.(SidecarAuthorityRefresher); ok {
		if err := refresher.Refresh(ctx); err != nil {
			// the claim is judged on what the verified state holds
			self.log.Infof("[identity]the config did not refresh for a revocation claim: %s", err)
		}
	} else if follower, ok := authority.(interface{ CatchUp(context.Context) error }); ok {
		if err := follower.CatchUp(ctx); err != nil {
			self.log.Infof("[identity]the config was not caught up for a revocation claim: %s", err)
		}
	}
	if authorityRemoved(authority, identity.SidecarId) {
		self.enterRevoked(generation, identity.SidecarId)
		return true, false, nil
	}
	if authority != nil {
		if admission := authority.Admission(identity.SidecarId); admission != nil && configLeftMemberDevice(admission.Row) {
			// the claim is of the entry by which the network's store left this device: the storage join acts on it
			return false, false, nil
		}
	}
	self.revocationUnverified(identity.SidecarId, generation)
	return false, true, nil
}

// Our servers' answer to a sign-in of this device, that it was revoked, where its own log doesn't bear that out, as once
// another device went on with a lost one's storage. It is their word alone: it ends nothing and deletes nothing, and only
// has the sign-out ask the person about the storage here (refusedAsRevoked).
type sidecarRevokedAnswer struct {
	sidecarId  Id
	generation int64
}

// Checks the claim of a bind of sidecarId's that our servers refused with sidecar_revoked, as VerifyRevocationClaim does, and
// keeps their word where it doesn't verify.
func (self *Sidecar) checkRevokedAnswer(ctx context.Context, sidecarId Id) (bool, error) {
	revoked, unverified, err := self.judgeRevocationClaim(ctx)
	if err == nil && unverified {
		self.noteRevokedAnswer(sidecarId)
	}
	return revoked, err
}

// Keeps our servers' word that sidecarId was revoked, for the generation that asked them.
func (self *Sidecar) noteRevokedAnswer(sidecarId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.revokedAnswer = sidecarRevokedAnswer{sidecarId: sidecarId, generation: self.lifecycle.generation}
}

// Whether this device is out of its network by our servers' word that it was revoked (owner decision 1683): it is refused,
// and its last sign-in was answered so. Any other refusal, an error or no answer at all is not that, and a sign-in that
// succeeds since ends it.
func (self *Sidecar) refusedAsRevoked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lifecycle.state == SidecarStateUnenrolled && self.lifecycle.reason == SidecarReasonRefused && self.identity != nil &&
		self.revokedAnswer == sidecarRevokedAnswer{sidecarId: self.identity.SidecarId, generation: self.lifecycle.generation}
}

// A revocation claim about sidecarId that did not verify: its generation ends Unenrolled(refused) with the refused alarm.
// Nothing once a logout took the identity away while the claim was checked.
func (self *Sidecar) revocationUnverified(sidecarId Id, generation int64) {
	self.tokenRefusedOf(&sidecarId, generation, SidecarReasonRefused)
	if !self.generationRefusedOf(sidecarId, generation) {
		return
	}
	self.log.Warningf("[identity]a revocation claim did not verify against the config: generation %d ends refused", generation)
	self.emitEvent(SidecarEvent{Kind: SidecarEventRefused, Generation: generation})
}

// Whether a local store holds the network's log (owner decision 816), so that api holds none of it. Nil in a build with no
// store.
var sidecarLogHeldLocally func(sidecar *Sidecar) bool

// What follows api's confirmed refusal of generation's credential byJwt: whether this device was removed. Its follower
// may have lost the race with the entry that removes it, and it holds no other credential to read the log by, so the
// device asks for the log once more with the refused one, whose refusal carries that entry and nothing else. A removal
// that verifies is Revoked(signed); a claim that does not is Unenrolled(refused) with the alarm. A refusal with no claim
// leaves the state as the refusal made it, and the device asks again, each wait twice the last up to 16 times the first:
// a member's removal ends their clients at api before the signature that removes them is in the log (§7.10). Off the
// caller's goroutine, until a question settled it or the check's time is up. api holds no entry of a log a device's own
// store holds, so it is not asked for one, and the refusal says all it can. The answer is closed once the check has
// ended, nil where api was not asked.
func (self *Sidecar) checkRemoval(generation int64, byJwt string) <-chan struct{} {
	identity := self.currentIdentity()
	if identity == nil || byJwt == "" {
		return nil
	}
	if sidecarLogHeldLocally != nil && sidecarLogHeldLocally(self) {
		if authorityRemoved(self.authority(), identity.SidecarId) {
			self.enterRevoked(generation, identity.SidecarId)
		}
		return nil
	}
	settings := self.settings.TokenRefreshSettings
	api := self.sidecarApi.withByJwt(byJwt)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		ctx, cancel := context.WithTimeout(self.ctx, settings.RemovalCheckTimeout)
		defer cancel()
		wait := settings.RemovalCheckRetryInterval
		for {
			if current := self.currentIdentity(); current == nil || current.SidecarId != identity.SidecarId {
				// signed out meanwhile: there is no device left to be removed
				return
			}
			settled, unnamed := self.askRemoval(ctx, generation, identity.SidecarId, api)
			if settled || self.lifecycleGeneration() != generation {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-self.clock.After(wait):
			}
			if unnamed {
				wait = min(2*wait, 16*settings.RemovalCheckRetryInterval)
			}
		}
	}()
	return ended
}

// One question of checkRemoval's, settled once another can say nothing more: not while api did not answer or no verified
// state stands to judge its answer by, nor after a refusal that named no removal (unnamed), which may be signed yet.
func (self *Sidecar) askRemoval(ctx context.Context, generation int64, sidecarId Id, api *SidecarApi) (settled bool, unnamed bool) {
	authority := self.authority()
	if authority == nil {
		return false, false
	}
	if authorityRemoved(authority, sidecarId) {
		self.enterRevoked(generation, sidecarId)
		return true, false
	}
	remover, ok := authority.(SidecarRemovalAuthority)
	if !ok {
		return true, false
	}
	_, err := api.GetConfigProjection(ctx, authority.Pin().GetVersion())
	var removed *ConfigRemovedError
	if !errors.As(err, &removed) {
		var refusal *SidecarApiError
		if errors.As(err, &refusal) && refusal.Status == http.StatusUnauthorized {
			return false, true
		}
		return err == nil || refusal != nil && refusal.Status < http.StatusInternalServerError &&
			refusal.Status != http.StatusTooManyRequests, false
	}
	takeErr := remover.TakeRemoval(ctx, sidecarId, removed.Entry)
	switch {
	case authorityRemoved(authority, sidecarId):
		// held, whatever its store answered: the log's next save keeps it
		self.enterRevoked(generation, sidecarId)
	case errors.Is(takeErr, ErrConfigRemovalNoState) || ctx.Err() != nil:
		return false, false
	default:
		if current := self.currentIdentity(); current == nil || current.SidecarId != sidecarId {
			// a logout took the log away under the check
			return true, false
		}
		self.log.Infof("[identity]the removal a refusal carried did not verify: %v", takeErr)
		self.revocationUnverified(sidecarId, generation)
	}
	return true, false
}

// Revoked(signed), from a SidecarRevoke of sidecarId the verified state holds. The run loop then ends the generation; the
// keychain and the identity stay this sidecar's own (owner decision 64). Nothing once a logout took the identity away: a
// device's own sign-out is a SidecarRevoke too, which a check begun before the wipe can read after it.
func (self *Sidecar) enterRevoked(generation int64, sidecarId Id) {
	moved := self.applyTransition(sidecarTransition{
		to: SidecarStateRevoked, reason: SidecarReasonSigned, generation: generation, verifiedRevocation: true, sidecarId: &sidecarId,
	})
	if !moved && self.lifecycleState() != SidecarStateRevoked {
		return
	}
	self.log.Warningf("[identity]revoked: a SidecarRevoke of this sidecar verified against the config")
	self.wake()
}

// Whether err is a bind api refused because the identity is revoked: a claim to verify, never a verdict.
func isSidecarRevokedRefusal(err error) bool {
	apiErr := &SidecarApiError{}
	return errors.As(err, &apiErr) && apiErr.Code == sidecarApiCodeSidecarRevoked
}

// A core hint's revocation claims, one verification at a time: a hint arrives on the push client's goroutine, which
// must not block, so the check runs on its own, and hints meanwhile join it.
type sidecarRevocationClaims struct {
	running atomic.Bool
}

// A core push (§6.8's core topic) of generation's client: hint is PushHint.hint, CoreHint's bytes
// (plan-CORE-core-hint-body #1), which carry no authority (§5.6). A REVOCATION naming this sidecar is a claim, verified
// against the config off this goroutine (VerifyRevocationClaim). Every other kind, an unknown one and a body that does
// not decode are a bare resync, which changes nothing here: no floor is applied from a hint (PROTO-M1-04, QD-032) and
// no gate reads one (OPS-M1-03).
func (self *Sidecar) receiveCoreHint(generation int64, hint []byte) {
	if generation < self.lifecycleGeneration() {
		return
	}
	self.stats.coreHintCount.Add(1)
	coreHint := &protocol.CoreHint{}
	if err := proto.Unmarshal(hint, coreHint); err != nil || coreHint.GetKind() != protocol.CoreHintKind_CORE_HINT_KIND_REVOCATION {
		if self.log.V(1).Enabled() {
			self.log.Infof("[sidecar]core hint of %d bytes, a bare resync", len(hint))
		}
		return
	}
	identity := self.currentIdentity()
	if identity == nil {
		return
	}
	if hintedId, err := IdFromBytes(coreHint.GetSidecarId()); err != nil || hintedId != identity.SidecarId {
		// a revocation hint names this client's own sidecar or nothing (plan-CORE-core-hint-body #1)
		return
	}
	if !self.revocationClaims.running.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer self.revocationClaims.running.Store(false)
		if _, err := self.VerifyRevocationClaim(self.ctx); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[identity]a revocation hint was not checked: %s", err)
		}
	}()
}
