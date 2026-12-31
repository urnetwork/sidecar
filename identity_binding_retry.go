//go:build !ios_extension

// An existing identity advances one generation at a time. Keep its exact next binding in its sealed
// keychain until the server and the local network record both acknowledge the change (§5.6, §7.7).

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// An outstanding operation owns its client until replay determines the outcome.
var ErrSidecarBindingPending = errors.New("the sidecar binding is pending")

const sidecarPendingBindingName = "pending_binding"

// The host action that produced a sealed candidate. A restart may finish any of them.
type sidecarBindingOperation string

const (
	bindingRecovery sidecarBindingOperation = ""
	bindingAuthKey  sidecarBindingOperation = "auth_key"
	bindingChild    sidecarBindingOperation = "child"
	bindingPair     sidecarBindingOperation = "pair"
	bindingPage     sidecarBindingOperation = "page"
	bindingBurner   sidecarBindingOperation = "burner"
	bindingFirst    sidecarBindingOperation = "first"
)

// The operation and, for a child, the device client that requested the mint.
type sidecarBindingSource struct {
	operation      sidecarBindingOperation
	parentClientId Id
}

// An immutable candidate for the next generation, stored only inside the existing network's keychain.
type sidecarPendingBinding struct {
	Operation      sidecarBindingOperation `json:",omitempty"`
	Signed         []byte
	ClientKeySeed  []byte
	ByJwt          string
	PreviousByJwt  string
	Child          bool
	ParentClientId Id `json:",omitzero"`
	Replace        bool
	MachineIdHash  string
	Anchor         []byte
	// api refused ByJwt itself: the client was removed, or its token expired while the candidate waited. Only a
	// bearer that api takes again binds it, so the next enrollment may go past it, whichever action that is.
	ClientRefused bool `json:",omitempty"`
	// api named the committed binding as this device's newest when it was last asked, while it refused ByJwt: the device
	// goes on as before the candidate, also at a start that reaches no api.
	CommittedStands bool `json:",omitempty"`
	// the token of the refused candidate whose place this one took. It is kept in the write that took the place, so a kill
	// right after that write loses no client's removal (finishBinding)
	PassedByJwt string `json:",omitempty"`
}

// Writes the candidate over the one secrets holds.
func (self *sidecarPendingBinding) keep(secrets SidecarSecrets) error {
	encoded, err := json.Marshal(self)
	if err != nil {
		return err
	}
	defer clear(encoded)
	return secrets.Put(sidecarPendingBindingName, encoded)
}

// The candidate secrets holds, nil for none. The caller clears its seed.
func loadSidecarPendingBinding(secrets SidecarSecrets) (*sidecarPendingBinding, error) {
	encoded, err := secrets.Get(sidecarPendingBindingName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	pending := &sidecarPendingBinding{}
	if err := json.Unmarshal(encoded, pending); err != nil {
		return nil, ErrSidecarStoreFailed
	}
	return pending, nil
}

// Journals a re-enrollment or re-pair after the mint's marks have been checked and before the first POST, and answers the
// generation it bound: the one signed names, or the one after a candidate that this one takes the place of.
func (self *Sidecar) changeBinding(ctx context.Context, previous *sidecarIdentityRecord, keys *sidecarIdentityKeys, signed []byte,
	byJwt string, previousByJwt string, source sidecarBindingSource, replace bool, anchor *SidecarAnchor) (int64, error) {
	networkId := previous.identity.NetworkId
	secrets := self.instance.secrets(networkId, sidecarCoreSecretsNamespace)
	abandonBeforeWrite := func(cause error) (int64, error) {
		if _, clientId, ok := sidecarJwtClient(byJwt); ok {
			removeCtx, cancel := self.abandonContext(ctx)
			defer cancel()
			if err := self.sidecarApi.withByJwt(byJwt).RemoveClient(removeCtx, clientId); err != nil {
				self.log.Infof("[identity]the unused client was not removed: %s", err)
			}
		}
		return 0, cause
	}
	// resumeBinding left one here only where api refuses its client's token
	refused, err := loadSidecarPendingBinding(secrets)
	if err != nil {
		return abandonBeforeWrite(err)
	}
	if refused != nil {
		defer clear(refused.ClientKeySeed)
	}
	signed, generation, err := self.bindingAfterRefused(ctx, refused, keys, signed, byJwt)
	if err != nil {
		return abandonBeforeWrite(err)
	}
	pending := &sidecarPendingBinding{
		Signed: signed, ClientKeySeed: keys.clientKeySeed, ByJwt: byJwt, PreviousByJwt: previousByJwt,
		Operation: source.operation, Child: source.operation == bindingChild || source.operation == bindingPair,
		ParentClientId: source.parentClientId,
		Replace:        replace, MachineIdHash: stateMachineIdHash(self.instance.currentDocument().InstanceId, self.instance.machineId),
	}
	if anchor != nil {
		var err error
		if pending.Anchor, err = anchor.encode(); err != nil {
			return abandonBeforeWrite(err)
		}
		existing, err := secrets.Get(sidecarAnchorRecordName)
		if err == nil && !bytes.Equal(existing, pending.Anchor) {
			return abandonBeforeWrite(ErrSidecarAnchorMismatch)
		}
		if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return abandonBeforeWrite(err)
		}
	}
	if refused != nil {
		pending.PassedByJwt = refused.ByJwt
	}
	encoded, err := json.Marshal(pending)
	if err != nil {
		return abandonBeforeWrite(err)
	}
	defer clear(encoded)
	if err := secrets.Put(sidecarPendingBindingName, encoded); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
	}
	if err := self.finishBinding(ctx, networkId, secrets, pending, previous, false); err != nil {
		return 0, err
	}
	return generation, nil
}

// signed and its generation, for a candidate that takes the place of refused, nil for none. api takes only its newest
// generation plus one, and it may have bound refused, or one that refused took the place of, before that answer was
// lost. So the newest it holds is asked with the new client's token, and the binding is signed again as the generation
// after it. One that is neither came from elsewhere, as a copy of this device: api refuses the binding then, as ever.
func (self *Sidecar) bindingAfterRefused(ctx context.Context, refused *sidecarPendingBinding, keys *sidecarIdentityKeys, signed []byte,
	byJwt string) ([]byte, int64, error) {
	binding, err := VerifySidecarIdentityBinding(signed)
	if err != nil {
		return nil, 0, err
	}
	if refused == nil {
		return signed, binding.Generation, nil
	}
	record, err := self.sidecarApi.withByJwt(byJwt).GetIdentity(ctx, binding.SidecarId, 0)
	var refusal *SidecarApiError
	if errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
		// an api that holds no identity holds no generation of it
		return signed, binding.Generation, nil
	}
	if err != nil {
		return nil, 0, err
	}
	newest, err := VerifySidecarIdentityBinding(record.Binding)
	if err != nil {
		return nil, 0, err
	}
	passed, err := VerifySidecarIdentityBinding(refused.Signed)
	if err != nil {
		return nil, 0, err
	}
	if newest.SidecarId != binding.SidecarId || !bytes.Equal(newest.IdentityPublicKey, binding.IdentityPublicKey) ||
		newest.Generation < binding.Generation || passed.Generation < newest.Generation ||
		(newest.Generation == passed.Generation && !bytes.Equal(record.Binding, refused.Signed)) {
		return signed, binding.Generation, nil
	}
	binding.Generation = newest.Generation + 1
	signed, err = NewSidecarIdentityBinding(binding, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		return nil, 0, err
	}
	return signed, binding.Generation, nil
}

// Removes the client of a candidate that no bind finished, by its own token, before a logout's wipe takes that token. No
// sign-out ends a client that api bound to nothing, and after a confirmed rejection none is signed. Whatever comes of
// it, the logout goes on. A candidate journaled on another machine is that machine's to finish. Called with enrollLock
// held.
func (self *Sidecar) removePendingBindingClient(ctx context.Context, secrets SidecarSecrets) {
	pending, err := loadSidecarPendingBinding(secrets)
	if err != nil {
		self.log.Infof("[identity]the pending binding did not read before the wipe: %s", err)
		return
	}
	if pending == nil {
		return
	}
	defer clear(pending.ClientKeySeed)
	if pending.MachineIdHash != stateMachineIdHash(self.instance.currentDocument().InstanceId, self.instance.machineId) {
		return
	}
	removeCtx, cancel := ctx, func() {}
	if deadline, ok := ctx.Deadline(); ok {
		// half of what the caller has left at most: the device is signed out by now, and a logout whose time ends before
		// the wipe leaves its keys behind with no identity to log out again; a context's deadline is the machine's own time
		removeCtx, cancel = context.WithTimeout(ctx, deadline.Sub(RealClock{}.Now())/2)
	}
	defer cancel()
	if err := self.removeReplacedClient(removeCtx, pending.ByJwt); err != nil {
		self.log.Infof("[identity]the removal of a pending binding's client did not reach api before the wipe: %s", err)
		return
	}
	// where the wipe fails, no later start binds a client that is gone
	if err := secrets.Delete(sidecarPendingBindingName); err != nil {
		self.log.Infof("[identity]the pending binding of a removed client was not deleted: %s", err)
	}
}

// Continues the exact candidate a previous process may have posted, or an earlier action of this one. An enrollment,
// unlike the lifecycle's recovery, goes past one whose client's token api refuses, with nothing bound and no error: no
// bind of it can land, so waiting for it would keep the person from ever enrolling again. A pairing goes on from another
// action's candidate the same way once it is bound; one with the candidate's own client is told of the refusal, and the
// candidate waits for its next try or for another client. Called with enrollLock held.
func (self *Sidecar) resumeBinding(ctx context.Context, networkId *Id, replace bool, source sidecarBindingSource, clientId *Id) (*SidecarIdentityBinding, error) {
	if networkId == nil {
		return nil, nil
	}
	secrets := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace)
	pending, err := loadSidecarPendingBinding(secrets)
	if pending == nil || err != nil {
		return nil, err
	}
	defer clear(pending.ClientKeySeed)
	testHookSecret("ClientKey", pending.ClientKeySeed)
	restored := self.instance.networkRestored(networkId)
	fromOtherMachine := pending.MachineIdHash != stateMachineIdHash(self.instance.currentDocument().InstanceId, self.instance.machineId)
	hold := restored && (!pending.Replace || fromOtherMachine)
	if hold && !replace || fromOtherMachine && !restored {
		return nil, ErrSidecarRestored
	}
	sameParent := source.operation != bindingChild || pending.ParentClientId == source.parentClientId
	// another action, device or client than the caller's left the candidate. It is finished here all the same: the run
	// loop finishes none while the old client runs, and an app that pairs mints a child for each try
	another := source.operation != bindingRecovery && !hold && (!sameParent || !pending.matches(source.operation, clientId))
	if another && pending.ClientRefused {
		return nil, nil
	}
	previous, err := loadSidecarIdentity(secrets)
	if err != nil {
		return nil, err
	}
	defer previous.keys.erase()
	err = self.finishBinding(ctx, *networkId, secrets, pending, previous, hold)
	if errors.Is(err, ErrSidecarOtherMember) {
		// the candidate is gone, and the identity goes on as it was
		return nil, nil
	}
	if err != nil {
		if source.operation != bindingRecovery && sidecarBearerRefused(err) && !pending.isClient(clientId) {
			self.log.Infof("[identity]api refuses the pending binding's client, so this enrollment goes past it: %s", err)
			return nil, nil
		}
		// a pairing with that client's own token has nothing to go past it with: api binds a client once, and the removal
		// of the one passed would end the one paired
		return nil, err
	}
	if another && source.operation != bindingPair {
		// An enrollment can recover another's bind, but must retry its own mint.
		return nil, ErrSidecarBindingPending
	}
	if another || hold {
		// A pairing holds its own child already, which binds after the one recovered. Explicit replacement can confirm the
		// original machine's last bind, but only a newly minted client can run here.
		return nil, nil
	}
	return VerifySidecarIdentityBinding(pending.Signed)
}

// The run loop's try at the binding an earlier enrollment left unfinished. The loop waits for it, and with the loop a lock,
// a logout and an enrollment, and no transport of api's bounds an answer that never comes, so it has a time of its own.
// Called with enrollLock held.
func (self *Sidecar) recoverBinding(networkId *Id) (*SidecarIdentityBinding, error) {
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.pendingBindingTimeout())
	defer cancel()
	return self.resumeBinding(ctx, networkId, false, sidecarBindingSource{operation: bindingRecovery}, nil)
}

// Has the run loop try the pending binding again after the retry interval: the device runs no client meanwhile, so
// nothing else tells the loop that api, or the network, is back.
func (self *Sidecar) retryPendingBinding() {
	self.pendingBindingRetry.start(self, self.settings.pendingBindingRetryInterval(), func(context.Context) (bool, error) {
		self.wake()
		return false, nil
	})
}

// The time a start's try at a pending binding has.
func (self *SidecarSettings) pendingBindingTimeout() time.Duration {
	if self.PendingBindingTimeout <= 0 {
		return DefaultSidecarSettings().PendingBindingTimeout
	}
	return self.PendingBindingTimeout
}

// The retry interval of a pending binding.
func (self *SidecarSettings) pendingBindingRetryInterval() time.Duration {
	if self.PendingBindingRetryInterval <= 0 {
		return DefaultSidecarSettings().PendingBindingRetryInterval
	}
	return self.PendingBindingRetryInterval
}

// Whether the keychain holds a binding that an enrollment left unfinished, one that does not decode too. False where it
// does not read: the run loop reads the identity in it next, which says why.
func pendingBindingKept(secrets SidecarSecrets) bool {
	encoded, err := secrets.Get(sidecarPendingBindingName)
	clear(encoded)
	return err == nil
}

// Wakes the run loop once enrollLock is free, whose holder kept a pass from judging the pending binding. The loop never
// waits for it itself: a logout or an enrollment holds it across its requests, and may wait for the loop's next pass. One
// wait serves each pass that meets a holder until its wake, which comes after its own moment with the lock too.
func (self *Sidecar) wakeOnceEnrollmentIsFree() {
	if !self.enrollmentAwaited.CompareAndSwap(false, true) {
		return
	}
	go func() {
		if recordLockContext(self.ctx, &self.enrollLock) == nil {
			self.enrollLock.Unlock()
		}
		self.enrollmentAwaited.Store(false)
		self.wake()
	}()
}

// Whether the device goes on as before a binding that the run loop's try did not finish, err saying why: where api refused
// the binding for good, so that nothing is pending any more, and where it refuses the candidate's client and still names
// the committed binding as the newest. What it said of that last stands until it says otherwise, so a device that ran
// beside such a candidate runs too where it starts with no network. Called with enrollLock held.
func (self *Sidecar) goesOnBeforeBinding(ctx context.Context, secrets SidecarSecrets, err error) bool {
	pending, loadErr := loadSidecarPendingBinding(secrets)
	if loadErr != nil || errors.Is(err, ErrSidecarRestored) {
		// a candidate of another machine's says nothing of this one
		return false
	}
	if pending == nil {
		return true
	}
	defer clear(pending.ClientKeySeed)
	if sidecarBearerRefused(err) {
		if stands, answered := self.committedBindingStands(ctx, secrets); answered && stands != pending.CommittedStands {
			pending.CommittedStands = stands
			if err := pending.keep(secrets); err != nil {
				self.log.Infof("[identity]what api said beside a refused candidate was not kept: %s", err)
			}
		}
	}
	return pending.CommittedStands
}

// Whether api's newest binding of this device is still the one secrets holds, asked with that one's own token. A candidate
// whose client api refuses was never bound then, so the device goes on as before it, and the next enrollment goes past the
// candidate. False where api bound it or refuses this token too; not answered where it does not say.
func (self *Sidecar) committedBindingStands(ctx context.Context, secrets SidecarSecrets) (stands bool, answered bool) {
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		return false, false
	}
	defer record.keys.erase()
	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		return false, false
	}
	// the run loop waits for this, and no transport of api's bounds an answer that never comes
	askCtx, cancel := context.WithTimeout(ctx, self.settings.replacedRemoveTimeout())
	defer cancel()
	held, err := self.sidecarApi.withByJwt(byJwt).GetIdentity(askCtx, record.identity.SidecarId, 0)
	if err != nil {
		return false, sidecarBearerRefused(err)
	}
	return bytes.Equal(held.Binding, record.binding), true
}

// Whether the candidate's client is the caller's own, nil for a caller that has none yet.
func (self *sidecarPendingBinding) isClient(clientId *Id) bool {
	_, candidateId, ok := sidecarJwtClient(self.ByJwt)
	return ok && clientId != nil && candidateId == *clientId
}

// Checks whether this caller can resume the journaled operation, using the client id to distinguish legacy pairs.
func (self *sidecarPendingBinding) matches(operation sidecarBindingOperation, expected *Id) bool {
	if self.Operation == bindingRecovery {
		// Earlier journals were either an auth-key top-level mint or a child mint/pair.
		// A pair supplies its exact client. Recovery can disambiguate any other old child.
		if !self.Child {
			return operation == bindingAuthKey
		}
		if operation != bindingPair || expected == nil {
			return false
		}
	} else if self.Operation != operation {
		return false
	}
	return expected == nil || self.isClient(expected)
}

// Replays the exact signed bytes and publishes the new token, keys and network record before removing the old client.
// A transport interruption or a local write failure keeps the candidate for the next retry.
func (self *Sidecar) finishBinding(ctx context.Context, networkId Id, secrets SidecarSecrets, pending *sidecarPendingBinding, previous *sidecarIdentityRecord, hold bool) error {
	binding, err := VerifySidecarIdentityBinding(pending.Signed)
	if err != nil || binding.NetworkId != networkId || binding.SidecarId != previous.identity.SidecarId ||
		len(pending.ClientKeySeed) != ed25519.SeedSize || binding.Generation < previous.identity.Generation ||
		(binding.Generation == previous.identity.Generation && binding.ClientId != previous.identity.ClientId) {
		return ErrSidecarStoreFailed
	}
	childNetworkId, childClientId, ok := sidecarJwtClient(pending.ByJwt)
	if !ok || childNetworkId != networkId || childClientId != binding.ClientId {
		return ErrSidecarStoreFailed
	}
	keys := &sidecarIdentityKeys{identitySeed: previous.keys.identitySeed, clientKeySeed: pending.ClientKeySeed}
	if !bytes.Equal(binding.IdentityPublicKey, keys.identityPublicKey()) || !bytes.Equal(binding.ClientPublicKey, keys.clientPublicKey()) {
		return ErrSidecarStoreFailed
	}
	if _, passedClientId, ok := sidecarJwtClient(pending.PassedByJwt); ok && passedClientId != binding.ClientId {
		// the client of the candidate this one passed may live yet, where one host of api's refused the token alone, so the
		// next generation's start asks for its removal as for a replaced client's. No bind of it follows any more
		remove := &sidecarPendingRemove{id: passedClientId.String(), replacedByJwt: pending.PassedByJwt}
		if err := secrets.Put(remove.recordName(), remove.encode()); err != nil {
			self.log.Infof("[identity]the removal of a refused candidate's client was not kept: %s", err)
		}
	}
	api := self.sidecarApi.withByJwt(pending.ByJwt)
	generation := binding.Generation
	if !bytes.Equal(previous.binding, pending.Signed) {
		// a candidate journaled before this was asked may be another member's: it is dropped as api's refusal is
		err = self.checkSameMember(networkId, pending.ByJwt, pending.Operation)
		if err != nil && !errors.Is(err, ErrSidecarOtherMember) {
			return err
		}
		if err == nil {
			testHookBarrier("identity.change.bind.before", binding.SidecarId.String())
			generation, err = api.Bind(ctx, pending.Signed)
			testHookBarrier("identity.change.bind.after", binding.SidecarId.String())
		}
	}
	if err != nil {
		refused := errors.Is(err, ErrSidecarOtherMember)
		var refusal *SidecarApiError
		if errors.As(err, &refusal) {
			switch refusal.Code {
			case SidecarApiCodeBindingInvalid, SidecarApiCodeClientBound, SidecarApiCodeGenerationConflict, SidecarApiCodeSidecarRevoked:
				refused = true
			case SidecarApiCodeOtherMember:
				refused, err = true, fmt.Errorf("%w: %w", ErrSidecarOtherMember, err)
			}
		}
		if refused {
			if err := secrets.Delete(sidecarPendingBindingName); err != nil {
				return fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
			}
			if isSidecarRevokedRefusal(err) {
				if revoked, verifyErr := self.checkRevokedAnswer(ctx, binding.SidecarId); verifyErr == nil && revoked {
					err = ErrSidecarRevoked
				}
			}
			removeCtx, cancel := self.abandonContext(ctx)
			defer cancel()
			api.RemoveClient(removeCtx, binding.ClientId)
			return err
		}
		if sidecarBearerRefused(err) && !pending.ClientRefused {
			// marked and kept: one host of api's may refuse the token of a client that lives, and then a retry binds it
			pending.ClientRefused = true
			if err := pending.keep(secrets); err != nil {
				self.log.Infof("[identity]the pending binding's refusal was not kept: %s", err)
			}
		}
		return fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
	}
	if generation != binding.Generation {
		return fmt.Errorf("%w: %w", ErrSidecarBindingPending, ErrSidecarApiReply)
	}
	if _, err := persistSidecarIdentity(secrets, keys, pending.Signed); err != nil {
		return fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
	}
	if err := persistSidecarByJwt(secrets, pending.ByJwt); err != nil {
		return fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
	}
	if len(pending.Anchor) > 0 {
		anchor, err := decodeSidecarAnchor(pending.Anchor)
		if err != nil {
			return err
		}
		if err := persistSidecarAnchor(secrets, anchor); err != nil {
			return fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
		}
	}
	if !hold {
		connectId, ok := self.connectInstanceIdOf(networkId)
		if !ok {
			return ErrSidecarStoreFailed
		}
		memberId, _ := sidecarClientMemberId(pending.ByJwt, networkId)
		if err := self.instance.commitEnrollment(SidecarNetworkRecord{
			NetworkId: networkId, ClientId: binding.ClientId, SidecarId: binding.SidecarId, ConnectInstanceId: connectId,
			Child: pending.Child, ParentClientId: pending.ParentClientId, Generation: binding.Generation, MemberId: memberId,
		}, pending.Replace, nil); err != nil {
			return fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
		}
	}
	if _, oldClientId, ok := sidecarJwtClient(pending.PreviousByJwt); ok && oldClientId != binding.ClientId {
		if err := self.removeReplacedClient(ctx, pending.PreviousByJwt); err != nil {
			// api said nothing of it: the removal is kept, and goes again until api answers (identity_remove_api.go)
			self.log.Infof("[identity]the previous client's removal goes again: %s", err)
			remove := &sidecarPendingRemove{id: oldClientId.String(), replacedByJwt: pending.PreviousByJwt}
			if err := secrets.Put(remove.recordName(), remove.encode()); err != nil {
				return fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
			}
			self.retryPendingRemoves()
		}
	}
	if err := secrets.Delete(sidecarPendingBindingName); err != nil {
		return fmt.Errorf("%w: %w", ErrSidecarBindingPending, err)
	}
	self.wake()
	return nil
}
