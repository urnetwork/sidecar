//go:build !ios_extension && !sidecar_http

// The person's paged support view and explicit read mark (AN-46, AN-47). Both use the exact open store and signed
// member captured at entry. A cursor and a daemon call carry an opaque reading scope for that member and store
// opening. A closed, replaced, or unverified scope cannot release a page or move a read mark.
//
// Today's Read still marks what it returns read for the existing callers that use it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The signed member and verified log observation for one call on an open support store. It stands while the config goes on
// with entries that change nothing the log says of this device (supportAdmission). An enrollment's writer
// (QD-1803) has no member: its store scope alone where no verified config judged the device, and that config too where
// one did but has not admitted the device yet.
type supportReadingScope struct {
	store supportStoreScope
	supportAdmission
	client  *ConfigClient
	log     *ConfigLog
	state   *ConfigState
	binding string
}

// What a verified config state says of the device a support store belongs to.
type supportAdmission struct {
	// whether the state admits the device; one it does not name yet writes as its enrollment
	admitted bool
	// the member the device acts for by its own consent, zero for none
	member Id
	// when the admission ends, 0 for never
	notAfterMillis int64
	// whether the admission carries tags, so that the writer is no member's own device
	tagged bool
}

// Reads identity's device in state, at nowMillis. A verified refusal, a device revoked, parked, past its admission's end
// or under another identity key, is ErrSupportUnavailable.
func supportAdmissionOf(state *ConfigState, identity *SidecarIdentity, nowMillis int64) (supportAdmission, error) {
	sidecar := state.Sidecar(identity.SidecarId)
	if sidecar == nil || sidecar.Row == nil {
		return supportAdmission{}, nil
	}
	if sidecar.Row.GetRevokedAt() != 0 || state.Parked(identity.SidecarId) ||
		!bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) {
		return supportAdmission{}, supportUnavailable("the network no longer admits this device")
	}
	notAfter := sidecar.Row.GetNotAfter()
	if notAfter != 0 && notAfter <= nowMillis {
		return supportAdmission{}, supportUnavailable("this device's admission has ended")
	}
	enclave := sidecar.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
	admission := supportAdmission{admitted: true, notAfterMillis: notAfter, tagged: 0 < len(sidecar.TagIds) && !enclave}
	if sidecar.MemberId != (Id{}) && !sidecar.Ephemeral && len(sidecar.TagIds) == 0 && notAfter == 0 && !enclave {
		acl, err := state.Acl()
		if err == nil && acl.ConsentedFor(identity.SidecarId, sidecar.MemberId) {
			admission.member = sidecar.MemberId
		}
	}
	return admission, nil
}

// One issued binding per support client. A fresh store opening, enrollment or installed authority retires it.
type supportReadingEpoch struct {
	store  supportStoreScope
	member Id
	id     string
}

// Captures the verified admission and open store. A human page requires the device to act for its signed member.
// A service writer with another admission can own its device's store under that signed sidecar identity.
//
// A writer (personOnly false) whose device no verified config judges takes its enrollment instead, so support still
// works when nothing else does (DESIGN-COMPUTE §28.10, QD-1803): no installed authority, a log that is not current
// (forked, unconfirmed or rederiving), or a verified log that has not admitted this sidecar yet. That is decided in
// the same look, under the same locks, as the store scope it writes through, and the scope's recheck sees an authority
// installed since. A verified refusal (revoked, parked, expired or another identity key) refuses the writer too, and a
// page needs a verified member always.
func (self *Sidecar) captureSupportScope(ctx context.Context, networkId Id, personOnly bool) (*supportReadingScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reading := &supportReadingScope{}
	unverified := false
	scope, encoded, err := self.supportStoreScopeWith(networkId, nil, func(store supportStoreScope) error {
		authority, _ := self.authorities.authority.(*ConfigAuthority)
		if authority == nil || authority.client == nil {
			unverified = true
			return nil
		}
		client := authority.client
		if !client.followLock.TryLock() {
			return errSupportScopeBusy
		}
		defer client.followLock.Unlock()
		log := client.Log()
		if log == nil {
			unverified = true
			return nil
		}
		if !log.stateLock.TryLock() {
			return errSupportScopeBusy
		}
		defer log.stateLock.Unlock()
		state := log.State()
		if !supportReadingConfigCurrentWithLock(client, log) || state == nil {
			unverified = true
			return nil
		}
		if state.NetworkId() != networkId {
			return ErrSupportUnavailable
		}
		reading.client, reading.log, reading.state = client, log, state
		return nil
	})
	if err != nil {
		return nil, err
	}
	reading.store = scope
	if err := verifySupportScopeIdentity(scope, encoded); err != nil {
		return nil, err
	}
	if unverified {
		return self.supportEnrollmentScope(ctx, reading, personOnly)
	}
	admission, err := supportAdmissionOf(reading.state, scope.identity, self.settings.ClockOrReal().Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	reading.supportAdmission = admission
	if !admission.admitted {
		// verified, and not admitted yet: the enrollment writes, its config held, so an admission since retires it
		return self.supportEnrollmentScope(ctx, reading, personOnly)
	}
	if personOnly && reading.member == (Id{}) {
		return nil, ErrSupportUnavailable
	}
	return self.confirmSupportScope(ctx, reading)
}

// Checks a scope just captured once more, before anything uses it. A caller may start again, using its original binding
// where it has one: a lock another step held stays errSupportScopeBusy, which a caller tries again.
func (self *Sidecar) confirmSupportScope(ctx context.Context, reading *supportReadingScope) (*supportReadingScope, error) {
	err := self.useSupportReadingIfCurrentOrBusy(ctx, reading, nil)
	switch {
	case err == nil:
		return reading, nil
	case errors.Is(err, errSupportScopeBusy):
		return nil, errSupportScopeBusy
	case errors.Is(err, ErrSupportUnavailable):
		return nil, err
	}
	return nil, ErrSupportUnavailable
}

// The enrollment's writer of a capture no verified admission judged (QD-1803): its open store and signed identity
// binding, no member, so its items carry the enrollment's sidecar id; a page refuses it. Its recheck answers
// errSupportScopeBusy where a step took one of the scope's locks or the scope moved, an authority installed since among
// them, so a writer's next attempt looks again.
func (self *Sidecar) supportEnrollmentScope(ctx context.Context, reading *supportReadingScope, personOnly bool) (*supportReadingScope, error) {
	if personOnly {
		return nil, ErrSupportUnavailable
	}
	return self.confirmSupportScope(ctx, reading)
}

// Decodes the identity record a scope captured, outside the scope's locks, and holds it to the scope's enrollment and
// to its signed identity binding. encoded is cleared.
func verifySupportScopeIdentity(scope supportStoreScope, encoded []byte) error {
	record, err := decodeSidecarIdentityRecord(encoded)
	clear(encoded)
	if err != nil {
		return ErrSupportUnavailable
	}
	record.keys.erase()
	if !sameSupportScopeIdentity(record.identity, scope.identity) {
		return ErrSupportUnavailable
	}
	signed, err := VerifySidecarIdentityBinding(record.binding)
	identity := scope.identity
	if err != nil || signed.NetworkId != identity.NetworkId || signed.SidecarId != identity.SidecarId ||
		signed.ClientId != identity.ClientId || signed.Generation != identity.Generation ||
		!bytes.Equal(signed.IdentityPublicKey, identity.IdentityPublicKey) || !bytes.Equal(signed.ClientPublicKey, identity.ClientPublicKey) {
		return ErrSupportUnavailable
	}
	return nil
}

// Checks the installed verified log while its state lock is held.
func supportReadingConfigCurrentWithLock(client *ConfigClient, log *ConfigLog) bool {
	return client.ctx != nil && client.ctx.Err() == nil && client.Log() == log &&
		!client.stoppedAtStart() && client.unconfirmed.Load() == nil && log.fork == nil && log.rederive == nil
}

// Orders publication or a prepared store rename against local enrollment and signed authority changes. The callback
// may only publish a finished result or rename a staged file. It must not open a keychain or acquire any scope lock.
// A lock another step holds is tried again on the support client's clock, ScopeAttemptCount times in all, as a
// capture's is, since a status read or a keychain write holds one a moment at any time; then it refuses ErrSupportBusy.
// A scope that moved since its capture refuses ErrSupportBusy at once, and the callback runs once at most.
func (self *Sidecar) useSupportReadingIfCurrent(ctx context.Context, reading *supportReadingScope, publishWithLocks func() error) error {
	attemptCount, retryInterval, clock := 1, time.Duration(0), self.settings.ClockOrReal()
	if client, err := self.Support(); err == nil {
		attemptCount, retryInterval, clock = max(client.settings.ScopeAttemptCount, 1), client.settings.ScopeRetryInterval, client.clock
	}
	published := false
	publish := publishWithLocks
	if publishWithLocks != nil {
		publish = func() error {
			published = true
			return publishWithLocks()
		}
	}
	for attempt := 1; ; attempt += 1 {
		err := self.useSupportReadingIfCurrentOrBusy(ctx, reading, publish)
		if !errors.Is(err, errSupportScopeBusy) {
			return err
		}
		if published || errors.Is(err, errSupportScopeMoved) {
			return supportMoved("the enrollment, its store or its config client changed meanwhile")
		}
		if attemptCount <= attempt {
			return supportBusy()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-clock.After(retryInterval):
		}
	}
}

// useSupportReadingIfCurrent's check once, a lock another step holds answering errSupportScopeBusy and a scope that
// moved errSupportScopeMoved, for a capture that has not used its scope yet and so may look again either way.
func (self *Sidecar) useSupportReadingIfCurrentOrBusy(ctx context.Context, reading *supportReadingScope, publishWithLocks func() error) error {
	if reading.notAfterMillis != 0 && reading.notAfterMillis <= self.settings.ClockOrReal().Now().UnixMilli() {
		return ErrSupportUnavailable
	}
	_, _, err := self.supportStoreScopeWith(reading.store.identity.NetworkId, &reading.store, func(supportStoreScope) error {
		if reading.client == nil {
			// an enrollment's writer (QD-1803): its store scope alone, just checked, and no config to hold
			if err := ctx.Err(); err != nil {
				return err
			}
			if publishWithLocks != nil {
				return publishWithLocks()
			}
			return nil
		}
		authority, _ := self.authorities.authority.(*ConfigAuthority)
		if authority == nil || authority.client != reading.client {
			return supportMoved("the device follows its config anew")
		}
		if !reading.client.followLock.TryLock() {
			return errSupportScopeBusy
		}
		defer reading.client.followLock.Unlock()
		if !reading.log.stateLock.TryLock() {
			return errSupportScopeBusy
		}
		defer reading.log.stateLock.Unlock()
		state := reading.log.State()
		if !supportReadingConfigCurrentWithLock(reading.client, reading.log) || state == nil {
			return supportMoved("the device's config is not current")
		}
		// every config entry makes a new state, one about another device too: the scope stands while the new one says the
		// same of this device
		if state != reading.state {
			admission, err := supportAdmissionOf(state, reading.store.identity, self.settings.ClockOrReal().Now().UnixMilli())
			if err != nil {
				// it was admitted as the call began: the next call is refused for good
				return supportMoved(supportUnavailableReason(err))
			}
			if admission != reading.supportAdmission {
				return supportMoved("the config says something else of this device since")
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if publishWithLocks != nil {
			return publishWithLocks()
		}
		return nil
	})
	return err
}

// Acquires a new reading scope or accepts the caller's original one. A busy capture looks again; once captured, the
// scope's checks try only a held lock again.
func (self *Sidecar) supportReading(ctx context.Context, networkId Id, expected string) (*SupportClient, *supportReadingScope, error) {
	if self.instance == nil {
		return nil, nil, ErrSupportUnavailable
	}
	// Direct callers pin their starting enrollment too, before a busy admission can wait.
	startingIdentity := self.Identity()
	instanceState, instanceChanged := self.instance.State()
	if startingIdentity == nil || startingIdentity.NetworkId != networkId || instanceState != SidecarInstanceOpen {
		return nil, nil, ErrSupportUnavailable
	}
	client, err := self.Support()
	if err != nil {
		return nil, nil, ErrSupportUnavailable
	}
	attemptCount := max(client.settings.ScopeAttemptCount, 1)
	for attempt := 1; ; attempt += 1 {
		reading, err := self.captureSupportScope(ctx, networkId, true)
		if err == nil {
			if !sameSupportScopeIdentity(startingIdentity, reading.store.identity) || reading.store.instanceChanged != instanceChanged {
				return nil, nil, supportMoved("the enrollment or its store changed meanwhile")
			}
			err = self.useSupportReadingIfCurrent(ctx, reading, func() error {
				client.readingLock.Lock()
				defer client.readingLock.Unlock()
				epoch := &client.readingEpoch
				if epoch.member != reading.member || !epoch.store.matches(reading.store) {
					*epoch = supportReadingEpoch{store: reading.store, member: reading.member, id: NewId().String()}
				}
				reading.binding = epoch.id
				return nil
			})
			if err == nil && expected != "" && expected != reading.binding {
				err = supportRefused(SupportRefusalCursorRefused)
			}
			return client, reading, err
		}
		if !errors.Is(err, errSupportScopeBusy) {
			return nil, nil, err
		}
		if attemptCount <= attempt {
			return nil, nil, supportBusy()
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-client.clock.After(client.settings.ScopeRetryInterval):
		}
	}
}

// Captures the current original person's opening for a selected network. The daemon lets an app keep this opaque
// binding from admission until a page or confirmed mark arrives. It contains neither a credential nor a member id.
func (self *Sidecar) SupportReadingScopeForNetwork(ctx context.Context, networkId Id, sidecarId Id, generation int64, memberId Id) (string, error) {
	_, reading, err := self.supportReading(ctx, networkId, "")
	if err != nil {
		return "", err
	}
	if reading.store.identity.SidecarId != sidecarId || reading.store.identity.Generation != generation {
		return "", supportMoved("the enrollment is not the one the caller read")
	}
	if memberId != (Id{}) && reading.member != memberId {
		return "", ErrSupportUnavailable
	}
	return reading.binding, nil
}

// Pages the original person's view from one snapshot, marking nothing read. A cursor from another person or opening
// is refused. An optional reading binding pins the request to the calling screen's original opening.
func (self *Sidecar) SupportPageForNetwork(ctx context.Context, networkId Id, args *SupportPageArgs) (*SupportPage, error) {
	if args == nil {
		args = &SupportPageArgs{}
	}
	client, reading, err := self.supportReading(ctx, networkId, args.ReadingScope)
	if err != nil {
		return nil, err
	}
	page, useErr := client.pageIn(reading, args)
	if err := self.useSupportReadingIfCurrent(ctx, reading, nil); err != nil {
		return nil, err
	}
	return page, useErr
}

// Marks through seq in the current original person's view. A mark cannot follow a store or person change.
func (self *Sidecar) SupportMarkReadForNetwork(ctx context.Context, networkId Id, entry string, seq uint32) error {
	return self.supportMarkReadForNetwork(ctx, networkId, "", entry, seq, nil)
}

// Marks through seq in the view bound to the calling screen's reading scope. An embedded caller may require the
// final rename to run while its own SDK owner still holds the reading. The guard runs before Core scope locks.
func (self *Sidecar) SupportMarkReadInScopeForNetwork(ctx context.Context, networkId Id, readingScope string, entry string, seq uint32, guard func(func() error) error) error {
	if readingScope == "" {
		return ErrSupportUnavailable
	}
	return self.supportMarkReadForNetwork(ctx, networkId, readingScope, entry, seq, guard)
}

// The read mark advances only through the newest stored reply and never moves backwards.
func (self *Sidecar) supportMarkReadForNetwork(ctx context.Context, networkId Id, expected string, entry string, seq uint32, guard func(func() error) error) error {
	if !supportEntryPattern.MatchString(entry) || seq == 0 {
		return supportRefused(SupportRefusalNotFound)
	}
	client, reading, err := self.supportReading(ctx, networkId, expected)
	if err != nil {
		return err
	}
	return client.markReadIn(ctx, self, reading, entry, seq, guard)
}
