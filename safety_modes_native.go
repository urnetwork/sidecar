//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The approvals setting where this device decides by it: the reader auto_ok asks at each decision, and the daemon's own
// place of the member's config. safety_modes_js.go is the browser's.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

// An app and ur turn automatic approvals on, over the disclosure the person acknowledged.
const safetyApprovalTurnsAutoOn = true

// The person's settings as this Sidecar reads them now: through its native replica where it runs one (an app's), else
// through the daemon's standing follower and its attached EVS component (the daemon's, and approvals.settings'). Either
// owner must still hold the read when it returns, or it reads nothing.
//
// A read is good only under the one config it began with, so an entry of the network's log that lands meanwhile, a new
// repo's or device's, starts it over, safetyApprovalReadCount reads in all, so that no act is put to the person only
// because another device wrote something.
func (self *Sidecar) safetyApprovalSettingsHere(ctx context.Context) (*SafetyApprovalSettings, error) {
	for read := 1; ; read += 1 {
		source := self.safetyApprovalSourceHere()
		before, beforeErr := source.take()
		settings, err := self.safetyApprovalSettingsFrom(ctx, source.take, source.observe, source.check)
		if err == nil || beforeErr != nil || !errors.Is(err, ErrHarnessConfigUnavailable) || safetyApprovalReadCount <= read || ctx.Err() != nil {
			return settings, err
		}
		if after, afterErr := source.take(); afterErr != nil || after == before {
			// nothing moved, or nothing stands to read by
			return nil, err
		}
	}
}

// How often one read of the approvals settings begins, where the network's config moves on underneath it.
const safetyApprovalReadCount = 3

// The person's approvals key and acknowledgment as auto_ok reads them at each taint-driven decision (SafetyModeSource;
// DESIGN-COMPUTE §27.10, §27.11; SAFE-M13-10; Q-SAFE-5 (b), QD-1348; QD-1676's one switch). Each call reads the
// member's vault again, nothing cached, so the person's ask stands from the next decision on, and an approval already
// sent to the person stays theirs: ask at once for every approval not yet decided, auto from the next. The answer is
// the one switch for every kind and whether approvals:auto is acknowledged at the version the newest verified policy
// carries; the network's own say is SafetyPolicySource's. A read that fails, times out, or reads another member's file
// answers an error, which asks, not_acknowledged. A version an enclave or a tagged sidecar wrote is never taken: the
// member's config store passes it over and alarms on it (IC-23). Safe for concurrent use.
type SafetyModes struct {
	read     func(ctx context.Context) (*SafetyApprovalSettings, error)
	settings *SafetySettings
}

// SafetyModes over read, the settings' timeouts bounding each read.
func NewSafetyModes(read func(ctx context.Context) (*SafetyApprovalSettings, error), settings *SafetySettings) (*SafetyModes, error) {
	if read == nil {
		return nil, errors.New("the approvals modes need a reader")
	}
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	return &SafetyModes{read: read, settings: settings}, nil
}

// See SafetyModeSource.
func (self *SafetyModes) Mode(ctx context.Context, memberId Id, kind SidecarActionKind) (bool, bool, error) {
	if !safetyAutoKind(kind) {
		return false, false, fmt.Errorf("kind %d has no automatic approvals", kind)
	}
	readCtx, cancel := context.WithTimeout(ctx, self.settings.ModeReadTimeout)
	defer cancel()
	settings, err := self.read(readCtx)
	if err != nil {
		return false, false, err
	}
	if settings == nil || settings.memberId != memberId || memberId == (Id{}) {
		return false, false, errors.New("the approvals setting read is not this member's")
	}
	switch settings.Preference {
	case safetyApprovalModeAuto:
		return true, settings.Acknowledged, nil
	case safetyApprovalModeAsk:
		return false, settings.Acknowledged, nil
	default:
		return false, false, errors.New("the approvals mode does not read")
	}
}

// The component's modes over its Sidecar's settings.
func (self *SafetyComponent) newModes() SafetyModeSource {
	modes, err := NewSafetyModes(self.sidecar.safetyApprovalSettingsHere, self.settings)
	if err != nil {
		return nil
	}
	return modes
}

// The component's marks over the same settings and the member's vault.
func (self *SafetyComponent) newMarks() SafetyMarkSource {
	marks, err := NewSafetyMarks(self.sidecar.safetyApprovalSettingsHere, self.vault, self.settings)
	if err != nil {
		return nil
	}
	return marks
}

// An app's own replica where this Sidecar runs one, else the daemon's follower and its EVS component. Only the daemon's
// own reads and its member.review.auto_approvals name it.
func (self *Sidecar) safetyApprovalSourceHere() safetyApprovalSource {
	if self.MemberReplica() != nil {
		return self.replicaSafetyApprovalSource()
	}
	return safetyApprovalSource{
		take:    self.daemonSafetyApprovalScope,
		observe: self.observeDaemonApprovalEvs,
		check:   self.checkDaemonSafetyApprovalScope,
	}
}

// Takes the existing daemon follower and file client under the member's verified network authority.
func (self *Sidecar) daemonSafetyApprovalScope() (safetyApprovalScope, error) {
	if self.isClosed() || self.ctx == nil || self.ctx.Err() != nil {
		return safetyApprovalScope{}, ErrSidecarClosed
	}
	identity := self.safetyApprovalIdentity()
	follower := self.ConfigFollower()
	if identity == nil || self.instance == nil || follower == nil || follower.sidecar != self {
		return safetyApprovalScope{}, fmt.Errorf("%w: this device follows no network's config", ErrHarnessConfigUnavailable)
	}
	instanceState, instanceChanged := self.instance.State()
	client, followerChanged := follower.daemonApprovalClient(identity.NetworkId)
	if instanceState != SidecarInstanceOpen || client == nil || client.NetworkId() != identity.NetworkId || client.Fork() != nil {
		return safetyApprovalScope{}, fmt.Errorf("%w: the network's config does not stand verified here", ErrHarnessConfigUnavailable)
	}
	evs := self.installedDaemonApprovalEvs()
	if evs == nil || evs.NetworkId() != identity.NetworkId {
		return safetyApprovalScope{}, fmt.Errorf("%w: the vault's client is not attached", ErrHarnessConfigUnavailable)
	}
	state := client.State()
	self.authorities.stateLock.Lock()
	authority, _ := self.authorities.authority.(*ConfigAuthority)
	changes := self.authorities.changes
	self.authorities.stateLock.Unlock()
	if authority == nil || authority.client != client || state == nil || state.NetworkId() != identity.NetworkId ||
		!bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) {
		return safetyApprovalScope{}, fmt.Errorf("%w: the network's config does not vouch for this device", ErrHarnessConfigUnavailable)
	}
	return safetyApprovalScope{
		follower: follower, lifetime: follower.ctx, identity: identity, client: client, state: state, evs: evs,
		authorityChanges: changes, instanceChanged: instanceChanged, followerChanged: followerChanged,
	}, nil
}

// Returns the client's standing lifetime only while the anchored network remains trusted.
func (self *SidecarConfigFollower) daemonApprovalClient(networkId Id) (*ConfigClient, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, changed := self.state.Get()
	client := self.client
	if state != SidecarConfigFollowerStanding || self.genesisRefused || self.ctx == nil || self.ctx.Err() != nil ||
		self.removeAuthority == nil || self.networkId == nil || *self.networkId != networkId ||
		client == nil || client.ctx == nil || client.ctx.Err() != nil {
		return nil, nil
	}
	return client, changed
}

// Observes the daemon file client's verified config and device generation. Its getters can wait.
func (self *Sidecar) observeDaemonApprovalEvs(scope safetyApprovalScope) error {
	evs := self.installedDaemonApprovalEvs()
	if evs != scope.evs || evs.args.Config == nil || evs.args.Identity == nil {
		return fmt.Errorf("%w: the vault's client was replaced", ErrHarnessConfigUnavailable)
	}
	state, _ := evs.args.Config().(*ConfigState)
	identity := evs.args.Identity()
	if state != scope.state || identity == nil || identity.NetworkId != scope.identity.NetworkId ||
		identity.SidecarId != scope.identity.SidecarId || identity.ClientId != scope.identity.ClientId ||
		identity.Generation != scope.identity.Generation ||
		!bytes.Equal(identity.IdentityPublicKey, scope.identity.IdentityPublicKey) {
		return fmt.Errorf("%w: the vault's client judges by another config or identity", ErrHarnessConfigUnavailable)
	}
	return nil
}

// Rechecks the installed ownership after the file client's observations and the signed policy judgment.
func (self *Sidecar) checkDaemonSafetyApprovalScope(scope safetyApprovalScope) error {
	if err := self.checkSafetyApprovalScope(scope); err != nil {
		return err
	}
	if self.installedDaemonApprovalEvs() != scope.evs || self.ConfigFollower() != scope.follower {
		return fmt.Errorf("%w: the vault's client was replaced", ErrHarnessConfigUnavailable)
	}
	client, changed := scope.follower.daemonApprovalClient(scope.identity.NetworkId)
	if client != scope.client || changed != scope.followerChanged {
		return errHarnessConfigStopped
	}
	return nil
}

// Reads the daemon's attached EVS client from the component registry without invoking a client callback.
// None while a replica opens or closes, which can hold the lock for long.
func (self *Sidecar) installedDaemonApprovalEvs() *EvsClient {
	if !self.memberReplicaLock.TryRLock() {
		return nil
	}
	hasReplica := self.memberReplica != nil
	self.memberReplicaLock.RUnlock()
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok || hasReplica {
		return nil
	}
	for _, component := range leg.componentList() {
		if evs, ok := component.(*EvsComponent); ok {
			return evs.Client()
		}
	}
	return nil
}
