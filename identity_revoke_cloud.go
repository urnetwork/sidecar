package sidecar

import (
	"bytes"
	"context"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network, device and standing log position that identify a cloud revocation across retries.
type CloudRevokeAttempt struct {
	NetworkId Id
	SidecarId Id
	RevokedAt uint64
}

// The optional cloud part of the installed effects. The host installs it for the current enrollment and keeps
// every request bound to that enrollment's authorization and the attempt's network.
type SidecarCloudRevokeEffects interface {
	SidecarRevokeEffects
	// Reads durable confirmation for the attempt without contacting the provider or using a credential. Confirms only
	// when current inventory proves the provider verified the necessary removals on every relevant stack.
	// Returns a zero value or an error when discovery or removal is incomplete.
	ConfirmedCloudRevocation(ctx context.Context, attempt CloudRevokeAttempt) (CloudRevokeAttempt, error)
	// Removes the device's cloud identities and the stack's identities no standing device holds, after the local
	// revocation lands and under the host's existing cloud authorization. Repeating the same attempt must be
	// safe after partial removal or a lost reply. A nil error by itself does not confirm removal.
	RevokeCloudAccess(ctx context.Context, attempt CloudRevokeAttempt) error
}

// The network pointer lasts one selection of this enrollment. Reloading its immutable identity can make a copy
// without changing the committed binding. A logout and new enrollment select a fresh pointer.
type deviceCloudEnrollment struct {
	network  *Id
	identity *SidecarIdentity
	record   SidecarNetworkRecord
}

func (self deviceCloudEnrollment) matchesBinding(identity *SidecarIdentity) bool {
	own := self.identity
	return own != nil && identity != nil && own.NetworkId == identity.NetworkId && own.SidecarId == identity.SidecarId &&
		own.ClientId == identity.ClientId && own.Generation == identity.Generation &&
		bytes.Equal(own.IdentityPublicKey, identity.IdentityPublicKey) && bytes.Equal(own.ClientPublicKey, identity.ClientPublicKey)
}

func (self deviceCloudEnrollment) matches(other deviceCloudEnrollment) bool {
	return self.network == other.network && self.record == other.record && self.matchesBinding(other.identity)
}

type deviceCloudRevokeScope struct {
	enrollment       deviceCloudEnrollment
	authorityVersion uint64
	effectsVersion   uint64
}

func (self deviceCloudRevokeScope) matches(other deviceCloudRevokeScope) bool {
	return self.authorityVersion == other.authorityVersion && self.effectsVersion == other.effectsVersion &&
		self.enrollment.matches(other.enrollment)
}

// The target and standing revocation as they were confirmed. A first revocation gets its position from its own
// landed entry. A later compromise can add a cascade without moving that standing position.
type deviceCloudRevoke struct {
	scope     deviceCloudRevokeScope
	targetId  Id
	memberId  Id
	revokedAt uint64
	// The retry has no signed statement to verify presence on.
	standingRetry bool
}

func (self *Sidecar) cloudRevokeOwnsAct(scope deviceCloudRevokeScope, act *sidecarAct, authority SidecarAuthority) bool {
	if scope.enrollment.identity == nil {
		return false
	}
	effects, version, _ := self.cloudRevokeEffects(scope.enrollment)
	return effects != nil && version == scope.effectsVersion && act.authority == authority &&
		scope.enrollment.matchesBinding(act.identity)
}

func (self *Sidecar) cloudRevokeEnrollmentWithLock() deviceCloudEnrollment {
	switch self.lifecycle.state {
	case SidecarStateLocked, SidecarStateUnenrolled, SidecarStateRevoked:
		return deviceCloudEnrollment{}
	}
	if self.closed || self.ctx == nil || self.ctx.Err() != nil || self.identity == nil ||
		self.networkId == nil || self.identity.NetworkId != *self.networkId ||
		self.identity.Generation <= self.endedGeneration || self.identity.Generation != self.lifecycle.generation {
		return deviceCloudEnrollment{}
	}
	return deviceCloudEnrollment{network: self.networkId, identity: self.identity}
}

func (self *Sidecar) cloudRevokeEnrollmentSnapshot() deviceCloudEnrollment {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.cloudRevokeEnrollmentWithLock()
}

// A freshly loaded identity can precede its network record. A revocation uses the committed client only.
func (self *Sidecar) committedCloudRevokeEnrollment(enrollment deviceCloudEnrollment) deviceCloudEnrollment {
	if enrollment.identity == nil || self.instance == nil {
		return deviceCloudEnrollment{}
	}
	state, changed := self.instance.State()
	record, found := self.networkRecordOf(enrollment.identity.NetworkId)
	if state != SidecarInstanceOpen || !found || record.ReplaceRequired || record.SidecarId != enrollment.identity.SidecarId ||
		record.ClientId != enrollment.identity.ClientId || (record.Generation != 0 && record.Generation != enrollment.identity.Generation) {
		return deviceCloudEnrollment{}
	}
	current := self.cloudRevokeEnrollmentSnapshot()
	if current.network != enrollment.network || !enrollment.matchesBinding(current.identity) {
		return deviceCloudEnrollment{}
	}
	select {
	case <-changed:
		return deviceCloudEnrollment{}
	default:
		enrollment.record = record
		return enrollment
	}
}

func (self *Sidecar) cloudRevokeEnrollment() deviceCloudEnrollment {
	return self.committedCloudRevokeEnrollment(self.cloudRevokeEnrollmentSnapshot())
}

// Pair and enrollment write the signed keychain binding before committing the network row. Read both while
// excluding those writers, including a write that stopped after updating the keychain alone.
func (self *Sidecar) cloudRevokeBindingCurrentWithLock(enrollment deviceCloudEnrollment) bool {
	if enrollment.identity == nil || self.instance == nil {
		return false
	}
	secrets := self.instance.secrets(enrollment.identity.NetworkId, sidecarCoreSecretsNamespace)
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		return false
	}
	defer record.keys.erase()
	return enrollment.matchesBinding(record.identity) && enrollment.matches(self.cloudRevokeEnrollment())
}

func (self *Sidecar) revokeAuthority() (SidecarAuthority, uint64) {
	self.authorities.stateLock.Lock()
	defer self.authorities.stateLock.Unlock()
	return self.authorities.authority, self.authorities.changes
}

// Samples the local device-revoke prerequisites and the stricter scope that may later authorize cloud cleanup.
func (self *Sidecar) deviceRevokeState() (*SidecarIdentity, SidecarAuthority, deviceCloudRevokeScope, error) {
	identity, enrollment := func() (*SidecarIdentity, deviceCloudEnrollment) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.lifecycle.state == SidecarStateLocked || self.lifecycle.state == SidecarStateUnenrolled {
			return nil, deviceCloudEnrollment{}
		}
		return self.identity, self.cloudRevokeEnrollmentWithLock()
	}()
	if identity == nil {
		return nil, nil, deviceCloudRevokeScope{}, ErrSidecarDevicesPrecondition
	}
	authority, authorityVersion := self.revokeAuthority()
	if authority == nil {
		return nil, nil, deviceCloudRevokeScope{}, ErrSidecarActNoAuthority
	}
	enrollment = self.committedCloudRevokeEnrollment(enrollment)
	_, effectsVersion, _ := self.cloudRevokeEffects(enrollment)
	return identity, authority, deviceCloudRevokeScope{
		enrollment: enrollment, authorityVersion: authorityVersion, effectsVersion: effectsVersion,
	}, nil
}

func (self *Sidecar) cloudRevokeEffects(enrollment deviceCloudEnrollment) (SidecarCloudRevokeEffects, uint64, bool) {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	var effects SidecarCloudRevokeEffects
	if enrollment.matches(self.revokePlans.cloudEffectEnrollment) {
		effects, _ = self.revokePlans.effects.(SidecarCloudRevokeEffects)
	}
	known := enrollment.matches(self.revokePlans.cloudKnownEnrollment)
	return effects, self.revokePlans.effectsVersion, known
}

func (self deviceCloudRevoke) attempt() CloudRevokeAttempt {
	return CloudRevokeAttempt{NetworkId: self.scope.enrollment.identity.NetworkId, SidecarId: self.targetId, RevokedAt: self.revokedAt}
}

func (self deviceCloudRevoke) needsRetryPresence(authority interface{ PresenceRequired(*SidecarStatement) bool }) bool {
	return self.standingRetry && authority.PresenceRequired(deviceRevokeStatement(
		self.scope.enrollment.identity.SidecarId, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{},
	))
}

// Checks that the same enrollment, authority, and exact standing target still authorize the attempt. A new landing
// also has to be on the verified log's chain. An unverified api acknowledgement leaves access open.
func (self *Sidecar) cloudRevokeVerified(cloud deviceCloudRevoke, landing *bridge.AuthPin) bool {
	enrollment := cloud.scope.enrollment
	if cloud.revokedAt == 0 || !enrollment.matches(self.cloudRevokeEnrollment()) {
		return false
	}
	identity := enrollment.identity
	authority, version := self.revokeAuthority()
	if authority == nil || version != cloud.scope.authorityVersion {
		return false
	}
	var pin *bridge.AuthPin
	var target *AclSidecar
	var state *ConfigState
	config, native := authority.(*ConfigAuthority)
	if native {
		if config == nil || config.client == nil {
			return false
		}
		state = config.client.State()
		if state == nil || state.NetworkId() != identity.NetworkId || (landing != nil && !state.OnChain(landing)) {
			return false
		}
		acl, err := state.Acl()
		if err != nil || !acl.ApprovalCapable(identity.SidecarId) || state.Suspended(identity.SidecarId) || cloud.needsRetryPresence(state) {
			return false
		}
		pin, target = state.Pin(), state.Sidecar(cloud.targetId)
	} else {
		bound, ok := authority.(interface{ NetworkId() Id })
		revokes, canRevoke := authority.(SidecarRevokeAuthority)
		if !ok || bound.NetworkId() != identity.NetworkId || !canRevoke ||
			!revokes.ApprovalCapable(identity.SidecarId) || revokes.Suspended(identity.SidecarId) {
			return false
		}
		pin, target = authority.Pin(), authority.Admission(cloud.targetId)
		if landing != nil && !proto.Equal(pin, landing) {
			return false
		}
	}
	if pin == nil || pin.GetVersion() < cloud.revokedAt || target == nil || target.Row == nil ||
		len(target.TagIds) != 0 || target.MemberId != cloud.memberId ||
		target.Row.GetRevokedAt() != cloud.revokedAt || !bytes.Equal(target.Row.GetSidecarId(), cloud.targetId.Bytes()) {
		return false
	}
	if !native && cloud.needsRetryPresence(authority) {
		return false
	}
	if !self.enrollLock.TryLock() {
		return false
	}
	defer self.enrollLock.Unlock()
	if !self.cloudRevokeBindingCurrentWithLock(enrollment) {
		return false
	}
	if native && !self.cloudRevokeConfigLive(config.client, state, identity.NetworkId) {
		return false
	}
	now := self.cloudRevokeEnrollmentSnapshot()
	_, version = self.revokeAuthority()
	return version == cloud.scope.authorityVersion && now.network == enrollment.network && enrollment.matchesBinding(now.identity)
}

func (self *Sidecar) cloudRevokeConfigLive(client *ConfigClient, state *ConfigState, networkId Id) bool {
	managed := self.configFollower.Load()
	if managed == nil {
		return cloudRevokeClientLive(client, state, networkId) && self.configFollower.Load() == nil
	}
	follower, ok := managed.(interface {
		cloudRevokeStanding(*ConfigClient, *ConfigState, Id) bool
	})
	return ok && follower.cloudRevokeStanding(client, state, networkId) && self.configFollower.Load() == managed
}

func cloudRevokeClientLive(client *ConfigClient, state *ConfigState, networkId Id) bool {
	return client != nil && client.args != nil && state != nil && client.NetworkId() == networkId && client.Fork() == nil &&
		client.State() == state && client.ctx != nil && client.ctx.Err() == nil
}

func (self *Sidecar) cloudRevocationConfirmed(ctx context.Context, effects SidecarCloudRevokeEffects, cloud deviceCloudRevoke, landing *bridge.AuthPin) bool {
	if effects == nil || ctx.Err() != nil || !self.cloudRevokeVerified(cloud, landing) {
		return false
	}
	attempt := cloud.attempt()
	confirmation, err := effects.ConfirmedCloudRevocation(ctx, attempt)
	_, version, _ := self.cloudRevokeEffects(cloud.scope.enrollment)
	return err == nil && confirmation == attempt && ctx.Err() == nil &&
		version == cloud.scope.effectsVersion && self.cloudRevokeVerified(cloud, landing)
}

// Adds the cloud status to the returned preview. Its kept plan and id still come from the verified log alone.
func (self *Sidecar) previewCloudRevoke(ctx context.Context, derivation *deviceRevokeDerivation) *DeviceRevokePlan {
	plan := *derivation.plan
	plan.Items = slices.Clone(derivation.plan.Items)
	cloud := deviceCloudRevoke{
		scope: derivation.cloudScope, targetId: plan.SidecarId, memberId: derivation.targetMemberId, revokedAt: derivation.revokedAt,
	}
	effects, version, known := self.cloudRevokeEffects(cloud.scope.enrollment)
	if known && (version != cloud.scope.effectsVersion || !self.cloudRevocationConfirmed(ctx, effects, cloud, nil)) {
		plan.Items = append(plan.Items, DeviceRevokeItem{
			Effect: DeviceRevokeEffectStands, Kind: DeviceRevokeKindCloudAccess,
			Id: plan.SidecarId.Bytes(), Name: "Cloud access open", Position: derivation.revokedAt,
		})
	}
	return &plan
}

// A cloud-only retry has no statement to carry a presence check. Where no check is required, a remote retry must
// still pass the existing hold before attempting any removal.
func (self *Sidecar) retryCloudRevoke(ctx context.Context, cloud deviceCloudRevoke, presence bool) {
	cloud.standingRetry = true
	effects, version, _ := self.cloudRevokeEffects(cloud.scope.enrollment)
	if presence || effects == nil || version != cloud.scope.effectsVersion || !self.cloudRevokeVerified(cloud, nil) {
		return
	}
	if hold, ok := ctx.Value(sidecarActHoldKey{}).(sidecarActHold); ok && hold != nil {
		if _, err := hold(nil, false); err != nil {
			return
		}
	}
	self.runCloudRevoke(ctx, cloud, nil)
}

// Runs cloud cleanup after the exact landing is verified, or on a confirmed retry of its standing entry.
func (self *Sidecar) runCloudRevoke(ctx context.Context, cloud deviceCloudRevoke, landing *bridge.AuthPin) {
	if cloud.scope.enrollment.identity == nil {
		return
	}
	if cloud.revokedAt == 0 && landing != nil {
		cloud.revokedAt = landing.GetVersion()
	}
	effects, version, _ := self.cloudRevokeEffects(cloud.scope.enrollment)
	if effects == nil || version != cloud.scope.effectsVersion || ctx.Err() != nil || !self.cloudRevokeVerified(cloud, landing) {
		return
	}
	attempt := cloud.attempt()
	started := func() bool {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		if self.revokePlans.effectsVersion != version {
			return false
		}
		if _, active := self.revokePlans.cloudAttempts[attempt]; active {
			return false
		}
		if self.revokePlans.cloudAttempts == nil {
			self.revokePlans.cloudAttempts = map[CloudRevokeAttempt]struct{}{}
		}
		self.revokePlans.cloudAttempts[attempt] = struct{}{}
		return true
	}()
	if !started {
		return
	}
	defer func() {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		delete(self.revokePlans.cloudAttempts, attempt)
	}()
	if self.cloudRevocationConfirmed(ctx, effects, cloud, landing) {
		return
	}
	testHookBarrier("identity.revoke.cloud.before", cloud.targetId.String())
	if !self.cloudRevokeVerified(cloud, landing) {
		return
	}
	_, version, _ = self.cloudRevokeEffects(cloud.scope.enrollment)
	if ctx.Err() != nil || version != cloud.scope.effectsVersion {
		return
	}
	defer testHookBarrier("identity.revoke.cloud.after", cloud.targetId.String())
	if err := effects.RevokeCloudAccess(ctx, attempt); err != nil {
		// Provider errors may contain authentication material.
		self.log.Warningf("[identity]cloud access removal for the revocation at %d was incomplete", attempt.RevokedAt)
	}
}

// The exact statement this device approved, and its own cosign body when a cosign can complete it.
type deviceCloudRevokeWatch struct {
	cloud      deviceCloudRevoke
	authority  SidecarAuthority
	revoke     []byte
	cosign     []byte
	notAfterMs int64
}

func (self *deviceCloudRevokeWatch) applied(authority SidecarAuthority, entry *SidecarAuthorityEntry, effect *SidecarAuthorityEffect) deviceCloudRevoke {
	if self == nil || self.cloud.scope.enrollment.identity == nil || self.authority != authority || !entry.Applied || !bytes.Equal(effect.Body, self.revoke) {
		return deviceCloudRevoke{}
	}
	signer := self.cloud.scope.enrollment.identity.SidecarId
	if len(self.cosign) != 0 && (bridge.SignedType(entry.Signed.GetType()) != bridge.SignedType_SIGNED_AUTHORITY_COSIGN ||
		!bytes.Equal(entry.Signed.GetBody(), self.cosign) || !bytes.Equal(entry.Signed.GetSignerId(), signer.Bytes())) {
		return deviceCloudRevoke{}
	}
	if !slices.ContainsFunc(effect.Signers, func(each ConfigSigner) bool {
		return each.Kind == ConfigSignerSidecar && each.SidecarId == signer
	}) {
		return deviceCloudRevoke{}
	}
	return self.cloud
}
