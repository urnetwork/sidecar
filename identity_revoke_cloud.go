package sidecar

import (
	"bytes"
	"context"
	"slices"

	"google.golang.org/protobuf/proto"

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

// The identity value is immutable, and its replacement ends this scope even if the ids were restored unchanged.
type deviceCloudRevokeScope struct {
	enrollment       *SidecarIdentity
	authorityVersion uint64
	effectsVersion   uint64
}

// The target and standing revocation as they were confirmed. A first revocation gets its position from its own
// landed entry. A later compromise can add a cascade without moving that standing position.
type deviceCloudRevoke struct {
	scope     deviceCloudRevokeScope
	targetId  Id
	memberId  Id
	revokedAt uint64
}

func (self *Sidecar) cloudRevokeOwnsAct(scope deviceCloudRevokeScope, act *sidecarAct, authority SidecarAuthority) bool {
	if scope.enrollment == nil {
		return false
	}
	effects, version, _ := self.cloudRevokeEffects(scope.enrollment)
	return effects != nil && version == scope.effectsVersion && act.authority == authority &&
		act.identity.NetworkId == scope.enrollment.NetworkId && act.identity.SidecarId == scope.enrollment.SidecarId &&
		act.identity.ClientId == scope.enrollment.ClientId && act.identity.Generation == scope.enrollment.Generation
}

func (self *Sidecar) cloudRevokeEnrollmentWithLock() *SidecarIdentity {
	switch self.lifecycle.state {
	case SidecarStateLocked, SidecarStateUnenrolled, SidecarStateRevoked:
		return nil
	}
	if self.closed || self.ctx == nil || self.ctx.Err() != nil || self.identity == nil ||
		self.networkId == nil || self.identity.NetworkId != *self.networkId {
		return nil
	}
	return self.identity
}

func (self *Sidecar) cloudRevokeEnrollment() *SidecarIdentity {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.cloudRevokeEnrollmentWithLock()
}

func (self *Sidecar) revokeAuthority() (SidecarAuthority, uint64) {
	self.authorities.stateLock.Lock()
	defer self.authorities.stateLock.Unlock()
	return self.authorities.authority, self.authorities.changes
}

// Samples the local device-revoke prerequisites and the stricter scope that may later authorize cloud cleanup.
func (self *Sidecar) deviceRevokeState() (*SidecarIdentity, SidecarAuthority, deviceCloudRevokeScope, error) {
	identity, enrollment := func() (*SidecarIdentity, *SidecarIdentity) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.lifecycle.state == SidecarStateLocked || self.lifecycle.state == SidecarStateUnenrolled {
			return nil, nil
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
	_, effectsVersion, _ := self.cloudRevokeEffects(enrollment)
	return identity, authority, deviceCloudRevokeScope{
		enrollment: enrollment, authorityVersion: authorityVersion, effectsVersion: effectsVersion,
	}, nil
}

func (self *Sidecar) cloudRevokeEffects(enrollment *SidecarIdentity) (SidecarCloudRevokeEffects, uint64, bool) {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	var effects SidecarCloudRevokeEffects
	if enrollment != nil && self.revokePlans.cloudEffectEnrollment == enrollment {
		effects, _ = self.revokePlans.effects.(SidecarCloudRevokeEffects)
	}
	known := enrollment != nil && self.revokePlans.cloudKnownEnrollment == enrollment
	return effects, self.revokePlans.effectsVersion, known
}

func (self deviceCloudRevoke) attempt() CloudRevokeAttempt {
	return CloudRevokeAttempt{NetworkId: self.scope.enrollment.NetworkId, SidecarId: self.targetId, RevokedAt: self.revokedAt}
}

// Checks that the same enrollment, authority, and exact standing target still authorize the attempt. A new landing
// also has to be on the verified log's chain. An unverified api acknowledgement leaves access open.
func (self *Sidecar) cloudRevokeVerified(cloud deviceCloudRevoke, landing *bridge.AuthPin) bool {
	enrollment := cloud.scope.enrollment
	if enrollment == nil || enrollment != self.cloudRevokeEnrollment() || cloud.revokedAt == 0 {
		return false
	}
	authority, version := self.revokeAuthority()
	if authority == nil || version != cloud.scope.authorityVersion {
		return false
	}
	var pin *bridge.AuthPin
	var target *AclSidecar
	var state *ConfigState
	config, native := authority.(*ConfigAuthority)
	if native {
		state = config.client.State()
		if state == nil || state.NetworkId() != enrollment.NetworkId || (landing != nil && !state.OnChain(landing)) {
			return false
		}
		acl, err := state.Acl()
		if err != nil || !acl.ApprovalCapable(enrollment.SidecarId) || state.Suspended(enrollment.SidecarId) {
			return false
		}
		pin, target = state.Pin(), state.Sidecar(cloud.targetId)
	} else {
		bound, ok := authority.(interface{ NetworkId() Id })
		revokes, canRevoke := authority.(SidecarRevokeAuthority)
		if !ok || bound.NetworkId() != enrollment.NetworkId || !canRevoke ||
			!revokes.ApprovalCapable(enrollment.SidecarId) || revokes.Suspended(enrollment.SidecarId) {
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
	if native && (config.client.State() != state || config.client.Fork() != nil) {
		return false
	}
	_, version = self.revokeAuthority()
	return version == cloud.scope.authorityVersion && enrollment == self.cloudRevokeEnrollment()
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
	if cloud.scope.enrollment == nil {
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
	_, version, _ = self.cloudRevokeEffects(cloud.scope.enrollment)
	if ctx.Err() != nil || version != cloud.scope.effectsVersion || !self.cloudRevokeVerified(cloud, landing) {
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
	cloud     deviceCloudRevoke
	authority SidecarAuthority
	revoke    []byte
	cosign    []byte
}

func (self *deviceCloudRevokeWatch) applied(authority SidecarAuthority, entry *SidecarAuthorityEntry, effect *SidecarAuthorityEffect) deviceCloudRevoke {
	if self == nil || self.cloud.scope.enrollment == nil || self.authority != authority || !entry.Applied || !bytes.Equal(effect.Body, self.revoke) {
		return deviceCloudRevoke{}
	}
	signer := self.cloud.scope.enrollment.SidecarId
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
