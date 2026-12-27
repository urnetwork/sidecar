package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"sync"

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
	deviceCloudRevokeEffects
}

// An enrolled host may provide just the provider operations beside the existing local installation.
type deviceCloudRevokeEffects interface {
	// Reads durable confirmation for the attempt without contacting the provider or using a credential. Confirms only
	// when current inventory proves the provider verified the necessary removals on every relevant stack.
	// Returns a zero value or an error when discovery or removal is incomplete.
	ConfirmedCloudRevocation(ctx context.Context, attempt CloudRevokeAttempt) (CloudRevokeAttempt, error)
	// Removes the device's cloud identities and the stack's identities no standing device holds, after the local
	// revocation lands and under the host's existing cloud authorization. Repeating the same attempt must be
	// safe after partial removal or a lost reply. A nil error by itself does not confirm removal.
	RevokeCloudAccess(ctx context.Context, attempt CloudRevokeAttempt) error
}

// One coherent view of the verified network, signer and target. The pin, target and key are immutable copies.
type CloudRevokeAuthoritySnapshot struct {
	NetworkId         Id
	Pin               *bridge.AuthPin
	Target            *AclSidecar
	SignerIdentityKey []byte
	// The signer is approval-capable and unsuspended.
	ApprovalCapable  bool
	PresenceRequired bool
	Invalidated      <-chan struct{}
}

// Optional beside SidecarAuthority for hosts that use an authority other than ConfigAuthority for cloud cleanup.
// The ordinary authority reads are sufficient for the local revoke alone.
type SidecarCloudRevokeAuthority interface {
	// Takes a snapshot and its invalidation channel in one read of the live verified authority. If retryPresence is
	// non-nil, evaluate that statement against the same snapshot. Unavailable authority returns a zero snapshot.
	// Close Invalidated before changing any snapshot fact, losing verified standing (including a fork), or closing
	// the authority. Future snapshots use a fresh channel. Final admission treats a nil or closed channel as invalid.
	CloudRevokeSnapshot(signerId, targetId Id, retryPresence *SidecarStatement) CloudRevokeAuthoritySnapshot
}

// The network pointer lasts one selection of this enrollment. Reloading its immutable identity can make a copy
// without changing the committed binding. A logout and new enrollment select a fresh pointer.
type deviceCloudEnrollment struct {
	network  *Id
	identity *SidecarIdentity
	record   SidecarNetworkRecord
}

// Whether identity is this enrollment's own: the same network, device, client, generation and both public keys.
func (self deviceCloudEnrollment) matchesBinding(identity *SidecarIdentity) bool {
	own := self.identity
	return own != nil && identity != nil && own.NetworkId == identity.NetworkId && own.SidecarId == identity.SidecarId &&
		own.ClientId == identity.ClientId && own.Generation == identity.Generation &&
		bytes.Equal(own.IdentityPublicKey, identity.IdentityPublicKey) && bytes.Equal(own.ClientPublicKey, identity.ClientPublicKey)
}

// Whether other is the same selection with the same committed network record.
func (self deviceCloudEnrollment) matches(other deviceCloudEnrollment) bool {
	return self.record == other.record && self.sameSelection(other)
}

// Whether other is this selection of the enrollment: the same network pointer and the same bound identity.
func (self deviceCloudEnrollment) sameSelection(other deviceCloudEnrollment) bool {
	return self.network == other.network && self.matchesBinding(other.identity)
}

// The enrollment, authority installation and effects installation a cloud revocation was sampled under; any change
// to one of them ends that revocation's authorization.
type deviceCloudRevokeScope struct {
	enrollment       deviceCloudEnrollment
	authorityVersion uint64
	effectsVersion   uint64
}

// Whether other was sampled under the same enrollment, authority installation and effects installation.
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

// Whether the act runs under the scope's enrollment and authority with the cloud effects of the scope's installation,
// so that its landing may start cloud cleanup. False for a scope without an enrollment.
func (self *Sidecar) cloudRevokeOwnsAct(scope deviceCloudRevokeScope, act *sidecarAct, authority SidecarAuthority) bool {
	if scope.enrollment.identity == nil {
		return false
	}
	effects, version, _ := self.cloudRevokeEffects(scope.enrollment)
	return effects != nil && version == scope.effectsVersion && act.authority == authority &&
		scope.enrollment.matchesBinding(act.identity)
}

// The current enrollment while the Sidecar is open, unlocked and enrolled on its selected network at its live
// generation, else the zero enrollment. The caller holds stateLock.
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

// The current enrollment, read under stateLock.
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

// The current enrollment with its committed network record, or the zero enrollment.
func (self *Sidecar) cloudRevokeEnrollment() deviceCloudEnrollment {
	return self.committedCloudRevokeEnrollment(self.cloudRevokeEnrollmentSnapshot())
}

const cloudRevokeIdentityRecord = sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName

// Read the committed row and already open keychain together without opening storage.
func (self *SidecarInstance) cloudRevokeNetwork(networkId Id) (SidecarNetworkRecord, *keychain) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.document != nil {
		for _, record := range self.document.NetworkRecords {
			if record.NetworkId == networkId {
				return record, self.networkIdKeychains[networkId]
			}
		}
	}
	return SidecarNetworkRecord{}, nil
}

// Both the identity derived from the record and the binding signed by its two keys must match the enrollment.
func cloudRevokeBinding(enrollment deviceCloudEnrollment, opened *keychain) ([sha256.Size]byte, bool) {
	encoded, err := opened.getRecord(cloudRevokeIdentityRecord)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	defer clear(encoded)
	record, err := decodeSidecarIdentityRecord(encoded)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	defer record.keys.erase()
	if !enrollment.matchesBinding(record.identity) {
		return [sha256.Size]byte{}, false
	}
	binding, err := VerifySidecarIdentityBinding(record.binding)
	identity := enrollment.identity
	if err != nil || binding.NetworkId != identity.NetworkId || binding.SidecarId != identity.SidecarId ||
		binding.ClientId != identity.ClientId || binding.Generation != identity.Generation ||
		!bytes.Equal(binding.IdentityPublicKey, identity.IdentityPublicKey) || !bytes.Equal(binding.ClientPublicKey, identity.ClientPublicKey) {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(encoded), true
}

// The installed authority and its installation count, read together.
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
	// The selected binding can still have known cloud access while its durable row is unavailable.
	if committed := self.committedCloudRevokeEnrollment(enrollment); committed.identity != nil {
		enrollment = committed
		if _, native := authority.(*ConfigAuthority); native && prepareCloudRevokeHost != nil {
			prepareCloudRevokeHost(self, enrollment)
		}
	}
	_, effectsVersion, _ := self.cloudRevokeEffects(enrollment)
	return identity, authority, deviceCloudRevokeScope{
		enrollment: enrollment, authorityVersion: authorityVersion, effectsVersion: effectsVersion,
	}, nil
}

// The native wizard installs the enrolled provider implementation on builds that include the wizard.
var prepareCloudRevokeHost func(*Sidecar, deviceCloudEnrollment)

// An explicit cloud handler has precedence, including when its enrollment no longer matches. Caller holds stateLock.
func (self *sidecarRevokePlans) cloudEffectsWithLock(enrollment deviceCloudEnrollment) deviceCloudRevokeEffects {
	if explicit, ok := self.effects.(SidecarCloudRevokeEffects); ok {
		if enrollment.matches(self.cloudEffectEnrollment) {
			return explicit
		}
		return nil
	}
	if enrollment.matches(self.hostEnrollment) {
		return self.cloudHost
	}
	return nil
}

// The installed cloud effects when they were installed for this enrollment (nil otherwise), the effects installation
// count, and whether this selection of the enrollment is known to have had cloud access.
func (self *Sidecar) cloudRevokeEffects(enrollment deviceCloudEnrollment) (deviceCloudRevokeEffects, uint64, bool) {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	effects := self.revokePlans.cloudEffectsWithLock(enrollment)
	known := enrollment.sameSelection(self.revokePlans.cloudKnownEnrollment) || enrollment.sameSelection(self.revokePlans.hostEnrollment)
	return effects, self.revokePlans.effectsVersion, known
}

// The provider-facing identity of this revocation: its network, target device and standing log position.
func (self deviceCloudRevoke) attempt() CloudRevokeAttempt {
	return CloudRevokeAttempt{NetworkId: self.scope.enrollment.identity.NetworkId, SidecarId: self.targetId, RevokedAt: self.revokedAt}
}

// For a standing retry, the statement whose presence requirement the retry must meet; nil for a signed revocation.
func (self deviceCloudRevoke) retryPresenceStatement() *SidecarStatement {
	if !self.standingRetry {
		return nil
	}
	return deviceRevokeStatement(
		self.scope.enrollment.identity.SidecarId, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{},
	)
}

// Why a check of a cloud revocation ended without saying anything of its authorization: other work of the device held a
// lock the check takes, or the log moved past the state the check read. The zero value where a fact ended it.
type cloudRevokeCrossed struct {
	lock  sync.Locker
	moved bool
}

// Takes lock, or notes it as held by other work and answers false. A nil receiver waits for the lock instead.
func (self *cloudRevokeCrossed) take(lock interface {
	sync.Locker
	TryLock() bool
}) bool {
	if self == nil {
		lock.Lock()
		return true
	}
	if lock.TryLock() {
		return true
	}
	self.lock = lock
	return false
}

// Checks that the same enrollment, authority, and exact standing target still authorize the attempt. A new landing
// also has to be on the verified log's chain. An unverified api acknowledgement leaves access open.
//
// A landed revocation is checked once and has no later chance, so what other work of the device does meanwhile is no
// refusal: a reader of the keychain, a statement being kept, the entry after the revocation's. A lock such work holds is
// waited out with none held here, since an enrollment, a pairing or a logout may hold it and end this enrollment, and
// every fact is then read anew from the start. False once ctx ends.
func (self *Sidecar) cloudRevokeVerified(ctx context.Context, cloud deviceCloudRevoke, landing *bridge.AuthPin) bool {
	for {
		crossed := &cloudRevokeCrossed{}
		if self.cloudRevokeVerifiedNow(cloud, landing, crossed) {
			return true
		}
		if crossed.lock != nil {
			if err := recordLockContext(ctx, crossed.lock); err != nil {
				return false
			}
			crossed.lock.Unlock()
		} else if !crossed.moved || ctx.Err() != nil {
			return false
		}
	}
}

// One check of cloudRevokeVerified, which notes in crossed what other work kept it from judging.
func (self *Sidecar) cloudRevokeVerifiedNow(cloud deviceCloudRevoke, landing *bridge.AuthPin, crossed *cloudRevokeCrossed) bool {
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
	var invalidated <-chan struct{}
	retryPresence := cloud.retryPresenceStatement()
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
		if err != nil || !acl.ApprovalCapable(identity.SidecarId) || state.Suspended(identity.SidecarId) ||
			!state.IdentityKeyMatches(identity.SidecarId, identity.IdentityPublicKey) ||
			(retryPresence != nil && state.PresenceRequired(retryPresence)) {
			return false
		}
		pin, target = state.Pin(), state.Sidecar(cloud.targetId)
	} else {
		cloudAuthority, ok := authority.(SidecarCloudRevokeAuthority)
		if !ok {
			return false
		}
		snapshot := cloudAuthority.CloudRevokeSnapshot(identity.SidecarId, cloud.targetId, retryPresence)
		if snapshot.NetworkId != identity.NetworkId || !snapshot.ApprovalCapable ||
			!bytes.Equal(snapshot.SignerIdentityKey, identity.IdentityPublicKey) ||
			(retryPresence != nil && snapshot.PresenceRequired) || (landing != nil && !proto.Equal(snapshot.Pin, landing)) {
			return false
		}
		pin, target, invalidated = snapshot.Pin, snapshot.Target, snapshot.Invalidated
	}
	if pin == nil || pin.GetVersion() < cloud.revokedAt || target == nil || target.Row == nil ||
		len(target.TagIds) != 0 || target.MemberId != cloud.memberId ||
		target.Row.GetRevokedAt() != cloud.revokedAt || !bytes.Equal(target.Row.GetSidecarId(), cloud.targetId.Bytes()) {
		return false
	}
	row, opened := self.instance.cloudRevokeNetwork(identity.NetworkId)
	if row != enrollment.record || opened == nil {
		return false
	}
	testHookBarrier("identity.revoke.cloud.binding.before", identity.NetworkId.String())
	binding, ok := cloudRevokeBinding(enrollment, opened)
	if !ok {
		return false
	}
	managed := self.configFollower.Load()
	if (!native || self.cloudRevokeConfigLive(config.client, state, identity.NetworkId, managed, nil)) &&
		self.cloudRevokeCurrent(cloud.scope, opened, binding, config, state, managed, invalidated, crossed) {
		return true
	}
	crossed.moved = native && config.client.State() != state
	return false
}

// A reader of the selected device must not consume the watch's one chance to run. Wait for that
// reader before taking any writer lock. Try the enrollment, instance and keychain locks without
// waiting, since other work may hold one and wait for the device's, and note the one held in crossed.
// Then check the exact binding and all current authority and effect facts. The locks are released
// before contacting the provider.
func (self *Sidecar) cloudRevokeCurrent(scope deviceCloudRevokeScope, opened *keychain, binding [sha256.Size]byte, config *ConfigAuthority, state *ConfigState, managed any, invalidated <-chan struct{}, crossed *cloudRevokeCrossed) bool {
	enrollment := scope.enrollment
	networkId := enrollment.identity.NetworkId
	if !self.stateLock.TryLock() {
		testHookBarrier("identity.revoke.cloud.state.wait", networkId.String())
		self.stateLock.Lock()
	}
	defer self.stateLock.Unlock()
	if !crossed.take(&self.enrollLock) {
		return false
	}
	defer self.enrollLock.Unlock()
	instance := self.instance
	if !crossed.take(&instance.operationLock) {
		return false
	}
	defer instance.operationLock.Unlock()
	row, keychain := instance.cloudRevokeNetwork(networkId)
	if instance.ctx.Err() != nil || instance.stateError() != nil || row != enrollment.record ||
		keychain != opened || !crossed.take(opened.persistLock) {
		return false
	}
	defer opened.persistLock.Unlock()
	if !crossed.take(&opened.stateLock) {
		return false
	}
	defer opened.stateLock.Unlock()
	record, found := opened.records[cloudRevokeIdentityRecord]
	if opened.closed || !found || sha256.Sum256(record) != binding {
		return false
	}
	now := self.cloudRevokeEnrollmentWithLock()
	if !enrollment.sameSelection(now) || !crossed.take(&self.authorities.stateLock) {
		return false
	}
	defer self.authorities.stateLock.Unlock()
	if self.authorities.changes != scope.authorityVersion || !crossed.take(&self.revokePlans.stateLock) {
		return false
	}
	defer self.revokePlans.stateLock.Unlock()
	if self.revokePlans.effectsVersion != scope.effectsVersion || self.revokePlans.cloudEffectsWithLock(enrollment) == nil {
		return false
	}
	if config != nil {
		return self.cloudRevokeConfigLive(config.client, state, networkId, managed, crossed)
	}
	// The alternate authority's channel linearizes admission with its state changes without a callback under locks.
	select {
	case <-invalidated:
		return false
	default:
		return invalidated != nil
	}
}

// Whether the config client, and the managed follower when there is one, still stand on state for the network and
// are still the installed ones. It waits for their locks where crossed is nil, and else gives up at one held and notes it.
func (self *Sidecar) cloudRevokeConfigLive(client *ConfigClient, state *ConfigState, networkId Id, managed any, crossed *cloudRevokeCrossed) bool {
	if managed == nil {
		return cloudRevokeClientLive(client, state, networkId, crossed) && self.configFollower.Load() == nil
	}
	follower, ok := managed.(interface {
		cloudRevokeStanding(*ConfigClient, *ConfigState, Id, *cloudRevokeCrossed) bool
	})
	return ok && follower.cloudRevokeStanding(client, state, networkId, crossed) && self.configFollower.Load() == managed
}

// Whether the client is open on the network with state as its verified state and no fork or rederivation pending.
// It waits for the log's locks where crossed is nil, and else gives up at one held and notes it.
func cloudRevokeClientLive(client *ConfigClient, state *ConfigState, networkId Id, crossed *cloudRevokeCrossed) bool {
	if client == nil || client.args == nil || state == nil || client.NetworkId() != networkId || client.ctx == nil {
		return false
	}
	if crossed == nil {
		return client.Fork() == nil && client.State() == state && client.ctx.Err() == nil
	}
	confirmed, unconfirmed := client.Log(), client.unconfirmed.Load()
	if confirmed == nil || !crossed.take(&confirmed.stateLock) {
		return false
	}
	defer confirmed.stateLock.Unlock()
	if unconfirmed != nil && unconfirmed != confirmed {
		if !crossed.take(&unconfirmed.stateLock) {
			return false
		}
		defer unconfirmed.stateLock.Unlock()
		if unconfirmed.fork != nil || unconfirmed.rederive != nil {
			return false
		}
	}
	return confirmed.fork == nil && confirmed.rederive == nil && confirmed.State() == state &&
		client.Log() == confirmed && client.unconfirmed.Load() == unconfirmed && client.startFork.Load() == nil && client.ctx.Err() == nil
}

// Whether the host durably confirms this exact attempt, with the authorization verified both before and after the
// read. A provider is never contacted here.
func (self *Sidecar) cloudRevocationConfirmed(ctx context.Context, effects deviceCloudRevokeEffects, cloud deviceCloudRevoke, landing *bridge.AuthPin) bool {
	if effects == nil || ctx.Err() != nil || !self.cloudRevokeVerified(ctx, cloud, landing) {
		return false
	}
	attempt := cloud.attempt()
	confirmation, err := effects.ConfirmedCloudRevocation(ctx, attempt)
	return err == nil && confirmation == attempt && self.cloudRevokeVerified(ctx, cloud, landing) && ctx.Err() == nil
}

// Adds the cloud status to the returned preview. Its kept plan and id still come from the verified log alone.
func (self *Sidecar) previewCloudRevoke(ctx context.Context, derivation *deviceRevokeDerivation) *DeviceRevokePlan {
	plan := *derivation.plan
	plan.Items = slices.Clone(derivation.plan.Items)
	cloud := deviceCloudRevoke{
		scope: derivation.cloudScope, targetId: plan.SidecarId, memberId: derivation.targetMemberId, revokedAt: derivation.revokedAt,
	}
	effects, version, known := self.cloudRevokeEffects(cloud.scope.enrollment)
	if host, ok := effects.(interface{ cloudInventoryEmpty(context.Context) bool }); ok && version == cloud.scope.effectsVersion && host.cloudInventoryEmpty(ctx) {
		known = false
	}
	if known && (version != cloud.scope.effectsVersion || !self.cloudRevocationConfirmed(ctx, effects, cloud, nil)) {
		plan.Items = append(plan.Items, DeviceRevokeItem{
			Effect: DeviceRevokeEffectStands, Kind: DeviceRevokeKindCloudAccess,
			Id: plan.SidecarId.Bytes(), Name: "Cloud access open", Position: derivation.revokedAt,
		})
		if host, ok := effects.(interface {
			cloudSignInNeeded(context.Context, deviceCloudRevoke) bool
		}); ok && version == cloud.scope.effectsVersion && cloud.revokedAt != 0 && host.cloudSignInNeeded(ctx, cloud) {
			plan.Items = append(plan.Items, DeviceRevokeItem{Effect: DeviceRevokeEffectStands, Kind: DeviceRevokeKindCloudSignIn, Id: plan.SidecarId.Bytes(), Name: "CLOUD_SIGN_IN · Sign in on this device and retry", Position: derivation.revokedAt})
		}
	}
	return &plan
}

// A cloud-only retry has no statement to carry a presence check. Where no check is required, a remote retry must
// still pass the existing hold before attempting any removal.
func (self *Sidecar) retryCloudRevoke(ctx context.Context, cloud deviceCloudRevoke, presence bool) {
	cloud.standingRetry = true
	effects, version, _ := self.cloudRevokeEffects(cloud.scope.enrollment)
	if presence || effects == nil || version != cloud.scope.effectsVersion || !self.cloudRevokeVerified(ctx, cloud, nil) {
		return
	}
	if hold, ok := ctx.Value(sidecarActHoldKey{}).(sidecarActHold); ok && hold != nil {
		if _, err := hold(nil, false); err != nil {
			return
		}
	}
	self.runCloudRevoke(ctx, cloud, nil)
}

// Carries the selected authority, installation and presence limits through a multi-step provider cleanup.
type cloudRevokeScopeKey struct{}

// Runs cloud cleanup after the exact landing is verified, or on a confirmed retry of its standing entry.
func (self *Sidecar) runCloudRevoke(ctx context.Context, cloud deviceCloudRevoke, landing *bridge.AuthPin) {
	if cloud.scope.enrollment.identity == nil {
		return
	}
	if cloud.revokedAt == 0 && landing != nil {
		cloud.revokedAt = landing.GetVersion()
	}
	effects, version, _ := self.cloudRevokeEffects(cloud.scope.enrollment)
	if effects == nil || version != cloud.scope.effectsVersion || ctx.Err() != nil || !self.cloudRevokeVerified(ctx, cloud, landing) {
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
	if !self.cloudRevokeVerified(ctx, cloud, landing) || ctx.Err() != nil {
		return
	}
	defer testHookBarrier("identity.revoke.cloud.after", cloud.targetId.String())
	ctx = context.WithValue(ctx, cloudRevokeScopeKey{}, cloud)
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

// The cloud revocation an applied entry completes: only an entry of the same authority whose effect carries the exact
// revoke bytes, signed by this device, and for a cosign landed by this device's own cosign. Zero otherwise.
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
