//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ErrMemberDeviceScopeUnavailable indicates that the opening member's device data
// cannot be read from a complete, current local config.
var ErrMemberDeviceScopeUnavailable = errors.New("the opening member's verified device data is unavailable")

// An opaque enrollment proof for an app's other-device review. Each read proves the same enrollment at one current
// config state that a follow's terminal page covered.
type MemberDeviceScope struct {
	// the member scope of the opening and of each later read
	capture   memberTeamScopeCapture
	opening   *MemberTeamScope
	memberId  Id
	admission memberDeviceAdmission

	stateLock sync.Mutex
	pin       *bridge.AuthPin
	log       *ConfigLog
	retired   bool
}

// The signed admission a review offers or reads from: its position and the admission's digest.
type memberDeviceAdmission struct {
	position uint64
	digest   [sha256.Size]byte
}

// The untagged admission of sidecarId by memberId at state, false for any other row or a malformed one.
func memberDeviceAdmissionOf(state *ConfigState, sidecarId, memberId Id) (memberDeviceAdmission, bool) {
	row := state.SidecarRow(sidecarId)
	member, untagged := configRowMember(row)
	digest := row.GetAdmissionSha256()
	if sidecarId == (Id{}) || !untagged || member != memberId || len(digest) != sha256.Size ||
		!slices.Equal(row.GetSidecarId(), sidecarId[:]) {
		return memberDeviceAdmission{}, false
	}
	return memberDeviceAdmission{position: row.GetAdmittedAt(), digest: [sha256.Size]byte(digest)}, true
}

// Proves the caller's expected network, member and acting sidecar against the active committed enrollment and its
// signed admission, at a state a follow's terminal page covered.
func (self *Sidecar) CaptureMemberDeviceScope(ctx context.Context, networkId, memberId, actingSidecarId Id) (*MemberDeviceScope, error) {
	return captureMemberDeviceScopeFrom(ctx, self.CaptureMemberTeamScope, networkId, memberId, actingSidecarId)
}

// CaptureMemberDeviceScope over the member scope capture reads, at the opening and at each later read.
func captureMemberDeviceScopeFrom(ctx context.Context, capture memberTeamScopeCapture, networkId, memberId, actingSidecarId Id) (*MemberDeviceScope, error) {
	opening, err := capture(ctx, memberId)
	if err != nil {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	identity := opening.owner.identity
	admission, ok := memberDeviceAdmissionOf(opening.state, actingSidecarId, memberId)
	if !ok || identity.NetworkId != networkId || identity.SidecarId != actingSidecarId ||
		!memberDeviceSourceCurrent(opening) || ctx.Err() != nil {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	return &MemberDeviceScope{
		capture: capture, opening: opening, memberId: memberId, admission: admission,
		pin: opening.state.Pin(), log: opening.log,
	}, nil
}

// The sidecar whose signed admission opened this review.
func (self *MemberDeviceScope) ActingSidecarId() Id {
	if self == nil || self.opening == nil {
		return Id{}
	}
	return self.opening.owner.identity.SidecarId
}

// Whether a verified loss of the opening actor ended this review. Lock contention alone can withhold a read, but does
// not end the reader.
func (self *MemberDeviceScope) Retired() bool {
	if self == nil || self.opening == nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.retired {
		self.retired = self.enrollmentEnded() || self.admissionEnded()
	}
	return self.retired
}

// Whether the opening enrollment ended: a closed or replaced host, instance, replica, follower or client, a later
// generation, authority or identity record. A lock it cannot take at once answers false.
func (self *MemberDeviceScope) enrollmentEnded() bool {
	opening := self.opening
	host, identity := opening.host, opening.owner.identity
	if host.ctx.Err() != nil || host.instance.ctx.Err() != nil || opening.owner.ended() ||
		opening.follower.ctx.Err() != nil || opening.client.ctx.Err() != nil {
		return true
	}
	select {
	case <-opening.instanceChanged:
		return true
	case <-opening.followerChanged:
		return true
	default:
	}
	if host.stateLock.TryLock() {
		ended := host.closed || host.endedGeneration >= identity.Generation || host.generation != opening.generation ||
			!memberDeviceEnrollmentReady(host.lifecycle.state) || !connectionStatusIdentityMatches(host.identity, identity)
		host.stateLock.Unlock()
		if ended {
			return true
		}
	}
	if host.configFollower.Load() != opening.follower {
		return true
	}
	if network, keychain, _ := cachedMemberTeamNetwork(host.instance, identity.NetworkId); keychain != nil &&
		(network != opening.network || keychain != opening.keychain) {
		return true
	}
	if host.authorities.stateLock.TryLock() {
		ended := host.authorities.changes != opening.authorityEpoch
		host.authorities.stateLock.Unlock()
		if ended {
			return true
		}
	}
	if !opening.keychain.stateLock.TryLock() {
		return false
	}
	defer opening.keychain.stateLock.Unlock()
	record, found := opening.keychain.records[memberTeamIdentityRecord]
	return opening.keychain.closed || !found || sha256.Sum256(record) != opening.identityHash
}

// Called with the review scope's lock. Samples only a verified and settled config.
func (self *MemberDeviceScope) admissionEnded() bool {
	client := self.opening.client
	if !client.followLock.TryLock() {
		return false
	}
	defer client.followLock.Unlock()
	if client.stoppedAtStart() {
		return true
	}
	log := client.Log()
	if log == nil || !log.stateLock.TryLock() {
		return false
	}
	fork, rederiving := log.fork, log.rederive != nil
	state := log.State()
	log.stateLock.Unlock()
	if fork != nil {
		return true
	}
	if rederiving || state == nil {
		return false
	}
	acl, err := state.Acl()
	if !self.sameAdmission(state) || err != nil || !acl.ConsentedFor(self.ActingSidecarId(), self.memberId) ||
		!memberDeviceConfigContinues(log, state, self.log, self.pin) {
		return true
	}
	self.pin = state.Pin()
	self.log = log
	return false
}

// Whether state still holds the opening admission, with no cascade span reaching past the opening state.
func (self *MemberDeviceScope) sameAdmission(state *ConfigState) bool {
	id := self.ActingSidecarId()
	admission, ok := memberDeviceAdmissionOf(state, id, self.memberId)
	if !ok || admission != self.admission {
		return false
	}
	// A cascade span remains on the signed admission after a confirmation
	// lifts a park. This also observes a park and lift in the same follow.
	for _, span := range state.SidecarRow(id).GetCascades() {
		if self.opening.state.n < span.GetUntil() {
			return false
		}
	}
	return true
}

// A confirmed ConfigLog applies only successive verified entries. While that
// same object advances, normal compaction may bury the prior pin. A replacement
// log needs positive ancestry and a retained contradictory pin always refuses.
func memberDeviceConfigContinues(log *ConfigLog, state *ConfigState, previousLog *ConfigLog, previousPin *bridge.AuthPin) bool {
	if state.OnChain(previousPin) {
		return true
	}
	position := previousPin.GetVersion()
	if log != previousLog || state.n <= position || state.chainsFrom <= position {
		return false
	}
	for _, base := range state.basePins {
		if base.n == position {
			return false
		}
	}
	return true
}

// A fresh capture of the member's scope that advances this review, ErrMemberDeviceScopeUnavailable otherwise.
func (self *MemberDeviceScope) read(ctx context.Context) (*MemberTeamScope, error) {
	if self.Retired() {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	current, err := self.capture(ctx, self.memberId)
	if err != nil || ctx.Err() != nil || !self.advance(current) {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	return current, nil
}

// Moves the review's pin to current when it is the same enrollment on the same chain; anything else retires it. An
// earlier sample neither publishes nor retires.
func (self *MemberDeviceScope) advance(current *MemberTeamScope) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.retired {
		return false
	}
	opening := self.opening
	if !self.sameAdmission(current.state) ||
		!opening.owner.matches(current.owner) || opening.generation != current.generation ||
		opening.instanceChanged != current.instanceChanged || opening.network != current.network ||
		opening.keychain != current.keychain || opening.identityHash != current.identityHash ||
		opening.follower != current.follower || opening.followerChanged != current.followerChanged ||
		opening.client != current.client || opening.authority != current.authority || opening.authorityEpoch != current.authorityEpoch {
		self.retired = true
		return false
	}
	// A concurrent read may have sampled an earlier state. It cannot publish, and
	// it does not supersede a later proof on the same chain.
	if current.state.n < self.pin.GetVersion() {
		return false
	}
	if !memberDeviceConfigContinues(current.log, current.state, self.log, self.pin) {
		self.retired = true
		return false
	}
	self.pin = current.state.Pin()
	self.log = current.log
	return true
}

// Whether source is still current, complete and covered, without waiting on a busy follower.
func memberDeviceSourceCurrent(source *MemberTeamScope) bool {
	if !source.client.followLock.TryLock() {
		return false
	}
	defer source.client.followLock.Unlock()
	return memberDeviceSourceCurrentWithFollowLock(source)
}

// The same check with the client's followLock held.
func memberDeviceSourceCurrentWithFollowLock(source *MemberTeamScope) bool {
	client := source.client
	if source.log.rowsOnly || client.starting.Load() != nil || !source.Current() {
		return false
	}
	host := source.host
	if !host.stateLock.TryLock() {
		return false
	}
	ready := memberDeviceEnrollmentReady(host.lifecycle.state)
	host.stateLock.Unlock()
	if !ready || !client.stateLock.TryLock() {
		return false
	}
	defer client.stateLock.Unlock()
	// A verified prefix is not the whole log: only a follow's terminal page at this exact state covers it, so a page
	// budget stop, a failed next page or a tip named past it withholds the read without retiring the actor.
	return client.withheldSince.IsZero() && max(client.hinted, client.floor.GetVersion()) <= source.state.n &&
		client.coveredWithLock(source.log, source.state)
}

// Whether the lifecycle lets an enrolled device read: offline or online.
func memberDeviceEnrollmentReady(state SidecarState) bool {
	return state == SidecarStateOffline || state == SidecarStateOnline
}

// The exact offers returned to one reader. Its acting-device marker is also present when there are no other devices.
type MemberDeviceInventory struct {
	scope   *MemberDeviceScope
	source  *MemberTeamScope
	devices []MemberDevice
	offers  map[Id]memberDeviceAdmission
}

// Reads the opening member's inventory from one verified config state.
func (self *MemberDeviceScope) Devices(ctx context.Context) (*MemberDeviceInventory, error) {
	source, err := self.read(ctx)
	if err != nil {
		return nil, err
	}
	state, actingSidecarId := source.state, self.ActingSidecarId()
	inventory := &MemberDeviceInventory{
		scope: self, source: source, offers: make(map[Id]memberDeviceAdmission),
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	names := source.host.deviceNames()
	authority := &memberDevicePreviewAuthority{ConfigAuthority: source.authority, log: source.log}
	for _, id := range state.SidecarIds() {
		row := state.SidecarRow(id)
		member, untagged := configRowMember(row)
		if !untagged || member != self.memberId {
			continue
		}
		admission, ok := memberDeviceAdmissionOf(state, id, self.memberId)
		if !ok {
			return nil, ErrMemberDeviceScopeUnavailable
		}
		device := MemberDevice{
			SidecarId:    id,
			Name:         names[id],
			This:         id == actingSidecarId,
			ReadOnly:     configRowReadOnly(row),
			Ephemeral:    row.GetEphemeral(),
			CanApprove:   acl.ApprovalCapable(id),
			State:        memberDeviceState(&AclSidecar{Row: row}, state.Suspended(id)),
			RevokeReason: memberDeviceRevokeReason(row),

			KeepsFilesFrom: deviceKeepsFromTime(authority, id),
		}
		if admittedMillis := row.GetAdmittedTimeMs(); admittedMillis > 0 {
			device.AdmittedAt = time.UnixMilli(admittedMillis)
		}
		if !device.This {
			inventory.offers[id] = admission
		}
		inventory.devices = append(inventory.devices, device)
	}
	slices.SortFunc(inventory.devices, func(a, b MemberDevice) int {
		if a.This != b.This {
			if a.This {
				return -1
			}
			return 1
		}
		if order := cmp.Compare(inventory.offers[a.SidecarId].position, inventory.offers[b.SidecarId].position); order != 0 {
			return order
		}
		return a.SidecarId.Cmp(b.SidecarId)
	})
	if !inventory.Current() || ctx.Err() != nil {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	return inventory, nil
}

// A copy of this inventory. Current checks its publication pin.
func (self *MemberDeviceInventory) Devices() []MemberDevice {
	return slices.Clone(self.devices)
}

// Whether this inventory's source is still current at publication.
func (self *MemberDeviceInventory) Current() bool {
	return self != nil && !self.scope.Retired() && memberDeviceSourceCurrent(self.source)
}

// The exact ordered plan from one preview, with its requesting scope, offered admission, cutoff and optional keys.
type MemberDeviceReview struct {
	scope          *MemberDeviceScope
	source         *MemberTeamScope
	targetId       Id
	target         memberDeviceAdmission
	lostAt         time.Time
	requestedSince uint64
	derivation     *deviceRevokeDerivation
	refusal        error
}

// A preview of one of the exact offered devices at the current verified state. A preview refusal is bound to the same
// source as a successful preview.
func (self *MemberDeviceInventory) PreviewRevoke(ctx context.Context, targetId Id, reason string, lostAt time.Time, sinceN uint64) (*MemberDeviceReview, error) {
	review, err := self.previewRevoke(ctx, targetId, reason, lostAt, sinceN)
	if err == nil && review.derivation != nil && review.derivation.signsRevoke {
		// past the follower's lock, which no request to api holds; Current judges the review as it is published
		review.derivation.plan.SignOut = self.scope.opening.host.deviceSignOut(ctx, review.source.state, targetId, reason)
	}
	return review, err
}

// PreviewRevoke's review as the log gives it.
func (self *MemberDeviceInventory) previewRevoke(ctx context.Context, targetId Id, reason string, lostAt time.Time, sinceN uint64) (*MemberDeviceReview, error) {
	if self == nil || self.scope == nil {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	scope := self.scope
	source, err := scope.read(ctx)
	if err != nil {
		return nil, err
	}
	if !memberDeviceConfigContinues(source.log, source.state, self.source.log, self.source.state.Pin()) ||
		!source.client.followLock.TryLock() {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	defer source.client.followLock.Unlock()
	if !memberDeviceSourceCurrentWithFollowLock(source) {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	offered, found := self.offers[targetId]
	target, sameMember := memberDeviceAdmissionOf(source.state, targetId, scope.memberId)
	review := &MemberDeviceReview{
		scope: scope, source: source, targetId: targetId, target: offered, lostAt: lostAt, requestedSince: sinceN,
	}
	switch {
	case targetId == scope.ActingSidecarId():
		review.refusal = &DeviceRevokeError{Code: DeviceRevokeCodeSelf}
	case !found || !sameMember:
		review.refusal = &DeviceRevokeError{Code: DeviceRevokeCodeNotOwn}
	case target != offered:
		review.refusal = &DeviceRevokeError{Code: DeviceRevokeCodeStale}
	default:
		authority := &memberDevicePreviewAuthority{ConfigAuthority: source.authority, log: source.log}
		review.derivation, review.refusal = authority.preview(scope.opening.host, source.owner.identity, targetId, reason, lostAt, sinceN)
	}
	if ctx.Err() != nil || !review.matchesPlan() || !memberDeviceSourceCurrentWithFollowLock(source) {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	return review, nil
}

// Whether this preview's source is still current at publication.
func (self *MemberDeviceReview) Current() bool {
	return self != nil && !self.scope.Retired() && memberDeviceSourceCurrent(self.source)
}

// Whether the derived plan is the offered target's at the requested reason and cutoff, or a refusal stands instead.
func (self *MemberDeviceReview) matchesPlan() bool {
	if self.derivation == nil {
		return self.refusal != nil
	}
	plan := self.derivation.plan
	target, ok := memberDeviceAdmissionOf(self.source.state, plan.SidecarId, self.scope.memberId)
	if !ok || target != self.target || plan.SidecarId != self.targetId || plan.SidecarId == self.scope.ActingSidecarId() {
		return false
	}
	switch plan.Reason {
	case DeviceRevokeLost:
		return self.lostAt.IsZero() && self.requestedSince == 0 && plan.SinceN == 0
	case DeviceRevokeCompromise:
		return !self.lostAt.IsZero() && plan.SinceN != 0 && (self.requestedSince == 0 || plan.SinceN == self.requestedSince)
	default:
		return false
	}
}

// A copy of the exact reviewed projection, or the verified refusal.
func (self *MemberDeviceReview) Plan() (*DeviceRevokePlan, error) {
	if self == nil || self.source == nil {
		return nil, ErrMemberDeviceScopeUnavailable
	}
	if self.refusal != nil {
		if refusal, ok := self.refusal.(*DeviceRevokeError); ok {
			copied := *refusal
			return nil, &copied
		}
		return nil, self.refusal
	}
	plan := *self.derivation.plan
	plan.Items = slices.Clone(plan.Items)
	for i := range plan.Items {
		plan.Items[i].Id = slices.Clone(plan.Items[i].Id)
	}
	return &plan, nil
}

// The installed authority and the retained entry times at its one tip. The
// follower lock pins the source throughout derivation and both time reads.
type memberDevicePreviewAuthority struct {
	*ConfigAuthority
	log *ConfigLog
}

// api's time for retained entry n, false for one not retained.
func (self *memberDevicePreviewAuthority) EntryTime(n uint64) (time.Time, bool) {
	if kept := self.log.keptEntry(n); kept != nil {
		return time.UnixMilli(kept.entry.GetTimeMs()), true
	}
	return time.Time{}, false
}

// The first retained entry at or after lostAt and its time: the cutoff a compromise proposes.
func (self *memberDevicePreviewAuthority) ProposedSince(lostAt time.Time) (uint64, time.Time, bool) {
	for _, kept := range self.log.kept {
		if lostAt.UnixMilli() <= kept.entry.GetTimeMs() {
			return kept.n, time.UnixMilli(kept.entry.GetTimeMs()), true
		}
	}
	return 0, time.Time{}, false
}

// The plan for targetId, refusing the reason's wrong cutoff fields and a loss the retained prefix cannot place.
func (self *memberDevicePreviewAuthority) preview(host *Sidecar, identity *SidecarIdentity,
	targetId Id, reason string, lostAt time.Time, sinceN uint64) (*deviceRevokeDerivation, error) {
	switch reason {
	case DeviceRevokeLost:
		if !lostAt.IsZero() || sinceN != 0 {
			return nil, &DeviceRevokeError{Code: DeviceRevokeCodeSince}
		}
	case DeviceRevokeCompromise:
		if lostAt.IsZero() || host.clock.Now().Before(lostAt) {
			return nil, &DeviceRevokeError{Code: DeviceRevokeCodeSince}
		}
		// If the retained prefix begins later than the loss, it cannot prove
		// which entry first followed that time.
		if len(self.log.kept) != 0 && self.log.keptFrom > 1 {
			first := self.log.kept[0].entry.GetTimeMs()
			if lostAt.UnixMilli() <= first {
				return nil, ErrMemberDeviceScopeUnavailable
			}
		}
	}
	return host.deriveDeviceRevoke(self, identity, targetId, reason, lostAt, sinceN, false)
}
