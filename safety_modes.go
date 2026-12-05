//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
)

const (
	safetyApprovalModeAuto     = "auto"
	safetyApprovalModeAsk      = "ask"
	safetyApprovalDisclosureId = "approvals:auto"
)

// SafetyApprovalSettings is the member's stored preference and disclosure status. A device's readiness to make
// automatic decisions also depends on its runtime and the network's policy.
type SafetyApprovalSettings struct {
	// The stored preference, or auto when the member's config holds no approvals key.
	Preference string
	// The version of approvals:auto in the currently verified policy.
	DisclosureVersion uint32
	// The member's config acknowledges that exact version.
	Acknowledged bool
}

// SafetyApprovalSettings reads the member's preference and acknowledgment through this Sidecar's already-open native
// replica. The answer is a read-only snapshot. An unavailable or superseded scope returns no settings.
func (self *Sidecar) SafetyApprovalSettings(ctx context.Context) (*SafetyApprovalSettings, error) {
	if self.isClosed() {
		return nil, ErrSidecarClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	registry, err := self.ComputeDisclosureRegistry()
	if err != nil {
		return nil, err
	}
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil, err
	}
	scope, err := self.safetyApprovalScope()
	if err != nil {
		return nil, err
	}
	policy, version, err := safetyApprovalDisclosure(gate, registry)
	if err != nil {
		return nil, err
	}
	place, _, err := store.place()
	if err != nil {
		return nil, err
	}
	if !scope.owns(place) {
		return nil, ErrHarnessConfigUnavailable
	}

	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopReplica := context.AfterFunc(scope.replica.ctx, cancel)
	defer stopReplica()
	stopOwner := context.AfterFunc(self.ctx, cancel)
	defer stopOwner()
	bindingMatches := func() bool {
		if !self.enrollLock.TryLock() {
			return false
		}
		defer self.enrollLock.Unlock()
		return self.safetyApprovalBindingMatches(scope.identity)
	}()
	if !bindingMatches {
		return nil, ErrHarnessConfigUnavailable
	}
	if err := self.checkSafetyApprovalScope(scope); err != nil {
		return nil, err
	}
	if err := readCtx.Err(); err != nil {
		return nil, err
	}
	config, readErr := store.readAt(readCtx, place)
	var settings *SafetyApprovalSettings
	if readErr == nil {
		settings, readErr = readSafetyApprovalSettings(config, version)
	}
	if current, scopeErr := self.safetyApprovalScope(); scopeErr != nil {
		return nil, scopeErr
	} else if current != scope {
		return nil, ErrHarnessConfigUnavailable
	}
	// Exclude binding changes from this final check through the local policy judgment and return.
	if !self.enrollLock.TryLock() {
		return nil, ErrHarnessConfigUnavailable
	}
	defer self.enrollLock.Unlock()
	if !self.safetyApprovalBindingMatches(scope.identity) {
		return nil, ErrHarnessConfigUnavailable
	}
	currentPolicy, currentVersion, err := safetyApprovalDisclosure(gate, registry)
	if scopeErr := self.checkSafetyApprovalScope(scope); scopeErr != nil {
		return nil, scopeErr
	}
	if err := readCtx.Err(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if policy != currentPolicy || version != currentVersion {
		return nil, ErrDisclosureChanged
	}
	return settings, readErr
}

// safetyApprovalScope holds the lifetime and verified config that own one vault read.
type safetyApprovalScope struct {
	replica          *MemberReplica
	identity         *SidecarIdentity
	client           *ConfigClient
	state            *ConfigState
	evs              *EvsClient
	authorityChanges uint64
	instanceChanged  <-chan struct{}
	followerChanged  <-chan struct{}
}

// ended reports an observed lifetime change, including a lock followed by an unlock on the same instance.
func (self safetyApprovalScope) ended() bool {
	select {
	case <-self.instanceChanged:
		return true
	case <-self.followerChanged:
		return true
	case <-self.replica.ctx.Done():
		return true
	default:
		return false
	}
}

// safetyApprovalScope takes a live native replica and its current installed authority. It holds no locks over the
// vault read. The same scope must still own the result when it returns.
func (self *Sidecar) safetyApprovalScope() (safetyApprovalScope, error) {
	if self.isClosed() {
		return safetyApprovalScope{}, ErrSidecarClosed
	}
	if self.ctx == nil || self.instance == nil {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	replica := self.MemberReplica()
	if replica == nil || replica.follower == nil {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	instanceState, instanceChanged := self.instance.State()
	followerState, followerChanged := replica.follower.state.Get()
	if instanceState != SidecarInstanceOpen || followerState != SidecarConfigFollowerStanding {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	identity := self.safetyApprovalIdentity()
	if identity == nil || replica.identity.NetworkId != identity.NetworkId ||
		replica.identity.SidecarId != identity.SidecarId || replica.identity.ClientId != identity.ClientId ||
		replica.identity.Generation != identity.Generation {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	client := replica.Config()
	evs := replica.Evs()
	if client == nil || evs == nil || evs.NetworkId() != identity.NetworkId || client.Fork() != nil {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	state := client.State()
	authority, changes := func() (*ConfigAuthority, uint64) {
		self.authorities.stateLock.Lock()
		defer self.authorities.stateLock.Unlock()
		authority, _ := self.authorities.authority.(*ConfigAuthority)
		return authority, self.authorities.changes
	}()
	if authority == nil || authority.client != client || state == nil || state.NetworkId() != identity.NetworkId {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	return safetyApprovalScope{
		replica: replica, identity: identity, client: client, state: state, evs: evs, authorityChanges: changes,
		instanceChanged: instanceChanged, followerChanged: followerChanged,
	}, nil
}

// checkSafetyApprovalScope rechecks the in-memory owner and authority after potentially blocking lookups.
func (self *Sidecar) checkSafetyApprovalScope(scope safetyApprovalScope) error {
	self.stateLock.Lock()
	closed := self.closed
	sameIdentity := self.identity == scope.identity && self.networkId != nil && *self.networkId == scope.identity.NetworkId
	self.stateLock.Unlock()
	if closed || self.ctx.Err() != nil {
		return ErrSidecarClosed
	}
	if !sameIdentity || scope.ended() || scope.client.Fork() != nil || scope.client.State() != scope.state {
		return ErrHarnessConfigUnavailable
	}
	self.authorities.stateLock.Lock()
	defer self.authorities.stateLock.Unlock()
	if self.authorities.changes != scope.authorityChanges {
		return ErrHarnessConfigUnavailable
	}
	return nil
}

// safetyApprovalIdentity samples the live identity. Replacing it installs a different immutable value.
func (self *Sidecar) safetyApprovalIdentity() *SidecarIdentity {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.identity == nil || self.networkId == nil || self.identity.NetworkId != *self.networkId {
		return nil
	}
	return self.identity
}

// safetyApprovalBindingMatches checks the committed binding while the caller holds enrollLock.
func (self *Sidecar) safetyApprovalBindingMatches(identity *SidecarIdentity) bool {
	if identity.Generation <= 0 || self.BoundGeneration() != identity.Generation {
		return false
	}
	row, ok := self.networkRecordOf(identity.NetworkId)
	return ok && !row.ReplaceRequired && row.SidecarId == identity.SidecarId && row.ClientId == identity.ClientId &&
		(row.Generation == 0 || row.Generation == identity.Generation)
}

// owns checks the authority and EVS client selected by MemberHarnessConfig before the file is read.
func (self safetyApprovalScope) owns(place *memberHarnessConfigPlace) bool {
	if place == nil || place.sidecarId != self.identity.SidecarId {
		return false
	}
	authority, ok := place.authority.(*memberHarnessConfigStateAuthority)
	vault, hasVault := place.vault.(*EvsRepo)
	return ok && authority.state == self.state && authority.ConfigWriter(place.sidecarId, place.memberId) &&
		hasVault && vault.Client() == self.evs && vault.RepoId() == place.vaultId
}

// safetyApprovalDisclosure reads the versioned disclosure under a current verified policy without requesting a
// policy refresh. The registry must use that same policy.
func safetyApprovalDisclosure(gate *ComputePolicyGate, registry *ComputeDisclosureRegistry) (uint64, uint32, error) {
	disclosure, err := registry.Disclosure(safetyApprovalDisclosureId)
	if err != nil {
		return 0, 0, err
	}
	now, state := gate.store.judged()
	policy := state.newest
	if policy == nil || !now.Before(gate.policyNotAfter(policy, state.acceptedMs)) {
		return 0, 0, ErrComputePolicyNotCurrent
	}
	if disclosure.PolicyVersion != policy.Version || state.highestSeen != policy.Version ||
		!disclosure.Asks || disclosure.Version() == 0 {
		return 0, 0, ErrComputeDisclosurePolicyUnavailable
	}
	return policy.Version, disclosure.Version(), nil
}

// readSafetyApprovalSettings reads the preference and the personal acknowledgment out of the same file version.
func readSafetyApprovalSettings(config *MemberHarnessConfigRead, version uint32) (*SafetyApprovalSettings, error) {
	if config.Source == MemberHarnessConfigSourceUnreadable || config.Gap != "" {
		return nil, ErrHarnessConfigUnreadable
	}
	preference := safetyApprovalModeAuto
	if raw, present := config.Key("approvals"); present {
		object, err := parseHarnessJsonObject(raw, 0, len(raw))
		if err != nil || len(object.members) != 1 || object.members[0].key != "mode" {
			return nil, fmt.Errorf("%w: approvals needs one mode", ErrHarnessConfigUnreadable)
		}
		field := object.members[0]
		var mode string
		if err := json.Unmarshal(raw[field.valueStart:field.valueEnd], &mode); err != nil ||
			(mode != safetyApprovalModeAsk && mode != safetyApprovalModeAuto) {
			return nil, fmt.Errorf("%w: approvals mode must be ask or auto", ErrHarnessConfigUnreadable)
		}
		preference = mode
	}
	ack := readComputeDisclosureAcks(config)
	return &SafetyApprovalSettings{
		Preference: preference, DisclosureVersion: version,
		Acknowledged: ack.Gap == "" && ack.Versions[safetyApprovalDisclosureId] == version,
	}, nil
}
