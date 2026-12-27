//go:build !ios_extension && !sidecar_http

package sidecar

// Who may read a network's spend on this device (§9.10): the tools of compute_tools.go
// and the compute client's reads.

import (
	"bytes"
	"errors"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// compute_spend asked on a device that is not its person's consented one (Q-BAL-11).
var ErrComputeSpendNotConsentedDevice = errors.New("compute_spend answers only on your person's own device: an untagged device of " +
	"theirs, not an enclave, a CI runner, a server or a device a Delegation admitted")

// One verified permission projection and the installed credential that owns it.
type computeSpendPermission struct {
	owner    *Sidecar
	api      *SidecarApi
	identity *SidecarIdentity
	epoch    uint64

	authority *ConfigAuthority
	revision  uint64
	state     *ConfigState
	follower  *SidecarConfigFollower
}

// Captures the credential and the installed verified consent before client lookup.
func (self *Sidecar) captureComputeSpendPermission() (*computeSpendPermission, error) {
	if self == nil {
		return nil, ErrComputeSpendNotConsentedDevice
	}
	identity, api := self.currentIdentity(), self.computeApi()
	if identity == nil || api == nil {
		return nil, ErrComputeSpendNotConsentedDevice
	}
	_, epoch := api.currentBearer()
	self.authorities.stateLock.Lock()
	authority, _ := self.authorities.authority.(*ConfigAuthority)
	revision := self.authorities.changes
	self.authorities.stateLock.Unlock()
	if authority == nil || authority.client == nil {
		return nil, ErrComputeSpendNotConsentedDevice
	}
	// Keep the managed slot even after Closed. The authority can outlive that state change
	// during teardown. An owner with no managed follower can explicitly install a verified client.
	follower, _ := self.configFollower.Load().(*SidecarConfigFollower)
	state, _, ok := self.computeConfigHead()
	if !ok || state == nil || state.NetworkId() != identity.NetworkId ||
		!bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) {
		return nil, ErrComputeSpendNotConsentedDevice
	}
	row := state.SidecarRow(identity.SidecarId)
	member, memberDevice := configRowMember(row)
	if !memberDevice {
		return nil, ErrComputeSpendNotConsentedDevice
	}
	acl, err := state.Acl()
	if err != nil || !computeConsentedDeviceRow(row, acl.ConsentedFor(identity.SidecarId, member)) {
		return nil, ErrComputeSpendNotConsentedDevice
	}
	permission := &computeSpendPermission{
		owner: self, api: api, identity: identity, epoch: epoch,
		authority: authority, revision: revision, state: state, follower: follower,
	}
	_, currentEpoch := api.currentBearer()
	if permission.current(self, api, self.currentIdentity(), currentEpoch, false) != nil {
		return nil, ErrComputeSpendNotConsentedDevice
	}
	return permission, nil
}

// Nil while the permission stands, else why it does not. It compares published state only: checking the cached head and
// compiling its ACL happen before this check. A nonblocking check that meets a held lock is a *computeSpendCrossed.
func (self *computeSpendPermission) current(core *Sidecar, api *SidecarApi, identity *SidecarIdentity, epoch uint64, nonblocking bool) error {
	if self.owner != core || self.api != api || self.epoch != epoch || !computeSpendIdentityMatches(self.identity, identity) {
		return ErrComputeSpendNotConsentedDevice
	}
	client := self.authority.client
	if client.ctx == nil || client.ctx.Err() != nil || client.State() != self.state {
		return ErrComputeSpendNotConsentedDevice
	}
	if nonblocking {
		if err := tryComputeSpendForkFree(client); err != nil {
			return err
		}
	} else if client.Fork() != nil {
		return ErrComputeSpendNotConsentedDevice
	}
	if err := lockComputeSpendState(&core.authorities.stateLock, nonblocking); err != nil {
		return err
	}
	defer core.authorities.stateLock.Unlock()
	if core.authorities.authority != self.authority || core.authorities.changes != self.revision {
		return ErrComputeSpendNotConsentedDevice
	}
	follower, _ := core.configFollower.Load().(*SidecarConfigFollower)
	if follower != self.follower {
		return ErrComputeSpendNotConsentedDevice
	}
	if follower != nil {
		// refuseGenesis marks its fork before delivering the alarm and before withdrawing Standing.
		if err := lockComputeSpendState(&follower.stateLock, nonblocking); err != nil {
			return err
		}
		defer follower.stateLock.Unlock()
		if follower.genesisRefused || follower.client != client || follower.ctx == nil || follower.ctx.Err() != nil {
			return ErrComputeSpendNotConsentedDevice
		}
		if err := lockComputeSpendState(&follower.state.stateLock, nonblocking); err != nil {
			return err
		}
		defer follower.state.stateLock.Unlock()
		if follower.state.value != SidecarConfigFollowerStanding {
			return ErrComputeSpendNotConsentedDevice
		}
	}
	if client.State() != self.state || client.ctx.Err() != nil {
		return ErrComputeSpendNotConsentedDevice
	}
	return nil
}

// Tries once for a nonblocking check and waits for ordinary state reads.
func lockComputeSpendState(lock *sync.Mutex, nonblocking bool) error {
	if !nonblocking {
		lock.Lock()
	} else if !lock.TryLock() {
		return &computeSpendCrossed{lock: lock}
	}
	return nil
}

// The same held forks and re-derivations as ConfigClient.Fork, with no wait in final admission.
func tryComputeSpendForkFree(client *ConfigClient) error {
	for _, log := range []*ConfigLog{client.configLog.Load(), client.unconfirmed.Load()} {
		if log == nil {
			continue
		}
		if !log.stateLock.TryLock() {
			return &computeSpendCrossed{lock: &log.stateLock}
		}
		forked := log.fork != nil || log.rederive != nil
		log.stateLock.Unlock()
		if forked {
			return ErrComputeSpendNotConsentedDevice
		}
	}
	if client.stoppedAtStart() {
		return ErrComputeSpendNotConsentedDevice
	}
	return nil
}

// Whether row is its person's consented device, consented what the config's ACL says of it: admitted, live and
// unparked, under a member, untagged, neither an enclave incarnation, ephemeral nor Delegation-admitted, as the
// routes' ComputeApiCaller.ConsentedDevice holds the caller (handler/compute_caller.go).
func computeConsentedDeviceRow(row *bridge.SidecarRow, consented bool) bool {
	if row == nil || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 || len(row.GetMemberId()) == 0 || 0 < len(row.GetTagIds()) ||
		row.GetEphemeral() || 0 < len(row.GetDelegationId()) ||
		row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE) != 0 {
		return false
	}
	return consented
}
