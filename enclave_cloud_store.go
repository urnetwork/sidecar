//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// QD-2184. Only an admitted indexer can mount its own cloud volume. Opening
// a store on it separately requires a live Community network designation.
// The daemon and its keychain keep using their original memory instance.
package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/urnetwork/sidecar/protocol"
)

// The root-only volatile directory in the measured service unit.
const enclaveCloudRuntimeDirectory = "/run/ur-enclave"

// The measured indexer's storage starts closed. A failed mount or a
// replaced disk leaves the store unavailable for the rest of this boot.
type EnclaveCloudStore struct {
	bind    enclaveCloudMount
	started atomic.Bool
	disk    atomic.Pointer[enclaveCloudVolume]
	// a disk that holds the network's storage already, mounted before any log admits this computer (mountKept)
	kept atomic.Bool
	// a test's directory in the place of enclaveCloudRuntimeDirectory, for mountKept
	runtime string
}

// The host and mount observed at admission, before any store opened.
type enclaveCloudVolume struct {
	host      *enclaveIndexerHost
	directory string
	identity  os.FileInfo
	volume    func() (os.FileInfo, error)
	// the log's state as an Owner's device opened the disk with, until the follower's own takes over (reopenedState)
	reopened atomic.Pointer[ConfigState]
}

// The measured Linux image alone supplies the disk operation. The second
// result verifies the same device and mount options on each use.
type enclaveCloudMount func(context.Context, *EnclaveDataDiskPlan, string, func() bool) (func() (os.FileInfo, error), error)

// Bind the indexer's single volume after the authorized settings exchange.
// Refuse agents, broker launches and unverified profiles.
func (self *EnclaveCloudStore) Mount(ctx context.Context, running *Sidecar, bootstrap *protocol.EnclaveBootstrap) error {
	if self == nil {
		return ErrEnclaveDataDiskFailed
	}
	if err := self.mount(ctx, running, bootstrap, enclaveCloudRuntimeDirectory, self.bind); err != nil {
		return err
	}
	component := running.storageComponent()
	if component == nil || component.fs != self {
		return ErrEnclaveDataDiskFailed
	}
	// An approved designation may arrive only after the guest joins.
	go self.disk.Load().follow(component)
	return nil
}

// The indexer's one volume before it is mounted, for the enrolled identity and the network that bootstrap names.
func (self *EnclaveCloudStore) newVolume(ctx context.Context, running *Sidecar, bootstrap *protocol.EnclaveBootstrap, runtime string) (*enclaveCloudVolume, error) {
	if ctx.Err() != nil || running == nil ||
		!EnclaveCloudKnown(bootstrap.GetCloud()) || bootstrap.GetBrokerUrl() != "" || bootstrap.GetIncarnation() == 0 ||
		bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER || running.settings == nil || running.settings.Enclave == nil ||
		running.settings.Enclave.ReadinessPollInterval <= 0 {
		return nil, ErrEnclaveDataDiskFailed
	}
	component := running.storageComponent()
	identity := running.Identity()
	id, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil || id == (Id{}) || identity == nil || identity.Generation != 1 || identity.ClientId == (Id{}) ||
		component == nil || component.fs != self || component.engines == nil || component.appHost {
		return nil, ErrEnclaveDataDiskFailed
	}
	network, err := IdFromBytes(bootstrap.GetNetworkId())
	if err != nil || network == (Id{}) || identity.NetworkId != network {
		return nil, ErrEnclaveDataDiskFailed
	}
	return &enclaveCloudVolume{
		host:      &enclaveIndexerHost{running: running, identity: identity, ctx: ctx, enclaveId: id},
		directory: EnclaveDataDiskStoreDirectory(runtime, network),
	}, nil
}

// Refuse a changed enrollment before publishing the mounted root. A start that reopens a store mounts by mountKept alone.
func (self *EnclaveCloudStore) mount(ctx context.Context, running *Sidecar, bootstrap *protocol.EnclaveBootstrap, runtime string, mount enclaveCloudMount) error {
	if self == nil || mount == nil || ctx.Err() != nil || running == nil || bootstrap.GetReopensStore() || !self.started.CompareAndSwap(false, true) {
		return ErrEnclaveDataDiskFailed
	}
	volume, err := self.newVolume(ctx, running, bootstrap, runtime)
	if err != nil {
		return err
	}
	identity := volume.host.identity
	if running.CheckEnclaveCloudAdmission(ctx, bootstrap, identity.SidecarId) != nil || volume.admitted() == nil {
		return ErrEnclaveDataDiskFailed
	}
	plan, err := NewEnclaveDataDiskPlan(enclaveCloudDiskSettings(), bootstrap.GetCloud(), volume.directory)
	if err != nil {
		return err
	}
	probe, err := mount(ctx, plan, bootstrap.GetCloud(), func() bool {
		return running.CheckEnclaveCloudAdmission(ctx, bootstrap, identity.SidecarId) == nil && volume.admitted() != nil
	})
	if err != nil {
		return err
	}
	if probe == nil || running.CheckEnclaveCloudAdmission(ctx, bootstrap, identity.SidecarId) != nil || volume.admitted() == nil {
		return ErrEnclaveDataDiskFailed
	}
	volume.volume = probe
	volume.identity, err = probe()
	if err != nil || volume.identity == nil || !volume.identity.IsDir() || !volume.currentDisk() || volume.admitted() == nil {
		return ErrEnclaveDataDiskFailed
	}
	self.disk.Store(volume)
	return nil
}

// Neither a designation nor bit 4 can turn an agent into a store.
func (self *enclaveCloudVolume) admitted() *ConfigState {
	state, err := self.host.admission()
	if err != nil {
		// between an Owner's yes and the follower's first read of the log, which this very store serves
		if state = self.reopenedState(); state == nil {
			return nil
		}
	} else {
		self.reopened.Store(nil)
	}
	row := state.SidecarRow(self.host.identity.SidecarId)
	if row.GetCapabilities()&configCapabilityPersistentDisk == 0 || configRowStorePaired(row) {
		return nil
	}
	return state
}

// Keep the old root pinned. Never recreate a missing directory.
func (self *enclaveCloudVolume) currentDisk() bool {
	observed, err := self.volume()
	return err == nil && observed != nil && os.SameFile(self.identity, observed)
}

// Reconcile on the indexer's existing readiness cadence and at teardown.
// The access check itself never waits for the next poll.
func (self *enclaveCloudVolume) follow(component *storageComponent) {
	running, looked := self.host.running, false
	for {
		looked = looked || self.keepsGiving()
		component.reconcile()
		if self.host.ctx.Err() != nil || running.isClosed() {
			return
		}
		select {
		case <-self.host.ctx.Done():
		case <-running.ctx.Done():
			component.reconcile()
			return
		case <-running.clock.After(running.settings.Enclave.ReadinessPollInterval):
		}
	}
}

// Both the storage component and each request use the current role.
func (self *EnclaveCloudStore) indexerHolds(networkId Id) bool {
	volume := self.disk.Load()
	if volume == nil || volume.host.identity.NetworkId != networkId {
		return false
	}
	state := volume.admitted()
	// a Team's storage comes into no enclave. One that has it already goes on: closed, it would take the network's log along
	if state == nil || state.teamNetwork() && !volume.host.running.givesHeldStore() {
		return false
	}
	signed, ok := state.StoreIndexer()
	id := volume.host.identity.SidecarId
	if !ok || signed.Scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK || signed.NetworkId != networkId {
		return false
	}
	running := volume.host.running
	running.storage.stateLock.Lock()
	limits := running.storage.limits.limits
	selected := running.storage.limits.networkId
	local, _ := storageLimitsStoreLocal(limits)
	live := selected != nil && *selected == networkId && local
	running.storage.stateLock.Unlock()
	if !live {
		return false
	}
	mode, holder, _ := running.knownStorageModeAndHolder()
	if mode != StorageModeNetwork || holder == nil || !volume.currentDisk() || volume.admitted() != state {
		return false
	}
	if signed.SidecarId == id {
		return *holder == id
	}
	// another device was named: this one has the storage until that one has taken the log, and then gives it the rest
	return running.givesHeldStore()
}

// Open only the current store by its canonical name. Recheck the mount
// identity and the indexer's authority before returning the root.
func (self *EnclaveCloudStore) OpenStorageRoot(directory string) (StorageRoot, error) {
	volume := self.disk.Load()
	if volume == nil || directory != filepath.Base(volume.directory) || !self.indexerHolds(volume.host.identity.NetworkId) {
		return nil, ErrEnclaveDataDiskFailed
	}
	root, err := os.OpenRoot(volume.directory)
	if err != nil {
		return nil, ErrEnclaveDataDiskFailed
	}
	info, err := root.Stat(".")
	if err != nil || !os.SameFile(info, volume.identity) || !self.indexerHolds(volume.host.identity.NetworkId) {
		root.Close()
		return nil, ErrEnclaveDataDiskFailed
	}
	return &storageOsRoot{root: root}, nil
}

// Match the guest's first enrollment to its current signed role after
// accepting the maker's sealed settings. Permission to use a persistent
// disk alone never makes an agent an indexer.
func (self *Sidecar) CheckEnclaveCloudAdmission(ctx context.Context, boot *protocol.EnclaveBootstrap, guest Id) error {
	if self == nil || self.isClosed() || self.instance == nil || ctx.Err() != nil || guest == (Id{}) || !EnclaveCloudKnown(boot.GetCloud()) ||
		boot.GetBrokerUrl() != "" || boot.GetIncarnation() == 0 || !self.Admitted() {
		return ErrEnclaveDaemonUnavailable
	}
	current := self.currentIdentity()
	network, err := IdFromBytes(boot.GetNetworkId())
	if err != nil || network == (Id{}) || current == nil || current.NetworkId != network || current.SidecarId != guest || current.Generation != 1 || current.ClientId == (Id{}) {
		return ErrEnclaveDaemonUnavailable
	}
	id, err := IdFromBytes(boot.GetEnclaveId())
	if err != nil || id == (Id{}) {
		return ErrEnclaveDaemonUnavailable
	}
	maker, err := IdFromBytes(boot.GetSidecarId())
	if err != nil || maker == (Id{}) || maker == guest {
		return ErrEnclaveDaemonUnavailable
	}
	status, _ := self.instance.State()
	follower := self.ConfigFollower()
	authority, ok := self.authority().(*ConfigAuthority)
	if status != SidecarInstanceOpen || !ok || authority == nil || authority.client == nil || follower == nil || follower.Client() != authority.client {
		return ErrEnclaveDaemonUnavailable
	}
	state, err := self.enclaveDaemonState()
	if err != nil || state.NetworkId() != network || state != follower.VerifiedState() || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return ErrEnclaveDaemonUnavailable
	}
	now := max(state.timeMs, self.clock.Now().UnixMilli())
	row, standing := state.standingSidecar(guest, now)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || row.GetNotAfter() <= now || row.GetEphemeral() || configRowReadOnly(row) || configRowStorePaired(row) ||
		row.GetCapabilities()&configCapabilityPersistentDisk == 0 || admission.EnclaveTagId != EnclaveIdTagAtom(id) ||
		!state.IdentityKeyMatches(guest, current.IdentityPublicKey) {
		return ErrEnclaveDaemonUnavailable
	}
	acl, err := state.Acl()
	provisioner, standing := state.standingSidecar(maker, now)
	member, ok := configRowMember(provisioner)
	if err != nil || acl == nil || !standing || !ok || !configRowSigner(provisioner) || acl.Suspended(guest) || acl.Suspended(maker) {
		return ErrEnclaveDaemonUnavailable
	}
	switch boot.GetRole() {
	case protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER:
		if admission.Agents || !configRoleAdmitsMembers(state.Member(member).GetRole()) {
			return ErrEnclaveDaemonUnavailable
		}
	case protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS:
		if !admission.Agents || admission.MemberId != member || !acl.ConfigSigner(maker, member) {
			return ErrEnclaveDaemonUnavailable
		}
	default:
		return ErrEnclaveDaemonUnavailable
	}
	if after := self.currentIdentity(); after == nil || !current.equal(after) || self.ConfigFollower() != follower || follower.Client() != authority.client || authority.client.State() != state || authority.client.Fork() != nil || ctx.Err() != nil {
		return ErrEnclaveDaemonUnavailable
	}
	return nil
}
