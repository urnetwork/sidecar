//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The measured indexer's only two roles (QD-2175). Health says both
// implementations are alive on this enrollment. Each request still needs
// its separate designation, policy, keys and current serving authority.
package sidecar

import (
	"context"
	"net/netip"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// One boot binds a single incarnation and generation. Neither the
// receiver nor the dispatcher migrates to a replacement client.
type enclaveIndexerHost struct {
	running   *Sidecar
	identity  *SidecarIdentity
	enclaveId Id
	ctx       context.Context
	cancel    context.CancelFunc

	stateLock  sync.Mutex
	attachment *SidecarEnv
	mailUp     func() bool
	searchUp   func() bool
	stopped    bool
	workers    sync.WaitGroup
}

// Derives the role from the boot and this Sidecar's own verified state.
func newEnclaveIndexerHost(ctx context.Context, running *Sidecar, joined *EnclaveGuestJoined, address netip.Addr) (*enclaveIndexerHost, error) {
	if running == nil || ctx.Err() != nil || joined == nil || joined.SidecarId == (Id{}) ||
		!address.Is4() || address.IsUnspecified() || address.IsMulticast() || address.IsLoopback() ||
		joined.Bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER || joined.Bootstrap.GetIncarnation() == 0 {
		return nil, ErrEnclaveDaemonUnavailable
	}
	identity := running.Identity()
	if identity == nil || identity.Generation <= 0 || identity.ClientId == (Id{}) || identity.SidecarId != joined.SidecarId {
		return nil, ErrEnclaveDaemonUnavailable
	}
	networkId, err := IdFromBytes(joined.Bootstrap.GetNetworkId())
	if err != nil || networkId == (Id{}) || networkId != identity.NetworkId {
		return nil, ErrEnclaveDaemonUnavailable
	}
	enclaveId, err := IdFromBytes(joined.Bootstrap.GetEnclaveId())
	if err != nil || enclaveId == (Id{}) {
		return nil, ErrEnclaveDaemonUnavailable
	}
	lifetime, cancel := context.WithCancel(ctx)
	host := &enclaveIndexerHost{running: running, identity: identity, enclaveId: enclaveId, ctx: lifetime, cancel: cancel}
	if _, err := host.admission(); err != nil {
		cancel()
		return nil, err
	}
	return host, nil
}

// Requires a live, unexpired indexer of this exact network and enclave.
// The bootstrap's sidecar_id is the provisioner, not the new guest.
func (self *enclaveIndexerHost) admission() (*ConfigState, error) {
	running := self.running
	if self.ctx.Err() != nil || running.isClosed() || running.instance == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	status, _ := running.instance.State()
	current := running.currentIdentity()
	networkId := running.NetworkId()
	if status != SidecarInstanceOpen || current == nil || !current.equal(self.identity) || networkId == nil || *networkId != current.NetworkId {
		return nil, ErrEnclaveDaemonUnavailable
	}
	follower := running.ConfigFollower()
	authority, ok := running.authority().(*ConfigAuthority)
	if !ok || authority == nil || authority.client == nil || follower == nil || follower.Client() != authority.client || !running.Admitted() {
		return nil, ErrEnclaveDaemonUnavailable
	}
	state, err := running.enclaveDaemonState()
	if err != nil || authority.client.State() != state || state.NetworkId() != current.NetworkId || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, ErrEnclaveDaemonUnavailable
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	now := max(state.timeMs, running.clock.Now().UnixMilli())
	row, standing := state.standingSidecar(current.SidecarId, now)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || admission.Agents || row.GetNotAfter() <= now || row.GetEphemeral() || configRowReadOnly(row) ||
		admission.EnclaveTagId != EnclaveIdTagAtom(self.enclaveId) || acl.Suspended(current.SidecarId) ||
		!state.IdentityKeyMatches(current.SidecarId, current.IdentityPublicKey) {
		return nil, ErrEnclaveDaemonUnavailable
	}
	return state, nil
}

// The same limits determine which store actually serves. A Community island
// and an unstarted network store cannot supply this service.
func (self *enclaveIndexerHost) storageReady(state *ConfigState) bool {
	limits, ok := self.running.StorageLimits()
	if !ok {
		return false
	}
	mode, holder, _ := self.running.knownStorageModeAndHolder()
	switch limits.Tier {
	case "pro", "team":
		return mode == StorageModeHosted
	case storageTierCommunity:
		id := self.identity.SidecarId
		if mode != StorageModeNetwork || holder == nil || *holder != id || state.teamNetwork() ||
			state.SidecarRow(id).GetCapabilities()&configCapabilityPersistentDisk == 0 {
			return false
		}
		store, ok := state.StoreIndexer()
		storage := self.running.storageComponent()
		return ok && store.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK && store.SidecarId == id &&
			storage != nil && storage.Service() != nil
	}
	return false
}

// Starts only the network socket registrar and the indexer's two services.
// The daemon has already checked the canonical bootstrap against its bytes.
func (self *Sidecar) StartEnclaveIndexer(ctx context.Context, joined *EnclaveGuestJoined, address netip.Addr) (*EnclaveDaemonIndexer, error) {
	host, err := newEnclaveIndexerHost(ctx, self, joined, address)
	if err != nil {
		return nil, err
	}
	removeGate, err := host.installGate()
	if err != nil {
		host.Close()
		return nil, err
	}
	sockets, err := self.NewSocketComponent(host.ctx)
	if err != nil {
		host.Close()
		removeGate()
		return nil, err
	}
	removeSockets, err := self.AddComponent(sockets)
	if err != nil {
		host.Close()
		sockets.Close()
		removeGate()
		return nil, err
	}
	remove, err := self.AddComponent(host)
	if err != nil {
		host.Close()
		removeSockets()
		removeGate()
		return nil, err
	}
	service := &EnclaveDaemonService{Done: host.ctx.Done(), Close: func() {
		host.cancel()
		remove()
		removeSockets()
		removeGate()
	}}
	return &EnclaveDaemonIndexer{Service: service, Health: host.health}, nil
}

// Installs the approval gate the receiver's smtp listen goes through (I-8), which refuses every outward act where no
// gate stands. The network's standing grants pass it, and nothing here decides for a person. A gate the host installed
// stays. The caller cancels the host before it calls the answered removal, which waits for the inbox's poll.
func (self *enclaveIndexerHost) installGate() (func(), error) {
	follower := self.running.ConfigFollower()
	if follower == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	engine, client := follower.StandingPolicy()
	if client == nil {
		return nil, ErrEnclaveDaemonUnavailable
	}
	sources := &ApprovalGateSources{States: func() (ApprovalStates, error) { return follower.ApprovalStates(client) }}
	if engine != nil {
		sources.Grants = engine
		sources.Activations = NewAclGrantActivations(engine, client)
	}
	gate, remove, err := self.running.InstallApprovalGateIfAbsent(sources)
	if err != nil {
		return nil, err
	}
	if gate == nil {
		return func() {}, nil
	}
	if _, err := gate.Reconcile(self.ctx); err != nil {
		remove()
		return nil, err
	}
	var polling sync.WaitGroup
	polling.Go(func() { gate.Inbox().Run(self.ctx) })
	return func() {
		polling.Wait()
		remove()
	}, nil
}

// Occupy the mail role so the general client cannot start beside us.
func (self *enclaveIndexerHost) Name() string {
	return mailComponentName
}

// Starts one worker per service outside the Sidecar run loop.
func (self *enclaveIndexerHost) Attach(env *SidecarEnv) error {
	if env == nil || env.Identity == nil || env.Ctx == nil || env.Ctx.Err() != nil || env.SidecarApi == nil ||
		env.Subprotocol == nil || !env.Identity.equal(self.identity) {
		self.cancel()
		return ErrEnclaveDaemonUnavailable
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.attachment != nil || self.stopped || self.ctx.Err() != nil {
		self.cancel()
		return ErrEnclaveDaemonUnavailable
	}
	self.attachment = env
	context.AfterFunc(env.Ctx, self.cancel)
	self.workers.Add(2)
	go self.listen(env)
	go self.search(env)
	return nil
}

// Withdrawal precedes joining either service. Close also works before Attach.
func (self *enclaveIndexerHost) Close() {
	self.stateLock.Lock()
	self.stopped = true
	self.cancel()
	self.stateLock.Unlock()
	self.workers.Wait()
}

// Evidence never opens a service or asks a remote API.
func (self *enclaveIndexerHost) health() (bool, bool) {
	self.stateLock.Lock()
	env, mail, search := self.attachment, self.mailUp, self.searchUp
	self.stateLock.Unlock()
	if env == nil || env.Ctx.Err() != nil || !self.live() {
		return false, false
	}
	mailReady, searchReady := mail != nil && mail(), search != nil && search()
	if env.Ctx.Err() != nil || !self.live() {
		return false, false
	}
	return mailReady, searchReady
}

// No offline or island fallback when a dependency goes away.
func (self *enclaveIndexerHost) live() bool {
	state, err := self.admission()
	evs := self.running.EvsClient()
	if err != nil || !self.storageReady(state) || evs == nil || evs.NetworkId() != self.identity.NetworkId {
		return false
	}
	self.stateLock.Lock()
	env := self.attachment
	self.stateLock.Unlock()
	return env != nil && env.Ctx.Err() == nil && self.ctx.Err() == nil
}
