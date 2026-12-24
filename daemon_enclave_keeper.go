//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The daemon alone owns the unattended passes (QD-2135). Attach at
// enrollment, never from a read-only screen. The network registration
// and the authenticated generation have independent lifetimes.
package sidecar

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// One explicitly configured component per hosted network. A stale
// callback cannot operate on a later registration of the same device.
type daemonEnclaveKeeper struct {
	daemon   *Daemon
	device   *Sidecar
	network  Id
	ctx      context.Context
	cancel   context.CancelFunc
	remove   func()
	interval time.Duration
	passLock sync.Mutex
	attempts map[Id]daemonEnclaveAttempt
	// The passes to wait between two reads of a directory that holds no enclave: most members have none.
	idlePassCount int
	idle          atomic.Bool
}

// The caller holds the registry lock. This only registers a component.
// No provider lookup or settings read runs on the registration path.
func (self *Daemon) addEnclaveKeeperLocked(network Id, device *Sidecar) error {
	if device.settings == nil || device.settings.Enclave == nil {
		return nil
	}
	settings := device.settings.Enclave
	if settings.Client == nil || settings.Client.Provision == nil && !settings.Client.Rooms {
		return nil
	}
	if _, ok := device.leg.(*sidecarConnectLeg); !ok {
		// it runs no generation, so no pass could ever be due
		return nil
	}
	if self.closed || self.ctx == nil || self.ctx.Err() != nil || settings.UnreachableAfter <= 0 || device.clock == nil {
		return ErrDaemonRegistration
	}
	ctx, cancel := context.WithCancel(self.ctx)
	keeper := &daemonEnclaveKeeper{daemon: self, device: device, network: network, ctx: ctx, cancel: cancel, interval: settings.UnreachableAfter, idlePassCount: 12}
	remove, err := device.AddComponent(keeper)
	if err != nil {
		cancel()
		return err
	}
	keeper.remove = remove
	if self.enclaveKeepers == nil {
		self.enclaveKeepers = make(map[Id]daemonEnclaveRegistration)
	}
	self.enclaveKeepers[network] = keeper
	return nil
}

// A generation observer with no storage or exposed operations.
func (self *daemonEnclaveKeeper) Name() string { return "enclave-keeper" }

// The host cannot outlive either its daemon or its component.
func (self *daemonEnclaveKeeper) Close() { self.cancel() }

// Detach this exact component. A subsequent registration may already
// have been created by the time removal reaches the device.
func (self *daemonEnclaveKeeper) detach() { self.remove() }

// Do not install a loop for an absent identity or a substituted peer.
func (self *daemonEnclaveKeeper) Attach(env *SidecarEnv) error {
	if env == nil || env.Ctx == nil || env.Identity == nil || env.Identity.NetworkId != self.network ||
		env.Identity.Generation <= 0 || env.Identity.SidecarId == (Id{}) || env.Identity.ClientId == (Id{}) ||
		self.ctx.Err() != nil {
		return ErrDaemonRegistration
	}
	ctx, cancel := context.WithCancel(env.Ctx)
	stop := context.AfterFunc(self.ctx, cancel)
	identity := env.Identity.clone()
	wake := make(chan struct{}, 1)
	signal := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	unwatch := self.device.AddEventCallback(func(event SidecarEvent) {
		// A credit wakes a fresh review. The unsigned hint grants no authority.
		funded := event.Kind == SidecarEventComputeLow && ComputeAccountState(event.Outcome).CanPay()
		if (event.Kind == SidecarEventState || funded) && event.Generation == identity.Generation {
			signal()
		}
	})
	go func() {
		defer cancel()
		defer stop()
		defer unwatch()
		for ctx.Err() == nil {
			self.pass(ctx, identity)
			interval := self.interval
			if self.idle.Load() {
				interval *= time.Duration(self.idlePassCount)
			}
			stopTimer := self.device.clock.AfterFunc(interval, signal)
			select {
			case <-ctx.Done():
			case <-wake:
			}
			stopTimer()
		}
	}()
	return nil
}

// Authority is for this exact hosted generation. An online report,
// enrollment id or cached grant alone cannot prove it.
func (self *daemonEnclaveKeeper) current(ctx context.Context, expected *SidecarIdentity) bool {
	if ctx.Err() != nil || self.ctx.Err() != nil || expected == nil || expected.NetworkId != self.network {
		return false
	}
	self.daemon.stateLock.Lock()
	hosted := !self.daemon.closed && self.daemon.networkIdSidecars[self.network] == self.device &&
		self.daemon.enclaveKeepers[self.network] == self
	self.daemon.stateLock.Unlock()
	if !hosted {
		return false
	}
	identity := self.device.currentIdentity()
	if identity == nil || identity.NetworkId != expected.NetworkId || identity.SidecarId != expected.SidecarId ||
		identity.ClientId != expected.ClientId || identity.Generation != expected.Generation {
		return false
	}
	status := self.device.Status()
	if status.State != SidecarStateOnline || status.Generation != expected.Generation {
		return false
	}
	state, err := self.device.verifiedConfigState()
	if err != nil || state == nil || state.NetworkId() != self.network ||
		!state.AuthFeatureOn(AuthFeatureEnclaves) || state.Suspended(expected.SidecarId) || state.Parked(expected.SidecarId) {
		return false
	}
	row, ok := state.standingSidecar(expected.SidecarId, self.device.clock.Now().UnixMilli())
	member, ordinary := configRowMember(row)
	if !ok || !ordinary || member == (Id{}) || configRowEnclave(row) {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl != nil && acl.ConfigSigner(expected.SidecarId, member) && self.ctx.Err() == nil && ctx.Err() == nil
}

// One outstanding pass even when a previous generation has not drained.
// An unavailable host or incomplete listing performs no work. A wakeup
// never retries a mutation. Each pass needs a current observation.
func (self *daemonEnclaveKeeper) pass(ctx context.Context, identity *SidecarIdentity) {
	if !self.passLock.TryLock() {
		return
	}
	defer self.passLock.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	unwatch := self.device.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventState && (event.Generation != identity.Generation || event.State != SidecarStateOnline) ||
			event.Kind == SidecarEventMemberRemoved {
			cancel()
		}
	})
	defer unwatch()
	if !self.current(ctx, identity) {
		return
	}
	lifecycle, err := self.device.EnclaveLifecycle()
	if err != nil || lifecycle == nil || lifecycle.Sidecar != self.device || lifecycle.Keeper == nil {
		return
	}
	live := func() bool {
		if !self.current(ctx, identity) {
			return false
		}
		client, err := self.device.EnclaveClient()
		if err != nil || client == nil {
			return false
		}
		client.launchLock.Lock()
		defer client.launchLock.Unlock()
		return !client.closed && client.launch != nil && client.launch.lifecycle == lifecycle
	}
	// a directory that couldn't be read whole says nothing of how many it holds
	count := -1
	_ = lifecycle.Housekeep(context.WithValue(ctx, enclaveHousekeepKey{}, &enclaveHousekeepProof{live: live, claim: self.claim, count: &count}))
	self.idle.Store(count == 0)
}

// Revoke and start are separate effects on one incarnation. Hold an
// uncertain one for the lifetime of this registration. The host still
// has to reconcile its durable operation proof across registrations.
type daemonEnclaveAttempt struct {
	target EnclaveLifecycleTarget
	revoke bool
	launch bool
}

// The caller owns passLock. Discard old guards only after the signed
// settings have advanced to a strictly later incarnation.
func (self *daemonEnclaveKeeper) claim(target EnclaveLifecycleTarget, revoke bool) bool {
	if self.attempts == nil {
		self.attempts = make(map[Id]daemonEnclaveAttempt)
	}
	old := self.attempts[target.EnclaveId]
	if old.target != target {
		if old.target.Incarnation >= target.Incarnation {
			return false
		}
		old = daemonEnclaveAttempt{target: target}
	}
	if revoke {
		if old.revoke {
			return false
		}
		old.revoke = true
	} else {
		if old.launch {
			return false
		}
		old.launch = true
	}
	self.attempts[target.EnclaveId] = old
	return true
}
