//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http && !sidecar_page

// The daemon alone owns the unattended passes (QD-2135). Attach at
// enrollment, never from a read-only screen. The network registration
// and the authenticated generation have independent lifetimes.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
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
	// Whether the last whole directory a pass read names this device
	// as an enclave's keeper. A failed read leaves it as it was.
	keeps atomic.Bool

	// Held while the record of keeps is read or written.
	recordLock sync.Mutex
	// This component's part of the network's keychain, from the first
	// generation on.
	secrets SidecarSecrets
	// The record as it stands there, nil for none, once recordKnown.
	recorded    []byte
	recordKnown bool
	// A pass of this run told what it keeps, which stands over the record.
	told bool
	// The enclaves that name this device, as the last whole read had them.
	kept []*EnclaveKept

	// The generation whose first pass looked for an appointment that rests
	// on nothing any more. The holder of passLock's.
	lookedGeneration int64
}

// The record in the keychain of the enclaves that name this device as
// their keeper, a JSON list of EnclaveKept, absent for none. A computer that starts again with no network, as after a power
// cut, reads no settings until that is back. Without the record it would
// lock its keychain ten minutes later, and keep nothing from then on.
const daemonEnclaveKeeperRecordName = "keeps"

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

// A generation observer with no exposed operations, and one record of its
// own (daemonEnclaveKeeperRecordName).
func (self *daemonEnclaveKeeper) Name() string { return "enclave-keeper" }

// A keeper watches through the night, with nobody at its computer, so
// the daemon neither locks its keychain nor idles out while an enclave
// names this device. Every daemon hosts this component, so its mere
// presence holds nothing. A device that is out of its network keeps
// nothing, whatever it read last.
func (self *daemonEnclaveKeeper) Active() bool {
	return self.keeps.Load() && self.ctx.Err() == nil && !self.device.out()
}

// Takes up what an earlier run of the daemon recorded, until a pass of
// this one can tell.
func (self *daemonEnclaveKeeper) recall(secrets SidecarSecrets) {
	self.recordLock.Lock()
	defer self.recordLock.Unlock()
	self.secrets = secrets
	if secrets == nil || self.told || self.recordKnown {
		return
	}
	record, err := secrets.Get(daemonEnclaveKeeperRecordName)
	if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return
	}
	self.recorded, self.recordKnown = record, true
	self.keeps.Store(err == nil)
	if err == nil && json.Unmarshal(record, &self.kept) != nil {
		// it keeps, and the next whole read names what
		self.kept = nil
	}
}

// Takes what a pass read and records a change of it. A record that is not
// written is tried again at the next pass.
func (self *daemonEnclaveKeeper) setKept(kept []*EnclaveKept) {
	for _, enclave := range kept {
		enclave.NetworkId = self.network
	}
	sortEnclavesKept(kept)
	self.recordLock.Lock()
	defer self.recordLock.Unlock()
	self.told = true
	self.kept = kept
	self.keeps.Store(0 < len(kept))
	var record []byte
	if 0 < len(kept) {
		var err error
		if record, err = json.Marshal(kept); err != nil {
			return
		}
	}
	if self.secrets == nil || self.recordKnown && bytes.Equal(self.recorded, record) {
		return
	}
	var err error
	if record != nil {
		err = self.secrets.Put(daemonEnclaveKeeperRecordName, record)
	} else {
		err = self.secrets.Delete(daemonEnclaveKeeperRecordName)
	}
	self.recorded, self.recordKnown = record, err == nil
}

// The enclaves the last whole read named, of an earlier run too.
func (self *daemonEnclaveKeeper) remembered() []*EnclaveKept {
	self.recordLock.Lock()
	defer self.recordLock.Unlock()
	return slices.Clone(self.kept)
}

// Ends an appointment that nothing shows this device fit for any more: its
// designation was retired by another device or while this one could not
// write, or its unit is gone since `ur uninstall-daemon` with no network.
// Looks at a generation's first pass and then only while an enclave names
// it, so a daemon that keeps nothing reads nothing more.
func (self *daemonEnclaveKeeper) endUnfit(ctx context.Context, generation int64) {
	if self.lookedGeneration == generation && !self.keeps.Load() {
		return
	}
	settings, err := self.device.EnclaveKeeperSettings()
	if err != nil {
		return
	}
	// the position before the judgment, which then holds for it
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return
	}
	stays, err := settings.stays(nil)
	if err != nil || stays {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, settings.local.store.settings.KeeperEndTimeout)
	defer cancel()
	kept, err := settings.kept(ctx)
	if err != nil {
		return
	}
	left, _ := settings.endKept(ctx, kept, state.Pin().GetVersion())
	if 0 < len(kept) {
		self.device.log.Infof("[enclave]nothing shows this device to be always on any more: of %d appointments as a keeper %d stand", len(kept), len(left))
	}
	self.setKept(left)
	self.lookedGeneration = generation
}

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
	self.recall(env.Secrets)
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
		// A credit wakes a fresh review, and so does a suspension, whose stops the review records. The unsigned hint
		// grants no authority.
		account := ComputeAccountState(event.Outcome)
		moved := event.Kind == SidecarEventComputeLow && (account.CanPay() || account == ComputeAccountStateSuspended)
		if (event.Kind == SidecarEventState || moved) && event.Generation == identity.Generation {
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
	return err == nil && self.stands(state, expected) && self.ctx.Err() == nil && ctx.Err() == nil
}

// Whether the verified state lets this device keep an enclave: enclaves
// are on, and it is a member's own device, neither suspended nor parked.
func (self *daemonEnclaveKeeper) stands(state *ConfigState, expected *SidecarIdentity) bool {
	if state == nil || state.NetworkId() != self.network ||
		!state.AuthFeatureOn(AuthFeatureEnclaves) || state.Suspended(expected.SidecarId) || state.Parked(expected.SidecarId) {
		return false
	}
	row, ok := state.standingSidecar(expected.SidecarId, self.device.clock.Now().UnixMilli())
	member, ordinary := configRowMember(row)
	if !ok || !ordinary || member == (Id{}) || configRowEnclave(row) {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl != nil && acl.ConfigSigner(expected.SidecarId, member)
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
		// Being offline says nothing of the settings. A verified state
		// that refuses this device ends its keeping.
		if state, err := self.device.verifiedConfigState(); err == nil && !self.stands(state, identity) {
			self.setKept(nil)
		}
		return
	}
	self.endUnfit(ctx, identity.Generation)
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
	_ = lifecycle.Housekeep(self.housekeeping(ctx, live, &count))
	self.idle.Store(count == 0)
}

// The witness of one pass, whose claims and answer are this keeper's. count takes how many enclaves a directory read
// whole holds.
func (self *daemonEnclaveKeeper) housekeeping(ctx context.Context, live func() bool, count *int) context.Context {
	return context.WithValue(ctx, enclaveHousekeepKey{}, &enclaveHousekeepProof{live: live, claim: self.claim, count: count, release: self.release, keeps: self.setKept})
}

// Revoke and start are separate effects on one incarnation. Hold an
// uncertain one for the lifetime of this registration, and only that:
// a start that surely started nothing is released, or a refusal of the
// moment, such as no free machine, would leave the enclave down until ur
// starts again. The host still has to reconcile its durable operation
// proof across registrations.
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

// Gives back target's claimed start. The caller owns passLock, as claim's.
func (self *daemonEnclaveKeeper) release(target EnclaveLifecycleTarget) {
	if old, ok := self.attempts[target.EnclaveId]; ok && old.target == target {
		old.launch = false
		self.attempts[target.EnclaveId] = old
	}
}
