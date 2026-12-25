//go:build !js && !ios && !android && !sdk_mobile_bind

// The idle rule and indexer retirement (§5.8, §7.9, D-CORE-9, D-TEAM-27, owner decision 150; CORE-M2-09). An
// auto-spawned daemon exits once idle, unless something keeps it up: a hosted Sidecar's component that serves, mail,
// sockets, bridge or the keeper an enclave names (daemon_enclave_keeper.go), which it asks through the optional
// SidecarActiveComponent, never a list of names, a socket forward or a live share the daemon holds itself, or a hosted
// device the network stands as an indexer (§7.9's IndexerSet). An indexer runs from its unit, which `ur indexer add`
// installs if absent, and a unit-run daemon never idles out at all.
//
// The same rule, and the same local requests, say when the instance's keychain locks itself (ServeKeychain; owner
// decision 284).
//
// uninstall-daemon first retires the device's designations: IndexerSet{retire} for each, which the subject itself
// may sign (§7.9), confirmed by the person on /dev/tty, never through MCP (D-CORE-13). A retire that cannot land stops
// the uninstall and says why, since a designation left standing lists a dead indexer. A Community store indexer's
// store designation is no retire at all: retiring it is the store's move (§11.12), so RetireIndexer refuses while one
// stands (ErrStorageStoreHeld) and uninstall-daemon refuses until the move completes (D-CORE-23; storage-daemon-migrate).
//
// A storage job the person started through the daemon, an export or a migration's run (daemon_storage_migrate.go),
// keeps the daemon up until it ends, as a component that serves does.

package sidecar

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether something keeps this Sidecar's daemon up: a component that serves, or its device standing as an indexer.
func (self *Sidecar) Busy() bool {
	return self.busyWith() != ""
}

// What keeps this Sidecar's daemon up, a component's name or the indexer's standing, "" for nothing.
func (self *Sidecar) busyWith() string {
	if leg, ok := self.leg.(interface{ activeComponentName() string }); ok {
		if name := leg.activeComponentName(); name != "" {
			return name
		}
	}
	if designations, _ := self.IndexerDesignations(); 0 < len(designations) {
		return "indexer"
	}
	return ""
}

// This device holds a Community network's store under its store designation, which goes only with the store's move
// (`ur storage migrate`; D-CORE-23): RetireIndexer's refusal, before anything is signed. Its text names no id (I-13).
var ErrStorageStoreHeld = errors.New("storage: this device holds the network's store, which goes only with the store's move (ur storage migrate)")

// The designations naming this device that stand, from the verified state, each with its scope and whether it holds the
// store: none before enrollment or from an authority that answers none, and ErrSidecarActNoAuthority with no verified
// state installed, which a caller never reads as none.
func (self *Sidecar) IndexerDesignations() ([]SidecarIndexerDesignation, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, nil
	}
	authority := self.authority()
	if authority == nil || authority.Pin() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	indexers, ok := authority.(SidecarIndexerAuthority)
	if !ok {
		return nil, nil
	}
	return indexers.IndexerDesignations(identity.SidecarId), nil
}

// Retires every designation naming this device, one IndexerSet{retire} each in one act, as the person confirmed it
// (D-CORE-13). Answers how many it retired, zero when none stands. ErrSidecarActNoAuthority with no verified state,
// so a designation it cannot see is never taken as none; ErrSidecarNoIdentity before enrollment; ErrStorageStoreHeld,
// with nothing signed, while a store designation stands on Community or on a tier not known yet; the act's refusal or
// ErrSidecarActPending when they cannot land.
func (self *Sidecar) RetireIndexer(ctx context.Context) (int, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return 0, ErrSidecarNoIdentity
	}
	authority := self.authority()
	if authority == nil || authority.Pin() == nil {
		return 0, ErrSidecarActNoAuthority
	}
	designations, err := self.IndexerDesignations()
	if err != nil || len(designations) == 0 {
		return 0, err
	}
	if self.storeDesignationHolds(designations) {
		return 0, ErrStorageStoreHeld
	}
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return 0, err
	}
	scopes := []protocol.IndexerScope{}
	for _, designation := range designations {
		scopes = append(scopes, designation.Scope)
		err := act.Add(bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
			SidecarId: identity.SidecarId.Bytes(),
			Scope:     designation.Scope,
			Retire:    true,
		})
		if err != nil {
			return 0, err
		}
	}
	pins, err := act.Run(ctx, nil)
	if err != nil {
		return 0, err
	}
	self.endRetiredEnclaveKeeping(ctx, pins, scopes...)
	return len(designations), nil
}

// Whether a designation naming this device holds a Community network's store (storeDesignationHolds), which
// uninstall-daemon reads before it retires anything: ErrSidecarActNoAuthority with no verified state, which a caller
// never reads as none.
func (self *Sidecar) HoldsStoreDesignation() (bool, error) {
	designations, err := self.IndexerDesignations()
	if err != nil {
		return false, err
	}
	return self.storeDesignationHolds(designations), nil
}

// Whether one of designations holds a store: a store designation where the store is local, Community's or Pro's, or on
// a tier not known yet, which is never read as hosted. A compute plan and a Team keep the hosted store, so a store bit
// there holds nothing (§48.11).
func (self *Sidecar) storeDesignationHolds(designations []SidecarIndexerDesignation) bool {
	for _, designation := range designations {
		if !designation.Store {
			continue
		}
		if limits, known := self.StorageLimits(); !known || storageLimitsStoreTier(limits) == storageTierCommunity {
			return true
		}
	}
	return false
}

// Whether the daemon exits now (§5.8): it was spawned by a ur, not run from its unit; IdleExitTimeout is set; no
// session is open and none has made a request for that long; and nothing keeps it busy.
func (self *Daemon) ShouldIdleExit() bool {
	idleAt, idle := self.idleAt()
	return idle && !self.clock.Now().Before(idleAt) && !self.busy()
}

// When the daemon will have been idle for IdleExitTimeout, and whether it may idle out at all: false for a unit-run
// daemon, with no timeout, with a session open or during a cloud create.
func (self *Daemon) idleAt() (time.Time, bool) {
	timeout := self.settings.Local.IdleExitTimeout
	if !self.settings.AutoSpawned || timeout <= 0 {
		return time.Time{}, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(self.sessions) || 0 < self.cloudCreateCount {
		return time.Time{}, false
	}
	return self.lastActivity.Add(timeout), true
}

// Has instance, whose keychain every hosted network reads through, lock and open by this daemon's requests (owner decision
// 284): it locks once no local request came or was being answered for its AutoLockTimeout, never while the daemon is
// busy, and the next request opens it again where a key store holds U. unlockMethod is the method that opens it by a
// pass, and judges that pass itself.
func (self *Daemon) ServeKeychain(instance *SidecarInstance, unlockMethod string) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.keychain, self.keychainUnlockMethod = instance, unlockMethod
	}()
	// what last held the lock off, told once and not again each timeout; the instance asks from one goroutine
	heldBy := ""
	instance.SetAutoLockRule(&SidecarAutoLockRule{
		LastRequest: self.lastRequest,
		Busy: func() bool {
			with := self.busyWith()
			if with != "" && with != heldBy {
				self.log.Infof("[keys]no auto-lock while the daemon is busy: %s", with)
			}
			heldBy = with
			return with != ""
		},
	})
	go self.awaitKeyStore(instance)
}

// Reads the key store again each StoreRetryInterval while it is locked or failed, so an instance whose key store the
// person unlocks once the daemon runs, as a desktop's keyring after an automatic sign-in, opens with nothing asked of ur
// and nothing restarted (D-CORE-15: once the store unlocks, the host calls Unlock(nil)).
func (self *Daemon) awaitKeyStore(instance *SidecarInstance) {
	for {
		refusal, changed := instance.StoreRefusal()
		var retry <-chan time.Time
		if refusal != SidecarKeyStoreOk {
			retry = self.clock.After(instance.settings.StoreRetryInterval)
		}
		select {
		case <-self.ctx.Done():
			return
		case <-changed:
		case <-retry:
			self.reopenKeychain("")
		}
	}
}

// The last time the daemon was asked for anything: now, while it answers a request or runs the steps of a confirmed cloud
// create, which read the keychain for as long as they take.
func (self *Daemon) lastRequest() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.answeringCount || 0 < self.cloudCreateCount {
		return self.clock.Now()
	}
	return self.lastActivity
}

// Counts a request as being answered until the returned function is called, from when idle time runs: the push of a long
// history or a file of gigabytes takes longer than AutoLockTimeout.
func (self *Daemon) answerRequest() func() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.answeringCount += 1
	}()
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.answeringCount -= 1
		self.lastActivity = self.clock.Now()
	}
}

// Opens a keychain that locked itself, or whose key store was locked or failed, before a request that reads it runs, and
// waits for the hosted Sidecars to see it, so the request finds none of them locked.
func (self *Daemon) reopenKeychain(method string) {
	keychain, unlockMethod := func() (*SidecarInstance, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.keychain, self.keychainUnlockMethod
	}()
	if keychain == nil || method != "" && method == unlockMethod || !keychain.Reopen() {
		return
	}
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.Local.RequestTimeout)
	defer cancel()
	for _, network := range self.Sidecars() {
		network.Sidecar.awaitUnlockReconciled(ctx)
	}
}

// Notes what a session of another mode asks, an MCP call or a part of a git transfer. The idle loop needs no waking, since
// the open session holds it.
func (self *Daemon) noteStreamRequest() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.lastActivity = self.clock.Now()
	}()
	self.reopenKeychain("")
}

// Whether something keeps the daemon up: a hosted Sidecar's active component or indexer designation, a socket forward
// or a live share the daemon holds (daemon_socket.go), a storage job the person started (daemon_storage_migrate.go),
// or the host's own rule.
func (self *Daemon) busy() bool {
	return self.busyWith() != ""
}

// What keeps the daemon busy, in a word of its log, "" for nothing.
func (self *Daemon) busyWith() string {
	for _, network := range self.Sidecars() {
		if with := network.Sidecar.busyWith(); with != "" {
			return with
		}
	}
	switch {
	case self.socketsActive():
		return "socket forward"
	case self.storageJobsActive():
		return "storage job"
	case self.settings.Busy != nil && self.settings.Busy():
		return "local service"
	}
	return ""
}
