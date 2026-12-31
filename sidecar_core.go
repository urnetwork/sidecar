// The Sidecar's lifecycle on every leg (§5.4, D-CORE-2): the run loop that NewSidecar starts, which alone starts and
// ends client generations, and the calls a host makes on a running Sidecar: Unlock, Status, AddEventCallback, Stats,
// Close and CloseAndWait. Nothing here names a connect type; each leg's NewSidecar brings its own sidecarLeg, the
// connect legs' client generations and components (sidecar_new_connect.go), and the sidecar_http leg its long-poll
// (CORE-M4-01).
//
// The run loop reads the instance's state and the network's keychain, and moves the machine of sidecar_state.go to
// match: a locked or failed store is Locked with the client torn down and the identity kept (§5.9), a lost one is
// Unenrolled(keystore_lost), and an open one with an enrolled identity and its token runs that identity's generation.
// A generation a confirmed rejection ended is not started again, since only a re-enrollment binds the next (D-CORE-8).
// It wakes on the instance's changes and on wake(), which an enrollment, a generation's end and a close raise, and
// never polls.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// A Sidecar closed, or closing: nothing more starts.
var ErrSidecarClosed = errors.New("sidecar closed")

// An app's admission fence. An admitted item can finish without the app admitting its successor.
type sidecarWorkBoundary interface {
	allowsItem() bool
	beginItem() (release func(), allowed bool)
	close()
}

// Optional admission of an instance-owned worker's next item.
type sidecarWorkWait func(context.Context) (release func(), err error)

// A worker with no app policy can proceed while its context is open.
func (self sidecarWorkWait) begin(ctx context.Context) (func(), error) {
	if self == nil {
		return func() {}, ctx.Err()
	}
	return self(ctx)
}

// The host's optional work admission fence.
func (self *Sidecar) workBoundaryOf() sidecarWorkBoundary {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.workBoundary
}

// Parks an instance-owned worker between items until the app can run and its client is installed. The worker keeps
// its local state between grants, and an admitted item can finish before the generation releases its token.
func (self *Sidecar) awaitWorkItem(ctx context.Context) (func(), error) {
	if self.isClosed() {
		return nil, ErrSidecarClosed
	}
	if boundary := self.workBoundaryOf(); boundary != nil {
		for ctx.Err() == nil && self.ctx.Err() == nil {
			_, wake := self.wakes.Get()
			if self.isClosed() {
				return nil, ErrSidecarClosed
			}
			generation, changed := self.runningGenerationNumber.Get()
			if generation != 0 {
				if finish, allowed := boundary.beginItem(); allowed {
					return finish, nil
				}
			}
			select {
			case <-ctx.Done():
			case <-self.ctx.Done():
			case <-wake:
			case <-changed:
			}
		}
		return nil, errors.Join(ctx.Err(), self.ctx.Err())
	}
	return func() {}, ctx.Err()
}

// ctx, ended too once the app no longer admits work: for an admitted item that can stop anywhere and go on in a later
// one, which then never keeps a paused app's generation. stop ends it and what follows the app for it, and is called in
// every case. A host with no app policy gives ctx its own cancel alone.
func (self *Sidecar) untilWorkPauses(ctx context.Context) (context.Context, context.CancelFunc) {
	itemCtx, cancel := context.WithCancel(ctx)
	boundary := self.workBoundaryOf()
	if boundary == nil {
		return itemCtx, cancel
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, wake := self.wakes.Get()
			if !boundary.allowsItem() {
				cancel()
				return
			}
			select {
			case <-itemCtx.Done():
				return
			case <-wake:
			}
		}
	}()
	return itemCtx, func() {
		cancel()
		<-done
	}
}

// Starts the run loop on what the leg's NewSidecar built, until ctx ends or cancel. networkId is the host store's, nil
// before enrollment. The compute components construct first, after the host's components and before the loop, so the
// loop's end cannot race them (compute_sidecar.go; none on the legs without compute).
func (self *Sidecar) start(ctx context.Context, cancel context.CancelFunc, instance *SidecarInstance, networkId *Id, leg sidecarLeg) {
	self.instance = instance
	self.leg = leg
	self.ctx = ctx
	self.cancel = cancel
	self.done = make(chan struct{})
	if networkId != nil {
		id := *networkId
		self.networkId = &id
	}
	self.startComputeComponents()
	removeBusyCheck := instance.addBusyCheck(self.Busy)
	go func() {
		defer removeBusyCheck()
		self.run()
	}()
}

// The indexer half of Busy, installed only on the legs a network can stand as an indexer (daemon_idle.go).
var sidecarIndexerBusy func(*Sidecar) bool

// Whether something here is at work: a component that serves, mail, sockets, the bridge or a harness with an open run,
// or this device standing as an indexer. It keeps the keychain open and a daemon up (§5.8, §5.9).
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
	if sidecarIndexerBusy != nil && sidecarIndexerBusy(self) {
		return "indexer"
	}
	return ""
}

// The harness of an open session that this device offers to the person's other devices, "" for none: Claude Code, Codex or
// a similar program that they started themselves. It keeps the keychain open (owner decision 1716). A daemon needs nothing of
// it to stay up, whose `ur mcp` session of that program already keeps it.
func (self *Sidecar) offeredHarness() string {
	for _, harness := range self.offeredHarnesses.Get() {
		if name := harness(); name != "" {
			return name
		}
	}
	return ""
}

// Whether something here is at work that the end of the process would cut short, an agent's turn: what an app asks before
// it quits. Mail that serves, and a session that only stands open, are none.
func (self *Sidecar) Working() bool {
	leg, ok := self.leg.(interface{ componentsWorking() bool })
	return ok && leg.componentsWorking()
}

// Asks the run loop to look again. Never blocks.
func (self *Sidecar) wake() {
	self.wakes.Update(func(count uint64) uint64 {
		return count + 1
	})
}

// The loop: subscribe to both sources of change, then act on what they show, until the Sidecar closes. On the way out
// it ends the generation and closes every component, the compute components in reverse before the host's, then closes
// done.
func (self *Sidecar) run() {
	defer close(self.done)
	defer self.closeRecordPinSession()
	defer func() {
		// Parent cancellation can also end the loop without a Close.
		// Join before generation, replica, component and pin teardown.
		self.joinRecordAttempt()
		if boundary := self.workBoundaryOf(); boundary != nil {
			boundary.close()
		}
		self.stopGeneration()
		self.memberReplicaLock.Lock()
		replica := self.memberReplica
		self.memberReplica = nil
		self.memberReplicaLock.Unlock()
		if replica != nil {
			replica.Close()
		}
		self.closeComputeComponents()
		if self.leg != nil {
			self.leg.close()
		}
	}()
	// D-TRUST-3's alarm runs at the start and each SyncRefetchInterval after
	hostStoreScan := self.clock.After(0)
	for {
		wakeCount, wakeChanged := self.wakes.Get()
		instanceState, instanceChanged := self.instance.State()
		if self.ctx.Err() != nil {
			return
		}
		self.reconciledInstanceState.Set("")
		bindingWaits := self.reconcile(instanceState)
		self.passes.Set(sidecarPass{wakeCount: wakeCount, instanceState: instanceState, bindingWaits: bindingWaits})
		if instanceState == SidecarInstanceOpen {
			self.resumeHarnessStores()
		}
		if !bindingWaits {
			self.reconciledInstanceState.Set(instanceState)
		}
		select {
		case <-self.ctx.Done():
			return
		case <-wakeChanged:
		case <-instanceChanged:
		case <-hostStoreScan:
			if boundary := self.workBoundaryOf(); boundary == nil || boundary.allowsItem() {
				self.alarmHostCredentialStores()
			}
			hostStoreScan = self.clock.After(self.settings.ProtocolSettings.SyncRefetchInterval)
		}
	}
}

// One pass of the run loop: the wakes and the instance's state it acted on.
type sidecarPass struct {
	wakeCount     uint64
	instanceState SidecarInstanceState
	// It could not judge a pending binding (reconcileOpen), so the loop has not settled: another pass follows by itself.
	bindingWaits bool
}

// Waits until the run loop has acted on everything it was told and on the instance as it is now. A Sidecar starts
// Locked, and an enrolled one of an opened instance passes through Unenrolled on its way to Offline, so a host that
// answers for it before this shows states that were never the person's.
func (self *Sidecar) WaitSettled(ctx context.Context) error {
	for {
		pass, passed := self.passes.Get()
		instanceState, instanceChanged := self.instance.State()
		if pass == (sidecarPass{wakeCount: self.wakes.Value(), instanceState: instanceState}) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.done:
			return ErrSidecarClosed
		case <-passed:
		case <-instanceChanged:
		}
	}
}

// Waits until this Sidecar holds its identity and answers it: at once where it does, at the unlock where its keychain
// was locked as it started, and once an enrollment or a pairing has landed. A part of a host that needs the identity
// waits here, whichever of these comes first. ErrSidecarClosed once the Sidecar has closed.
func (self *Sidecar) AwaitIdentity(ctx context.Context) (*SidecarIdentity, error) {
	for {
		// before the identity is read, so the pass that brings it is not missed
		_, passed := self.passes.Get()
		if identity := self.Identity(); identity != nil {
			return identity, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.done:
			return nil, ErrSidecarClosed
		case <-passed:
		}
	}
}

// The stores on this host holding a readable network credential (D-TRUST-3).
func (self *Sidecar) hostCredentialStores(mayAsk bool) []SidecarHostCredentialStore {
	if self.hostStores == nil {
		return nil
	}
	return self.hostStores(mayAsk)
}

// An enrolled sidecar's alarm while a store on this host holds a readable network credential: one credential_store
// event, naming no path or value (plan-CORE-host-store-refusal). By state, with no signal to wait for, so a host the
// releases cleaned stops alarming by itself.
func (self *Sidecar) alarmHostCredentialStores() {
	if self.currentIdentity() == nil {
		return
	}
	if stores := self.hostCredentialStores(false); 0 < len(stores) {
		self.log.Warningf("[sidecar]a URnetwork app or extension on this host holds a network credential")
		self.emitEvent(SidecarEvent{Kind: SidecarEventCredentialStore})
	}
}

// Moves the lifecycle to match the instance's state and the network's keychain. bindingWaits is reconcileOpen's. Runs on
// the run loop only.
func (self *Sidecar) reconcile(instanceState SidecarInstanceState) (bindingWaits bool) {
	previousState := func() SidecarInstanceState {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		previous := self.instanceState
		self.instanceState = instanceState
		if instanceState != SidecarInstanceOpen {
			self.keychainFailed = false
		}
		return previous
	}()
	switch instanceState {
	case SidecarInstanceOpen:
		// a store component serves before the first generation, so an island serves its Sidecar offline
		self.reconcileStoreOpen()
		bindingWaits = self.reconcileOpen()
	case SidecarInstanceLost:
		// D-CORE-15: only the pass, a recovery code or the person's confirmation goes on from here
		self.stopGeneration()
		self.leaveForUnenrolled(SidecarReasonKeystoreLost)
	case SidecarInstanceFailed:
		self.stopGeneration()
		self.enterLocked()
		if previousState != SidecarInstanceFailed {
			// §5.9's Failed: as Locked, and alarms
			self.emitEvent(SidecarEvent{Kind: SidecarEventRefused})
		}
	default:
		self.stopGeneration()
		self.enterLockedWithInstance()
	}
	if instanceState != SidecarInstanceOpen {
		self.reconcileStoreLocked()
	}
	return bindingWaits
}

// A leg whose components may serve from the instance's store with no generation (SidecarStoreComponent).
type sidecarStoreLeg interface {
	storeOpened(networkId Id)
	storeIdentified()
	storeLocked()
}

// The open instance's network, to the store components, once per Open transition and network: a network that changed
// meanwhile, as at a logout and a new enrollment, locks the old one's first. Runs on the run loop only.
func (self *Sidecar) reconcileStoreOpen() {
	leg, ok := self.leg.(sidecarStoreLeg)
	if !ok {
		return
	}
	networkId := self.enrolledNetworkId()
	opened := self.storage.openedFor
	if opened != nil && (networkId == nil || *opened != *networkId) {
		self.reconcileStoreLocked()
	}
	if networkId == nil || self.storage.openedFor != nil {
		return
	}
	self.storage.openedFor = networkId
	leg.storeOpened(*networkId)
}

// The device's identity, to the store components, once per Open transition and identity, and before a generation starts:
// what a component opened before the keychain was read could not know that this device is the one that holds the
// network's store, and only a limits answer looked again, which api never gives a device that is offline or whose
// account is closed. Runs on the run loop only.
func (self *Sidecar) reconcileStoreIdentity(sidecarId Id) {
	leg, ok := self.leg.(sidecarStoreLeg)
	if !ok || self.storage.openedFor == nil {
		return
	}
	if identified := self.storage.identifiedAs; identified != nil && *identified == sidecarId {
		return
	}
	self.storage.identifiedAs = &sidecarId
	leg.storeIdentified()
}

// The instance left Open: the store components close what they serve, after the generation ended. Runs on the run loop
// only.
func (self *Sidecar) reconcileStoreLocked() {
	if self.storage.openedFor == nil {
		return
	}
	self.storage.openedFor, self.storage.identifiedAs = nil, nil
	self.forgetStorageStateRecord()
	if leg, ok := self.leg.(sidecarStoreLeg); ok {
		leg.storeLocked()
	}
}

// The public identity and client sidecar.json has committed for the network.
func (self *Sidecar) networkRecordOf(networkId Id) (SidecarNetworkRecord, bool) {
	for _, record := range self.instance.Networks() {
		if record.NetworkId == networkId {
			return record, true
		}
	}
	return SidecarNetworkRecord{}, false
}

// The connect InstanceId sidecar.json keeps for the network, so a restart keeps the resident (§5.9).
func (self *Sidecar) connectInstanceIdOf(networkId Id) (Id, bool) {
	record, ok := self.networkRecordOf(networkId)
	return record.ConnectInstanceId, ok
}

// Points the sidecar at secrets and the identity they hold, nil for none. An identity equal to the installed one keeps
// the installed value: the run loop reads the keychain's identity again at every reconcile, and a read that sampled
// the identity (safetyApprovalScope, the browser's standing-instructions read) ends only when it changes.
func (self *Sidecar) setIdentity(secrets SidecarSecrets, identity *SidecarIdentity) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.setIdentityWithLock(secrets, identity)
}

// setIdentity for what a pass of the run loop read of networkId's keychain: false, with nothing set, where a logout has
// taken the Sidecar off that network since the pass began, so a read that ends late brings no signed-out identity back.
func (self *Sidecar) setIdentityOf(networkId Id, secrets SidecarSecrets, identity *SidecarIdentity) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.networkId == nil || *self.networkId != networkId {
		return false
	}
	self.setIdentityWithLock(secrets, identity)
	return true
}

// setIdentity's work, under stateLock.
func (self *Sidecar) setIdentityWithLock(secrets SidecarSecrets, identity *SidecarIdentity) {
	self.coreSecrets = secrets
	if identity == nil {
		self.identity = nil
		return
	}
	if self.identity != nil && self.identity.equal(identity) {
		return
	}
	self.identity = identity.clone()
}

// The state the machine is in.
func (self *Sidecar) lifecycleState() SidecarState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lifecycle.state
}

// Whether this device knows that it is out of its network: removed, or refused by the platform. One that is only away,
// even past its sign-in's end (expired), is not, and works on from what it holds (owner decision 816).
func (self *Sidecar) out() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch self.lifecycle.state {
	case SidecarStateRevoked:
		return true
	case SidecarStateUnenrolled:
		switch self.lifecycle.reason {
		case SidecarReasonParentLost, SidecarReasonRefused, SidecarReasonSessionEnded:
			return true
		}
	}
	return false
}

// The machine's generation.
func (self *Sidecar) lifecycleGeneration() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lifecycle.generation
}

// Locked, at the current generation: a lock or a store's failure, never a client's. Revoked stays.
func (self *Sidecar) enterLocked() {
	self.enterLockedBy(false)
}

// See enterLocked, for an instance that locked: the person did it, or the idle time. What reads the keychain can meet the
// lock before the run loop hears of it, and says the same.
func (self *Sidecar) enterLockedWithInstance() {
	self.enterLockedBy(!self.instance.personLocked.Load())
}

// See enterLocked. idle is whether the idle time locked it.
func (self *Sidecar) enterLockedBy(idle bool) {
	if state := self.lifecycleState(); state == SidecarStateLocked || state == SidecarStateRevoked {
		return
	}
	self.applyTransition(sidecarTransition{to: SidecarStateLocked, generation: self.lifecycleGeneration(), idle: idle})
}

// Unenrolled for reason at the current generation, Online dropping to Offline first, as its connection does.
// Revoked stays, and a reason already recorded stays unless a new one replaces it.
func (self *Sidecar) leaveForUnenrolled(reason SidecarStateReason) {
	var current sidecarLifecycle
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		current = self.lifecycle
	}()
	switch current.state {
	case SidecarStateRevoked:
		return
	case SidecarStateUnenrolled:
		if reason == "" || reason == current.reason {
			return
		}
	case SidecarStateOnline:
		self.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: current.generation})
	}
	self.applyTransition(sidecarTransition{to: SidecarStateUnenrolled, reason: reason, generation: current.generation})
}

// Opens U, which opens every network's keychain (§5.9): by the key store's wrap of U when passphrase is nil, else by
// the pass, which approves nothing. The Sidecar leaves Locked once its keychain reads; Status shows when. Answers
// the instance's own errors: ErrSidecarStoreLocked while the store is locked or a pass is needed,
// ErrSidecarStoreFailed, ErrSidecarKeystoreLost, ErrSidecarPassRefused and ErrSidecarPassLimited.
func (self *Sidecar) Unlock(passphrase []byte) error {
	if self.instance == nil {
		return ErrSidecarClosed
	}
	err := self.instance.Unlock(passphrase)
	self.wake()
	return err
}

// Unlock, for an app, whose person sees the state next: answers as Use does, once the Sidecar has left Locked or its run
// loop has left it there. Between the keychain's opening and that, Status still says Locked beside an identity that is
// read already, which an app shows as keys that can't be opened.
func (self *Sidecar) UnlockAndWait(ctx context.Context, passphrase []byte) error {
	if err := self.Unlock(passphrase); err != nil {
		return err
	}
	return self.awaitUnlocked(ctx)
}

// For what a person or a local request asks: counts as a use of the keychain, and opens one that the idle time closed, by
// the key store alone (§5.9's auto-lock). Answers once the Sidecar has left Locked or its run loop has left it there, or
// as ctx ends, with the instance's error while it stays shut, and with ErrSidecarStoreFailed where this network's own
// keychain fails (D-CORE-15). Nothing that runs by itself calls this.
func (self *Sidecar) Use(ctx context.Context) error {
	if self.instance == nil || self.isClosed() {
		return ErrSidecarClosed
	}
	if err := self.instance.Use(); err != nil {
		return err
	}
	if self.lifecycleState() != SidecarStateLocked {
		return nil
	}
	self.wake()
	return self.awaitUnlocked(ctx)
}

// Waits until the Sidecar has left Locked, or until the run loop has acted on all it was told and left it there, as it does
// where the network's keychain fails (lockFailedKeychain): the caller's own request says so then, and none of the person's,
// `ur status` above all, stands still for it.
func (self *Sidecar) awaitUnlocked(ctx context.Context) error {
	if self.done == nil {
		return self.instance.stateError()
	}
	for {
		pass, passed := self.passes.Get()
		instanceState, instanceChanged := self.instance.State()
		// read after the pass, which sets it
		state, stateChanged := self.state.Get()
		if state != SidecarStateLocked {
			return nil
		}
		if pass == (sidecarPass{wakeCount: self.wakes.Value(), instanceState: instanceState}) {
			if err := self.instance.stateError(); err != nil {
				return err
			}
			return fmt.Errorf("%w: this network's keychain does not open", ErrSidecarStoreFailed)
		}
		testHookBarrier("sidecar.await_unlocked.wait", "")
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.done:
			return ErrSidecarClosed
		case <-stateChanged:
		case <-passed:
		case <-instanceChanged:
		}
	}
}

// Keeps the keychain open over something the person started and watches, until release: an export, a restore, a move of
// storage, a file sent or saved. The idle time runs from its end. It needs progress: the work runs under the answered
// context and tells it each time it gets on (workProgressed), as every answer of a store does by itself, and one that
// doesn't for HoldProgressTimeout lets go. Not for what retries or resumes by itself, or no lock would last.
func (self *Sidecar) holdOpen(ctx context.Context) (held context.Context, release func()) {
	if self.instance == nil {
		return ctx, func() {}
	}
	return self.instance.HoldProgress(ctx)
}

// Counts as a use of an open keychain, and says whether it is one.
func (self *Sidecar) touchOpen() bool {
	if self.instance == nil {
		return true
	}
	self.instance.touchAsked()
	state, _ := self.instance.State()
	return state == SidecarInstanceOpen && self.lifecycleState() != SidecarStateLocked
}

// Waits for the client that the idle time ended and a use started again, so that what a person sends right after isn't
// refused as offline: at once when there is none to wait for, and one time only, since after ctx the network itself is
// what keeps it away.
func (self *Sidecar) AwaitResumed(ctx context.Context) {
	if !self.isResuming() {
		return
	}
	err := self.awaitState(ctx, func(state SidecarState) bool {
		return state != SidecarStateLocked && state != SidecarStateOffline
	})
	if err != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.resumes = false
	}
}

// Whether the client that the idle time ended is yet to come back.
func (self *Sidecar) isResuming() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.resumes
}

// Waits until the sidecar's state satisfies done, the context ends or the sidecar closes.
func (self *Sidecar) awaitState(ctx context.Context, done func(state SidecarState) bool) error {
	for {
		state, changed := self.state.Get()
		if done(state) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return ErrSidecarClosed
		case <-changed:
		}
	}
}

// Waits while the idle time has it locked, for what an app reads by itself: that is no use, and there is nothing to
// read. At once where it isn't, or where the person locked it.
func (self *Sidecar) AwaitUse(ctx context.Context) {
	self.awaitState(ctx, func(state SidecarState) bool {
		return state != SidecarStateLocked || !self.isIdleLocked()
	})
}

// Whether the sidecar stands locked for being idle.
func (self *Sidecar) isIdleLocked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.idleLockedWithLock()
}

// The same, for a caller that holds the state lock.
func (self *Sidecar) idleLockedWithLock() bool {
	return self.idleLocked && self.lifecycle.state == SidecarStateLocked && !self.instance.personLocked.Load()
}

// See SidecarStatus.Opening.
func (self *Sidecar) openingWithLock() bool {
	return self.lifecycle.state == SidecarStateLocked && self.instance != nil && self.done != nil &&
		self.instance.state.Value() == SidecarInstanceOpen && !self.keychainFailed
}

// The state, its reason, the bound client generation, and §6.4's witnessed_at and open UNVERIFIED pins, for `ur
// status` and §18.5's GetState.
//
// Offline and Online name their client generation. While a generation is running, Status names a replacement
// generation only after the run loop has ended its predecessor and installed its token and proof signer. A paused
// app reports a verified enrollment as Offline with its bound generation and has no running client.
// Short of a client, in Locked, Unenrolled and Revoked, the generation is the
// keychain's, which a binding may have moved past the last client's. BoundGeneration answers the keychain's at
// any time.
func (self *Sidecar) Status() SidecarStatus {
	status := func() SidecarStatus {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		status := SidecarStatus{
			State:      self.lifecycle.state,
			Reason:     self.lifecycle.reason,
			IdleLocked: self.idleLockedWithLock(),
			Opening:    self.openingWithLock(),
			Generation: self.lifecycle.generation,
		}
		switch status.State {
		case SidecarStateOffline, SidecarStateOnline:
			// the generation whose client is in that state
		default:
			if self.identity != nil && status.Generation < self.identity.Generation {
				status.Generation = self.identity.Generation
			}
		}
		return status
	}()
	self.fillHeadCheckStatus(&status)
	status.SecureUpdateDue = self.secureUpdateDue()
	status.ZoneWatchDegraded = self.dns.zoneWatchDegraded()
	status.CtWatchDegraded = self.tlsCt.degraded()
	status.IndexShare = self.indexShares.get()
	if status.State == SidecarStateOffline && self.leg != nil {
		status.DeviceLimitRetryAt, status.DeviceLimit = self.leg.deviceLimitHold()
	}
	if holds := self.recordHolds.Load(); holds != nil {
		status.RecordHolds = holds.list(self.settings.ClockOrReal().Now(), self.settings.Record)
	}
	return status
}

// Calls callback with each event from here on, until the answer is called (§5.4). See SidecarEventFunction for what
// a callback may do.
func (self *Sidecar) AddEventCallback(callback SidecarEventFunction) func() {
	return self.addQueuedEventCallback(func(event sidecarQueuedEvent) { callback(event.SidecarEvent) })
}

// The daemon also consumes the origin captured when the event was raised.
func (self *Sidecar) addQueuedEventCallback(callback func(sidecarQueuedEvent)) func() {
	callbackId := self.eventCallbacks.Add(callback)
	var once sync.Once
	return func() {
		once.Do(func() {
			self.eventCallbacks.Remove(callbackId)
		})
	}
}

// Only a stop request and exact completion cross into the host. Neither
// channel gives the host a handle to a writer or an opening binding.
type sidecarRecordShutdown struct {
	request chan struct{}
	done    <-chan struct{}
}

// The caller holds stateLock. Close can run inside a callback holding
// records or client locks. Do not acquire another lock or wait here.
func (self *Sidecar) requestRecordStopWithLock() <-chan struct{} {
	shutdown := self.recordShutdown
	if shutdown == nil {
		return nil
	}
	select {
	case <-shutdown.request:
	default:
		close(shutdown.request)
	}
	return shutdown.done
}

// Asks the record attempt to stop and waits until it has.
func (self *Sidecar) joinRecordAttempt() {
	self.stateLock.Lock()
	done := self.requestRecordStopWithLock()
	self.stateLock.Unlock()
	if done != nil {
		<-done
	}
}

// Stops the Sidecar without waiting: the run loop ends its generation and closes each component on its own
// goroutine. Safe to call from a callback and to call again. The instance is the host's, and stays open.
func (self *Sidecar) Close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		self.requestRecordStopWithLock()
	}()
	if self.cancel != nil {
		self.cancel()
	}
}

// Whether Close was called: the Sidecar runs nothing any more, and its host opens another one for the network.
func (self *Sidecar) Closed() bool {
	return self.isClosed()
}

// Gives open runs a chance to release their claims while still enrolled, and
// the record's entries and index files one to be pushed (record_index_flush.go), then closes and joins the generation and components until ctx ends.
// Never call this from a callback or component it would have to join.
func (self *Sidecar) CloseAndWait(ctx context.Context) error {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.closing {
			return false
		}
		self.closing = true
		return true
	}()
	// Later callers join the same shutdown. Their cancellation ends only
	// their own wait. A direct Close still interrupts the drain.
	if first {
		if self.ctx != nil && self.ctx.Err() == nil && ctx.Err() == nil {
			self.drainHarnessClaims(ctx)
			// after the runs, whose ends their logs and index files carry too, and while the generation still pushes
			self.flushRecord(ctx)
		}
		self.Close()
	}
	if self.done == nil {
		return nil
	}
	select {
	case <-self.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Whether shutdown has begun and new work must be refused.
func (self *Sidecar) isClosed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closing || self.closed
}

// The network this sidecar is enrolled in, a copy, or nil before enrollment and after a logout.
func (self *Sidecar) NetworkId() *Id {
	return self.enrolledNetworkId()
}

// The network this sidecar is enrolled in, a copy, or nil.
func (self *Sidecar) enrolledNetworkId() *Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.networkId == nil {
		return nil
	}
	id := *self.networkId
	return &id
}
