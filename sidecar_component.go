//go:build !sidecar_http

// §5.4's components: evs, sockets, mail, bridge and tls each run on a Sidecar's client generations through one seam.
// A component attaches to each generation with its own SidecarEnv, whose Ctx ends with the generation, whose Secrets
// and Store are its own namespace of the network's keychain and its own sealed directory (§5.9's <component>/), and
// whose queue is its own: complete envelopes a source's worker hands on wait there with zero wait on the way in,
// dropped and counted when full (D-CORE-3). Attach runs outside every lock (connect/CODESTYLE.md:234), on the run
// loop, so it returns promptly and starts its own goroutines on Ctx.
//
// These name connect types, so they are on connect legs only: the sidecar_http leg runs no component (§18.10).

package sidecar

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"sync"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a component name may not be: the core's own namespace and class names (§5.9), the index cache's file class and
// directory among them.
var sidecarReservedComponentNames = []string{sidecarCoreSecretsNamespace, keychainRecordsClass, sidecarSubprotocolStoreName,
	SidecarSearchFileClass}

// One of a Sidecar's components (§5.4).
type SidecarComponent interface {
	// "evs", "sockets", "mail", "bridge", "tls": a seal class's form ([a-z0-9-], not starting with -), unique
	// among the Sidecar's components, naming its keychain namespace and its directory.
	Name() string
	// Starts the component's part of one client generation. Called once per generation, outside every lock;
	// returns promptly, and anything it starts ends with env.Ctx. An error detaches the component from this
	// generation only.
	Attach(env *SidecarEnv) error
	// Ends the component for good: at the Sidecar's close, after its last generation, or at its removal.
	Close()
}

// Optional beside SidecarComponent: whether the component keeps its daemon from idling out, as mail, sockets and bridge
// do while they serve (§5.8). The daemon's idle rule asks each component this, never a list of names
// (daemon_idle.go). A component without it keeps nothing up.
type SidecarActiveComponent interface {
	// Whether it serves now. Called from the daemon's idle loop: it must not block.
	Active() bool
}

// Optional beside SidecarComponent: whether the component is at work that the end of the process would cut short. It is
// less than SidecarActiveComponent, which mail and an open session are without doing anything. A component without it
// has none.
type SidecarWorkingComponent interface {
	// Whether it works now. It must not block.
	Working() bool
}

// Optional beside SidecarComponent: a component that serves from the instance's store itself, before and apart from any
// client generation, as the storage component serves the store this device holds, so an island serves its own Sidecar
// offline (§5.4's Storage; D-CORE-21). The run loop calls Opened once the instance is open and the Sidecar names its
// network, before that open's first generation starts, and Locked once the instance leaves Open, after the
// generation has ended; each Open transition calls Opened again. Both run on the run loop, outside every lock, and
// return promptly: what Opened starts ends at Locked or Close.
type SidecarStoreComponent interface {
	Opened(env *SidecarStoreEnv)
	Locked()
}

// Optional beside SidecarStoreComponent: a component whose store depends on which device this is, as the network store does
// on the device its log designates. At a process's first Open the keychain is not read yet, so Opened runs while the
// Sidecar names its network and no identity. The run loop calls Identified once it read the identity, after Opened and
// before that open's first generation starts, under Opened's rules.
type SidecarStoreIdentityComponent interface {
	Identified()
}

// What a SidecarStoreComponent's Opened gets: the network the open instance holds, with no client, token or key.
type SidecarStoreEnv struct {
	NetworkId Id
	Log       Logger
}

// Calls each listed SidecarStoreComponent's Opened, in the order they were added.
func (self *sidecarConnectLeg) storeOpened(networkId Id) {
	for _, component := range self.componentList() {
		if storeComponent, ok := component.(SidecarStoreComponent); ok {
			testHookBarrier("sidecar.store_opened.before", component.Name())
			storeComponent.Opened(&SidecarStoreEnv{NetworkId: networkId, Log: self.sidecar.log})
		}
	}
}

// Calls each listed SidecarStoreIdentityComponent's Identified, in the order they were added.
func (self *sidecarConnectLeg) storeIdentified() {
	for _, component := range self.componentList() {
		if storeComponent, ok := component.(SidecarStoreIdentityComponent); ok {
			storeComponent.Identified()
		}
	}
}

// Calls each listed SidecarStoreComponent's Locked, in reverse.
func (self *sidecarConnectLeg) storeLocked() {
	components := self.componentList()
	for i := len(components) - 1; 0 <= i; i -= 1 {
		if storeComponent, ok := components[i].(SidecarStoreComponent); ok {
			storeComponent.Locked()
		}
	}
}

// The name of a listed component that is active, "" for none.
func (self *sidecarConnectLeg) activeComponentName() string {
	for _, component := range self.componentList() {
		if active, ok := component.(SidecarActiveComponent); ok && active.Active() {
			return component.Name()
		}
	}
	return ""
}

// Whether any listed component is at work.
func (self *sidecarConnectLeg) componentsWorking() bool {
	for _, component := range self.componentList() {
		if working, ok := component.(SidecarWorkingComponent); ok && working.Working() {
			return true
		}
	}
	return false
}

// One component's view of one client generation (§5.4). Immutable: a new generation brings a new env.
type SidecarEnv struct {
	// Ends with the generation, or when the component is removed.
	Ctx context.Context
	// The generation's Required client (I-3).
	Client *connect.Client
	// connect's api on the generation's token.
	Api *connect.BringYourApi
	// The Sidecar's own api, on the same token, with the ClientKey's proofs.
	SidecarApi *SidecarApi
	// Ids, generation and public keys, never a private key.
	Identity *SidecarIdentity
	// The component's namespace of this network's keychain.ur.
	Secrets SidecarSecrets
	// The component's sealed directory, its files under its own class.
	Store SidecarStore
	// §6's dispatcher on the generation's client: inline, zero-wait handlers, and streams.
	Subprotocol *Subprotocol
	// The outward-action gate (I-8): the Sidecar's Authorize, which refuses every action until §16's track installs
	// its gate (sidecar_gate.go).
	Authorize func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	Log       Logger

	queue *sidecarComponentQueue
}

// Hands run to this component's queue, which byteCount bytes of an envelope stand behind, without waiting: false when
// the queue is full, the item alone is past its byte bound, or the generation has ended, and the caller drops what
// it holds. The queue's worker runs each item in order with a ctx that ends with the generation. A source's dispatch
// worker calls this, so a slow component holds up nothing else (D-CORE-3).
func (self *SidecarEnv) Enqueue(byteCount int, run func(ctx context.Context)) bool {
	if self.queue == nil || run == nil {
		return false
	}
	return self.queue.offer(byteCount, run)
}

// Whether name may name a component.
func checkSidecarComponentName(name string) error {
	if !isSealClass(name) || slices.Contains(sidecarReservedComponentNames, name) {
		return fmt.Errorf("%w: a component name is [a-z0-9-] and not one of the core's", errInvalidSettings)
	}
	return nil
}

// Adds component to the Sidecar, attaching it to the running generation, if any, and to each one after; the answer
// removes it, ending its env's Ctx, waiting for its queue, and calling its Close. A name already taken is refused,
// as is a Sidecar that has closed.
func (self *Sidecar) AddComponent(component SidecarComponent) (func(), error) {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return nil, fmt.Errorf("%w: this Sidecar runs no components", ErrSidecarClosed)
	}
	if self.isClosed() {
		return nil, ErrSidecarClosed
	}
	if err := leg.addComponent(component); err != nil {
		return nil, err
	}
	self.wake()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.removeComponent(component)
		})
	}, nil
}

// Removes a matching component from the leg, detaches it from the running generation and closes it.
func (self *Sidecar) removeComponent(component SidecarComponent) bool {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok || !leg.removeComponentIf(component.Name(), component) {
		return false
	}
	if generation := self.runningGeneration(); generation != nil {
		if current, ok := generation.leg.(*sidecarConnectGeneration); ok {
			current.detachComponent(component.Name(), component)
		}
	}
	component.Close()
	return true
}

// One component attached to one generation.
type sidecarComponentAttachment struct {
	component SidecarComponent
	cancel    context.CancelFunc
	queue     *sidecarComponentQueue
}

// Attaches each listed component the generation does not hold, and detaches each it holds that is no longer listed.
func (self *sidecarConnectGeneration) reconcileComponents() {
	listed := self.leg.componentList()
	attachedNames := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		names := []string{}
		for name := range self.attachments {
			names = append(names, name)
		}
		return names
	}()
	for _, name := range attachedNames {
		if !slices.ContainsFunc(listed, func(component SidecarComponent) bool { return component.Name() == name }) {
			self.detach(name)
		}
	}
	for _, component := range listed {
		self.attach(component)
	}
}

// Attaches component, unless it is attached, the generation is closing, or it was removed meanwhile.
func (self *sidecarConnectGeneration) attach(component SidecarComponent) {
	name := component.Name()
	networkId := self.generation.networkId
	boundary := self.leg.sidecar.workBoundaryOf()
	store, err := self.leg.sidecar.instance.Store(&networkId).Directory(name, name)
	if err != nil {
		// a name checkSidecarComponentName took is a store name and a class, so this does not happen
		self.leg.sidecar.log.Errorf("[sidecar]component %s has no store: %s", name, err)
		return
	}
	var env *SidecarEnv
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.attachments[name] != nil || !self.leg.listedComponent(component) {
			return
		}
		componentCtx, cancel := context.WithCancel(self.generation.ctx)
		queue := newSidecarComponentQueue(
			componentCtx,
			self.leg.sidecar.settings.ComponentQueueMessageCount,
			int64(self.leg.sidecar.settings.ComponentQueueByteCount),
			self.leg.sidecar.stats.componentQueueCounters(name),
			self.leg.sidecar.log,
			boundary,
		)
		self.attachments[name] = &sidecarComponentAttachment{component: component, cancel: cancel, queue: queue}
		env = &SidecarEnv{
			Ctx:         componentCtx,
			Client:      self.platformClient.Client,
			Api:         self.api,
			SidecarApi:  self.leg.sidecar.sidecarApi,
			Identity:    self.generation.identity.clone(),
			Secrets:     self.leg.sidecar.instance.secrets(networkId, name),
			Store:       store,
			Subprotocol: self.subprotocol,
			Authorize:   self.leg.sidecar.Authorize,
			Log:         self.leg.sidecar.log,
			queue:       queue,
		}
	}()
	if env == nil {
		return
	}
	testHookBarrier("sidecar.attach.before", name)
	err = component.Attach(env)
	testHookBarrier("sidecar.attach.after", name)
	if err != nil {
		self.leg.sidecar.log.Warningf("[sidecar]component %s did not attach: %s", name, err)
		self.detachComponent(name, component)
	}
}

// Ends a component's part of this generation and waits for its queue's worker.
func (self *sidecarConnectGeneration) detach(name string) {
	self.detachComponent(name, nil)
}

// Cancels the matching attachment and drains its queue after releasing the generation lock.
func (self *sidecarConnectGeneration) detachComponent(name string, expected SidecarComponent) {
	var attachment *sidecarComponentAttachment
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		attachment = self.attachments[name]
		if attachment == nil || (expected != nil && !sameSidecarComponent(attachment.component, expected)) {
			attachment = nil
			return
		}
		delete(self.attachments, name)
	}()
	if attachment == nil {
		return
	}
	attachment.cancel()
	attachment.queue.closeAndWait()
}

// Detaches every component, refusing any later attach.
func (self *sidecarConnectGeneration) detachAll() {
	names := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		names := []string{}
		for name := range self.attachments {
			names = append(names, name)
		}
		return names
	}()
	for _, name := range names {
		self.detach(name)
	}
}

// The components, in the order they were added.
func (self *sidecarConnectLeg) componentList() []SidecarComponent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.components)
}

// Whether a component of name is listed.
func (self *sidecarConnectLeg) listed(name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.components, func(component SidecarComponent) bool {
		return component.Name() == name
	})
}

// Lists component, refusing a nil one, a name taken or invalid, and a leg that has closed.
func (self *sidecarConnectLeg) addComponent(component SidecarComponent) error {
	if component == nil {
		return fmt.Errorf("%w: no component", errInvalidSettings)
	}
	name := component.Name()
	if err := checkSidecarComponentName(name); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return ErrSidecarClosed
	}
	if slices.ContainsFunc(self.components, func(other SidecarComponent) bool { return other.Name() == name }) {
		return fmt.Errorf("%w: a component named %s is there", errInvalidSettings, name)
	}
	if bound, ok := component.(interface{ bindSidecar(*Sidecar) error }); ok {
		if err := bound.bindSidecar(self.sidecar); err != nil {
			return err
		}
	}
	self.components = append(self.components, component)
	return nil
}

// Reports whether the expected component remains registered on this leg.
func (self *sidecarConnectLeg) listedComponent(expected SidecarComponent) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.components, func(component SidecarComponent) bool {
		return sameSidecarComponent(component, expected)
	})
}

// Takes the listed component off the leg, reporting whether it was there.
func (self *sidecarConnectLeg) removeComponent(name string) bool {
	return self.removeComponentIf(name, nil)
}

// Removes by name, requiring a match with the expected component when supplied.
func (self *sidecarConnectLeg) removeComponentIf(name string, expected SidecarComponent) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	before := len(self.components)
	self.components = slices.DeleteFunc(self.components, func(component SidecarComponent) bool {
		return component.Name() == name && (expected == nil || sameSidecarComponent(component, expected))
	})
	return len(self.components) < before
}

// Matches names and also checks equality when the expected component can be compared.
func sameSidecarComponent(component, expected SidecarComponent) bool {
	return component.Name() == expected.Name() && (!reflect.ValueOf(expected).Comparable() || component == expected)
}

// The components that re-register after a restore (§19.10).
func (self *sidecarConnectLeg) restorers() []SidecarRestorer {
	restorers := []SidecarRestorer{}
	for _, component := range self.componentList() {
		if restorer, ok := component.(SidecarRestorer); ok {
			restorers = append(restorers, restorer)
		}
	}
	return restorers
}
