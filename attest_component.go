//go:build !ios_extension && !sidecar_http

// Attestation's compute component on a Sidecar (DESIGN-COMPUTE §3.3, §5; CARCH's registerComputeComponent): the
// compute policy store over the Sidecar's own sealed attest directory and this build's verifier, which every reader of
// the policy reaches through Sidecar.ComputePolicyStore; the remote-work gate over it, which every remote operation
// calls through Sidecar.ComputePolicyGate; and the fetcher, from the serving paths AttestSettings.FetchBaseUrls names,
// which the gate asks when remote work lapses and which keeps its own schedule once something here needs the policy:
// remote work, a plan, support, or a request to approve whose disclosure this device lacks. A device that has none of
// them fetches nothing. The directory is the enrolled network's, resolved at each call, since a Sidecar constructs its
// components before it may have enrolled: until then the store serves the release's copy alone and takes nothing new. A
// new verified policy accepted by the store wakes disclosure listeners and the lists of requests that wait.
//
// The gate's early-ticket alarm is logged: no SidecarEventKind carries it to the apps yet.

package sidecar

import (
	"context"
	"io"
	"time"
)

// The name attestation registers its component under.
const computeAttestComponentName = "attest"

// Registers attestation's component, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(computeAttestComponentName, newComputeAttest, nil)
}

// Recovery timing for an opened enrollment whose sealed policy could not be loaded.
type computeAttestDisclosureSettings struct {
	ReadRetryDelay    time.Duration
	ReadRetryMaxCount int
}

// Defaults for retrying a transient policy load without holding a keychain open indefinitely.
func defaultComputeAttestDisclosureSettings() *computeAttestDisclosureSettings {
	return &computeAttestDisclosureSettings{ReadRetryDelay: time.Second, ReadRetryMaxCount: 1}
}

// Attestation's parts on one Sidecar.
type ComputeAttest struct {
	store              *ComputePolicyStore
	gate               *ComputePolicyGate
	fetcher            *ComputePolicyFetcher
	disclosureSettings *computeAttestDisclosureSettings
}

// The parts over sidecar's settings, clock, log and store. Reads nothing of the network: the store's file is read at
// its first use that can.
func newComputeAttest(sidecar *Sidecar) (*ComputeAttest, error) {
	settings := sidecar.settings.Attest
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	storeArgs := &ComputePolicyStoreArgs{Verifier: NewComputePolicyVerifier(settings)}
	// a sidecar_testhooks build's test release where the settings carry one; nothing in any other build
	computeAttestTestStoreArgs(settings, storeArgs)
	sources := []ComputePolicySource{}
	// the way out the compute client takes: a page's own fetch behind its network's TLS group gate, or the proxy the
	// host's dials go through. Nil, everywhere else, is the source's own client
	client := sidecarComputeServiceHttpClient(sidecar)
	for _, base := range settings.FetchBaseUrls {
		source, err := NewComputePolicyHttpSource(base, client, settings)
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	return newComputeAttestOver(sidecar, settings, storeArgs, sources)
}

// The parts of sidecar's own attest directory under settings, storeArgs giving the store's verifier and release's copy,
// and their schedule over sources.
func newComputeAttestOver(sidecar *Sidecar, settings *AttestSettings, storeArgs *ComputePolicyStoreArgs, sources []ComputePolicySource) (*ComputeAttest, error) {
	storeArgs.Store, storeArgs.Settings = &computeAttestSidecarStore{sidecar: sidecar}, settings
	storeArgs.Clock, storeArgs.Log = sidecar.clock, sidecar.log
	storeArgs.onAccepted = func() {
		sidecar.emitEvent(SidecarEvent{Kind: SidecarEventComputePolicyChanged})
	}
	store, err := NewComputePolicyStore(storeArgs)
	if err != nil {
		return nil, err
	}
	attest := &ComputeAttest{store: store, disclosureSettings: defaultComputeAttestDisclosureSettings()}
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{
		Store:    store,
		Verifier: store.verifier,
		Settings: settings,
		Log:      sidecar.log,
		Alarm: func(alarm *ComputePolicyAlarm) {
			sidecar.log.Errorf("[attest]a freshness ticket of batch %s arrived before its start at %s", alarm.BatchId, alarm.NotBefore.Format(time.RFC3339))
		},
		Refresh: func(ctx context.Context) error {
			return attest.fetcher.Fetch(ctx)
		},
	})
	if err != nil {
		return nil, err
	}
	attest.gate = gate
	attest.fetcher, err = NewComputePolicyFetcher(&ComputePolicyFetcherArgs{
		Store:    store,
		Gate:     gate,
		Sources:  sources,
		Settings: settings,
		Log:      sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	// the schedule ends with the Sidecar; one built with no lifetime keeps none
	if sidecar.ctx != nil {
		go attest.fetcher.run(sidecar.ctx, sidecar.clock)
		attest.followDisclosureScopes(sidecar)
	}
	return attest, nil
}

// One verified installed enrollment and the current open instance epoch.
type computeAttestDisclosureScope struct {
	instance        *SidecarInstance
	networkId       *Id
	ownerId         Id
	instanceChanged <-chan struct{}
}

// Samples the installed enrollment after the core has opened it, using only in-memory lifecycle state.
func (self *Sidecar) currentDisclosureScope() computeAttestDisclosureScope {
	identity, networkId, instance := self.disclosurePolicyEnrollment()
	if identity == nil {
		return computeAttestDisclosureScope{}
	}
	state := self.lifecycleState()
	if (state != SidecarStateOffline && state != SidecarStateOnline) || self.lifecycleGeneration() != identity.Generation {
		return computeAttestDisclosureScope{}
	}
	if state, changed := instance.State(); state == SidecarInstanceOpen {
		return computeAttestDisclosureScope{
			instance: instance, networkId: networkId, ownerId: identity.SidecarId, instanceChanged: changed,
		}
	}
	return computeAttestDisclosureScope{}
}

// Reloads each verified installed enrollment at most once, with its bounded retry budget, per open instance epoch.
func (self *ComputeAttest) followDisclosureScopes(sidecar *Sidecar) <-chan struct{} {
	wake := make(chan struct{}, 1)
	remove := sidecar.addQueuedEventCallback(func(event sidecarQueuedEvent) {
		if event.Kind == SidecarEventState && (event.State == SidecarStateOffline || event.State == SidecarStateOnline) &&
			event.networkId != nil && event.originSidecarId != nil {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer remove()
		var attempted computeAttestDisclosureScope
		for sidecar.ctx.Err() == nil {
			_, instanceChanged := sidecar.instance.State()
			if scope := sidecar.currentDisclosureScope(); scope.networkId != nil && scope != attempted {
				attempted = scope
				self.refreshDisclosureScope(sidecar, scope)
			}
			select {
			case <-sidecar.ctx.Done():
				return
			case <-instanceChanged:
			case <-wake:
			}
		}
	}()
	return done
}

// Retries a failed authentication only while the same enrolled namespace and open instance epoch remain selected.
func (self *ComputeAttest) refreshDisclosureScope(sidecar *Sidecar, scope computeAttestDisclosureScope) {
	settings := self.disclosureSettings
	for retryCount := 0; scope.networkId != nil && sidecar.ctx.Err() == nil && sidecar.currentDisclosureScope() == scope; retryCount++ {
		if err := self.store.refreshDisclosureScope(sidecar.ctx, scope); err == nil || settings.ReadRetryMaxCount <= retryCount {
			return
		}
		select {
		case <-sidecar.ctx.Done():
			return
		case <-scope.instanceChanged:
			return
		case <-sidecar.clock.After(settings.ReadRetryDelay):
		}
	}
}

// This Sidecar's compute policy store, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) ComputePolicyStore() (*ComputePolicyStore, error) {
	attest, err := sidecarComputeComponent[ComputeAttest](self, computeAttestComponentName)
	if err != nil {
		return nil, err
	}
	return attest.store, nil
}

// This Sidecar's remote-work gate, or an error wrapping ErrComputeComponentUnavailable that says why there is none:
// with none, no remote operation runs.
func (self *Sidecar) ComputePolicyGate() (*ComputePolicyGate, error) {
	attest, err := sidecarComputeComponent[ComputeAttest](self, computeAttestComponentName)
	if err != nil {
		return nil, err
	}
	return attest.gate, nil
}

// The Sidecar's attest directory, resolved at each call from the network it has enrolled in: before that, and while
// its keychain is locked, every call answers ErrSidecarStoreLocked.
type computeAttestSidecarStore struct {
	sidecar *Sidecar
}

// The directory now.
func (self *computeAttestSidecarStore) directory() (SidecarStore, error) {
	return self.sidecar.LocalStore().Directory(computePolicyStoreDirectory, computePolicyStoreClass)
}

// The immutable network pointer, instance and any current owner installed together.
func (self *computeAttestSidecarStore) namespace() (*SidecarInstance, *Id, Id) {
	self.sidecar.stateLock.Lock()
	defer self.sidecar.stateLock.Unlock()
	networkId := self.sidecar.networkId
	ownerId := Id{}
	if identity := self.sidecar.identity; networkId != nil && identity != nil && identity.NetworkId == *networkId {
		ownerId = identity.SidecarId
	}
	return self.sidecar.instance, networkId, ownerId
}

// Whether the scope still refers to the installed open keychain, without opening it.
func (self *computeAttestSidecarStore) scopeCurrent(scope computePolicyStoreScope, expectedOwner Id) bool {
	instance, networkId, ownerId := self.namespace()
	return scope.keychain != nil && scope.keychain.instance == instance && scope.networkId == networkId &&
		(expectedOwner == (Id{}) || ownerId == expectedOwner) && instance.stateError() == nil && scope.keychainInstalled(instance)
}

// Selects the actual enrolled namespace and keychain for one ordinary attestation load or write.
func (self *computeAttestSidecarStore) policyStateAccess() (computePolicyStateAccess, error) {
	instance, networkId, ownerId := self.namespace()
	if instance == nil || networkId == nil {
		return computePolicyStateAccess{}, ErrSidecarStoreLocked
	}
	directory, err := instance.Store(networkId).Directory(computePolicyStoreDirectory, computePolicyStoreClass)
	if err != nil {
		return computePolicyStateAccess{}, err
	}
	sealed := directory.(*sealedStore)
	opened, path, err := sealed.resolve(computePolicyStateName)
	if err != nil {
		return computePolicyStateAccess{}, err
	}
	return computePolicyStateAccess{
		scope:   computePolicyStoreScope{networkId: networkId, keychain: opened},
		ownerId: ownerId,
		open:    func() (io.ReadCloser, error) { return opened.openSealed(sealed.class, path) },
		create:  func() (SidecarStoreWriter, error) { return opened.createSealed(sealed.class, path) },
	}, nil
}

// See SidecarStore.
func (self *computeAttestSidecarStore) Open(name string) (io.ReadCloser, error) {
	directory, err := self.directory()
	if err != nil {
		return nil, err
	}
	return directory.Open(name)
}

// See SidecarStore.
func (self *computeAttestSidecarStore) Create(name string) (SidecarStoreWriter, error) {
	directory, err := self.directory()
	if err != nil {
		return nil, err
	}
	return directory.Create(name)
}

// See SidecarStore.
func (self *computeAttestSidecarStore) Remove(name string) error {
	directory, err := self.directory()
	if err != nil {
		return err
	}
	return directory.Remove(name)
}

// See SidecarStore.
func (self *computeAttestSidecarStore) List(prefix string) ([]SidecarStoreEntry, error) {
	directory, err := self.directory()
	if err != nil {
		return nil, err
	}
	return directory.List(prefix)
}

// See SidecarStore.
func (self *computeAttestSidecarStore) Directory(name string, class string) (SidecarStore, error) {
	directory, err := self.directory()
	if err != nil {
		return nil, err
	}
	return directory.Directory(name, class)
}
