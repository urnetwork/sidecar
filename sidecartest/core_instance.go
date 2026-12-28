// Several networks' Sidecars on one instance, as ur daemon hosts them (CORE-M6-01): one SidecarInstance in memory, so one
// U opens every network's keychain, and per network a Sidecar of its own, its client generations on the Net's exchange
// and its api the Net's FakeApi, each enrolled from an auth key that api minted and Online. Restart stops every Sidecar
// and the instance and starts them again on the durable state alone, a Sidecar per network sidecar.json records, as the
// daemon does at its start. TestInstanceArgs.Start runs on each Sidecar a start makes, before it enrolls or comes
// Online, as the daemon's composition does with a network's config follower.
//
// The Net does not close an instance: a test closes it before the Net. Safe for concurrent use.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// What a TestInstance starts its Sidecars with.
type TestInstanceArgs struct {
	// Each Sidecar's settings, nil for DefaultSidecarSettings; the Net fills what ties them to it.
	Settings func() *sidecar.SidecarSettings
	// Runs on each Sidecar a start makes, the further one an enrollment takes and one per recorded network at a
	// restart, before it enrolls or comes Online. An error ends that start. Nil for none.
	Start func(running *sidecar.Sidecar) error
	// The disk its state is on; nil for one in memory.
	Backend sidecar.SidecarStoreBackend
	// The policy each Sidecar's host names, as an app's does (sidecar.SidecarForegroundHost). ForegroundOnly false is a
	// daemon's host, which names none.
	Foreground sidecar.SidecarForegroundSettings
}

// A test host with an app role's policy.
type testSidecarForegroundHost struct {
	*testSidecarHost
	foreground sidecar.SidecarForegroundSettings
}

func (self *testSidecarForegroundHost) SidecarForegroundSettings() sidecar.SidecarForegroundSettings {
	return self.foreground
}

// One instance hosting a Sidecar per network (the file's comment).
type TestInstance struct {
	Name string

	net      *Net
	api      *FakeApi
	args     *TestInstanceArgs
	backend  sidecar.SidecarStoreBackend
	keyStore sidecar.SidecarKeyStore

	stateLock sync.Mutex
	instance  *sidecar.SidecarInstance
	// ends with the running instance, and every Sidecar it started with it
	ctx      context.Context
	cancel   context.CancelFunc
	sidecars map[sidecar.Id]*sidecar.Sidecar
	// every Sidecar the running instance started, an unenrolled one among them, which a stop closes
	running []*sidecar.Sidecar
	// names each Sidecar's clients on the exchange apart
	startCount int
	closed     bool
}

// An instance on its own memory backend, or args.Backend, and its own key store, unlocked by it, hosting no network yet.
// args may be nil.
func (self *Net) StartInstance(name string, args *TestInstanceArgs) (*TestInstance, error) {
	api, err := self.Api()
	if err != nil {
		return nil, err
	}
	if args == nil {
		args = &TestInstanceArgs{}
	}
	backend := args.Backend
	if backend == nil {
		backend = sidecar.NewSidecarMemoryBackend()
	}
	testInstance := &TestInstance{
		Name:     name,
		net:      self,
		api:      api,
		args:     args,
		backend:  backend,
		keyStore: sidecar.NewSidecarMemoryKeyStore(),
	}
	if args.Backend != nil {
		testInstance.backend = args.Backend
	}
	if err := testInstance.start(); err != nil {
		return nil, err
	}
	return testInstance, nil
}

// A Sidecar's settings, filled for this Net, with a platform of its own on the exchange.
func (self *TestInstance) newSettings() (*sidecar.SidecarSettings, string) {
	self.stateLock.Lock()
	self.startCount += 1
	name := fmt.Sprintf("%s %d", self.Name, self.startCount)
	self.stateLock.Unlock()
	var settings *sidecar.SidecarSettings
	if self.args.Settings != nil {
		settings = self.args.Settings()
	}
	if settings == nil {
		settings = sidecar.DefaultSidecarSettings()
	}
	self.net.fillTestSidecarSettings(name, settings, self.api, newNetSidecarPlatform(self.net, name, self.api))
	return settings, name
}

// Starts the instance on the durable state, unlocks U through the key store, and starts a Sidecar per recorded network.
func (self *TestInstance) start() error {
	ctx, cancel := context.WithCancel(self.net.ctx)
	instanceSettings, _ := self.newSettings()
	instance, err := sidecar.NewSidecarInstance(ctx, &sidecar.SidecarInstanceArgs{
		Backend:  self.backend,
		KeyStore: self.keyStore,
		Settings: instanceSettings,
	})
	if err != nil {
		cancel()
		return err
	}
	// ur goes on with a lost key too: its networks wait for the person
	if err := instance.Unlock(nil); err != nil && !errors.Is(err, sidecar.ErrSidecarKeystoreLost) {
		instance.Close()
		cancel()
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.instance = instance
		self.ctx = ctx
		self.cancel = cancel
		self.sidecars = map[sidecar.Id]*sidecar.Sidecar{}
		self.running = nil
	}()
	for _, record := range instance.Networks() {
		networkId := record.NetworkId
		running, err := self.startSidecar(ctx, instance, &networkId)
		if err != nil {
			return errors.Join(fmt.Errorf("network %s: %w", networkId, err), self.stop())
		}
		self.stateLock.Lock()
		self.sidecars[networkId] = running
		self.stateLock.Unlock()
	}
	return nil
}

// A Sidecar on the instance's store of networkId, nil for one that enrolls next, with Start run on it.
func (self *TestInstance) startSidecar(ctx context.Context, instance *sidecar.SidecarInstance, networkId *sidecar.Id) (*sidecar.Sidecar, error) {
	settings, _ := self.newSettings()
	var host sidecar.SidecarHost = &testSidecarHost{store: instance.Store(networkId), keyStore: self.keyStore}
	if self.args.Foreground.ForegroundOnly {
		host = &testSidecarForegroundHost{testSidecarHost: host.(*testSidecarHost), foreground: self.args.Foreground}
	}
	running, err := sidecar.NewSidecar(ctx, host, nil, settings)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.running = append(self.running, running)
	self.stateLock.Unlock()
	if self.args.Start != nil {
		if err := self.args.Start(running); err != nil {
			return nil, err
		}
	}
	return running, nil
}

// Enrolls a further network's Sidecar on the instance from a one-use auth key the api mints for networkId, recording
// anchor as an invite's where it is not nil, and waits for it to be Online.
func (self *TestInstance) AddSidecarIn(networkId sidecar.Id, anchor *sidecar.SidecarEnrollAnchor) (*sidecar.Sidecar, error) {
	ctx, cancel := context.WithTimeout(self.net.ctx, self.net.settings.SidecarOnlineTimeout)
	defer cancel()
	instance, instanceCtx, err := func() (*sidecar.SidecarInstance, context.Context, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.instance == nil {
			return nil, nil, errors.New("the instance is closed")
		}
		if self.sidecars[networkId] != nil {
			return nil, nil, fmt.Errorf("the instance hosts network %s already", networkId)
		}
		return self.instance, self.ctx, nil
	}()
	if err != nil {
		return nil, err
	}
	running, err := self.startSidecar(instanceCtx, instance, nil)
	if err != nil {
		return nil, err
	}
	if err := AwaitSidecarState(ctx, running, sidecar.SidecarStateUnenrolled); err != nil {
		return nil, err
	}
	credential := &sidecar.SidecarEnrollCredential{
		AuthKey: self.api.NewAuthKey(&FakeApiAuthKeyArgs{NetworkId: networkId}),
		Anchor:  anchor,
	}
	if err := running.Enroll(ctx, credential); err != nil {
		return nil, fmt.Errorf("network %s did not enroll: %w", networkId, err)
	}
	if err := AwaitSidecarState(ctx, running, sidecar.SidecarStateOnline); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sidecars[networkId] = running
	return running, nil
}

// Starts another Sidecar for networkId in the place of one that closed, as a daemon hosts a network again.
func (self *TestInstance) HostAgain(networkId sidecar.Id) (*sidecar.Sidecar, error) {
	self.stateLock.Lock()
	instance, instanceCtx := self.instance, self.ctx
	self.stateLock.Unlock()
	if instance == nil {
		return nil, errors.New("the instance is closed")
	}
	running, err := self.startSidecar(instanceCtx, instance, &networkId)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sidecars[networkId] = running
	return running, nil
}

// The Sidecar hosting networkId, nil for none.
func (self *TestInstance) Sidecar(networkId sidecar.Id) *sidecar.Sidecar {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sidecars[networkId]
}

// The instance, which holds U and every network's keychain.
func (self *TestInstance) Instance() *sidecar.SidecarInstance {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.instance
}

// Stops every Sidecar and the instance, as a killed daemon is, and starts them again on the durable state alone, each
// recorded network's Sidecar through Start. Waits for each to be Online. An instance a Sidecar of which did not stop is
// not started again, since that Sidecar still runs on the state: stop's error comes back instead.
func (self *TestInstance) Restart() error {
	if err := self.stop(); err != nil {
		return err
	}
	if err := self.start(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(self.net.ctx, self.net.settings.SidecarOnlineTimeout)
	defer cancel()
	self.stateLock.Lock()
	sidecars := []*sidecar.Sidecar{}
	for _, running := range self.sidecars {
		sidecars = append(sidecars, running)
	}
	self.stateLock.Unlock()
	for _, running := range sidecars {
		if err := AwaitSidecarState(ctx, running, sidecar.SidecarStateOnline); err != nil {
			return err
		}
	}
	return nil
}

// Restarts on a computer whose key store lost every item, and which lost the keychain.wrap of each of networkIds too. No
// network comes Online by itself: each Sidecar is Unenrolled with SidecarReasonKeystoreLost, which this waits for. Not
// for use beside another call.
func (self *TestInstance) RestartWithoutKeys(networkIds ...sidecar.Id) error {
	if err := self.stop(); err != nil {
		return err
	}
	self.keyStore = sidecar.NewSidecarMemoryKeyStore()
	for _, networkId := range networkIds {
		if err := self.backend.Remove("net/" + networkId.String() + "/keychain.wrap"); err != nil {
			return err
		}
	}
	if err := self.start(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(self.net.ctx, self.net.settings.SidecarOnlineTimeout)
	defer cancel()
	for _, record := range self.Instance().Networks() {
		if err := AwaitSidecarState(ctx, self.Sidecar(record.NetworkId), sidecar.SidecarStateUnenrolled); err != nil {
			return err
		}
	}
	return nil
}

// Stops every Sidecar and the instance, keeping the durable state. Answers an error naming each Sidecar whose close did
// not end within NetSettings.ClientCloseTimeout, what it ran then still running; each such Sidecar stays for the next
// stop to wait for again, so a Close after a failed Restart reports one still running.
func (self *TestInstance) stop() error {
	running, instance, cancel := func() ([]*sidecar.Sidecar, *sidecar.SidecarInstance, context.CancelFunc) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		running, instance, cancel := self.running, self.instance, self.cancel
		self.running, self.instance, self.ctx, self.cancel = nil, nil, nil, nil
		self.sidecars = map[sidecar.Id]*sidecar.Sidecar{}
		return running, instance, cancel
	}()
	var errs []error
	for _, each := range running {
		closeCtx, closeCancel := self.net.clientCloseContext()
		if err := self.net.CloseSidecar(closeCtx, each); err != nil {
			network := "no network"
			if networkId := each.NetworkId(); networkId != nil {
				network = fmt.Sprintf("network %s", *networkId)
			}
			errs = append(errs, fmt.Errorf("%s's sidecar of %s did not close within %s: %w", self.Name, network, self.net.settings.ClientCloseTimeout, err))
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.running = append(self.running, each)
			}()
		}
		closeCancel()
	}
	if instance != nil {
		instance.Close()
	}
	if cancel != nil {
		cancel()
	}
	return errors.Join(errs...)
}

// CloseAndWait of running, whose clock is the Net's, for a test in whose middle a Sidecar stops. The stop first sends what
// the record and its index files still owe, for RecordIndexSettings.FlushTimeout at most (RECORD.md 5.3), and that may
// wait for a key or a store which only the clock brings. The Net's clock stands still, so it would hold the stop for good:
// once the flush had its FlushTimeout by the computer's clock, the Net's goes to the flush's end too. A stop that ends
// sooner, or that waits for anything else, moves no clock.
func (self *Net) CloseSidecar(ctx context.Context, running *sidecar.Sidecar) error {
	flushTimeout := sidecar.DefaultRecordIndexSettings().FlushTimeout
	flushEnd := self.clock.Now().Add(flushTimeout)
	stopTimer := time.AfterFunc(Scaled(flushTimeout), func() {
		if slices.ContainsFunc(self.clock.PendingTimers(), flushEnd.Equal) {
			self.clock.AdvanceTo(flushEnd)
		}
	})
	defer stopTimer.Stop()
	return running.CloseAndWait(ctx)
}

// Ends every Sidecar and the instance, and reports a Sidecar that did not end in time (Net.closeFailed): a test closes
// the instance before the Net, whose Close reports it. Safe to call again.
func (self *TestInstance) Close() {
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return
	}
	self.closed = true
	self.stateLock.Unlock()
	if err := self.stop(); err != nil {
		self.net.closeFailed(err)
	}
}

// Waits until running's state is state, or ctx ends.
func AwaitSidecarState(ctx context.Context, running *sidecar.Sidecar, state sidecar.SidecarState) error {
	changed := make(chan struct{}, 1)
	// subscribed before the read, so a move between them wakes the wait
	remove := running.AddEventCallback(func(event sidecar.SidecarEvent) {
		if event.Kind != sidecar.SidecarEventState {
			return
		}
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer remove()
	for {
		status := running.Status()
		if status.State == state {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("a sidecar is %s (%s), not %s: %w", status.State, status.Reason, state, ctx.Err())
		case <-changed:
		}
	}
}
