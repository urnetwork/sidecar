//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Private synthetic network, real admission, volatile guest and two
// independent role services. No test asks a public resolver or provider.
package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The fixture owns a current signed indexer admission and local test clock.
type testEnclaveIndexerBoot struct {
	net     *testEnclaveNet
	guest   testConfigDevice
	joined  *EnclaveGuestJoined
	address netip.Addr
	running *Sidecar
	clock   *searchTestClock
	leg     *sidecarConnectLeg
}

// Install a real signed admission, current authority and local EVS identity.
func newTestEnclaveIndexerBoot(t *testing.T) *testEnclaveIndexerBoot {
	t.Helper()
	return newTestEnclaveIndexerBootDisk(t, false)
}

// Bit 4 is signed separately from the indexer role.
func newTestEnclaveIndexerBootDisk(t *testing.T, persistent bool) *testEnclaveIndexerBoot {
	t.Helper()
	net := newTestEnclaveNet(t)
	guest := net.incarnation("indexer boot")
	id := NewEnclaveId()
	admission := net.indexerEnclaveAdmission(guest, id)
	if persistent {
		admission.Capabilities = configCapabilityPersistentDisk
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission)
	local := newSearchTestSidecar(t, nil)
	local.clock.current = time.UnixMilli(net.timeMs)
	running := local.sidecar
	if _, err := local.instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	running.networkId = &net.networkId
	running.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: guest.sidecarId, ClientId: NewId(), Generation: 1, IdentityPublicKey: guest.publicKey()}
	evs := &EvsClient{args: &EvsClientArgs{NetworkId: net.networkId}}
	leg := &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{&EvsComponent{client: evs}}}
	running.leg = leg
	testEnclaveDaemonFollow(t, running, net.testConfigNet)
	client := running.ConfigFollower().Client()
	client.callbacks = NewCallbackList[SidecarAuthorityEntryFunction]()
	running.authorities.authority = &ConfigAuthority{client: client}
	running.storage.limits.limits = &QuotaLimits{Tier: "pro"}
	running.storage.limits.networkId = &net.networkId
	joined := &EnclaveGuestJoined{
		SidecarId: guest.sidecarId,
		Bootstrap: &protocol.EnclaveBootstrap{Role: protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, NetworkId: net.networkId.Bytes(),
			EnclaveId: id.Bytes(), Incarnation: 1, SidecarId: net.owner.sidecarId.Bytes()},
	}
	return &testEnclaveIndexerBoot{net: net, guest: guest, joined: joined, address: netip.MustParseAddr("192.0.2.1"), running: running, clock: local.clock, leg: leg}
}

// Exercise the actual role constructor and its cancellation before the
// first dispatcher. Configuration alone cannot produce either success.
func TestEnclaveIndexerBootComponents(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	indexer, err := world.running.StartEnclaveIndexer(t.Context(), world.joined, world.address)
	if err != nil {
		t.Fatal(err)
	}
	defer indexer.Service.Close()
	for _, name := range []string{mailComponentName, socketComponentName} {
		if !world.leg.listed(name) {
			t.Fatal("missing role component", name)
		}
	}
	if indexer.Health() != (EnclaveReadiness{}) || len(world.leg.componentList()) != 3 {
		t.Fatal("a configured service was ready or an unrelated service started")
	}
	indexer.Service.Close()
	select {
	case <-indexer.Service.Done:
	default:
		t.Fatal("role stayed active after shutdown")
	}
	if len(world.leg.componentList()) != 1 {
		t.Fatal("a registration survived shutdown")
	}
}

// The receiver's listen is an outward act, which a Sidecar with no gate
// refuses. The boot installs one for its own life and keeps a host's.
func TestEnclaveIndexerBootInstallsItsGate(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	if _, err := world.running.ApprovalGate(); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("the fixture already has a gate", err)
	}
	indexer, err := world.running.StartEnclaveIndexer(t.Context(), world.joined, world.address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.running.ApprovalGate(); err != nil {
		t.Fatal("the indexer's listen would meet no gate", err)
	}
	indexer.Service.Close()
	if _, err := world.running.ApprovalGate(); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("the gate outlived its role", err)
	}
	held, remove, err := world.running.InstallApprovalGateIfAbsent(&ApprovalGateSources{States: func() (ApprovalStates, error) { return nil, ErrApprovalNoState }})
	if err != nil || held == nil {
		t.Fatal("install the host's own gate", err)
	}
	defer remove()
	if indexer, err = world.running.StartEnclaveIndexer(t.Context(), world.joined, world.address); err != nil {
		t.Fatal(err)
	}
	indexer.Service.Close()
	if kept, err := world.running.ApprovalGate(); err != nil || kept != held {
		t.Fatal("the role replaced or removed the host's gate", err)
	}
}

// A task an agents' enclave hands to its person's session leaves only as they approve it, and without a gate it would be
// refused with nobody asked. The role's gate lives as long as the role, and a host's own stays.
func TestEnclaveAgentsRoleInstallsItsGate(t *testing.T) {
	running := newTestEnclaveIndexerBoot(t).running
	ctx, cancel := context.WithCancel(t.Context())
	remove, err := running.installEnclaveAgentsGate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := running.ApprovalGate(); err != nil {
		t.Fatal("an agent's request would meet no gate", err)
	}
	cancel()
	remove()
	if _, err := running.ApprovalGate(); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("the gate outlived its role", err)
	}
	held, removeHeld, err := running.InstallApprovalGateIfAbsent(&ApprovalGateSources{States: func() (ApprovalStates, error) { return nil, ErrApprovalNoState }})
	if err != nil || held == nil {
		t.Fatal("install the host's own gate", err)
	}
	defer removeHeld()
	if remove, err = running.installEnclaveAgentsGate(ctx); err != nil {
		t.Fatal(err)
	}
	remove()
	if kept, err := running.ApprovalGate(); err != nil || kept != held {
		t.Fatal("the role replaced or removed the host's gate", err)
	}
}

// A role claim cannot select another host, member, network or key.
func TestEnclaveIndexerBootAuthority(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	refuse := func(joined *EnclaveGuestJoined, address netip.Addr) {
		t.Helper()
		indexer, err := world.running.StartEnclaveIndexer(t.Context(), joined, address)
		if indexer != nil || !errors.Is(err, ErrEnclaveDaemonUnavailable) || len(world.leg.componentList()) != 1 {
			t.Fatal("acted without the exact admission", err)
		}
	}
	for _, change := range []func(*EnclaveGuestJoined){
		func(j *EnclaveGuestJoined) { j.Bootstrap.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS },
		func(j *EnclaveGuestJoined) { j.SidecarId = world.net.owner.sidecarId },
		func(j *EnclaveGuestJoined) { j.Bootstrap.NetworkId = NewId().Bytes() },
		func(j *EnclaveGuestJoined) { j.Bootstrap.EnclaveId = NewEnclaveId().Bytes() },
		func(j *EnclaveGuestJoined) { j.Bootstrap.Incarnation = 0 },
	} {
		joined := *world.joined
		joined.Bootstrap = proto.Clone(world.joined.Bootstrap).(*protocol.EnclaveBootstrap)
		change(&joined)
		refuse(&joined, world.address)
	}
	refuse(nil, world.address)
	refuse(world.joined, netip.MustParseAddr("127.0.0.1"))
	world.running.identity.IdentityPublicKey = world.net.owner.publicKey()
	refuse(world.joined, world.address)
	world.running.identity.IdentityPublicKey = world.guest.publicKey()
	world.running.authorities.authority = nil
	refuse(world.joined, world.address)
}

// A test dispatcher and a live, verified generation on this host.
func (self *testEnclaveIndexerBoot) host(t *testing.T) *enclaveIndexerHost {
	t.Helper()
	host, err := newEnclaveIndexerHost(t.Context(), self.running, self.joined, self.address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	host.attachment = &SidecarEnv{Ctx: host.ctx, Identity: self.running.Identity(), Subprotocol: &Subprotocol{}, SidecarApi: &SidecarApi{}}
	if !host.live() {
		t.Fatal("verified guest is not live")
	}
	return host
}

// One good service never lends its readiness to the other. Removing
// enrollment, storage or the client generation withdraws both.
func TestEnclaveIndexerBootHealth(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	host := world.host(t)
	require := func(wantMail, wantSearch bool) {
		t.Helper()
		if health := host.health(); health != (EnclaveReadiness{MailReceiverUp: wantMail, MailReceiving: wantMail, SearchUp: wantSearch}) {
			t.Fatalf("%+v, expected mail %v and search %v", health, wantMail, wantSearch)
		}
	}
	require(false, false)
	host.mailUp = func() (bool, bool) { return true, true }
	require(true, false)
	host.searchUp = func() bool { return true }
	require(true, true)
	host.mailUp = nil
	require(false, true)
	host.mailUp = func() (bool, bool) { return true, true }
	world.running.identity.Generation++
	require(false, false)
	world.running.identity.Generation--
	world.running.identity.ClientId = NewId()
	require(false, false)
	world.running.identity.ClientId = host.identity.ClientId
	world.running.storage.limits.limits = nil
	require(false, false)
	world.running.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity}
	require(false, false)
	// Pro without a compute plan keeps its own storage as Community does, and this guest holds no store of it
	world.running.storage.limits.limits = &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}}
	require(false, false)
	world.running.storage.limits.limits = &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: -1}}
	require(true, true)
	world.running.storage.limits.limits = &QuotaLimits{Tier: "pro"}
	require(true, true)
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: world.net.header(), Subject: world.guest.sidecarId.Bytes(), SuspendId: aclTestSuspendId("indexer detached"),
	})
	require(false, false)
	host.Close()
	require(false, false)
}

// Use the real receiver's retry loop. No designation means no listen,
// key publication or remote status call even when the service is up.
func TestEnclaveIndexerBootPrivateReceiver(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	host := world.host(t)
	env := host.attachment
	engine := &AclEngine{}
	world.running.ConfigFollower().aclEngine = engine
	socket := &SocketComponent{generation: &socketGeneration{
		ctx: host.ctx, subprotocol: env.Subprotocol, sidecarApi: env.SidecarApi, identity: env.Identity,
	}, policy: NewSocketEnginePolicy(engine)}
	world.leg.components = append(world.leg.components, socket)
	binding := &MailBinding{Evs: world.running.EvsClient(), Gkm: newGkmRefusingClient(), Engine: engine, Config: host.admission, Api: env.SidecarApi,
		IndexerServices: func(ConfigIndexer) ([]protocol.IndexerService, bool) { return nil, false }}
	receiverWorld := newMailReceiverTestWorld(t, nil)
	gate := &EnclaveIndexerServingGate{State: host.admission, SidecarId: world.guest.sidecarId, Services: binding.IndexerServices,
		MayListen: func() bool { return true }, Settings: DefaultEnclaveSettings()}
	receiver := receiverWorld.newReceiver(func(args *MailReceiverArgs) { args.Indexer = gate })
	client, err := world.running.Mail()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	run := &mailComponentRun{env: env, ctx: host.ctx, cancel: host.cancel}
	if !host.startReceiver(client, run, binding, receiver) {
		t.Fatal("the receiver did not start")
	}
	defer func() { host.cancel(); <-receiver.done }()
	// it runs, and is not up: nobody let it listen, and the mail edge has nothing of it
	if health := host.health(); health != (EnclaveReadiness{}) {
		t.Fatalf("a receiver that nobody let listen: %+v", health)
	}
	status := receiver.Status()
	if status.Listening || status.Serving || len(receiverWorld.publisher.publishes()) != 0 || receiverWorld.listenCalls.Value() != 0 {
		t.Fatal("unapproved receiver listened or published a key")
	}
	socket.stateLock.Lock()
	socket.generation = nil
	socket.stateLock.Unlock()
	if host.health().MailReceiverUp {
		t.Fatal("detached registrar still healthy")
	}
}

// Up is what lets a start run and be charged, and receiving what a member is told: both need the listen and the mail edge's
// registration, and a Team's first 24 hours leave it up and not receiving.
func TestEnclaveIndexerMailHealth(t *testing.T) {
	later := time.UnixMilli(1)
	for _, c := range []struct {
		name            string
		status          MailReceiverStatus
		allowed         bool
		startTime       time.Time
		up, isReceiving bool
	}{
		{name: "not allowed, nothing registered"},
		{name: "the listen taken back, still registered", status: MailReceiverStatus{Listening: true, Serving: true}},
		{name: "allowed, not registered", allowed: true},
		{name: "a live key without a registration", allowed: true, status: MailReceiverStatus{Serving: true}},
		{name: "registered, its key not live yet", allowed: true, status: MailReceiverStatus{Listening: true}, up: true},
		{name: "a Team's 24 hours", startTime: later, status: MailReceiverStatus{Listening: true, Serving: true}, up: true},
		{name: "a Team's 24 hours, not registered", startTime: later},
		{name: "receiving", allowed: true, status: MailReceiverStatus{Listening: true, Serving: true}, up: true, isReceiving: true},
	} {
		if up, isReceiving := enclaveIndexerMailHealth(c.status, c.allowed, c.startTime); up != c.up || isReceiving != c.isReceiving {
			t.Errorf("%s: up %v, receiving %v", c.name, up, isReceiving)
		}
	}
}

// An incarnation that receives reads the block sets shared with it before its receiver starts, follows them for as long
// as the receiver runs, and ends what it followed with it: the receiver alone would take a blocked sender's mail.
func TestEnclaveIndexerReceivesUnderTheBlockSets(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	world.running.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusServiceUnavailable, `{}`))
	host := world.host(t)
	env, engine := host.attachment, &AclEngine{}
	world.running.ConfigFollower().aclEngine = engine
	world.leg.components = append(world.leg.components, &SocketComponent{generation: &socketGeneration{
		ctx: host.ctx, subprotocol: env.Subprotocol, sidecarApi: env.SidecarApi, identity: env.Identity,
	}, policy: NewSocketEnginePolicy(engine)})
	binding := &MailBinding{Evs: world.running.EvsClient(), Gkm: newGkmRefusingClient(), Engine: engine, Config: host.admission, Api: env.SidecarApi,
		IndexerServices: func(ConfigIndexer) ([]protocol.IndexerService, bool) { return nil, false }}
	mail := newMailClientTestWorld(t)
	mail.enable()
	client := mail.client
	client.settings.Receive.ResolverFactory = (&mailCompositionTestResolvers{}).factory
	run := &mailComponentRun{env: env, ctx: host.ctx, cancel: host.cancel}
	receiver := func() *MailReceiver {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		return run.receiver
	}
	loads := make(chan *MailReceiver, 1)
	client.componentSeams = &mailComponentSeams{loadBlocks: func(ctx context.Context) { loads <- receiver() }}
	leaseEnded := make(chan struct{})
	run.blockWatches.leases = map[Id]func(){NewId(): func() { close(leaseEnded) }}

	received := make(chan bool, 1)
	go func() { received <- host.receive(client, run, binding) }()
	if started := testAwait(t, loads, "read of the block sets"); started != nil {
		t.Error("the receiver started before the block sets were read")
	}
	awaitTestState(t, "the receiver", func() bool { return receiver() != nil })
	host.cancel()
	if !testAwait(t, received, "end of the receive") {
		t.Fatal("the incarnation did not receive")
	}
	select {
	case <-leaseEnded:
	default:
		t.Fatal("the receive followed no block set")
	}
}

// The enclave's receiver runs outside the mail component's passes, so its host follows the block sets shared with it: it
// looks again at each change, for as long as the receiver runs, and leaves no lease behind.
func TestEnclaveIndexerFollowsTheBlockSets(t *testing.T) {
	world := newMailClientTestWorld(t)
	client := world.client
	ended := make(chan struct{})
	run := &mailComponentRun{ctx: t.Context(), cancel: func() {}}
	run.blockWatches.leases = map[Id]func(){NewId(): func() { close(ended) }}
	receiver := &MailReceiver{done: make(chan struct{})}
	changed := func() chan struct{} {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		return client.changed
	}()
	left := make(chan struct{})
	go func() {
		defer close(left)
		(&enclaveIndexerHost{}).followBlockSets(client, run, receiver)
	}()
	client.changedMailBlocks()
	<-changed
	select {
	case <-left:
		t.Fatal("a change ended what the receiver follows")
	case <-ended:
		t.Fatal("a change ended the lease of a set")
	default:
	}
	close(receiver.done)
	<-left
	<-ended
}

// The status answer cannot activate an unassigned device or substitute
// for the active listen grant, and an assignment cannot enable mail.
func TestEnclaveIndexerBootListen(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	host := world.host(t)
	net := world.net
	key := testConfigSealKey(3)
	granted := true
	gate := &EnclaveIndexerServingGate{
		SidecarId: world.guest.sidecarId, State: host.admission,
		Services:  ConfigIndexerServicesOpener(func(uint64) *EvsRepoKey { return key }),
		MayListen: func() bool { return granted }, Settings: DefaultEnclaveSettings(),
	}
	api := &mailClientTestApi{status: &MailNetworkStatus{Enabled: true}}
	if host.mayRegister(t.Context(), api, gate) {
		t.Fatal("registered before assignment")
	}
	set := net.sealedIndexerSet(world.guest, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MAIL)
	set.SidecarId, set.EnclaveId = nil, world.joined.Bootstrap.GetEnclaveId()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	if !host.mayRegister(t.Context(), api, gate) {
		t.Fatal("assigned receiver was refused")
	}
	granted = false
	if host.mayRegister(t.Context(), api, gate) {
		t.Fatal("registered without a listen grant")
	}
	granted = true
	api.status.Enabled = false
	if host.mayRegister(t.Context(), api, gate) || api.enableCount != 0 {
		t.Fatal("enabled mail or used a disabled network")
	}
}

// Run the local engine and remote registration on a private dispatcher.
// It advertises only after a sealed designation opens, and closes on loss.
func TestEnclaveIndexerBootSearch(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	host := world.host(t)
	running := world.running
	net := world.net
	authority := newSearchRemoteHostAuthority(running, net.networkId)
	key := testConfigSealKey(3)
	authority.services = ConfigIndexerServicesOpener(func(uint64) *EvsRepoKey { return key })
	budget, err := NewSidecarRemoteBudget(running.settings.Search, running.clock)
	if err != nil {
		t.Fatal(err)
	}
	remote := &daemonSearchRemoteHost{searchRemoteHostAuthority: authority, budget: budget.For(running)}
	if _, err := remote.open(); err == nil {
		t.Fatal("opened a search with no engine")
	}
	cache, err := running.SearchCache()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cache.Close)
	syncWorld := &testSyncWorld{cache: &testSearchCacheWorld{instance: running.instance, networkId: net.networkId, cache: cache,
		settings: running.settings.Search, clock: newIdentityTestClock()}, repoId: NewId(), refId: NewId(), head: testNewHeadWorld(), keepAll: true}
	syncWorld.source = newTestSyncSource(t, syncWorld.head.ref, syncWorld.repoId, syncWorld.refId)
	syncWorld.restart(t)
	engine, err := NewSearchEngine(&SearchEngineArgs{Settings: running.settings.Search, Cache: cache, Sync: syncWorld.sync,
		Gkm: newGkmRefusingClient(), Scope: &testSearchScope{}, Clock: running.clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	removeEngine, err := running.InstallSearchEngine(engine)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(removeEngine)
	registration, err := remote.open()
	if err != nil {
		t.Fatal(err)
	}
	defer registration.close()
	dispatcher := newSearchServeTestDispatcher()
	done := make(chan struct{})
	go func() { defer close(done); host.serveSearch(remote, dispatcher, registration) }()
	defer func() { host.cancel(); <-done }()
	world.clock.awaitPending(t, 1)
	if health := host.health(); health != (EnclaveReadiness{SearchUp: true}) {
		t.Fatalf("search-only health: %+v", health)
	}
	if registered, features := dispatcher.state(); registered || features != 0 {
		t.Fatal("advertised before a signed designation")
	}
	set := net.sealedIndexerSet(world.guest, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_SEARCH)
	set.SidecarId, set.EnclaveId = nil, world.joined.Bootstrap.GetEnclaveId()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	if host.health().SearchUp {
		t.Fatal("healthy without a required registration")
	}
	world.clock.advance(running.settings.Search.ServeRecheckInterval)
	world.clock.awaitPending(t, 1)
	if registered, features := dispatcher.state(); !registered || features != SubprotocolFeatureServesSearch {
		t.Fatal("sealed search was not registered")
	}
	if !host.health().SearchUp {
		t.Fatal("live registered engine did not report healthy")
	}
	engine.Close()
	if host.health().SearchUp {
		t.Fatal("closed engine remained healthy")
	}
	host.cancel()
	<-done
	if registered, features := dispatcher.state(); registered || features != 0 {
		t.Fatal("dispatcher leaked after role cancellation")
	}
}
