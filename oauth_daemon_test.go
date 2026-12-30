//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A native core over an in-memory committed binding and connection fixture. The returned function commits a
// successor, with its transport starting only when requested.
func newTestConnectionStatusCore(t *testing.T, store *ConnectionStore, binding *SidecarIdentityBinding, keys *sidecarIdentityKeys, running bool) (*Sidecar, func(int64, bool)) {
	t.Helper()
	networkId, connectInstanceId := binding.NetworkId, NewId()
	instance, secrets := newIdentityTestSecrets(t, networkId)
	t.Cleanup(keys.erase)
	core := testComputeSidecar()
	core.ctx, core.instance, core.networkId = t.Context(), instance, &networkId
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectionComponentName, func(*Sidecar) (*ConnectionStore, error) {
			return store, nil
		}, nil),
	}))
	commit := func(generation int64) *SidecarIdentity {
		t.Helper()
		binding.Generation, binding.ClientId = generation, NewId()
		signed, err := NewSidecarIdentityBinding(binding, keys.identitySeed, keys.clientKeySeed)
		if err != nil {
			t.Fatal(err)
		}
		identity, err := persistSidecarIdentity(secrets, keys, signed)
		if err != nil {
			t.Fatal(err)
		}
		if err := instance.RecordNetwork(SidecarNetworkRecord{
			NetworkId: networkId, SidecarId: identity.SidecarId, ClientId: identity.ClientId,
			ConnectInstanceId: connectInstanceId, Generation: generation,
		}); err != nil {
			t.Fatal(err)
		}
		return identity
	}
	start := func(identity *SidecarIdentity) {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		core.setIdentity(secrets, identity)
		previous := core.generation
		core.generation = &sidecarGeneration{
			identity: identity, networkId: networkId, generation: identity.Generation, ctx: ctx, cancel: cancel,
		}
		if previous != nil {
			previous.cancel()
		}
	}
	identity := commit(binding.Generation)
	if running {
		start(identity)
	} else {
		core.setIdentity(secrets, identity)
	}
	return core, func(generation int64, running bool) {
		identity := commit(generation)
		if running {
			start(identity)
		}
	}
}

// An enrolled core for a device of the synthetic seal world.
func newTestConnectionStatusDeviceCore(t *testing.T, device *testConnectionDevice) (*Sidecar, func(int64, bool)) {
	t.Helper()
	binding := testBindingFields()
	binding.SidecarId = device.id
	identitySeed, clientKeySeed := testBindingSeeds()
	keys := &sidecarIdentityKeys{identitySeed: identitySeed, clientKeySeed: clientKeySeed}
	return newTestConnectionStatusCore(t, device.store, binding, keys, true)
}

// Runs a fixture change between copying a real in-memory record and returning it to the reader.
type testConnectionStatusRepos struct {
	connectionRepos
	afterRead func()
	readErr   error
}

// See connectionRepos.
func (self *testConnectionStatusRepos) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	file, err := self.connectionRepos.readFile(ctx, repoId, path, maxByteCount)
	if err != nil || file == nil || path != connectionFileName {
		return file, err
	}
	if self.afterRead != nil {
		self.afterRead()
	}
	if self.readErr != nil {
		return nil, self.readErr
	}
	return file, nil
}

// Runs a fixture change during policy lookup for the projection.
type testConnectionStatusDefinitions struct {
	ServiceDefinitionSource
	afterRead func()
	readErr   error
}

// See ServiceDefinitionSource.
func (self *testConnectionStatusDefinitions) ServiceDefinitions() (*ServiceDefinitions, error) {
	definitions, err := self.ServiceDefinitionSource.ServiceDefinitions()
	if err != nil {
		return nil, err
	}
	if self.afterRead != nil {
		self.afterRead()
	}
	if self.readErr != nil {
		return nil, self.readErr
	}
	return definitions, nil
}

// Changes the installed authority just before the independent follower supplies its member proof.
type testConnectionStatusMemberHost struct {
	deviceSealHost
	beforeSelf func()
}

// See deviceSealHost.
func (self *testConnectionStatusMemberHost) self() (*deviceSealSelf, error) {
	self.beforeSelf()
	return self.deviceSealHost.self()
}

// One authenticated local list over a private synthetic record.
type testConnectionStatusRead struct {
	core   *Sidecar
	device *testConnectionDevice
	bind   func(int64, bool)
}

// Builds the positive list before installing a fixture change.
func newTestConnectionStatusRead(t *testing.T) *testConnectionStatusRead {
	t.Helper()
	_, _, _, desktop := newTestConnectionWorld(t)
	if _, err := desktop.store.Save(t.Context(), testConnectionGoogleSave(t, "personal", []byte("synthetic-refresh"))); err != nil {
		t.Fatal(err)
	}
	core, bind := newTestConnectionStatusDeviceCore(t, desktop)
	requireTestConnectionStatus(t, core)
	return &testConnectionStatusRead{core: core, device: desktop, bind: bind}
}

// Makes the change after the scan has picked up its private record.
func (self *testConnectionStatusRead) afterRead(change func()) {
	self.device.store.repos = &testConnectionStatusRepos{connectionRepos: self.device.repos, afterRead: change}
}

// Withdraws the device's consent while leaving its membership and enrollment intact.
func (self *testConnectionStatusRead) withdraw() {
	self.device.world.withdraw(*self.device.member, self.device.id)
}

// The list contains the known fixture record while its scope still holds.
func requireTestConnectionStatus(t *testing.T, core *Sidecar) {
	t.Helper()
	statuses, err := core.ConnectionStatuses(t.Context())
	if err != nil || len(statuses) != 1 || statuses[0].Label != "personal" {
		t.Fatalf("the authorized scope returned %v, %v", statuses, err)
	}
}

// A lost read contains no data.
func requireTestConnectionStatusRefusal(t *testing.T, ctx context.Context, core *Sidecar, expected error) {
	t.Helper()
	statuses, err := core.ConnectionStatuses(ctx)
	if statuses != nil || !errors.Is(err, expected) {
		t.Fatalf("a lost scope returned %v, %v, want %v", statuses, err, expected)
	}
}

// The native list carries display fields only, skips a removed record, and reads only the member's own repos.
func TestConnectionStatusesMetadataOnly(t *testing.T) {
	world, _, definitions, desktop := newTestConnectionWorld(t)
	ctx := t.Context()
	const refreshToken = "synthetic-status-refresh-canary"
	save := testConnectionGoogleSave(t, "personal", []byte(refreshToken))
	save.Account.Name = "person@calendar.example"
	if _, err := desktop.store.Save(ctx, save); err != nil {
		t.Fatal(err)
	}
	removed, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "disconnected", []byte(refreshToken)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.store.Update(ctx, removed.RepoId, func(connection *Connection) (*Connection, error) {
		connection.State = ConnectionStateRemoved
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
	otherMemberId := NewId()
	other := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &otherMemberId, consented: true}, definitions, nil)
	if _, err := other.store.Save(ctx, testConnectionGoogleSave(t, "other-member", []byte(refreshToken))); err != nil {
		t.Fatal(err)
	}
	desktop.repos.failWrites(errors.New("listing cannot write"))
	core, _ := newTestConnectionStatusDeviceCore(t, desktop)
	statuses, err := core.ConnectionStatuses(ctx)
	if err != nil || len(statuses) != 1 {
		t.Fatalf("got %d statuses, want the one current connection: %v", len(statuses), err)
	}
	status := statuses[0]
	if status.Label != save.Label || status.Service != save.ServiceId || status.Account != save.Account.Name ||
		status.State != ConnectionStateActive || !slices.Equal(status.Scopes, save.Scopes) {
		t.Errorf("unexpected connection metadata: %+v", status)
	}
	data, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	fieldNames := []string{"label", "service", "account", "state", "features", "scopes"}
	if len(fields) != len(fieldNames) || bytes.Contains(data, []byte(refreshToken)) {
		t.Fatalf("unexpected fields in connection metadata: %s", data)
	}
	for _, name := range fieldNames {
		if _, ok := fields[name]; !ok {
			t.Errorf("connection metadata is missing %s", name)
		}
	}
	if got := string(fields["features"]); got != `[{"name":"calendar","on":true}]` {
		t.Errorf("unexpected features: %s", got)
	}
}

// Platform grants and current policy set feature status. Withdrawing consent refuses the same running core.
func TestConnectionStatusesConsentAndGrants(t *testing.T) {
	world, memberId, definitions, desktop := newTestConnectionWorld(t)
	ctx := t.Context()
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("synthetic-desktop-refresh"))); err != nil {
		t.Fatal(err)
	}
	phone := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{
		member: &memberId, consented: true, readOnly: true, platform: DeviceSealPlatformIos,
	}, definitions, nil)
	withoutDefinitions := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{
		member: &memberId, consented: true,
	}, nil, nil)
	for _, device := range []*testConnectionDevice{phone, withoutDefinitions} {
		core, _ := newTestConnectionStatusDeviceCore(t, device)
		statuses, err := core.ConnectionStatuses(ctx)
		if err != nil || len(statuses) != 1 {
			t.Fatalf("a consented device on %s got %d statuses: %v", device.platform, len(statuses), err)
		}
		if features := statuses[0].Features; len(features) != 1 || features[0].Name != "calendar" || features[0].On {
			t.Errorf("a device on %s with no applicable grant got %+v", device.platform, features)
		}
		world.withdraw(memberId, device.id)
		if statuses, err := core.ConnectionStatuses(ctx); statuses != nil || !errors.Is(err, ErrConnectionRefused) {
			t.Errorf("a device on %s after consent withdrawal got %v, %v", device.platform, statuses, err)
		}
	}
}

// Consent is checked again after a private record was read.
func TestConnectionStatusesRefusesConsentWithdrawnDuringRead(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	read.afterRead(read.withdraw)
	requireTestConnectionStatusRefusal(t, t.Context(), read.core, ErrConnectionRefused)
}

// A consented device associated with a new member cannot receive the earlier member's list.
func TestConnectionStatusesRefusesChangedMemberDuringProjection(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	device := read.device
	otherMemberId := NewId()
	device.world.stateLock.Lock()
	device.world.consentIds[otherMemberId] = []Id{device.id}
	device.world.stateLock.Unlock()
	device.store.definitions = &testConnectionStatusDefinitions{
		ServiceDefinitionSource: device.store.definitions,
		afterRead:               func() { device.member = &otherMemberId },
	}
	requireTestConnectionStatusRefusal(t, t.Context(), read.core, ErrConnectionRefused)
	if _, memberId, err := device.store.member(false); err != nil || memberId != otherMemberId {
		t.Fatalf("the new member did not have current consent: %v, %v", memberId, err)
	}
}

// A committed replacement and an already running successor both retire the original scope.
func TestConnectionStatusesRefusesReboundGenerationDuringRead(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	read.afterRead(func() { read.bind(2, false) })
	requireTestConnectionStatusRefusal(t, t.Context(), read.core, ErrConnectionRefused)

	read.device.store.repos = read.device.repos
	read.bind(3, true)
	requireTestConnectionStatus(t, read.core)
	read.afterRead(func() { read.bind(4, true) })
	requireTestConnectionStatusRefusal(t, t.Context(), read.core, ErrConnectionRefused)
	read.device.store.repos = read.device.repos
	requireTestConnectionStatus(t, read.core)
}

// A closed core discards the data read under its earlier scope.
func TestConnectionStatusesRefusesClosedCoreDuringRead(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	read.afterRead(read.core.Close)
	requireTestConnectionStatusRefusal(t, t.Context(), read.core, ErrConnectionRefused)
}

// Reopening with the same binding does not restore the earlier instance lifetime.
func TestConnectionStatusesRefusesReopenedInstanceDuringRead(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	read.afterRead(func() {
		read.core.instance.Lock()
		if err := read.core.instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
	})
	requireTestConnectionStatusRefusal(t, t.Context(), read.core, ErrConnectionRefused)
	read.device.store.repos = read.device.repos
	requireTestConnectionStatus(t, read.core)
}

// Caller cancellation is observed even if the last repo read returned its full record.
func TestConnectionStatusesHonorsCallerCancellationAfterRead(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	read.afterRead(cancel)
	requireTestConnectionStatusRefusal(t, ctx, read.core, context.Canceled)
}

// Repo and definition failures remain meaningful only on the scope that did the read.
func TestConnectionStatusesFencesErrorsWithReadAuthority(t *testing.T) {
	for _, definitionRead := range []bool{false, true} {
		read := newTestConnectionStatusRead(t)
		store := read.device.store
		definitions := store.definitions
		if definitionRead {
			for _, policyErr := range []error{nil, ErrComputeComponentUnavailable} {
				store.definitions = NewServicePolicyDefinitionSource(func() (*ComputePolicy, error) {
					return nil, policyErr
				}, nil)
				statuses, err := read.core.ConnectionStatuses(t.Context())
				if err != nil || len(statuses) != 1 || len(statuses[0].Features) != 1 || statuses[0].Features[0].On {
					t.Fatalf("an absent policy (%v) returned %v, %v", policyErr, statuses, err)
				}
			}
		}
		sentinel := errors.New("synthetic read failure")
		fail := func(change func()) {
			if definitionRead {
				store.definitions = &testConnectionStatusDefinitions{
					ServiceDefinitionSource: definitions, afterRead: change, readErr: sentinel,
				}
			} else {
				store.repos = &testConnectionStatusRepos{
					connectionRepos: read.device.repos, afterRead: change, readErr: sentinel,
				}
			}
		}
		fail(nil)
		if statuses, err := read.core.ConnectionStatuses(t.Context()); statuses != nil ||
			!errors.Is(err, sentinel) || (definitionRead && !errors.Is(err, ErrConnectionService)) {
			t.Fatalf("a definition read=%t within scope returned %v, %v", definitionRead, statuses, err)
		}
		fail(read.withdraw)
		if statuses, err := read.core.ConnectionStatuses(t.Context()); statuses != nil ||
			!errors.Is(err, ErrConnectionRefused) || errors.Is(err, sentinel) {
			t.Fatalf("a definition read=%t after withdrawal returned %v, %v", definitionRead, statuses, err)
		}
	}
}

// The fixture's owner can have a running transport, a private row, or a crossed signing key.
type testConnectionStatusReplicaArgs struct {
	running           bool
	withConnection    bool
	differentIdentity bool
}

// A real member replica uses the signed fixture config for admission and consent. Only its file store is synthetic.
func newTestConnectionStatusReplica(t *testing.T, args testConnectionStatusReplicaArgs) (*Sidecar, *MemberReplica, *ConnectionStore) {
	t.Helper()
	net := newTestConfigNet(t)
	memberId, device := net.consentedMember("connection status replica member")
	return newTestConnectionReplica(t, args, net, memberId, device)
}

// Binds a paused or running native fixture to a device from the given signed network.
func newTestConnectionReplica(t *testing.T, args testConnectionStatusReplicaArgs, net *testConfigNet, memberId Id, device testConfigDevice) (*Sidecar, *MemberReplica, *ConnectionStore) {
	t.Helper()
	world := newTestDeviceSealWorld(t)
	owner := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{
		member: &memberId, consented: true,
	}, newTestConnectionDefinitions(t), nil)
	if args.withConnection {
		if _, err := owner.store.Save(t.Context(), testConnectionGoogleSave(t, "personal", []byte("synthetic-refresh"))); err != nil {
			t.Fatal(err)
		}
	}
	binding := testBindingFields()
	binding.NetworkId, binding.SidecarId = net.networkId, device.sidecarId
	identitySeed, clientKeySeed := testBindingSeeds()
	if !args.differentIdentity {
		clear(identitySeed)
		identitySeed = device.key.Seed()
	}
	keys := &sidecarIdentityKeys{identitySeed: identitySeed, clientKeySeed: clientKeySeed}
	core, _ := newTestConnectionStatusCore(t, owner.store, binding, keys, args.running)
	_, cancelConfig := context.WithCancel(t.Context())
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, clock: core.settings.ClockOrReal(), cancel: cancelConfig}
	client.configLog.Store(net.log)
	follower := &SidecarConfigFollower{
		state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, cancel: cancelConfig,
	}
	core.configFollower.Store(follower)
	core.authorities.authority = client.Authority()
	replicaCtx, cancelReplica := context.WithCancel(t.Context())
	// the replica's Close closes it, which asks its settings what to end
	evs := &EvsClient{settings: DefaultEvsSettings()}
	evs.subscriber = newEvsSubscriber(evs)
	replica := &MemberReplica{
		running: core, identity: *core.Identity(), ctx: replicaCtx, cancel: cancelReplica,
		evs: evs, follower: follower,
	}
	t.Cleanup(replica.Close)
	core.memberReplica = replica
	owner.store.sealer.host = &deviceSealSidecarHost{sidecar: core}
	return core, replica, owner.store
}

// The verified member can have an empty list without a file client.
func TestConnectionStatusesReturnsAuthorizedEmptyList(t *testing.T) {
	core, replica, _ := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{})
	replica.evs = nil
	statuses, err := core.ConnectionStatuses(t.Context())
	if err != nil || statuses == nil || len(statuses) != 0 {
		t.Fatalf("the authorized empty scope returned %v, %v", statuses, err)
	}
	data, err := json.Marshal(statuses)
	if err != nil || string(data) != "[]" {
		t.Fatalf("the authorized empty scope encoded as %s, %v", data, err)
	}
}

// A standing verified member replica can read while its transport is paused.
func TestConnectionStatusesReadsVerifiedPausedReplica(t *testing.T) {
	core, replica, _ := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{withConnection: true})
	if core.runningGeneration() != nil || core.EvsClient() != replica.evs {
		t.Fatal("the fixture lacks a verified replica without transport")
	}
	requireTestConnectionStatus(t, core)
}

// A closed registered replica refuses the result even while the legacy read authority and transport are live.
func TestConnectionStatusesRefusesUnavailableRegisteredReplica(t *testing.T) {
	core, replica, store := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{running: true, withConnection: true})
	requireTestConnectionStatus(t, core)
	repos := store.repos
	// The first step of replica.Close retires the owner, before the follower and its verified config close.
	store.repos = &testConnectionStatusRepos{connectionRepos: repos, afterRead: replica.cancel}
	requireTestConnectionStatusRefusal(t, t.Context(), core, ErrConnectionRefused)
	if generation := core.runningGeneration(); generation == nil || generation.ctx.Err() != nil {
		t.Fatal("the standing transport was lost")
	}
	if _, _, err := store.member(false); err != nil {
		t.Fatalf("the current store authority was lost: %v", err)
	}
	store.repos = repos
	requireTestConnectionStatusRefusal(t, t.Context(), core, ErrConnectionRefused)
	core.memberReplica = nil
	requireTestConnectionStatus(t, core)
}

// Installed admission can end while the replica's verified follower still consents to the same device.
func TestConnectionStatusesRefusesLostReplicaAdmission(t *testing.T) {
	core, replica, store := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{withConnection: true})
	requireTestConnectionStatus(t, core)
	store.repos = &testConnectionStatusRepos{
		connectionRepos: store.repos,
		afterRead:       func() { core.InstallAuthority(nil) },
	}
	requireTestConnectionStatusRefusal(t, t.Context(), core, ErrConnectionRefused)
	if replica.Config() == nil || replica.Evs() != nil || core.Admitted() {
		t.Fatal("the fixture lost the verified follower or kept the installed admission")
	}
	if _, _, err := store.member(false); err != nil {
		t.Fatalf("the follower lost the original device's consent: %v", err)
	}

	empty, _, _ := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{})
	if statuses, err := empty.ConnectionStatuses(t.Context()); statuses == nil || len(statuses) != 0 || err != nil {
		t.Fatalf("the approved empty scope returned %v, %v", statuses, err)
	}
	empty.InstallAuthority(nil)
	requireTestConnectionStatusRefusal(t, t.Context(), empty, ErrConnectionRefused)
}

// The same installed authority can advance to a signed revocation while the replica's follower still consents.
func TestConnectionStatusesRefusesAdvancedReplicaAdmission(t *testing.T) {
	core, replica, store := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{withConnection: true})
	net := newTestConfigNet(t)
	_, device := net.consentedMember("connection status replica member")
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	authority := client.Authority()
	core.authorities.authority = authority
	changes := core.authorities.changes
	before := client.State()
	if config := replica.Config(); config == nil || config == client || config.State() == before {
		t.Fatal("the fixture needs two distinct verified config snapshots")
	}
	requireTestConnectionStatus(t, core)

	host := store.sealer.host
	store.repos = &testConnectionStatusRepos{
		connectionRepos: store.repos,
		afterRead: func() {
			store.sealer.host = &testConnectionStatusMemberHost{
				deviceSealHost: host,
				beforeSelf: func() {
					store.sealer.host = host
					net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
						net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
				},
			}
		},
	}
	requireTestConnectionStatusRefusal(t, t.Context(), core, ErrConnectionRefused)
	if core.authority() != authority || core.authorities.changes != changes ||
		client.State() == before || core.Admitted() || replica.Evs() != nil {
		t.Fatal("the signed revoke did not advance the same installed authority and veto the file client")
	}
	if _, _, err := store.member(false); err != nil {
		t.Fatalf("the independent follower should still consent to the device: %v", err)
	}
}

// Verified consent for the id is insufficient when its admitted key differs from the committed device's key.
func TestConnectionStatusesRefusesMismatchedReplicaIdentityKey(t *testing.T) {
	core, replica, store := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{differentIdentity: true})
	if replica.Config() == nil || replica.Evs() != nil {
		t.Fatal("the fixture did not expose standing config with a refused identity key")
	}
	if _, _, err := store.member(false); err != nil {
		t.Fatalf("the signed state should still consent to the device id: %v", err)
	}
	requireTestConnectionStatusRefusal(t, t.Context(), core, ErrConnectionRefused)
}

// Test-only protected config head content. The signed BASE names the digest over the exact files, not just
// the broker rows or a fixture's version number.
type testConnectionServiceHead struct {
	version uint64
	head    *ConfigHead
}

// The configuration writer and the independently verified member and admission readers for Browse.
type testConnectionServiceWorld struct {
	t        *testing.T
	features AuthFeature
	net      *testConfigNet
	// the member's first device, which signs for them
	consented   testConfigDevice
	device      testConfigDevice
	core        *Sidecar
	replica     *MemberReplica
	member      *ConfigClient
	admission   *ConfigClient
	connections *ConnectionStore
	heads       map[[sha256.Size]byte]testConnectionServiceHead
	acl         *AclFollower
	allowHeads  bool
	attest      *testAttestStoreWorld
	policies    *ComputePolicyStore
	// the gate of the components installed last, nil for none
	gate *ComputePolicyGate
}

// A real signed, read-only, paused member with no connection repositories or provider transport.
func newTestConnectionServiceWorld(t *testing.T) *testConnectionServiceWorld {
	t.Helper()
	return newTestConnectionServiceWorldOf(t, AuthFeatureComputePolicy)
}

// newTestConnectionServiceWorld on a network whose signed settings turn these features on.
func newTestConnectionServiceWorldOf(t *testing.T, features AuthFeature) *testConnectionServiceWorld {
	t.Helper()
	net := newTestConfigNet(t)
	memberId, consented := net.consentedMember("catalogue member")
	device := net.device("catalogue read-only device", memberId)
	net.admitDevice(consented, device, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	core, replica, connections := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{}, net, memberId, device)
	replica.evs = nil
	connections.repos = nil
	connections.definitions = nil
	connections.sealer.host = &testConnectionServiceMember{host: &deviceSealSidecarHost{sidecar: core}}
	fixture := &testConnectionServiceWorld{
		t:           t,
		features:    features,
		net:         net,
		consented:   consented,
		device:      device,
		core:        core,
		replica:     replica,
		connections: connections,
		heads:       map[[sha256.Size]byte]testConnectionServiceHead{},
		attest:      newTestAttestStoreWorld(t),
	}
	fixture.member, fixture.admission = fixture.reader(), fixture.reader()
	replica.follower.client = fixture.member
	core.authorities.authority = fixture.admission.Authority()
	engine := NewAclEngine(device.sidecarId, &sidecarConfigFollowerAclStates{client: fixture.member}, nil, nil)
	replica.follower.aclEngine = engine
	fixture.acl = &AclFollower{
		args:           &AclFollowerArgs{Source: fixture.member, Heads: fixture, Engine: engine},
		settings:       DefaultAclSettings(),
		ctx:            t.Context(),
		log:            NewNoopLogger(),
		localInstalled: NewMonitorValue[*AclLocalPolicy](nil),
		keyWaits:       NewMonitorValue(false),
	}
	fixture.policies = fixture.attest.open(t, 0)
	fixture.installComponents(true, true)
	entry := fixture.extend(`{"services":["zeta","alpha","other-os"],"generic":false}`)
	fixture.apply(fixture.member, entry)
	fixture.apply(fixture.admission, entry)
	fixture.compileACL()
	me, _, err := connections.member(false)
	if err != nil || !me.ReadOnly || replica.Evs() != nil || fixture.member.State() == fixture.admission.State() {
		t.Fatal("the fixture needs a paused and consented read-only device with two independent verified clients")
	}
	return fixture
}

// Creates an independently replayed client without scheduling a follow, so an ordinary notice can be held pending.
func (self *testConnectionServiceWorld) reader() *ConfigClient {
	self.t.Helper()
	log, err := NewConfigLog(testConfigLogSettings(), self.net.signedGenesis)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := log.ApplyRun(self.net.entries, self); err != nil {
		self.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(self.t.Context())
	self.t.Cleanup(cancel)
	client := &ConfigClient{
		args:     &ConfigClientArgs{NetworkId: self.net.networkId, Heads: self},
		ctx:      ctx,
		cancel:   cancel,
		clock:    newTestAttestClock(testAttestNow),
		log:      NewNoopLogger(),
		wake:     make(chan struct{}, 1),
		position: NewMonitorValue(log.State().n),
		floor:    log.Pin(),
	}
	client.configLog.Store(log)
	return client
}

// Publishes only the local fixture stores. No fetcher or connection service is constructed.
func (self *testConnectionServiceWorld) installComponents(withPolicy, withDisclosures bool) {
	registrations := []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectionComponentName, func(*Sidecar) (*ConnectionStore, error) {
			return self.connections, nil
		}, nil),
	}
	self.gate = nil
	if withPolicy {
		gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{Store: self.policies, Verifier: self.attest.verifier, Settings: DefaultAttestSettings()})
		if err != nil {
			self.t.Fatal(err)
		}
		self.gate = gate
		registrations = append(registrations, newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: self.policies, gate: gate}, nil
		}, nil))
	}
	if withDisclosures {
		registrations = append(registrations, newSidecarComputeRegistration(computeDisclosureComponentName, newComputeDisclosureComponent, nil))
	}
	self.core.compute.Store(newSidecarComputeComponents(self.core, registrations))
}

// The in-memory analogue of the protected head digest, with both the named version and every exact file framed.
func (self *testConnectionServiceWorld) headDigest(version uint64, head *ConfigHead) ([sha256.Size]byte, error) {
	files, err := head.ReadFiles()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	encoded, err := json.Marshal(struct {
		Network Id
		Version uint64
		Files   map[string][]byte
	}{Network: self.net.networkId, Version: version, Files: files})
	return sha256.Sum256(encoded), err
}

// Verifies the content returned for the BASE's version and chain, independent of the public rows' compile.
func (self *testConnectionServiceWorld) checkedHead(version uint64, chain []byte) (*ConfigHead, error) {
	if len(chain) != sha256.Size {
		return nil, ErrConfigHeadMismatch
	}
	entry, ok := self.heads[[sha256.Size]byte(chain)]
	if !ok || entry.version != version {
		return nil, ErrConfigHeadMismatch
	}
	digest, err := self.headDigest(version, entry.head)
	if err != nil || !bytes.Equal(digest[:], chain) {
		return nil, ErrConfigHeadMismatch
	}
	return entry.head, nil
}

// See ConfigHeadReader. Only the explicit setup or catch-up compile may open the protected config head.
func (self *testConnectionServiceWorld) ReadConfigHead(ctx context.Context, version uint64, chain []byte) (*ConfigHead, error) {
	if !self.allowHeads {
		self.t.Fatal("Browse attempted to read a config head")
	}
	return self.checkedHead(version, chain)
}

// See ConfigRowsSource.
func (self *testConnectionServiceWorld) Rows(network Id, rowsSha256 []byte) ([]byte, error) {
	return self.net.source.Rows(network, rowsSha256)
}

// The initial fixture BASE predates the private policy. Verify every later BASE against the protected head.
func (self *testConnectionServiceWorld) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	if check.Header.GetConfigVersion() == 1 {
		return self.net.source.CheckHead(check)
	}
	head, err := self.checkedHead(check.Header.GetConfigVersion(), check.Header.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	return CheckConfigBase(head, check, check.CompileRows)
}

// Signs a successor with the exact private source. The sequencer will publish it separately, allowing a held reader
// or an independently signed alternate successor to exercise the same-member policy boundary.
func (self *testConnectionServiceWorld) signedConfig(connect string) []byte {
	self.t.Helper()
	net := self.net
	state := net.log.State()
	base := state.Base()
	version := base.GetConfigVersion() + 1
	settings := &protocol.ServiceSettings{AuthFeatures: uint32(self.features)}
	var head *ConfigHead
	var err error
	if version == 2 {
		head, err = NewConfigHead(map[string][]byte{
			ConfigHeadGenesisPath:         net.signedGenesis,
			ConfigHeadServiceSettingsPath: net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings),
		})
	} else {
		head, err = self.checkedHead(base.GetConfigVersion(), base.GetConfigHeadSha256())
	}
	if err != nil {
		self.t.Fatal(err)
	}
	head, err = head.WithFile(ConfigHeadComputePath, []byte(`{"compute":{"connect":`+connect+`}}`))
	if err != nil {
		self.t.Fatal(err)
	}
	var records []ConfigFoldRecord
	for n := head.FoldedThrough() + 1; n <= net.n; n++ {
		records = append(records, testConfigRecordAt(net.entries, n))
	}
	head, err = head.WithFold(records, net.n)
	if err != nil {
		self.t.Fatal(err)
	}
	digest, err := self.headDigest(version, head)
	if err != nil {
		self.t.Fatal(err)
	}
	fold, err := net.log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: net.n})
	if err != nil {
		self.t.Fatal(err)
	}
	rows, err := CompileProjectionRows(head, fold)
	if err != nil {
		self.t.Fatal(err)
	}
	self.heads[digest] = testConnectionServiceHead{version: version, head: head}
	net.source.settings[digest] = settings
	header := net.baseHeader(net.baseOverRows(net.owner, rows, net.n, version, state.threshold))
	header.ConfigHeadSha256 = digest[:]
	return net.makeEntry(bridge.AuthEntryKindBase, net.sign(net.owner, bridge.SignedType_SIGNED_PROJECTION_HEADER, header))
}

// Advances the test sequencer independently of the two clients.
func (self *testConnectionServiceWorld) extend(connect string) []byte {
	self.t.Helper()
	entry := self.signedConfig(connect)
	if verdict := self.net.push(entry); !verdict.Accepted() {
		self.t.Fatal(verdict.Refusal)
	}
	return entry
}

// Applies the signed entry to one client using the same writer exclusion and retained floor as ordinary follow.
func (self *testConnectionServiceWorld) apply(client *ConfigClient, entry []byte) {
	self.t.Helper()
	client.followLock.Lock()
	defer client.followLock.Unlock()
	log := client.Log()
	verdict, err := log.Apply(entry, self)
	if err != nil || !verdict.Accepted() {
		self.t.Fatalf("the signed fixture entry was refused: %v, %v", verdict.Refusal, err)
	}
	client.stateLock.Lock()
	client.raiseFloorWithLock(log.Pin())
	client.stateLock.Unlock()
	client.position.Set(log.State().n)
}

// A synchronous use of the real follower's protected-head compile and atomic local installation.
func (self *testConnectionServiceWorld) compileACL() {
	self.t.Helper()
	state := self.member.State()
	digest := [sha256.Size]byte(state.Base().GetConfigHeadSha256())
	self.allowHeads = true
	local, head, err := self.acl.compileLocal(digest)
	self.allowHeads = false
	if err != nil {
		self.t.Fatal(err)
	}
	self.acl.local.Store(&aclFollowerLocal{headSha256: digest, local: local, head: head})
	if !self.acl.installWithLock(state) {
		self.t.Fatal("the verified local policy did not install")
	}
}

// Completes a real update during the second member lookup while still delegating both reads to their real host.
func (self *testConnectionServiceWorld) readAfterProjection(ctx context.Context, change func()) ([]*ServiceListedService, error) {
	self.t.Helper()
	defer self.changeBeforePublication(change)()
	return self.core.ConnectionServices(ctx)
}

// Runs a change during the final scope sample, after the catalogue and any disclosure text have been projected.
func (self *testConnectionServiceWorld) changeBeforePublication(change func()) func() {
	self.t.Helper()
	host := self.connections.sealer.host
	reads := 0
	self.connections.sealer.host = &testConnectionStatusMemberHost{
		deviceSealHost: host,
		beforeSelf: func() {
			reads++
			if reads == 2 {
				change()
			}
		},
	}
	return func() {
		self.connections.sealer.host = host
		if reads != 2 {
			self.t.Fatalf("the read made %d member lookups, want admission and publication", reads)
		}
	}
}

// Allows just the real verified membership and consent reads. The embedded nil interface fails the test if Browse
// touches any credential or repo method on the host.
type testConnectionServiceMember struct {
	deviceSealHost
	host *deviceSealSidecarHost
}

// See deviceSealHost.
func (self *testConnectionServiceMember) self() (*deviceSealSelf, error) { return self.host.self() }

// See deviceSealHost.
func (self *testConnectionServiceMember) consented(device Id, member Id) (bool, error) {
	return self.host.consented(device, member)
}

// A definition for a synthetic service whose operational data must stay inside the catalogue reader.
func testConnectionServiceDefinition(id, name string, incompatible bool) *ServiceDefinition {
	host := id + ".catalogue.example"
	platform := DeviceSealPlatformOfGoos(runtime.GOOS)
	clients := []*ServiceDefinitionClient{
		{Platform: ServicePlatformDesktop, ClientId: "catalogue-desktop", ClientSecret: "catalogue-fixture-secret",
			Redirect: &ServiceRedirect{Kind: ServiceRedirectLoopback, Path: "/cb/" + id}},
		{Platform: ServicePlatformIos, ClientId: "catalogue-ios",
			Redirect: &ServiceRedirect{Kind: ServiceRedirectIosCallback, Scheme: "example.catalogue", Path: "/cb/" + id}},
		{Platform: ServicePlatformAndroid, ClientId: "catalogue-android",
			Redirect: &ServiceRedirect{Kind: ServiceRedirectAndroidAppLink, Host: host, Path: "/cb/" + id}},
	}
	if incompatible {
		clients = slices.DeleteFunc(clients, func(client *ServiceDefinitionClient) bool {
			return string(client.Platform) == string(platform)
		})
	}
	return &ServiceDefinition{
		Id:       id,
		Name:     name,
		Issuer:   &ServiceIssuer{Url: "https://" + host, Discovery: ServiceDiscoveryOidc},
		Hosts:    []string{host},
		Clients:  clients,
		Binding:  ServiceBindingPerPlatform,
		Offline:  &ServiceOffline{Kind: ServiceOfflineImplicit},
		Identity: &ServiceIdentity{Scopes: []string{"openid"}, Claim: "sub"},
		Features: []*ServiceFeature{
			{Name: "read", Scopes: []string{"catalogue.read"}, Tools: []string{}, Words: []*ServiceFeatureWord{
				{Locale: "en", Text: "Read items"}, {Locale: "fr", Text: "Lire les elements"},
			}},
			{Name: "add", Scopes: []string{"catalogue.add"}, Tools: []string{}, Words: []*ServiceFeatureWord{
				{Locale: "en", Text: "Add items"},
			}},
		},
		ApiHosts:   &ServiceApiHosts{Hosts: []string{host}, Default: host},
		Rules:      []*ServiceRule{},
		Mask:       []string{},
		Rotation:   &ServiceRotation{Kind: ServiceRotationNone},
		Revocation: &ServiceRevocation{Kind: ServiceRevocationRfc7009},
		ModelRule:  ServiceModelAny,
		Egress:     AclComputeEgressAuto,
		Gate:       "G-CONN-" + id,
		Disclosure: "connect:" + id,
	}
}

// Exact allowed metadata from the baseline catalogue, in signed order.
const testConnectionServiceJSON = `[{"id":"zeta","name":"Zeta","features":[{"name":"read","words":"Read items"},{"name":"add","words":"Add items"}]},{"id":"alpha","name":"Alpha","features":[{"name":"read","words":"Read items"},{"name":"add","words":"Add items"}]}]`

// The exact reply after the network narrows its allowlist to Alpha.
const testConnectionAlphaJSON = `[{"id":"alpha","name":"Alpha","features":[{"name":"read","words":"Read items"},{"name":"add","words":"Add items"}]}]`

// The unfiltered synthetic catalogue. Network and platform policy each refuse a different entry.
func testConnectionServiceDefinitions() []*ServiceDefinition {
	return []*ServiceDefinition{
		testConnectionServiceDefinition("zeta", "Zeta", false),
		testConnectionServiceDefinition("other-os", "Other OS", true),
		testConnectionServiceDefinition("elsewhere", "Elsewhere", false),
		testConnectionServiceDefinition("alpha", "Alpha", false),
	}
}

// Builds an attestation policy document with the exact supplied service line and any extra disclosures.
func testConnectionServicePolicyDocument(t *testing.T, version int, definitions []*ServiceDefinition, disclosures ...*ComputePolicyDisclosure) []byte {
	t.Helper()
	var document map[string]json.RawMessage
	if err := json.Unmarshal(testAttestPolicyVersion(t, version), &document); err != nil {
		t.Fatal(err)
	}
	if definitions == nil {
		delete(document, "services")
	} else {
		line, err := json.Marshal(definitions)
		if err != nil {
			t.Fatal(err)
		}
		document["services"] = line
	}
	if len(disclosures) > 0 {
		var existing []*ComputePolicyDisclosure
		if err := json.Unmarshal(document["disclosures"], &existing); err != nil {
			t.Fatal(err)
		}
		line, err := json.Marshal(append(existing, disclosures...))
		if err != nil {
			t.Fatal(err)
		}
		document["disclosures"] = line
	}
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Admits the fixture's catalogue and disclosures through the release-certified verifier and sealed local store.
func (self *testConnectionServiceWorld) offer(version int, definitions []*ServiceDefinition, disclosures ...*ComputePolicyDisclosure) {
	self.t.Helper()
	document := testConnectionServicePolicyDocument(self.t, version, definitions, disclosures...)
	signature := testAttestSign(self.t, self.attest.keys.release, ComputePolicyNamespace, document)
	if _, err := self.policies.Offer(document, signature); err != nil {
		self.t.Fatal(err)
	}
}

// Checks the entire JSON reply, including field sets, order and empty arrays.
func (self *testConnectionServiceWorld) requireJSON(want string) {
	self.t.Helper()
	services, err := self.core.ConnectionServices(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	data, err := json.Marshal(services)
	if err != nil || string(data) != want {
		self.t.Fatalf("Browse: %s, %v, want %s", data, err, want)
	}
}

// A refused read never publishes a row or turns an error into an authorized empty catalogue.
func requireTestConnectionServiceRefusal[T any](t *testing.T, services []T, err, want error) {
	t.Helper()
	if services != nil || !errors.Is(err, want) {
		t.Fatalf("Browse: %v, %v, want nil rows and %v", services, err, want)
	}
}

// Confirms the refusal through the production core method.
func (self *testConnectionServiceWorld) requireRefusal(want error) {
	self.t.Helper()
	services, err := self.core.ConnectionServices(self.t.Context())
	requireTestConnectionServiceRefusal(self.t, services, err, want)
}

// A synthetic signed entry with English text and a nonzero effective time.
func testConnectionServiceDisclosure(id string, version uint32, summary string) *ComputePolicyDisclosure {
	return &ComputePolicyDisclosure{
		Id:      id,
		Version: version,
		SinceMs: testAttestNow.UnixMilli(),
		Locales: []*ComputePolicyDisclosureText{{Locale: "en", Summary: summary, Exposed: []string{}, Private: []string{}}},
	}
}

// Checks the native array and its complete display-only wire shape.
func (self *testConnectionServiceWorld) requireDisclosureJSON(locale, want string) {
	self.t.Helper()
	services, err := self.core.ConnectionServicesWithDisclosures(self.t.Context(), locale)
	if err != nil {
		self.t.Fatal(err)
	}
	data, err := json.Marshal(services)
	if err != nil || string(data) != want {
		self.t.Fatalf("Browse with disclosures: %s, %v, want %s", data, err, want)
	}
}

// A consented read-only device gets the whole signed locale and only the permitted service rows.
func TestConnectionServicesWithDisclosuresProjectsSignedText(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	zeta := testConnectionServiceDisclosure("connect:zeta", 1, "Zeta summary")
	zeta.Revision = 3
	zeta.Locales = append(zeta.Locales, &ComputePolicyDisclosureText{
		Locale:  "fr",
		Summary: "Résumé de Zeta",
		Exposed: []string{"Premier élément", "Deuxième élément"},
		Private: []string{"Élément privé"},
	})
	alpha := testConnectionServiceDisclosure("connect:alpha", 1, "Alpha summary")
	alpha.Locales = append(alpha.Locales, &ComputePolicyDisclosureText{
		Locale: "fr", Summary: "Un formulaire pour <service>",
		Exposed: []string{}, Private: []string{},
	})
	support := testConnectionServiceDisclosure("support:urnetwork", 1, "Support stays outside the catalogue")
	fixture.offer(4, testConnectionServiceDefinitions(), alpha, support, zeta)
	component, err := fixture.core.computeDisclosures()
	if err != nil {
		t.Fatal(err)
	}
	component.marks.store = func() (SidecarStore, error) {
		t.Fatal("browsing reached the disclosure marks store")
		return nil, ErrConnectionRefused
	}
	fixture.requireDisclosureJSON("fr-CA",
		`[{"id":"zeta","name":"Zeta","features":[{"name":"read","words":"Read items"},{"name":"add","words":"Add items"}],`+
			`"policy_version":4,"disclosure":{"id":"connect:zeta","version":1,"revision":3,"locale":"fr","summary":"Résumé de Zeta","exposed":["Premier élément","Deuxième élément"],"private":["Élément privé"]}},`+
			`{"id":"alpha","name":"Alpha","features":[{"name":"read","words":"Read items"},{"name":"add","words":"Add items"}],`+
			`"policy_version":4,"disclosure":{"id":"connect:alpha","version":1,"revision":0,"locale":"en","summary":"Alpha summary","exposed":[],"private":[]}}]`)
	fixture.requireJSON(testConnectionServiceJSON)
}

// A verified empty result bypasses the registry, while a device with no verified release policy fails closed.
func TestConnectionServicesWithDisclosuresReturnsAuthorizedEmpty(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.installComponents(true, false)
	services, err := fixture.core.ConnectionServicesWithDisclosures(t.Context(), "fr")
	requireTestConnectionServiceRefusal(t, services, err, ErrComputeDisclosurePolicyUnavailable)
	fixture.requireJSON("[]")
	fixture.offer(4, nil)
	fixture.requireDisclosureJSON("fr", "[]")
	fixture.offer(5, []*ServiceDefinition{
		testConnectionServiceDefinition("other-os", "Other OS", true),
		testConnectionServiceDefinition("elsewhere", "Elsewhere", false),
	})
	fixture.requireDisclosureJSON("fr", "[]")
	fixture.offer(6, testConnectionServiceDefinitions())
	services, err = fixture.core.ConnectionServicesWithDisclosures(t.Context(), "fr")
	requireTestConnectionServiceRefusal(t, services, err, ErrComputeComponentUnavailable)
	malformed := testConnectionServiceDefinitions()
	malformed[0].Features = []*ServiceFeature{}
	fixture.offer(7, malformed)
	services, err = fixture.core.ConnectionServicesWithDisclosures(t.Context(), "fr")
	requireTestConnectionServiceRefusal(t, services, err, ErrServiceDefinition)
}

// A missing or unrenderable exact connect id suppresses the entire reply, including earlier valid rows.
func TestConnectionServicesWithDisclosuresRequiresCompleteSignedText(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	zeta := testConnectionServiceDisclosure("connect:zeta", 1, "Zeta summary")
	wrong := testConnectionServiceDisclosure("search:alpha", 1, "Unrelated search text")
	fixture.offer(4, testConnectionServiceDefinitions(), zeta, wrong)
	services, err := fixture.core.ConnectionServicesWithDisclosures(t.Context(), "en")
	requireTestConnectionServiceRefusal(t, services, err, ErrComputeDisclosureNotCarried)
	fixture.requireJSON(testConnectionServiceJSON)
	invalid := testConnectionServiceDisclosure("connect:alpha", 1, "An unfilled form for <service>")
	fixture.offer(5, testConnectionServiceDefinitions(), zeta, invalid)
	services, err = fixture.core.ConnectionServicesWithDisclosures(t.Context(), "en")
	requireTestConnectionServiceRefusal(t, services, err, ErrComputeDisclosureRefused)
	fixture.requireJSON(testConnectionServiceJSON)
}

// An independently loaded policy with the same verified version cannot stand in for the catalogue's own snapshot.
func TestConnectionServicesWithDisclosuresBindsExactSnapshot(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions(),
		testConnectionServiceDisclosure("connect:zeta", 1, "Zeta summary"),
		testConnectionServiceDisclosure("connect:alpha", 1, "Alpha summary"))
	other := fixture.attest.open(t, 0)
	policy, otherPolicy := fixture.policies.Newest(), other.Newest()
	if policy == nil || otherPolicy == nil || policy == otherPolicy || policy.Version != otherPolicy.Version {
		t.Fatal("the independently verified store did not have another policy object at the same version")
	}
	registry, err := fixture.core.ComputeDisclosureRegistry()
	if err != nil {
		t.Fatal(err)
	}
	registry.source = other
	services, err := fixture.core.ConnectionServicesWithDisclosures(t.Context(), "en")
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
}

// A signed update for the same service id defeats an in-flight reply. The next read presents the new signed text.
func TestConnectionServicesWithDisclosuresFencesPolicyPublication(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	definitions := testConnectionServiceDefinitions()
	zeta := testConnectionServiceDisclosure("connect:zeta", 1, "Zeta summary")
	alpha := testConnectionServiceDisclosure("connect:alpha", 1, "Alpha summary")
	fixture.offer(4, definitions, zeta, alpha)
	latest := testConnectionServiceDisclosure("connect:zeta", 2, "Updated Zeta summary")
	read := func() ([]*ConnectionServiceWithDisclosure, error) {
		defer fixture.changeBeforePublication(func() { fixture.offer(5, definitions, latest, alpha) })()
		return fixture.core.ConnectionServicesWithDisclosures(t.Context(), "en")
	}
	services, err := read()
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
	services, err = fixture.core.ConnectionServicesWithDisclosures(t.Context(), "en")
	if err != nil || len(services) != 2 || services[0].Id != "zeta" || services[0].PolicyVersion != 5 || services[1].PolicyVersion != 5 ||
		services[0].Disclosure.Id != "connect:zeta" ||
		services[0].Disclosure.Version != 2 || services[0].Disclosure.Summary != "Updated Zeta summary" {
		t.Fatalf("the next read returned %+v, %v", services, err)
	}
	fixture.requireJSON(testConnectionServiceJSON)
}

// The disclosure read shares the final admission and member scope checks.
func TestConnectionServicesWithDisclosuresFencesAdmissionAndScope(t *testing.T) {
	for _, change := range []struct {
		name string
		run  func(*testConnectionServiceWorld)
	}{
		{name: "revoked", run: func(fixture *testConnectionServiceWorld) {
			net := fixture.net
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				net.revocation(fixture.device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			fixture.apply(fixture.admission, net.entries[len(net.entries)-1])
		}},
		{name: "retired", run: func(fixture *testConnectionServiceWorld) { fixture.replica.cancel() }},
		{name: "narrowed", run: func(fixture *testConnectionServiceWorld) {
			entry := fixture.extend(`{"services":["alpha"]}`)
			fixture.apply(fixture.member, entry)
			fixture.apply(fixture.admission, entry)
			fixture.compileACL()
		}},
	} {
		fixture := newTestConnectionServiceWorld(t)
		fixture.offer(4, testConnectionServiceDefinitions(),
			testConnectionServiceDisclosure("connect:zeta", 1, "Zeta summary"),
			testConnectionServiceDisclosure("connect:alpha", 1, "Alpha summary"))
		read := func() ([]*ConnectionServiceWithDisclosure, error) {
			defer fixture.changeBeforePublication(func() { change.run(fixture) })()
			return fixture.core.ConnectionServicesWithDisclosures(t.Context(), "en")
		}
		services, err := read()
		if services != nil || !errors.Is(err, ErrConnectionRefused) {
			t.Errorf("%s member got %v, %v, want no rows and %v", change.name, services, err, ErrConnectionRefused)
		}
	}
}

// Only the signed, compatible, network-allowed service names and English feature consent words reach the app.
func TestConnectionServicesProjectsVerifiedMetadata(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	fixture.requireJSON(testConnectionServiceJSON)
	// The normal native composition uses one client for both judgments.
	fixture.core.authorities.authority = fixture.member.Authority()
	fixture.requireJSON(testConnectionServiceJSON)
}

// A device that connects nothing itself still names what the member's other devices connected: a service of another
// platform is there, one the network refuses is not.
func TestConnectionServicesAnywhereNamesAnotherPlatforms(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	services, err := fixture.core.ConnectionServicesAnywhere(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, service := range services {
		names = append(names, service.Name)
	}
	if want := []string{"Zeta", "Other OS", "Alpha"}; !slices.Equal(names, want) {
		t.Fatalf("named %v, want %v", names, want)
	}
}

// Whether anything asked for a newer policy since the components were installed.
func (self *testConnectionServiceWorld) wanted() bool {
	select {
	case <-self.gate.Wanted():
		return true
	default:
		return false
	}
}

// The services as a person looks at them have this device fetch a newer signed policy, which may name more of them, also
// where it holds none yet. Whoever reads them for anything else fetches nothing, nor does a device that is nobody's.
func TestConnectionServicesShownAskForANewerPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	for _, held := range []string{"no policy", "a policy"} {
		if held == "a policy" {
			fixture.installComponents(true, true)
			fixture.offer(4, nil)
		}
		fixture.requireJSON("[]")
		if _, err := fixture.core.ConnectionServicesAnywhere(t.Context()); err != nil || fixture.wanted() {
			t.Fatalf("%s: a read that shows nobody anything asks for a newer policy: %t, %v", held, fixture.wanted(), err)
		}
		_, err := fixture.core.ConnectionServicesWithDisclosures(t.Context(), "en")
		if (err == nil) != (held == "a policy") || !fixture.wanted() {
			t.Fatalf("%s: what a person looks at asks for a newer policy: %t, %v", held, fixture.wanted(), err)
		}
	}

	fixture.installComponents(true, true)
	fixture.core.stateLock.Lock()
	fixture.core.identity = nil
	fixture.core.stateLock.Unlock()
	if _, err := fixture.core.ConnectionServicesWithDisclosures(t.Context(), "en"); !errors.Is(err, ErrSidecarNoIdentity) || fixture.wanted() {
		t.Fatalf("a device that is nobody's asks for a newer policy: %t, %v", fixture.wanted(), err)
	}
}

// Empty catalogues, a signed removal of every available service, and a disabled network are valid empty replies.
func TestConnectionServicesReturnsAuthorizedEmptyCatalogue(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.requireJSON("[]")
	fixture.offer(4, nil)
	fixture.requireJSON("[]")
	fixture.offer(5, testConnectionServiceDefinitions())
	fixture.requireJSON(testConnectionServiceJSON)
	fixture.offer(6, []*ServiceDefinition{testConnectionServiceDefinition("elsewhere", "Elsewhere", false)})
	fixture.requireJSON("[]")
	fixture.offer(7, testConnectionServiceDefinitions())
	entry := fixture.extend(`{"enabled":false}`)
	fixture.apply(fixture.member, entry)
	fixture.apply(fixture.admission, entry)
	fixture.compileACL()
	fixture.requireJSON("[]")
	malformed := testConnectionServiceDefinitions()
	malformed[0].Features = []*ServiceFeature{}
	fixture.offer(8, malformed)
	fixture.requireRefusal(ErrServiceDefinition)
}

// The build's release keys and namespace both matter even for a metadata-only catalogue.
func TestConnectionServicesRefusesForeignCatalogueSignatures(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	document := testConnectionServicePolicyDocument(t, 4, testConnectionServiceDefinitions())
	otherKeys := fixture.attest.keys
	for _, signature := range [][]byte{
		testAttestSign(t, otherKeys.otherRelease, ComputePolicyNamespace, document),
		testAttestSign(t, otherKeys.release, ComputePolicyStagingNamespace, document),
	} {
		if _, err := fixture.policies.Offer(document, signature); !errors.Is(err, ErrComputePolicyRefused) {
			t.Fatalf("a foreign catalogue was offered: %v", err)
		}
		fixture.requireJSON("[]")
	}
}

// A changed byte in the protected head fails under its signed name even when the public rows are identical.
func TestConnectionServicesBindsPrivateACLBytes(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	entry := fixture.signedConfig(`{"services":["alpha"]}`)
	header := fixture.net.baseHeader(entry)
	fold, err := fixture.net.log.foldRows(fixture.net.log.State(), header)
	if err != nil {
		t.Fatal(err)
	}
	digest := [sha256.Size]byte(header.GetConfigHeadSha256())
	bound := fixture.heads[digest]
	changed, err := bound.head.WithFile(ConfigHeadComputePath, []byte(`{"compute":{"connect":{"services":["zeta"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := CompileProjectionRows(changed, fold)
	if got := sha256.Sum256(rows); err != nil || !bytes.Equal(got[:], header.GetRowsSha256()) {
		t.Fatalf("the fixture did not preserve the signed public rows: %v", err)
	}
	fixture.heads[digest] = testConnectionServiceHead{version: bound.version, head: changed}
	independent := fixture.reader()
	if _, err := independent.Log().Apply(entry, fixture); !errors.Is(err, ErrConfigFork) {
		t.Fatalf("the base accepted substituted protected bytes: %v", err)
	}
	fixture.heads[digest] = bound
	fixture.apply(fixture.admission, entry)
}

// Two individually admitting clients at different confirmed positions cannot publish the older ACL's rows.
func TestConnectionServicesRequiresMatchingConfirmedPosition(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	fixture.requireJSON(testConnectionServiceJSON)
	old := fixture.member.State()
	entry := fixture.extend(`{"services":["alpha"]}`)
	fixture.apply(fixture.admission, entry)
	oldAcl, err := old.Acl()
	if err != nil {
		t.Fatal(err)
	}
	newAcl, err := fixture.admission.State().Acl()
	if err != nil || !proto.Equal(oldAcl.ComputeRows(), newAcl.ComputeRows()) || !fixture.core.Admitted() {
		t.Fatalf("the split should change only private service policy: %v", err)
	}
	fixture.requireRefusal(ErrConnectionRefused)
	fixture.apply(fixture.member, entry)
	fixture.requireRefusal(ErrComputePolicyUnread)
	fixture.compileACL()
	fixture.requireJSON(testConnectionAlphaJSON)
}

// Equal version numbers on separate signed branches do not establish a common confirmed cut.
func TestConnectionServicesRequiresMatchingConfirmedChain(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	first := fixture.signedConfig(`{"services":["alpha"]}`)
	second := fixture.signedConfig(`{"services":["zeta"]}`)
	fixture.apply(fixture.member, first)
	fixture.apply(fixture.admission, second)
	fixture.compileACL()
	member, admission := fixture.member.State(), fixture.admission.State()
	if member.n != admission.n || member.chain == admission.chain || !fixture.core.Admitted() {
		t.Fatal("the fixture did not create two still-admitting positions with distinct signatures and chains")
	}
	fixture.requireRefusal(ErrConnectionRefused)
}

// A real team notice to either reader fences a retained result before a follow can report withholding.
func TestConnectionServicesRefusesKnownHigherHint(t *testing.T) {
	for _, onMember := range []bool{true, false} {
		fixture := newTestConnectionServiceWorld(t)
		fixture.offer(4, testConnectionServiceDefinitions())
		fixture.requireJSON(testConnectionServiceJSON)
		entry := fixture.extend(`{"services":["alpha"]}`)
		client := fixture.admission
		if onMember {
			client = fixture.member
		}
		before := client.State()
		services, err := fixture.readAfterProjection(t.Context(), func() {
			client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: fixture.net.n})
		})
		requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
		if client.State() != before || !client.WithheldSince().IsZero() || client.Fork() != nil {
			t.Fatal("the notice should be the only evidence of a moved position")
		}
		fixture.requireRefusal(ErrConnectionRefused)
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
		fixture.compileACL()
		fixture.requireJSON(testConnectionAlphaJSON)
	}
}

// Both clients' retained floors matter, including a different held chain at the same position.
func TestConnectionServicesRefusesCrossedFloors(t *testing.T) {
	for _, onMember := range []bool{true, false} {
		fixture := newTestConnectionServiceWorld(t)
		fixture.offer(4, testConnectionServiceDefinitions())
		first := fixture.signedConfig(`{"services":["alpha"]}`)
		second := fixture.signedConfig(`{"services":["zeta"]}`)
		other := fixture.reader()
		fixture.apply(other, second)
		client := fixture.admission
		if onMember {
			client = fixture.member
		}
		client.stateLock.Lock()
		client.raiseFloorWithLock(other.State().Pin())
		client.stateLock.Unlock()
		fixture.requireRefusal(ErrConnectionRefused)
		fixture.apply(fixture.member, first)
		fixture.apply(fixture.admission, first)
		fixture.compileACL()
		// A separately held same-height pin still differs after the readers converge on the first branch.
		client.stateLock.Lock()
		client.raiseFloorWithLock(other.State().Pin())
		client.stateLock.Unlock()
		fixture.requireRefusal(ErrConnectionRefused)
	}
}

// An outstanding withholding observation fences a numerically caught-up reader until its own follow clears it.
func TestConnectionServicesRefusesOutstandingWithholding(t *testing.T) {
	for _, onMember := range []bool{true, false} {
		fixture := newTestConnectionServiceWorld(t)
		fixture.offer(4, testConnectionServiceDefinitions())
		client := fixture.admission
		if onMember {
			client = fixture.member
		}
		entry := fixture.extend(`{"services":["alpha"]}`)
		client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: fixture.net.n})
		client.followLock.Lock()
		client.stateLock.Lock()
		client.readHinted = client.hinted
		client.stateLock.Unlock()
		client.checkWithheld(&ConfigProjection{Tip: client.State().Pin()})
		client.followLock.Unlock()
		if client.WithheldSince().IsZero() {
			t.Fatal("the withholding observation did not stand")
		}
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
		fixture.compileACL()
		fixture.requireRefusal(ErrConnectionRefused)
		client.followLock.Lock()
		client.checkWithheld(&ConfigProjection{Tip: client.State().Pin()})
		client.followLock.Unlock()
		fixture.requireJSON(testConnectionAlphaJSON)
	}
}

// A stopped full log, a start fork and a re-derivation all veto the otherwise unchanged confirmed snapshots.
func TestConnectionServicesRefusesHeldOrForkedReaders(t *testing.T) {
	for _, plant := range []struct {
		name string
		stop func(*testConnectionServiceWorld, *ConfigClient)
	}{
		{name: "fork", stop: func(fixture *testConnectionServiceWorld, client *ConfigClient) {
			net := fixture.net
			entry := fixture.signedConfig(`{"services":["zeta"]}`)
			other := fixture.signedConfig(`{"services":["alpha"]}`)
			fixture.apply(client, entry)
			if _, err := client.Log().Apply(other, fixture); !errors.Is(err, ErrConfigFork) {
				net.t.Fatalf("the signed conflicting base did not fork: %v", err)
			}
			if client == fixture.member {
				fixture.apply(fixture.admission, entry)
			} else {
				fixture.apply(fixture.member, entry)
			}
			fixture.compileACL()
		}},
		{name: "held", stop: func(fixture *testConnectionServiceWorld, client *ConfigClient) {
			client.Log().authFeatures &^= AuthFeatureComputePolicy
			entry := fixture.signedConfig(`{"services":["alpha"]}`)
			_, err := client.Log().Apply(entry, fixture)
			var hold *ConfigForkError
			if !errors.As(err, &hold) || !hold.Held() {
				fixture.t.Fatalf("the feature refusal did not hold: %v", err)
			}
		}},
		{name: "re-derivation", stop: func(fixture *testConnectionServiceWorld, client *ConfigClient) {
			client.Log().startRederive(AuthFeatureComputePolicy)
		}},
		{name: "start fork", stop: func(fixture *testConnectionServiceWorld, client *ConfigClient) {
			client.holdStartFork(&ConfigForkError{N: client.State().n, Reason: "synthetic anchor conflict"}, nil)
		}},
	} {
		for _, onMember := range []bool{true, false} {
			fixture := newTestConnectionServiceWorld(t)
			fixture.offer(4, testConnectionServiceDefinitions())
			client := fixture.admission
			if onMember {
				client = fixture.member
			}
			plant.stop(fixture, client)
			if client.Fork() == nil || !proto.Equal(fixture.member.Pin(), fixture.admission.Pin()) {
				t.Fatalf("the %s plant must hold one reader at the common confirmed pin", plant.name)
			}
			fixture.requireRefusal(ErrConnectionRefused)
		}
	}
}

// Each partial acquisition unwinds when the second reader's follow, state or confirmed-log guard is held.
func TestConnectionServicesReleasesContendedProof(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	for _, check := range []struct {
		name string
		lock *sync.Mutex
	}{
		{name: "follow", lock: &fixture.admission.followLock},
		{name: "frontier", lock: &fixture.admission.stateLock},
		{name: "log", lock: &fixture.admission.Log().stateLock},
	} {
		services, err := func() ([]*ServiceListedService, error) {
			check.lock.Lock()
			defer check.lock.Unlock()
			type reply struct {
				services []*ServiceListedService
				err      error
			}
			result := make(chan reply, 1)
			go func() {
				services, err := fixture.core.ConnectionServices(t.Context())
				result <- reply{services: services, err: err}
			}()
			select {
			case got := <-result:
				return got.services, got.err
			case <-time.After(testScaled(10 * time.Second)):
				t.Fatalf("the read waited on a contended %s guard", check.name)
				return nil, nil
			}
		}()
		if services != nil || !errors.Is(err, ErrConnectionRefused) {
			t.Fatalf("the held %s guard gave %v, %v", check.name, services, err)
		}
		fixture.requireJSON(testConnectionServiceJSON)
	}
}

// A newer verified catalogue suppresses both a pending allowed result and a parse error from the prior catalogue.
func TestConnectionServicesFencesCataloguePublication(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		fixture := newTestConnectionServiceWorld(t)
		definitions := testConnectionServiceDefinitions()
		if malformed {
			definitions[0].Features = []*ServiceFeature{}
		}
		fixture.offer(4, definitions)
		if malformed {
			services, err := fixture.core.ConnectionServices(t.Context())
			requireTestConnectionServiceRefusal(t, services, err, ErrServiceDefinition)
			if strings.Contains(err.Error(), "catalogue-fixture-secret") {
				t.Fatal("the catalogue error exposed a client secret marker")
			}
		} else {
			fixture.requireJSON(testConnectionServiceJSON)
		}
		services, err := fixture.readAfterProjection(t.Context(), func() { fixture.offer(5, nil) })
		requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
		if errors.Is(err, ErrServiceDefinition) {
			t.Fatal("a retired catalogue published its parse error")
		}
		fixture.requireJSON("[]")
	}
}

// A real same-adapter revocation and a close of the already-registered replica both discard a pending catalogue.
func TestConnectionServicesFencesLiveAdmissionAndReplica(t *testing.T) {
	revoked := newTestConnectionServiceWorld(t)
	revoked.offer(4, testConnectionServiceDefinitions())
	priorAuthority := revoked.core.authority()
	services, err := revoked.readAfterProjection(t.Context(), func() {
		net := revoked.net
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
			net.revocation(revoked.device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		revoked.apply(revoked.admission, net.entries[len(net.entries)-1])
	})
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
	if revoked.core.authority() != priorAuthority || revoked.core.Admitted() {
		t.Fatal("the revocation did not veto the same installed adapter")
	}
	if _, _, err := revoked.connections.member(false); err != nil {
		t.Fatalf("the separate follower no longer consented: %v", err)
	}

	retired := newTestConnectionServiceWorld(t)
	retired.offer(4, testConnectionServiceDefinitions())
	services, err = retired.readAfterProjection(t.Context(), retired.replica.cancel)
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
	retired.requireRefusal(ErrConnectionRefused)
}

// The registered member scope, a readable ACL, an attestation component and the caller's context are distinct.
func TestConnectionServicesPreservesReadRefusals(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.installComponents(false, true)
	fixture.requireRefusal(ErrComputeComponentUnavailable)
	fixture.installComponents(true, true)
	fixture.offer(4, testConnectionServiceDefinitions())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	services, err := fixture.readAfterProjection(ctx, cancel)
	requireTestConnectionServiceRefusal(t, services, err, context.Canceled)
	services, err = fixture.core.ConnectionServices(ctx)
	requireTestConnectionServiceRefusal(t, services, err, context.Canceled)
	fixture.requireJSON(testConnectionServiceJSON)

	fixture.core.stateLock.Lock()
	fixture.core.identity = nil
	fixture.core.stateLock.Unlock()
	fixture.requireRefusal(ErrSidecarNoIdentity)
}

// A read-only device admitted only by a different member's invite still needs its own member's consent.
func TestConnectionServicesRefusesInvitedOnlyReadOnlyMember(t *testing.T) {
	net := newTestConfigNet(t)
	member := testConfigId("catalogue member without consent")
	net.admitMember(net.owner, member, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	device := net.device("invited read-only catalogue device", member)
	net.admitDevice(net.owner, device, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED|bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	core, _, connections := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{}, net, member, device)
	if !core.Admitted() {
		t.Fatal("the device's admission should stand")
	}
	if _, _, err := connections.member(false); !errors.Is(err, ErrConnectionRefused) {
		t.Fatalf("the signed invite alone gave member consent: %v", err)
	}
	services, err := core.ConnectionServices(t.Context())
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
	withDisclosures, err := core.ConnectionServicesWithDisclosures(t.Context(), "en")
	requireTestConnectionServiceRefusal(t, withDisclosures, err, ErrConnectionRefused)
}

// A narrower signed policy suppresses a pending reply even while consent and the public compute rows still agree.
func TestConnectionServicesFencesNarrowedACL(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	fixture.requireJSON(testConnectionServiceJSON)
	before, err := fixture.member.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	entry := fixture.extend(`{"services":["alpha"]}`)
	services, err := fixture.readAfterProjection(t.Context(), func() {
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
		fixture.compileACL()
	})
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
	after, err := fixture.member.State().Acl()
	if err != nil || !proto.Equal(before.ComputeRows(), after.ComputeRows()) || !fixture.core.Admitted() {
		t.Fatalf("the signed change moved public rows or admission: %v", err)
	}
	if _, _, err := fixture.connections.member(false); err != nil {
		t.Fatalf("the signed change withdrew member consent: %v", err)
	}
	fixture.requireJSON(testConnectionAlphaJSON)
}

// A running legacy transport can still serve List. Browse requires a verified snapshot, the registered replica's or a
// follower's, and a closed replica is no way around to the follower.
func TestConnectionServicesRequiresAStandingFollower(t *testing.T) {
	core, replica, _ := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{running: true})
	core.memberReplica = nil
	statuses, err := core.ConnectionStatuses(t.Context())
	if err != nil || statuses == nil || len(statuses) != 0 {
		t.Fatalf("the local legacy List gave %v, %v", statuses, err)
	}
	core.configFollower.Store((*SidecarConfigFollower)(nil))
	services, err := core.ConnectionServices(t.Context())
	if services != nil || err == nil || errors.Is(err, errConnectionReadMoved) {
		t.Fatalf("a device that follows nothing browsed %v, %v", services, err)
	}

	core.configFollower.Store(replica.follower)
	core.memberReplica = replica
	replica.cancel()
	services, err = core.ConnectionServices(t.Context())
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
}

// ur daemon opens no member replica: the follower of its network answers Browse in the replica's place, under the same
// checks of the installed admission and the confirmed policy (DESIGN-COMPUTE §15.1's ur connect <service>).
func TestConnectionServicesReadsADaemonsFollower(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(1, testConnectionServiceDefinitions())
	fixture.core.memberReplica = nil
	fixture.requireJSON(testConnectionServiceJSON)

	entry := fixture.extend(`{"services":["alpha"],"generic":false}`)
	services, err := fixture.readAfterProjection(t.Context(), func() {
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
		fixture.compileACL()
	})
	requireTestConnectionServiceRefusal(t, services, err, errConnectionReadMoved)
	fixture.requireJSON(testConnectionAlphaJSON)

	fixture.core.InstallAuthority(nil)
	fixture.requireRefusal(ErrConnectionRefused)
}

// A person's read is made again where the catalogue moved under it, and answers what stands then.
func TestSettledConnectionReadReadsAgainAfterTheStateMoved(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	entry := fixture.extend(`{"services":["alpha"]}`)
	reads := 0
	services, err := SettledConnectionRead(t.Context(), fixture.core, func(ctx context.Context) ([]*ServiceListedService, error) {
		reads += 1
		if reads == 1 {
			return fixture.readAfterProjection(ctx, func() {
				fixture.apply(fixture.member, entry)
				fixture.apply(fixture.admission, entry)
			})
		}
		if reads == 2 {
			// the log stands at the new entry, and the device has not compiled its policy yet
			services, err := fixture.core.ConnectionServices(ctx)
			requireTestConnectionServiceRefusal(t, services, err, ErrComputePolicyUnread)
			fixture.compileACL()
			return services, err
		}
		return fixture.core.ConnectionServices(ctx)
	})
	if err != nil || reads != 3 || len(services) != 1 || services[0].Id != "alpha" {
		t.Fatalf("after %d reads the person got %+v, %v", reads, services, err)
	}
}

// TOOL-4. So is one that met another of the person's devices at a secret repo, whose scope ends with its deletion: their
// act on one connection does not fail for another one.
func TestSettledConnectionReadPassesARepoBeingDeleted(t *testing.T) {
	for _, noServiceToken := range []error{errEvsNoServiceToken, errGkmNoServiceToken} {
		fixture := newTestConnectionServiceWorld(t)
		fixture.offer(4, testConnectionServiceDefinitions())
		reads := 0
		services, err := SettledConnectionRead(t.Context(), fixture.core, func(ctx context.Context) ([]*ServiceListedService, error) {
			if reads += 1; reads == 1 {
				return nil, testRepoScopeRefused(noServiceToken)
			}
			return fixture.core.ConnectionServices(ctx)
		})
		if err != nil || reads != 2 || len(services) == 0 {
			t.Errorf("after %d reads, the first of which met %v, the person got %d services, %v", reads, noServiceToken, len(services), err)
		}
	}
}

// A device the network removed is refused at once.
func TestSettledConnectionReadRefusesARemovedDeviceAtOnce(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	net := fixture.net
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(fixture.device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	entry := net.entries[len(net.entries)-1]
	fixture.apply(fixture.member, entry)
	fixture.apply(fixture.admission, entry)
	reads := 0
	services, err := SettledConnectionRead(t.Context(), fixture.core, func(ctx context.Context) ([]*ServiceListedService, error) {
		reads += 1
		return fixture.core.ConnectionServices(ctx)
	})
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
	if reads != 1 {
		t.Fatalf("a removed device's read was made %d times", reads)
	}
}

// What never settles is answered as it stands once the wait has passed.
func TestSettledConnectionReadEnds(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(4, testConnectionServiceDefinitions())
	settings := *fixture.connections.settings
	settings.ConnectionReadMovedTimeout, settings.ConnectionReadMovedInterval = 20*time.Millisecond, time.Millisecond
	fixture.connections.settings = &settings
	fixture.core.enrollLock.Lock()
	defer fixture.core.enrollLock.Unlock()
	reads := 0
	services, err := SettledConnectionRead(t.Context(), fixture.core, func(ctx context.Context) ([]*ServiceListedService, error) {
		reads += 1
		return fixture.core.ConnectionServices(ctx)
	})
	requireTestConnectionServiceRefusal(t, services, err, ErrConnectionRefused)
	if reads < 2 {
		t.Fatal("a held device was read once")
	}
}

// A clock whose first wait ends once change has been made: what a read waits for comes with the wait itself.
type testConnectionWaitClock struct {
	Clock
	now    time.Time
	waits  int
	change func()
}

func (self *testConnectionWaitClock) Now() time.Time {
	return self.now
}

func (self *testConnectionWaitClock) After(timeout time.Duration) <-chan time.Time {
	self.waits += 1
	self.now = self.now.Add(timeout)
	if change := self.change; change != nil {
		self.change = nil
		change()
	}
	ended := make(chan time.Time, 1)
	ended <- self.now
	return ended
}

// The service component a Sidecar runs tells a policy that is being installed from none, so its agents' calls wait for
// the one a statement has just moved.
func TestSidecarServiceComponentWaitsForAnInstallingPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	fixture.offer(1, testConnectionServiceDefinitions())
	clock := &testConnectionWaitClock{Clock: RealClock{}, now: testAttestNow, change: fixture.compileACL}
	fixture.core.clock = clock
	component, err := newSidecarServiceComponent(fixture.core)
	if err != nil {
		t.Fatal(err)
	}
	defer component.close()
	entry := fixture.extend(`{"services":["alpha"]}`)
	fixture.apply(fixture.member, entry)
	fixture.apply(fixture.admission, entry)
	if view, connect, err := component.connectPolicy(t.Context(), false); err != nil || view == nil || connect == nil || clock.waits != 1 {
		t.Fatalf("a call beside a statement was judged by %v after %d waits: %v", connect, clock.waits, err)
	}
}

// A clock that moves only as its test's reads take time and as its waits, which end at once, are over.
type settledReadClock struct {
	RealClock
	passed time.Duration
	waits  int
}

func (self *settledReadClock) Now() time.Time {
	return time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC).Add(self.passed)
}

func (self *settledReadClock) After(timeout time.Duration) <-chan time.Time {
	self.passed += timeout
	self.waits += 1
	over := make(chan time.Time, 1)
	over <- self.Now()
	return over
}

// What a read takes itself is not held against it. On a device where one read is longer than ConnectionReadMovedTimeout,
// a read that a single statement moved under was never made again, and the person got the refusal although the state stood
// still from then on. One that never stands still ends all the same, after a bounded number of reads.
func TestSettledConnectionReadReadsAgainAfterASlowRead(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	store, err := fixture.core.ConnectionStore()
	if err != nil {
		t.Fatal(err)
	}
	timeout, interval := store.settings.ConnectionReadMovedTimeout, store.settings.ConnectionReadMovedInterval
	quick := time.Millisecond
	clock := &settledReadClock{}
	fixture.core.clock = clock
	for name, test := range map[string]struct {
		took  time.Duration
		moved int
		reads int
	}{
		"a slow read of a still state":   {took: timeout, moved: 0, reads: 1},
		"moved under a quick read":       {took: quick, moved: 1, reads: 2},
		"moved under a slow read":        {took: timeout, moved: 1, reads: 2},
		"moved under a far slower read":  {took: 10 * timeout, moved: 1, reads: 2},
		"never still under slow reads":   {took: timeout, moved: math.MaxInt, reads: 2},
		"never still under quick reads":  {took: quick, moved: math.MaxInt, reads: 1 + int((timeout+quick+interval-1)/(quick+interval))},
		"never still under halved reads": {took: timeout / 2, moved: math.MaxInt, reads: 3},
	} {
		for _, moved := range []error{errConnectionReadMoved, ErrComputePolicyUnread} {
			reads := 0
			clock.passed, clock.waits = 0, 0
			answer, err := SettledConnectionRead(t.Context(), fixture.core, func(ctx context.Context) (string, error) {
				reads += 1
				clock.passed += test.took
				if reads <= test.moved {
					return "", moved
				}
				return "what stands", nil
			})
			if reads != test.reads || clock.waits != reads-1 {
				t.Errorf("%s: %d reads and %d waits, not %d reads", name, reads, clock.waits, test.reads)
			}
			if settled := test.moved < test.reads; settled && (err != nil || answer != "what stands") || !settled && !errors.Is(err, moved) {
				t.Errorf("%s: the person got %q, %v", name, answer, err)
			}
		}
	}
}
