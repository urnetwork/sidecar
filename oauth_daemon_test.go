//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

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
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, cancel: cancelConfig}
	client.configLog.Store(net.log)
	follower := &SidecarConfigFollower{
		state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, cancel: cancelConfig,
	}
	core.configFollower.Store(follower)
	core.authorities.authority = client.Authority()
	replicaCtx, cancelReplica := context.WithCancel(t.Context())
	replica := &MemberReplica{
		running: core, identity: *core.Identity(), ctx: replicaCtx, cancel: cancelReplica,
		evs: &EvsClient{subscriber: &evsSubscriber{}}, follower: follower,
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
