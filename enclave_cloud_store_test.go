//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// Exercise the signed store admission over a temporary synthetic volume.
// No real disk probe, mount, guest or network is used.
package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The limits and chosen holder are independent of the signed designation.
func testCloudStoreHost(t *testing.T, persistent bool) (*testEnclaveIndexerBoot, *EnclaveCloudStore, *storageComponent) {
	t.Helper()
	world := newTestEnclaveIndexerBootDisk(t, persistent)
	world.joined.Bootstrap.Cloud = EnclaveProviderGcp
	disk := &EnclaveCloudStore{}
	component := &storageComponent{sidecar: world.running, fs: disk, engines: storageServiceSupportTestEngines}
	world.leg.components = append(world.leg.components, component)
	world.running.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity}
	world.running.setStorageHolderSource(func() (*Id, string, bool) { return &world.guest.sidecarId, "", true })
	return world, disk, component
}

// Invalid launch and identity proofs cannot even attempt a mount.
func TestEnclaveCloudStoreMountRefusals(t *testing.T) {
	for _, name := range []string{"no disk", "wrong network", "agent", "broker", "unknown provider", "expired", "replaced", "cancelled"} {
		world, disk, _ := testCloudStoreHost(t, name != "no disk")
		boot := world.joined.Bootstrap
		ctx, cancel := context.WithCancel(t.Context())
		switch name {
		case "wrong network":
			boot.NetworkId = NewId().Bytes()
		case "agent":
			boot.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
		case "broker":
			boot.BrokerUrl = "https://broker.example"
		case "unknown provider":
			boot.Cloud = "unknown"
		case "expired":
			world.clock.current = world.clock.current.Add(8 * 24 * time.Hour)
		case "replaced":
			world.running.identity.Generation++
		case "cancelled":
			cancel()
		}
		err := disk.mount(ctx, world.running, boot, t.TempDir(), func(context.Context, *EnclaveDataDiskPlan, string, func() bool) (func() (os.FileInfo, error), error) {
			t.Fatal("attempted a mount", name)
			return nil, nil
		})
		cancel()
		if !errors.Is(err, ErrEnclaveDataDiskFailed) {
			t.Fatal(name, err)
		}
	}
}

// The mount is necessary but insufficient. A genuine current designation
// can open the exact store. Every later request rechecks the holder.
func TestEnclaveCloudStoreAuthority(t *testing.T) {
	skipEnclaveDisksOnWindows(t)
	world, disk, component := testCloudStoreHost(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	boot, network := world.joined.Bootstrap, world.net.networkId
	runtime := t.TempDir()
	directory := EnclaveDataDiskStoreDirectory(runtime, network)
	mounts := 0
	mounted := true
	observed := directory
	mount := func(ctx context.Context, plan *EnclaveDataDiskPlan, cloud string, authorized func() bool) (func() (os.FileInfo, error), error) {
		mounts++
		if plan.StoreDirectory != directory || cloud != boot.Cloud || !authorized() || plan.DevicePath != "/dev/disk/by-id/google-ur-data" {
			t.Fatal("wrong volume")
		}
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
		return func() (os.FileInfo, error) {
			if !mounted {
				return nil, os.ErrNotExist
			}
			return os.Lstat(observed)
		}, nil
	}
	if err := disk.mount(ctx, world.running, boot, runtime, mount); err != nil {
		t.Fatal(err)
	}
	if err := disk.mount(ctx, world.running, boot, runtime, mount); err == nil || mounts != 1 {
		t.Fatal("repeated mount", err)
	}
	open := func() (*StorageService, error) {
		return OpenStorageService(&StorageServiceArgs{NetworkId: network, Fs: disk, Engines: component.engines, NetworkStore: func(*ConfigState) bool { return true }})
	}
	if service, err := open(); err == nil || service != nil {
		t.Fatal("opened before designation")
	}
	set := world.net.sealedIndexerSet(world.guest, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, testConfigSealKey(3), protocol.IndexerService_INDEXER_SERVICE_MAIL)
	set.Store = true
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	if !disk.indexerHolds(network) || disk.indexerHolds(NewId()) {
		t.Fatal("incorrect network grant")
	}
	for _, name := range []string{".", NewId().String(), StorageStoreDirectoryName(network, make([]byte, 32))} {
		if root, err := disk.OpenStorageRoot(name); err == nil || root != nil {
			t.Fatal("accepted another directory")
		}
	}
	service, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	component.service = service
	peer := &StoragePeer{NetworkId: network, InProcess: true, ClientId: world.running.identity.ClientId}
	require := func(want bool) {
		t.Helper()
		_, err := service.classify(peer)
		if (err == nil) != want || (component.Service() != nil) != want || disk.indexerHolds(network) != want {
			t.Fatal("unexpected serving state", want, err)
		}
	}
	require(true)
	world.running.setStorageHolderSource(nil)
	require(false)
	if hold, _, _ := component.holds(); hold {
		t.Fatal("borrowed island authority")
	}
	world.running.setStorageHolderSource(func() (*Id, string, bool) { return &world.guest.sidecarId, "", true })
	require(true)
	other := NewId()
	world.running.storage.limits.networkId = &other
	require(false)
	world.running.storage.limits.networkId = &network
	world.running.storage.limits.limits = &QuotaLimits{Tier: "pro"}
	require(false)
	if _, err := service.Status(); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatal("stale status", err)
	}
	if _, err := service.ExportSnapshot(t.Context()); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatal("stale export", err)
	}
	world.running.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity}
	require(true)
	// Pro without a compute plan keeps its store with its indexer as Community does, and a compute plan's is hosted
	world.running.storage.limits.limits = &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: -1}}
	require(false)
	world.running.storage.limits.limits = &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}}
	require(true)
	observed = filepath.Dir(directory)
	require(false)
	observed = directory
	require(true)
	mounted = false
	require(false)
	mounted = true
	require(true)
	world.running.identity.Generation++
	require(false)
	world.running.identity.Generation--
	require(true)
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: world.net.header(), Subject: world.guest.sidecarId.Bytes(), SuspendId: aclTestSuspendId("store withdrawn")})
	require(false)
	cancel()
	require(false)
}

// The maker and the active device must agree with the signed guest
// role. The agents' shape carries its sponsor, even with bit 4.
func TestEnclaveCloudAdmission(t *testing.T) {
	for _, agents := range []bool{false, true} {
		world := newTestEnclaveIndexerBootDisk(t, true)
		guest := world.guest
		boot := world.joined.Bootstrap
		boot.Cloud = EnclaveProviderGcp
		if agents {
			guest = world.net.incarnation("cloud agent")
			id := NewEnclaveId()
			approve := world.net.enclaveAdmission(guest, world.net.member, id)
			approve.Capabilities |= configCapabilityPersistentDisk
			world.net.mustPost(world.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, approve)
			world.running.identity.SidecarId = guest.sidecarId
			world.running.identity.IdentityPublicKey = guest.publicKey()
			boot.EnclaveId = id.Bytes()
			boot.SidecarId = world.net.sponsorDevice.sidecarId.Bytes()
			boot.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
		}
		valid := func() bool {
			return world.running.CheckEnclaveCloudAdmission(t.Context(), boot, guest.sidecarId) == nil
		}
		if !valid() {
			t.Fatal("valid signed cloud role refused", agents)
		}
		maker := boot.SidecarId
		if agents {
			boot.SidecarId = world.net.owner.sidecarId.Bytes()
		} else {
			boot.SidecarId = world.net.sponsorDevice.sidecarId.Bytes()
		}
		if valid() {
			t.Fatal("substituted maker accepted", agents)
		}
		boot.SidecarId = maker
		role := boot.Role
		if agents {
			boot.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
		} else {
			boot.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
		}
		if valid() {
			t.Fatal("substituted role accepted", agents)
		}
		boot.Role = role
		world.running.identity.Generation++
		if valid() {
			t.Fatal("second enrollment accepted", agents)
		}
		world.running.identity.Generation--
		if !valid() {
			t.Fatal("first enrollment refused", agents)
		}
		world.clock.current = world.clock.current.Add(8 * 24 * time.Hour)
		if valid() {
			t.Fatal("expired admission accepted", agents)
		}
	}
}

// A verified peer and an otherwise valid sealed settings message do
// not override a lost local admission, even on a duplicate message.
func TestEnclaveCloudSettingsCurrentGuest(t *testing.T) {
	maker := testConfigId("live cloud maker")
	guest := newTestEnclaveGuestCloud(t, maker, testConfigId("live cloud guest"))
	takes := &testEnclaveSettingsTakes{}
	server := guest.server(t, takes.take)
	defer server.Close()
	message := &SubprotocolRequest{Peer: &SubprotocolPeerIdentity{SidecarId: maker, Admission: &AclSidecar{}}, MessageType: protocol.MessageType_ENCLAVE_SETTINGS, Body: testEnclaveSettingsRequest(t, guest.seal(t, nil, nil))}
	remaining := 0
	server.current = func(context.Context) error {
		remaining--
		if remaining < 0 {
			return ErrEnclaveDaemonUnavailable
		}
		return nil
	}
	for _, n := range []int{0, 1} {
		remaining = n
		_, err := server.handle(t.Context(), message)
		testEnclaveSettingsCode(t, "lost live guest", err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
		if server.Taken() {
			t.Fatal("authority lost before take")
		}
	}
	remaining = 2
	if _, err := server.handle(t.Context(), message); err != nil || !server.Taken() {
		t.Fatal("current guest", err)
	}
	remaining = 0
	_, err := server.handle(t.Context(), message)
	testEnclaveSettingsCode(t, "stale replay", err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
}

// A duplicate arriving during the final admission check cannot take the
// opened bundle. After denial the maker can retry only the same bytes.
func TestEnclaveCloudSettingsAdmissionRetry(t *testing.T) {
	maker := testConfigId("retry cloud maker")
	guest := newTestEnclaveGuestCloud(t, maker, testConfigId("retry cloud guest"))
	takes := &testEnclaveSettingsTakes{}
	server := guest.server(t, takes.take)
	defer server.Close()
	message := &SubprotocolRequest{
		Peer:        &SubprotocolPeerIdentity{SidecarId: maker, Admission: &AclSidecar{}},
		MessageType: protocol.MessageType_ENCLAVE_SETTINGS,
		Body:        testEnclaveSettingsRequest(t, guest.seal(t, nil, nil)),
	}
	opened := false
	open := server.open
	server.open = func(sealed []byte) (*protocol.EnclaveProvisionBundle, error) {
		bundle, err := open(sealed)
		opened = err == nil
		return bundle, err
	}
	server.current = func(ctx context.Context) error {
		if !opened {
			return nil
		}
		// The first request loses admission after opening. Let another
		// admitted request arrive before the first releases its claim.
		opened = false
		reply, err := server.handle(ctx, message)
		testEnclaveSettingsCode(t, "in flight", err, protocol.ErrorCode_ERR_UNAVAILABLE)
		if reply != nil {
			t.Fatal("acknowledged a concurrent request")
		}
		return ErrEnclaveDaemonUnavailable
	}
	reply, err := server.handle(t.Context(), message)
	testEnclaveSettingsCode(t, "lost admission", err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
	if reply != nil || server.Taken() || len(takes.seen()) != 0 {
		t.Fatal("took or acknowledged settings after admission ended")
	}
	other := *message
	other.Body = testEnclaveSettingsRequest(t, guest.seal(t, nil, nil))
	reply, err = server.handle(t.Context(), &other)
	testEnclaveSettingsCode(t, "different bytes", err, protocol.ErrorCode_ERR_FAILED_PRECONDITION)
	if reply != nil || server.Taken() || len(takes.seen()) != 0 {
		t.Fatal("replaced the opened bundle")
	}
	reply, err = server.handle(t.Context(), message)
	if err != nil || len(reply) == 0 || !server.Taken() || len(takes.seen()) != 1 {
		t.Fatal("same bundle retry", err)
	}
}
