//go:build (linux || darwin) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// The guest's own host of a reopening (enclave_store_reopen_guest.go), over the disk that the start before left: whom it
// answers, what a disk that isn't attached yet does, and the storage that serves once its maker opened it. The mount is a
// fake; the disk's directory, the log in it and the storage on it are real.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The second start of the enclave, enrolled as the world's next device, which no log admits.
type testReopenHost struct {
	*testReopenWorld
	running   *Sidecar
	store     *EnclaveCloudStore
	component *storageComponent
	opener    *EnclaveStoreOpener
	bundle    *protocol.EnclaveProvisionBundle
	// the end of the enclave's process
	stop context.CancelFunc
	// whether the cloud has attached the disk, and how often the image asked for it
	attached bool
	binds    int
	// how often the follower of the network's log was started
	follows int
}

func newTestReopenHost(t *testing.T) *testReopenHost {
	t.Helper()
	world := &testReopenHost{testReopenWorld: newTestReopenWorld(t), attached: true}
	net := world.net
	local := newSearchTestSidecar(t, nil)
	local.clock.current = time.UnixMilli(net.timeMs)
	if _, err := local.instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	running := local.sidecar
	world.running = running
	running.networkId = &net.networkId
	running.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: world.next.sidecarId, ClientId: NewId(), Generation: 1, IdentityPublicKey: world.next.publicKey()}
	running.storage.limits.limits, running.storage.limits.networkId = &QuotaLimits{Tier: storageTierCommunity}, &net.networkId

	// the disk, where the image mounts it
	runtime := t.TempDir()
	directory := EnclaveDataDiskStoreDirectory(runtime, net.networkId)
	if err := os.MkdirAll(filepath.Dir(directory), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(world.disk.parent, world.disk.directory), directory); err != nil {
		t.Fatal(err)
	}
	world.disk.parent, world.disk.directory = filepath.Dir(directory), filepath.Base(directory)
	world.store = &EnclaveCloudStore{runtime: runtime}
	world.store.bind = func(ctx context.Context, plan *EnclaveDataDiskPlan, cloud string, authorized func() bool) (func() (os.FileInfo, error), error) {
		world.binds += 1
		if plan.Format != nil || plan.StoreDirectory != directory || cloud != EnclaveProviderGcp || !authorized() {
			t.Errorf("a mount of %+v at %s", plan, cloud)
		}
		if !world.attached {
			return nil, ErrEnclaveDataDiskFailed
		}
		return func() (os.FileInfo, error) { return os.Lstat(directory) }, nil
	}
	world.component = &storageComponent{sidecar: running, fs: world.store, engines: storageServiceSupportTestEngines, networkId: &net.networkId}
	evs := &EvsClient{args: &EvsClientArgs{NetworkId: net.networkId}}
	running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{&EvsComponent{client: evs}, world.component}}

	genesis := bridge.GenesisChain(net.signedGenesis)
	world.bundle = &protocol.EnclaveProvisionBundle{SidecarId: world.next.sidecarId.Bytes(), GenesisSha256: genesis[:], Head: net.log.State().Pin()}
	ctx, stop := context.WithCancel(t.Context())
	world.stop = stop
	opener, err := NewEnclaveStoreOpener(ctx, &EnclaveStoreOpenerArgs{
		Reopening: &EnclaveStoreReopening{
			Bootstrap: world.bootstrapOf(2), SidecarId: world.next.sidecarId, EvidenceSha256: sha256.Sum256([]byte("the evidence")),
			GenesisSha256: genesis[:], HeadVersion: net.n,
			Open: func(sealed []byte) (*protocol.EnclaveProvisionBundle, error) {
				if !bytes.Equal(sealed, []byte("sealed settings")) {
					return nil, errors.New("sealed to another start's key")
				}
				return proto.CloneOf(world.bundle), nil
			},
		},
		Running: running, Store: world.store,
		Follow: func(ctx context.Context) error {
			world.follows += 1
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.opener = opener
	t.Cleanup(func() {
		stop()
		opener.Close()
		world.component.closeStore()
	})
	return world
}

// What device's session is on the guest's side.
func testReopenPeer(device testConfigDevice) *SubprotocolPeerIdentity {
	return &SubprotocolPeerIdentity{SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey()}
}

// The guest's answer to peer's question about its log.
func (self *testReopenHost) look(peer *SubprotocolPeerIdentity) (*protocol.EnclaveStoreLookResult, error) {
	self.t.Helper()
	answer, err := self.opener.look(self.t.Context(), &SubprotocolRequest{Peer: peer, Body: testConfigMarshal(self.t, &protocol.EnclaveStoreLook{})})
	if err != nil {
		return nil, err
	}
	result := &protocol.EnclaveStoreLookResult{}
	if err := proto.Unmarshal(answer, result); err != nil {
		self.t.Fatal(err)
	}
	return result, nil
}

// The guest's answer to the maker's opening.
func (self *testReopenHost) opens(open *protocol.EnclaveStoreOpen) *protocol.EnclaveStoreOpenResult {
	self.t.Helper()
	answer, err := self.opener.open(self.t.Context(), &SubprotocolRequest{Peer: testReopenPeer(self.net.owner), Body: testConfigMarshal(self.t, open)})
	if err != nil {
		self.t.Fatal(err)
	}
	result := &protocol.EnclaveStoreOpenResult{}
	if err := proto.Unmarshal(answer, result); err != nil {
		self.t.Fatal(err)
	}
	return result
}

// The guest answers the device that made its start alone, and that one only under the key that the disk's own log has for
// it. A disk that isn't attached yet is asked for again. Whatever is refused leaves the log as it was, with nothing served.
func TestTheGuestAnswersItsMakerAlone(t *testing.T) {
	world := newTestReopenHost(t)
	net, maker := world.net, testReopenPeer(world.net.owner)
	other := testReopenPeer(net.sponsorDevice)
	if _, err := world.look(other); !errors.Is(err, errEnclaveStoreDenied) {
		t.Fatalf("another device read the log: %v", err)
	}
	if _, err := world.opener.open(t.Context(), &SubprotocolRequest{Peer: other, Body: testConfigMarshal(t, world.yes())}); !errors.Is(err, errEnclaveStoreDenied) || world.binds != 0 {
		t.Fatalf("another device's opening: %v, after %d mounts", err, world.binds)
	}

	var answered *SubprotocolError
	world.attached = false
	if _, err := world.look(maker); !errors.As(err, &answered) || answered.Code != protocol.ErrorCode_ERR_UNAVAILABLE || answered.RetryAfter == 0 || world.binds != 1 {
		t.Fatalf("a disk that isn't attached: %v, after %d mounts", err, world.binds)
	}
	world.attached = true
	forged := &SubprotocolPeerIdentity{SidecarId: net.owner.sidecarId, IdentityPublicKey: net.sponsorDevice.publicKey()}
	if _, err := world.look(forged); !errors.As(err, &answered) || answered.Code != protocol.ErrorCode_ERR_FAILED_PRECONDITION || answered.Message != EnclaveStoreRefusedSigner {
		t.Fatalf("the maker's name under another key: %v", err)
	}
	if result, err := world.look(maker); err != nil || len(result.GetEntries()) == 0 || world.binds != 2 {
		t.Fatalf("the maker's look: %+v, %v, after %d mounts", result, err, world.binds)
	}

	open := proto.CloneOf(world.yes())
	open.SealedSettings = []byte("another start's settings")
	if result := world.opens(open); result.GetRefusal() == "" {
		t.Fatal("settings that nobody signed opened the disk")
	}
	func() {
		world.running.storage.stateLock.Lock()
		defer world.running.storage.stateLock.Unlock()
		world.running.storage.limits.limits = &QuotaLimits{Tier: "pro"}
	}()
	if result := world.opens(world.yes()); result.GetRefusal() != EnclaveStoreRefusedMoved {
		t.Fatalf("a network whose storage is with us opened its enclave's: %q", result.GetRefusal())
	}
	if state, err := world.opener.disk.state(t.Context()); err != nil || !proto.Equal(state.Pin(), net.log.State().Pin()) {
		t.Fatalf("a refusal wrote to the log: %v", err)
	}
	if world.follows != 0 || world.component.Service() != nil || world.store.indexerHolds(net.networkId) {
		t.Fatal("the storage serves with nobody's yes")
	}
}

// The maker's opening: the storage serves on this computer by its own log before any follower read it, the boot goes on
// with the settings that came with the yes, and a lost answer is given again. It ends with the process.
func TestTheGuestServesTheStorageThatItsMakerOpened(t *testing.T) {
	world := newTestReopenHost(t)
	net, open := world.net, world.yes()
	result := world.opens(open)
	if want := net.n + uint64(len(open.GetStatements())); result.GetRefusal() != "" || result.GetTip().GetVersion() != want {
		t.Fatalf("the opening: %q at %d, not %d", result.GetRefusal(), result.GetTip().GetVersion(), want)
	}
	if world.follows != 1 || !world.store.indexerHolds(net.networkId) || world.component.Service() == nil {
		t.Fatalf("after %d followers the storage holds %t", world.follows, world.store.indexerHolds(net.networkId))
	}
	bundle, err := world.opener.Wait(t.Context())
	if err != nil || !proto.Equal(bundle, world.bundle) {
		t.Fatalf("the settings: %v, %v", bundle, err)
	}
	if again := world.opens(open); !proto.Equal(again, result) || world.follows != 1 {
		t.Fatalf("the same call again: %+v, %d followers", again, world.follows)
	}
	other := proto.CloneOf(open)
	other.SealedSettings = []byte("other settings")
	if refused := world.opens(other); refused.GetRefusal() != EnclaveStoreRefusedDone {
		t.Fatalf("another yes after the first: %q", refused.GetRefusal())
	}
	var answered *SubprotocolError
	if _, err := world.look(testReopenPeer(net.owner)); !errors.As(err, &answered) || answered.Message != EnclaveStoreRefusedDone {
		t.Fatalf("a look at a storage that serves: %v", err)
	}

	world.stop()
	world.component.reconcile()
	if world.store.indexerHolds(net.networkId) || world.component.Service() != nil {
		t.Fatal("the storage serves past the end of its process")
	}
}
