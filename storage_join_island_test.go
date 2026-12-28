//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device joins another store from an island that holds its member's vault alone. What the island holds is asked once
// this device's clients of it are retired and before the joined store is selected: a program saved while the device
// joins makes the move, as does a chat this device signed and hasn't pushed. A vault nothing was written to makes none,
// and an island that doesn't answer is moved as known.
func TestStorageJoinMovesWhatIsSavedWhileItJoins(t *testing.T) {
	for _, c := range []struct {
		name  string
		saved bool
		// an entry this device signed and hasn't pushed to the island
		waiting bool
		err     error
		moves   int
	}{
		{name: "nothing written"},
		{name: "a program saved during the join", saved: true, moves: 1},
		{name: "a chat that waits for its push", waiting: true, moves: 1},
		{name: "an island that doesn't answer", err: ErrStorageStoreUnreachable, moves: 1},
	} {
		ctx := t.Context()
		island := newStorageJoinTestNet(t, "joined network", "device island")
		vaultId := testConfigId("the member's vault")
		island.mustPost(island.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: island.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
		})
		world := newStorageJoinTestWorld(t)
		joiner := island.owner
		world.net.admitDevice(world.net.owner, joiner, 0)
		device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
		sidecar := device.sidecar
		clock := newTestClockAt().clock
		sidecar.clock = clock
		sidecar.installStorageJoinHolder()
		sidecar.SetCurrentStoreGenesis(storageJoinTestGenesis(island))
		engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{
			Store: newTestMemoryStore(),
			Client: func(ctx context.Context, ref StorageStoreRef) (*EvsClient, error) {
				return nil, ErrStorageStoreUnreachable
			},
			// an engine that brings an island's content over: without one the device stays (storage_join_keep_test.go)
			MergeAccess: func(ctx context.Context, source StorageStoreRef, destination StorageStoreRef, sourceNeeded bool) (*StorageMigrationMergeAccess, error) {
				return nil, ErrStorageStoreUnreachable
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		installDaemonStorageMigrateEngine(t, sidecar, engine)
		device.ownIsland(island)
		if c.waiting {
			record, err := sidecar.Record()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := record.writer.chain.Adopt(vaultId, RecordChainHead{Seq: 1, Leaf: sha256.Sum256([]byte("an entry"))}); err != nil {
				t.Fatal(err)
			}
		}
		saved := false
		previous := sidecar.ConfigFollower()
		previous.args.PrepareStoreJoin = func() (func() error, error) {
			// the last write the retired clients got through
			saved = c.saved
			return func() error { return nil }, nil
		}
		asked := 0
		sidecar.storageJoin().islandRepos = func(ctx context.Context, source StorageStoreRef, sidecarId Id) ([]*SidecarMigrationRepo, bool, error) {
			asked += 1
			if inUse := device.inUse(); !inUse.Equal(source) || source.Mode != StorageModeIsland {
				t.Fatalf("%s: the island %+v was asked with %+v in use", c.name, source, inUse)
			}
			if !sidecar.StoreJoinStatus().Switching {
				t.Fatalf("%s: the join's status doesn't say that the storage is moving", c.name)
			}
			if c.err != nil {
				return nil, false, c.err
			}
			return []*SidecarMigrationRepo{{RepoId: vaultId, Vault: true, Admin: true}}, !saved, nil
		}
		candidate := &StorageJoinCandidate{
			HolderId: world.holder.sidecarId, GenesisSha256: storageJoinTestGenesis(world.net), head: world.net.log.State().Pin(),
			networkId: world.net.networkId, joiningSidecarId: joiner.sidecarId, joiningKeySha256: sha256.Sum256(joiner.publicKey()),
			Verified: true, Confirmed: true, Admitted: true,
		}
		if sidecar.StoreJoinStatus().Switching {
			t.Fatalf("%s: the storage is moving before the join", c.name)
		}
		if sidecar.storageJoinComplete(ctx, candidate) {
			t.Fatalf("%s: the join completed before its follower stood", c.name)
		}
		if asked != 1 || !device.inUse().Equal(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &candidate.HolderId, GenesisSha256: candidate.GenesisSha256}) {
			t.Fatalf("%s: the island was asked %d times, and %+v is in use", c.name, asked, device.inUse())
		}
		// until the joined store's follower stands
		if !sidecar.StoreJoinStatus().Switching {
			t.Fatalf("%s: the join's status says too early that the storage moved", c.name)
		}
		checkStorageSwitchingNamed(t, sidecar, clock, candidate.HolderId)
		migrations, err := engine.List()
		if err != nil || len(migrations) != c.moves {
			t.Fatalf("%s: %d moves recorded, %v", c.name, len(migrations), err)
		}
		for _, migration := range migrations {
			if migration.Whole || !slices.ContainsFunc(migration.Repos, func(repo *SidecarMigrationRepo) bool { return repo.RepoId == vaultId }) {
				t.Errorf("%s: the move %+v doesn't carry the vault", c.name, migration)
			}
		}
	}
}

// While the storage moves, a read or a save that reached no store says so, whatever it failed at, and once the move has
// gone on for a minute it names the device it waits for, unless that device answers. Nothing else is named so, and once
// the move is over nothing is.
func checkStorageSwitchingNamed(t *testing.T, sidecar *Sidecar, clock *testEnvelopeClock, holderId Id) {
	t.Helper()
	answers := false
	defer sidecar.RegisterStorageStatusSource("a holder that answers", func(state *SidecarStorageState) {
		state.HolderReachable = answers
	})()
	check := func(when string, reason string, waitsFor *Id) {
		t.Helper()
		for _, failure := range []error{
			ErrStorageStoreUnreachable, &EvsHolderOfflineError{HolderId: holderId}, fmt.Errorf("a push: %w", ErrGkmUnavailable),
			errHeadCheckStoreSeal, ErrThreadVaultUnavailable, ErrProgramVaultUnavailable, ErrRecordVaultNotReady, ErrRecordVaultKeyNoDevice,
		} {
			err := sidecar.StorageFailure(failure)
			switching := (*StorageSwitchingError)(nil)
			errors.As(err, &switching)
			if !errors.Is(err, failure) || (reason != "") != (switching != nil) {
				t.Fatalf("%s: %v is answered as %v", when, failure, err)
			}
			if switching == nil {
				continue
			}
			if RecordVaultWaitingReason(err) != reason || (switching.HolderId == nil) != (waitsFor == nil) ||
				(waitsFor != nil && *switching.HolderId != *waitsFor) {
				t.Fatalf("%s: %v is named %q for %v", when, failure, RecordVaultWaitingReason(err), switching.HolderId)
			}
		}
		for _, failure := range []error{nil, ErrProgramNotFound, ErrProgramInvalid, context.Canceled, ErrHeadStop} {
			if err := sidecar.StorageFailure(failure); err != failure {
				t.Fatalf("%s: %v is answered as %v", when, failure, err)
			}
		}
		if status := sidecar.StoreJoinStatus(); status.Switching != (reason != "") || (status.SwitchingWaitsFor == nil) != (waitsFor == nil) {
			t.Fatalf("%s: the join's status is %+v", when, status)
		}
		if state := sidecar.StorageStatus(); state.Switching != (reason != "") || state.SwitchingWaits != (waitsFor != nil) ||
			waitsFor != nil && (state.HolderId == nil || *state.HolderId != *waitsFor) {
			t.Fatalf("%s: the storage's status is %+v", when, state)
		}
	}
	// the event that an app hears each change by
	states := storageCurrentRemoteTestStates(sidecar)
	told := func(when string, switching bool, waits bool) {
		t.Helper()
		for {
			state := testSocketAwait(t, states, "a storage event "+when)
			if state.Switching == switching && state.SwitchingWaits == waits {
				return
			}
		}
	}
	waitsAfter := sidecar.storageSwitchingWaitsAfter()
	check("at once", StorageSwitching, nil)
	clock.Advance(waitsAfter - time.Second)
	check("just before a minute", StorageSwitching, nil)
	clock.Advance(time.Second)
	// told without anybody asking
	if _, err := sidecar.WaitStoreJoin(t.Context(), func(status *StorageJoinStatus) bool { return status.SwitchingWaitsFor != nil }); err != nil {
		t.Fatal(err)
	}
	check("after a minute", StorageSwitchingWaits, &holderId)
	told("after a minute", true, true)
	answers = true
	check("with a holder that answers", StorageSwitching, nil)
	answers = false
	sidecar.storageJoin().endSwitching()
	told("once it is over", false, false)
	check("once it is over", "", nil)
}

// A round trip that answers when released.
type storageRetireTestTransport struct {
	entered  chan struct{}
	released chan struct{}
}

func (self *storageRetireTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	close(self.entered)
	<-self.released
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
}

// The storage's status says which stage the join is in, and the join's status what change of stores is under way. A device
// that goes over with nothing of its own to bring is asked for both, and neither asks the other in a circle.
func TestStorageStatusOfADeviceThatGoesOverWithNothingToBring(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, NewId())
	asked := 0
	device.RegisterStorageStatusSource("a count", func(*SidecarStorageState) {
		if asked += 1; 8 < asked {
			t.Fatal("the storage's status asks for itself")
		}
	})
	device.RegisterStorageStatusSource("bring", device.fillStorageBringStatus)
	for _, switching := range []bool{true, false} {
		asked = 0
		device.storageJoin().rebinding.Store(switching)
		if state := device.StorageStatus(); state.Switching != switching || state.JoinStage != StorageJoinPageNone {
			t.Errorf("going over %t: the storage's status is %+v", switching, state)
		}
		if status := device.StoreJoinStatus(); status.Switching != switching {
			t.Errorf("going over %t: the join's status is %+v", switching, status)
		}
	}
}

// A retired client's write that was under way is answered before the join goes on, which its status says meanwhile, and
// none follows it. A read under way holds nothing up.
func TestStorageRetiredClientsWritesAreAnsweredFirst(t *testing.T) {
	newHttp := func(transport http.RoundTripper) *evsHttp {
		self := &evsHttp{settings: DefaultEvsSettings(), clock: RealClock{}}
		self.setEndpoint(StorageEndpoint{Url: StorageServiceUrl, Transport: transport, PeerAuthenticated: true})
		return self
	}
	for _, role := range []string{evsScopeWrite, evsScopeAdmin, evsScopeDeposit, evsScopeRead} {
		transport := &storageRetireTestTransport{entered: make(chan struct{}), released: make(chan struct{})}
		client := &EvsClient{http: newHttp(transport), pins: NewEvsPinStore(newEvsTestStore(t), DefaultEvsSettings())}
		sidecar := newTestSidecar(t)
		call := &evsCall{route: "a push", method: http.MethodPost, path: "/", repoId: NewId(), role: role}
		answered := make(chan error, 1)
		go func() {
			_, err := client.http.sendOnce(t.Context(), call)
			answered <- err
		}()
		<-transport.entered
		retired := make(chan struct{})
		go func() {
			defer close(retired)
			sidecar.AwaitRetiredStorageWrites(RetireStorageClientEndpoints(client, nil))
		}()
		if role == evsScopeRead {
			<-retired
			close(transport.released)
			<-answered
		} else {
			// the endpoint is swapped first, so what follows is refused while the first still waits
			for client.http.currentEndpoint().transport == http.RoundTripper(transport) {
				runtime.Gosched()
			}
			if _, err := client.http.sendOnce(t.Context(), call); !errors.Is(err, ErrStorageStoreUnreachable) {
				t.Fatalf("%s: a write after the retirement: %v", role, err)
			}
			select {
			case <-retired:
				t.Fatalf("%s: the client was retired with a write under way", role)
			default:
			}
			if _, err := sidecar.WaitStoreJoin(t.Context(), func(status *StorageJoinStatus) bool { return status.FinishingWrites }); err != nil {
				t.Fatalf("%s: the join's status doesn't say what it waits for: %v", role, err)
			}
			close(transport.released)
			if err := <-answered; err != nil {
				t.Fatalf("%s: the write under way: %v", role, err)
			}
			<-retired
		}
		if sidecar.StoreJoinStatus().FinishingWrites {
			t.Fatalf("%s: the join's status still waits", role)
		}
		if state := sidecar.StorageStatus(); state.Switching || state.FinishingWrites {
			t.Fatalf("%s: with no change of stores the storage's status is %+v", role, state)
		}
	}
}
