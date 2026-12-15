// The daemon's clients follow the store this Sidecar's clients use (daemon_clients.go's storeMoved and keepStore;
// D-CORE-21, D-EVS-80; FS-128's island cases), on the daemon's follower world (daemon_config_test.go): the Sidecar's
// own change of the store in use reaches the built clients' listener; a move to the device's own storage service, in
// process, points the built evs and gkm clients at it, so their next calls reach its engines as this device's own
// peer; a store this device cannot reach leaves them there; a client built across a move takes the store the move
// named; and closed clients hear no more moves. That a peer-authenticated endpoint sends no Authorization and mints
// no token is the root's (sidecar_store_handle_test.go): the service strips the header before its engines.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One request an island's engine took: its path and the peer its stream carried.
type testUrIslandRequest struct {
	path      string
	sidecarId sidecar.Id
	inProcess bool
}

// An island engine that keeps every request it takes and answers each 404, as a store holding nothing does.
type testUrIslandEngine struct {
	stateLock sync.Mutex
	requests  []testUrIslandRequest
}

func (self *testUrIslandEngine) Ready() bool { return true }
func (self *testUrIslandEngine) Drain()      {}
func (self *testUrIslandEngine) Close()      {}

func (self *testUrIslandEngine) Handler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		taken := testUrIslandRequest{path: request.URL.Path}
		if peer, ok := sidecar.StoragePeerOf(request.Context()); ok {
			taken.sidecarId, taken.inProcess = peer.SidecarId, peer.InProcess
		}
		self.stateLock.Lock()
		self.requests = append(self.requests, taken)
		self.stateLock.Unlock()
		http.NotFound(writer, request)
	})
}

// The requests taken whose path starts with prefix.
func (self *testUrIslandEngine) taken(prefix string) []testUrIslandRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	taken := []testUrIslandRequest{}
	for _, request := range self.requests {
		if strings.HasPrefix(request.path, prefix) {
			taken = append(taken, request)
		}
	}
	return taken
}

// A storage service of running's network on a fresh directory, its evs and gkm the recording engines, and the handle
// running's own clients would take to it: the service in process, as running's own sidecar.
type testUrIsland struct {
	evs    *testUrIslandEngine
	gkm    *testUrIslandEngine
	handle *sidecar.StorageStoreHandle
}

func newTestUrIsland(t *testing.T, running *sidecar.Sidecar) *testUrIsland {
	t.Helper()
	identity := running.Identity()
	if identity == nil {
		t.Fatal("the Sidecar holds no identity")
	}
	island := &testUrIsland{evs: &testUrIslandEngine{}, gkm: &testUrIslandEngine{}}
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId:      identity.NetworkId,
		StateDirectory: t.TempDir(),
		Engines: func(*sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return island.evs, island.gkm, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	holderId := identity.SidecarId
	island.handle = sidecar.NewStorageInProcessStoreHandle(
		sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId}, service,
		&sidecar.StoragePeer{NetworkId: identity.NetworkId, ClientId: identity.ClientId, SidecarId: identity.SidecarId, InProcess: true},
	)
	if err := island.handle.Err(); err != nil {
		t.Fatal(err)
	}
	return island
}

// The path evs reads repoId's log at, its id in hex as evs's urls carry it.
func testUrEvsLogPath(repoId sidecar.Id) string {
	return "/evs/v1/repos/" + hex.EncodeToString(repoId.Bytes()) + "/log"
}

// Asks evs for a ref's log past nothing pinned, which reads it at once: GET /evs/v1/repos/<repo_id>/log.
func testUrReadEvsLog(ctx context.Context, evs *sidecar.EvsClient, repoId sidecar.Id) {
	_, _ = evs.CatchUpRef(ctx, &protocol.RefHead{
		RepoId: repoId.Bytes(), RefId: sidecar.NewId().Bytes(), Version: 1, Chain: make([]byte, sha256.Size),
	})
}

// Holds that the island's engines took a read of repoId's log and of a ReaderKey since they had taken evsBefore and
// gkmBefore of each, every request they took as running's own sidecar in process.
func testUrIslandTookReads(t *testing.T, island *testUrIsland, running *sidecar.Sidecar, repoId sidecar.Id, evsBefore int, gkmBefore int) {
	t.Helper()
	self := running.Identity().SidecarId
	evsTaken := island.evs.taken(testUrEvsLogPath(repoId))
	gkmTaken := island.gkm.taken("/gkm/reader-key/")
	if len(evsTaken) <= evsBefore || len(gkmTaken) <= gkmBefore {
		t.Fatalf("the island took %d evs log reads (%d before) and %d ReaderKey reads (%d before)",
			len(evsTaken), evsBefore, len(gkmTaken), gkmBefore)
	}
	for _, request := range append(island.evs.taken("/"), island.gkm.taken("/")...) {
		if !request.inProcess || request.sidecarId != self {
			t.Fatalf("the island took %s from %s (in process %t), not this device's own sidecar", request.path, request.sidecarId, request.inProcess)
		}
	}
}

func TestDaemonClientsFollowTheStoreInUse(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	running := world.host(world.networks[0], nil)
	world.standing(running, world.networks[0])
	clients, err := urNetworkClientsOf(running)
	if err != nil {
		t.Fatal(err)
	}
	api, _, err := clients.intake()
	if err != nil {
		t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}

	// the Sidecar's own change of the store in use, a new Genesis for it, reaches the built clients' listener once
	heard := clients.storeMovesHeard()
	genesis := sha256.Sum256([]byte("a genesis the store in use names next"))
	running.SetCurrentStoreGenesis(genesis[:])
	if moves := clients.storeMovesHeard(); moves != heard+1 {
		t.Fatalf("the clients heard %d moves for one change of the store in use", moves-heard)
	}

	// a move to the device's own storage service: the next evs and gkm calls reach its engines as this device
	island := newTestUrIsland(t, running)
	clients.storeMoved(island.handle)
	repoId := sidecar.NewId()
	readerId := running.Identity().SidecarId
	testUrReadEvsLog(ctx, evs, repoId)
	if key, err := api.ReaderKey(ctx, readerId); err != nil || key != nil {
		t.Fatalf("the island's ReaderKey: %v, %v", key, err)
	}
	testUrIslandTookReads(t, island, running, repoId, 0, 0)

	// a store this device cannot reach leaves both at the island
	unreachable := running.StoreHandle(sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork})
	if unreachable.Err() == nil {
		t.Fatal("a network store no device dials is reachable")
	}
	evsBefore := len(island.evs.taken(testUrEvsLogPath(repoId)))
	gkmBefore := len(island.gkm.taken("/gkm/reader-key/"))
	clients.storeMoved(unreachable)
	testUrReadEvsLog(ctx, evs, repoId)
	if key, err := api.ReaderKey(ctx, readerId); err != nil || key != nil {
		t.Fatalf("the island's ReaderKey after an unreachable move: %v, %v", key, err)
	}
	testUrIslandTookReads(t, island, running, repoId, evsBefore, gkmBefore)
}

// A client built across a move: the move the listener hears after the build read its count and before it keeps the
// EvsClient finds the client unbuilt, so the client, once kept, takes the store the move named; and the clients, once
// closed, hear no more moves. With no key client hook the network's follower builds no EvsClient of its own
// (startUrConfigFollower's RecordEvs), so these clients build the Sidecar's one, over their own key client.
func TestDaemonClientsBuiltAcrossAMoveTakeItsStore(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	held := urDaemonGkmClient
	t.Cleanup(func() { urDaemonGkmClient = held })
	urDaemonGkmClient = nil
	running := world.host(world.networks[0], nil)
	island := newTestUrIsland(t, running)
	var across *urNetworkClients
	across = newUrNetworkClients(running, nil, func(*sidecar.Sidecar) (sidecar.GkmClient, error) {
		across.storeMoved(island.handle)
		return across.gkm, nil
	})
	t.Cleanup(across.close)
	built, err := across.evsClient()
	if err != nil {
		t.Fatal(err)
	}
	repoId := sidecar.NewId()
	testUrReadEvsLog(ctx, built, repoId)
	if taken := island.evs.taken(testUrEvsLogPath(repoId)); len(taken) == 0 {
		t.Fatal("an EvsClient built across a move kept the store its args named")
	}
	if moves := across.storeMovesHeard(); moves != 1 {
		t.Fatalf("the clients heard %d moves, not the 1 made while they were built", moves)
	}

	across.close()
	closedAt := across.storeMovesHeard()
	again := sha256.Sum256([]byte("a genesis the store in use names after the clients closed"))
	running.SetCurrentStoreGenesis(again[:])
	if moves := across.storeMovesHeard(); moves != closedAt {
		t.Fatalf("closed clients heard %d moves", moves-closedAt)
	}
}
