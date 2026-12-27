//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The storage service (storage_service.go) on T2's fake disk (FS-127's service clauses, FS-128's island): two engines
// a test host builds through SidecarStorageEngines over the ServiceHost the service fills, reached through DialStream
// as the island's own Sidecar reaches them: a push lands in the store's Blobs and hints its repo's topic, a read takes
// it back, and the hint arrives on a kind 2 stream; a second store opens beside the first in its own directory; the
// routes keep to their access; and close lets a push in flight finish. Every wait is a barrier or a channel.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/connect"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A stand-in engine over the host the service filled: evs's push writes a log object and hints its repo, its read
// reads it back; gkm answers a probe. Each counts its closes.
type storageServiceTestEngine struct {
	host    *sidecar.ServiceHost
	name    string
	ready   atomic.Bool
	drains  atomic.Int32
	closes  atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (self *storageServiceTestEngine) Ready() bool { return self.ready.Load() }
func (self *storageServiceTestEngine) Drain()      { self.drains.Add(1) }
func (self *storageServiceTestEngine) Close()      { self.closes.Add(1) }

// The repo's hint topic, its id in its one string form.
var storageServiceTestTopic = "evs:" + sidecar.Id(connect.NewId()).String()

func storageServiceTestKey(version uint64) string {
	return fmt.Sprintf("log/%s/%s/%020d", storageTestRepo, storageTestRef, version)
}

func (self *storageServiceTestEngine) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /evs/v1/push", func(w http.ResponseWriter, request *http.Request) {
		if self.entered != nil {
			self.entered <- struct{}{}
			<-self.release
		}
		version, err := strconv.ParseUint(request.URL.Query().Get("v"), 10, 64)
		if err != nil {
			http.Error(w, "v", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			http.Error(w, "body", http.StatusBadRequest)
			return
		}
		// as evs's QuotaGate does with OverLimitEveryCheck (FS-131): a payload push asks the store's quota first
		overLimit, err := self.host.Quota.OverLimit(request.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		for _, refusal := range overLimit.StorageNetworkIdRefusals {
			http.Error(w, refusal.LimitKey, http.StatusInsufficientStorage)
			return
		}
		cluster, err := self.host.Blobs.FirstCluster()
		if err == nil {
			_, err = cluster.PutIfNoneMatch(request.Context(), storageServiceTestKey(version), body, nil)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		peer, _ := sidecar.StoragePeerOf(request.Context())
		hint := &sidecar.ClientHint{Topic: storageServiceTestTopic, Version: version}
		if err := self.host.Push.Hint(request.Context(), []connect.Id{connect.Id(peer.ClientId)}, hint); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /evs/v1/read", func(w http.ResponseWriter, request *http.Request) {
		version, _ := strconv.ParseUint(request.URL.Query().Get("v"), 10, 64)
		cluster, err := self.host.Blobs.FirstCluster()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		object, err := cluster.Get(request.Context(), storageServiceTestKey(version))
		if err != nil {
			http.NotFound(w, request)
			return
		}
		defer object.Body.Close()
		_, _ = io.Copy(w, object.Body)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, request *http.Request) {
		// what reached the engine, so a test sees a token never does
		fmt.Fprintf(w, "%s %s auth=%q cookie=%q", self.name, request.URL.Path, request.Header.Get("Authorization"), request.Header.Get("Cookie"))
	})
	return mux
}

// The engines one service was built with.
type storageServiceTestEngines struct {
	evs   *storageServiceTestEngine
	gkm   *storageServiceTestEngine
	hosts []*sidecar.ServiceHost
}

func (self *storageServiceTestEngines) build(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
	self.hosts = append(self.hosts, host)
	self.evs = &storageServiceTestEngine{host: host, name: "evs"}
	self.gkm = &storageServiceTestEngine{host: host, name: "gkm"}
	self.evs.ready.Store(true)
	self.gkm.ready.Store(true)
	return self.evs, self.gkm, nil
}

// A network, a fake disk, a fake clock and a service args for them.
type storageServiceTestWorld struct {
	networkId sidecar.Id
	disk      *sidecartest.FakeFs
	clock     *sidecartest.FakeClock
	osClock   *storageTestOsClock
}

func newStorageServiceTestWorld() *storageServiceTestWorld {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	return &storageServiceTestWorld{
		networkId: sidecar.Id(connect.NewId()),
		disk:      sidecartest.NewFakeFs(nil, nil),
		clock:     clock,
		osClock:   newStorageTestOsClock(clock),
	}
}

func (self *storageServiceTestWorld) args(engines *storageServiceTestEngines) *sidecar.StorageServiceArgs {
	return &sidecar.StorageServiceArgs{
		NetworkId: self.networkId,
		Fs:        self.disk,
		Engines:   engines.build,
		Clock:     self.clock,
		OsClock:   self.osClock,
	}
}

func (self *storageServiceTestWorld) open(t *testing.T, engines *storageServiceTestEngines) *sidecar.StorageService {
	t.Helper()
	service, err := sidecar.OpenStorageService(self.args(engines))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	return service
}

// The island's own sidecar, in process.
func (self *storageServiceTestWorld) ownPeer() *sidecar.StoragePeer {
	return &sidecar.StoragePeer{
		NetworkId: self.networkId, ClientId: sidecar.Id(connect.NewId()), SidecarId: sidecar.Id(connect.NewId()), InProcess: true,
	}
}

func storageServiceTestClient(service *sidecar.StorageService, peer *sidecar.StoragePeer) *http.Client {
	return &http.Client{Transport: service.Transport(peer)}
}

func storageServiceTestDo(t *testing.T, client *http.Client, method string, path string, body []byte, header http.Header) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, sidecar.StorageServiceUrl+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(reply)
}

// The service fills the host from its own parts, and the engines' hook sees them.
func TestStorageServiceFillsTheHostItsEnginesTake(t *testing.T) {
	world := newStorageServiceTestWorld()
	engines := &storageServiceTestEngines{}
	service := world.open(t, engines)
	host := engines.hosts[0]
	if host != service.Host() || host.Blobs == nil || host.Redis == nil || host.Tasks == nil || host.Quota == nil ||
		host.Push == nil || host.Metrics == nil || host.Gates == nil || host.ClockCheck == nil || host.Authenticator == nil || host.Clock == nil {
		t.Fatalf("a part is missing from the host: %+v", host)
	}
	if host.ClockCheck.Sure() || host.RequestClock() == nil || !host.RequestClock().Sure() {
		t.Fatal("the store waits for its clock to be measured before it takes a write, or a deletion doesn't")
	}
	if networkId, ok := sidecar.StorageHostNetworkId(host); !ok || networkId != world.networkId {
		t.Fatalf("the host names network %v, %v", networkId, ok)
	}
	if _, ok := host.Redis.(*sidecar.StorageMemory); !ok {
		t.Fatalf("the host's soft state is %T, not the store's memory", host.Redis)
	}
	if _, ok := host.Authenticator.(*sidecar.StorageAuthenticator); !ok {
		t.Fatalf("the host's authenticator is %T, not the store's", host.Authenticator)
	}
	if service.Directory() != world.networkId.String() {
		t.Fatalf("the current store is at %q", service.Directory())
	}
}

// What goes wrong in a held store's engines stands in its device's log, and none of the lines they write for each request.
func TestStorageServiceEnginesSayWhatWentWrongInTheDevicesLog(t *testing.T) {
	world := newStorageServiceTestWorld()
	log := &storageTestLogger{Logger: sidecar.NewNoopLogger()}
	engines := &storageServiceTestEngines{}
	args := world.args(engines)
	args.Log = log
	service, err := sidecar.OpenStorageService(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	host := engines.hosts[0]
	host.Log.Infof("[evs] a request")
	host.Log.Info("[evs] another request")
	host.Log.Errorf("[evs] dry run %s failed", "a1")
	if lines := log.errorLines(); !slices.Equal(lines, []string{"[evs] dry run a1 failed"}) || host.Log.V(0).Enabled() {
		t.Fatalf("the device's log holds %q", lines)
	}
}

// On a device whose OS keeps no synchronized clock the store still takes pushes, and deletes nothing.
func TestStorageServiceServesOnAnUnsynchronizedClock(t *testing.T) {
	world := newStorageServiceTestWorld()
	world.osClock.syncKnown, world.osClock.synced = true, false
	engines := &storageServiceTestEngines{}
	world.open(t, engines)
	host := engines.hosts[0]
	for range 3 {
		world.clock.Advance(sidecar.DefaultStorageClockSettings().SampleInterval)
		if !host.RequestClock().Sure() {
			t.Fatal("the store would refuse a push for its device's clock")
		}
		if host.ClockCheck.Sure() {
			t.Fatal("the store would delete by a clock nothing keeps")
		}
	}
}

// Two engines on a FakeFs through DialStream: a push lands in the store and hints its repo, a read takes it back, and
// the hint arrives on the peer's kind 2 stream after its reset.
func TestStorageServicePushReadAndHintEndToEnd(t *testing.T) {
	world := newStorageServiceTestWorld()
	engines := &storageServiceTestEngines{}
	service := world.open(t, engines)
	peer := world.ownPeer()

	hints, err := service.DialStream(t.Context(), peer, protocol.StoreOpenKind_STORE_OPEN_HINTS)
	if err != nil {
		t.Fatal(err)
	}
	defer hints.Close()
	reader := sidecar.NewStorageHintReader(hints, 64*1024)
	frame, err := reader.Next()
	if err != nil || frame.Reset == nil || !frame.Reset.GetComplete() {
		t.Fatalf("the stream did not open with a complete reset: %v, %v", frame, err)
	}

	client := storageServiceTestClient(service, peer)
	if code, reply := storageServiceTestDo(t, client, http.MethodPost, "/evs/v1/push?v=7", []byte("sealed bytes"), nil); code != http.StatusNoContent {
		t.Fatalf("push: %d %s", code, reply)
	}
	// the push hinted before it answered, and its batch goes once the router's clock passes CoalesceInterval (§6.8's
	// 100 ms) from it
	world.clock.Advance(sidecar.DefaultSidecarStorageSettings().Hints.CoalesceInterval)
	frame, err = reader.Next()
	if err != nil || frame.Hint == nil || frame.Hint.GetTopic() != storageServiceTestTopic || frame.Hint.GetVersion() != 7 || frame.Hint.GetSeq() != 1 {
		t.Fatalf("hint: %v, %v", frame, err)
	}
	if code, reply := storageServiceTestDo(t, client, http.MethodGet, "/evs/v1/read?v=7", nil, nil); code != http.StatusOK || reply != "sealed bytes" {
		t.Fatalf("read: %d %q", code, reply)
	}
	if _, ok := world.disk.Content(world.networkId.String() + "/" + storageServiceTestKey(7)); !ok {
		t.Fatalf("the push is not on the store's disk: %v", world.disk.Files(world.networkId.String()))
	}
	if code, reply := storageServiceTestDo(t, client, http.MethodGet, "/gkm/probe", nil, nil); code != http.StatusOK || !strings.HasPrefix(reply, "gkm /gkm/probe") {
		t.Fatalf("gkm: %d %q", code, reply)
	}
}

type storageServiceHintWriteConn struct {
	net.Conn
	writing chan struct{}
}

func (self *storageServiceHintWriteConn) Write(body []byte) (int, error) {
	close(self.writing)
	return self.Conn.Write(body)
}

func TestStorageServiceHintOverflowInterruptsWrite(t *testing.T) {
	world := newStorageServiceTestWorld()
	args := world.args(&storageServiceTestEngines{})
	args.Settings = sidecar.DefaultSidecarStorageSettings()
	args.Settings.Hints.StreamQueueMaxCount = 1
	service, err := sidecar.OpenStorageService(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	client, server := net.Pipe()
	defer client.Close()
	conn := &storageServiceHintWriteConn{Conn: server, writing: make(chan struct{})}
	done := make(chan error, 1)
	peer := world.ownPeer()
	go func() { done <- service.ServeStream(t.Context(), conn, peer) }()
	header := sidecar.StoreOpenHeader(protocol.StoreOpenKind_STORE_OPEN_HINTS)
	if _, err := client.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	ctx := storageSocketNetContext(t)
	select {
	case <-conn.writing:
	case err := <-done:
		t.Fatalf("stream ended before writing its reset: %v", err)
	case <-ctx.Done():
		t.Fatal("stream never started writing its reset")
	}

	// The peer never reads the reset. Overflow must still close the stream and unblock its writer.
	router := service.Push()
	for version := uint64(1); version <= 2; version += 1 {
		if err := router.Hint(ctx, []connect.Id{connect.Id(peer.ClientId)}, &sidecar.ClientHint{Topic: storageServiceTestTopic, Version: version}); err != nil {
			t.Fatal(err)
		}
	}
	if stats := router.Stats(); stats.ResetCount != 1 || stats.StreamCount != 0 {
		t.Fatalf("router stats after overflow: %+v", stats)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the blocked write completed without an error")
		}
	case <-ctx.Done():
		t.Fatal("overflow left the stream blocked writing its reset")
	}
}

// The router's team is the store's log (§6.8's Local stores): each entry the service's sequencer lands reaches an open
// stream as team at its position, with the kind api's sequencer gives it, and a reopened service's first reset carries
// the log's tip, its router's memory having started empty.
func TestStorageServiceHintsCarryTheLogsTeam(t *testing.T) {
	world := newStorageServiceTestWorld()
	log := sidecartest.NewConfigLogSuiteWorldFor(t.Context(), nil, world.networkId, sidecar.NewId(), sidecar.NewId())
	// the log's entries are signed on its clock, which the store's sequencer shares, or they expire
	world.clock = log.Clock()
	world.osClock = newStorageTestOsClock(world.clock)
	service := world.open(t, &storageServiceTestEngines{})
	// a subscriber as the service's classifier gives it to the router, which a kind 2 stream reaches
	stream, err := service.Push().OpenStream(storageTestAdmittedPeer(world.networkId))
	if err != nil {
		t.Fatal(err)
	}
	if reset := storageHintTestReset(t, stream); len(reset) != 0 {
		t.Fatalf("a store with no log reset %v", reset)
	}
	sequencer := sidecartest.ConfigSequencerAdmission{Core: service.ConfigSequencer()}
	// base 1, after which the log's clock moves a second, past the router's batch
	if err := log.Start(sequencer); err != nil {
		t.Fatal(err)
	}
	hint := storageTestNextFrame(t, stream).Hint
	if hint.GetTopic() != sidecar.PushTopicTeam || hint.GetVersion() != 1 || hint.GetSeq() != 1 ||
		hint.GetKind() != uint32(protocol.MessageType_AUTHORITY_HEAD_CHANGED) {
		t.Fatalf("base 1's hint %+v", hint)
	}
	pin, err := sequencer.AppendStatement(t.Context(), world.networkId, log.MemberAdmit())
	if err != nil {
		t.Fatal(err)
	}
	log.SetTip(pin)
	hint = storageTestNextFrame(t, stream).Hint
	if hint.GetTopic() != sidecar.PushTopicTeam || hint.GetVersion() != 2 || hint.GetSeq() != 2 ||
		hint.GetKind() != uint32(protocol.MessageType_MEMBERSHIP_CHANGED) {
		t.Fatalf("the member admission's hint %+v", hint)
	}
	stream.Close()
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	// the holder restarts: its router starts from the log's tip, which its first reset carries
	reopened := world.open(t, &storageServiceTestEngines{})
	if version := reopened.Push().TeamVersion(); version != 2 {
		t.Fatalf("the reopened router's team %d", version)
	}
	again, err := reopened.Push().OpenStream(storageTestAdmittedPeer(world.networkId))
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if reset := storageHintTestReset(t, again); len(reset) != 1 || reset[sidecar.PushTopicTeam] != 2 {
		t.Fatalf("the reopened store's reset %v", reset)
	}
}

// An evs engine that gives the service its gate, as the holder's own does.
type storageServiceTestGatedEngine struct {
	sidecar.HttpEngine
	gate *sidecar.AclGateCache
}

// The gate the service reads.
func (self *storageServiceTestGatedEngine) GateCache() *sidecar.AclGateCache {
	return self.gate
}

// Opens the world's store with a gate its evs and gkm judge every caller by, and answers a check that the gate holds
// the log at a version. On this clock the gate's poll never comes.
func (self *storageServiceTestWorld) openGated(t *testing.T) (*sidecar.StorageService, func(version uint64)) {
	t.Helper()
	world := self
	world.osClock = newStorageTestOsClock(world.clock)
	engines := &storageServiceTestEngines{}
	args := world.args(engines)
	var gate *sidecar.AclGateCache
	args.Engines = func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
		evs, gkm, err := engines.build(host)
		settings := sidecar.DefaultAclGateSettings()
		gate = sidecar.NewAclGateCache(t.Context(), sidecar.NewAclGateDirectSource(host.Redis, host.Blobs, settings), world.clock, settings)
		return &storageServiceTestGatedEngine{HttpEngine: evs, gate: gate}, gkm, err
	}
	service, err := sidecar.OpenStorageService(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		service.Close()
		gate.CloseAndWait()
	})
	return service, func(version uint64) {
		t.Helper()
		snapshot, status := gate.State(world.networkId)
		if status != sidecar.AclGateLoaded || snapshot.Pin.GetVersion() != version {
			t.Fatalf("the gate is at %v, status %d, once the log answered %d", snapshot, status, version)
		}
	}
}

// The gate evs and gkm judge every caller by holds each entry by the time its append is answered: a device that made a
// repo is let into it at once, and one revoked is let into nothing.
func TestStorageServiceGateHoldsEachEntryOnceAnswered(t *testing.T) {
	world := newStorageServiceTestWorld()
	log := sidecartest.NewConfigLogSuiteWorldFor(t.Context(), nil, world.networkId, sidecar.NewId(), sidecar.NewId())
	world.clock = log.Clock()
	service, requireVersion := world.openGated(t)
	sequencer := sidecartest.ConfigSequencerAdmission{Core: service.ConfigSequencer()}
	if err := log.Start(sequencer); err != nil {
		t.Fatal(err)
	}
	requireVersion(1)
	pin, err := sequencer.AppendStatement(t.Context(), world.networkId, log.MemberAdmit())
	if err != nil {
		t.Fatal(err)
	}
	requireVersion(pin.GetVersion())
}

// The gate holds a log another store gave this one by the time it is taken, the entries that store appended among them:
// the repos that follow it hold statements signed at those, which the gate would refuse until its next poll.
func TestStorageServiceGateHoldsALogOnceTaken(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	blobs := func() sidecar.BlobCluster {
		cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		return cluster
	}
	fixture, err := sidecartest.NewConfigLogAdoptFixture(ctx, blobs(), sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	handed, err := fixture.Handoff()
	if err != nil {
		t.Fatal(err)
	}
	world := newStorageServiceTestWorld()
	world.networkId, world.clock = fixture.World.NetworkId(), fixture.World.Clock()
	id, otherId := world.networkId, sidecar.NewId()
	service, requireVersion := world.openGated(t)
	log := fixture.Projection
	taken, err := service.ConfigSequencer().VerifyConfigHandoff(log.SignedGenesis, log.Entries, log.Rows, fixture.Pushes)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ConfigSequencer().WriteRun(ctx, id, taken); err != nil {
		t.Fatal(err)
	}
	requireVersion(handed.Tip().GetVersion())

	// the log goes on at another device's store, and comes back
	if _, err := service.ConfigSequencer().StopMoved(ctx, id, otherId); err != nil {
		t.Fatal(err)
	}
	other := sidecartest.NewConfigLogFixtureSequencer(fixture.World.Clock(), blobs(), &sidecartest.ConfigLogMemoryControl{}, nil)
	if err := other.WriteRun(ctx, id, handed); err != nil {
		t.Fatal(err)
	}
	later, err := other.AppendTick(ctx, id, &bridge.ApiTick{})
	if err != nil {
		t.Fatal(err)
	}
	page, err := other.Read(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	run, err := service.ConfigSequencer().VerifyConfigHandoff(page.SignedGenesis, page.Entries, page.Rows, fixture.Pushes)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ConfigSequencer().TakeRunBack(ctx, id, run, otherId); err != nil {
		t.Fatal(err)
	}
	if later.GetVersion() <= handed.Tip().GetVersion() {
		t.Fatalf("the other store's log ended at %d, after %d", later.GetVersion(), handed.Tip().GetVersion())
	}
	requireVersion(later.GetVersion())
}

// A second store, while a migration runs, opens beside the first in <network_id>-<g8>, with its own lock and its own
// objects; the first's directory is untouched by the second's push.
func TestStorageServiceOpensASecondStoreBesideTheFirst(t *testing.T) {
	world := newStorageServiceTestWorld()
	first := world.open(t, &storageServiceTestEngines{})
	genesis := sha256.Sum256([]byte("another genesis"))
	args := world.args(&storageServiceTestEngines{})
	args.GenesisSha256 = genesis[:]
	second, err := sidecar.OpenStorageService(args)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	want := fmt.Sprintf("%s-%x", world.networkId, genesis[:8])
	if second.Directory() != want || sidecar.StorageStoreDirectoryName(world.networkId, genesis[:]) != want {
		t.Fatalf("the second store is at %q, not %q", second.Directory(), want)
	}
	// the same store twice is refused by its lock
	if _, err := sidecar.OpenStorageService(world.args(&storageServiceTestEngines{})); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Fatalf("a second opener of the current store: %v", err)
	}
	peer := world.ownPeer()
	if code, reply := storageServiceTestDo(t, storageServiceTestClient(second, peer), http.MethodPost, "/evs/v1/push?v=3", []byte("moving"), nil); code != http.StatusNoContent {
		t.Fatalf("push to the second store: %d %s", code, reply)
	}
	if _, ok := world.disk.Content(want + "/" + storageServiceTestKey(3)); !ok {
		t.Fatal("the second store's push is not in its directory")
	}
	if _, ok := world.disk.Content(world.networkId.String() + "/" + storageServiceTestKey(3)); ok {
		t.Fatal("the second store's push reached the first's directory")
	}
	if code, _ := storageServiceTestDo(t, storageServiceTestClient(first, peer), http.MethodGet, "/evs/v1/read?v=3", nil, nil); code != http.StatusNotFound {
		t.Fatalf("the first store reads the second's object: %d", code)
	}
}

// The routes: evs and gkm by prefix, a local store's own evs routes to evs, the store's unmounted routes and every
// unnamed path 404, Authorization and Cookie never reach an engine, a Mount takes the Sidecar's route by its access, and
// a peer of another network is refused.
func TestStorageServiceRoutesByAccess(t *testing.T) {
	world := newStorageServiceTestWorld()
	service := world.open(t, &storageServiceTestEngines{})
	peer := world.ownPeer()
	client := storageServiceTestClient(service, peer)
	header := http.Header{"Authorization": {"Bearer secret"}, "Cookie": {"a=b"}}
	if code, reply := storageServiceTestDo(t, client, http.MethodGet, "/evs/v1/anything", nil, header); code != http.StatusOK || reply != `evs /evs/v1/anything auth="" cookie=""` {
		t.Fatalf("evs: %d %q", code, reply)
	}
	// §11.12's store row: GET /evs/v1/store/objects and /evs/v1/store/object/<key> are evs's on a local store
	for _, path := range []string{sidecar.StorageStoreObjectsRoute, sidecar.StorageStoreObjectRoutePrefix + "seg/1"} {
		if code, reply := storageServiceTestDo(t, client, http.MethodGet, path, nil, header); code != http.StatusOK || reply != `evs `+path+` auth="" cookie=""` {
			t.Fatalf("%s: %d %q", path, code, reply)
		}
	}
	for _, path := range []string{"/evs/v1/store/pair", "/evs/v1/store/objectsx", "/evs/v1/store/object", "/mail/v1/remote/inbox", "/other"} {
		if code, _ := storageServiceTestDo(t, client, http.MethodGet, path, nil, nil); code != http.StatusNotFound {
			t.Fatalf("%s unmounted answered %d", path, code)
		}
	}
	var paired atomic.Int32
	if err := service.Mount("/evs/v1/store/pair", sidecar.StorageRoutePairing, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		paired.Add(1)
	})); err != nil {
		t.Fatal(err)
	}
	if err := service.Mount("/evs/v1/store/pair", sidecar.StorageRoutePairing, http.NotFoundHandler()); err == nil {
		t.Fatal("a route mounted twice")
	}
	if err := service.Mount("/mail/v1/remote/", sidecar.StorageRoutePairedMail, http.NotFoundHandler()); err != nil {
		t.Fatal(err)
	}
	if code, _ := storageServiceTestDo(t, client, http.MethodPost, "/evs/v1/store/pair", nil, nil); code != http.StatusOK || paired.Load() != 1 {
		t.Fatalf("the pairing route: %d, %d calls", code, paired.Load())
	}
	// a peer another network's
	other := world.ownPeer()
	other.NetworkId = sidecar.Id(connect.NewId())
	if code, _ := storageServiceTestDo(t, storageServiceTestClient(service, other), http.MethodGet, "/evs/v1/anything", nil, nil); code != http.StatusForbidden {
		t.Fatalf("another network's peer: %d", code)
	}
	// a remote peer, while the store's state is not loaded, is no answer
	remote := world.ownPeer()
	remote.InProcess = false
	remote.IdentityPublicKey = bytes.Repeat([]byte{1}, 32)
	if code, _ := storageServiceTestDo(t, storageServiceTestClient(service, remote), http.MethodGet, "/evs/v1/anything", nil, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("a remote peer with no state loaded: %d", code)
	}
	if _, err := service.DialStream(t.Context(), remote, protocol.StoreOpenKind_STORE_OPEN_KIND_UNSPECIFIED); !errors.Is(err, sidecar.ErrStoreOpenInvalid) {
		t.Fatalf("an unknown kind dialed: %v", err)
	}
}

// An engine not ready answers 503; the status route answers the store's bytes, cap, disk and reserve, and a migration
// begun into the store until it ends; the cap refuses once the store reaches it.
func TestStorageServiceStatusAndCap(t *testing.T) {
	world := newStorageServiceTestWorld()
	engines := &storageServiceTestEngines{}
	service := world.open(t, engines)
	peer := world.ownPeer()
	client := storageServiceTestClient(service, peer)
	engines.evs.ready.Store(false)
	if code, _ := storageServiceTestDo(t, client, http.MethodGet, "/evs/v1/read?v=1", nil, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("an engine not ready answered %d", code)
	}
	engines.evs.ready.Store(true)
	if code, _ := storageServiceTestDo(t, client, http.MethodPost, "/evs/v1/push?v=1", []byte("payload"), nil); code != http.StatusNoContent {
		t.Fatal("push")
	}
	migrationId := sidecar.Id(connect.NewId())
	end := service.BeginInbound(migrationId)
	service.SetMigrationProgress(migrationId, 100, 40)
	code, reply := storageServiceTestDo(t, client, http.MethodGet, sidecar.StorageStatusRoute, nil, nil)
	status := &protocol.EvsStoreStatus{}
	if code != http.StatusOK || proto.Unmarshal([]byte(reply), status) != nil {
		t.Fatalf("status: %d", code)
	}
	if status.GetStoreByteCount() == 0 || status.GetCapByteCount() != 0 || status.GetDiskByteCount() == 0 ||
		status.GetReserveByteCount() != uint64(sidecar.DefaultSidecarStorageSettings().ReserveByteCount) ||
		len(status.GetMigrations()) != 1 || !bytes.Equal(status.GetMigrations()[0].GetMigrationId(), migrationId.Bytes()) ||
		status.GetMigrations()[0].GetMovedByteCount() != 40 {
		t.Fatalf("status: %v", status)
	}
	end()
	end()
	after, err := service.Status()
	if err != nil || len(after.Migrations) != 0 || after.Full {
		t.Fatalf("after the migration ended: %+v, %v", after, err)
	}
	if err := service.SetCap(after.StoreBytes); err != nil {
		t.Fatal(err)
	}
	full, err := service.Status()
	if err != nil || !full.Full || full.CapBytes != after.StoreBytes {
		t.Fatalf("at its cap: %+v, %v", full, err)
	}
	// FS-131: at the cap a payload push is refused store_cap through the engine, and lifting the cap lets it land
	if code, reply := storageServiceTestDo(t, client, http.MethodPost, "/evs/v1/push?v=2", []byte("more"), nil); code != http.StatusInsufficientStorage || !strings.Contains(reply, sidecar.QuotaLimitKeyStoreCap) {
		t.Fatalf("a push at the cap: %d %q", code, reply)
	}
	if err := service.SetCap(0); err != nil {
		t.Fatal(err)
	}
	if code, reply := storageServiceTestDo(t, client, http.MethodPost, "/evs/v1/push?v=2", []byte("more"), nil); code != http.StatusNoContent {
		t.Fatalf("a push once the cap was lifted: %d %q", code, reply)
	}
	if service.SetCap(-1) == nil {
		t.Fatal("a negative cap was taken")
	}
}

// Close lets a push in flight finish before it closes the engines and the store, then refuses new streams; the
// store's lock is free again.
func TestStorageServiceCloseLetsAPushInFlightFinish(t *testing.T) {
	world := newStorageServiceTestWorld()
	engines := &storageServiceTestEngines{}
	service, err := sidecar.OpenStorageService(world.args(engines))
	if err != nil {
		t.Fatal(err)
	}
	engines.evs.entered = make(chan struct{})
	engines.evs.release = make(chan struct{})
	peer := world.ownPeer()
	client := storageServiceTestClient(service, peer)
	pushed := make(chan int, 1)
	go func() {
		request, _ := http.NewRequest(http.MethodPost, sidecar.StorageServiceUrl+"/evs/v1/push?v=9", strings.NewReader("in flight"))
		response, err := client.Do(request)
		if err != nil {
			pushed <- 0
			return
		}
		response.Body.Close()
		pushed <- response.StatusCode
	}()
	<-engines.evs.entered
	closing := make(chan struct{})
	reached := make(chan struct{})
	var once sync.Once
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name == "storage_service.close.before" && key == world.networkId.String() {
			once.Do(func() { close(reached) })
		}
	}})
	defer sidecar.SetTestHooks(nil)
	go func() {
		defer close(closing)
		service.Close()
	}()
	<-reached
	if engines.evs.closes.Load() != 0 {
		t.Fatal("the engine closed with a push in flight")
	}
	close(engines.evs.release)
	if code := <-pushed; code != http.StatusNoContent {
		t.Fatalf("the push in flight answered %d", code)
	}
	<-closing
	if engines.evs.drains.Load() != 1 || engines.evs.closes.Load() != 1 || engines.gkm.closes.Load() != 1 {
		t.Fatalf("drains %d, closes %d and %d", engines.evs.drains.Load(), engines.evs.closes.Load(), engines.gkm.closes.Load())
	}
	if _, err := service.DialStream(context.Background(), peer, protocol.StoreOpenKind_STORE_OPEN_HTTP); !errors.Is(err, sidecar.ErrStorageServiceClosed) {
		t.Fatalf("a stream after close: %v", err)
	}
	reopened := world.open(t, &storageServiceTestEngines{})
	if code, reply := storageServiceTestDo(t, storageServiceTestClient(reopened, peer), http.MethodGet, "/evs/v1/read?v=9", nil, nil); code != http.StatusOK || reply != "in flight" {
		t.Fatalf("the push in flight after a reopen: %d %q", code, reply)
	}
}

// A job that an engine queues as it opens runs only once the migration hook said what still comes into the store.
func TestStorageServiceRunsItsFirstJobsAfterTheMigrationHook(t *testing.T) {
	world := newStorageServiceTestWorld()
	engines := &storageServiceTestEngines{}
	args := world.args(engines)
	reseeding := make(chan bool, 1)
	args.Engines = func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
		host.Tasks.Register("storage_service_test.first", func(ctx context.Context, args []byte) error {
			reseeding <- host.Gates.Reseed()
			return nil
		})
		if err := host.Tasks.Schedule(t.Context(), &sidecar.TaskRequest{Name: "storage_service_test.first", OnceKey: "first"}); err != nil {
			return nil, nil, err
		}
		return engines.build(host)
	}
	args.ResumeMigrations = func(ctx context.Context, service *sidecar.StorageService) error {
		if running := service.Host().Tasks.(*sidecar.StorageTasks).Running(); len(running) != 0 {
			t.Errorf("jobs ran before the migration hook: %v", running)
		}
		service.BeginInbound(sidecar.NewId())
		return nil
	}
	service, err := sidecar.OpenStorageService(args)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if !<-reseeding {
		t.Error("the first job ran before the store knew of what comes into it")
	}
}

// An engines hook that fails leaves the store unopened, its lock free; an app host's jobs wait for the app to open;
// the migration hook runs before the store serves.
func TestStorageServiceOpenHooks(t *testing.T) {
	world := newStorageServiceTestWorld()
	args := world.args(&storageServiceTestEngines{})
	args.Engines = func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
		return nil, nil, errors.New("no engines")
	}
	if _, err := sidecar.OpenStorageService(args); err == nil {
		t.Fatal("a store opened without its engines")
	}
	resumed := 0
	args = world.args(&storageServiceTestEngines{})
	args.AppHost = true
	args.ResumeMigrations = func(ctx context.Context, service *sidecar.StorageService) error {
		resumed += 1
		return nil
	}
	service, err := sidecar.OpenStorageService(args)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if resumed != 1 {
		t.Fatalf("the migration hook ran %d times", resumed)
	}
	tasks := service.Host().Tasks.(*sidecar.StorageTasks)
	ran := make(chan struct{}, 1)
	tasks.Register("storage_service_test.job", func(ctx context.Context, args []byte) error {
		ran <- struct{}{}
		return nil
	})
	if err := tasks.Schedule(t.Context(), &sidecar.TaskRequest{Name: "storage_service_test.job", OnceKey: "job"}); err != nil {
		t.Fatal(err)
	}
	pending := false
	for _, request := range tasks.PendingRequests() {
		pending = pending || request.Name == "storage_service_test.job"
	}
	if running := tasks.Running(); len(running) != 0 || !pending {
		t.Fatalf("an app host's job ran while the app was closed: %v", running)
	}
	service.SetAppOpen(true)
	<-ran
}
