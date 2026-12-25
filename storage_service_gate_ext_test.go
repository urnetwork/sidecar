//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The storage service's gate row (storage_service.go) where a load fails or comes late: an entry its gate has not taken
// is not confirmed, and the gate goes on as its poll has it. sidecartest/fault's StorageServiceGate tests run the row
// on the engines a held store has.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The store's own source, whose reads of entries a test refuses, or holds once they are read.
type storageServiceGateSource struct {
	sidecar.AclGateSource
	refused atomic.Bool
	// each read of entries is handed over once made, and goes on when the test takes it back; nil holds none
	read chan chan struct{}
}

func (self *storageServiceGateSource) Entries(ctx context.Context, networkId sidecar.Id, after *bridge.AuthPin) ([][]byte, error) {
	if self.refused.Load() {
		return nil, errors.New("the disk does not read")
	}
	entries, err := self.AclGateSource.Entries(ctx, networkId, after)
	if self.read != nil {
		goOn := make(chan struct{})
		select {
		case self.read <- goOn:
			<-goOn
		case <-ctx.Done():
		}
	}
	return entries, err
}

// The service's test engines, evs with a gate cache over that source.
type storageServiceGateEngines struct {
	storageServiceTestEngines
	source *storageServiceGateSource
	gate   *sidecar.AclGateCache
	loaded chan uint64
}

type storageServiceGateEvs struct {
	*storageServiceTestEngine
	gate *sidecar.AclGateCache
}

func (self *storageServiceGateEvs) GateCache() *sidecar.AclGateCache {
	return self.gate
}

func (self *storageServiceGateEvs) Close() {
	self.gate.CloseAndWait()
	self.storageServiceTestEngine.Close()
}

func (self *storageServiceGateEngines) build(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
	if _, _, err := self.storageServiceTestEngines.build(host); err != nil {
		return nil, nil, err
	}
	settings := sidecar.DefaultAclGateSettings()
	settings.FailureBackoff, settings.PollJitter = 0, 0
	self.source.AclGateSource = sidecar.NewAclGateDirectSource(host.Redis, host.Blobs, settings)
	self.gate = sidecar.NewAclGateCache(context.Background(), self.source, host.Clock, settings)
	self.loaded = make(chan uint64, 16)
	self.gate.AddInstallCallback(func(_ sidecar.Id, snapshot *sidecar.AclGateSnapshot) {
		self.loaded <- snapshot.Pin.GetVersion()
	})
	return &storageServiceGateEvs{storageServiceTestEngine: self.evs, gate: self.gate}, self.gkm, nil
}

// A held store with its network's base 1, over such engines.
func openStorageServiceGateWorld(t *testing.T, source *storageServiceGateSource, changes ...func(args *sidecar.StorageServiceArgs)) (*storageServiceTestWorld, *sidecar.StorageService, *storageServiceGateEngines, *sidecartest.ConfigLogSuiteWorld) {
	t.Helper()
	world := newStorageServiceTestWorld()
	log := sidecartest.NewConfigLogSuiteWorldFor(t.Context(), nil, world.networkId, sidecar.NewId(), sidecar.NewId())
	world.clock = log.Clock()
	world.osClock = newStorageTestOsClock(world.clock)
	engines := &storageServiceGateEngines{source: source}
	args := world.args(&engines.storageServiceTestEngines)
	args.Engines = engines.build
	for _, change := range changes {
		change(args)
	}
	service, err := sidecar.OpenStorageService(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	return world, service, engines, log
}

func awaitStorageServiceGate(t *testing.T, engines *storageServiceGateEngines, version uint64) {
	t.Helper()
	select {
	case got := <-engines.loaded:
		if got != version {
			t.Fatalf("the gate holds %d, not %d", got, version)
		}
	case <-time.After(sidecartest.Scaled(30 * time.Second)):
		t.Fatalf("the gate never held %d", version)
	}
}

// An entry the gate cannot take is answered as standing and not yet judged by, after GateFollowTimeout and no longer; the
// gate keeps the state it had, takes the entry at its poll, and the same statement sent again is then confirmed.
func TestStorageServiceGateThatCannotLoadConfirmsNothing(t *testing.T) {
	source := &storageServiceGateSource{}
	world, service, engines, log := openStorageServiceGateWorld(t, source)
	sequencer := sidecartest.ConfigSequencerAdmission{Core: service.ConfigSequencer()}
	if err := log.Start(sequencer); err != nil {
		t.Fatal(err)
	}
	awaitStorageServiceGate(t, engines, 1)

	source.refused.Store(true)
	signed := log.MemberAdmit()
	answered := make(chan error, 1)
	began := world.clock.Now()
	go func() {
		_, err := service.ConfigSequencer().AppendStatement(t.Context(), world.networkId, signed)
		answered <- err
	}()
	timeout := sidecar.DefaultStorageServiceTuning().GateFollowTimeout
	if err := world.clock.AwaitDeadline(t.Context(), began.Add(timeout)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-answered:
		t.Fatalf("answered before the gate took it: %v", err)
	default:
	}
	world.clock.Advance(timeout)
	err := <-answered
	var refusal *sidecar.ConfigSequencerError
	if !errors.As(err, &refusal) || refusal.Status != http.StatusServiceUnavailable || refusal.Code != "unavailable" || refusal.Tip.GetVersion() != 2 {
		t.Fatalf("the answer: %v", err)
	}
	if snapshot, status := engines.gate.State(world.networkId); status != sidecar.AclGateLoaded || snapshot.Pin.GetVersion() != 1 {
		t.Fatalf("the gate gave up the state it had: %v", status)
	}

	source.refused.Store(false)
	world.clock.Advance(sidecar.DefaultAclGateSettings().PollInterval)
	awaitStorageServiceGate(t, engines, 2)
	pin, err := service.ConfigSequencer().AppendStatement(t.Context(), world.networkId, signed)
	if err != nil || pin.GetVersion() != 2 {
		t.Fatalf("the same statement again: %d, %v", pin.GetVersion(), err)
	}
}

// A gate's first load that read the log before an entry lands gives a state older than what was confirmed meanwhile: the
// store judges nobody by it, and says that its state is not loaded.
func TestStorageServiceGateTakesNoStateOlderThanWhatItConfirmed(t *testing.T) {
	source := &storageServiceGateSource{read: make(chan chan struct{})}
	world, service, engines, log := openStorageServiceGateWorld(t, source)
	sequencer := sidecartest.ConfigSequencerAdmission{Core: service.ConfigSequencer()}
	// each append waits for the gate as long as it may, and stands though the gate holds nothing then
	timeout := sidecar.DefaultStorageServiceTuning().GateFollowTimeout
	overdue := func(appended func() error) {
		t.Helper()
		answered := make(chan error, 1)
		began := world.clock.Now()
		go func() { answered <- appended() }()
		if err := world.clock.AwaitDeadline(t.Context(), began.Add(timeout)); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(timeout)
		if err := <-answered; err != nil {
			t.Fatalf("the entry while nothing is loaded: %v", err)
		}
	}
	overdue(func() error { return log.Start(sequencer) })
	first := <-source.read
	overdue(func() error {
		pin, err := sequencer.AppendStatement(t.Context(), world.networkId, log.MemberAdmit())
		if err == nil && pin.GetVersion() != 2 {
			err = fmt.Errorf("it stands at %d", pin.GetVersion())
		}
		return err
	})
	close(first)
	awaitStorageServiceGate(t, engines, 1)
	second := <-source.read
	client := storageServiceTestClient(service, &sidecar.StoragePeer{
		NetworkId: world.networkId, ClientId: sidecar.Id(connect.NewId()), SidecarId: log.OwnerSidecarId(),
		IdentityPublicKey: log.OwnerIdentityPublicKey(), MemberId: log.OwnerMemberId(),
	})
	defer client.CloseIdleConnections()
	if status, reply := storageServiceTestDo(t, client, http.MethodGet, "/evs/v1/other", nil, nil); status != http.StatusServiceUnavailable {
		t.Errorf("by the older state: %d %s", status, reply)
	}
	close(second)
	awaitStorageServiceGate(t, engines, 2)
	if status, reply := storageServiceTestDo(t, client, http.MethodGet, "/evs/v1/other", nil, nil); status != http.StatusOK {
		t.Errorf("by the state that holds the entry: %d %s", status, reply)
	}
}
