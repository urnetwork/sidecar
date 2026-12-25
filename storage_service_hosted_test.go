//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A log's reads that answer as api does before it has the log.
type logNotHostedReader struct{}

func (logNotHostedReader) ReadConfigProjection(context.Context, uint64) (*sidecar.ConfigProjection, error) {
	return nil, &sidecar.SidecarApiError{Route: "GET /network/config/projection", Status: http.StatusConflict, Code: "local_store"}
}

// A device's store with two other devices in its log, a store of its network's log elsewhere, and the way between them.
type hostedServiceWorld struct {
	t       *testing.T
	world   *storageServiceTestWorld
	service *sidecar.StorageService
	engines *storageServiceGateEngines
	source  *storageServiceGateSource
	log     *sidecartest.ConfigLogSuiteWorld
	hosted  *sidecar.ConfigSequencer
	peers   []*sidecar.StoragePeer
	moveId  sidecar.Id
	tip     *bridge.AuthPin
	genesis []byte
}

func newHostedServiceWorld(t *testing.T, changes ...func(args *sidecar.StorageServiceArgs)) *hostedServiceWorld {
	t.Helper()
	source := &storageServiceGateSource{}
	world, service, engines, log := openStorageServiceGateWorld(t, source, changes...)
	self := &hostedServiceWorld{t: t, world: world, service: service, engines: engines, source: source, log: log, moveId: sidecar.NewId()}
	if err := log.Start(sidecartest.ConfigSequencerAdmission{Core: service.ConfigSequencer()}); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(log.SignedGenesis())
	self.genesis = digest[:]
	for range 2 {
		sidecarId := sidecar.NewId()
		key := bridge.TestSigningKey("hosted follow " + sidecarId.String()).PublicKey()
		self.post(service.ConfigSequencer(), bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
			Header: log.Header(), NetworkId: world.networkId.Bytes(), MemberId: log.OwnerMemberId().Bytes(),
			SidecarId: sidecarId.Bytes(), IdentityPublicKey: key, IdentityAlg: "mldsa65-ed25519",
		})
		self.peers = append(self.peers, &sidecar.StoragePeer{
			NetworkId: world.networkId, ClientId: sidecar.NewId(), SidecarId: sidecarId, IdentityPublicKey: key,
		})
	}
	cluster, err := sidecartest.NewFakeBlobs(log.Clock(), nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	self.hosted = sidecartest.NewConfigLogFixtureSequencer(log.Clock(), cluster, nil, nil)
	return self
}

func (self *hostedServiceWorld) post(holder *sidecar.ConfigSequencer, signedType bridge.SignedType, body proto.Message) {
	self.t.Helper()
	pin, err := holder.AppendStatement(self.t.Context(), self.world.networkId, self.log.SignAsOwner(signedType, body))
	if err != nil {
		self.t.Fatalf("%s: %v", signedType, err)
	}
	self.log.SetTip(pin)
}

func (self *hostedServiceWorld) stop() {
	self.t.Helper()
	self.post(self.service.ConfigSequencer(), bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: self.log.Header(), SidecarId: self.log.OwnerSidecarId().Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED,
	})
	tip, err := self.service.ConfigSequencer().Tip(self.t.Context(), self.world.networkId)
	if err != nil {
		self.t.Fatal(err)
	}
	self.tip = tip
	if err := self.service.StopLogForHosted(self.t.Context(), self.log.OwnerSidecarId(), self.moveId, tip); err != nil {
		self.t.Fatal(err)
	}
}

func (self *hostedServiceWorld) adopt() {
	self.t.Helper()
	ctx, id := self.t.Context(), self.world.networkId
	whole, err := self.service.ConfigSequencer().Read(ctx, id, 0)
	if err != nil {
		self.t.Fatal(err)
	}
	state, err := self.service.ConfigSequencer().State(ctx, id)
	if err != nil {
		self.t.Fatal(err)
	}
	run, err := sidecar.VerifyConfigHandoff(whole.SignedGenesis, whole.Entries, whole.Rows, self.log.ConfigPushes(0, state.Base().GetConfigVersion()))
	if err != nil {
		self.t.Fatal(err)
	}
	if err := self.hosted.WriteRun(ctx, id, run); err != nil {
		self.t.Fatal(err)
	}
}

// Removes the first peer in the log at the hosted store.
func (self *hostedServiceWorld) remove() {
	self.t.Helper()
	self.post(self.hosted, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: self.log.Header(), SidecarId: self.peers[0].SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
}

func (self *hostedServiceWorld) follow(ctx context.Context, source sidecar.ConfigProjectionReader, floor *bridge.AuthPin) error {
	return self.service.FollowHostedLog(ctx, &sidecar.ConfigLogFollowArgs{
		Source: source, GenesisSha256: self.genesis, Floor: floor,
		ConfigPushes: func(_ context.Context, after uint64, base *bridge.ProjectionHeader) ([][]byte, error) {
			return self.log.ConfigPushes(after, base.GetConfigVersion()), nil
		},
	})
}

func (self *hostedServiceWorld) atHosted() sidecar.ConfigProjectionReader {
	return logHostedReader{hosted: self.hosted, networkId: self.world.networkId}
}

func (self *hostedServiceWorld) served(when string, peer *sidecar.StoragePeer, want int) {
	self.t.Helper()
	if status, _ := storageServiceTestDo(self.t, storageServiceTestClient(self.service, peer), "GET", "/evs/v1/what", nil, nil); status != want {
		self.t.Fatalf("%s: %d, want %d", when, status, want)
	}
}

// What is left of a network's storage on the device is judged by the log at the hosted store: a device removed there
// loses the rest here, and once that log wasn't read for a while the store serves its own device alone.
func TestStorageUpgradeRemovedDeviceLosesTheRestAtHome(t *testing.T) {
	world := newHostedServiceWorld(t)
	ctx := t.Context()
	removed, staying := world.peers[0], world.peers[1]
	world.served("before the move", removed, http.StatusOK)
	world.stop()
	if id, moved, err := world.service.HostedLogMove(ctx); err != nil || !moved || id != world.moveId {
		t.Fatalf("the move the log went by: %s %t %v", id, moved, err)
	}
	world.served("after the stop", removed, http.StatusOK)

	// the hosted store has no log yet: this store's own is the newest there is, unless this device has seen a newer one
	world.log.Clock().Advance(4 * time.Minute)
	if err := world.follow(ctx, logNotHostedReader{}, world.tip); err != nil {
		t.Fatal(err)
	}
	world.log.Clock().Advance(4 * time.Minute)
	world.served("before the adoption", removed, http.StatusOK)
	newer := &bridge.AuthPin{Version: world.tip.GetVersion() + 1, Chain: make([]byte, sha256.Size)}
	if err := world.follow(ctx, logNotHostedReader{}, newer); err == nil {
		t.Fatal("no log there was taken for news after this device saw a newer entry")
	}

	world.adopt()
	if err := world.follow(ctx, world.atHosted(), world.tip); err != nil {
		t.Fatal(err)
	}
	if err := world.follow(ctx, logNotHostedReader{}, world.tip); err == nil {
		t.Fatal("no log there was taken for news after it was read there")
	}
	old, err := world.hosted.Read(ctx, world.world.networkId, world.tip.GetVersion()-1)
	if err != nil {
		t.Fatal(err)
	}
	world.remove()
	seen, err := world.hosted.Tip(ctx, world.world.networkId)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.follow(ctx, logAnswerReader{old}, seen); err == nil {
		t.Fatal("an answer from before what this device saw itself was taken for news")
	}
	if err := world.follow(ctx, world.atHosted(), seen); err != nil {
		t.Fatal(err)
	}
	world.served("removed at the hosted store", removed, http.StatusForbidden)
	world.served("a device that stands there", staying, http.StatusOK)

	world.log.Clock().Advance(6 * time.Minute)
	world.served("with the hosted log not read for six minutes", staying, http.StatusServiceUnavailable)
	world.served("this device", world.world.ownPeer(), http.StatusOK)
	if err := world.service.StopLogForHosted(ctx, world.log.OwnerSidecarId(), world.moveId, world.tip); err != nil {
		t.Fatal(err)
	}
	world.served("after the same stop again", staying, http.StatusServiceUnavailable)
	if err := world.follow(ctx, world.atHosted(), seen); err != nil {
		t.Fatal(err)
	}
	world.served("once it was read again", staying, http.StatusOK)
}

// One answer, whatever is asked.
type logAnswerReader struct{ projection *sidecar.ConfigProjection }

func (self logAnswerReader) ReadConfigProjection(context.Context, uint64) (*sidecar.ConfigProjection, error) {
	return self.projection, nil
}

// A read cut at any step, by the store's closing, and one whose gate comes too late are made good by the next one.
func TestStorageUpgradeHomeReadsOnAfterACut(t *testing.T) {
	for _, barrier := range []string{"config_sequencer.adopt.verified", "config_sequencer.adopt.written", "config_sequencer.adopt.published"} {
		t.Run(barrier, func(t *testing.T) {
			world := newHostedServiceWorld(t)
			world.stop()
			world.adopt()
			world.remove()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			uninstall, err := sidecartest.InstallTestHooks(nil, func(name string, key string) {
				if name == barrier && key == world.world.networkId.String() {
					cancel()
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			err = world.follow(ctx, world.atHosted(), world.tip)
			uninstall()
			if err == nil {
				// the gate came to judge by the entry before it heard of the end
				t.Log("the read ended whole")
			}
			if err := world.follow(t.Context(), world.atHosted(), world.tip); err != nil {
				t.Fatalf("the next read: %v", err)
			}
			world.served("removed at the hosted store", world.peers[0], http.StatusForbidden)
			world.served("a device that stands there", world.peers[1], http.StatusOK)
		})
	}

	world := newHostedServiceWorld(t)
	world.stop()
	world.adopt()
	world.remove()
	world.source.refused.Store(true)
	followed := make(chan error, 1)
	began := world.world.clock.Now()
	go func() { followed <- world.follow(t.Context(), world.atHosted(), world.tip) }()
	timeout := sidecar.DefaultStorageServiceTuning().GateFollowTimeout
	if err := world.world.clock.AwaitDeadline(t.Context(), began.Add(timeout)); err != nil {
		t.Fatal(err)
	}
	world.world.clock.Advance(timeout)
	if err := <-followed; err == nil {
		t.Fatal("a gate that didn't load was taken for one that judges by the log")
	}
	world.source.refused.Store(false)
	world.world.clock.Advance(sidecar.DefaultAclGateSettings().PollInterval)
	if err := world.follow(t.Context(), world.atHosted(), world.tip); err != nil {
		t.Fatalf("the next read: %v", err)
	}
	world.served("removed at the hosted store", world.peers[0], http.StatusForbidden)
}

// A disk brought back from a backup that only serves asks where its log is, and an append in the first minute waits for
// this device's first connection.
func TestStorageUpgradeOldDiskAsksBeforeItServesOn(t *testing.T) {
	world := newStorageServiceTestWorld()
	log := sidecartest.NewConfigLogSuiteWorldFor(t.Context(), nil, world.networkId, sidecar.NewId(), sidecar.NewId())
	world.clock = log.Clock()
	world.osClock = newStorageTestOsClock(world.clock)
	answer, answerErr := sidecar.ConfigHostedLog{}, sidecar.ErrConfigHostedNotConnected
	args := world.args(&storageServiceTestEngines{})
	args.HostedLog = func(context.Context, []byte) (sidecar.ConfigHostedLog, error) { return answer, answerErr }
	service, err := sidecar.OpenStorageService(args)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if err := log.Start(sidecartest.ConfigSequencerAdmission{Core: service.ConfigSequencer()}); err != nil {
		t.Fatalf("a new log waited for a connection: %v", err)
	}
	admit := log.MemberAdmit()
	var refusal *sidecar.ConfigSequencerError
	if _, err := service.ConfigSequencer().AppendStatement(t.Context(), world.networkId, admit); !errors.As(err, &refusal) || refusal.Code != "unavailable" {
		t.Fatalf("an append before the first connection: %v", err)
	}
	log.Clock().Advance(2 * time.Minute)
	pin, err := service.ConfigSequencer().AppendStatement(t.Context(), world.networkId, admit)
	if err != nil {
		t.Fatalf("an append two minutes later, still without a connection: %v", err)
	}
	log.SetTip(pin)
	if err := service.ConfigSequencer().AskHosted(t.Context(), world.networkId); !errors.Is(err, sidecar.ErrConfigHostedNotConnected) {
		t.Fatalf("the question without a connection: %v", err)
	}
	moveId := sidecar.NewId()
	answer, answerErr = sidecar.ConfigHostedLog{State: sidecar.ConfigHostedLogHeld, MigrationId: moveId}, nil
	if err := service.ConfigSequencer().AskHosted(t.Context(), world.networkId); err != nil {
		t.Fatal(err)
	}
	if id, moved, err := service.HostedLogMove(t.Context()); err != nil || !moved || id != moveId {
		t.Fatalf("where the log went: %s %t %v", id, moved, err)
	}
	peer := &sidecar.StoragePeer{NetworkId: world.networkId, ClientId: sidecar.NewId(), SidecarId: sidecar.NewId()}
	if status, _ := storageServiceTestDo(t, storageServiceTestClient(service, peer), "GET", "/evs/v1/what", nil, nil); status == http.StatusOK {
		t.Fatal("a store that hasn't read where its log went serves another device")
	}
}

// The log is at the hosted store and this disk, brought back from a backup, is too full to write that down: it serves no
// other device, however often it asks, until it can.
func TestStorageUpgradeUnwrittenMarkKeepsOthersOut(t *testing.T) {
	answer, answerErr := sidecar.ConfigHostedLog{}, errors.New("no connection")
	world := newHostedServiceWorld(t, func(args *sidecar.StorageServiceArgs) {
		args.HostedLog = func(context.Context, []byte) (sidecar.ConfigHostedLog, error) { return answer, answerErr }
	})
	world.served("before the answer", world.peers[1], http.StatusOK)
	answer, answerErr = sidecar.ConfigHostedLog{State: sidecar.ConfigHostedLogHeld, MigrationId: world.moveId}, nil
	disk := world.world.disk
	disk.SetDiskByteCount(disk.ByteCount())
	for range 2 {
		if err := world.service.AskHostedLog(t.Context()); err == nil {
			t.Fatal("the mark was written on a full disk")
		}
		world.served("after the question", world.peers[1], http.StatusServiceUnavailable)
		if err := world.follow(t.Context(), world.atHosted(), world.log.Header().GetAt()); !errors.Is(err, sidecar.ErrConfigHandoffNotStarted) {
			t.Fatalf("a read without the mark: %v", err)
		}
		world.served("after the read", world.peers[1], http.StatusServiceUnavailable)
		world.served("this device", world.world.ownPeer(), http.StatusOK)
	}
	disk.SetDiskByteCount(0)
	if err := world.service.AskHostedLog(t.Context()); err != nil {
		t.Fatal(err)
	}
	if id, moved, err := world.service.HostedLogMove(t.Context()); err != nil || !moved || id != world.moveId {
		t.Fatalf("where the log went: %s %t %v", id, moved, err)
	}
}
