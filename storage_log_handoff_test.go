//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A store's log and the device it goes to: the old holder's routes over its log, and the new holder's empty store.
type logHandoffWorld struct {
	configAdoptWitnesses
	t *testing.T

	sourceCluster      sidecar.BlobCluster
	sourceControl      *sidecartest.ConfigLogMemoryControl
	destinationCluster sidecar.BlobCluster
	destinationControl *sidecartest.ConfigLogMemoryControl

	source      *sidecar.ConfigSequencer
	destination *sidecar.ConfigSequencer
	takerId     sidecar.Id
	takerKey    []byte
	migrationId sidecar.Id
	// the device the person started a move to, the zero id for none
	startedTo sidecar.Id
	askCount  int
}

func newLogHandoffWorld(t *testing.T) *logHandoffWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster := func() sidecar.BlobCluster {
		cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		return cluster
	}
	self := &logHandoffWorld{
		configAdoptWitnesses: newConfigAdoptWitnesses(t), t: t,
		sourceCluster: cluster(), sourceControl: &sidecartest.ConfigLogMemoryControl{},
		destinationCluster: cluster(), destinationControl: &sidecartest.ConfigLogMemoryControl{},
		migrationId: sidecar.NewId(),
	}
	self.takerId, self.takerKey = self.admit(t, self.world.OwnerMemberId())
	self.capture(t)
	// the source's log in a store of its own, with its holder's control files
	run, err := sidecar.VerifyConfigHandoff(self.full.SignedGenesis, self.full.Entries, self.full.Rows, self.full.ConfigPushes)
	if err != nil {
		t.Fatal(err)
	}
	self.source = self.open(self.sourceCluster, self.sourceControl, nil)
	if err := self.source.WriteRun(t.Context(), self.world.NetworkId(), run); err != nil {
		t.Fatal(err)
	}
	self.destination = self.open(self.destinationCluster, self.destinationControl, nil)
	self.startedTo = self.takerId
	return self
}

// A holder's sequencer over one store, stopping at the named step where stop gives one.
func (self *logHandoffWorld) open(cluster sidecar.BlobCluster, control *sidecartest.ConfigLogMemoryControl, stop func(name string) error) *sidecar.ConfigSequencer {
	hooks := &sidecar.ConfigSequencerHooks{}
	if stop != nil {
		hooks.Barrier = func(_ context.Context, name string, _ sidecar.Id, _ uint64) error { return stop(name) }
	}
	return sidecartest.NewConfigLogFixtureSequencer(self.world.Clock(), cluster, control, hooks)
}

// The old holder's routes as the stream serves them to peerId under key.
func (self *logHandoffWorld) client(peerId sidecar.Id, key []byte) *sidecar.StorageLogClient {
	settings := configLogTestHolder(self.world.OwnerSidecarId())
	settings.HandoffTo = func(_ context.Context, holderId sidecar.Id) (sidecar.Id, error) {
		self.askCount += 1
		if holderId != self.startedTo || holderId == (sidecar.Id{}) {
			return sidecar.Id{}, sidecar.ErrConfigHandoffNotStarted
		}
		return self.migrationId, nil
	}
	routes := sidecar.NewConfigLogRoutes(self.source, self.world.NetworkId(), settings)
	peer := &sidecar.StoragePeer{
		NetworkId: self.world.NetworkId(), ClientId: sidecar.NewId(), SidecarId: peerId, IdentityPublicKey: key, Class: sidecar.StoragePeerAdmitted,
	}
	return sidecar.NewStorageLogClient("http://store", logHandoffTransport(func(request *http.Request) (*http.Response, error) {
		recorder := httptest.NewRecorder()
		routes.ServeHTTP(recorder, request.WithContext(sidecar.WithStoragePeer(request.Context(), peer)))
		return recorder.Result(), nil
	}), nil)
}

type logHandoffTransport func(*http.Request) (*http.Response, error)

func (self logHandoffTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

func (self *logHandoffWorld) args() *sidecar.ConfigLogTakeOverArgs {
	digest := sha256.Sum256(self.full.SignedGenesis)
	return &sidecar.ConfigLogTakeOverArgs{
		Source: self.client(self.takerId, self.takerKey), GenesisSha256: digest[:], Floor: self.projection.Tip,
		ConfigPushes: func(_ context.Context, base *bridge.ProjectionHeader) ([][]byte, error) {
			return self.world.ConfigPushes(0, base.GetConfigVersion()), nil
		},
	}
}

func (self *logHandoffWorld) takeOver() (*sidecar.ConfigState, error) {
	return self.destination.TakeOverLog(self.t.Context(), self.world.NetworkId(), self.args())
}

// One more member, appended at holder.
func (self *logHandoffWorld) appendAt(holder *sidecar.ConfigSequencer) error {
	pin, err := holder.AppendStatement(self.t.Context(), self.world.NetworkId(), self.world.SignAsOwner(bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
		Header: self.world.Header(), MemberId: sidecar.NewId().Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
	}))
	if err == nil {
		self.world.SetTip(pin)
	}
	return err
}

// Whether holder takes an append, told without one landing: a log that would take it refuses this one for its rule.
func (self *logHandoffWorld) appends(holder *sidecar.ConfigSequencer) bool {
	self.t.Helper()
	_, err := holder.AppendStatement(self.t.Context(), self.world.NetworkId(), []byte("no statement"))
	var refusal *sidecar.ConfigSequencerError
	if !errors.As(err, &refusal) {
		self.t.Fatalf("an append with no statement: %v", err)
	}
	return refusal.Code == "config_refused"
}

func (self *logHandoffWorld) log(holder *sidecar.ConfigSequencer) *sidecar.ConfigProjection {
	self.t.Helper()
	projection, err := holder.Read(self.t.Context(), self.world.NetworkId(), 0)
	if err != nil {
		self.t.Fatal(err)
	}
	return projection
}

// The log stands at the new holder byte for byte, the old one names it, and the new one goes on at tip + 1.
func (self *logHandoffWorld) checkHandedOver() {
	self.t.Helper()
	ctx, id := self.t.Context(), self.world.NetworkId()
	source, destination := self.log(self.source), self.log(self.destination)
	if !bytes.Equal(source.SignedGenesis, destination.SignedGenesis) || !slices.EqualFunc(source.Entries, destination.Entries, bytes.Equal) ||
		!slices.EqualFunc(source.Rows, destination.Rows, bytes.Equal) {
		self.t.Fatalf("%d entries at the old holder, %d at the new one, or other bytes", len(source.Entries), len(destination.Entries))
	}
	if self.appends(self.source) || !self.appends(self.destination) {
		self.t.Fatalf("appends: old holder %t, new holder %t", self.appends(self.source), self.appends(self.destination))
	}
	var refusal *sidecar.ConfigSequencerError
	if err := self.appendAt(self.source); !errors.As(err, &refusal) || refusal.Code != "local_store_moved" || refusal.Holder != self.takerId {
		self.t.Fatalf("the old holder's answer: %v", err)
	}
	moved, err := self.source.HandedOff(ctx, id)
	if err != nil || moved == nil || moved.MigrationId != self.migrationId || moved.HolderId != self.takerId || !proto.Equal(moved.Tip, source.Tip) {
		self.t.Fatalf("where the log went: %+v %v", moved, err)
	}
	if err := self.appendAt(self.destination); err != nil {
		self.t.Fatalf("the new holder's next entry: %v", err)
	}
	if after := self.log(self.destination); after.Tip.GetVersion() != source.Tip.GetVersion()+1 {
		self.t.Fatalf("the new holder at %d after %d", after.Tip.GetVersion(), source.Tip.GetVersion())
	}
}

// The person hasn't started the move: the log is written and served at the new holder, which appends nothing, and the
// old holder goes on. Once they start it, what the old holder took meanwhile comes too, and the log changes hands.
func TestLogHandoffWaitsForThePersonsMove(t *testing.T) {
	world := newLogHandoffWorld(t)
	world.startedTo = sidecar.Id{}
	if _, err := world.takeOver(); !errors.Is(err, sidecar.ErrConfigHandoffNotStarted) {
		t.Fatalf("with no move started: %v", err)
	}
	if arriving, err := world.destination.Arriving(t.Context(), world.world.NetworkId()); err != nil || !arriving {
		t.Fatalf("arriving: %t %v", arriving, err)
	}
	if err := world.appendAt(world.destination); !errors.Is(err, sidecar.ErrConfigLogArriving) {
		t.Fatalf("an append to the arriving log: %v", err)
	}
	if err := world.appendAt(world.source); err != nil {
		t.Fatalf("the old holder's own append: %v", err)
	}
	world.startedTo = world.takerId
	if _, err := world.takeOver(); err != nil {
		t.Fatal(err)
	}
	asked := world.askCount
	world.checkHandedOver()
	// asked again, the new holder has its log and asks nobody
	if state, err := world.takeOver(); err != nil || state == nil || world.askCount != asked {
		t.Fatalf("again: %v %v, %d asks after %d", state, err, world.askCount, asked)
	}
}

// An entry the old holder takes between the read and the ask is read before it stops.
func TestLogHandoffReadsOnWhereTheTipMoved(t *testing.T) {
	world := newLogHandoffWorld(t)
	appended := 0
	world.destination = world.open(world.destinationCluster, world.destinationControl, func(name string) error {
		if name == "adopt.published" && appended < 2 {
			appended += 1
			return world.appendAt(world.source)
		}
		return nil
	})
	if _, err := world.takeOver(); err != nil {
		t.Fatal(err)
	}
	if appended != 2 {
		t.Fatalf("%d entries came between, want 2", appended)
	}
	world.checkHandedOver()
}

// A kill at any step, and an entry the old holder takes after it where it still can: never two holders append, and the
// next run of both, opened again over what stands, hands the log over whole.
func TestLogHandoffResumesAfterAKillAtEveryStep(t *testing.T) {
	killed := errors.New("killed")
	for _, stop := range []string{"adopt.verified", "adopt.written", "adopt.published", "handoff.before", "handoff.after"} {
		for _, grows := range []bool{false, true} {
			world := newLogHandoffWorld(t)
			kill := func(name string) error {
				if name == stop {
					return killed
				}
				return nil
			}
			world.source = world.open(world.sourceCluster, world.sourceControl, kill)
			world.destination = world.open(world.destinationCluster, world.destinationControl, kill)
			if _, err := world.takeOver(); err == nil {
				t.Fatalf("%s: not killed", stop)
			}
			world.source = world.open(world.sourceCluster, world.sourceControl, nil)
			world.destination = world.open(world.destinationCluster, world.destinationControl, nil)
			sourceAppends := world.appends(world.source)
			if world.appends(world.destination) || sourceAppends != (stop != "handoff.after") {
				t.Fatalf("%s: after the kill the old holder appends %t, the new one %t", stop, sourceAppends, world.appends(world.destination))
			}
			if grows && sourceAppends {
				if err := world.appendAt(world.source); err != nil {
					t.Fatalf("%s: the old holder's next entry: %v", stop, err)
				}
			}
			if _, err := world.takeOver(); err != nil {
				t.Fatalf("%s, grows %t: the next run: %v", stop, grows, err)
			}
			world.checkHandedOver()
		}
	}
}

// The old holder stops for the device its person moves the store to, and for nobody else.
func TestLogHandoffStopsForTheMovesDeviceAlone(t *testing.T) {
	world := newLogHandoffWorld(t)
	ctx, tip := t.Context(), world.projection.Tip
	otherKey := bridge.TestSigningKey("log handoff another key").PublicKey()
	refusedStatus := func(name string, err error, status int) {
		t.Helper()
		var refusal *sidecar.SidecarApiError
		if !errors.As(err, &refusal) || refusal.Status != status || !world.appends(world.source) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refusedStatus("another device's key", world.client(world.takerId, otherKey).PostConfigHandoff(ctx, tip), http.StatusForbidden)
	refusedStatus("a device the log does not know", world.client(sidecar.NewId(), otherKey).PostConfigHandoff(ctx, tip), http.StatusForbidden)
	refusedStatus("the holder itself", world.client(world.world.OwnerSidecarId(), world.world.OwnerIdentityPublicKey()).PostConfigHandoff(ctx, tip), http.StatusForbidden)
	if err := world.client(world.phoneId, world.phoneKey).PostConfigHandoff(ctx, tip); !errors.Is(err, sidecar.ErrConfigHandoffNotStarted) || !world.appends(world.source) {
		t.Fatalf("a device the person moves nothing to: %v", err)
	}
	if err := world.client(world.takerId, world.takerKey).PostConfigHandoff(ctx, world.pins[0]); !errors.Is(err, sidecar.ErrConfigTipMoved) || !world.appends(world.source) {
		t.Fatalf("a tip the new holder has not read: %v", err)
	}
	if _, err := world.takeOver(); err != nil {
		t.Fatal(err)
	}
	// later asks of others learn where the log went, and stop nothing again
	var moved *sidecar.StorageLogMovedError
	world.startedTo = world.phoneId
	if err := world.client(world.phoneId, world.phoneKey).PostConfigHandoff(ctx, tip); !errors.As(err, &moved) || moved.Holder != world.takerId {
		t.Fatalf("another device after the stop: %v", err)
	}
	world.checkHandedOver()
}

// A device takes only the log it verified itself, and never over a log its store sequences.
func TestLogHandoffTakesOnlyTheDevicesOwnLog(t *testing.T) {
	world := newLogHandoffWorld(t)
	ctx, id := t.Context(), world.world.NetworkId()
	otherGenesis := world.args()
	otherGenesis.GenesisSha256 = make([]byte, sha256.Size)
	fork := world.args()
	fork.Floor = &bridge.AuthPin{Version: world.projection.Tip.GetVersion(), Chain: make([]byte, sha256.Size)}
	shorter := world.args()
	shorter.Floor = &bridge.AuthPin{Version: world.projection.Tip.GetVersion() + 1, Chain: make([]byte, sha256.Size)}
	for name, args := range map[string]*sidecar.ConfigLogTakeOverArgs{"another Genesis": otherGenesis, "a fork": fork, "a shorter log": shorter} {
		if _, err := world.destination.TakeOverLog(ctx, id, args); !errors.Is(err, sidecar.ErrConfigHandoffLog) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	noDescent := world.args()
	noDescent.ConfigPushes = func(context.Context, *bridge.ProjectionHeader) ([][]byte, error) { return nil, nil }
	if _, err := world.destination.TakeOverLog(ctx, id, noDescent); err == nil {
		t.Fatal("a config head with no descent was taken")
	}
	if objects, _, err := world.destinationCluster.List(ctx, "", "", 32); err != nil || len(objects) != 0 {
		t.Fatalf("a refused log wrote %v: %v", objects, err)
	}
	if world.askCount != 0 || !world.appends(world.source) {
		t.Fatalf("the old holder was asked %d times", world.askCount)
	}

	// a store with a log of its own answers it, and the old holder is never asked
	run, err := sidecar.VerifyConfigHandoff(world.full.SignedGenesis, world.full.Entries, world.full.Rows, world.full.ConfigPushes)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.destination.WriteRun(ctx, id, run); err != nil {
		t.Fatal(err)
	}
	if err := world.appendAt(world.destination); err != nil {
		t.Fatal(err)
	}
	if state, err := world.takeOver(); err != nil || state.Pin().GetVersion() != world.projection.Tip.GetVersion()+1 || world.askCount != 0 {
		t.Fatalf("over a store's own log: %v, %d asks", err, world.askCount)
	}
}
