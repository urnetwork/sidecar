//go:build !sidecar_http && !sidecar_page && !ios_extension

// A log held for a new holder that has a restart to prove (storage_log_held.go): between the hold and its end neither
// store appends, a hold is taken back as if nothing had been asked, and after a kill at any step the next run goes on.
package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func newHeldLogWorld(t *testing.T) *logHandoffWorld {
	t.Helper()
	world := newLogHandoffWorld(t)
	world.holds = true
	return world
}

// Both stores opened again over what stands, as after a kill.
func (self *logHandoffWorld) reopen(stop func(name string) error) {
	self.source = self.open(self.sourceCluster, self.sourceControl, stop)
	self.destination = self.open(self.destinationCluster, self.destinationControl, stop)
}

func (self *logHandoffWorld) restartDue() bool {
	self.t.Helper()
	due, err := self.destination.RestartDue(self.t.Context(), self.world.NetworkId())
	if err != nil {
		self.t.Fatal(err)
	}
	return due
}

// The log is held at the old holder, which names no new one, and waits at the new holder for its restart.
func (self *logHandoffWorld) checkHeld() {
	self.t.Helper()
	ctx, id := self.t.Context(), self.world.NetworkId()
	held, err := self.source.HeldFor(ctx, id)
	if err != nil || held == nil || held.MigrationId != self.migrationId || held.HolderId != self.takerId || !proto.Equal(held.Tip, self.log(self.source).Tip) {
		self.t.Fatalf("the hold: %+v %v", held, err)
	}
	if moved, err := self.source.HandedOff(ctx, id); err != nil || moved != nil {
		self.t.Fatalf("a held log went to %+v, %v", moved, err)
	}
	var refusal *sidecar.ConfigSequencerError
	if err := self.appendAt(self.source); !errors.As(err, &refusal) || refusal.Holder != (sidecar.Id{}) || refusal.Code == "local_store_moved" {
		self.t.Fatalf("an append to the held log: %v", err)
	}
	if !self.restartDue() || self.appends(self.destination) {
		self.t.Fatalf("the new holder: its restart is due %t, it appends %t", self.restartDue(), self.appends(self.destination))
	}
}

// The enclave's next start, as an Owner's reopening lets it in: admitted, and named the holder in place of the first.
func (self *logHandoffWorld) restart() sidecar.Id {
	self.t.Helper()
	ctx, id := self.t.Context(), self.world.NetworkId()
	if err := self.destination.FinishRestart(ctx, id); err != nil {
		self.t.Fatalf("the restarted store: %v", err)
	}
	startId := sidecar.NewId()
	for _, statement := range []struct {
		typ  bridge.SignedType
		body func() proto.Message
	}{
		{typ: bridge.SignedType_SIGNED_SIDECAR_ADMIT, body: func() proto.Message {
			return &protocol.SidecarAdmit{
				Header: self.world.Header(), NetworkId: id.Bytes(), SidecarId: startId.Bytes(), IdentityAlg: "mldsa65-ed25519",
				IdentityPublicKey: bridge.TestSigningKey("a later start " + startId.String()).PublicKey(), MemberId: self.world.OwnerMemberId().Bytes(),
			}
		}},
		{typ: bridge.SignedType_SIGNED_INDEXER_SET, body: func() proto.Message {
			return &protocol.IndexerSet{Header: self.world.Header(), SidecarId: startId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true}
		}},
	} {
		pin, err := self.destination.AppendStatement(ctx, id, self.world.SignAsOwner(statement.typ, statement.body()))
		if err != nil {
			self.t.Fatalf("a statement of the reopening: %v", err)
		}
		self.world.SetTip(pin)
	}
	return startId
}

// What the new holder's log has beyond the entry that the old one holds its log at.
func (self *logHandoffWorld) tail() (*sidecar.ConfigAdoptedRun, error) {
	projection := self.log(self.destination)
	var run *sidecar.ConfigAdoptedRun
	err := self.source.WithNetwork(self.t.Context(), self.world.NetworkId(), func(log *sidecar.ConfigLog) (err error) {
		run, err = log.VerifyContinuation(projection.Entries, projection.Rows, self.full.ConfigPushes)
		return
	})
	return run, err
}

func (self *logHandoffWorld) moveHeld(startId sidecar.Id) error {
	tail, err := self.tail()
	if err != nil {
		self.t.Fatalf("the new holder's entries: %v", err)
	}
	return self.source.MoveHeld(self.t.Context(), self.world.NetworkId(), self.migrationId, startId, tail)
}

// The log went to startId with every entry of the restart, and goes on there alone.
func (self *logHandoffWorld) checkWentTo(startId sidecar.Id) {
	self.t.Helper()
	ctx, id := self.t.Context(), self.world.NetworkId()
	moved, err := self.source.HandedOff(ctx, id)
	if err != nil || moved == nil || moved.HolderId != startId || moved.MigrationId != self.migrationId || !proto.Equal(moved.Tip, self.log(self.destination).Tip) {
		self.t.Fatalf("where the held log went: %+v %v", moved, err)
	}
	if held, err := self.source.HeldFor(ctx, id); err != nil || held != nil {
		self.t.Fatalf("held on: %+v %v", held, err)
	}
	state, err := self.source.State(ctx, id)
	if err != nil {
		self.t.Fatal(err)
	}
	// whoever reads the old holder's log finds there which device it goes on at
	if indexer, named := state.StoreIndexer(); !named || indexer.SidecarId != startId {
		self.t.Fatalf("the old holder's log names %+v", indexer)
	}
	var refusal *sidecar.ConfigSequencerError
	if err := self.appendAt(self.source); !errors.As(err, &refusal) || refusal.Code != "local_store_moved" || refusal.Holder != startId {
		self.t.Fatalf("the old holder's answer: %v", err)
	}
	if err := self.appendAt(self.destination); err != nil {
		self.t.Fatalf("the new holder's next entry: %v", err)
	}
}

func TestAHeldLogGoesOnlyToARestartedHolder(t *testing.T) {
	world := newHeldLogWorld(t)
	ctx, id := t.Context(), world.world.NetworkId()
	if _, err := world.takeOver(); err != nil {
		t.Fatal(err)
	}
	world.checkHeld()
	// asked again it stands as it did, and the start that asked is no restart
	if _, err := world.takeOver(); err != nil {
		t.Fatalf("asked again: %v", err)
	}
	world.checkHeld()
	if err := world.source.MoveHeld(ctx, id, world.migrationId, world.takerId, nil); err == nil {
		t.Fatal("the log went to a holder that proved no restart")
	}
	world.checkHeld()

	startId := world.restart()
	if world.restartDue() || world.appends(world.source) {
		t.Fatalf("after the restart: due %t, the old holder appends %t", world.restartDue(), world.appends(world.source))
	}
	if err := world.source.MoveHeld(ctx, id, sidecar.NewId(), startId, nil); !errors.Is(err, sidecar.ErrConfigHandoffNotStarted) {
		t.Fatalf("another move's end: %v", err)
	}
	if err := world.moveHeld(startId); err != nil {
		t.Fatal(err)
	}
	world.checkWentTo(startId)
	if err := world.source.MoveHeld(ctx, id, world.migrationId, startId, nil); err != nil {
		t.Fatalf("again: %v", err)
	}
	if err := world.source.MoveHeld(ctx, id, world.migrationId, world.takerId, nil); err == nil {
		t.Fatal("a log that went was sent elsewhere")
	}
}

// Taken back, the old holder goes on as if nothing had been asked, and a start that opens the disk after that is refused.
func TestAHeldLogIsTakenBack(t *testing.T) {
	world := newHeldLogWorld(t)
	ctx, id := t.Context(), world.world.NetworkId()
	if _, err := world.takeOver(); err != nil {
		t.Fatal(err)
	}
	if err := world.source.ContinueHeld(ctx, id, sidecar.NewId()); !errors.Is(err, sidecar.ErrConfigLogHeld) {
		t.Fatalf("another move took the hold back: %v", err)
	}
	world.checkHeld()
	for range 2 {
		if err := world.source.ContinueHeld(ctx, id, world.migrationId); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.appendAt(world.source); err != nil {
		t.Fatalf("the old holder after the hold: %v", err)
	}
	if world.appends(world.destination) {
		t.Fatal("two stores append")
	}
	// the person starts the move once more
	if _, err := world.takeOver(); err != nil {
		t.Fatalf("held once more: %v", err)
	}
	world.checkHeld()
	startId := world.restart()
	if err := world.moveHeld(startId); err != nil {
		t.Fatal(err)
	}
	world.checkWentTo(startId)
}

// A kill at any step of the hold and of its end, and both stores opened again: never two of them append, and the next
// run goes on to the end.
func TestAHeldLogGoesOnFromEveryKill(t *testing.T) {
	killed := errors.New("killed")
	stopAt := func(stop string) func(string) error {
		return func(name string) error {
			if name == stop {
				return killed
			}
			return nil
		}
	}
	for _, stop := range []string{"adopt.verified", "adopt.written", "adopt.published", "handoff.before", "handoff.after", "held.written"} {
		world := newHeldLogWorld(t)
		ctx, id := t.Context(), world.world.NetworkId()
		world.reopen(stopAt(stop))
		_, err := world.takeOver()
		if asks := stop != "held.written"; asks != (err != nil) {
			t.Fatalf("%s: the hold's run ended with %v", stop, err)
		}
		if err != nil {
			world.reopen(nil)
			if appends := world.appends(world.source); appends != (stop != "handoff.after") || world.appends(world.destination) {
				t.Fatalf("%s: the old holder appends %t, the new one %t", stop, appends, world.appends(world.destination))
			}
			if _, err := world.takeOver(); err != nil {
				t.Fatalf("%s: the next run: %v", stop, err)
			}
		}
		world.checkHeld()
		startId := world.restart()
		if stop == "held.written" {
			if err := world.moveHeld(startId); !errors.Is(err, killed) {
				t.Fatalf("the end was not killed: %v", err)
			}
			world.reopen(nil)
			// the restarted holder's entries stand in the old one's log: nothing takes the hold back any more
			if err := world.source.ContinueHeld(ctx, id, world.migrationId); !errors.Is(err, sidecar.ErrConfigHeldPast) {
				t.Fatalf("the hold was taken back after its end began: %v", err)
			}
			if world.appends(world.source) {
				t.Fatal("two stores append")
			}
			if err := world.source.MoveHeld(ctx, id, world.migrationId, startId, nil); err != nil {
				t.Fatalf("the end's next run: %v", err)
			}
		} else if err := world.moveHeld(startId); err != nil {
			t.Fatalf("%s: the end: %v", stop, err)
		}
		if source, destination := world.log(world.source), world.log(world.destination); !slices.EqualFunc(source.Entries, destination.Entries, bytes.Equal) {
			t.Fatalf("%s: %d entries at the old holder, %d at the new one", stop, len(source.Entries), len(destination.Entries))
		}
		world.checkWentTo(startId)
	}
}

// A log that is held takes no other holder, and one that nobody asked to hold ends no hold.
func TestALogIsHeldForOneHolder(t *testing.T) {
	world := newHeldLogWorld(t)
	ctx, id := t.Context(), world.world.NetworkId()
	if err := world.source.MoveHeld(ctx, id, world.migrationId, world.takerId, nil); !errors.Is(err, sidecar.ErrConfigHandoffNotStarted) {
		t.Fatalf("a log that isn't held went: %v", err)
	}
	if _, err := world.takeOver(); err != nil {
		t.Fatal(err)
	}
	world.startedTo = world.phoneId
	if err := world.client(world.phoneId, world.phoneKey).PostConfigHandoff(ctx, world.log(world.source).Tip); err == nil {
		t.Fatal("a held log was asked for by another device and given")
	}
	world.startedTo = world.takerId
	world.checkHeld()
}
