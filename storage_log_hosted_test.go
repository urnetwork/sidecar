//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device's log on its way to the hosted store: the device's store is the world's source, and hosted a sequencer with no
// control files, as api's is.
type logHostedWorld struct {
	*logHandoffWorld
	hosted *sidecar.ConfigSequencer
	moveId sidecar.Id
}

func newLogHostedWorld(t *testing.T) *logHostedWorld {
	t.Helper()
	self := &logHostedWorld{logHandoffWorld: newLogHandoffWorld(t), moveId: sidecar.NewId()}
	self.hosted = self.openHosted(nil)
	self.postAt(self.source, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: self.world.Header(), SidecarId: self.world.OwnerSidecarId().Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED,
	})
	return self
}

func (self *logHostedWorld) openHosted(stop func(name string) error) *sidecar.ConfigSequencer {
	hooks := &sidecar.ConfigSequencerHooks{}
	if stop != nil {
		hooks.Barrier = func(_ context.Context, name string, _ sidecar.Id, _ uint64) error { return stop(name) }
	}
	return sidecartest.NewConfigLogFixtureSequencer(self.world.Clock(), self.destinationCluster, nil, hooks)
}

// The device's store opened again, asking ask where the log is.
func (self *logHostedWorld) reopenAsking(ask func() (sidecar.ConfigHostedLog, error)) *sidecar.ConfigSequencer {
	return sidecartest.NewConfigLogFixtureSequencer(self.world.Clock(), self.sourceCluster, self.sourceControl, &sidecar.ConfigSequencerHooks{
		Hosted: func(_ context.Context, id sidecar.Id, genesisSha256 [32]byte) (sidecar.ConfigHostedLog, error) {
			if id != self.world.NetworkId() || genesisSha256 == ([32]byte{}) {
				self.t.Errorf("asked about the log of %s with Genesis %x", id, genesisSha256)
			}
			return ask()
		},
	})
}

func (self *logHostedWorld) postAt(holder *sidecar.ConfigSequencer, signedType bridge.SignedType, body proto.Message) {
	self.t.Helper()
	pin, err := holder.AppendStatement(self.t.Context(), self.world.NetworkId(), self.world.SignAsOwner(signedType, body))
	if err != nil {
		self.t.Fatalf("%s: %v", signedType, err)
	}
	self.world.SetTip(pin)
}

func (self *logHostedWorld) tip(holder *sidecar.ConfigSequencer) *bridge.AuthPin {
	self.t.Helper()
	pin, err := holder.Tip(self.t.Context(), self.world.NetworkId())
	if err != nil || pin == nil {
		self.t.Fatalf("a holder's tip: %v %v", pin, err)
	}
	return pin
}

func (self *logHostedWorld) stop(tip *bridge.AuthPin) error {
	return self.source.StopForHosted(self.t.Context(), self.world.NetworkId(), self.world.OwnerSidecarId(), self.moveId, tip)
}

// The hosted store writes the whole log the device sent it.
func (self *logHostedWorld) adopt(hosted *sidecar.ConfigSequencer) error {
	self.t.Helper()
	log := self.log(self.source)
	state, err := self.source.State(self.t.Context(), self.world.NetworkId())
	if err != nil {
		self.t.Fatal(err)
	}
	run, err := sidecar.VerifyConfigHandoff(log.SignedGenesis, log.Entries, log.Rows, self.world.ConfigPushes(0, state.Base().GetConfigVersion()))
	if err != nil {
		self.t.Fatal(err)
	}
	return hosted.WriteRun(self.t.Context(), self.world.NetworkId(), run)
}

func (self *logHostedWorld) followArgs() *sidecar.ConfigLogFollowArgs {
	digest := sha256.Sum256(self.world.SignedGenesis())
	return &sidecar.ConfigLogFollowArgs{
		Source:        logHostedReader{hosted: self.hosted, networkId: self.world.NetworkId()},
		GenesisSha256: digest[:], Floor: self.tip(self.hosted),
		ConfigPushes: func(_ context.Context, after uint64, base *bridge.ProjectionHeader) ([][]byte, error) {
			return self.world.ConfigPushes(after, base.GetConfigVersion()), nil
		},
	}
}

func (self *logHostedWorld) follow() error {
	state, err := self.source.FollowHosted(self.t.Context(), self.world.NetworkId(), self.followArgs())
	if err != nil {
		return err
	}
	if tip := self.tip(self.hosted); !proto.Equal(state.Pin(), tip) || !proto.Equal(self.tip(self.source), tip) {
		self.t.Fatalf("followed to %v, the hosted store at %v", state.Pin(), tip)
	}
	return nil
}

type logHostedReader struct {
	hosted    *sidecar.ConfigSequencer
	networkId sidecar.Id
}

func (self logHostedReader) ReadConfigProjection(ctx context.Context, after uint64) (*sidecar.ConfigProjection, error) {
	return self.hosted.Read(ctx, self.networkId, after)
}

func (self *logHostedWorld) refusalCode(err error) string {
	var refusal *sidecar.ConfigSequencerError
	if !errors.As(err, &refusal) {
		return ""
	}
	return refusal.Code
}

// The stop belongs to one move at one tip: it is made only at the log's own tip, by the device the log names, answers the
// same ask again, refuses another move's, and only its own move takes it back.
func TestStorageUpgradeStopNamesItsMove(t *testing.T) {
	world := newLogHostedWorld(t)
	ctx, id, ownerId := t.Context(), world.world.NetworkId(), world.world.OwnerSidecarId()
	old := world.tip(world.source)
	if err := world.appendAt(world.source); err != nil {
		t.Fatal(err)
	}
	tip := world.tip(world.source)
	if err := world.stop(old); world.refusalCode(err) != "config_tip_moved" {
		t.Fatalf("a stop at an older tip: %v", err)
	}
	if err := world.source.StopForHosted(ctx, id, world.takerId, world.moveId, tip); !errors.Is(err, sidecar.ErrConfigHandoffNotStarted) {
		t.Fatalf("a stop by a device the log doesn't name: %v", err)
	}
	if !world.appends(world.source) {
		t.Fatal("a refused stop stopped the log")
	}
	for range 2 {
		if err := world.stop(tip); err != nil {
			t.Fatalf("the stop, and the same again: %v", err)
		}
	}
	otherId := sidecar.NewId()
	if err := world.source.StopForHosted(ctx, id, ownerId, otherId, tip); world.refusalCode(err) != "local_store_moved" {
		t.Fatalf("another move's stop at the same tip: %v", err)
	}
	if err := world.source.TakeBackFromHosted(ctx, id, otherId); !errors.Is(err, sidecar.ErrConfigHostedLog) {
		t.Fatalf("taken back by another move: %v", err)
	}
	if world.appends(world.source) {
		t.Fatal("the stopped log takes an append")
	}
	if err := world.source.TakeBackFromHosted(ctx, id, world.moveId); err != nil {
		t.Fatal(err)
	}
	if err := world.appendAt(world.source); err != nil {
		t.Fatalf("the log taken back: %v", err)
	}

	world.postAt(world.source, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: world.world.Header(), SidecarId: ownerId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED, Retire: true,
	})
	if err := world.stop(world.tip(world.source)); !errors.Is(err, sidecar.ErrConfigHandoffNotStarted) {
		t.Fatalf("a stop with no designation: %v", err)
	}
}

// From the reservation to the hosted store's own entries, over a kill at every step on both sides, at most one of the two
// takes an append, and the log goes on from the entry it stopped at.
func TestStorageUpgradeNeverHasTwoHoldersThatAppend(t *testing.T) {
	killed := errors.New("killed")
	for _, stop := range []string{"", "handoff.before", "handoff.after", "adopt.verified", "adopt.written", "adopt.published"} {
		world := newLogHostedWorld(t)
		kill := func(name string) error {
			if name == stop {
				return killed
			}
			return nil
		}
		hostedAppends := func() bool {
			_, err := world.hosted.AppendStatement(t.Context(), world.world.NetworkId(), []byte("no statement"))
			return world.refusalCode(err) == "config_refused"
		}
		check := func(when string, source bool, hosted bool) {
			t.Helper()
			if got := world.appends(world.source); got != source {
				t.Fatalf("%q, %s: the device appends %t", stop, when, got)
			}
			if got := hostedAppends(); got != hosted {
				t.Fatalf("%q, %s: the hosted store appends %t", stop, when, got)
			}
		}
		check("before", true, false)
		tip := world.tip(world.source)
		world.source = world.open(world.sourceCluster, world.sourceControl, kill)
		err := world.stop(tip)
		if atStop := stop == "handoff.before" || stop == "handoff.after"; (err != nil) != atStop {
			t.Fatalf("%q: the stop: %v", stop, err)
		}
		world.source = world.open(world.sourceCluster, world.sourceControl, nil)
		check("after the stop", stop == "handoff.before", false)
		if err := world.stop(tip); err != nil {
			t.Fatalf("%q: the stop again: %v", stop, err)
		}
		err = world.adopt(world.openHosted(kill))
		if atAdopt := stop != "" && stop[:5] == "adopt"; (err != nil) != atAdopt {
			t.Fatalf("%q: the adoption: %v", stop, err)
		}
		if world.appends(world.source) {
			t.Fatalf("%q: the device appends while the hosted store has part of its log", stop)
		}
		if err := world.adopt(world.hosted); err != nil {
			t.Fatalf("%q: the same adoption again: %v", stop, err)
		}
		check("after the adoption", false, true)
		if err := world.appendAt(world.hosted); err != nil {
			t.Fatal(err)
		}
		if next := world.tip(world.hosted); next.GetVersion() != tip.GetVersion()+1 {
			t.Fatalf("%q: the hosted store goes on at %d after %d", stop, next.GetVersion(), tip.GetVersion())
		}
		if err := world.follow(); err != nil {
			t.Fatal(err)
		}
		if err := world.source.TakeBackFromHosted(t.Context(), world.world.NetworkId(), world.moveId); !errors.Is(err, sidecar.ErrConfigHostedLog) {
			t.Fatalf("%q: a log that went on elsewhere was taken back: %v", stop, err)
		}
		world.source = world.open(world.sourceCluster, world.sourceControl, nil)
		check("after a restart", false, true)
	}
}

// A process of the hosted store that failed in the middle of the adoption holds nothing against the next one's: another
// process may finish it, and this one then reads and appends as that one does.
func TestStorageUpgradeAdoptionIsFinishedByAnotherProcess(t *testing.T) {
	world := newLogHostedWorld(t)
	if err := world.stop(world.tip(world.source)); err != nil {
		t.Fatal(err)
	}
	fail := true
	first := world.openHosted(func(name string) error {
		if fail && name == "adopt.written" {
			return errors.New("the connection ended")
		}
		return nil
	})
	if err := world.adopt(first); err == nil {
		t.Fatal("not cut")
	}
	fail = false
	if err := world.adopt(world.hosted); err != nil {
		t.Fatal(err)
	}
	if err := world.appendAt(first); err != nil {
		t.Fatalf("the first process after another one finished the adoption: %v", err)
	}
}

// A disk brought back from before the stop asks where the log is before its first append. A log that is there or on its
// way takes nothing here, also once nobody is asked any more; no answer refuses nothing and is asked for again.
func TestStorageUpgradeOldDiskAppendsNothing(t *testing.T) {
	world := newLogHostedWorld(t)
	answer, answerErr, askCount := sidecar.ConfigHostedLog{}, errors.New("no connection"), 0
	ask := func() (sidecar.ConfigHostedLog, error) {
		askCount += 1
		return answer, answerErr
	}
	world.source = world.reopenAsking(ask)
	for range 2 {
		if err := world.appendAt(world.source); err != nil {
			t.Fatalf("with no answer: %v", err)
		}
	}
	if askCount != 1 {
		t.Fatalf("asked %d times within a minute", askCount)
	}
	world.world.Clock().Advance(2 * time.Minute)
	answer, answerErr = sidecar.ConfigHostedLog{State: sidecar.ConfigHostedLogArriving, MigrationId: world.moveId}, nil
	for range 2 {
		if err := world.appendAt(world.source); !errors.Is(err, sidecar.ErrConfigLogAtHosted) || world.refusalCode(err) != "unavailable" {
			t.Fatalf("while the hosted store writes it: %v", err)
		}
	}
	answer = sidecar.ConfigHostedLog{}
	for range 2 {
		if err := world.appendAt(world.source); err != nil {
			t.Fatalf("with no log there: %v", err)
		}
	}
	if askCount != 4 {
		t.Fatalf("asked %d times, want once for each append until it is not there", askCount)
	}

	tip := world.tip(world.source)
	answer = sidecar.ConfigHostedLog{State: sidecar.ConfigHostedLogHeld, MigrationId: world.moveId}
	world.source = world.reopenAsking(ask)
	if err := world.appendAt(world.source); world.refusalCode(err) != "local_store_moved" {
		t.Fatalf("once it is there: %v", err)
	}
	world.source = world.open(world.sourceCluster, world.sourceControl, nil)
	if world.appends(world.source) {
		t.Fatal("the mark did not outlive a restart")
	}
	moved, err := world.source.HandedOff(t.Context(), world.world.NetworkId())
	if err != nil || moved == nil || moved.HolderId != (sidecar.Id{}) || moved.MigrationId != world.moveId || !proto.Equal(moved.Tip, tip) {
		t.Fatalf("where the log went: %+v %v", moved, err)
	}
}

// The hosted store released the log to a store of the network's own: the one that holds that tip writes on, however far it
// got since, and one that ends before it takes nothing more, also after a restart.
func TestStorageHomeWritesOnWhereItsLogWentHome(t *testing.T) {
	world := newLogHostedWorld(t)
	answer, askCount := sidecar.ConfigHostedLog{State: sidecar.ConfigHostedLogReleased, Tip: world.tip(world.source)}, 0
	ask := func() (sidecar.ConfigHostedLog, error) {
		askCount += 1
		return answer, nil
	}
	for range 2 {
		world.source = world.reopenAsking(ask)
		for range 2 {
			if err := world.appendAt(world.source); err != nil {
				t.Fatalf("where the log went home: %v", err)
			}
		}
	}
	if askCount != 2 {
		t.Fatalf("asked %d times over two starts", askCount)
	}
	if moved, err := world.source.HandedOff(t.Context(), world.world.NetworkId()); err != nil || moved != nil {
		t.Fatalf("the log here is marked as gone: %+v %v", moved, err)
	}

	tip := world.tip(world.source)
	for name, released := range map[string]*bridge.AuthPin{
		"a store from before": {Version: tip.GetVersion() + 3, Chain: bytes.Repeat([]byte{7}, 32)},
		"another log's entry": {Version: tip.GetVersion(), Chain: bytes.Repeat([]byte{7}, 32)},
	} {
		control := world.sourceControl
		world.sourceControl = &sidecartest.ConfigLogMemoryControl{}
		answer.Tip = released
		world.source = world.reopenAsking(ask)
		if err := world.appendAt(world.source); world.refusalCode(err) != "local_store_moved" {
			t.Fatalf("%s: %v", name, err)
		}
		world.source = world.open(world.sourceCluster, world.sourceControl, nil)
		if world.appends(world.source) {
			t.Fatalf("%s: the mark did not outlive a restart", name)
		}
		world.sourceControl = control
	}
}

// A log that comes back to the hosted store stops at its own tip and keeps where the hosted store's copy ends. The stop
// is the move's own, and goes when that move gives it up.
func TestStorageAgainStopsTheLogPastTheHostedCopy(t *testing.T) {
	world := newLogHostedWorld(t)
	networkId, sourceId := world.world.NetworkId(), world.world.OwnerSidecarId()
	from := world.tip(world.source)
	if err := world.appendAt(world.source); err != nil {
		t.Fatal(err)
	}
	tip := world.tip(world.source)
	stop := func(moveId sidecar.Id, from *bridge.AuthPin) error {
		return world.source.StopForHostedPast(t.Context(), networkId, sourceId, moveId, from)
	}
	stranger := &bridge.AuthPin{Version: from.GetVersion(), Chain: bytes.Repeat([]byte{7}, 32)}
	if err := stop(world.moveId, stranger); !errors.Is(err, sidecar.ErrConfigAdoptDisagrees) {
		t.Fatalf("a copy that is not this log's start: %v", err)
	}
	if err := world.source.StopForHostedPast(t.Context(), networkId, sidecar.NewId(), world.moveId, from); err == nil {
		t.Fatal("a device that the log does not name stopped it")
	}
	if !world.appends(world.source) {
		t.Fatal("a stop that was refused stands")
	}
	tip = world.tip(world.source)
	for range 2 {
		if err := stop(world.moveId, from); err != nil {
			t.Fatal(err)
		}
	}
	if err := stop(sidecar.NewId(), from); world.refusalCode(err) != "local_store_moved" {
		t.Fatalf("another move's stop: %v", err)
	}
	if world.appends(world.source) {
		t.Fatal("the stopped log took an entry")
	}
	world.source = world.open(world.sourceCluster, world.sourceControl, nil)
	moved, err := world.source.HandedOff(t.Context(), networkId)
	if err != nil || moved == nil || moved.MigrationId != world.moveId || !proto.Equal(moved.Tip, tip) || !proto.Equal(moved.From, from) || moved.Hosted {
		t.Fatalf("the stop after a restart: %+v %v", moved, err)
	}
	if err := world.source.TakeBackFromHosted(t.Context(), networkId, world.moveId); err != nil || !world.appends(world.source) {
		t.Fatalf("the log did not go on: %v", err)
	}
}

// A log that went up under a move's id, which the hosted store said it has, comes home with what was written there, goes on
// here under no stop, and stops for its way back past the tip that it came home at.
func TestStorageAgainAfterItsLogWentUpAndCameHome(t *testing.T) {
	world := newLogHostedWorld(t)
	networkId := world.world.NetworkId()
	if err := world.stop(world.tip(world.source)); err != nil {
		t.Fatal(err)
	}
	if err := world.adopt(world.hosted); err != nil {
		t.Fatal(err)
	}
	if err := world.appendAt(world.hosted); err != nil {
		t.Fatal(err)
	}
	released := world.tip(world.hosted)
	log := world.log(world.hosted)
	state, err := world.hosted.State(t.Context(), networkId)
	if err != nil {
		t.Fatal(err)
	}
	run, err := sidecar.VerifyConfigHandoff(log.SignedGenesis, log.Entries, log.Rows, world.world.ConfigPushes(0, state.Base().GetConfigVersion()))
	if err != nil {
		t.Fatal(err)
	}
	if world.appends(world.source) {
		t.Fatal("the log takes an entry here while it is at the hosted store")
	}
	if err := world.source.TakeRunBack(t.Context(), networkId, run, sidecar.Id{}); err != nil {
		t.Fatalf("the log did not come home: %v", err)
	}
	world.source = world.reopenAsking(func() (sidecar.ConfigHostedLog, error) {
		return sidecar.ConfigHostedLog{State: sidecar.ConfigHostedLogReleased, Tip: released}, nil
	})
	if err := world.appendAt(world.source); err != nil {
		t.Fatalf("at home: %v", err)
	}
	// some days at home: after two bases the state no longer keeps the digest at the tip that the log came home with
	world.fold(world.source)
	if state, err := world.source.State(t.Context(), networkId); err != nil || state.OnChain(released) {
		t.Fatalf("the state still keeps the tip that the log came home with: %v", err)
	}
	tip, moveId := world.tip(world.source), sidecar.NewId()
	other := &bridge.AuthPin{Version: released.GetVersion(), Chain: make([]byte, len(released.GetChain()))}
	if err := world.source.StopForHostedPast(t.Context(), networkId, world.world.OwnerSidecarId(), moveId, other); !errors.Is(err, sidecar.ErrConfigAdoptDisagrees) {
		t.Fatalf("it stopped for a copy of another log: %v", err)
	}
	if err := world.source.StopForHostedPast(t.Context(), networkId, world.world.OwnerSidecarId(), moveId, released); err != nil {
		t.Fatal(err)
	}
	moved, err := world.source.HandedOff(t.Context(), networkId)
	if err != nil || moved == nil || moved.MigrationId != moveId || moved.Hosted || !proto.Equal(moved.Tip, tip) || !proto.Equal(moved.From, released) {
		t.Fatalf("the way back: %+v %v", moved, err)
	}
}

// The store that still holds repos reads on where its log went, entry by entry and whole where the hosted store no
// longer keeps the next one, over a kill at every step, and appends nothing for it.
func TestStorageUpgradeHomeFollowsTheHostedLog(t *testing.T) {
	killed := errors.New("killed")
	for _, stop := range []string{"", "adopt.verified", "adopt.dropped", "adopt.written", "adopt.published"} {
		for _, pruned := range []bool{false, true} {
			world := newLogHostedWorld(t)
			tip := world.tip(world.source)
			hosted := world.hosted
			world.hosted = world.source
			if err := world.follow(); !errors.Is(err, sidecar.ErrConfigHandoffNotStarted) {
				t.Fatalf("a log that wasn't stopped was followed: %v", err)
			}
			world.hosted = hosted
			if err := world.stop(tip); err != nil {
				t.Fatal(err)
			}
			if err := world.adopt(world.hosted); err != nil {
				t.Fatal(err)
			}
			if err := world.follow(); err != nil {
				t.Fatalf("with nothing new: %v", err)
			}
			if err := world.source.TakeBackFromHosted(t.Context(), world.world.NetworkId(), world.moveId); !errors.Is(err, sidecar.ErrConfigHostedLog) {
				t.Fatalf("a log that the hosted store has was taken back: %v", err)
			}
			if err := world.appendAt(world.hosted); err != nil {
				t.Fatal(err)
			}
			if pruned {
				world.prune(world.hosted)
			}
			world.source = world.open(world.sourceCluster, world.sourceControl, func(name string) error {
				if name == stop {
					return killed
				}
				return nil
			})
			cut := world.follow()
			if reached := stop != "" && (stop != "adopt.dropped" || pruned); (cut != nil) != reached {
				t.Fatalf("%q, pruned %t: %v", stop, pruned, cut)
			}
			world.source = world.open(world.sourceCluster, world.sourceControl, nil)
			// the device follows the log from here before it finishes this copy: what a cut left of it is read, or the
			// answer names the hosted store
			left, err := world.source.Read(t.Context(), world.world.NetworkId(), 0)
			if half := pruned && stop != ""; half {
				var refusal *sidecar.ConfigSequencerError
				if !errors.As(err, &refusal) || refusal.Code != "local_store_moved" || refusal.Holder != (sidecar.Id{}) {
					t.Fatalf("%q, pruned %t: a half written copy answers a read %v", stop, pruned, err)
				}
			} else if err != nil {
				t.Fatalf("%q, pruned %t: a read after the cut: %v", stop, pruned, err)
			} else if there := world.log(world.hosted); !pruned && !slices.EqualFunc(left.Entries, there.Entries[:len(left.Entries)], bytes.Equal) {
				t.Fatalf("%q: the copy that a cut left is no beginning of the hosted log", stop)
			}
			if err := world.follow(); err != nil {
				t.Fatalf("%q, pruned %t: the next read: %v", stop, pruned, err)
			}
			here, there := world.log(world.source), world.log(world.hosted)
			if !bytes.Equal(here.SignedGenesis, there.SignedGenesis) || !bytes.Equal(here.Entries[len(here.Entries)-1], there.Entries[len(there.Entries)-1]) ||
				(pruned && !slices.EqualFunc(here.Entries, there.Entries, bytes.Equal)) {
				t.Fatalf("%q, pruned %t: %d entries here, %d there, or other bytes", stop, pruned, len(here.Entries), len(there.Entries))
			}
			if world.appends(world.source) {
				t.Fatalf("%q, pruned %t: the store that follows appends", stop, pruned)
			}
		}
	}
}

// A quiet log costs one small read a minute: this store's own last entry comes along once, and again after a failed read.
func TestStorageUpgradeHomeReadsItsOwnEntryOnce(t *testing.T) {
	world := newLogHostedWorld(t)
	if err := world.stop(world.tip(world.source)); err != nil {
		t.Fatal(err)
	}
	if err := world.adopt(world.hosted); err != nil {
		t.Fatal(err)
	}
	tip := world.tip(world.source).GetVersion()
	reader := &logCountingReader{logHostedReader: logHostedReader{hosted: world.hosted, networkId: world.world.NetworkId()}}
	args := world.followArgs()
	args.Source = reader
	follow := func() error {
		_, err := world.source.FollowHosted(t.Context(), world.world.NetworkId(), args)
		return err
	}
	for range 3 {
		if err := follow(); err != nil {
			t.Fatal(err)
		}
	}
	reader.err = errors.New("no connection")
	if err := follow(); !errors.Is(err, reader.err) {
		t.Fatal(err)
	}
	reader.err = nil
	if err := follow(); err != nil {
		t.Fatal(err)
	}
	if want := []uint64{tip - 1, tip, tip, tip, tip - 1}; !slices.Equal(reader.asked, want) {
		t.Fatalf("asked after %v, want %v", reader.asked, want)
	}
}

type logCountingReader struct {
	logHostedReader
	asked []uint64
	err   error
}

func (self *logCountingReader) ReadConfigProjection(ctx context.Context, after uint64) (*sidecar.ConfigProjection, error) {
	self.asked = append(self.asked, after)
	if self.err != nil {
		return nil, self.err
	}
	return self.logHostedReader.ReadConfigProjection(ctx, after)
}

// A disk brought back from a backup appended for itself while api was away: once the hosted store's log shows another
// entry there, or a shorter log, the person is told of a fork, and nothing of either log is written over.
func TestStorageUpgradeOldDiskThatAppendedIsAFork(t *testing.T) {
	for _, grows := range []bool{false, true} {
		world := newLogHostedWorld(t)
		if err := world.adopt(world.hosted); err != nil {
			t.Fatal(err)
		}
		if err := world.appendAt(world.source); err != nil {
			t.Fatal(err)
		}
		if grows {
			world.world.SetTip(world.tip(world.hosted))
			for range 2 {
				if err := world.appendAt(world.hosted); err != nil {
					t.Fatal(err)
				}
			}
		}
		before := world.log(world.source)
		world.source = world.reopenAsking(func() (sidecar.ConfigHostedLog, error) {
			return sidecar.ConfigHostedLog{State: sidecar.ConfigHostedLogHeld, MigrationId: world.moveId}, nil
		})
		if err := world.source.AskHosted(t.Context(), world.world.NetworkId()); err != nil {
			t.Fatal(err)
		}
		// what such a device verified itself is its own store's log
		args := world.followArgs()
		args.Floor = before.Tip
		_, err := world.source.FollowHosted(t.Context(), world.world.NetworkId(), args)
		var fork *sidecar.ConfigHostedForkError
		if !errors.As(err, &fork) || !errors.Is(err, sidecar.ErrConfigFork) || !proto.Equal(fork.Own, before.Tip) || !proto.Equal(fork.Hosted, world.tip(world.hosted)) {
			t.Fatalf("grows %t: %v", grows, err)
		}
		if after := world.log(world.source); !slices.EqualFunc(before.Entries, after.Entries, bytes.Equal) {
			t.Fatalf("grows %t: this store's log changed", grows)
		}
	}
}
