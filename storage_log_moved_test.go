//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held log stopped for its handoff (storage_log_moved.go; §7.9's handoff and upgrade rows).

package sidecar_test

import (
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The stop holds across a restart and refuses every append, naming the holder; the same stop answers the same tip,
// another holder's is refused; a handover given back sequences on at the tip it stopped at.
func TestConfigLogStoppedForItsHandoffTakesNoAppend(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := sidecartest.NewConfigLogAdoptFixture(ctx, cluster, sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	id, control := fixture.World.NetworkId(), &sidecartest.ConfigLogMemoryControl{}
	open := func() *sidecar.ConfigSequencer {
		return sidecartest.NewConfigLogFixtureSequencer(clock, cluster, control, nil)
	}
	tip, err := open().StopMoved(ctx, id, sidecar.Id{})
	if err != nil || !proto.Equal(tip, fixture.Projection.Tip) {
		t.Fatalf("the log stopped at %v, not at its tip %v: %v", tip, fixture.Projection.Tip, err)
	}
	restarted := open()
	moved, err := restarted.MovedTo(ctx, id)
	if err != nil || moved == nil || moved.Holder != (sidecar.Id{}) || !proto.Equal(moved.Tip, tip) {
		t.Fatalf("a restarted holder forgot the stop: %+v, %v", moved, err)
	}
	signed := fixture.World.MemberAdmit()
	var refused *sidecar.ConfigSequencerError
	if _, err := restarted.AppendStatement(ctx, id, signed); !errors.Is(err, sidecar.ErrConfigLogMoved) ||
		!errors.As(err, &refused) || refused.Status != http.StatusConflict || refused.Code != "local_store_moved" {
		t.Fatalf("a stopped log took a statement: %v", err)
	}
	if _, err := restarted.AppendTick(ctx, id, &bridge.ApiTick{}); !errors.Is(err, sidecar.ErrConfigLogMoved) {
		t.Fatalf("a stopped log took a tick: %v", err)
	}
	run, err := fixture.Handoff()
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.WriteRun(ctx, id, run); !errors.Is(err, sidecar.ErrConfigLogMoved) {
		t.Fatalf("a stopped log took an adoption: %v", err)
	}
	read, err := restarted.Read(ctx, id, 0)
	if err != nil || !proto.Equal(read.Tip, tip) || len(read.Entries) != len(fixture.Projection.Entries) {
		t.Fatalf("a stopped log is not read to its tip: %v", err)
	}
	if again, err := restarted.StopMoved(ctx, id, sidecar.Id{}); err != nil || !proto.Equal(again, tip) {
		t.Fatalf("the same stop answered %v: %v", again, err)
	}
	if _, err := restarted.StopMoved(ctx, id, sidecar.NewId()); !errors.Is(err, sidecar.ErrConfigLogMoved) {
		t.Fatalf("a second holder took a stopped log: %v", err)
	}
	if err := restarted.ContinueMoved(ctx, id); err != nil {
		t.Fatal(err)
	}
	pin, err := open().AppendStatement(ctx, id, signed)
	if err != nil || pin.GetVersion() != tip.GetVersion()+1 {
		t.Fatalf("a log given back did not go on at the next position: %v, %v", pin, err)
	}
}

// A store that handed its log to api takes it back with what api appended since, and sequences on past it; a run that
// does not continue where it stopped is refused, and one stopped for another device stays that device's.
func TestConfigLogHandedToApiIsTakenBack(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	blobs := func() sidecar.BlobCluster {
		cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		return cluster
	}
	cluster := blobs()
	fixture, err := sidecartest.NewConfigLogAdoptFixture(ctx, cluster, sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	id, control := fixture.World.NetworkId(), &sidecartest.ConfigLogMemoryControl{}
	open := func() *sidecar.ConfigSequencer {
		return sidecartest.NewConfigLogFixtureSequencer(clock, cluster, control, nil)
	}
	stopped, err := open().StopMoved(ctx, id, sidecar.Id{})
	if err != nil {
		t.Fatal(err)
	}
	handed, err := fixture.Handoff()
	if err != nil {
		t.Fatal(err)
	}
	api := sidecartest.NewConfigLogFixtureSequencer(clock, blobs(), &sidecartest.ConfigLogMemoryControl{}, nil)
	if err := api.WriteRun(ctx, id, handed); err != nil {
		t.Fatal(err)
	}
	later, err := api.AppendTick(ctx, id, &bridge.ApiTick{})
	if err != nil {
		t.Fatal(err)
	}
	page, err := api.Read(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	run, err := sidecar.VerifyConfigHandoff(page.SignedGenesis, page.Entries, page.Rows, fixture.Pushes)
	if err != nil {
		t.Fatal(err)
	}
	if err := open().TakeRunBack(ctx, id, run); err != nil {
		t.Fatalf("the log api gave back: %v", err)
	}
	back := open()
	if moved, err := back.MovedTo(ctx, id); err != nil || moved != nil {
		t.Fatalf("the log taken back is still stopped: %+v, %v", moved, err)
	}
	if err := back.TakeRunBack(ctx, id, run); err != nil {
		t.Fatalf("the same run again: %v", err)
	}
	pin, err := back.AppendTick(ctx, id, &bridge.ApiTick{})
	if err != nil || pin.GetVersion() != later.GetVersion()+1 || later.GetVersion() != stopped.GetVersion()+1 {
		t.Fatalf("the log went on at %v past %v: %v", pin, later, err)
	}
	// a renewal: api still holds the log up to later, and is given what follows it alone
	if _, err := back.StopMovedPast(ctx, id, sidecar.Id{}, &bridge.AuthPin{Version: 1, Chain: make([]byte, 32)}); !errors.Is(err, sidecar.ErrConfigAdoptDisagrees) {
		t.Fatalf("a log stopped past a tip it never had: %v", err)
	}
	renewed, err := back.StopMovedPast(ctx, id, sidecar.Id{}, later)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := open().StopMovedPast(ctx, id, sidecar.Id{}, nil); err != nil || !proto.Equal(again.From, later) || !proto.Equal(again.Tip, pin) {
		t.Fatalf("the stop after a restart: %+v, %v", again, err)
	}
	past, err := sidecar.ReadConfigHandoffForTest(ctx, back, id, renewed)
	if err != nil || past.Pin != nil || len(past.Entries) != 1 {
		t.Fatalf("what follows api's tip: %+v, %v", past, err)
	}
	var continued *sidecar.ConfigAdoptedRun
	if err := api.WithNetwork(ctx, id, func(log *sidecar.ConfigLog) error {
		continued, err = log.VerifyContinuation(past.Entries, past.Rows, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := api.WriteRun(ctx, id, continued); err != nil {
		t.Fatal(err)
	}
	if err := back.ContinueMoved(ctx, id); err != nil {
		t.Fatal(err)
	}
	level, err := back.StopMovedPast(ctx, id, sidecar.Id{}, pin)
	if err != nil {
		t.Fatal(err)
	}
	if alone, err := sidecar.ReadConfigHandoffForTest(ctx, back, id, level); err != nil || !proto.Equal(alone.Pin, pin) || len(alone.Entries) != 0 {
		t.Fatalf("a log api holds whole: %+v, %v", alone, err)
	}
	if err := back.ContinueMoved(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := back.StopMoved(ctx, id, sidecar.NewId()); err != nil {
		t.Fatal(err)
	}
	if err := back.TakeRunBack(ctx, id, run); !errors.Is(err, sidecar.ErrConfigLogMoved) {
		t.Fatalf("a log another device holds was taken back: %v", err)
	}
}

// A stop needs a control store to last a restart, and a log to hand over.
func TestConfigLogHandoffStopNeedsControlAndALog(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	id := sidecar.NewId()
	if _, err := sidecartest.NewConfigLogFixtureSequencer(clock, cluster, nil, nil).StopMoved(ctx, id, sidecar.Id{}); err == nil {
		t.Fatal("a log with no control store was stopped")
	}
	held := sidecartest.NewConfigLogFixtureSequencer(clock, cluster, &sidecartest.ConfigLogMemoryControl{}, nil)
	if _, err := held.StopMoved(ctx, id, sidecar.Id{}); err == nil {
		t.Fatal("a store with no log was stopped")
	}
	if moved, err := held.MovedTo(ctx, id); err != nil || moved != nil {
		t.Fatalf("a refused stop was kept: %+v, %v", moved, err)
	}
}
