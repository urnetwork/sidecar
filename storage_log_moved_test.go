//go:build !sidecar_http && !sidecar_page && !ios_extension

// A held log stopped for its handoff (storage_log_moved.go; §7.9's handoff and upgrade rows).

package sidecar_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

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
	if err != nil || moved == nil || moved.HolderId != (sidecar.Id{}) || !proto.Equal(moved.Tip, tip) {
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
	// as api's, its verifier runs the spend check, and finds the keys its rows name by hash for each network apart
	apiSettings := sidecar.DefaultConfigSequencerSettings()
	apiSettings.Clock = clock
	apiSettings.Verifier = sidecar.ConfigLogSettingsWithSpendCheck(apiSettings.Verifier)
	apiSettings.SigningKeyFetcher = func(sidecar.Id) sidecar.SigningKeyFetcher { return nil }
	apiBlobs := blobs()
	api := sidecar.NewConfigSequencer(apiBlobs, apiSettings, nil)
	handed, err = api.VerifyConfigHandoff(fixture.Projection.SignedGenesis, fixture.Projection.Entries, fixture.Projection.Rows, fixture.Pushes)
	if err != nil {
		t.Fatal(err)
	}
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
	// a reader that holds the whole log reads that it does, and one that holds more than api reads where api's log ends
	for after, want := range map[uint64]*bridge.AuthPin{later.GetVersion(): later, later.GetVersion() + 1: later} {
		if held, err := api.Read(ctx, id, after); err != nil || len(held.Entries) != 0 || held.More || !proto.Equal(held.Tip, want) {
			t.Fatalf("the page past %d ends at %v: %v", after, held, err)
		}
	}
	run, err := sidecar.VerifyConfigHandoff(page.SignedGenesis, page.Entries, page.Rows, fixture.Pushes)
	if err != nil {
		t.Fatal(err)
	}
	if err := open().TakeRunBack(ctx, id, run, sidecar.Id{}); err != nil {
		t.Fatalf("the log api gave back: %v", err)
	}
	back := open()
	if moved, err := back.MovedTo(ctx, id); err != nil || moved != nil {
		t.Fatalf("the log taken back is still stopped: %+v, %v", moved, err)
	}
	if err := back.TakeRunBack(ctx, id, run, sidecar.Id{}); err != nil {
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
	continuation := func(verifier *sidecar.ConfigSequencer) (continued *sidecar.ConfigAdoptedRun) {
		t.Helper()
		if err := verifier.WithNetwork(ctx, id, func(log *sidecar.ConfigLog) (err error) {
			continued, err = log.VerifyContinuation(past.Entries, past.Rows, nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return continued
	}
	// a run verified under other settings, whose spend check is another, is not this sequencer's to write
	otherSettings := *apiSettings
	otherVerifier := *sidecar.ConfigLogSettingsWithSpendCheck(nil)
	otherVerifier.AclSpendCheck = sidecar.NewSpendCheck(&sidecar.SpendSettings{DecisionSkew: time.Hour})
	otherSettings.Verifier = &otherVerifier
	if err := api.WriteRun(ctx, id, continuation(sidecar.NewConfigSequencer(apiBlobs, &otherSettings, nil))); !errors.Is(err, sidecar.ErrConfigAdoptDisagrees) {
		t.Fatalf("a run verified under other settings: %v", err)
	}
	for _, verifier := range []*sidecar.ConfigSequencer{api, api.Unread()} {
		if err := api.WriteRun(ctx, id, continuation(verifier)); err != nil {
			t.Fatal(err)
		}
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
	if err := back.TakeRunBack(ctx, id, run, sidecar.Id{}); !errors.Is(err, sidecar.ErrConfigLogMoved) {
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

// §7.9's handoff between two devices: the device a store moves to reads its log, and the holder stops at exactly the
// tip read, for that device alone and by its asking alone. A log that took an entry meanwhile goes on; the new holder
// sequences from the next position, and the old one takes the log back from it in the same way.
func TestConfigLogIsReleasedToTheDeviceThatReadIt(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	store := func() (sidecar.BlobCluster, func() *sidecar.ConfigSequencer) {
		cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		control := &sidecartest.ConfigLogMemoryControl{}
		return cluster, func() *sidecar.ConfigSequencer {
			return sidecartest.NewConfigLogFixtureSequencer(clock, cluster, control, nil)
		}
	}
	cluster, old := store()
	fixture, err := sidecartest.NewConfigLogAdoptFixture(ctx, cluster, sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	_, next := store()
	id, oldId, nextId := fixture.World.NetworkId(), sidecar.NewId(), sidecar.NewId()
	read := func(from *sidecar.ConfigSequencer) *sidecar.ConfigAdoptedRun {
		t.Helper()
		page, err := from.Read(ctx, id, 0)
		if err != nil {
			t.Fatal(err)
		}
		run, err := sidecar.VerifyConfigHandoff(page.SignedGenesis, page.Entries, page.Rows, fixture.Pushes)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	asked := 0
	allowed := func(state *sidecar.ConfigState) error {
		asked++
		return nil
	}

	early := read(old())
	if _, err := old().AppendTick(ctx, id, &bridge.ApiTick{}); err != nil {
		t.Fatal(err)
	}
	if _, err := old().ReleaseMoved(ctx, id, nextId, early.Tip(), allowed); !errors.Is(err, sidecar.ErrConfigTipMoved) {
		t.Fatalf("a log past the tip read was released: %v", err)
	}
	run := read(old())
	refusal := errors.New("not the device the log names")
	if _, err := old().ReleaseMoved(ctx, id, nextId, run.Tip(), func(*sidecar.ConfigState) error { return refusal }); !errors.Is(err, refusal) {
		t.Fatalf("a log was released against its own state: %v", err)
	}
	if moved, err := old().MovedTo(ctx, id); err != nil || moved != nil {
		t.Fatalf("a refused release stopped the log: %+v, %v", moved, err)
	}
	if tip, err := old().ReleaseMoved(ctx, id, nextId, run.Tip(), allowed); err != nil || !proto.Equal(tip, run.Tip()) {
		t.Fatalf("the release: %v, %v", tip, err)
	}
	// a lost answer: the same call again, across a restart, needs no second judgement, whatever tip it names
	if tip, err := old().ReleaseMoved(ctx, id, nextId, early.Tip(), allowed); err != nil || !proto.Equal(tip, run.Tip()) || asked != 2 {
		t.Fatalf("the release again: %v after %d judgements, %v", tip, asked, err)
	}
	if _, err := old().ReleaseMoved(ctx, id, sidecar.NewId(), run.Tip(), allowed); !errors.Is(err, sidecar.ErrConfigLogMoved) {
		t.Fatalf("a second device took a released log: %v", err)
	}
	var refused *sidecar.ConfigSequencerError
	if _, err := old().AppendTick(ctx, id, &bridge.ApiTick{}); !errors.As(err, &refused) || refused.Code != "local_store_moved" || refused.Holder != nextId {
		t.Fatalf("the released log took an entry: %v", err)
	}

	if err := next().TakeRunBack(ctx, id, run, oldId); err != nil {
		t.Fatalf("the new holder's first run: %v", err)
	}
	pin, err := next().AppendTick(ctx, id, &bridge.ApiTick{})
	if err != nil || pin.GetVersion() != run.Tip().GetVersion()+1 {
		t.Fatalf("the new holder went on at %v: %v", pin, err)
	}

	// and back
	back := read(next())
	if _, err := next().ReleaseMoved(ctx, id, oldId, back.Tip(), allowed); err != nil {
		t.Fatal(err)
	}
	if err := old().TakeRunBack(ctx, id, run, sidecar.Id{}); !errors.Is(err, sidecar.ErrConfigLogMoved) {
		t.Fatalf("a log a device holds came back as api's at the stop itself: %v", err)
	}
	if err := old().CheckRunBack(ctx, id, back, nextId); err != nil {
		t.Fatalf("the old holder does not take its log back: %v", err)
	}
	if moved, err := old().MovedTo(ctx, id); err != nil || moved == nil || moved.HolderId != nextId {
		t.Fatalf("asking alone took the log back: %+v, %v", moved, err)
	}
	if err := old().TakeRunBack(ctx, id, back, nextId); err != nil {
		t.Fatalf("the log back at its old holder: %v", err)
	}
	if again, err := old().AppendTick(ctx, id, &bridge.ApiTick{}); err != nil || again.GetVersion() != pin.GetVersion()+1 {
		t.Fatalf("the old holder went on at %v: %v", again, err)
	}
	if _, err := next().AppendTick(ctx, id, &bridge.ApiTick{}); !errors.Is(err, sidecar.ErrConfigLogMoved) {
		t.Fatalf("two holders sequence one log: %v", err)
	}
}

// A log that went on through a third holder comes back to the first one, which stopped for the second: the run past
// that stop is taken from whoever released it last, and one that ends at the stop is not.
func TestConfigLogComesBackThroughAThirdHolder(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fixtureCluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := sidecartest.NewConfigLogAdoptFixture(ctx, fixtureCluster, sidecartest.NewConfigLogFixtureSequencer)
	if err != nil {
		t.Fatal(err)
	}
	id := fixture.World.NetworkId()
	first := sidecartest.NewConfigLogFixtureSequencer(clock, fixtureCluster, &sidecartest.ConfigLogMemoryControl{}, nil)
	store := func() *sidecar.ConfigSequencer {
		cluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		return sidecartest.NewConfigLogFixtureSequencer(clock, cluster, &sidecartest.ConfigLogMemoryControl{}, nil)
	}
	firstId, secondId, thirdId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	second, third := store(), store()
	allowed := func(*sidecar.ConfigState) error { return nil }
	// hands the log on as a move does, and answers the run handed
	hand := func(from *sidecar.ConfigSequencer, fromId sidecar.Id, to *sidecar.ConfigSequencer, toId sidecar.Id) *sidecar.ConfigAdoptedRun {
		t.Helper()
		page, err := from.Read(ctx, id, 0)
		if err != nil {
			t.Fatal(err)
		}
		run, err := sidecar.VerifyConfigHandoff(page.SignedGenesis, page.Entries, page.Rows, fixture.Pushes)
		if err != nil {
			t.Fatal(err)
		}
		if err := to.CheckRunBack(ctx, id, run, fromId); err != nil {
			t.Fatalf("the next holder does not take the log: %v", err)
		}
		if _, err := from.ReleaseMoved(ctx, id, toId, run.Tip(), allowed); err != nil {
			t.Fatal(err)
		}
		if err := to.TakeRunBack(ctx, id, run, fromId); err != nil {
			t.Fatalf("the next holder did not take the log: %v", err)
		}
		return run
	}
	stopped := hand(first, firstId, second, secondId)
	for _, holder := range []*sidecar.ConfigSequencer{second, third} {
		if holder == third {
			hand(second, secondId, third, thirdId)
		}
		if _, err := holder.AppendTick(ctx, id, &bridge.ApiTick{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := first.CheckRunBack(ctx, id, stopped, thirdId); !errors.Is(err, sidecar.ErrConfigLogMoved) {
		t.Fatalf("a run that ends at the stop came back from a third holder: %v", err)
	}
	last := hand(third, thirdId, first, firstId)
	if pin, err := first.AppendTick(ctx, id, &bridge.ApiTick{}); err != nil || pin.GetVersion() != last.Tip().GetVersion()+1 {
		t.Fatalf("the first holder went on at %v: %v", pin, err)
	}

	// and away and back again with no entry between: a store that took the log over once ends its stop all the same
	page, err := first.Read(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	run, err := sidecar.VerifyConfigHandoff(page.SignedGenesis, page.Entries, page.Rows, fixture.Pushes)
	if err != nil {
		t.Fatal(err)
	}
	fourth := store()
	if err := fourth.TakeRunBack(ctx, id, run, firstId); err != nil {
		t.Fatal(err)
	}
	if _, err := fourth.StopMoved(ctx, id, sidecar.Id{}); err != nil {
		t.Fatal(err)
	}
	if err := fourth.TakeRunBack(ctx, id, run, sidecar.Id{}); err != nil {
		t.Fatal(err)
	}
	if moved, err := fourth.MovedTo(ctx, id); err != nil || moved != nil {
		t.Fatalf("a log taken back with nothing added is still stopped: %+v, %v", moved, err)
	}
	if _, err := fourth.AppendTick(ctx, id, &bridge.ApiTick{}); err != nil {
		t.Fatalf("a log taken back with nothing added does not go on: %v", err)
	}
}
