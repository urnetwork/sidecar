//go:build !js && !ios_extension

package sidecar

// What a device reads of a stream that goes on past what it can judge yet (record_evs_ahead.go).

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The one stream a look lists.
func testRecordAheadLook(t *testing.T, world *evsTestWorld, streams *RecordEvsStreams) *RecordStreamHead {
	t.Helper()
	heads, err := streams.Streams(t.Context(), world.repoId)
	if err != nil || len(heads) != 1 || heads[0].SidecarId != world.signer.sidecarId {
		t.Fatalf("listed %+v: %v", heads, err)
	}
	return heads[0]
}

// The versions a reader's sync takes of the stream.
func testRecordAheadParts(t *testing.T, world *evsTestWorld, streams *RecordEvsStreams, after uint64) []uint64 {
	t.Helper()
	read := []uint64{}
	err := streams.readStreamParts(t.Context(), world.repoId, world.signer.sidecarId, after, func(versions []*RecordStreamVersion) (bool, error) {
		defer CloseRecordStreamVersions(versions)
		for _, version := range versions {
			read = append(read, version.Version)
		}
		return false, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return read
}

// Moves the device's config log to version, past which every pin is ahead.
func testRecordAheadConfig(world *evsTestWorld, version uint64) {
	world.config.setPin(version)
	world.config.stateLock.Lock()
	defer world.config.stateLock.Unlock()
	world.config.aheadFrom = version + 1
}

// A device whose config log lags reads a stream up to the first push pinned past it, is told that the stream goes on, and
// reads the rest once its log is there. Nothing about it alarms, and what needs the whole stream is refused until then.
func TestRecordStreamReadsUpToWhatTheDeviceCanJudge(t *testing.T) {
	world, reader, streams := testRecordWalkStream(t, 3)
	testRecordAheadConfig(world, 1)
	world.authVersion = 2
	testRecordWalkPush(world, 4)
	testRecordWalkPush(world, 5)
	fresh, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: reader.client, Store: newEvsTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	for name, streams := range map[string]*RecordEvsStreams{"read before": streams, "never read": fresh} {
		if head := testRecordAheadLook(t, world, streams); head.Version != 3 || !head.Ahead {
			t.Fatalf("a stream %s is listed as %+v", name, head)
		}
		world.logPageCount = 0
		if read := testRecordAheadParts(t, world, streams, 0); !slices.Equal(read, []uint64{1, 2, 3}) || world.logPageCount != 0 {
			t.Fatalf("a stream %s gives %v after %d pages of its log", name, read, world.logPageCount)
		}
		if versions, err := streams.ReadStream(t.Context(), world.repoId, world.signer.sidecarId, 0); !errors.Is(err, ErrGkmAuthAhead) {
			t.Fatalf("a stream %s, read whole, gives %d pushes: %v", name, len(versions), err)
		}
	}
	if pin, ok, err := reader.client.pins.Pin(world.repoId, world.refId); err != nil || !ok || pin.Version != 3 {
		t.Fatalf("the stream is pinned at %+v: %v", pin, err)
	}
	testRecordAheadConfig(world, 2)
	if head := testRecordAheadLook(t, world, streams); head.Version != 5 || head.Ahead {
		t.Fatalf("once the log is there the stream is listed as %+v", head)
	}
	if read := testRecordWalkRead(t, world, streams, 3); !slices.Equal(read, []string{"4:entry 4", "5:entry 5"}) {
		t.Fatalf("once the log is there the rest reads %v", read)
	}
	evsTestRequireNoAlarm(t, "the reader", reader)
}

// A stream whose first push this device can't judge is listed with nothing to read, for its log not to pass for whole.
func TestRecordStreamAheadFromItsFirstPushIsListed(t *testing.T) {
	world := testRecordWriterHistory(t)
	testRecordAheadConfig(world, 1)
	world.authVersion = 2
	testRecordWalkPush(world, 1)
	reader := evsTestReaderThrough(t, world, world, newEvsTestStore(t), world.gkm, world.signer.sidecarId)
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: reader.client, Store: newEvsTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	if head := testRecordAheadLook(t, world, streams); head.Version != 0 || !head.Ahead {
		t.Fatalf("the stream is listed as %+v", head)
	}
	if _, ok, err := reader.client.pins.Pin(world.repoId, world.refId); err != nil || ok {
		t.Fatalf("a stream nothing was judged of is pinned: %v", err)
	}
	evsTestRequireNoAlarm(t, "the reader", reader)
}

// What is given lies on the history the head ends: where the pushes after it don't chain to the head, nothing is.
func TestRecordStreamPartOfAnotherHistoryIsRefused(t *testing.T) {
	world, _, streams := testRecordWalkStream(t, 3)
	testRecordAheadConfig(world, 1)
	world.authVersion = 2
	testRecordWalkPush(world, 4)
	testRecordWalkPush(world, 5)
	// the fourth push replaced after the head was made
	last := world.commits[3]
	last.parsed.Push.TimeMs += 1
	last.parsed = evsTestResign(t, world.signer, last.parsed.Push)
	last.statement = last.parsed.Bytes
	if heads, err := streams.Streams(t.Context(), world.repoId); !errors.Is(err, ErrEvsChainBroken) {
		t.Fatalf("listed %+v: %v", heads, err)
	}
}

// A read's wait for the config log ends with the first follow that fails once follows have failed for longer than one may
// take; the first such follows, and any other wait, go on.
func TestAReadersWaitEndsWhereTheLogCannotGoOn(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	world.publish()
	client := world.clientWith(nil, func(args *ConfigClientArgs) { args.beforeWork = testConfigNoFollower })
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := client.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("another"))
	if verdict := net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatalf("the base: %v", verdict.Refusal)
	}
	world.publish()
	setAway := func(away bool) {
		world.heads.stateLock.Lock()
		defer world.heads.stateLock.Unlock()
		world.heads.away = away
	}
	setAway(true)
	if err := client.CatchUp(ctx); err == nil {
		t.Fatal("a follow read a head that nobody serves")
	}
	wait := func(waits func(ctx context.Context, n uint64) (*ConfigState, error)) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := waits(ctx, net.n)
			done <- err
		}()
		return done
	}
	read, other := wait(client.waitForReadersPin), wait(client.WaitForPin)
	// each asks only of the follows that end from here on
	const readWaits = "sidecar.(*ConfigClient).waitAppliedUnless < sidecar.(*ConfigClient).waitForReadersPin"
	const otherWaits = "sidecar.(*ConfigClient).waitApplied < sidecar.(*ConfigClient).WaitForPin"
	awaitTestParked(t, "a read's wait", "select", readWaits, read)
	awaitTestParked(t, "a wait that is no read's", "select", otherWaits, other)
	if err := client.CatchUp(ctx); err == nil {
		t.Fatal("a follow read a head that nobody serves")
	}
	awaitTestParked(t, "a read's wait for a log that has only just stopped", "select", readWaits, read)
	world.clock.Advance(2 * DefaultConfigClientSettings().FollowTimeout)
	if err := client.CatchUp(ctx); err == nil {
		t.Fatal("a follow read a head that nobody serves")
	}
	if err := <-read; !errors.Is(err, ErrConfigHeadUnavailable) {
		t.Fatalf("the read's wait ended with %v", err)
	}
	awaitTestParked(t, "a wait that is no read's, for a log that stopped long ago", "select", otherWaits, other)
	setAway(false)
	if err := client.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-other; err != nil {
		t.Fatalf("a wait that is no read's ended with %v", err)
	}
}
