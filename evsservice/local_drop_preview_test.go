package evsservice

import (
	"crypto/sha256"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A device's clocks as its store's check reads them. Both run with the test's clock, and the wall clock steps by what a
// test says.
type localTestOsClock struct {
	clock    *sidecartest.FakeClock
	step     time.Duration
	unsynced bool
}

func (self *localTestOsClock) Read() sidecar.StorageOsClockReading {
	now := self.clock.Now()
	return sidecar.StorageOsClockReading{
		SyncKnown: true, Synced: !self.unsynced, WallKnown: true, Wall: now.Add(self.step), Monotonic: now.Sub(sidecartest.DefaultClockStart()),
	}
}

// The test's clock, on which a wait of under a millisecond is over at once: a dry run paces its reads by its clock, which
// nothing moves while it runs.
type localTestPaceClock struct {
	*sidecartest.FakeClock
}

func (self *localTestPaceClock) After(timeout time.Duration) <-chan time.Time {
	if timeout < time.Millisecond {
		timeout = 0
	}
	return self.FakeClock.After(timeout)
}

// A person looks at what a drop would delete just after the device that holds their store started. Its clock check has
// read the clock once, and can't say yet that it is right: the dry run waits for the second reading and has its answer
// before the person's device asks a second time. Where the clock isn't right, after a step or by the OS's word, the dry
// run fails, and never runs on that clock.
func TestLocalEvsDryRunWaitsForTheClocksSecondReading(t *testing.T) {
	askAgain := sidecar.DefaultEvsSettings().DropPreviewPollInterval
	reading := sidecar.DefaultStorageClockSettings().SampleInterval
	done, failed := protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE, protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_FAILED
	for _, test := range []struct {
		name string
		// how long the store is open as the dry run is asked for
		open time.Duration
		// the wall clock's step just before the dry run is asked for
		step     time.Duration
		unsynced bool
		want     protocol.EvsDropPreviewState
		// when the dry run ends, from the time it is asked for
		least, most time.Duration
	}{
		{name: "a store that has just opened", want: done, least: reading, most: askAgain - time.Millisecond},
		{name: "a store that is open a while", open: time.Minute, want: done},
		{name: "a step as the store opens", step: 71 * time.Millisecond, want: failed, least: reading, most: askAgain - time.Millisecond},
		{name: "a step that the check has seen", open: time.Minute, step: 71 * time.Millisecond, want: failed, most: reading},
		{name: "a clock that the OS says is not synchronized, as the store opens", unsynced: true, want: failed, least: reading, most: 5 * time.Second},
		{name: "a clock that the OS says is not synchronized", open: time.Minute, unsynced: true, want: failed},
	} {
		t.Run(test.name, func(t *testing.T) {
			world := newDropWorld(t)
			refId, path := testId("ref-a"), worldPath("x")
			first, _ := world.write(refId, path, 0, &dropEntry{segments: [][32]byte{dropTestId("x1")}})
			world.write(refId, path, 1, &dropEntry{segments: [][32]byte{dropTestId("x2")}})

			osClock := &localTestOsClock{clock: world.clock, unsynced: test.unsynced}
			check := sidecar.NewStorageClockCheck(world.ctx, world.clock, osClock, nil)
			defer check.Close()
			host := world.host.ServiceHost()
			host.Clock = &localTestPaceClock{FakeClock: world.clock}
			host.ClockCheck, host.RequestClockCheck = check.DeletionCheck(), check.RequestCheck()
			tasks := sidecartest.NewFakeTasks(world.clock, sidecartest.NewFaultQueue(), nil)
			host.Tasks = tasks
			opened, err := NewLocalEvs(world.ctx, host, nil, localTestEvsDeps(host))
			if err != nil {
				t.Fatal(err)
			}
			defer opened.Close()
			world.clock.Advance(test.open)
			osClock.step = test.step
			if 0 < test.open && test.step != 0 {
				world.clock.Advance(reading)
			}

			// what the route leaves of a dry run that is asked for
			previewId := testId("preview")
			dropPath := dropPathOf(2, evsDropBoundaryWritten, nil, dropSource(1, path))
			digest := sha256.Sum256(first)
			if _, err := sidecar.EvsBuildDropLists([]*protocol.EvsDropPath{dropPath}, [][][]byte{{digest[:]}}); err != nil {
				t.Fatal(err)
			}
			requestBytes, err := proto.Marshal(&protocol.EvsDropPreviewRequest{RefId: refId.Bytes(), Paths: []*protocol.EvsDropPath{dropPath}})
			if err != nil {
				t.Fatal(err)
			}
			ask, err := EncodeDropMessageFile(DropFileAsk, world.repoId, previewId, requestBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := world.files(previewId).Put(world.ctx, DropFileAsk, 0, ask); err != nil {
				t.Fatal(err)
			}
			cluster, err := opened.Blobs().Cluster("meta-1")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := opened.Drops().Update(world.paidCtx, cluster, world.repoId, func(state *DropTableState, now time.Time) (bool, error) {
				state.Previews = append(state.Previews, &DropPreviewRecord{
					PreviewId: previewId, RefId: refId, State: protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_QUEUED, CreatedMs: now.UnixMilli(),
				})
				return true, nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := tasks.Schedule(world.ctx, localDropRepoRequest("meta-1", world.repoId, world.clock.Now())); err != nil {
				t.Fatal(err)
			}

			askedAt := world.clock.Now()
			for {
				if _, err := tasks.RunDue(world.ctx); err != nil {
					t.Fatal(err)
				}
				read, err := opened.Drops().Read(world.ctx, cluster, world.repoId)
				if err != nil {
					t.Fatal(err)
				}
				preview, waited := read.State.Preview(previewId), world.clock.Now().Sub(askedAt)
				if preview.State == done || preview.State == failed {
					if preview.State != test.want || waited < test.least || test.most < waited {
						t.Fatalf("the dry run ended %s after %s, not %s between %s and %s", preview.State, waited, test.want, test.least, test.most)
					}
					break
				}
				if preview.State != protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_QUEUED || time.Minute < waited {
					t.Fatalf("the dry run is %s after %s", preview.State, waited)
				}
				world.clock.Advance(100 * time.Millisecond)
			}
			reply, err := standingPreviewResults(world.ctx, world.files(previewId))
			if err != nil {
				t.Fatal(err)
			}
			if ran := reply != nil; ran != (test.want == done) || ran && (len(reply.Paths) != 1 || !reply.Paths[0].ListMatch || reply.Paths[0].Count != 1) {
				t.Fatalf("the dry run's results: %+v", reply)
			}
		})
	}
}
