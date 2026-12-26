//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A host's own status in the member's vault, from the run's reporter to the signed file and back.
package sidecar

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

// DUE-17. The status a host keeps reads back whole, the durations of its last model call among them, and the next one
// takes its place. An older reading never does.
func TestHarnessHostStatusReadsBackWhole(t *testing.T) {
	world, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
	id := world.core.Identity().SidecarId
	server.know(harnessHostStatusPath(id))
	sample := testHarnessHostSample(world.core.clock, id)
	sample.At = sample.At.UTC()
	sample.Accelerators = []HarnessHostAccelerator{{Kind: "gpu", Model: "Synthetic GPU", Memory: 24 * 1024 * 1024 * 1024}}
	sample.FirstToken, sample.SoloFirstToken, sample.Speed = 310*time.Millisecond, 250*time.Millisecond, 41.5
	kept := func(want HarnessHostSample) {
		t.Helper()
		got, err := world.core.HarnessHostStatus(t.Context(), id)
		if err != nil {
			t.Fatalf("read the status: %v", err)
		}
		if !reflect.DeepEqual(*got, want) {
			t.Fatalf("the vault holds %+v, want %+v", *got, want)
		}
	}
	save := func(sample HarnessHostSample) {
		t.Helper()
		if err := world.core.saveHarnessHost(t.Context(), sample); err != nil {
			t.Fatalf("keep the status: %v", err)
		}
	}
	save(sample)
	kept(sample)
	clock := &testHarnessHostStatusClock{Clock: world.core.clock}
	world.core.clock = clock
	later := sample.clone()
	later.At, later.Load = sample.At.Add(5*time.Minute), .8
	clock.ahead = 5 * time.Minute
	save(later)
	kept(later)
	save(sample)
	kept(later)

	// a reading kept while the clock ran a day ahead stands in the way of none once the clock is right
	ahead := sample.clone()
	ahead.At = sample.At.Add(24 * time.Hour)
	clock.ahead = 24 * time.Hour
	save(ahead)
	kept(ahead)
	clock.ahead = 10 * time.Minute
	right := sample.clone()
	right.At, right.Load = sample.At.Add(10*time.Minute), .4
	save(right)
	kept(right)
}

// A clock a set time ahead of another.
type testHarnessHostStatusClock struct {
	Clock
	ahead time.Duration
}

func (self *testHarnessHostStatusClock) Now() time.Time {
	return self.Clock.Now().Add(self.ahead)
}

// DUE-17. A run whose first read of its machine fails keeps the status with the next report, five seconds later and not
// five minutes, and then once more at its end.
func TestHarnessHostsFailedReadLeavesItsStatusDue(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	settings := world.harness.settings.Hosts
	started := world.clock.Now()
	reads, saves := make(chan time.Time, 16), make(chan time.Time, 16)
	source := HarnessHostSource{SidecarId: Id{1}, Local: true, Allowed: func(ctx context.Context) bool { return ctx.Err() == nil },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			sample := testHarnessHostSample(world.clock, Id{1})
			defer func() { reads <- sample.At }()
			if sample.At.Equal(started) {
				return nil, errors.New("no counters")
			}
			return &sample, nil
		},
		Save: func(ctx context.Context, sample HarnessHostSample) error {
			saves <- sample.At
			return nil
		}}
	pool, err := NewHarnessHostPool(settings, world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	world.harness.hosts = pool
	stop := agent.reportHosts(t.Context())
	if at := <-reads; !at.Equal(started) {
		t.Fatalf("the first read came at %s, want %s", at, started)
	}
	next := func() time.Time {
		t.Helper()
		if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		due := world.clock.Now().Add(settings.SampleInterval)
		world.clock.Advance(settings.SampleInterval)
		if at := <-reads; !at.Equal(due) {
			t.Fatalf("a read came at %s, want %s", at, due)
		}
		return due
	}
	due := next()
	if at := <-saves; !at.Equal(due) {
		t.Fatalf("the status was kept at %s, want the first read that answered at %s", at, due)
	}
	due = next()
	stop()
	world.harness.hostSaves.Wait()
	if at := <-saves; !at.Equal(due) || len(saves) != 0 {
		t.Fatalf("the status was kept at %s and %d times more, want the run's end at %s alone", at, len(saves), due)
	}
}

// DUE-18. Helpers launched one after another on one device keep its status together: the first run to start writes it, the
// starts and ends of the others within a sample interval are one write more, and the last run to end writes it at once.
func TestHarnessHostsRunsShareOneStatus(t *testing.T) {
	const runCount = 20
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	settings := world.harness.settings.Hosts
	saves := make(chan time.Time, 4*runCount)
	pool, err := NewHarnessHostPool(settings, world.clock, HarnessHostSource{SidecarId: Id{1}, Local: true,
		Allowed: func(ctx context.Context) bool { return ctx.Err() == nil },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			sample := testHarnessHostSample(world.clock, Id{1})
			return &sample, nil
		},
		Save: func(ctx context.Context, sample HarnessHostSample) error {
			saves <- sample.At
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	world.harness.hosts = pool
	kept := func(when string, want ...time.Time) {
		t.Helper()
		world.harness.hostSaves.Wait()
		got := []time.Time{}
		for 0 < len(saves) {
			got = append(got, <-saves)
		}
		if !slices.EqualFunc(got, want, time.Time.Equal) {
			t.Fatalf("%s: the status was kept at %v, want %v", when, got, want)
		}
	}
	// moves to the next report of each of count runs, and waits until all have made it
	next := func(count int) time.Time {
		t.Helper()
		for i := range 2 {
			if err := world.clock.AwaitTimers(t.Context(), count); err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				world.clock.Advance(settings.SampleInterval)
			}
		}
		return world.clock.Now()
	}
	started := world.clock.Now()
	stops := []func(){}
	for range runCount {
		stops = append(stops, agent.reportHosts(t.Context()))
	}
	kept("as the runs start", started)
	due := next(runCount)
	kept("at the next report", due)
	next(runCount)
	kept("at the report after it, with nothing new")
	for _, stop := range stops[1:] {
		stop()
	}
	kept("as all runs but one end")
	due = next(1)
	kept("at the next report of the run that goes on", due)
	stops[0]()
	kept("as the last run ends", due)
}

// DUE-18. A run that ends while its write of the device's status is under way leaves the status to the runs that go on.
func TestHarnessHostsStatusOutlivesTheRunThatWroteIt(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	settings := world.harness.settings.Hosts
	begun, saves := make(chan struct{}), make(chan time.Time, 4)
	first := true
	pool, err := NewHarnessHostPool(settings, world.clock, HarnessHostSource{SidecarId: Id{1}, Local: true,
		Allowed: func(ctx context.Context) bool { return ctx.Err() == nil },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			sample := testHarnessHostSample(world.clock, Id{1})
			return &sample, nil
		},
		Save: func(ctx context.Context, sample HarnessHostSample) error {
			if first {
				first = false
				close(begun)
				<-ctx.Done()
				return ctx.Err()
			}
			saves <- sample.At
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	world.harness.hosts = pool
	stopFirst := agent.reportHosts(t.Context())
	<-begun
	stop := agent.reportHosts(t.Context())
	stopFirst()
	world.harness.hostSaves.Wait()
	if len(saves) != 0 {
		t.Fatal("the run that ended wrote the status while another goes on")
	}
	if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	due := world.clock.Now().Add(settings.SampleInterval)
	world.clock.Advance(settings.SampleInterval)
	if at := <-saves; !at.Equal(due) {
		t.Fatalf("the status was kept at %s, want the other run's next report at %s", at, due)
	}
	stop()
	world.harness.hostSaves.Wait()
	if at := <-saves; !at.Equal(due) || len(saves) != 0 {
		t.Fatalf("the status was kept at %s and %d times more, want the last run's end at %s alone", at, len(saves), due)
	}
}

// DUE-17. A status the vault did not take is written again with the next report, and one it took is left alone until its
// interval is over.
func TestHarnessHostsFailedWriteIsMadeAgain(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	settings := world.harness.settings.Hosts
	started := world.clock.Now()
	reads, saves := make(chan time.Time, 16), make(chan time.Time, 16)
	source := HarnessHostSource{SidecarId: Id{1}, Local: true, Allowed: func(ctx context.Context) bool { return ctx.Err() == nil },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			sample := testHarnessHostSample(world.clock, Id{1})
			reads <- sample.At
			return &sample, nil
		},
		Save: func(ctx context.Context, sample HarnessHostSample) error {
			saves <- sample.At
			if sample.At.Equal(started) {
				return errors.New("the vault is out of reach")
			}
			return nil
		}}
	pool, err := NewHarnessHostPool(settings, world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	world.harness.hosts = pool
	next := func(of string, times <-chan time.Time) time.Time {
		t.Helper()
		select {
		case at := <-times:
			return at
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatalf("no %s of the status came", of)
			return time.Time{}
		}
	}
	stop := agent.reportHosts(t.Context())
	next("read", reads)
	world.harness.hostSaves.Wait()
	if at := next("write", saves); !at.Equal(started) {
		t.Fatalf("the first status is of %s, want %s", at, started)
	}
	due := started
	for i := range 2 {
		if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		due = due.Add(settings.SampleInterval)
		world.clock.Advance(settings.SampleInterval)
		next("read", reads)
		if i == 0 {
			if at := next("write", saves); !at.Equal(due) {
				t.Fatalf("the status was written again at %s, want the next report's %s", at, due)
			}
		}
	}
	stop()
	world.harness.hostSaves.Wait()
	if at := next("write", saves); !at.Equal(due) || len(saves) != 0 {
		t.Fatalf("the status was kept at %s and %d times more, want the run's end at %s alone", at, len(saves), due)
	}
}
