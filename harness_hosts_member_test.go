//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A host's own status in the member's vault, from the run's reporter to the signed file and back.
package sidecar

import (
	"context"
	"errors"
	"reflect"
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
	later := sample.clone()
	later.At, later.Load = sample.At.Add(5*time.Minute), .8
	save(later)
	kept(later)
	save(sample)
	kept(later)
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
	stop := agent.reportHosts(t.Context())
	<-reads
	world.harness.hostSaves.Wait()
	if at := <-saves; !at.Equal(started) {
		t.Fatalf("the first status is of %s, want %s", at, started)
	}
	due := started
	for i := range 2 {
		if err := world.clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		due = due.Add(settings.SampleInterval)
		world.clock.Advance(settings.SampleInterval)
		<-reads
		if i == 0 {
			if at := <-saves; !at.Equal(due) {
				t.Fatalf("the status was written again at %s, want the next report's %s", at, due)
			}
		}
	}
	stop()
	world.harness.hostSaves.Wait()
	if at := <-saves; !at.Equal(due) || len(saves) != 0 {
		t.Fatalf("the status was kept at %s and %d times more, want the run's end at %s alone", at, len(saves), due)
	}
}
