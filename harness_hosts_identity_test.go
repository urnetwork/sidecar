//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The host scheduler across enrollments, sleeps and samples.

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

// DUE-17. A daemon reads its identity after its Harness is built, and a new
// enrollment replaces it. The scheduler follows, and an old one grants
// nothing.
func TestHarnessHostsFollowIdentity(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	device := &Sidecar{}
	open := device.harnessHostsOpener(world.harness)
	if pool := open(nil); pool != nil {
		t.Fatal("a device with no identity has a scheduler")
	}
	device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: Id{1}})
	first := open(nil)
	if first == nil || open(first) != first {
		t.Fatal("the enrolled device has no lasting scheduler")
	}
	source := first.sources[Id{1}]
	if _, err := first.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	device.setIdentity(nil, nil)
	if open(first) != first || source.Allowed(t.Context()) {
		t.Fatal("a locked device replaced its scheduler or still grants")
	}
	device.setIdentity(nil, &SidecarIdentity{NetworkId: testNetworkId, SidecarId: Id{2}})
	second := open(first)
	if second == nil || second == first || source.Allowed(t.Context()) || !second.sources[Id{2}].Allowed(t.Context()) {
		t.Fatal("the new enrollment did not get a scheduler of its own")
	}
}

// DUE-17. The first call after a sleep reads this machine again instead of
// failing. A machine whose counters never answered runs its own work as the
// fixed counts allow, and one that stops answering takes none.
func TestHarnessHostsStaleLocalSample(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "sleeper"}).(*harnessAgent)
	sample := testHarnessHostSample(world.clock, Id{1})
	failed := errors.New("no counters")
	var failure error
	source := HarnessHostSource{SidecarId: sample.SidecarId, Local: true, Allowed: func(context.Context) bool { return true },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			fresh := sample.clone()
			fresh.At = world.clock.Now()
			return &fresh, failure
		}}
	pool, err := NewHarnessHostPool(world.harness.settings.Hosts, world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	world.harness.hosts = pool
	work := harnessHostWork{kind: "read", short: true, bounded: true}
	failure = failed
	if lease, err := agent.localLease(t.Context(), work); lease != nil || err != nil {
		t.Fatalf("an unmeasured machine refused its own work: %+v, %v", lease, err)
	}
	failure = nil
	for range 2 {
		lease, err := agent.localLease(t.Context(), work)
		if err != nil || lease == nil {
			t.Fatalf("lease %+v, %v", lease, err)
		}
		lease.completed(false)
		world.clock.Advance(time.Hour)
	}
	// a call already in the queue as the machine slept reads the counters itself
	queued := work
	queued.optional, queued.targets = true, []harnessHostTarget{{id: sample.SidecarId}}
	lease, err := world.harness.reserveHost(t.Context(), queued)
	if err != nil || lease == nil {
		t.Fatalf("a call in the queue after the sleep: %+v, %v", lease, err)
	}
	lease.completed(false)
	world.clock.Advance(time.Hour)
	failure = failed
	if lease, err := agent.localLease(t.Context(), work); err == nil {
		t.Fatalf("a machine that stopped answering took work: %+v", lease)
	}
}

// DUE-18, DUE-23. Reads never wait for a measured peak. A kind never
// measured runs alone for one sample interval, then admits its like.
func TestHarnessHostsMeasureRunningKind(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	source := h.hosts.sources[sample.SidecarId]
	shard := testHarnessHostWork(sample.SidecarId, "bash make test")
	shard.shell, shard.threads = true, 1
	first, err := h.reserveHost(t.Context(), shard)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	first.startObservation()
	room := func(work harnessHostWork) string {
		h.hosts.stateLock.Lock()
		defer h.hosts.stateLock.Unlock()
		return h.hosts.fitWithLock(h.hosts.hosts[sample.SidecarId], work, work.targets[0], clock.Now()).resource
	}
	read := testHarnessHostWork(sample.SidecarId, "read")
	read.bounded = true
	if room(shard) != "memory" || room(read) != "" {
		t.Fatalf("beside an unmeasured command: shard %q, read %q", room(shard), room(read))
	}
	clock.Advance(h.hosts.settings.SampleInterval)
	sample.At, sample.Available = clock.Now(), sample.Available-2*1024*1024*1024
	if _, err := h.hosts.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	if room(shard) != "" || first.memory != harnessHostIncrease(2*1024*1024*1024, h.hosts.settings.PeakMargin) {
		t.Fatalf("after its first sample: %q, peak %d", room(shard), first.memory)
	}
}

// PAR-7. A second writer's copy starts while the first writer's model call is still open, though neither was measured.
func TestHarnessHostsWorkspaceCopyBesideModel(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	call := testHarnessHostWork(sample.SidecarId, "model")
	call.model, call.localEngine = true, true
	model, err := h.reserveHost(t.Context(), call)
	if err != nil {
		t.Fatal(err)
	}
	defer model.close()
	model.startObservation()
	work := harnessWorkspaceCopyWork(1024 * 1024)
	work.targets = []harnessHostTarget{{id: sample.SidecarId}}
	room := func(work harnessHostWork) string {
		h.hosts.stateLock.Lock()
		defer h.hosts.stateLock.Unlock()
		return h.hosts.fitWithLock(h.hosts.hosts[sample.SidecarId], work, work.targets[0], clock.Now()).resource
	}
	if short := room(work); short != "" {
		t.Fatalf("a workspace copy beside a model call waits on %q", short)
	}
	work.bytes = sample.Volumes[0].Total
	if short := room(work); !strings.HasPrefix(short, "storage") {
		t.Fatalf("a copy larger than the disk waits on %q, want storage", short)
	}
}

// DUE-18. Shards that started together beside a measured link each count by
// what they take, and a full host shows each queued shard one wait however
// often others start, end and are measured.
func TestHarnessHostsMeasureSharedKind(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.Physical, sample.Logical = 32, 32
	sample.Total, sample.Available = 256*1024*1024*1024, 240*1024*1024*1024
	h := testHarnessHostPool(t, clock, &sample)
	source := h.hosts.sources[sample.SidecarId]
	if err := h.hosts.measure(sample.SidecarId, "bash make link", 40*1024*1024*1024, 1, false); err != nil {
		t.Fatal(err)
	}
	reserve := func(kind string) *harnessHostLease {
		t.Helper()
		work := testHarnessHostWork(sample.SidecarId, kind)
		work.shell, work.threads = true, 1
		lease, err := h.reserveHost(t.Context(), work)
		if err != nil {
			t.Fatal(err)
		}
		lease.startObservation()
		return lease
	}
	link := reserve("bash make link")
	defer link.close()
	var shards []*harnessHostLease
	for range 3 {
		shard := reserve("bash make test")
		defer shard.close()
		if shard.memory != link.memory {
			t.Fatalf("an unmeasured shard counts as %d, want its like work's %d", shard.memory, link.memory)
		}
		shards = append(shards, shard)
	}
	clock.Advance(h.hosts.settings.SampleInterval)
	sample.At, sample.Available = clock.Now(), sample.Available-43*1024*1024*1024
	if _, err := h.hosts.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	for _, shard := range shards {
		if shard.memory != harnessHostIncrease(1024*1024*1024, h.hosts.settings.PeakMargin) {
			t.Fatalf("a measured shard counts as %d", shard.memory)
		}
	}
}

// DUE-18, D-DUE-16. The load of other programs is not learned as a call's own, so the next call starts on cores that are
// free while the first still runs. What the calls themselves take is, also where one starts as another ends.
func TestHarnessHostsOtherProgramsLoad(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	// 5 cores, and no new work from half of them on
	sample.Physical, sample.Logical, sample.Thermal, sample.Load = 4, 8, "fair", .4
	h := testHarnessHostPool(t, clock, &sample)
	pool, id := h.hosts, sample.SidecarId
	observe := func(load float64) {
		t.Helper()
		clock.Advance(pool.settings.SampleInterval)
		sample.At, sample.Load = clock.Now(), load
		if _, err := pool.refresh(t.Context(), pool.sources[id], false); err != nil {
			t.Fatal(err)
		}
	}
	start := func(kind string, model bool) *harnessHostLease {
		t.Helper()
		work := testHarnessHostWork(id, kind)
		work.model, work.localEngine = model, model
		answer, err := h.tryHost(t.Context(), pool, &harnessHostRequest{work: work})
		if err != nil {
			t.Fatal(err)
		}
		if answer.lease == nil {
			t.Fatalf("with the host %v busy a %s call waits on %q", sample.Load, kind, answer.on)
		}
		answer.lease.startObservation()
		return answer.lease
	}

	first := start("model", true)
	observe(.4)
	// another program takes nearly all cores for a while
	observe(.95)
	first.completed(false)
	observe(.4)
	second := start("model", true)
	defer second.close()
	observe(.4)
	third := start("model", true)
	third.close()
	second.close()

	observe(.2)
	for range 2 {
		// the last sample still shows the call before it
		shard := start("bash make test", false)
		observe(.4)
		shard.completed(false)
	}
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	if _, cpu := pool.hosts[id].history["bash make test"].measured(clock.Now(), pool.settings); math.Abs(cpu-1) > .01 {
		t.Fatalf("a call that takes one core beside another program's counts as %v", cpu)
	}
}

// DUE-18. A queued call shows one wait while its reason stands, however many
// starts, ends and samples wake the queue, and a new one for a new reason.
func TestHarnessHostsWaitShownOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "queued"}).(*harnessAgent)
	log := harnessCollect(t, agent)
	sample := testHarnessHostSample(world.clock, Id{1})
	sample.Load = .95
	// each look the waiting call takes at the host asks first whether it may go there
	type waiterKey struct{}
	looked := make(chan struct{}, 64)
	source := HarnessHostSource{SidecarId: sample.SidecarId, Local: true, Allowed: func(ctx context.Context) bool {
		if ctx.Value(waiterKey{}) != nil {
			looked <- struct{}{}
		}
		return true
	},
		Sample: func(context.Context) (*HarnessHostSample, error) {
			fresh := sample.clone()
			fresh.At = world.clock.Now()
			return &fresh, nil
		}}
	pool, err := NewHarnessHostPool(world.harness.settings.Hosts, world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	world.harness.hosts = pool
	refresh := func() {
		t.Helper()
		if _, err := pool.refresh(ctx, source, false); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	done := make(chan error, 1)
	go func() {
		lease, err := agent.localLease(context.WithValue(ctx, waiterKey{}, true), harnessHostWork{kind: "read", short: true, bounded: true})
		lease.close()
		done <- err
	}()
	wait := func(phase, on string) {
		t.Helper()
		events := log.until(t, HarnessEventWait)
		record := events[len(events)-1].Wait()
		if record == nil || record.Phase != phase || record.Row != "K-97" || record.Cause != HarnessWaitHost || record.On != "host "+sample.SidecarId.String()+": "+on {
			t.Fatalf("wait %+v, want the %s of one for %s", record, phase, on)
		}
	}
	wait(HarnessWaitPhaseStart, "CPU")
	for range 5 {
		for 0 < len(looked) {
			<-looked
		}
		world.clock.Advance(time.Second)
		refresh()
		// woken by the sample, it looks again and still waits for the same thing
		select {
		case <-looked:
		case <-ctx.Done():
			t.Fatal("a sample did not wake the waiting call")
		}
	}
	sample.Available = 0
	sample.Load = .1
	refresh()
	wait(HarnessWaitPhaseEnd, "CPU")
	wait(HarnessWaitPhaseStart, "memory")
	sample.Available = sample.Total
	refresh()
	wait(HarnessWaitPhaseEnd, "memory")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
